//! One background job for application inventory, icons or alert identities.
//! Only the main thread reads and applies permissions.
use super::first_alerts;
use super::{WndState, repopulate_tab, update_item_count, SendMessageW, TCM_GETCURSEL, WPARAM, LPARAM};
use crate::gui::app_metadata::{Inventory, LocalMetadata};
use crate::gui::{services_enum, uwp_enum};
use crate::profile::AppKind;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

pub(super) type Entries = HashMap<PathBuf, LocalMetadata>;

enum Batch {
    System(Vec<services_enum::ServiceEntry>, Vec<uwp_enum::PackageEntry>),
    Files(Entries),
    Alerts(Vec<first_alerts::Ready>),
    Services(Vec<services_enum::ServiceEntry>),
    Packages(Vec<uwp_enum::PackageEntry>),
    Programs(HashMap<PathBuf, i32>),
    Icons(HashMap<String, i32>),
}

pub(super) struct Job {
    rx: Receiver<Batch>,
    stale: bool,
    // Only the most recently requested page can still be visible. Repeated
    // F5s while busy request at most one follow-up, never a second worker.
    pending: Option<usize>,
}

pub(super) fn app_metadata(state: &WndState, path: &Path) -> Option<LocalMetadata> {
    state.app_inventory.borrow().get(path).cloned()
}

pub(super) fn invalidate(state: &WndState) {
    state.inventory_checked.set(None);
    state.app_inventory.borrow_mut().clear();
    state.app_icon_cache.clear();
    state.rows_dirty[6].set(true);
    state.package_icons.borrow_mut().clear();
    if let Some(job) = state.inventory_job.borrow_mut().as_mut() {
        job.stale = true;
        job.pending = None;
    }
}

fn profile_files(state: &WndState) -> HashSet<PathBuf> {
    state.app.profile.borrow().apps.iter()
        .filter(|app| app.kind() == AppKind::File && !app.path.as_os_str().is_empty())
        .map(|app| app.resolved_path().into_owned()).collect()
}

pub(super) fn selected(state: &WndState) -> usize {
    unsafe { SendMessageW(state.tab.get(), TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0 as usize
}

/// Warm both hidden pages once, without holding up the first paint or
/// making policy reconciliation depend on an inventory query.
pub(super) fn start(state: &WndState) {
    let (tx, rx) = mpsc::channel();
    match std::thread::Builder::new().name("AskWall system apps".into()).spawn(move || {
        let _ = tx.send(Batch::System(services_enum::enumerate(), uwp_enum::enumerate()));
    }) {
        Ok(_) => *state.inventory_job.borrow_mut() = Some(Job { rx, stale: false, pending: None }),
        Err(e) => {
            eprintln!("AskWall: system app enumeration: {e}");
            schedule(state);
        }
    }
}

pub(super) fn refresh(state: &WndState, slot: usize) {
    if slot <= 2 {
        schedule_next(state, Some(slot));
    }
}

pub(super) fn schedule(state: &WndState) {
    schedule_next(state, None);
}

/// Recheck self-updating programs only while the user is looking at Apps.
/// An existing batch always finishes first, so this never queues another worker.
pub(super) fn tick(state: &WndState) {
    use windows::Win32::UI::WindowsAndMessaging::IsWindowVisible;
    if state.inventory_job.borrow().is_none() && first_alerts::due(state) {
        schedule(state);
        return;
    }
    if state.inventory_checked.get().is_some_and(|t| t.elapsed() >= Duration::from_secs(60))
        && state.inventory_job.borrow().is_none() && selected(state) == 0
        && unsafe { IsWindowVisible(state.tab.get()).as_bool() } && can_update_rows(state)
    {
        refresh(state, 0);
    }
}

// A ready alert batch takes priority over every manual refresh.
fn next_refresh(pending: &mut Option<usize>, active: usize, has_prompts: bool) -> Option<usize> {
    if *pending != Some(active) {
        *pending = None;
    }
    if has_prompts { None } else { pending.take() }
}

fn schedule_next(state: &WndState, mut pending: Option<usize>) {
    // Only start after the real main window starts its workers. This also
    // keeps isolated native previews independent of the host machine.
    if state.signed_tx.borrow().is_none() {
        return;
    }
    if let Some(job) = state.inventory_job.borrow_mut().as_mut() {
        if pending.is_some() {
            job.pending = pending;
        }
        return;
    }
    let prompts = first_alerts::requests(state);
    let active = selected(state);
    let refresh = next_refresh(&mut pending, active, !prompts.is_empty());
    let enumerate = matches!(refresh, Some(1 | 2));
    let mut paths = HashSet::new();
    if !enumerate && prompts.is_empty() {
        paths = profile_files(state);
        // Keep old rows visible during a full scan. Incremental batches
        // read only new entries.
        state.app_inventory.borrow_mut().retain(|path, _| {
            if refresh == Some(0) { paths.contains(path) } else { paths.remove(path) }
        });
        if refresh == Some(0) || state.inventory_checked.get().is_none() {
            state.inventory_checked.set(Some(Instant::now()));
        }
    }
    // Defer shell work until the Store tab is opened. Leave room between
    // batches for new connection prompts, which always take priority.
    let mut packages = Vec::new();
    let mut programs = Vec::new();
    if !enumerate && paths.is_empty() && prompts.is_empty() {
        if active == 2 {
            let icons = state.package_icons.borrow();
            packages = state.uwp_packages.borrow().iter()
                .filter(|pkg| !icons.contains_key(&pkg.package_full_name))
                .take(12)
                .map(|pkg| pkg.package_full_name.clone())
                .collect();
        }
        if packages.is_empty() {
            programs = state.app_icon_cache.pending();
            if programs.is_empty() {
                return;
            }
        }
    }
    let verify = state.app.settings.borrow().use_certificates;
    let (tx, rx) = mpsc::channel();
    let result = std::thread::Builder::new().name("AskWall inventory".into()).spawn(move || {
        if refresh == Some(1) {
            let _ = tx.send(Batch::Services(services_enum::enumerate()));
            return;
        }
        if refresh == Some(2) {
            let _ = tx.send(Batch::Packages(uwp_enum::enumerate()));
            return;
        }
        if !programs.is_empty() {
            let icons = crate::gui::app_icons::file_icons(programs);
            let _ = tx.send(Batch::Programs(icons));
            return;
        }
        if !packages.is_empty() {
            let icons = crate::gui::app_icons::package_icons(packages);
            let _ = tx.send(Batch::Icons(icons));
            return;
        }
        let index = Inventory::load();
        if !prompts.is_empty() {
            let ready = first_alerts::prepare(&index, prompts, verify);
            let _ = tx.send(Batch::Alerts(ready));
            return;
        }
        let mut entries = Entries::new();
        for path in paths {
            let info = index.lookup_for_list(&path);
            entries.insert(path, info);
        }
        let _ = tx.send(Batch::Files(entries));
    });
    if result.is_ok() {
        *state.inventory_job.borrow_mut() = Some(Job { rx, stale: false, pending });
    }
}

fn merge(cache: &mut Entries, mut result: Entries, current: &HashSet<PathBuf>, stale: bool) -> bool {
    if stale {
        return false;
    }
    result.retain(|path, info| current.contains(path) && cache.get(path) != Some(&*info));
    let changed = !result.is_empty();
    cache.extend(result);
    changed
}

// Menus and modal dialogs pump WM_TIMER themselves. A command that has
// captured an old row index must finish before its backing list can change.
pub(super) fn can_update_rows(state: &WndState) -> bool {
    use windows::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
    use windows::Win32::UI::WindowsAndMessaging::{
        GA_ROOT, GUITHREADINFO, GUI_INMENUMODE, GUI_POPUPMENUMODE, GUI_SYSTEMMENUMODE,
        GetAncestor, GetGUIThreadInfo, GetWindowThreadProcessId,
    };
    if !state.context_target.try_borrow().is_ok_and(|target| target.is_none()) {
        return false;
    }
    let mut info = GUITHREADINFO {
        cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
        ..Default::default()
    };
    unsafe {
        let root = GetAncestor(state.tab.get(), GA_ROOT);
        let thread = GetWindowThreadProcessId(root, None);
        thread != 0 && IsWindowEnabled(root).as_bool()
            && GetGUIThreadInfo(thread, &mut info).is_ok()
            && info.flags.0 & (GUI_INMENUMODE | GUI_POPUPMENUMODE | GUI_SYSTEMMENUMODE).0 == 0
    }
}

fn replace_visible<T: PartialEq>(old: &mut Vec<T>, fresh: Vec<T>, visible: bool) -> bool {
    // Enumeration also returns an empty Vec on access failure. Keep the
    // previous list then. Hidden rows still refer to the old indices, so
    // discard a scan after a tab switch instead of swapping under those rows.
    if !visible || fresh.is_empty() || *old == fresh {
        return false;
    }
    *old = fresh;
    true
}

pub(super) fn drain(state: &WndState) {
    if state.inventory_job.borrow().is_none() || !can_update_rows(state) {
        return;
    }
    let (batch, stale, pending) = {
        let mut slot = state.inventory_job.borrow_mut();
        let Some(job) = slot.as_ref() else { return };
        let result = job.rx.try_recv();
        if matches!(result, Err(TryRecvError::Empty)) {
            return;
        }
        let (stale, pending) = (job.stale, job.pending);
        *slot = None;
        (result.ok(), stale, pending)
    };
    let Some(batch) = batch else {
        if pending.is_some() {
            schedule_next(state, pending);
        }
        return;
    };
    let active = selected(state);
    let changed = match batch {
        Batch::Files(files) => merge(
            &mut state.app_inventory.borrow_mut(), files, &profile_files(state), stale,
        ).then_some(0),
        _ if stale => None,
        Batch::System(services, packages) => {
            state.services.replace(services);
            state.uwp_packages.replace(packages);
            state.rows_dirty[1].set(true);
            state.rows_dirty[2].set(true);
            matches!(active, 1 | 2).then_some(active)
        }
        Batch::Alerts(ready) => {
            first_alerts::present(state, ready);
            None
        }
        Batch::Services(entries) => replace_visible(
            &mut state.services.borrow_mut(), entries, active == 1,
        ).then_some(1),
        Batch::Packages(entries) => replace_visible(
            &mut state.uwp_packages.borrow_mut(), entries, active == 2,
        ).then_some(2),
        Batch::Programs(icons) => {
            super::apply_file_icons(state, icons);
            None
        }
        Batch::Icons(icons) => {
            super::apply_package_icons(state, icons);
            None
        }
    };
    if let Some(slot) = changed {
        if active == slot {
            repopulate_tab(state, slot);
            update_item_count(state, slot);
        } else {
            state.rows_dirty[slot].set(true);
        }
    }
    // Coalesce changes made while this batch was running, including F5.
    schedule_next(state, pending);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_discards_late_results_and_removed_files() {
        let path = PathBuf::from(r"C:\A\Example.exe");
        let other = PathBuf::from(r"C:\B\Example.exe");
        let mut cache = Entries::new();
        let current = HashSet::from([path.clone()]);
        let batch = Entries::from([
            (path.clone(), LocalMetadata::default()),
            (other.clone(), LocalMetadata::default()),
        ]);
        assert!(!merge(&mut cache, batch.clone(), &current, true));
        assert!(cache.is_empty());
        assert!(merge(&mut cache, batch, &current, false));
        assert!(cache.contains_key(&path));
        assert!(!cache.contains_key(&other));
    }

    #[test]
    fn identical_file_results_do_not_rebuild_the_list() {
        let path = PathBuf::from("Example.exe");
        let current = HashSet::from([path.clone()]);
        let mut cache = Entries::from([(path.clone(), LocalMetadata::default())]);
        let mut next = cache.clone();
        assert!(!merge(&mut cache, next.clone(), &current, false));
        next.get_mut(&path).unwrap().version = "2".into();
        assert!(merge(&mut cache, next, &current, false));
        assert_eq!(cache[&path].version, "2");
        let mut absent = cache.clone();
        absent.get_mut(&path).unwrap().missing = true;
        assert!(merge(&mut cache, absent.clone(), &current, false));
        assert!(!merge(&mut cache, absent, &current, false));
        let restored = Entries::from([(path.clone(), LocalMetadata::default())]);
        assert!(merge(&mut cache, restored, &current, false));
        assert!(!cache[&path].missing);
    }

    #[test]
    fn late_empty_or_unchanged_scans_preserve_service_indices() {
        let mut rows = vec!["ServiceA", "ServiceB"];
        assert!(!replace_visible(&mut rows, vec!["ServiceB"], false));
        assert!(!replace_visible(&mut rows, vec![], true));
        assert!(!replace_visible(&mut rows, vec!["ServiceA", "ServiceB"], true));
        assert_eq!(rows[0], "ServiceA");
        assert!(replace_visible(&mut rows, vec!["ServiceB"], true));
        assert_eq!(rows, ["ServiceB"]);
    }

    #[test]
    fn waiting_prompts_precede_scans_and_a_tab_switch_drops_the_request() {
        let mut pending = Some(1);
        assert_eq!(next_refresh(&mut pending, 1, true), None);
        assert_eq!(next_refresh(&mut pending, 1, false), Some(1));
        assert_eq!(next_refresh(&mut pending, 1, false), None);
        pending = Some(2);
        assert_eq!(next_refresh(&mut pending, 0, false), None);
        assert_eq!(pending, None);
        pending = Some(0);
        assert_eq!(next_refresh(&mut pending, 0, true), None);
        assert_eq!(next_refresh(&mut pending, 0, false), Some(0));
    }

    #[test]
    fn repeated_refresh_keeps_one_follow_up_and_reload_invalidates_both() {
        let app = Box::new(crate::gui::app::App {
            profile: std::cell::RefCell::new(crate::gui::empty_profile()),
            profile_path: Default::default(),
            internal_profile: crate::gui::empty_profile(),
            settings: Default::default(),
            settings_path: Default::default(),
        });
        let state = WndState::with_net_meter(app, None);
        let (_tx, rx) = mpsc::channel();
        *state.signed_tx.borrow_mut() = Some(mpsc::channel().0);
        state.inventory_checked.set(Some(Instant::now() - Duration::from_secs(61)));
        *state.inventory_job.borrow_mut() = Some(Job { rx, stale: false, pending: None });
        for _ in 0..10 {
            refresh(&state, 1);
        }
        schedule(&state);
        tick(&state);
        assert_eq!(state.inventory_job.borrow().as_ref().unwrap().pending, Some(1));
        invalidate(&state);
        assert!(state.inventory_checked.get().is_none());
        let job = state.inventory_job.borrow();
        assert!(job.as_ref().unwrap().stale);
        assert_eq!(job.as_ref().unwrap().pending, None);
    }
}
