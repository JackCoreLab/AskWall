//! File readers work on snapshots. Only the window thread saves decisions
//! and submits filters. A whole-policy install needs every current permit.
use super::*;
use crate::profile::{App as Entry, AppKind, Profile};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use windows::Win32::UI::Controls::{LVN_ITEMCHANGING, NMLISTVIEW, TB_ENABLEBUTTON};
use windows::Win32::UI::WindowsAndMessaging::{
    EnableMenuItem, GetMenuItemCount, GetMenuItemID, GetSubMenu, MF_ENABLED, MF_GRAYED,
};

pub(super) struct Review {
    worker: JoinHandle<Vec<(Entry, Entry)>>,
    queued: Vec<Entry>,
}

#[derive(Clone, Copy, PartialEq)]
enum Intent { None, Restore, Enable }

pub(super) struct Check {
    intent: Intent,
    initial: bool,
    results: Receiver<(Entry, Entry, Option<Grant>)>,
    waiting: BTreeSet<PathBuf>,
    verified: BTreeMap<PathBuf, Grant>,
}

pub(super) struct Request {
    apps: Vec<Entry>,
    reader: Option<JoinHandle<Option<Vec<Grant>>>>,
}

/// Hold the selected image read-only until the policy commits. A replaced
/// directory or link must not redirect a delayed grant to another image.
struct Grant {
    file: std::fs::File,
    digest: String,
    identity: Option<crate::profile::UpdateIdentity>,
}

impl Grant {
    fn read(path: &std::path::Path) -> Option<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::{FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_READ};
        let mut file = std::fs::File::options().read(true).share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN.0).open(path).ok()?;
        let len = u32::try_from(file.metadata().ok()?.len()).ok()?;
        let (digest, bytes) = crate::hash::sha256_reader(&mut file)?;
        (len == bytes).then_some(Self { file, digest, identity: None })
    }

    fn selected(path: &std::path::Path) -> Option<Self> {
        let mut sample = Self::read(path)?;
        sample.identity = crate::gui::trusted_update::locked_identity(path, &sample.file);
        Some(sample)
    }

    fn matches(&self, app: &Entry) -> bool {
        use crate::package_identity::file_id;
        let Some(id) = file_id(&self.file) else { return false };
        std::fs::File::open(app.resolved_path()).ok().and_then(|file| file_id(&file)) == Some(id)
    }
}

// Start long reads first. Each reader takes another file as soon as it
// finishes, rather than waiting for a fixed chunk of the profile.
fn review_permits(mut apps: Vec<Entry>) -> std::io::Result<Receiver<(Entry, Entry, Option<Grant>)>> {
    let (tx, rx) = mpsc::channel();
    if !apps.is_empty() {
        std::thread::Builder::new().name("AskWall permits".into()).spawn(move || {
            apps.sort_by_cached_key(|app| app.resolved_path().metadata().map_or(0, |m| m.len()));
            let readers = std::thread::available_parallelism().map_or(1, |n| n.get().min(4)).min(apps.len());
            let work = std::sync::Mutex::new(apps);
            let read = || loop {
                let Some(before) = work.lock().unwrap().pop() else { break };
                let sample = Grant::read(&before.resolved_path());
                let mut after = before.clone();
                if let Some(file) = &sample {
                    review_digest(&mut after, file.digest.clone(), false, Some(&file.file));
                }
                if tx.send((before, after, sample)).is_err() { break; }
            };
            std::thread::scope(|scope| {
                for _ in 1..readers { scope.spawn(read); }
                read();
            });
        })?;
    }
    Ok(rx)
}

#[cfg(test)]
pub(super) fn review_for_test(apps: &mut [Entry]) {
    for (before, after, _) in review_permits(apps.to_vec()).unwrap() {
        *apps.iter_mut().find(|a| **a == before).unwrap() = after;
    }
}

#[cfg(test)]
pub(super) fn join_for_timing(state: &WndState) {
    let check = state.startup.take().unwrap();
    assert_eq!(check.results.into_iter().count(), check.waiting.len());
}

fn review(state: &WndState, mut apps: Vec<Entry>) {
    if apps.is_empty() { return; }
    if let Some(current) = state.background_review.borrow_mut().as_mut() {
        current.queued.extend(apps);
        return;
    }
    let result = std::thread::Builder::new().name("AskWall file check".into()).spawn(move || {
        let original = apps.clone();
        for app in &mut apps {
            if app.is_enabled {
                crate::gui::hash_baseline::verify_missing_identity(app, crate::gui::trusted_update::inspect);
            } else {
                review_apps(std::slice::from_mut(app), true);
            }
        }
        original.into_iter().zip(apps).filter(|(old, new)| old != new).collect()
    });
    match result {
        Ok(worker) => { state.background_review.replace(Some(Review { worker, queued: Vec::new() })); }
        Err(e) => eprintln!("AskWall: background file review: {e}"),
    }
}

fn start_background(state: &WndState) {
    if !state.app.settings.borrow().use_hashes { return; }
    let files: Vec<_> = state.app.profile.borrow().apps.iter()
        .filter(|app| app.kind() == AppKind::File && (!app.is_enabled || app.update_identity.is_none()))
        .cloned().collect();
    review(state, files);
}

pub(super) fn collect_background(state: &WndState) {
    if pending(state) || !state.background_review.borrow().as_ref().is_some_and(|r| r.worker.is_finished())
        || !inventory::can_update_rows(state)
    {
        return;
    }
    let Review { worker, queued } = state.background_review.take().unwrap();
    if !state.app.settings.borrow().use_hashes { return; }
    review(state, queued);
    if let Ok(updates) = worker.join() {
        let changed = merge(&mut state.app.profile.borrow_mut().apps, updates);
        if changed { save_profile_to_disk(state); }
    }
}

/// A late result must never resurrect a removed, edited or expired decision.
fn merge(apps: &mut [Entry], updates: Vec<(Entry, Entry)>) -> bool {
    if updates.is_empty() { return false; }
    let mut changes: BTreeMap<_, _> = updates.into_iter()
        .map(|(old, new)| (old.path.clone(), (old, new))).collect();
    let mut changed = false;
    for app in apps {
        if let Some((old, new)) = changes.remove(&app.path) {
            if *app == old {
                *app = new;
                changed = true;
            }
        }
    }
    changed
}

pub(super) fn begin(hwnd: HWND, state: &WndState, auto_enable: bool) {
    let restore = auto_enable && state.app.settings.borrow().filters_active_persisted
        && unsafe { windows::Win32::UI::Shell::IsUserAnAdmin() }.as_bool();
    let intent = if restore { Intent::Restore } else { Intent::None };
    if !start(hwnd, state, intent, true) {
        reconcile(hwnd, state, intent);
        start_background(state);
    }
}

pub(super) fn prepare_enable(hwnd: HWND, state: &WndState) -> bool {
    start(hwnd, state, Intent::Enable, false)
}

pub(super) fn retry(hwnd: HWND, state: &WndState) {
    if !start(hwnd, state, Intent::Restore, false) {
        refresh_active_policy(hwnd, state);
    }
}

fn start(hwnd: HWND, state: &WndState, intent: Intent, initial: bool) -> bool {
    let hashes = state.app.settings.borrow().use_hashes;
    let permits: Vec<_> = state.app.profile.borrow().apps.iter()
        .filter(|app| hashes && app.is_enabled && app.kind() == AppKind::File)
        .cloned().collect();
    if permits.is_empty() && !pending(state) { return false; }
    let waiting: BTreeSet<_> = permits.iter().map(|app| app.path.clone()).collect();
    state.unverified.replace(waiting.clone());
    match review_permits(permits) {
        Ok(results) => {
            state.startup.replace(Some(Check {
                intent, initial, results, waiting, verified: BTreeMap::new(),
            }));
            set_busy(hwnd, state, true);
        }
        Err(e) => {
            eprintln!("AskWall: cannot start permit verification: {e}");
            if state.policy_pending.get() { mark_policy_pending(hwnd, state, true); }
            set_status_text(state.status.get(), 0, &t!("status.startup_unverified"));
        }
    }
    true
}

/// Only a confirmed current absence may be omitted. Keep the saved decision,
/// but never let a file that reappeared after a failed read gain access.
pub(super) fn installable_profile<'a>(state: &WndState, saved: &'a Profile) -> Option<std::borrow::Cow<'a, Profile>> {
    let mut policy = std::borrow::Cow::Borrowed(saved);
    if state.startup.borrow().is_some() { return None; }
    if !state.app.settings.borrow().use_hashes { return Some(policy); }
    let unverified = state.unverified.borrow();
    if unverified.is_empty() { return Some(policy); }
    if saved.apps.iter().any(|a| a.is_enabled && unverified.contains(&a.path)
        && !crate::install::skippable_missing_permit(a))
    {
        return None;
    }
    policy.to_mut().apps.retain(|a| !a.is_enabled || !unverified.contains(&a.path));
    Some(policy)
}

fn reconcile(hwnd: HWND, state: &WndState, intent: Intent) {
    if intent == Intent::None { return; }
    if state.filters_active() {
        if intent == Intent::Restore { refresh_active_policy(hwnd, state); }
        return;
    }
    if state.protection.get().is_none() { return; }
    match crate::wfp::WfpEngine::open() {
        Ok(engine) => enable_if_off(hwnd, state, &engine),
        Err(e) => show_filter_error(hwnd, state, &t!("status.engine_failed"), &e.to_string()),
    }
}

pub(super) fn enabling(state: &WndState) -> bool {
    state.protection.get() == Some(false)
        && state.startup.borrow().as_ref().is_some_and(|c| c.intent != Intent::None)
}

pub(super) fn cancel_enable(state: &WndState) {
    if let Some(check) = state.startup.borrow_mut().as_mut() { check.intent = Intent::None; }
}

pub(super) fn toggle_enable(hwnd: HWND, state: &WndState) -> bool {
    let cancel_restore = {
        let mut slot = state.startup.borrow_mut();
        let Some(check) = slot.as_mut() else { return false };
        let old = check.intent;
        check.intent = if old == Intent::None { Intent::Enable } else { Intent::None };
        old == Intent::Restore
    };
    sync_toolbar_switches(state);
    update_item_count(state, inventory::selected(state));
    if cancel_restore { persist_filters_active(hwnd, state, false); }
    true
}

pub(super) fn status(state: &WndState) -> Option<&'static str> {
    if pending(state) { return Some("status.startup_changes"); }
    if enabling(state) { return Some("status.startup_enable"); }
    state.startup.borrow().as_ref().map(|_| "status.startup_check")
}

fn pending(state: &WndState) -> bool {
    state.grants.borrow().iter().any(|r| !r.apps.is_empty())
}

pub(super) fn checked(state: &WndState, app: &Entry) -> bool {
    app.is_enabled || state.grants.borrow().iter().any(|r| r.apps.contains(app))
}

pub(super) fn changing(state: &WndState, app: &Entry) -> bool {
    state.grants.borrow().iter().any(|r| r.apps.iter().any(|a| a.path == app.path))
}

// A newer click on any member cancels the earlier batch. A reader already
// running keeps its own handle; its result cannot satisfy a later request.
fn cancel_overlapping(state: &WndState, paths: &BTreeSet<PathBuf>) {
    for request in state.grants.borrow_mut().iter_mut() {
        if request.apps.iter().any(|a| paths.contains(&a.path)) {
            request.apps.clear();
        }
    }
}

// A revoked or expired permission is no longer a prerequisite for enabling.
// Discard both an outstanding read and any already completed sample.
pub(super) fn forget_revoked(state: &WndState, apps: &[Entry]) {
    let mut slot = state.startup.borrow_mut();
    for app in apps.iter().filter(|a| !a.is_enabled) {
        state.unverified.borrow_mut().remove(&app.path);
        if let Some(check) = slot.as_mut() {
            check.waiting.remove(&app.path);
            check.verified.remove(&app.path);
        }
    }
}

pub(super) fn stage(hwnd: HWND, state: &WndState, selection: &AccessSelection, enabled: bool, checkbox: bool) {
    cancel_overlapping(state, &selection.paths);
    for check in state.pending_upgrades.borrow_mut().iter_mut() {
        check.cancelled |= selection.paths.contains(&check.old.path) || selection.paths.contains(&check.path);
    }
    if enabled && state.app.settings.borrow().use_hashes {
        let apps: Vec<_> = selection.saved.iter()
            .filter(|a| !a.is_enabled || (!checkbox && a.timer != 0)).cloned().collect();
        if !apps.is_empty() {
            state.grants.borrow_mut().push(Request { apps, reader: None });
        }
        finish_ready(hwnd, state);
    } else {
        let mut targets = selection.saved.clone();
        targets.retain_mut(|app| {
            if checkbox && app.is_enabled == enabled { return false; }
            if checkbox { crate::gui::app_properties::set_app_checkbox(app, enabled) }
            else { crate::decisions::choose(app, enabled) }
        });
        if save_targets(hwnd, state, &targets, apply_target_rules) && !enabled
            && state.app.settings.borrow().use_hashes
            && !state.startup.borrow().as_ref().is_some_and(|c| c.initial)
        {
            // A first explicit denial also needs a baseline for trusted upgrades.
            targets.retain(|app| app.explicit_block && app.hash.is_none());
            review(state, targets);
        }
    }
    populate_apps_tab(state);
    update_item_count(state, inventory::selected(state));
}

// Keep unrelated clicks independent and bound the number of simultaneous
// file readers, even during repeated clicks on a large executable.
fn advance(state: &WndState) -> Vec<Request> {
    let mut requests = state.grants.borrow_mut();
    let mut finished = Vec::new();
    let mut running = 0;
    let mut i = 0;
    while i < requests.len() {
        let request = &mut requests[i];
        if let Some(worker) = &request.reader {
            if !worker.is_finished() {
                running += 1;
                i += 1;
                continue;
            }
        } else if !request.apps.is_empty() {
            if running >= 2 { i += 1; continue; }
            let paths: Vec<_> = request.apps.iter().map(|a| a.resolved_path().into_owned()).collect();
            if let Ok(worker) = std::thread::Builder::new().name("AskWall selection".into())
                .spawn(move || paths.iter().map(|p| Grant::selected(p)).collect())
            {
                request.reader = Some(worker);
                running += 1;
                i += 1;
                continue;
            }
        }
        finished.push(requests.remove(i));
    }
    finished
}

fn save_targets(
    hwnd: HWND, state: &WndState, targets: &[Entry],
    submit: impl FnOnce(HWND, &WndState, &[Entry]) -> bool,
) -> bool {
    if targets.is_empty() { return true; }
    let previous = state.app.profile.borrow().apps.clone();
    {
        let mut profile = state.app.profile.borrow_mut();
        for target in targets {
            let Some(app) = profile.apps.iter_mut().find(|a| a.path == target.path) else { continue };
            *app = target.clone();
        }
    }
    if !save_profile_to_disk(state) {
        state.app.profile.borrow_mut().apps = previous;
        cancel_enable(state);
        return false;
    }
    arm_expiry(hwnd, state);
    let applied = submit(hwnd, state, targets);
    if !applied && state.app.settings.borrow().use_hashes {
        // A later upgrade may rebuild the policy before the scheduled retry.
        // An uncommitted grant must be checked again after its lock is released.
        for app in targets.iter().filter(|a| a.is_enabled && a.kind() == AppKind::File) {
            state.unverified.borrow_mut().insert(app.path.clone());
            if let Some(check) = state.startup.borrow_mut().as_mut() {
                check.verified.remove(&app.path);
            }
        }
    }
    applied
}

fn finish_grant(
    hwnd: HWND, state: &WndState, mut request: Request,
    submit: impl FnOnce(HWND, &WndState, &[Entry]) -> bool,
) -> Option<()> {
    if request.apps.is_empty() { return Some(()); }
    let files = request.reader?.join().ok()??;
    {
        let profile = state.app.profile.borrow();
        for (app, file) in request.apps.iter_mut().zip(&files) {
            if !profile.apps.contains(app) || !file.matches(app) { return None; }
            if crate::decisions::is_expired(app, crate::decisions::now())
                || (app.is_enabled && hash_drift_verdict(app.hash.as_deref(), &file.digest) == HashVerdict::Drift)
            {
                return None;
            }
            let unchanged = app.hash.as_deref().is_some_and(|hash| hash.eq_ignore_ascii_case(&file.digest));
            crate::decisions::choose(app, true);
            app.hash = Some(file.digest.clone());
            if !unchanged || file.identity.is_some() { app.update_identity = file.identity.clone(); }
        }
    }
    let saved = save_targets(hwnd, state, &request.apps, submit);
    if saved {
        let mut slot = state.startup.borrow_mut();
        for (app, file) in request.apps.iter().zip(files) {
            state.unverified.borrow_mut().remove(&app.path);
            if let Some(check) = slot.as_mut() {
                check.waiting.remove(&app.path);
                check.verified.insert(app.path.clone(), file);
            }
        }
    }
    Some(())
}

pub(super) fn poll_grants(hwnd: HWND, state: &WndState) {
    if state.grants.borrow().is_empty() || !inventory::can_update_rows(state) { return; }
    if !finish_ready(hwnd, state) { return; }
    populate_apps_tab(state);
    update_item_count(state, inventory::selected(state));
}

fn finish_ready(hwnd: HWND, state: &WndState) -> bool {
    let finished = advance(state);
    if finished.is_empty() { return false; }
    for request in finished {
        if finish_grant(hwnd, state, request, apply_target_rules).is_none() {
            if enabling(state) {
                cancel_enable(state);
                sync_toolbar_switches(state);
            }
            set_status_text(state.status.get(), 0, &t!("status.startup_failed"));
        }
    }
    true
}

pub(super) fn poll(hwnd: HWND, state: &WndState) {
    if !inventory::can_update_rows(state) { return; }
    poll_grants(hwnd, state);
    let mut revoked = Vec::new();
    let mut changed = false;
    let done = {
        let mut slot = state.startup.borrow_mut();
        let Some(check) = slot.as_mut() else { return };
        let mut profile = state.app.profile.borrow_mut();
        while !check.waiting.is_empty() {
            let (before, after, file) = match check.results.try_recv() {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    // Unfinished paths remain unverified, including a panicked reader.
                    check.waiting.clear();
                    break;
                }
            };
            if !check.waiting.remove(&before.path) { continue; }
            let Some(app) = profile.apps.iter_mut().find(|a| **a == before) else { continue };
            let Some(file) = file else { continue };
            if !after.is_enabled { revoked.push(after.clone()); }
            changed |= before != after;
            *app = after;
            check.verified.insert(before.path, file);
        }
        check.waiting.is_empty() && !pending(state)
    };
    if changed && !save_profile_to_disk(state) { cancel_enable(state); }
    if !revoked.is_empty() {
        arm_expiry(hwnd, state);
        apply_target_rules(hwnd, state, &revoked);
        populate_apps_tab(state);
        on_tab_change(hwnd);
        if !state.policy_pending.get() {
            let names: Vec<_> = revoked.iter()
                .map(|a| a.path.file_name().unwrap_or(a.path.as_os_str()).to_string_lossy().into_owned())
                .collect();
            show_revoked(state, &names);
        }
    }
    if !done { return; }
    expire_timed_apps(hwnd, state);
    let Some(check) = state.startup.take() else { return };
    {
        let mut unverified = state.unverified.borrow_mut();
        for app in &state.app.profile.borrow().apps {
            if let Some(sample) = check.verified.get(&app.path) {
                if !app.is_enabled || sample.matches(app) {
                    unverified.remove(&app.path);
                } else {
                    unverified.insert(app.path.clone());
                }
            }
        }
    }
    set_busy(hwnd, state, false);
    reconcile(hwnd, state, check.intent);
    if check.initial { start_background(state); }
}

pub(super) fn available(id: u16) -> bool {
    matches!(id, IDM_TRAY_START | IDM_TRAY_ENABLENOTIFICATIONS_CHK | IDM_REFRESH
        | IDM_TRAY_SHOW | IDM_FIND | IDM_SELECT_ALL | IDM_TAB_NEXT | IDM_TAB_PREV
        | IDM_COPY | IDM_COPY_VALUE | IDM_ABOUT | IDM_EXIT | IDM_TRAY_LOGSHOW | IDM_TRAY_LOGSHOW_ERR)
}

fn set_busy(hwnd: HWND, state: &WndState, busy: bool) {
    unsafe {
        for id in [IDM_ADD_FILE, IDM_OPENRULESEDITOR, IDM_SETTINGS] {
            SendMessageW(state.toolbar.get(), TB_ENABLEBUTTON, WPARAM(id as usize), LPARAM(!busy as isize));
        }
        let menu = GetMenu(hwnd);
        for index in 0..GetMenuItemCount(menu) {
            let sub = GetSubMenu(menu, index);
            for item in 0..GetMenuItemCount(sub) {
                let id = GetMenuItemID(sub, item);
                if id != 0 && id != u32::MAX && !available(id as u16) {
                    let _ = EnableMenuItem(sub, id, if busy { MF_GRAYED } else { MF_ENABLED });
                }
            }
        }
    }
    sync_toolbar_switches(state);
    update_item_count(state, inventory::selected(state));
}

pub(super) fn guard_notification(state: &WndState, header: &NMHDR, lp: LPARAM) -> Option<LRESULT> {
    let app_list = matches!(header.idFrom as i32, IDC_APPS_PROFILE | IDC_APPS_SERVICE | IDC_APPS_UWP);
    match header.code {
        NM_RCLICK | NM_DBLCLK => Some(LRESULT(0)),
        LVN_KEYDOWN if unsafe { (*(lp.0 as *const NMLVKEYDOWN)).wVKey } == VK_DELETE.0 => Some(LRESULT(0)),
        LVN_ITEMCHANGING if !app_list && !state.applying_checkbox.get() => {
            let item = unsafe { &*(lp.0 as *const NMLISTVIEW) };
            let mask = LVIS_STATEIMAGEMASK.0;
            let toggle = (item.uOldState & mask) != 0 && (item.uNewState & mask) != 0
                && (item.uOldState ^ item.uNewState) & mask != 0;
            toggle.then_some(LRESULT(1))
        }
        LVN_ITEMCHANGED if !app_list => Some(LRESULT(0)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::ui_regression_tests::{TestWindow, prompt_test_state};
    use std::time::{Duration, Instant};

    fn ready(state: &WndState) -> Request {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let mut completed = advance(state);
            if !completed.is_empty() {
                assert_eq!(completed.len(), 1);
                return completed.pop().unwrap();
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn app_decision_submits_before_unrelated_review_and_keeps_batches_atomic() {
        let (state, app) = prompt_test_state();
        let window = TestWindow::new();
        let hwnd = window.0;
        let root = std::env::temp_dir().join(format!("askwall-grants-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let profile = root.join("profile.xml");
        state.app.profile_path.replace(profile.clone());
        let slow = Entry { path: root.join("unrelated.exe"), is_enabled: true, ..app.clone() };
        let old = Entry { path: root.join("previous.exe"), is_enabled: true, ..app.clone() };
        let a = Entry { path: root.join("a.exe"), ..app.clone() };
        let b = Entry { path: root.join("b.exe"), ..app };
        state.app.profile.borrow_mut().apps = vec![slow.clone(), old.clone(), a.clone(), b.clone()];
        std::fs::write(&a.path, b"selected").unwrap();
        let (tx, results) = mpsc::channel();
        state.startup.replace(Some(Check {
            intent: Intent::None, initial: false, results, waiting: BTreeSet::from([slow.path.clone()]),
            verified: BTreeMap::new(),
        }));
        state.protection.set(Some(true));
        let mut revoked = old;
        crate::gui::app_properties::set_app_checkbox(&mut revoked, false);
        let start = Instant::now();
        assert!(save_targets(hwnd, &state, &[revoked], |_, _, targets| {
            assert_eq!(targets.len(), 1);
            assert!(targets[0].explicit_block);
            eprintln!("Revocation to mock submit: {:?}", start.elapsed());
            true
        }));
        let queue = |apps| state.grants.borrow_mut().push(Request { apps, reader: None });
        queue(vec![a.clone(), b.clone()]);
        assert!(finish_grant(hwnd, &state, ready(&state), |_, _, _| panic!("partial group")).is_none());
        assert!(!state.app.profile.borrow().apps[2].is_enabled);
        std::fs::write(&b.path, b"second").unwrap();
        queue(vec![a.clone()]);
        assert!(advance(&state).is_empty());
        cancel_overlapping(&state, &BTreeSet::from([a.path.clone()]));
        finish_grant(hwnd, &state, ready(&state), |_, _, _| panic!("cancelled grant")).unwrap();
        let start = Instant::now();
        queue(vec![a.clone(), b.clone()]);
        finish_grant(hwnd, &state, ready(&state), |_, _, targets| {
            assert_eq!(targets.len(), 2);
            assert!(targets.iter().all(|app| app.is_enabled && app.hash.is_some()));
            eprintln!("Selected pair to mock submit: {:?}", start.elapsed());
            true
        }).unwrap();
        let saved = crate::profile::load_user(&profile).unwrap();
        assert!(saved.apps[1].explicit_block && saved.apps[2].is_enabled && saved.apps[3].is_enabled);
        // No permit result was available for either commit.
        assert!(state.startup.borrow().as_ref().unwrap().waiting.contains(&slow.path));
        tx.send((slow.clone(), slow, None)).unwrap();
        drop(state.startup.take());
        assert!(!save_targets(hwnd, &state, &saved.apps[2..], |_, _, _| false));
        assert!(installable_profile(&state, &state.app.profile.borrow()).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn app_decision_rejects_unverified_and_expired_grants_and_failed_writes() {
        let (state, mut app) = prompt_test_state();
        let window = TestWindow::new();
        app.path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        app.is_enabled = true;
        app.timer = 1;
        state.app.profile.borrow_mut().apps = vec![app.clone()];
        state.unverified.borrow_mut().insert(app.path.clone());
        assert!(installable_profile(&state, &state.app.profile.borrow()).is_none());
        state.grants.borrow_mut().push(Request { apps: vec![app.clone()], reader: None });
        assert!(finish_grant(window.0, &state, ready(&state), |_, _, _| panic!("expired grant")).is_none());
        let expired = take_expired(&mut state.app.profile.borrow_mut().apps, 1);
        assert_eq!(expired.len(), 1);
        assert!(!expired[0].is_enabled && expired[0].explicit_block);
        assert!(installable_profile(&state, &state.app.profile.borrow()).is_some());
        assert!(!save_targets(window.0, &state, &[app], |_, _, _| panic!("save failed")));
        assert_eq!(state.app.profile.borrow().apps, expired);
    }

    #[test]
    fn app_decision_missing_file_is_omitted_only_while_absent() {
        let (state, mut app) = prompt_test_state();
        let root = std::env::temp_dir().join(format!("askwall-absent-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        app.path = root.join("removed.exe");
        app.is_enabled = true;
        state.unverified.borrow_mut().insert(app.path.clone());
        let mut saved = state.app.profile.borrow_mut();
        saved.apps = vec![app.clone()];
        assert!(installable_profile(&state, &saved).unwrap().apps.is_empty());
        assert!(saved.apps[0].is_enabled);
        std::fs::write(&app.path, b"reappeared after the check").unwrap();
        assert!(installable_profile(&state, &saved).is_none());
        crate::decisions::choose(&mut saved.apps[0], false);
        assert!(installable_profile(&state, &saved).unwrap().apps[0].explicit_block);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn app_decision_revocation_releases_enable_without_accepting_a_late_result() {
        let (state, app) = prompt_test_state();
        let (tx, results) = mpsc::channel();
        let mut allowed = app;
        allowed.is_enabled = true;
        state.unverified.borrow_mut().insert(allowed.path.clone());
        state.startup.replace(Some(Check {
            intent: Intent::Enable, initial: false, results,
            waiting: BTreeSet::from([allowed.path.clone()]), verified: BTreeMap::new(),
        }));
        let mut revoked = allowed.clone();
        crate::decisions::choose(&mut revoked, false);
        forget_revoked(&state, &[revoked]);
        tx.send((allowed.clone(), allowed, None)).unwrap();
        assert!(state.startup.borrow().as_ref().unwrap().waiting.is_empty());
        assert!(state.unverified.borrow().is_empty());
    }

    #[test]
    fn app_decision_publishes_only_committed_ids_and_preserves_other_rules() {
        let (state, _) = prompt_test_state();
        state.amwall_filter_ids.borrow_mut().extend([1, 2, 3]);
        state.categorized_filter_ids.borrow_mut().per_app = vec![2, 3];
        state.categorized_filter_ids.borrow_mut().user_rules = vec![1];
        assert!(commit_target_rules(&state, |_| Err(crate::install::InstallError::PolicyChanged)).is_err());
        assert_eq!(state.categorized_filter_ids.borrow().per_app, [2, 3]);
        commit_target_rules(&state, |ids| {
            assert_eq!(ids, &std::collections::HashSet::from([1, 2, 3]));
            Ok((vec![3], vec![4, 5]))
        }).unwrap();
        assert_eq!(state.categorized_filter_ids.borrow().per_app, [2, 4, 5]);
        assert_eq!(state.categorized_filter_ids.borrow().user_rules, [1]);
        assert_eq!(*state.amwall_filter_ids.borrow(), std::collections::HashSet::from([1, 2, 4, 5]));
    }
}
