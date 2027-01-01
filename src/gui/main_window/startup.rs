//! Only file work runs off-thread. Profile ownership, expiry and WFP
//! transactions stay on the window thread.
use super::*;
use crate::profile::App as Entry;
use std::thread::JoinHandle;
use windows::Win32::UI::Controls::{LVN_ITEMCHANGING, NMLISTVIEW};
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, IsWindowEnabled};
use windows::Win32::UI::WindowsAndMessaging::{
    EnableMenuItem, GetMenuItemCount, GetMenuItemID, GetSubMenu, MF_ENABLED, MF_GRAYED,
};

struct Review {
    apps: Vec<Entry>,
    changed: bool,
    disabled: Vec<String>,
}

pub(super) struct Check {
    original: Vec<Entry>,
    auto_enable: bool,
    // Taking the handle prevents a nested timer from committing twice.
    worker: Option<JoinHandle<Review>>,
}

/// Large executables can otherwise keep edits locked for several seconds.
/// Each reader owns a disjoint slice. Merge verdicts in profile order.
pub(super) fn review_files(apps: &mut [Entry]) -> (bool, Vec<String>) {
    let readers = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    if readers == 1 || apps.len() < 4 {
        return review_apps(apps, true);
    }
    let width = apps.len().div_ceil(readers);
    let (first, rest) = apps.split_at_mut(width);
    std::thread::scope(|scope| {
        let jobs: Vec<_> = rest.chunks_mut(width)
            .map(|chunk| scope.spawn(move || review_apps(chunk, true)))
            .collect();
        let (mut changed, mut disabled) = review_apps(first, true);
        for job in jobs {
            let (modified, names) = job.join().expect("file check failed");
            changed |= modified;
            disabled.extend(names);
        }
        (changed, disabled)
    })
}

fn review(mut apps: Vec<Entry>) -> Review {
    let (changed, disabled) = review_files(&mut apps);
    Review { apps, changed, disabled }
}

pub(super) fn begin(hwnd: HWND, state: &WndState, auto_enable: bool) {
    if state.app.settings.borrow().use_hashes && state.app.profile.borrow().apps.iter()
        .any(|app| app.kind() == crate::profile::AppKind::File)
    {
        let original = state.app.profile.borrow().apps.clone();
        let apps = original.clone();
        match std::thread::Builder::new().name("AskWall file check".into()).spawn(move || review(apps)) {
            Ok(worker) => {
                state.startup.replace(Some(Check { original, auto_enable, worker: Some(worker) }));
                set_read_only(hwnd, state, true);
                return;
            }
            Err(e) => {
                // Resource exhaustion must never turn into a skipped check.
                eprintln!("AskWall: could not start the file check: {e}");
                check_hash_drift(hwnd, state, true);
            }
        }
    }
    finish(hwnd, state, auto_enable);
}

pub(super) fn poll(hwnd: HWND, state: &WndState) {
    if !unsafe { IsWindowEnabled(hwnd) }.as_bool() { return; }
    let (worker, auto_enable) = {
        let mut slot = state.startup.borrow_mut();
        let Some(check) = slot.as_mut() else { return };
        if !check.worker.as_ref().is_some_and(JoinHandle::is_finished) { return; }
        (check.worker.take().unwrap(), check.auto_enable)
    };
    let result = worker.join();
    // A temporary grant can expire while files are being read. Never
    // restore it, or publish a review against a different list of apps.
    expire_timed_apps(hwnd, state);
    let current = state.startup.borrow().as_ref()
        .is_some_and(|check| check.original == state.app.profile.borrow().apps);
    if !current {
        begin(hwnd, state, auto_enable);
        return;
    }
    match result {
        Ok(review) => {
            if review.changed {
                state.app.profile.borrow_mut().apps = review.apps;
            }
            publish_hash_review(hwnd, state, review.changed, review.disabled);
        }
        Err(_) => check_hash_drift(hwnd, state, true),
    }
    finish(hwnd, state, auto_enable);
}

fn finish(hwnd: HWND, state: &WndState, auto_enable: bool) {
    if state.startup.borrow().is_some() {
        // Clear the progress text before the engine publishes its result.
        show_item_count(state, inventory::selected(state));
    }
    if auto_enable {
        try_auto_enable_filters_at_startup(hwnd, state);
    }
    if state.startup.take().is_some() {
        set_read_only(hwnd, state, false);
    }
}

pub(super) fn read_only_command(id: u16) -> bool {
    matches!(id, IDM_TRAY_SHOW | IDM_FIND | IDM_SELECT_ALL | IDM_TAB_NEXT | IDM_TAB_PREV
        | IDM_COPY | IDM_COPY_VALUE | IDM_ABOUT | IDM_EXIT | IDM_TRAY_LOGSHOW | IDM_TRAY_LOGSHOW_ERR)
}

fn set_read_only(hwnd: HWND, state: &WndState, busy: bool) {
    unsafe {
        let _ = EnableWindow(state.toolbar.get(), !busy);
        let menu = GetMenu(hwnd);
        for index in 0..GetMenuItemCount(menu) {
            let sub = GetSubMenu(menu, index);
            for item in 0..GetMenuItemCount(sub) {
                let id = GetMenuItemID(sub, item);
                if id != 0 && id != u32::MAX && !read_only_command(id as u16) {
                    let _ = EnableMenuItem(sub, id, if busy { MF_GRAYED } else { MF_ENABLED });
                }
            }
        }
    }
    if busy {
        update_item_count(state, inventory::selected(state));
    }
}

pub(super) fn guard_notification(state: &WndState, header: &NMHDR, lp: LPARAM) -> Option<LRESULT> {
    match header.code {
        NM_RCLICK | NM_DBLCLK => Some(LRESULT(0)),
        LVN_KEYDOWN if unsafe { (*(lp.0 as *const NMLVKEYDOWN)).wVKey } == VK_DELETE.0 => Some(LRESULT(0)),
        LVN_ITEMCHANGING if !state.applying_checkbox.get() => {
            let item = unsafe { &*(lp.0 as *const NMLISTVIEW) };
            let mask = LVIS_STATEIMAGEMASK.0;
            // Veto only a check/uncheck, leaving selection and focus usable.
            let toggle = (item.uOldState & mask) != 0 && (item.uNewState & mask) != 0
                && (item.uOldState ^ item.uNewState) & mask != 0;
            toggle.then_some(LRESULT(1))
        }
        LVN_ITEMCHANGED => Some(LRESULT(0)),
        _ => None,
    }
}
