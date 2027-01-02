//! Real common-control regressions. No App, firewall engine or user settings
//! are opened; all controls are owned by a hidden, disposable test window.
mod preview;

use super::super::column_layout::ColumnLayout;
use super::*;
use windows::Win32::UI::Controls::{LVIS_FOCUSED, LVM_GETCOLUMNWIDTH, LVM_SCROLL};
use windows::Win32::UI::WindowsAndMessaging::{GWL_STYLE, GetScrollPos, GetWindowLongW, SB_HORZ};

pub(super) struct TestWindow(pub(super) HWND);

pub(super) fn prompt_test_state() -> (WndState, crate::profile::App) {
    use std::cell::RefCell;
    let item = crate::profile::App {
        path: r"C:\amwall-prompt-test.exe".into(),
        is_enabled: false,
        is_silent: false,
        explicit_block: false,
        prompt_shown: false,
        is_undeletable: false,
        timestamp: 123,
        timer: 0,
        hash: None,
        update_identity: None,
        review_change: false,
        comment: None,
    };
    let mut profile = super::super::empty_profile();
    profile.apps.push(item.clone());
    let app = Box::new(App {
        profile: RefCell::new(profile),
        profile_path: RefCell::new(Default::default()),
        internal_profile: super::super::empty_profile(),
        settings: RefCell::new(Default::default()),
        settings_path: RefCell::new(Default::default()),
    });
    (WndState::with_net_meter(app, None), item)
}

#[test]
fn login_stays_hidden_only_with_a_tray_and_manual_launch_restores_the_window() {
    use crate::gui::{Launch, window_state};
    use windows::Win32::UI::WindowsAndMessaging::{IsWindowVisible, IsZoomed, WS_CHILD};

    let parent = TestWindow::new();
    let (state, _) = prompt_test_state();
    for saved in [None, Some(false), Some(true)] {
        if let Some(maximized) = saved {
            let mut settings = state.app.settings.borrow_mut();
            settings.window_w = 640;
            settings.window_h = 400;
            settings.window_maximized = maximized;
        }
        for (launch, tray, visible) in [
            (Launch::SignIn, true, false),
            (Launch::SignIn, false, true),
            (Launch::Default, true, true),
            (Launch::Show, true, true),
        ] {
            unsafe {
                // Inspect the child's own visible bit under a permanently hidden parent.
                let hwnd = CreateWindowExW(
                    WINDOW_EX_STYLE(0), w!("STATIC"), w!("AskWall startup"),
                    WS_OVERLAPPEDWINDOW | WS_CHILD, 0, 0, 300, 200,
                    parent.0, HMENU::default(), None, None,
                );
                assert_ne!(hwnd.0, 0);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, &state as *const _ as isize);
                present_on_launch(hwnd, launch, tray);
                let shown = || GetWindowLongW(hwnd, GWL_STYLE) as u32 & WS_VISIBLE.0 != 0;
                assert_eq!(shown(), visible, "{launch:?}, tray={tray}, saved={saved:?}");
                if !visible {
                    window_state::show(hwnd);
                    assert!(shown());
                }
                assert_eq!(IsZoomed(hwnd).as_bool(), saved == Some(true));
                assert!(!IsWindowVisible(parent.0).as_bool());
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                DestroyWindow(hwnd).unwrap();
            }
        }
    }
}

#[test]
fn startup_file_checks_match_the_serial_policy_and_order() {
    let (_, item) = prompt_test_state();
    let mut apps = Vec::new();
    for name in ["Cargo.toml", "Cargo.lock", "LICENSE", "NOTICE", "build.rs", "package.py"] {
        let mut app = item.clone();
        app.path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
        app.is_enabled = name != "NOTICE";
        app.explicit_block = !app.is_enabled;
        app.hash = Some("0".repeat(64));
        apps.push(app);
    }
    let mut serial = apps.clone();
    let expected = review_apps(&mut serial, false);
    assert_eq!(expected.1, ["Cargo.toml", "Cargo.lock", "LICENSE", "build.rs", "package.py"]);
    startup::review_for_test(&mut apps);
    assert_eq!(apps, serial);
    assert!(apps[3].explicit_block);
}

#[test]
fn startup_allows_browsing_and_never_restores_an_expired_grant() {
    use windows::Win32::UI::Controls::{LVN_ITEMCHANGING, NMLISTVIEW, SB_GETTEXTW, TB_ISBUTTONENABLED};
    use windows::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
    use std::time::{Duration, Instant};

    let (state, mut item) = prompt_test_state();
    // The worker will produce a real baseline. Its late result must not
    // overwrite the expired entry, even if the file itself is unchanged.
    item.path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    item.is_enabled = true;
    item.timer = crate::decisions::now() + 60;
    state.app.profile.borrow_mut().apps[0] = item;
    let window = TestWindow::new();
    let hwnd = window.0;
    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, &state as *const _ as isize); }
    create_controls(hwnd, &state).unwrap();
    let bar = state.toolbar.get();
    let list = state.listviews[0].get();
    let checking = || {
        let mut text = [0u16; 256];
        let size = unsafe { SendMessageW(state.status.get(), SB_GETTEXTW, WPARAM(1),
            LPARAM(text.as_mut_ptr() as isize)) }.0 & 0xffff;
        String::from_utf16_lossy(&text[..size as usize]) == t!("status.startup_check")
    };
    startup::begin(hwnd, &state, false);
    on_tab_change(hwnd);
    assert!(checking());
    assert!(unsafe { IsWindowEnabled(bar) }.as_bool());
    assert!(unsafe { IsWindowEnabled(list) }.as_bool());
    assert!(unsafe { IsWindowEnabled(state.search.get()) }.as_bool());
    let enabled = |id: u16| unsafe { SendMessageW(bar, TB_ISBUTTONENABLED, WPARAM(id as usize), LPARAM(0)) }.0 != 0;
    assert!(startup::available(IDM_FIND));
    for id in [IDM_TRAY_START, IDM_TRAY_ENABLENOTIFICATIONS_CHK, IDM_REFRESH] {
        assert!(startup::available(id) && enabled(id));
    }
    for id in [IDM_ADD_FILE, IDM_OPENRULESEDITOR, IDM_SETTINGS] {
        assert!(!enabled(id));
    }
    for id in [IDM_SETTINGS, IDM_RELOAD_PROFILE, IDM_ALLOW, IDM_DELETE] {
        assert!(!startup::available(id));
    }
    let notify = |id: i32, new_state| {
        let mut change = NMLISTVIEW::default();
        change.hdr.code = LVN_ITEMCHANGING;
        change.hdr.hwndFrom = list;
        change.hdr.idFrom = id as usize;
        change.uOldState = 2 << 12;
        change.uNewState = new_state;
        unsafe { wnd_proc(hwnd, WM_NOTIFY, WPARAM(0), LPARAM(&change as *const _ as isize)) }.0
    };
    for id in [IDC_APPS_PROFILE, IDC_APPS_SERVICE, IDC_APPS_UWP] {
        assert_eq!(notify(id, 1 << 12), 0);
    }
    assert_eq!(notify(IDC_RULES_CUSTOM, 1 << 12), 1);
    assert_eq!(notify(IDC_RULES_CUSTOM, (2 << 12) | LVIS_FOCUSED.0), 0);
    state.protection.set(Some(false));
    assert!(startup::toggle_enable(hwnd, &state));
    assert_eq!(startup::status(&state), Some("status.startup_enable"));
    assert!(!toolbar::is_checked(bar, IDM_TRAY_START));
    assert!(startup::toggle_enable(hwnd, &state));
    assert!(!startup::enabling(&state));

    // Simulate the expiry timer without saving anything or opening WFP.
    assert_eq!(crate::decisions::revoke_timers(&mut state.app.profile.borrow_mut().apps, i64::MAX), 1);
    let deadline = Instant::now() + Duration::from_secs(5);
    while state.startup.borrow().is_some() {
        assert!(Instant::now() < deadline);
        unsafe { wnd_proc(hwnd, WM_TIMER, WPARAM(TIMER_EVENT_DRAIN), LPARAM(0)); }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!checking());
    assert!(unsafe { IsWindowEnabled(bar) }.as_bool());
    assert!(enabled(IDM_ADD_FILE) && enabled(IDM_SETTINGS));
    assert!(!state.app.profile.borrow().apps[0].is_enabled);
    assert!(state.app.profile.borrow().apps[0].hash.is_none());
    state.app.settings.borrow_mut().use_hashes = false;
    startup::begin(hwnd, &state, false);
    assert!(state.startup.borrow().is_none());
    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0); }
    drop(window);
    unsafe { let _ = DeleteObject(state.font.get()); }
}

#[test]
fn startup_switches_and_checkbox_changes_work_without_waiting_for_other_apps() {
    use std::time::{Duration, Instant};
    let (state, initial) = prompt_test_state();
    let root = std::env::temp_dir().join(format!("askwall-startup-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let profile = root.join("profile.xml");
    let settings = root.join("settings.txt");
    state.app.profile_path.replace(profile.clone());
    state.app.settings_path.replace(settings.clone());
    state.protection.set(Some(false));
    let permit = root.join("allowed.exe");
    let target = root.join("choice.exe");
    let missing = root.join("removed.exe");
    std::fs::write(&permit, b"existing application").unwrap();
    std::fs::write(&target, b"new application").unwrap();
    state.app.profile.borrow_mut().apps = vec![
        crate::profile::App { path: permit.clone(), is_enabled: true, ..initial.clone() },
        crate::profile::App { path: target.clone(), explicit_block: true, ..initial.clone() },
        crate::profile::App { path: missing.clone(), explicit_block: true, ..initial },
    ];
    let window = TestWindow::new();
    let hwnd = window.0;
    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, &state as *const _ as isize); }
    create_controls(hwnd, &state).unwrap();
    let finish = || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while state.startup.borrow().is_some() || state.background_review.borrow().is_some() {
            assert!(Instant::now() < deadline);
            startup::poll(hwnd, &state);
            startup::collect_background(&state);
            std::thread::sleep(Duration::from_millis(2));
        }
    };
    let toggle = |source: isize, enabled| {
        let list = state.listviews[0].get();
        let row = (0..3).find(|&i| listview_item_param(list, i) == Some(source)).unwrap();
        on_listview_checkbox_toggle(hwnd, IDC_APPS_PROFILE, row, enabled);
    };
    startup::begin(hwnd, &state, false);
    let notifications = state.app.settings.borrow().enable_notifications;
    on_command(hwnd, IDM_TRAY_ENABLENOTIFICATIONS_CHK as u32, 0);
    assert_eq!(toolbar::is_checked(state.toolbar.get(), IDM_TRAY_ENABLENOTIFICATIONS_CHK), !notifications);
    assert_eq!(super::super::settings::Settings::try_load(&settings).unwrap().enable_notifications, !notifications);
    toggle(1, true);
    assert_eq!(startup::status(&state), Some("status.startup_changes"));
    assert!(!state.app.profile.borrow().apps[1].is_enabled);
    assert!(startup::checked(&state, &state.app.profile.borrow().apps[1]));
    toggle(1, false);
    assert!(!startup::checked(&state, &state.app.profile.borrow().apps[1]));
    toggle(1, true);
    toggle(0, false);
    assert!(crate::profile::load_user(&profile).unwrap().apps[0].explicit_block);
    finish();
    let saved = crate::profile::load_user(&profile).unwrap();
    assert!(saved.apps[0].explicit_block && !saved.apps[0].is_enabled);
    assert!(saved.apps[1].is_enabled && !saved.apps[1].explicit_block);
    assert_eq!(saved.apps[1].hash, crate::hash::sha256_file(&target));

    // A failed new grant cannot undo an independent block.
    startup::begin(hwnd, &state, false);
    toggle(2, true);
    toggle(1, false);
    finish();
    let saved = crate::profile::load_user(&profile).unwrap();
    assert!(saved.apps.iter().all(|app| !app.is_enabled && app.explicit_block));
    std::fs::write(&permit, b"updated after the decision").unwrap();
    startup::begin(hwnd, &state, false);
    assert!(state.startup.borrow().is_none(), "blocked files must not lock the UI");
    assert!(state.background_review.borrow().is_some());
    crate::decisions::choose(&mut state.app.profile.borrow_mut().apps[0], true);
    finish();
    let profile = state.app.profile.borrow();
    assert!(profile.apps[0].is_enabled && profile.apps[0].hash.is_none());
    drop(profile);
    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0); }
    drop(window);
    unsafe { let _ = DeleteObject(state.font.get()); }
    std::fs::remove_dir_all(root).unwrap();
}

fn prompt_token(app: &crate::profile::App, id: u64) -> WPARAM {
    WPARAM(super::super::msg_slab::stash(
        super::super::connect_dialog::PromptEvent {
            path: app.path.clone(),
            id,
        },
    ))
}

fn reserve_test_prompt(state: &WndState, app: &crate::profile::App, id: u64) {
    state.pending_prompts.borrow_mut().insert(
        app.path.clone(),
        PendingPrompt {
            id,
            app: app.clone(),
            parent: HWND::default(),
            queued_at: None,
            displayed_hash: None,
            sound: false,
            remote: String::new(),
        },
    );
}

#[test]
fn main_window_title_shows_only_the_app_name_after_a_policy_retry() {
    let (state, _) = prompt_test_state();
    let window = TestWindow::new();
    state.status.set(create_status_bar(window.0).unwrap());
    mark_policy_pending(window.0, &state, true);
    assert!(search_edit_text(window.0).starts_with("AskWall · "));
    mark_policy_pending(window.0, &state, false);
    assert_eq!(search_edit_text(window.0), "AskWall");
}

#[test]
fn failed_write_reverts_app_edits_and_preserves_the_pending_prompt() {
    let (state, app) = prompt_test_state();
    // An existing directory cannot be read or replaced as a profile file.
    state.app.profile_path.replace(std::env::temp_dir());
    reserve_test_prompt(&state, &app, 7);
    for (allow, timer) in [(false, 0), (true, 0), (true, 99)] {
        let previous = state.app.profile.borrow().apps.clone();
        {
            let mut profile = state.app.profile.borrow_mut();
            crate::decisions::choose(&mut profile.apps[0], allow);
            profile.apps[0].timer = timer;
        }
        assert!(!save_app_choices(&state, previous));
        assert_eq!(state.app.profile.borrow().apps, std::slice::from_ref(&app));
        assert!(state.pending_prompts.borrow().contains_key(&app.path));
    }
}

#[test]
fn shared_service_host_does_not_widen_a_selection() {
    use super::super::{apps_context_menu, services_enum::ServiceEntry};
    let (state, sample) = prompt_test_state();
    let window = TestWindow::new();
    let lv = window.listview(IDC_APPS_SERVICE);
    state.listviews[1].set(lv);
    for name in ["ServiceA", "ServiceB"] {
        state.services.borrow_mut().push(ServiceEntry {
            service_name: name.to_owned(),
            display_name: name.to_owned(),
            image_path: sample.path.clone(),
        });
    }
    populate_services_tab(&state);
    let target = apps_context_menu::target_from_source(
        IDC_APPS_SERVICE, 0, 0, &state.app.profile.borrow(), &state.services.borrow(), &[],
    ).unwrap();
    select_only_row(lv, 0);
    let selected = collect_selection_paths(&state, IDC_APPS_SERVICE, &target);
    assert_eq!(selected, vec![std::path::PathBuf::from("ServiceA")]);
    let item = LVITEMW {
        stateMask: LVIS_SELECTED,
        state: LVIS_SELECTED,
        ..Default::default()
    };
    unsafe { SendMessageW(lv, LVM_SETITEMSTATE, WPARAM(1), LPARAM(&item as *const _ as isize)); }
    let selected = collect_selection_paths(&state, IDC_APPS_SERVICE, &target);
    assert_eq!(selected.len(), 2);
    assert!(selected.contains(&std::path::PathBuf::from("ServiceB")));
    assert!(!selected.contains(&sample.path));
}

#[test]
fn proxy_change_detection_requires_a_committed_active_policy() {
    let (state, _) = prompt_test_state();
    let a = "127.0.0.1:30100".parse::<std::net::SocketAddr>().unwrap();
    let b = "[::1]:30101".parse::<std::net::SocketAddr>().unwrap();
    let no_query = || panic!("inactive, unowned or pending policy");
    state.protection.set(Some(true));
    assert!(!proxy_settings_changed(&state, no_query).unwrap());
    *state.local_proxies.borrow_mut() = Some([a, b].into());
    assert!(!proxy_settings_changed(&state, || Ok([b, a].into())).unwrap());
    assert!(proxy_settings_changed(&state, || Err(std::io::Error::other("read failed"))).is_err());
    assert!(proxy_settings_changed(&state, || Ok([b].into())).unwrap());
    assert!(proxy_settings_changed(&state, || Ok(Default::default())).unwrap());
    assert_eq!(*state.local_proxies.borrow(), Some([a, b].into()));
    state.policy_pending.set(true);
    assert!(!proxy_settings_changed(&state, no_query).unwrap());
    state.policy_pending.set(false);
    for inactive in [None, Some(false)] {
        state.protection.set(inactive);
        assert!(!proxy_settings_changed(&state, no_query).unwrap());
    }
}

#[test]
fn local_proxy_uses_the_client_identity_and_first_prompt_only() {
    use crate::wfp::events::{NetDirection, NetEvent};
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
    let (state, client) = prompt_test_state();
    let endpoint = "[::1]:46813".parse::<std::net::SocketAddr>().unwrap();
    *state.local_proxies.borrow_mut() = Some([endpoint].into());
    let mut device = [0u16; 1024];
    assert!(unsafe { QueryDosDeviceW(windows::core::w!("C:"), Some(&mut device)) } > 0);
    let volume = String::from_utf16(&device[..device.iter().position(|&c| c == 0).unwrap()]).unwrap();
    let mut event = log_test_event(77);
    let NetEvent::Drop(ref mut d) = event else { unreachable!() };
    d.app_path = Some(format!(r"{volume}\amwall-prompt-test.exe"));
    d.remote_addr = Some(endpoint.ip());
    d.remote_port = Some(endpoint.port());
    d.direction = Some(NetDirection::Outbound);
    let direct = format!("-> {endpoint}");
    assert_eq!(format_remote(d, None), direct);
    d.protocol = Some(17);
    assert_eq!(format_remote(d, state.local_proxies.borrow().as_ref()), direct);
    d.protocol = Some(6);
    d.direction = Some(NetDirection::Inbound);
    assert_eq!(format_remote(d, state.local_proxies.borrow().as_ref()), direct);
    d.direction = Some(NetDirection::Outbound);
    let run = || auto_catalog_drops(HWND::default(), &state, &[event.clone(), event.clone()]);
    let prompt = run();
    assert_eq!(prompt.len(), 1);
    assert_eq!(prompt[0].0, client.path);
    assert!(prompt[0].1.ends_with(" · [::1]:46813"));
    state.app.profile.borrow_mut().apps[0].prompt_shown = true;
    assert!(run().is_empty());
    for allowed in [true, false] {
        crate::decisions::choose(&mut state.app.profile.borrow_mut().apps[0], allowed);
        assert!(run().is_empty());
    }
    assert_eq!(state.app.profile.borrow().apps.len(), 1);
}

#[test]
fn notification_exclusions_do_not_hide_apps_or_discard_a_later_eligible_drop() {
    use crate::wfp::events::NetEvent;
    let (state, _) = prompt_test_state();
    state.app.profile.borrow_mut().apps.clear();
    {
        let mut categories = state.categorized_filter_ids.borrow_mut();
        categories.blocklist.push(1);
        categories.user_rules.push(2);
        categories.stealth.push(3);
    }
    let mut dev = [0u16; 1024];
    assert!(unsafe {
        windows::Win32::Storage::FileSystem::QueryDosDeviceW(windows::core::w!("C:"), Some(&mut dev))
    } > 0);
    let root = String::from_utf16(&dev[..dev.iter().position(|&v| v == 0).unwrap()]).unwrap();
    let drop = |id, name: &str| {
        let mut event = log_test_event(id);
        let NetEvent::Drop(ref mut details) = event else { unreachable!() };
        details.app_path = Some(format!(r"{root}\AskWallTest\{name}.exe"));
        details.remote_addr = Some("192.0.2.1".parse().unwrap());
        details.remote_port = Some(id as u16);
        event
    };
    let run = |events: &[NetEvent]| auto_catalog_drops(HWND::default(), &state, events);
    assert!(run(&[drop(1, "a"), drop(2, "a")]).is_empty());
    assert_eq!(state.app.profile.borrow().apps.len(), 1);
    assert!(!state.app.profile.borrow().apps[0].prompt_shown);
    assert_eq!(run(&[drop(2, "a"), drop(4, "a")])[0].1, "-> 192.0.2.1:4");
    let new = run(&[drop(1, "b"), drop(4, "b"), drop(5, "b")]);
    assert_eq!(new.len(), 1);
    assert_eq!(new[0].1, "-> 192.0.2.1:4");
    // The stealth exclusion only affects file logging.
    assert_eq!(run(&[drop(3, "c")]).len(), 1);
    state.app.settings.borrow_mut().exclude_custom = false;
    assert_eq!(run(&[drop(2, "a")]).len(), 1);
    assert_eq!(state.app.profile.borrow().apps.len(), 3);
}

fn auto_catalog_drops(
    hwnd: HWND, state: &WndState, events: &[crate::wfp::events::NetEvent],
) -> Vec<(std::path::PathBuf, String)> {
    catalog_drops(hwnd, state, events).0
}

fn finish_upgrade(state: &WndState) -> Vec<(std::path::PathBuf, String)> {
    let limit = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut prompts = Vec::new();
    while !state.pending_upgrades.borrow().is_empty() {
        assert!(std::time::Instant::now() < limit, "upgrade worker did not finish");
        prompts.extend(auto_catalog_drops(HWND::default(), state, &[]));
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    prompts
}

fn upgrade_event(new: &std::path::Path, port: u16) -> crate::wfp::events::NetEvent {
    use crate::wfp::events::NetEvent;
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
    let path = new.to_str().unwrap();
    let drive = wide(&path[..2]);
    let mut dev = [0u16; 1024];
    assert!(unsafe { QueryDosDeviceW(PCWSTR(drive.as_ptr()), Some(&mut dev)) } > 0);
    let volume = String::from_utf16(&dev[..dev.iter().position(|&v| v == 0).unwrap()]).unwrap();
    let mut event = log_test_event(4);
    let NetEvent::Drop(ref mut details) = event else { unreachable!() };
    details.app_path = Some(format!("{volume}{}", &path[2..]));
    details.remote_addr = Some("192.0.2.1".parse().unwrap());
    details.remote_port = Some(port);
    event
}

#[test]
#[ignore = "Requires a signed local EXE in a version directory supplied in ASKWALL_SAMPLE_EXE"]
fn discover_verified_upgrade_reuses_one_row_and_preserves_decisions() {
    let new = std::path::PathBuf::from(std::env::var_os("ASKWALL_SAMPLE_EXE").unwrap());
    let build = new.parent().unwrap();
    let directory = build.file_name().unwrap().to_str().unwrap();
    let previous_build = if directory.starts_with("app-") { "app-1.0.0" }
        else if directory.contains('-') { "1.0.0.0-0" }
        else { "1.0.0" };
    let old = build.parent().unwrap().join(previous_build).join(new.file_name().unwrap());
    assert!(crate::package_identity::definitely_missing(&old));
    let hash = crate::hash::sha256_file(&new).unwrap();
    let current = crate::gui::trusted_update::inspect(&new, &hash).unwrap();
    let event = upgrade_event(&new, 443);
    let (state, mut previous) = prompt_test_state();
    state.protection.set(Some(false));
    {
        let mut test_profile = state.app.profile.borrow_mut();
        test_profile.apps[0] = crate::profile::App {
            path: new.clone(), is_enabled: true, hash: Some(hash.clone()), ..previous.clone()
        };
        assert_eq!(review_baselines(&mut test_profile, false), (false, Vec::new()));
        assert!(test_profile.apps[0].update_identity.is_none());
        assert_eq!(review_baselines(&mut test_profile, true), (true, Vec::new()));
        assert_eq!(test_profile.apps[0].update_identity.as_ref(), Some(&current));
        assert_eq!(review_baselines(&mut test_profile, true), (false, Vec::new()));
    }
    let folder = std::env::temp_dir().join(format!("AskWall-upgrade-{}", std::process::id()));
    std::fs::create_dir(&folder).unwrap();
    let profile = folder.join("profile.xml");
    state.app.profile_path.replace(profile.clone());
    // Only the previous profile and inbound event are synthetic. The new
    // file is read with the same local WinTrust checks used by the GUI.
    previous.path = old;
    previous.comment = Some("original decision".into());
    previous.hash = Some("a".repeat(64));
    let mut former = current.clone();
    former.version -= 1;
    previous.update_identity = Some(former);
    for allow in [true, false] {
        previous.is_enabled = allow;
        previous.explicit_block = !allow;
        previous.timer = if allow { crate::decisions::now() + 3600 } else { 0 };
        state.app.profile.borrow_mut().apps[0] = previous.clone();
        let prompts = auto_catalog_drops(HWND::default(), &state, std::slice::from_ref(&event));
        assert!(prompts.is_empty());
        assert!(finish_upgrade(&state).is_empty());
        let expected = crate::profile::App {
            path: new.clone(), hash: Some(hash.clone()), update_identity: Some(current.clone()),
            ..previous.clone()
        };
        assert_eq!(crate::profile::load_user(&profile).unwrap().apps, [expected]);
        assert!(auto_catalog_drops(HWND::default(), &state, std::slice::from_ref(&event)).is_empty());
        assert_eq!(state.app.profile.borrow().apps.len(), 1);
    }
    std::fs::remove_file(crate::storage::backup_path(&profile)).unwrap();
    std::fs::remove_file(profile).unwrap();
    std::fs::remove_dir(folder).unwrap();
}

#[test]
#[ignore = "Requires a signed local EXE supplied in ASKWALL_SAMPLE_EXE"]
fn verified_upgrade_handles_coexistence_and_late_results() {
    use std::{fs, time::Instant};
    let sample = std::path::PathBuf::from(std::env::var_os("ASKWALL_SAMPLE_EXE").unwrap());
    let folder = std::env::current_exe().unwrap().parent().unwrap()
        .join(format!("AskWallUpgrade-{}", std::process::id()));
    fs::create_dir(&folder).unwrap();
    let old = folder.join("app-1.0").join("client.exe");
    let new = folder.join("app-2.0").join("client.exe");
    let other = folder.join("app-3.0").join("client.exe");
    fs::create_dir(old.parent().unwrap()).unwrap();
    fs::create_dir(new.parent().unwrap()).unwrap();
    fs::copy(&sample, &new).unwrap();
    let hash = crate::hash::sha256_file(&new).unwrap();
    let mut identity = super::super::trusted_update::inspect(&new, &hash).unwrap();
    identity.version -= 1;
    let (state, mut previous) = prompt_test_state();
    state.protection.set(Some(false));
    state.app.settings.borrow_mut().notification_fullscreen_silent = false;
    state.app.profile_path.replace(folder.join("profile.xml"));
    previous.path = old.clone();
    previous.is_enabled = true;
    previous.timer = crate::decisions::now() + 3600;
    previous.hash = Some("a".repeat(64));
    previous.update_identity = Some(identity);
    let run = |path: &std::path::Path, port| {
        auto_catalog_drops(HWND::default(), &state, &[upgrade_event(path, port)])
    };
    let start = || {
        state.app.profile.borrow_mut().apps = vec![previous.clone()];
        assert!(run(&new, 443).is_empty());
        assert_eq!(state.pending_upgrades.borrow().len(), 1);
        assert_eq!(state.app.profile.borrow().apps, [previous.clone()]);
    };

    // A duplicate does not extend the grace period. Other programs are
    // handled immediately. The empty timer batch can finish the replacement.
    fs::write(&old, b"previous").unwrap();
    start();
    let deadline = state.pending_upgrades.borrow()[0].deadline;
    assert_eq!(queue_upgrade(&state, &state.app.profile.borrow(), &new, None), Some(old.clone()));
    assert_eq!(state.pending_upgrades.borrow().len(), 1);
    assert!(run(&new, 80).is_empty());
    assert_eq!(state.pending_upgrades.borrow()[0].deadline, deadline);
    assert_eq!(run(&new.with_file_name("helper.exe"), 80).len(), 1);
    fs::remove_file(&old).unwrap();
    assert!(finish_upgrade(&state).is_empty());
    let saved = crate::profile::load_user(&state.app.profile_path.borrow()).unwrap();
    assert_eq!(saved.apps.len(), 2);
    assert_eq!(saved.apps[0].path, new);
    assert_eq!(saved.apps[0].timer, previous.timer);
    assert!(saved.apps[0].is_enabled && !saved.apps[1].is_enabled);

    // If both versions stay installed, prompt once for the first eligible
    // destination. A new arrival in another batch must also prevent migration.
    fs::write(&old, b"previous").unwrap();
    start();
    assert!(run(&new, 80).is_empty());
    state.pending_upgrades.borrow_mut()[0].deadline = Instant::now();
    assert_eq!(finish_upgrade(&state), [(new.clone(), "-> 192.0.2.1:443".into())]);
    assert_eq!(state.app.profile.borrow().apps[0], previous);
    start();
    assert_eq!(run(&other, 80).len(), 2);
    assert!(state.pending_upgrades.borrow().is_empty());
    assert!(state.app.profile.borrow().apps[1..].iter().all(|a| !a.is_enabled));
    start();
    silence_upgrades(&state);
    state.pending_upgrades.borrow_mut()[0].deadline = Instant::now();
    assert!(finish_upgrade(&state).is_empty());
    assert_eq!(state.app.profile.borrow().apps.len(), 2);
    fs::remove_file(&old).unwrap();

    // The file may already be verified. Nothing from the old snapshot may
    // override an edit, expiry, profile reload or a failed profile write.
    start();
    crate::decisions::choose(&mut state.app.profile.borrow_mut().apps[0], false);
    assert_eq!(finish_upgrade(&state).len(), 1);
    assert!(state.app.profile.borrow().apps[0].explicit_block);
    assert!(!state.app.profile.borrow().apps[1].is_enabled);
    start();
    state.app.profile.borrow_mut().apps[0].timer = crate::decisions::now() - 1;
    assert_eq!(finish_upgrade(&state).len(), 1);
    assert!(!state.app.profile.borrow().apps[1].is_enabled);
    start();
    cancel_all_prompts(&state);
    assert!(finish_upgrade(&state).is_empty());
    assert_eq!(state.app.profile.borrow().apps, [previous.clone()]);

    // Failed filter updates must leave expiry targeting the previous path,
    // including after loading the saved profile again.
    let replacement = || super::super::trusted_update::replacement(&previous, &new, true).unwrap();
    state.policy_pending.set(true);
    let pending = crate::profile::App { path: sample.clone(), ..previous.clone() };
    state.app.profile.borrow_mut().apps.push(pending);
    state.unverified.borrow_mut().insert(sample.clone());
    assert!(!commit_upgrades(&state, vec![(0, replacement())], || panic!("premature rebuild")));
    state.app.profile.borrow_mut().apps.pop();
    state.unverified.borrow_mut().clear();
    // A restored temporary permission may have been unreadable solely
    // because its old version vanished while AskWall was closed.
    state.unverified.borrow_mut().insert(old.clone());
    let called = std::cell::Cell::new(false);
    assert!(!commit_upgrades(&state, vec![(0, replacement())], || {
        called.set(true);
        assert_eq!(state.app.profile.borrow().apps[0].path, new);
        assert!(fs::OpenOptions::new().write(true).open(&new).is_err());
        false
    }));
    assert!(called.get());
    state.policy_pending.set(false);
    state.unverified.borrow_mut().clear();
    assert_eq!(state.app.profile.borrow().apps, [previous.clone()]);
    let mut saved = crate::profile::load_user(&state.app.profile_path.borrow()).unwrap();
    assert_eq!(saved.apps, [previous.clone()]);
    let expired = take_expired(&mut saved.apps, previous.timer);
    assert!(expired[0].explicit_block && expired[0].path == old);
    start();
    state.app.profile_path.replace(folder.join("not-a-directory").join("profile.xml"));
    fs::write(folder.join("not-a-directory"), b"x").unwrap();
    assert!(finish_upgrade(&state).is_empty());
    assert_eq!(state.app.profile.borrow().apps, [previous]);
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn first_prompt_receipt_survives_dismissal_bursts_and_restart() {
    use crate::wfp::events::NetEvent;
    let (state, _) = prompt_test_state();
    state.app.profile.borrow_mut().apps.clear();
    let mut dev = [0u16; 1024];
    let n = unsafe {
        windows::Win32::Storage::FileSystem::QueryDosDeviceW(
            windows::core::w!("C:"), Some(&mut dev),
        )
    };
    assert!(n > 0);
    let root = String::from_utf16(&dev[..dev.iter().position(|&v| v == 0).unwrap()]).unwrap();
    let burst = |directory: &str| {
        let mut event = log_test_event(1);
        let NetEvent::Drop(ref mut details) = event else { unreachable!() };
        details.app_path = Some(format!(r"{root}\AskWallTest\{directory}\app.exe"));
        vec![event; 1000]
    };
    let first = burst("One");
    assert_eq!(auto_catalog_drops(HWND::default(), &state, &first).len(), 1);
    // Discovering an app in quiet mode must not count as showing a prompt.
    assert!(!state.app.profile.borrow().apps[0].prompt_shown);
    let dir = std::env::temp_dir().join(format!("AskWall-choices-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("profile.xml");
    state.app.profile_path.replace(file.clone());
    let window = TestWindow::new();
    unsafe { SetWindowLongPtrW(window.0, GWLP_USERDATA, &state as *const _ as isize) };
    let app = state.app.profile.borrow().apps[0].clone();
    let receipt = |id| {
        use super::super::connect_dialog::{PromptEvent, PromptShown};
        WPARAM(super::super::msg_slab::stash(PromptShown(PromptEvent { path: app.path.clone(), id })))
    };
    reserve_test_prompt(&state, &app, 1);
    assert!(auto_catalog_drops(window.0, &state, &first).is_empty());
    // Creation failed. No receipt, so the next eligible attempt can still ask.
    on_connect_prompt_closed(window.0, prompt_token(&app, 1));
    assert_eq!(auto_catalog_drops(window.0, &state, &first).len(), 1);
    reserve_test_prompt(&state, &app, 2);
    on_connect_prompt_shown(window.0, &state, receipt(1));
    assert!(!state.app.profile.borrow().apps[0].prompt_shown);
    on_connect_prompt_shown(window.0, &state, receipt(2));
    assert!(state.pending_prompts.borrow().contains_key(&app.path));
    on_connect_prompt_closed(window.0, prompt_token(&app, 2));
    assert!(state.pending_prompts.borrow().is_empty());
    unsafe { SetWindowLongPtrW(window.0, GWLP_USERDATA, 0) };
    state.app.profile.replace(crate::profile::load_user(&file).unwrap());
    {
        use super::super::listview_groups::{app_group_id, GROUP_APP_BLOCKED};
        let profile = state.app.profile.borrow();
        let pending = &profile.apps[0];
        assert!(pending.prompt_shown);
        assert!(!pending.is_silent && !pending.explicit_block && !pending.is_enabled);
        assert_eq!(app_group_id(pending), GROUP_APP_BLOCKED);
    }
    for _ in 0..40 {
        assert!(auto_catalog_drops(window.0, &state, &first).is_empty());
    }
    for allow in [false, true, false] {
        crate::decisions::choose(&mut state.app.profile.borrow_mut().apps[0], allow);
        crate::profile::save_user(&file, &state.app.profile.borrow()).unwrap();
        let restored = crate::profile::load_user(&file).unwrap();
        state.app.profile.replace(restored);
        for _ in 0..40 {
            assert!(auto_catalog_drops(HWND::default(), &state, &first).is_empty());
        }
        assert_eq!(state.app.profile.borrow().apps.len(), 1);
    }
    assert_eq!(auto_catalog_drops(HWND::default(), &state, &burst("Two")).len(), 1);
    assert_eq!(state.app.profile.borrow().apps.len(), 2);
    // Fictional paths have no file IDs. A different spelling alone must
    // never inherit another executable's display state or permission.
    assert_eq!(auto_catalog_drops(window.0, &state, &burst("ONE")).len(), 1);
    std::fs::remove_file(crate::storage::backup_path(&file)).unwrap();
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn device_names_and_offline_apps_keep_their_identity() {
    assert_eq!(map_device_root(r"\Device\Volume10\x.exe", r"\Device\Volume1", "C:"), None);
    assert_eq!(map_device_root(r"\DEVICE\Volume1\x.exe", r"\Device\Volume1", "C:").as_deref(),
        Some(r"C:\x.exe"));
    for (enabled, remembered, referenced) in [(true, false, false), (false, true, false), (false, false, true)] {
        assert!(!is_app_unused(false, crate::profile::AppKind::File, enabled, remembered, false, referenced));
    }
}

#[test]
fn notification_allow_commits_permission_before_changing_profile_or_caches() {
    let (state, app) = prompt_test_state();
    state.app.settings.borrow_mut().use_hashes = false;
    state.protection.set(Some(true));
    state.amwall_filter_ids.borrow_mut().insert(10);
    state.categorized_filter_ids.borrow_mut().per_app.push(10);
    let failed = allow_prompt_app(&state, &app.path, |candidate| {
        assert!(candidate.is_enabled);
        assert!(!state.app.profile.borrow().apps[0].is_enabled);
        Err(crate::wfp::WfpError::FilterAdd(5).into())
    });
    assert!(failed.is_err());
    assert!(!state.app.profile.borrow().apps[0].is_enabled);
    assert_eq!(state.amwall_filter_ids.borrow().len(), 1);
    assert_eq!(state.categorized_filter_ids.borrow().per_app, vec![10]);
    assert!(state.filters_active());

    assert!(
        allow_prompt_app(&state, &app.path, |_| {
            assert!(!state.app.profile.borrow().apps[0].is_enabled);
            Ok(vec![20, 21, 22, 23])
        })
        .unwrap()
    );
    assert!(state.app.profile.borrow().apps[0].is_enabled);
    assert_eq!(state.amwall_filter_ids.borrow().len(), 5);
    assert_eq!(
        state.categorized_filter_ids.borrow().per_app,
        vec![10, 20, 21, 22, 23]
    );
    assert!(!allow_prompt_app(&state, &app.path, |_| panic!("duplicate permit")).unwrap());
}

#[test]
fn notification_allow_with_filters_off_only_records_the_explicit_choice() {
    let (state, app) = prompt_test_state();
    state.protection.set(Some(false));
    state.app.settings.borrow_mut().use_hashes = false;
    assert!(allow_prompt_app(&state, &app.path, |_| panic!("filters are off")).unwrap());
    assert!(state.app.profile.borrow().apps[0].is_enabled);
    assert!(state.amwall_filter_ids.borrow().is_empty());
}

#[test]
fn protection_readback_distinguishes_unknown_off_and_installed_without_changing_choices() {
    use super::super::listview_groups::{APP_HEADERS, GROUP_APP_ALLOWED, GROUP_APP_BLOCKED_SILENT};
    let (state, _) = prompt_test_state();
    let window = TestWindow::new();
    state.status.set(create_status_bar(window.0).unwrap());
    state.listviews[0].set(window.listview(IDC_APPS_PROFILE));
    let before = state.app.profile.borrow().clone();
    let probe = |result| publish_filter_probe(window.0, &state, result);
    probe(Err(crate::wfp::WfpError::FilterEnum(5)));
    assert_eq!(state.protection.get(), None);
    assert_eq!(super::super::protection_status_key(None), "status.filters_unknown");
    assert!(!reinstall_filters_if_active(window.0, &state));
    assert!(state.policy_pending.get());
    probe(Ok(vec![]));
    assert_eq!(state.protection.get(), Some(false));
    assert!(!state.policy_pending.get());
    assert!(reinstall_filters_if_active(window.0, &state));
    probe(Ok(vec![41, 42]));
    assert!(state.filters_active());
    assert_eq!(state.amwall_filter_ids.borrow().len(), 2);
    probe(Ok(vec![]));
    assert_eq!(state.protection.get(), Some(false));
    assert!(state.amwall_filter_ids.borrow().is_empty());
    assert_eq!(*state.app.profile.borrow(), before);
    for (id, key) in APP_HEADERS {
        assert_eq!(app_group_key(id, key, true), key);
        match id {
            GROUP_APP_ALLOWED => assert_eq!(app_group_key(id, key, false), "group.saved_allow"),
            GROUP_APP_BLOCKED_SILENT => assert_eq!(app_group_key(id, key, false), "group.saved_block"),
            _ => {}
        }
    }
}

#[test]
fn failed_protection_save_reports_failure_and_keeps_off_intent_for_retry() {
    let (state, _) = prompt_test_state();
    let dir = std::env::temp_dir().join(format!("askwall-intent-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("settings.txt");
    state.app.settings.borrow_mut().filters_active_persisted = true;
    state.app.settings_path.replace(dir.clone());
    assert!(save_protection_intent(&state, false).is_err());
    assert!(!state.app.settings.borrow().filters_active_persisted);
    state.app.settings_path.replace(path.clone());
    save_protection_intent(&state, false).unwrap();
    assert!(!super::super::settings::Settings::try_load(&path).unwrap().filters_active_persisted);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn profile_save_skips_hashing_and_periodic_baselines_are_persisted() {
    let (state, _) = prompt_test_state();
    let root = std::env::temp_dir().join(format!(
        "amwall-hash-save-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&root).unwrap();
    let executable = root.join("app.exe");
    let profile_path = root.join("profile.xml");
    std::fs::write(&executable, b"baseline test").unwrap();
    state.app.profile.borrow_mut().apps[0].path = executable.clone();
    *state.app.profile_path.borrow_mut() = profile_path.clone();
    assert!(state.app.settings.borrow().use_hashes);

    save_profile_to_disk(&state);
    assert!(
        state.app.profile.borrow().apps[0].hash.is_none(),
        "catalog saves must not read executables"
    );
    check_hash_drift(HWND::default(), &state, false);
    let baseline = crate::hash::sha256_file(&executable).unwrap();
    assert_eq!(
        state.app.profile.borrow().apps[0].hash.as_ref(),
        Some(&baseline)
    );
    assert!(
        std::fs::read_to_string(&profile_path)
            .unwrap()
            .contains(&baseline)
    );
    assert!(!state.app.profile.borrow().apps[0].is_enabled);
    // A queued click must not authorize a replacement that appeared while
    // the original prompt was visible, even for a single unsigned image.
    let app = state.app.profile.borrow().apps[0].clone();
    reserve_test_prompt(&state, &app, 20);
    state.pending_prompts.borrow_mut().get_mut(&app.path).unwrap().displayed_hash =
        Some(baseline);
    state.app.profile.borrow_mut().apps[0].prompt_shown = true;
    std::fs::write(&executable, b"replaced").unwrap();
    assert!(take_current_prompt(&state, prompt_token(&app, 20)).is_none());
    let loaded = crate::profile::load_user(&profile_path).unwrap();
    assert!(loaded.apps[0].review_change && should_show_connect_prompt(&loaded.apps[0], false));
    let mut imported = loaded;
    imported.apps[0].is_enabled = true;
    imported.apps[0].review_change = false;
    let (changed, revoked) = review_baselines(&mut imported, true);
    assert!(changed && !imported.apps[0].is_enabled && imported.apps[0].review_change);
    assert_eq!(revoked, ["app.exe"]);
    std::fs::remove_file(executable).unwrap();
    std::fs::remove_file(crate::storage::backup_path(&profile_path)).unwrap();
    std::fs::remove_file(profile_path).unwrap();
    std::fs::remove_dir(root).unwrap();
}

#[test]
fn first_alerts_coalesce_by_arrival_and_ignore_duplicate_reservations() {
    use std::time::{Duration, Instant};
    let (state, a) = prompt_test_state();
    let mut b = a.clone();
    b.path = r"C:\second.exe".into();
    state.app.profile.borrow_mut().apps.push(b.clone());
    let batch = [(a.path.clone(), "one".to_owned()), (b.path.clone(), "two".to_owned())];
    process_connect_prompts(HWND::default(), &state, &batch);
    process_connect_prompts(HWND::default(), &state, &batch);
    assert_eq!(state.pending_prompts.borrow().len(), 2);
    let start = Instant::now() - Duration::from_secs(2);
    let later = start + Duration::from_secs(1);
    let set_arrival = |path: &std::path::Path, at| {
        state.pending_prompts.borrow_mut().get_mut(path).unwrap().queued_at = at;
    };
    set_arrival(&a.path, Some(start));
    set_arrival(&b.path, Some(later));
    assert_eq!(first_alerts::requests(&state).len(), 1);
    set_arrival(&b.path, Some(start + Duration::from_millis(50)));
    assert_eq!(first_alerts::requests(&state).len(), 2);
    set_arrival(&a.path, None);
    set_arrival(&b.path, None);
    assert!(!first_alerts::due(&state));
}

#[test]
fn only_unseen_undecided_apps_are_eligible_for_a_prompt() {
    let (_, mut app) = prompt_test_state();
    assert!(should_show_connect_prompt(&app, false));
    assert!(!should_show_connect_prompt(&app, true));
    app.is_silent = true;
    assert!(!should_show_connect_prompt(&app, false));
    app.is_silent = false;
    app.prompt_shown = true;
    assert!(!should_show_connect_prompt(&app, false));
    for allow in [true, false] {
        crate::decisions::choose(&mut app, allow);
        assert!(!should_show_connect_prompt(&app, false));
    }
}

#[test]
fn prompt_generations_reject_old_clicks_and_old_close_notifications() {
    let window = TestWindow::new();
    let (state, app) = prompt_test_state();
    reserve_test_prompt(&state, &app, 2);
    assert!(take_current_prompt(&state, prompt_token(&app, 1)).is_none());
    assert_eq!(state.pending_prompts.borrow().get(&app.path).unwrap().id, 2);
    unsafe {
        SetWindowLongPtrW(window.0, GWLP_USERDATA, &state as *const _ as isize);
    }
    on_connect_prompt_closed(window.0, prompt_token(&app, 1));
    assert!(state.pending_prompts.borrow().contains_key(&app.path));
    assert_eq!(
        take_current_prompt(&state, prompt_token(&app, 2)).map(|(path, _)| path),
        Some(app.path.clone())
    );
    assert!(
        take_current_prompt(&state, prompt_token(&app, 2)).is_none(),
        "each prompt choice is consumed once"
    );
    unsafe {
        SetWindowLongPtrW(window.0, GWLP_USERDATA, 0);
    }
}

#[test]
fn prompt_choices_cannot_override_edits_undo_or_profile_replacement() {
    let (state, app) = prompt_test_state();
    for (id, block) in [(10, true), (11, false)] {
        reserve_test_prompt(&state, &app, id);
        {
            let mut profile = state.app.profile.borrow_mut();
            if block {
                profile.apps[0].is_silent = true;
            } else {
                profile.apps[0].is_enabled = true;
            }
        }
        cancel_changed_prompts(&state);
        state.app.profile.borrow_mut().apps[0] = app.clone();
        assert!(
            take_current_prompt(&state, prompt_token(&app, id)).is_none(),
            "undoing a newer decision must not revive the older prompt"
        );
    }
    reserve_test_prompt(&state, &app, 12);
    state.app.profile.borrow_mut().apps[0].hash = Some("initial baseline".into());
    assert!(
        take_current_prompt(&state, prompt_token(&app, 12)).is_some(),
        "computing a first hash baseline does not change the user's decision"
    );
    state.app.profile.borrow_mut().apps[0] = app.clone();
    reserve_test_prompt(&state, &app, 13);
    cancel_all_prompts(&state);
    state.app.profile.borrow_mut().apps[0] = app.clone();
    assert!(take_current_prompt(&state, prompt_token(&app, 13)).is_none());
    assert!(state.pending_prompts.borrow().is_empty());
}

#[test]
fn event_bursts_yield_without_losing_the_remaining_events() {
    let (tx, rx) = std::sync::mpsc::channel();
    for _ in 0..EVENT_DRAIN_BATCH * 2 + 1 {
        tx.send(crate::wfp::events::NetEvent::Other(0)).unwrap();
    }
    assert_eq!(receive_event_batch(&rx).len(), EVENT_DRAIN_BATCH);
    assert_eq!(receive_event_batch(&rx).len(), EVENT_DRAIN_BATCH);
    assert_eq!(receive_event_batch(&rx).len(), 1);
    assert!(receive_event_batch(&rx).is_empty());
}
impl TestWindow {
    pub(super) fn new() -> Self {
        unsafe {
            InitCommonControlsEx(&INITCOMMONCONTROLSEX {
                dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_TAB_CLASSES,
            })
            .unwrap();
            let parent = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("amwall UI regression"),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                800,
                400,
                HWND::default(),
                HMENU::default(),
                GetModuleHandleW(PCWSTR::null()).unwrap(),
                None,
            );
            assert_ne!(parent.0, 0);
            Self(parent)
        }
    }

    fn listview(&self, id: i32) -> HWND {
        let lv = create_tab_listview(self.0, id).unwrap();
        unsafe {
            MoveWindow(lv, 0, 0, 500, 260, false).unwrap();
        }
        configure_listview(lv, id, 96).unwrap();
        lv
    }
}
impl Drop for TestWindow {
    fn drop(&mut self) {
        unsafe {
            let _ = DestroyWindow(self.0);
        }
    }
}

fn rows(lv: HWND, ids: impl IntoIterator<Item = usize>) {
    for (row, id) in ids.into_iter().enumerate() {
        let mut text = wide(&format!("process-{id}"));
        let item = LVITEMW {
            mask: LVIF_TEXT | LVIF_PARAM,
            iItem: row as i32,
            pszText: PWSTR(text.as_mut_ptr()),
            lParam: LPARAM(id as isize),
            ..Default::default()
        };
        unsafe {
            SendMessageW(
                lv,
                LVM_INSERTITEMW,
                WPARAM(0),
                LPARAM(&item as *const _ as isize),
            );
        }
        set_subitem(lv, row as i32, 1, "127.0.0.1");
        set_subitem(lv, row as i32, 3, &id.to_string());
        set_subitem(lv, row as i32, 7, "TCP");
    }
}

#[test]
fn apps_traffic_cells_distinguish_local_mixed_and_incomplete_samples() {
    use crate::gui::connections::{Connection, Endpoint, Protocol};
    use crate::gui::net_meter::{AppSample, Scope, Traffic};
    let (state, template) = prompt_test_state();
    let window = TestWindow::new();
    let lv = window.listview(IDC_APPS_PROFILE);
    let mut profile = super::super::empty_profile();
    for name in ["local.exe", "mixed.exe", "unknown.exe"] {
        let path = std::path::Path::new(r"C:\AskWall-Preview").join(name);
        profile.apps.push(crate::profile::App { path, ..template.clone() });
    }
    // Insert synthetic rows directly, with no inventory, timers or ETW session.
    rows(lv, 0..profile.apps.len());
    let key = |row: usize| path_match_key(&profile.apps[row].path);
    let cells = |row: usize| {
        set_app_traffic_subitems(&state, lv, row as i32, &profile.apps[row].path);
        [3, 4, 5].map(|col| listview_item_text(lv, row as i32, col).unwrap())
    };
    let loopback = [127, 0, 0, 1];
    let adapter = [192, 0, 2, 10];
    let peer = [203, 0, 113, 5];
    let socket = |pid, local: [u8; 4], remote: [u8; 4]| Connection {
        process: "sample.exe".into(), pid,
        direction: Default::default(),
        local: Endpoint { ip: local.into(), port: 1234 },
        remote: Endpoint { ip: remote.into(), port: 443 },
        protocol: Protocol::Tcp, state: "ESTABLISHED",
        download_speed: 0, upload_speed: 0, total_bytes: 0, has_stats: false,
    };
    let local = Traffic { scope: Scope::OnDevice, ..Default::default() };
    let small = Traffic { download: 1, upload: 3, scope: Scope::Network };
    let unknown = Traffic { scope: Scope::Incomplete, ..Default::default() };
    {
        let mut snapshot = state.network_snapshot.borrow_mut();
        snapshot.interfaces.insert(loopback.into(), "Loopback".into());
        snapshot.interfaces.insert(adapter.into(), "Ethernet".into());
        snapshot.process_paths = [(1, key(0)), (2, key(1)), (3, key(1)), (4, key(1)), (5, key(2))].into();
        snapshot.connections = vec![
            socket(1, loopback, loopback), socket(1, adapter, peer), // idle external socket
            socket(2, adapter, peer), socket(3, adapter, peer), socket(4, loopback, loopback),
            socket(5, adapter, peer),
        ];
        snapshot.app_sample = Some(AppSample {
            bytes: [(1, local), (2, small), (3, small), (4, local), (5, unknown)].into(),
            elapsed_ms: 2000,
        });
    }
    refresh_app_traffic(&state);
    let local_label = rust_i18n::t!("column.loopback_only");
    assert_eq!(cells(0), ["0 B/s", "0 B/s", local_label.as_ref()]);
    // Sum bytes before rounding. Two processes each receiving 1 B in 2 s
    // must produce 1 B/s, with no loopback label or duplicate adapter.
    assert_eq!(cells(1), ["1 B/s", "3 B/s", "Ethernet"]);
    assert_eq!(cells(2), ["", "", "Ethernet"]);
    let mut sorted = app_list_rows(&state, &profile, "");
    for column in [3, 4] {
        state.apps_sort.set(AppsSortState { column, ascending: true });
        sort_app_rows(&state, &mut sorted, true);
        assert_eq!(sorted.iter().map(|r| r.source).collect::<Vec<_>>(), [2, 0, 1]);
    }

    // A configured local proxy changes only the label, even for a mixed path.
    let proxy = rust_i18n::t!("rc_prompt.local_proxy");
    let endpoint = "127.0.0.1:41327".parse().unwrap();
    *state.local_proxies.borrow_mut() = Some([endpoint].into());
    let client = |pid| Connection {
        direction: crate::gui::connections::FlowDirection::Outbound,
        remote: Endpoint { ip: loopback.into(), port: 41327 },
        ..socket(pid, loopback, loopback)
    };
    state.network_snapshot.borrow_mut().connections.extend([client(1), client(4), client(4)]);
    refresh_app_traffic(&state);
    let mixed_label = format!("{proxy} · Ethernet");
    assert_eq!(cells(1), ["1 B/s", "3 B/s", mixed_label.as_str()]);
    assert_eq!(cells(0), ["0 B/s", "0 B/s", mixed_label.as_str()]);
    state.network_snapshot.borrow_mut().connections.retain(|c| c.pid != 1 || c.remote.ip.is_loopback());
    refresh_app_traffic(&state);
    assert_eq!(cells(0), ["0 B/s", "0 B/s", proxy.as_ref()]);
    *state.local_proxies.borrow_mut() = None;
    state.network_snapshot.borrow_mut().connections.push(socket(1, adapter, peer));
    refresh_app_traffic(&state);
    assert_eq!(cells(0), ["0 B/s", "0 B/s", local_label.as_ref()]);

    // A changed PID owner or missing sample must clear the previous cells,
    // even if an idle socket still supplies an interface name.
    state.network_snapshot.borrow_mut().uncertain_paths.insert(key(0));
    refresh_app_traffic(&state);
    assert_eq!(cells(0), ["", "", "Ethernet"]);
    state.network_snapshot.borrow_mut().app_sample = None;
    refresh_app_traffic(&state);
    assert_eq!(cells(1), ["", "", "Ethernet"]);
}

#[test]
fn proxy_label_requires_a_live_outbound_client_and_the_exact_endpoint() {
    use crate::gui::connections::{Connection, Endpoint, FlowDirection, Protocol};
    let (state, app) = prompt_test_state();
    let key = path_match_key(&app.path);
    let mut snapshot = state.network_snapshot.borrow_mut();
    snapshot.process_paths.insert(7, key.clone());
    let proxies = ["[::1]:32145".parse().unwrap(), "127.0.0.5:39201".parse().unwrap()].into();
    let mut client = Connection {
        process: "sample.exe".into(), pid: 7,
        local: Endpoint { ip: "::1".parse().unwrap(), port: 51376 },
        remote: Endpoint { ip: "::1".parse().unwrap(), port: 32145 },
        direction: FlowDirection::Outbound, protocol: Protocol::Tcp, state: "ESTABLISHED",
        download_speed: 0, upload_speed: 0, total_bytes: 0, has_stats: false,
    };
    let marked = |snapshot: &super::super::network_snapshot::NetworkSnapshot| {
        app_traffic_by_path(snapshot, Some(&proxies))[&key].has_local_proxy
    };
    snapshot.connections.push(client.clone());
    assert!(marked(&snapshot));
    for other in [
        Connection { direction: FlowDirection::Inbound, ..client.clone() },
        Connection { direction: FlowDirection::Unknown, ..client.clone() },
        Connection { protocol: Protocol::Udp, ..client.clone() },
        Connection { state: "TIME_WAIT", ..client.clone() },
        Connection { state: "RECENT", ..client.clone() },
        Connection { remote: Endpoint { port: 32146, ..client.remote }, ..client.clone() },
        Connection { remote: Endpoint { ip: [127, 0, 0, 1].into(), port: 39201 }, ..client.clone() },
    ] {
        snapshot.connections[0] = other;
        assert!(!marked(&snapshot));
    }
    client.remote = Endpoint { ip: "::ffff:127.0.0.5".parse().unwrap(), port: 39201 };
    snapshot.connections[0] = client;
    assert!(marked(&snapshot));
    snapshot.uncertain_paths.insert(key.clone());
    assert!(!marked(&snapshot));
}

#[test]
fn apps_metadata_search_and_sort_keep_distinct_profile_targets() {
    use crate::gui::app_metadata::LocalMetadata;
    let (state, template) = prompt_test_state();
    let mut profile = super::super::empty_profile();
    // The service and SID never participate in file-based matches.
    for path in ["ExampleService", "S-1-15-2-123"] {
        profile.apps.push(crate::profile::App { path: path.into(), ..template.clone() });
    }
    for (folder, publisher, version) in [
        ("one", "Atlas Labs", "1.9"),
        ("two", "West Studio", "1.10"),
    ] {
        let path = std::path::Path::new(r"C:\AskWall-Preview").join(folder).join("tool.exe");
        let metadata = LocalMetadata {
            name: "Example Editor".into(),
            publisher: publisher.into(),
            version: version.into(),
            ..Default::default()
        };
        state.app_inventory.borrow_mut().insert(path.clone(), metadata);
        profile.apps.push(crate::profile::App { path, ..template.clone() });
    }

    let original = profile.apps.clone();
    let mut rows = app_list_rows(&state, &profile, "example editor");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].label(true), "Example Editor · one");
    assert_eq!(rows[1].label(true), "Example Editor · two");
    assert_eq!(app_list_rows(&state, &profile, "atlas labs")[0].label(true), rows[0].label(true));
    assert_eq!(rows[0].label(false), r"C:\AskWall-Preview\one\tool.exe");
    assert_eq!(app_list_rows(&state, &profile, "tool.exe").len(), 2);
    assert_eq!(app_list_rows(&state, &profile, "atlas labs")[0].source, 2);
    assert_eq!(app_list_rows(&state, &profile, r"\two\")[0].source, 3);
    for (column, ascending, expected) in [(6, true, 2), (7, false, 3)] {
        state.apps_sort.set(AppsSortState { column, ascending });
        sort_app_rows(&state, &mut rows, true);
        assert_eq!(rows[0].source, expected, "logical column {column}");
    }
    rows[0].metadata = LocalMetadata::default();
    assert_eq!(rows[0].label(true), "tool.exe");
    assert_eq!(profile.apps, original);
}

#[test]
fn program_names_sort_by_caption_and_keep_the_real_executable_searchable() {
    let (state, template) = prompt_test_state();
    let mut profile = super::super::empty_profile();
    for (file, name) in [
        ("gameviewer.exe", "网易UU远程"),
        ("gameviewerserver.exe", "网易UU远程服务"),
        ("z.exe", "Atlas Browser"),
        ("a.exe", "Team Chat"),
        ("other.exe", ""),
    ] {
        let path = std::path::Path::new(r"C:\AskWall-Preview").join(file);
        state.app_inventory.borrow_mut().insert(path.clone(), super::super::app_metadata::LocalMetadata {
            name: name.into(),
            ..Default::default()
        });
        profile.apps.push(crate::profile::App { path, ..template.clone() });
    }
    let mut rows = app_list_rows(&state, &profile, "");
    let filenames_only = state.app.settings.borrow().show_filenames_only;
    state.apps_sort.set(AppsSortState { column: 0, ascending: true });
    sort_app_rows(&state, &mut rows, filenames_only);
    assert_eq!(rows.iter().map(|row| row.label(filenames_only)).collect::<Vec<_>>(),
        ["Atlas Browser", "other.exe", "Team Chat", "网易UU远程", "网易UU远程服务"]);
    assert_eq!(app_list_rows(&state, &profile, "gameviewerserver.exe")[0].label(true), "网易UU远程服务");
    assert_eq!(app_list_rows(&state, &profile, &"网易UU远程".to_lowercase()).len(), 2);
    assert_eq!(rows[0].source, 2);
    assert_eq!(rows[0].label(false), r"C:\AskWall-Preview\z.exe");
    for app in &profile.apps[..2] {
        state.app_inventory.borrow_mut().get_mut(&app.path).unwrap().name = "Suite".into();
    }
    let rows = app_list_rows(&state, &profile, "suite");
    assert_eq!(rows[0].label(true), "Suite · gameviewer.exe");
    assert_eq!(rows[1].label(true), "Suite · gameviewerserver.exe");
    assert_eq!(app_list_rows(&state, &profile, "server.exe")[0].label(true), rows[1].label(true));
}

#[test]
fn native_store_images_follow_filtered_package_ids_without_changing_choices() {
    use super::super::{app_icons, uwp_enum::PackageEntry};
    let (state, _) = prompt_test_state();
    let window = TestWindow::new();
    let lv = window.listview(IDC_APPS_UWP);
    state.listviews[2].set(lv);
    let original = state.app.profile.borrow().clone();
    for name in ["Hidden", "Shown"] {
        state.uwp_packages.borrow_mut().push(PackageEntry {
            display_name: name.into(),
            package_full_name: format!("Store.{name}"),
            install_path: crate::paths::system_windows_dir().unwrap(),
            package_sid: None,
        });
    }
    let image = |row| {
        let mut item = LVITEMW { mask: LVIF_IMAGE | LVIF_PARAM, iItem: row, ..Default::default() };
        let ok = unsafe { SendMessageW(lv, LVM_GETITEM, WPARAM(0), LPARAM(&mut item as *mut _ as isize)) };
        assert_ne!(ok.0, 0);
        (item.lParam.0, item.iImage)
    };
    let bag = app_icons::store_icon();
    let other = app_icons::lookup(&std::env::current_exe().unwrap()).1;
    assert!(bag >= 0 && other >= 0 && bag != other);
    *state.search_text.borrow_mut() = "shown".into();
    populate_uwp_tab(&state);
    assert_eq!(image(0), (1, bag));
    apply_package_icons(&state, [("Store.Shown".into(), other)].into());
    assert_eq!(image(0), (1, other));
    state.search_text.borrow_mut().clear();
    populate_uwp_tab(&state);
    assert_eq!(image(0), (0, bag));
    assert_eq!(image(1), (1, other));
    inventory::invalidate(&state);
    populate_uwp_tab(&state);
    assert_eq!(image(1), (1, bag));
    assert_eq!(*state.app.profile.borrow(), original);
}

#[test]
fn native_checkbox_states_follow_effective_profile_and_rules() {
    use super::super::{services_enum::ServiceEntry, uwp_enum::PackageEntry};
    let (mut state, sample) = prompt_test_state();
    let window = TestWindow::new();
    let sid = "S-1-15-2-1001";
    let rule = |name, enabled| {
        let mut rule = build_endpoint_rule(
            name, None, None, None, crate::profile::Direction::Outbound, None,
        );
        rule.is_enabled = enabled;
        rule
    };
    state.app.internal_profile.custom_rules.push(rule("preset", false));
    state.app.internal_profile.system_rules = vec![rule("system-on", true), rule("system-off", true)];
    state.app.internal_profile.blocklist_rules = vec![rule("spy_1", false), rule("spy_2", true)];
    {
        let mut profile = state.app.profile.borrow_mut();
        profile.apps[0].is_enabled = true;
        for (path, enabled) in [(r"C:\unchecked.exe", false), ("ServiceA", true), (sid, true)] {
            let mut app = sample.clone();
            app.path = path.into();
            app.is_enabled = enabled;
            profile.apps.push(app);
        }
        profile.custom_rules.push(rule("user", false));
        for (name, is_enabled) in [("preset", true), ("system-off", false), ("spy_1", true), ("spy_2", false)] {
            profile.rule_configs.push(crate::profile::RuleConfig {
                name: name.to_owned(),
                is_enabled,
                apps: None,
            });
        }
    }
    // Both services share an enabled host image. Only ServiceA is allowed.
    for name in ["ServiceA", "ServiceB"] {
        state.services.borrow_mut().push(ServiceEntry {
            service_name: name.to_owned(),
            display_name: name.to_owned(),
            image_path: sample.path.clone(),
        });
    }
    for package_sid in [Some(sid.to_owned()), None] {
        state.uwp_packages.borrow_mut().push(PackageEntry {
            display_name: "Store".to_owned(),
            package_full_name: "Store_example".to_owned(),
            install_path: Default::default(),
            package_sid,
        });
    }
    let original = state.app.profile.borrow().clone();
    for (slot, &id) in TAB_LISTVIEW_IDS.iter().take(6).enumerate() {
        let lv = window.listview(id);
        state.listviews[slot].set(lv);
        for _ in 0..2 {
            repopulate_tab(&state, slot);
            assert!(!state.applying_checkbox.get());
            assert_eq!(unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0, 2);
            for row in 0..2 {
                let source = listview_item_param(lv, row).unwrap();
                let expected = if slot == 5 { source < 0 } else { source == 0 };
                let flags = unsafe {
                    SendMessageW(
                        lv,
                        LVM_GETITEMSTATE,
                        WPARAM(row as usize),
                        LPARAM(LVIS_STATEIMAGEMASK.0 as isize),
                    )
                };
                assert_eq!(
                    (flags.0 as u32 & LVIS_STATEIMAGEMASK.0) >> 12,
                    if expected { 2 } else { 1 },
                    "slot={slot} row={row} source={source}"
                );
            }
        }
    }
    assert_eq!(*state.app.profile.borrow(), original);
}

#[test]
#[ignore = "opens only a disposable native exit dialog; run separately from headless tests"]
fn native_exit_dialog_defaults_to_tray_and_requires_explicit_exit() {
    use windows::Win32::UI::Controls::TDM_CLICK_BUTTON;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetFocus, VK_RETURN};
    use windows::Win32::UI::WindowsAndMessaging::{
        GW_ENABLEDPOPUP, GW_OWNER, GetWindow, PostMessageW, WM_KEYDOWN,
    };
    unsafe extern "system" fn answer(owner: HWND, _: u32, action: usize, _: u32) {
        unsafe {
            let dialog = GetWindow(owner, GW_ENABLEDPOPUP);
            if dialog == owner || dialog.0 == 0 || GetWindow(dialog, GW_OWNER) != owner {
                return;
            }
            let _ = KillTimer(owner, action);
            if action == 2 {
                // Exercise Enter through the dialog loop, independent of
                // the private IDs used for the common-control buttons.
                SetTimer(owner, 1, 1000, Some(answer));
                let _ = PostMessageW(GetFocus(), WM_KEYDOWN, WPARAM(VK_RETURN.0 as usize), LPARAM(1));
            } else if action == 1 {
                SendMessageW(dialog, WM_CLOSE, WPARAM(0), LPARAM(0));
            } else {
                SendMessageW(dialog, TDM_CLICK_BUTTON.0 as u32, WPARAM(action), LPARAM(0));
            }
        }
    }
    let owner = TestWindow::new();
    let (state, _) = prompt_test_state();
    let prompt = exit_confirmation(&state.app.settings.borrow(), &[], Some(true), true, 0).unwrap();
    for (id, expected) in [(1, ExitChoice::Cancel), (2, ExitChoice::Stay), (EXIT_FULLY, ExitChoice::Exit)] {
        let timer = unsafe { SetTimer(owner.0, id as usize, 30, Some(answer)) };
        assert_ne!(timer, 0);
        let choice = ask_exit(owner.0, &prompt);
        unsafe {
            let _ = KillTimer(owner.0, timer);
            let _ = KillTimer(owner.0, 1);
        }
        assert_eq!(choice, expected);
    }
}

/// One mixed installation, one fully allowed installation, a new program
/// and an obsolete update helper. All paths are disposable sample names.
fn sample_families(state: &WndState, chinese: bool) {
    use crate::gui::app_metadata::{AppFamily, LocalMetadata};
    use std::path::Path;
    let mut profile = state.app.profile.borrow_mut();
    let template = profile.apps.iter().find(|a| a.kind() == crate::profile::AppKind::File)
        .unwrap().clone();
    profile.apps.clear();
    state.app_inventory.borrow_mut().clear();
    state.app_traffic.borrow_mut().clear();
    let desktop = if chinese { "星桥远程" } else { "Starbridge Desktop" };
    let drive = if chinese { "云盘" } else { "Cloud Drive" };
    for (i, (suite, file, en, zh, version, allow, bytes)) in [
        ("Desktop", "Desktop.exe", "Remote Desktop", "远程桌面", "4.5.0", true, 1024),
        ("Desktop", r"bin\Desktop.exe", "Remote Desktop", "远程桌面", "4.4.0", true, 512),
        ("Desktop", r"bin\DesktopUpdate.exe", "Updater", "更新程序", "4.5.0", false, 0),
        ("Desktop", r"bak\OldSetup.exe", "Old installer", "旧版安装程序", "", true, 0),
        ("Drive", "Drive.exe", "Drive", "云盘客户端", "2.0.1", true, 8192),
        ("Drive", "DriveSync.exe", "Sync", "同步服务", "2.0.1", true, 2048),
        ("Calendar", "Calendar.exe", "Calendar", "日历", "1.0.0", false, 0),
    ].into_iter().enumerate() {
        let root = Path::new(r"C:\AskWall-Preview").join(suite);
        let path = root.join(file);
        let name = if suite == "Desktop" { desktop } else { drive };
        let metadata = LocalMetadata {
            name: if chinese { zh } else { en }.into(),
            publisher: "Northview".into(),
            version: version.into(),
            kind: "x64".into(),
            family: (suite != "Calendar").then(|| AppFamily { root, name: name.into() }),
            family_certificate: Some("leaf".into()),
            missing: i == 3,
        };
        state.app_inventory.borrow_mut().insert(path.clone(), metadata);
        if bytes > 0 {
            state.app_traffic.borrow_mut().insert(path_match_key(&path), AppTraffic {
                rate: Traffic { download: bytes, upload: bytes / 4, scope: Scope::Network },
                interfaces: vec!["Wi-Fi".into()],
                has_local_proxy: false,
            });
        }
        profile.apps.push(crate::profile::App {
            path, is_enabled: allow, explicit_block: i == 2,
            timestamp: 1_735_732_800 + i as i64 * 613,
            ..template.clone()
        });
    }
}

#[test]
#[ignore = "Requires local signed components of one installation in ASKWALL_SAMPLE_EXE"]
fn supplied_installation_has_one_parent_and_independent_children() {
    let samples = std::env::var_os("ASKWALL_SAMPLE_EXE").unwrap();
    let inventory = crate::gui::app_metadata::Inventory::load();
    let (state, template) = prompt_test_state();
    let mut profile = state.app.profile.borrow_mut();
    profile.apps.clear();
    for path in std::env::split_paths(&samples) {
        let info = inventory.lookup_for_list(&path);
        state.app_inventory.borrow_mut().insert(path.clone(), info);
        profile.apps.push(crate::profile::App { path, ..template.clone() });
    }
    let count = profile.apps.len();
    assert!(count > 1);
    for allow in [true, false] {
        for app in &mut profile.apps {
            app.is_enabled = allow;
            app.explicit_block = !allow;
        }
        let saved = profile.apps.clone();
        let (rows, groups) = families::layout(&state, &profile, "", true);
        assert_eq!((rows.len(), groups.len()), (1, 1));
        let title = families::caption(&rows[0], true, Some(&groups[0]), false);
        eprintln!("{title}");
        assert!(title.ends_with(&format!("({count})")));
        assert_eq!(groups[0].paths.len(), count);
        state.expanded_families.borrow_mut().insert(groups[0].root.clone());
        let (expanded, _) = families::layout(&state, &profile, "", true);
        assert_eq!(expanded.len(), count + 1);
        assert!(expanded[1..].iter().all(|r| r.child && r.app == &saved[r.source]));
        for child in &expanded[1..] {
            eprintln!("  {}", child.label(true));
        }
        assert_eq!(profile.apps, saved);
        state.expanded_families.borrow_mut().clear();
    }
}

#[test]
fn installation_groups_require_matching_certificates_and_names_and_exclude_system_hosts() {
    use crate::gui::app_metadata::{AppFamily, LocalMetadata};
    let (state, sample) = prompt_test_state();
    let mut profile = state.app.profile.borrow_mut();
    let mut check = |root: std::path::PathBuf, files: [&str; 2], names: [&str; 2],
                     certs: [Option<&str>; 2], allowed: bool| {
        profile.apps.clear();
        state.app_inventory.borrow_mut().clear();
        for i in 0..2 {
            let path = root.join(files[i]);
            state.app_inventory.borrow_mut().insert(path.clone(), LocalMetadata {
                family: Some(AppFamily { root: root.clone(), name: names[i].into() }),
                family_certificate: certs[i].map(str::to_owned),
                publisher: "Example".into(),
                version: "4.5.0".into(),
                ..Default::default()
            });
            profile.apps.push(crate::profile::App {
                path, is_enabled: allowed, explicit_block: !allowed, ..sample.clone()
            });
        }
        let original = profile.apps.clone();
        let (rows, groups) = families::layout(&state, &profile, "", true);
        assert!(groups.is_empty(), "{files:?} {names:?} {certs:?} allowed={allowed}");
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| !row.child && row.app == &original[row.source]));
        assert_eq!(profile.apps, original);
    };

    let root = std::path::Path::new(r"C:\AskWall-Preview\Drive");
    let files = ["Drive.exe", "DriveSync.exe"];
    let names = ["Drive"; 2];
    let signed = [Some("leaf"); 2];
    check(root.into(), files, names, [Some("leaf"), Some("other")], true);
    check(root.into(), files, names, [Some("leaf"), None], true);
    check(root.into(), files, names, [None; 2], true);
    check(root.into(), files, ["Drive", "Other"], signed, true);

    let system = crate::paths::system_windows_dir().unwrap().join("System32");
    for allowed in [false, true] {
        check(system.clone(), ["svchost.exe", "taskhostw.exe"], ["Windows"; 2], signed, allowed);
    }
}

#[test]
fn grouped_apps_keep_distinct_permissions_and_live_traffic_under_search_and_sort() {
    use crate::gui::listview_groups::{GROUP_APP_MISSING, GROUP_APP_MIXED};
    let (state, _) = prompt_test_state();
    sample_families(&state, false);
    let profile = state.app.profile.borrow();
    let original = profile.apps.clone();
    let (rows, groups) = families::layout(&state, &profile, "", true);
    assert_eq!((rows.len(), groups.len()), (4, 2));
    let parent = rows.iter().find(|r| r.group == GROUP_APP_MIXED).unwrap();
    let group = &groups[!parent.source];
    assert!(group.mixed());
    assert_eq!((group.allowed, group.paths.len()), (2, 3));
    assert!(!group.paths.contains(&profile.apps[3].path));
    assert_eq!(rows.iter().find(|r| r.group == GROUP_APP_MISSING).unwrap().source, 3);
    assert!(parent.metadata.version.is_empty());
    let totals = parent.total.as_ref().unwrap();
    assert_eq!((totals.rate.download, totals.rate.upload), (1536, 384));
    assert_eq!(totals.interface_label(), "Wi-Fi");
    let helper = path_match_key(&profile.apps[2].path);
    state.app_traffic.borrow_mut().entry(helper).or_default().has_local_proxy = true;
    let combined = group.traffic(&state).unwrap();
    assert_eq!(combined.interface_label(), format!("{} · Wi-Fi", t!("rc_prompt.local_proxy")));
    assert_eq!(combined.rate, totals.rate);
    let open = state.expanded_families.borrow_mut().insert(group.root.clone());
    assert!(open);
    for column in [0, 2, 3, 4, 5, 7] {
        state.apps_sort.set(AppsSortState { column, ascending: column % 2 == 0 });
        let (rows, _) = families::layout(&state, &profile, "", true);
        let i = rows.iter().position(|r| r.group == GROUP_APP_MIXED).unwrap();
        assert!(!rows[i].child);
        let children = &rows[i + 1..i + 4];
        assert!(children.iter().all(|r| r.child && r.group == GROUP_APP_MIXED));
        let mut sources = children.iter().map(|r| r.source).collect::<Vec<_>>();
        sources.sort_unstable();
        assert_eq!(sources, [0, 1, 2]);
        let nested = children.iter().find(|r| r.source == 1).unwrap();
        assert_eq!(nested.metadata.version, "4.4.0");
    }
    let (found, groups) = families::layout(&state, &profile, "desktopupdate.exe", true);
    assert!(groups.is_empty());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].source, 2);
    assert!(!found[0].child);
    let target = crate::gui::apps_context_menu::target_from_source(
        IDC_APPS_PROFILE, 0, found[0].source, &profile, &[], &[],
    ).unwrap();
    let mut edited = profile.clone();
    let selection = AccessSelection::new(&profile, [target.binary_path]);
    selection.apply(&mut edited, true, 0, 0);
    assert!(edited.apps[2].is_enabled);
    edited.apps[2] = original[2].clone();
    assert_eq!(edited.apps, original);
    assert_eq!(profile.apps, original);
    edited.apps[2].review_change = true;
    edited.apps[2].explicit_block = false;
    let (rows, families) = families::layout(&state, &edited, "", true);
    assert!(rows.iter().any(|r| r.source == 2 && !r.child));
    assert!(families.iter().all(|g| !g.paths.contains(&edited.apps[2].path)));
}

#[test]
fn repeated_component_titles_describe_locations_without_guessing_roles() {
    let (state, _) = prompt_test_state();
    sample_families(&state, false);
    let profile = state.app.profile.borrow();
    let root = std::path::PathBuf::from(r"c:\askwall-preview\DESKTOP");
    for file in &profile.apps[..2] {
        let mut inventory = state.app_inventory.borrow_mut();
        let entry = inventory.get_mut(&file.path).unwrap();
        entry.family.as_mut().unwrap().root = root.clone();
    }
    state.expanded_families.borrow_mut().insert(root);
    let saved = profile.apps.clone();
    let (rows, _) = families::layout(&state, &profile, "", true);
    for (i, location) in [t!("group.install_folder"), t!("group.subfolder", path = "bin")]
        .into_iter().enumerate()
    {
        let row = rows.iter().find(|row| row.source == i).unwrap();
        assert!(row.child);
        assert_eq!(row.label(true), format!("Remote Desktop · {location}"));
        assert_eq!(row.label(false), saved[i].path.to_string_lossy());
        let (flat, groups) = families::layout(&state, &profile, "desktop.exe", true);
        assert!(groups.is_empty());
        assert_eq!(flat.len(), 2);
        assert_eq!(flat.iter().find(|r| r.source == i).unwrap().label(true), row.label(true));
    }
    let (found, _) = families::layout(&state, &profile, r"bin\desktop.exe", true);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].source, 1);
    assert_eq!(profile.apps, saved);
}

#[test]
fn identical_folder_names_across_installations_keep_distinct_labels() {
    let (state, template) = prompt_test_state();
    let mut profile = super::super::empty_profile();
    for dir in [r"C:\甲\bin", r"C:\乙\bin", r"D:\甲\bin"] {
        let path = std::path::Path::new(dir).join("Sync.exe");
        profile.apps.push(crate::profile::App { path, ..template.clone() });
    }
    let rows = app_list_rows(&state, &profile, "");
    assert_eq!(rows.len(), 3);
    let labels: std::collections::HashSet<_> = rows.iter().map(|r| r.label(true)).collect();
    assert_eq!(labels.len(), 3);
    assert!(labels.contains(r"Sync.exe · C:\甲\bin"));
    assert!(labels.contains(r"Sync.exe · D:\甲\bin"));
    assert_eq!(app_list_rows(&state, &profile, r"c:\乙")[0].label(true), rows[1].label(true));
}

#[test]
fn separate_installs_of_the_same_suite_keep_distinct_collapsed_titles() {
    use crate::gui::app_metadata::{AppFamily, LocalMetadata};
    let (state, template) = prompt_test_state();
    let mut profile = super::super::empty_profile();
    for dir in [r"C:\Apps\Stable\Editor", r"C:\Apps\Beta\Editor"] {
        let root = std::path::Path::new(dir);
        for file in ["Editor.exe", "Export.exe"] {
            let path = root.join(file);
            state.app_inventory.borrow_mut().insert(path.clone(), LocalMetadata {
                family: Some(AppFamily { root: root.into(), name: "Editor".into() }),
                family_certificate: Some("leaf".into()),
                ..Default::default()
            });
            profile.apps.push(crate::profile::App { path, is_enabled: true, ..template.clone() });
        }
    }
    let (parents, groups) = families::layout(&state, &profile, "", true);
    assert_eq!((parents.len(), groups.len()), (2, 2));
    for row in parents {
        let group = &groups[!row.source];
        let folder = group.root.strip_prefix(r"C:\Apps").unwrap();
        assert_eq!(row.label(true), format!("Editor · {}", folder.display()));
        assert_eq!(row.label(false), group.root.to_string_lossy());
        assert_eq!(group.paths.len(), 2);
        assert!(group.paths.iter().all(|p| p.starts_with(&group.root)));
    }
}

#[test]
fn installation_references_include_bundled_system_and_blocklist_rules() {
    use crate::profile::{Action, Direction, Rule};
    let mut profile = super::super::empty_profile();
    let rule = |paths: &str| Rule {
        name: "Example".into(), apps: Some(paths.into()), remote: None, local: None,
        direction: Direction::Any, action: Action::Block, protocol: None, address_family: None,
        is_services: false, is_enabled: false, os_version: None, comment: None,
    };
    profile.system_rules.push(rule(r"C:\Tests\Main.exe|C:\Tests\Helper.exe"));
    profile.blocklist_rules.push(rule(r"C:\Tests\Update.exe"));
    let referenced = families::references(&profile);
    for path in [r"c:\tests\main.exe", r"c:\tests\helper.exe", r"c:\tests\update.exe"] {
        assert!(referenced.contains(path));
    }
}

#[test]
fn apps_status_counts_groups_once_after_refresh_and_files_during_search() {
    use windows::Win32::UI::Controls::{SB_GETTEXTLENGTHW, SB_GETTEXTW};
    let (state, _) = prompt_test_state();
    sample_families(&state, false);
    let window = TestWindow::new();
    let tab = create_tab_control(window.0).unwrap();
    insert_tabs(tab).unwrap();
    state.tab.set(tab);
    let status = create_status_bar(window.0).unwrap();
    state.status.set(status);
    update_status_parts(status, 1000);
    let lv = window.listview(IDC_APPS_PROFILE);
    state.listviews[0].set(lv);
    unsafe {
        SetWindowLongPtrW(window.0, GWLP_USERDATA, &state as *const _ as isize);
        SendMessageW(tab, TCM_SETCURSEL, WPARAM(0), LPARAM(0));
    }
    let check = |filter: &str, physical: isize, count: i32| {
        *state.search_text.borrow_mut() = filter.to_owned();
        populate_apps_tab(&state);
        on_refresh(window.0);
        assert_eq!(unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0, physical);
        let length = unsafe { SendMessageW(status, SB_GETTEXTLENGTHW, WPARAM(1), LPARAM(0)) }.0 & 0xffff;
        let mut text = vec![0u16; length as usize + 1];
        unsafe { SendMessageW(status, SB_GETTEXTW, WPARAM(1), LPARAM(text.as_mut_ptr() as isize)); }
        let expected = if count == 0 { t!("status.empty") } else { t!("status.count", count = count) };
        assert!(String::from_utf16_lossy(&text).starts_with(expected.as_ref()), "{filter} {count}");
    };
    check("", 4, 4);
    state.expanded_families.borrow_mut().insert(r"C:\AskWall-Preview\Desktop".into());
    check("", 7, 4);
    check("desktop.exe", 2, 2);
    check("desktopupdate.exe", 1, 1);
    check("no-match", 0, 0);
    check("", 7, 4);
    state.expanded_families.borrow_mut().clear();
    check("", 4, 4);
    unsafe { SetWindowLongPtrW(window.0, GWLP_USERDATA, 0); }
}

#[test]
fn installation_disclosure_and_mixed_checkbox_keep_separate_native_hit_targets() {
    use crate::gui::listview_groups::{GROUP_APP_MISSING, GROUP_APP_MIXED};
    use windows::Win32::UI::Controls::{
        CDRF_NOTIFYPOSTPAINT, LVGS_COLLAPSED, LVIR_ICON, LVIR_LABEL, LVM_GETGROUPSTATE,
        LVM_GETITEMRECT,
    };
    let (state, _) = prompt_test_state();
    sample_families(&state, false);
    let original = state.app.profile.borrow().apps.clone();
    let window = TestWindow::new();
    let lv = window.listview(IDC_APPS_PROFILE);
    state.listviews[0].set(lv);
    unsafe { SetWindowLongPtrW(window.0, GWLP_USERDATA, &state as *const _ as isize); }
    populate_apps_tab(&state);
    let count = || unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)).0 as i32 };
    let missing_collapsed = || unsafe {
        SendMessageW(lv, LVM_GETGROUPSTATE, WPARAM(GROUP_APP_MISSING as usize),
            LPARAM(LVGS_COLLAPSED.0 as isize)).0 != 0
    };
    let parent = || (0..count()).find(|&r| listview_item_group(lv, r) == Some(GROUP_APP_MIXED)).unwrap();
    let rect = |part: u32| {
        let mut area = RECT { left: part as i32, ..Default::default() };
        let ok = unsafe { SendMessageW(lv, LVM_GETITEMRECT, WPARAM(parent() as usize),
            LPARAM(&mut area as *mut _ as isize)) };
        assert_ne!(ok.0, 0);
        area
    };
    let click = |x: i32, double: bool| {
        let mut event = NMITEMACTIVATE { iItem: parent(), ..Default::default() };
        let label = rect(LVIR_LABEL);
        event.ptAction.x = x;
        event.ptAction.y = (label.top + label.bottom) / 2;
        families::click(&state, &event, double)
    };
    assert_eq!(count(), 4);
    assert!(missing_collapsed());
    let mut draw = NMLVCUSTOMDRAW::default();
    draw.nmcd.hdr.hwndFrom = lv;
    draw.nmcd.dwDrawStage = CDDS_ITEMPREPAINT;
    draw.nmcd.dwItemSpec = parent() as usize;
    draw.nmcd.lItemlParam = LPARAM(listview_item_param(lv, parent()).unwrap());
    assert!(draw.nmcd.lItemlParam.0 < 0);
    assert_eq!(on_apps_custom_draw(window.0, LPARAM(&mut draw as *mut _ as isize),
        IDC_APPS_PROFILE).0, CDRF_NOTIFYPOSTPAINT as isize);
    assert!(click(rect(LVIR_ICON).left - 8, true));
    assert!(!click(rect(LVIR_LABEL).left + 35, false));
    assert_eq!(count(), 4);
    select_only_row(lv, parent());
    assert!(click(rect(LVIR_LABEL).left + 3, false));
    assert!(click(rect(LVIR_LABEL).left + 3, true));
    assert_eq!(count(), 7);
    assert_eq!(first_selected_row(lv), parent());
    for r in parent() + 1..=parent() + 3 {
        let source = listview_item_param(lv, r).unwrap();
        assert!((0..3).contains(&source));
        assert_eq!(listview_item_text(lv, r, 2).unwrap(), original[source as usize].path.to_string_lossy());
    }
    run_focused_apps_command(window.0, &state, IDC_APPS_PROFILE, IDM_PROPERTIES);
    assert_eq!(count(), 4);
    assert!(click(rect(LVIR_LABEL).left + 35, true));
    assert_eq!(count(), 7);
    assert!(missing_collapsed());
    assert_eq!(state.app.profile.borrow().apps, original);
    unsafe { SetWindowLongPtrW(window.0, GWLP_USERDATA, 0); }
}

#[test]
fn system_hosts_follow_all_app_groups_and_keep_the_native_column_insets() {
    use super::super::listview_groups::{
        GROUP_APP_ALLOWED, GROUP_APP_BLOCKED, GROUP_APP_BLOCKED_SILENT, GROUP_APP_MUTED,
        GROUP_APP_SERVICE_POLICY, GROUP_APP_SPECIAL, GROUP_APP_TIMER,
    };
    use windows::Win32::UI::Controls::{
        LVGF_GROUPID, LVGROUP, LVIR_BOUNDS, LVIR_ICON, LVIR_LABEL,
        LVM_GETGROUPINFOBYINDEX, LVM_GETITEMRECT, LVM_GETSUBITEMRECT,
    };
    let (state, sample) = prompt_test_state();
    let window = TestWindow::new();
    let apps = window.listview(IDC_APPS_PROFILE);
    state.listviews[0].set(apps);
    let host = crate::paths::system_windows_dir().unwrap().join(r"System32\svchost.exe");
    state.app.profile.borrow_mut().apps.push(crate::profile::App {
        path: r"C:\blocked-test.exe".into(), explicit_block: true, ..sample.clone()
    });
    state.app.profile.borrow_mut().apps.push(crate::profile::App {
        path: r"C:\pending-test.exe".into(), ..sample.clone()
    });
    state.app.profile.borrow_mut().apps.push(crate::profile::App { path: host, ..sample });
    state.app.profile.borrow_mut().apps[0].is_enabled = true;
    let rect = |row: usize, kind: u32, column: i32| {
        let mut area = RECT { left: kind as i32, top: column, ..Default::default() };
        let msg = if column == 0 { LVM_GETITEMRECT } else { LVM_GETSUBITEMRECT };
        let ok = unsafe { SendMessageW(apps, msg, WPARAM(row), LPARAM(&mut area as *mut _ as isize)) };
        assert_ne!(ok.0, 0);
        area
    };
    for active in [false, true] {
        state.protection.set(Some(active));
        state.apps_sort.set(AppsSortState { column: 0, ascending: active });
        populate_apps_tab(&state);
        let find = |source| (0..4).find(|&i| listview_item_param(apps, i) == Some(source)).unwrap() as usize;
        let (allowed, blocked, pending, host) = (find(0), find(1), find(2), find(3));
        for (part, column) in [(LVIR_ICON, 0), (LVIR_LABEL, 0), (LVIR_BOUNDS, 2)] {
            assert_eq!(rect(host, part, column).left, rect(allowed, part, column).left);
        }
        let top = |row| rect(row, LVIR_LABEL, 0).top;
        assert!(top(pending) < top(allowed));
        assert!(top(allowed) < top(blocked));
        assert!(top(blocked) < top(host));
    }
    for id in [IDC_APPS_PROFILE, IDC_APPS_SERVICE, IDC_APPS_UWP] {
        let list = if id == IDC_APPS_PROFILE { apps } else { window.listview(id) };
        let expected = if id == IDC_APPS_PROFILE {
            vec![GROUP_APP_BLOCKED, GROUP_APP_MUTED, GROUP_APP_ALLOWED,
                super::super::listview_groups::GROUP_APP_MIXED, GROUP_APP_TIMER,
                GROUP_APP_SPECIAL, GROUP_APP_BLOCKED_SILENT, GROUP_APP_SERVICE_POLICY,
                super::super::listview_groups::GROUP_APP_MISSING]
        } else {
            vec![GROUP_APP_BLOCKED, GROUP_APP_MUTED, GROUP_APP_BLOCKED_SILENT, GROUP_APP_SERVICE_POLICY,
             GROUP_APP_TIMER, GROUP_APP_SPECIAL, GROUP_APP_ALLOWED]
        };
        for (index, gid) in expected.into_iter().enumerate() {
            let mut group = LVGROUP {
                cbSize: std::mem::size_of::<LVGROUP>() as u32, mask: LVGF_GROUPID, ..Default::default()
            };
            let ok = unsafe { SendMessageW(list, LVM_GETGROUPINFOBYINDEX, WPARAM(index),
                LPARAM(&mut group as *mut _ as isize)) };
            assert_ne!(ok.0, 0);
            assert_eq!(group.iGroupId, gid, "list {id} group {index}");
        }
    }
}

#[test]
fn service_managed_hosts_link_by_path_without_changing_permission_or_search() {
    use super::super::connections::{Connection, Endpoint, Protocol};
    use super::super::services_enum::ServiceEntry;
    use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
    use windows::Win32::UI::WindowsAndMessaging::SetWindowTextW;
    unsafe extern "system" fn route(
        hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM, _: usize, _: usize,
    ) -> LRESULT {
        if (msg == WM_COMMAND && (wp.0 & 0xffff) == IDC_SEARCH as usize)
            || (msg == WM_NOTIFY && lp.0 != 0
                && unsafe { (*(lp.0 as *const NMHDR)).code } == NM_DBLCLK)
        {
            return unsafe { wnd_proc(hwnd, msg, wp, lp) };
        }
        unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
    }
    let (state, sample) = prompt_test_state();
    state.app.settings.borrow_mut().use_network_resolution = false;
    let host = crate::paths::system_windows_dir().unwrap().join(r"System32\svchost.exe");
    let other = std::path::PathBuf::from(r"C:\Sample\svchost.exe");
    for path in [&host, &other] {
        state.app.profile.borrow_mut().apps.push(crate::profile::App {
            path: path.clone(), ..sample.clone()
        });
    }
    state.app.profile.borrow_mut().apps.push(crate::profile::App {
        path: "Svc".into(), explicit_block: true, ..sample
    });
    for (name, path) in [("Other", other.clone()), ("Svc", host.clone()), ("Unknown", Default::default())] {
        state.services.borrow_mut().push(ServiceEntry {
            service_name: name.into(), display_name: name.into(), image_path: path,
        });
    }
    {
        let mut snapshot = state.network_snapshot.borrow_mut();
        snapshot.process_paths.insert(7, host.display().to_string().to_ascii_lowercase());
        snapshot.process_paths.insert(8, other.display().to_string());
        for pid in [7, 8, 9] {
            snapshot.connections.push(Connection {
                process: "svchost.exe".into(), pid,
                direction: Default::default(),
                local: Endpoint { ip: [192, 0, 2, 1].into(), port: pid as u16 },
                remote: Endpoint { ip: [203, 0, 113, 1].into(), port: 443 },
                protocol: Protocol::Tcp, state: "ESTABLISHED",
                download_speed: 0, upload_speed: 0, total_bytes: 0, has_stats: false,
            });
        }
    }
    let original = state.app.profile.borrow().clone();
    let window = TestWindow::new();
    let tab = create_tab_control(window.0).unwrap();
    insert_tabs(tab).unwrap();
    state.tab.set(tab);
    let edit = toolbar::create(window.0, 96).unwrap().search;
    state.search.set(edit);
    for slot in [0, 1, 6] {
        state.listviews[slot].set(window.listview(TAB_LISTVIEW_IDS[slot]));
    }
    let apps = state.listviews[0].get();
    let services = state.listviews[1].get();
    let connections = state.listviews[6].get();
    let image = |lv, row| unsafe {
        SendMessageW(lv, LVM_GETITEMSTATE, WPARAM(row), LPARAM(LVIS_STATEIMAGEMASK.0 as isize)).0 >> 12
    };
    let count = |lv| unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)).0 };
    let back = || {
        unsafe { SendMessageW(tab, TCM_SETCURSEL, WPARAM(0), LPARAM(0)); }
        on_tab_change(window.0);
    };
    unsafe {
        SetWindowLongPtrW(window.0, GWLP_USERDATA, &state as *const _ as isize);
        assert!(SetWindowSubclass(window.0, Some(route), 1, 0).as_bool());
        SetWindowTextW(edit, w!("SvcHost")).unwrap();
    }
    assert_eq!(count(apps), 2);
    let row = (0..2).find(|&i| listview_item_param(apps, i) == Some(1)).unwrap();
    assert_eq!(image(apps, row as usize), 1);
    assert_eq!(image(apps, (1 - row) as usize), 1);
    assert!(host_row_path(&state, 1 - row).is_none());
    assert!(host_row_path(&state, -1).is_none());
    // Select All should highlight both visible rows without toggling either one.
    select_only_row(apps, row);
    assert_eq!(selected_rows(apps, -1), vec![row]);
    on_command(window.0, u32::from(IDM_SELECT_ALL), 0);
    assert_eq!(selected_rows(apps, row).len(), 2);
    let target = super::super::apps_context_menu::target_from_source(
        IDC_APPS_PROFILE, row, 1, &original, &[], &[],
    ).unwrap();
    let paths = collect_selection_paths(&state, IDC_APPS_PROFILE, &target);
    let selection = AccessSelection::new(&original, paths);
    assert_eq!((selection.paths.len(), selection.hosts), (2, 1));
    assert!(selection.paths.contains(&host) && selection.paths.contains(&other));
    assert_eq!(image(apps, row as usize), 1);
    assert_eq!(image(apps, (1 - row) as usize), 1);
    // Observe the native state images without dispatching real permission writes.
    use windows::Win32::UI::{Input::KeyboardAndMouse::VK_SPACE, WindowsAndMessaging::WM_KEYDOWN};
    unsafe { SendMessageW(apps, WM_KEYDOWN, WPARAM(VK_SPACE.0 as usize), LPARAM(1)); }
    assert_eq!(image(apps, (1 - row) as usize), 1);
    set_checkbox_image(&state.applying_checkbox, apps, row, 1);
    let mut click = NMITEMACTIVATE::default();
    click.hdr.hwndFrom = apps;
    click.hdr.idFrom = IDC_APPS_PROFILE as usize;
    click.hdr.code = NM_DBLCLK;
    click.iItem = row;
    unsafe { SendMessageW(window.0, WM_NOTIFY, WPARAM(0), LPARAM(&click as *const _ as isize)); }
    assert_eq!(count(connections), 1);
    let src = listview_item_param(connections, 0).unwrap() as usize;
    assert_eq!(state.connections.borrow()[src].pid, 7);
    back();
    assert_eq!(search_edit_text(edit), "SvcHost");
    assert!(state.host_view.borrow().is_none());
    show_host_view(window.0, &state, &host, IDC_APPS_SERVICE);
    assert_eq!(count(services), 1);
    assert_eq!(listview_item_param(services, 0), Some(1));
    assert_eq!(image(services, 0), 1);
    unsafe { SetWindowTextW(edit, w!("")).unwrap(); }
    assert_eq!(count(services), 3);
    assert!(state.host_view.borrow().is_none());
    back();
    assert_eq!(count(apps), 3);
    assert_eq!(*state.app.profile.borrow(), original);
    state.app.profile.borrow_mut().apps[1].is_enabled = true;
    populate_apps_tab(&state);
    let enabled = (0..3).find(|&i| listview_item_param(apps, i) == Some(1)).unwrap();
    assert_eq!(image(apps, enabled as usize), 2);
    unsafe {
        let _ = RemoveWindowSubclass(window.0, Some(route), 1);
        SetWindowLongPtrW(window.0, GWLP_USERDATA, 0);
    }
}

#[test]
fn filtered_rule_rows_follow_their_source_across_tab_changes() {
    use windows::Win32::UI::WindowsAndMessaging::SetWindowTextW;
    let (mut state, _) = prompt_test_state();
    let window = TestWindow::new();
    let rule = |name| {
        build_endpoint_rule(name, None, None, None, crate::profile::Direction::Outbound, None)
    };
    state.app.internal_profile.custom_rules = vec![rule("A"), rule("B 中文 preset")];
    state.app.internal_profile.system_rules = vec![rule("A"), rule("B 中文 system")];
    state.app.profile.borrow_mut().custom_rules = vec![rule("A"), rule("B 中文 user")];
    let tab = create_tab_control(window.0).unwrap();
    insert_tabs(tab).unwrap();
    state.tab.set(tab);
    let edit = toolbar::create(window.0, 96).unwrap().search;
    state.search.set(edit);
    let custom = window.listview(IDC_RULES_CUSTOM);
    let system = window.listview(IDC_RULES_SYSTEM);
    state.listviews[5].set(custom);
    state.listviews[4].set(system);
    unsafe {
        SetWindowLongPtrW(window.0, GWLP_USERDATA, &state as *const _ as isize);
    }
    let visit = |slot| {
        unsafe {
            SendMessageW(tab, TCM_SETCURSEL, WPARAM(slot), LPARAM(0));
        }
        on_tab_change(window.0);
    };
    visit(5);
    assert_eq!(listview_item_param(custom, 0), Some(preset_rule_param(0)));
    visit(4);
    unsafe {
        SetWindowTextW(edit, w!("B 中文")).unwrap();
    }
    on_search_changed(window.0);
    assert!(matches!(
        resolve_rule_row(&state, IDC_RULES_SYSTEM, 0),
        Some(RuleTarget::Override { name, .. }) if name == "B 中文 system"
    ));
    // Until the hidden page refreshes, even its old row must resolve to its
    // original rule. The text currently in the edit is not an index.
    assert!(state.rows_dirty[5].get());
    assert!(matches!(
        resolve_rule_row(&state, IDC_RULES_CUSTOM, 0),
        Some(RuleTarget::Override { name, .. }) if name == "A"
    ));
    visit(5);
    assert!(!state.rows_dirty[5].get());
    assert!(matches!(
        resolve_rule_row(&state, IDC_RULES_CUSTOM, 0),
        Some(RuleTarget::Override { name, .. }) if name == "B 中文 preset"
    ));
    assert!(matches!(
        resolve_rule_row(&state, IDC_RULES_CUSTOM, 1),
        Some(RuleTarget::CustomUser(1))
    ));
    assert!(resolve_rule_row(&state, IDC_RULES_CUSTOM, 2).is_none());
    unsafe {
        SetWindowTextW(edit, w!("")).unwrap();
    }
    on_search_changed(window.0);
    visit(4);
    assert_eq!(listview_item_text(system, 0, 0).as_deref(), Some("A"));
    unsafe {
        SetWindowLongPtrW(window.0, GWLP_USERDATA, 0);
    }
}

#[test]
fn connection_highlight_tracks_filtered_sorted_rows_and_recovers_after_state_change() {
    use super::super::connections::{Connection, Endpoint, Protocol};
    use super::super::theme;
    use windows::Win32::Foundation::COLORREF;
    let (state, _) = prompt_test_state();
    state.app.settings.borrow_mut().use_network_resolution = false;
    let window = TestWindow::new();
    let lv = window.listview(IDC_NETWORK);
    state.listviews[6].set(lv);
    theme::apply_mode(window.0, ThemeMode::Light);
    let row = |name: &str, port, status| Connection {
        process: name.into(), pid: 123,
        local: Endpoint { ip: [192, 0, 2, 10].into(), port },
        remote: Endpoint { ip: [203, 0, 113, 5].into(), port: 443 },
        protocol: Protocol::Tcp, state: status,
        direction: Default::default(),
        download_speed: 0, upload_speed: 0, total_bytes: 0, has_stats: false,
    };
    state.network_snapshot.borrow_mut().connections = vec![
        row("app-b.exe", 3000, "ESTABLISHED"),
        row("hidden.exe", 1000, "TIME_WAIT"),
        row("app-a.exe", 2000, "CLOSED"),
    ];
    *state.search_text.borrow_mut() = "app-".into();
    state.network_sort.set(NetworkSortState { column: 3, ascending: true });
    let refresh = || {
        state.connections_dirty.set(true);
        populate_connections_tab(&state);
    };
    let fill = |index: i32| {
        let mut draw = NMLVCUSTOMDRAW::default();
        draw.nmcd.hdr.hwndFrom = lv;
        draw.nmcd.hdr.idFrom = IDC_NETWORK as usize;
        draw.nmcd.hdr.code = NM_CUSTOMDRAW;
        draw.nmcd.dwDrawStage = CDDS_ITEMPREPAINT;
        draw.nmcd.dwItemSpec = index as usize;
        draw.nmcd.lItemlParam = LPARAM(listview_item_param(lv, index).unwrap());
        let result = on_connection_custom_draw(&state, LPARAM(&mut draw as *mut _ as isize));
        (result.0 == CDRF_NEWFONT as isize).then_some(draw.clrTextBk)
    };
    refresh();
    assert_eq!(listview_item_param(lv, 0), Some(1));
    assert_eq!(listview_item_param(lv, 1), Some(2));
    assert_eq!(fill(0), None);
    assert_eq!(fill(1), Some(COLORREF(0x00ffefe0)));
    assert_eq!(listview_item_text(lv, 1, 8).as_deref(), Some("—"));
    assert_eq!(listview_item_text(lv, 1, 9).as_deref(), Some("ESTABLISHED"));
    for column in 10..=12 {
        assert_eq!(listview_item_text(lv, 1, column).as_deref(), Some(""));
    }
    state.network_snapshot.borrow_mut().connections[0].state = "RECENT";
    refresh();
    assert_eq!(listview_item_text(lv, 1, 9).unwrap(), t!("column.recent"));
    assert_eq!(fill(1), None);
    state.network_snapshot.borrow_mut().connections[0].state = "TIME_WAIT";
    refresh();
    assert_eq!(fill(1), None);
    state.network_snapshot.borrow_mut().connections[0].state = "ESTABLISHED";
    refresh();
    assert_eq!(fill(1), Some(COLORREF(0x00ffefe0)));
    state.network_sort.set(NetworkSortState { column: 3, ascending: false });
    refresh();
    assert_eq!(fill(0), Some(COLORREF(0x00ffefe0)));
    assert_eq!(fill(1), None);
    state.app.settings.borrow_mut().highlight_connection = false;
    assert_eq!(fill(0), None);
    state.app.settings.borrow_mut().highlight_connection = true;
    theme::apply_mode(window.0, ThemeMode::Dark);
    assert_eq!(fill(0), Some(COLORREF(0x00613c18)));
    select_only_row(lv, 0);
    assert_eq!(fill(0), None);
}

#[test]
fn network_refresh_keeps_filtered_source_indices_and_clears_stale_rates() {
    use super::super::connections::{Connection, Endpoint, Protocol};
    let (state, _) = prompt_test_state();
    let window = TestWindow::new();
    let lv = window.listview(IDC_NETWORK);
    state.listviews[6].set(lv);
    let connection = |process: &str, pid, port| Connection {
        process: process.to_owned(),
        direction: Default::default(),
        pid,
        local: Endpoint { ip: [192, 0, 2, 1].into(), port },
        remote: Endpoint { ip: [192, 0, 2, 2].into(), port: 443 },
        protocol: Protocol::Tcp,
        state: "ESTABLISHED",
        download_speed: 10,
        upload_speed: 20,
        total_bytes: 30,
        has_stats: true,
    };
    state.network_snapshot.borrow_mut().connections = vec![
        connection("hidden.exe", 1, 1000),
        connection("shown.exe", 2, 2000),
    ];
    let path = std::path::PathBuf::from(r"C:\Example\shown.exe");
    state.network_snapshot.borrow_mut().process_paths.insert(2, path.display().to_string());
    *state.search_text.borrow_mut() = "shown".into();
    populate_connections_tab(&state);
    assert_eq!(listview_item_param(lv, 0), Some(1));
    let row_image = || {
        let mut item = LVITEMW { mask: LVIF_IMAGE, ..Default::default() };
        let ok = unsafe { SendMessageW(lv, LVM_GETITEM, WPARAM(0), LPARAM(&mut item as *mut _ as isize)) };
        assert_ne!(ok.0, 0);
        item.iImage
    };
    let generic = super::super::app_icons::program_icon();
    assert!(generic > 0);
    assert_eq!(row_image(), generic);
    let exe = std::env::current_exe().unwrap();
    let actual = super::super::app_icons::file_icons(vec![exe.clone()])[&exe];
    assert!(actual > 0 && actual != generic);
    apply_file_icons(&state, [(std::path::PathBuf::from(r"D:\Other\shown.exe"), actual)].into());
    assert_eq!(row_image(), generic, "a basename must not select the icon");
    apply_file_icons(&state, [(path.clone(), actual)].into());
    assert_eq!(row_image(), actual);
    assert!(state.app_icon_cache.pending().is_empty());
    assert_eq!(listview_item_text(lv, 0, 8).as_deref(), Some("—"));
    assert!(!listview_item_text(lv, 0, 10).unwrap().is_empty());
    select_only_row(lv, 0);
    state.widths_dirty[6].set(false);
    for _ in 0..100 {
        state.connections_dirty.set(true);
        populate_connections_tab(&state);
    }
    assert!(!state.widths_dirty[6].get(), "identical samples triggered a new scan");
    {
        let mut snapshot = state.network_snapshot.borrow_mut();
        snapshot.connections[1].has_stats = false;
        snapshot.connections[1].direction = crate::gui::connections::FlowDirection::Inbound;
        snapshot.connections[1].state = "CLOSED";
    }
    state.connections_dirty.set(true);
    populate_connections_tab(&state);
    assert_eq!(first_selected_row(lv), 0);
    assert_eq!(listview_item_text(lv, 0, 8).unwrap(), t!("direction.inbound"));
    assert_eq!(listview_item_text(lv, 0, 9).as_deref(), Some("CLOSED"));
    for col in 10..=12 {
        assert_eq!(listview_item_text(lv, 0, col).as_deref(), Some(""));
    }
    state.network_snapshot.borrow_mut().connections.remove(0);
    state.connections_dirty.set(true);
    populate_connections_tab(&state);
    assert_eq!(listview_item_param(lv, 0), Some(0));
    assert_eq!(state.connections.borrow()[0].pid, 2);
    assert_eq!(first_selected_row(lv), 0);
    assert_eq!(row_image(), actual);
    inventory::invalidate(&state);
    populate_connections_tab(&state);
    assert_eq!(row_image(), generic);
    assert_eq!(state.app_icon_cache.pending(), vec![path]);
}

fn log_test_event(id: usize) -> crate::wfp::events::NetEvent {
    use crate::wfp::events::{NetEvent, NetEventDetails};
    NetEvent::Drop(NetEventDetails {
        timestamp: std::time::SystemTime::UNIX_EPOCH,
        local_addr: None,
        local_port: None,
        remote_addr: None,
        remote_port: None,
        protocol: Some(6),
        app_path: Some(format!("app-{id}.exe")),
        direction: None,
        filter_id: Some(id as u64),
    })
}

#[test]
fn empty_event_page_follows_ui_recording_source_and_search() {
    let (state, _) = prompt_test_state();
    assert_eq!(empty_log_message(&state), "status.log_disabled");
    state.app.settings.borrow_mut().enable_log = false;
    assert_eq!(empty_log_message(&state), "status.log_disabled");
    state.app.settings.borrow_mut().enable_ui_log = true;
    assert_eq!(empty_log_message(&state), "status.log_unavailable");
    let (_tx, rx) = std::sync::mpsc::channel();
    *state.event_rx.borrow_mut() = Some(rx);
    assert_eq!(empty_log_message(&state), "status.log_waiting");
    *state.search_text.borrow_mut() = "nothing".to_owned();
    state.event_log.borrow_mut().push_back(log_test_event(1));
    assert_eq!(empty_log_message(&state), "status.log_no_matches");
    state.search_text.borrow_mut().clear();
    state.event_log.borrow_mut().clear();
    assert_eq!(empty_log_message(&state), "status.log_waiting");
}

#[test]
fn log_ring_retains_selection_and_event_identity_through_wrap_and_search() {
    use crate::wfp::events::NetEvent;
    let (state, _) = prompt_test_state();
    let window = TestWindow::new();
    let lv = window.listview(IDC_LOG);
    state.listviews[7].set(lv);
    state.log_head.set(usize::MAX - 2);
    let append = |event| {
        append_ui_event(&state.log_head, &mut state.event_log.borrow_mut(), event);
    };
    append(NetEvent::Other(0));
    for i in 1..EVENT_LOG_CAP {
        append(log_test_event(i));
    }
    populate_log_tab(&state);
    assert_eq!(log_event_index(&state, lv, 0), Some(1));
    select_only_row(lv, 3);
    let selected_id = listview_item_param(lv, 3);
    unsafe {
        let _ = ShowWindow(lv, SW_SHOW);
        SendMessageW(lv, LVM_ENSUREVISIBLE, WPARAM(123), LPARAM(0));
        SendMessageW(lv, LVM_SCROLL, WPARAM(90), LPARAM(0));
    }
    let top = || unsafe { SendMessageW(lv, LVM_GETTOPINDEX, WPARAM(0), LPARAM(0)).0 as i32 };
    assert!(top() > 3);
    let top_id = listview_item_param(lv, top());
    let horizontal = unsafe { GetScrollPos(lv, SB_HORZ) };
    append(NetEvent::Other(0));
    append(log_test_event(EVENT_LOG_CAP + 1));
    populate_log_tab(&state);
    assert_eq!(first_selected_row(lv), 2);
    assert_eq!(listview_item_param(lv, top()), top_id);
    assert_eq!(unsafe { GetScrollPos(lv, SB_HORZ) }, horizontal);
    assert_eq!(listview_item_param(lv, 2), selected_id);
    assert_eq!(log_event_index(&state, lv, 2), Some(2));
    assert_eq!(listview_item_text(lv, 2, 0).as_deref(), Some("3"));
    assert_eq!(listview_item_text(lv, 2, 11).as_deref(), Some("4"));
    let last = EVENT_LOG_CAP as i32 - 2;
    assert_eq!(log_event_index(&state, lv, last), Some(EVENT_LOG_CAP - 1));
    state.widths_dirty[7].set(false);
    for _ in 0..1_000 {
        populate_log_tab(&state);
    }
    assert!(!state.widths_dirty[7].get(), "unchanged log was measured again");

    *state.search_text.borrow_mut() = "app-4.".to_owned();
    state.rows_dirty[7].set(true);
    populate_log_tab(&state);
    assert_eq!(first_selected_row(lv), 0);
    assert_eq!(log_event_index(&state, lv, 0), Some(2));
    assert_eq!(listview_item_param(lv, 1), None);
    append(log_test_event(5000));
    populate_log_tab(&state);
    assert_eq!(listview_item_text(lv, 0, 0).as_deref(), Some("2"));
    assert_eq!(log_event_index(&state, lv, 0), Some(1));
    // Replace the entire ring while the page is hidden. A new event with
    // identical text must not inherit the selection of the expired event.
    for _ in 0..EVENT_LOG_CAP {
        append(NetEvent::Other(0));
    }
    append(log_test_event(4));
    populate_log_tab(&state);
    assert_eq!(first_selected_row(lv), -1);
    assert_eq!(log_event_index(&state, lv, 0), Some(EVENT_LOG_CAP - 1));
}

/// Measure the synchronous UI work to revisit a populated page and to
/// render a batch into a full ring. The reference forces the current full
/// refill and exact column scan. It does not emulate older code's duplicate
/// autosize, nine text reads per log identity, or previous per-cell reads.
/// The parent is hidden: timings exclude paint-to-screen, WFP, DNS, file
/// logging, network capture and starting the application.
#[test]
#[ignore = "offline native UI benchmark, run alone with --ignored --nocapture --test-threads=1"]
fn benchmark_log_hot_tabs_and_rollover() {
    use std::time::Instant;
    const WARMUP: usize = 3;
    const N: usize = 31;
    const BATCH: usize = 8;

    fn report(label: &str, mut ns: Vec<u128>, events_per_sample: usize) {
        ns.sort_unstable();
        let total_ns: u128 = ns.iter().sum();
        let percentile = |pct: usize| ns[(ns.len() * pct).div_ceil(100) - 1] as f64 / 1000.0;
        eprintln!(
            "{label} samples={} rows={} p50_us={:.3} p95_us={:.3} total_ns={} events={} events_per_s={:.1}",
            ns.len(),
            EVENT_LOG_CAP,
            percentile(50),
            percentile(95),
            total_ns,
            ns.len() * events_per_sample,
            (ns.len() * events_per_sample) as f64 * 1e9 / total_ns.max(1) as f64,
        );
    }

    for full in [true, false] {
        let (state, _) = prompt_test_state();
        let window = TestWindow::new();
        let tab = create_tab_control(window.0).unwrap();
        insert_tabs(tab).unwrap();
        state.tab.set(tab);
        state.status.set(create_status_bar(window.0).unwrap());
        state.listviews[4].set(window.listview(IDC_RULES_SYSTEM));
        let lv = window.listview(IDC_LOG);
        state.listviews[7].set(lv);
        state.initializing.set(false);
        {
            let mut settings = state.app.settings.borrow_mut();
            settings.autosize_columns = true;
            settings.manual_columns[7].clear();
            settings.use_network_resolution = false;
        }
        unsafe {
            SetWindowLongPtrW(window.0, GWLP_USERDATA, &state as *const _ as isize);
        }
        let visit = |slot| {
            unsafe {
                SendMessageW(tab, TCM_SETCURSEL, WPARAM(slot), LPARAM(0));
            }
            on_tab_change(window.0);
        };
        let mut visits = Vec::with_capacity(N);
        let mut batches = Vec::with_capacity(N);
        state.event_log.borrow_mut().extend((0..EVENT_LOG_CAP).map(log_test_event));
        visit(7);
        assert!(!state.widths_dirty[7].get());
        for sample in 0..WARMUP + N {
            visit(4);
            if full {
                state.rows_dirty[7].set(true);
            }
            let started = Instant::now();
            visit(7);
            let elapsed = started.elapsed().as_nanos();
            if sample >= WARMUP {
                visits.push(elapsed);
            }

            let first_id = EVENT_LOG_CAP + sample * BATCH;
            let batch: Vec<_> = (first_id..first_id + BATCH).map(log_test_event).collect();
            if full {
                state.rows_dirty[7].set(true);
            }
            let started = Instant::now();
            {
                let mut log = state.event_log.borrow_mut();
                for event in batch {
                    append_ui_event(&state.log_head, &mut log, event);
                }
            }
            populate_log_tab(&state);
            update_item_count(&state, 7);
            let elapsed = started.elapsed().as_nanos();
            if sample >= WARMUP {
                batches.push(elapsed);
            }
            let last = EVENT_LOG_CAP as i32 - 1;
            assert_eq!(log_event_index(&state, lv, last), Some(last as usize));
            assert_eq!(
                listview_item_text(lv, last, 11),
                Some((first_id + BATCH - 1).to_string())
            );
            assert_eq!(listview_item_text(lv, 0, 0).as_deref(), Some("1"));
            assert_eq!(listview_item_text(lv, 0, 11), Some(((sample + 1) * BATCH).to_string()));
        }
        let mode = if full { "full" } else { "incremental" };
        report(&format!("log_visit_{mode}"), visits, 0);
        report(&format!("log_rollover_{mode}"), batches, BATCH);
        unsafe {
            SetWindowLongPtrW(window.0, GWLP_USERDATA, 0);
        }
    }
}

#[test]
fn native_refill_keeps_hidden_tabs_hidden_and_preserves_user_state() {
    let window = TestWindow::new();
    let active = window.listview(IDC_NETWORK);
    let hidden = window.listview(IDC_LOG);
    rows(active, 0..40);
    rows(hidden, 0..5);
    unsafe {
        ShowWindow(active, SW_SHOW);
    }

    for _ in 0..3 {
        let snapshot = begin_listview_refill(hidden);
        rows(hidden, 0..5);
        end_listview_refill(hidden, snapshot, 5);
        assert_eq!(
            unsafe { GetWindowLongW(hidden, GWL_STYLE) } as u32 & WS_VISIBLE.0,
            0,
            "refreshing a background tab must not expose it above the active tab"
        );
    }

    let flags = LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0 | LVIS_FOCUSED.0);
    let selection = LVITEMW {
        stateMask: flags,
        state: flags,
        ..Default::default()
    };
    unsafe {
        SendMessageW(
            active,
            LVM_SETITEMSTATE,
            WPARAM(10),
            LPARAM(&selection as *const _ as isize),
        );
        SendMessageW(active, LVM_ENSUREVISIBLE, WPARAM(25), LPARAM(0));
        SendMessageW(active, LVM_SCROLL, WPARAM(250), LPARAM(0));
    }
    let horizontal = unsafe { GetScrollPos(active, SB_HORZ) };
    assert!(horizontal > 0);
    let snapshot = begin_listview_refill(active);
    let top_key = snapshot.top_key.clone();
    assert!(snapshot.top > 0);
    rows(active, (0..40).rev());
    end_listview_refill(active, snapshot, 40);
    assert_ne!(
        unsafe { GetWindowLongW(active, GWL_STYLE) } as u32 & WS_VISIBLE.0,
        0
    );
    assert_eq!(
        selected_rows(active, -1),
        vec![29],
        "selection follows process-10 through sorting"
    );
    assert_eq!(
        unsafe {
            SendMessageW(
                active,
                LVM_GETITEMSTATE,
                WPARAM(29),
                LPARAM(LVIS_FOCUSED.0 as isize),
            )
        }
        .0 as u32,
        LVIS_FOCUSED.0
    );
    assert_eq!(unsafe { GetScrollPos(active, SB_HORZ) }, horizontal);
    let top = unsafe { SendMessageW(active, LVM_GETTOPINDEX, WPARAM(0), LPARAM(0)) }.0 as usize;
    assert_eq!(
        row_identities(active).get(top),
        top_key.as_ref(),
        "scroll anchor follows its row"
    );

    // If the selected connection disappears, don't transfer selection to the
    // unrelated connection that happens to occupy the same index.
    let snapshot = begin_listview_refill(active);
    rows(active, (0..40).filter(|id| *id != 10));
    end_listview_refill(active, snapshot, 39);
    assert!(selected_rows(active, -1).is_empty());
}

#[test]
fn native_column_layouts_round_trip_all_views_and_dpi() {
    let window = TestWindow::new();
    let mut settings = super::super::settings::Settings::default();
    for (slot, id) in TAB_LISTVIEW_IDS.iter().copied().enumerate() {
        let lv = window.listview(id);
        let count = listview_column_count(lv) as usize;
        if slot == 0 {
            assert_eq!(count, 9);
            let defaults = ColumnLayout::capture(lv, count, 96).unwrap();
            assert_eq!(defaults.order, super::super::column_layout::APPS_ORDER);
        } else if matches!(slot, 1 | 2) {
            assert_eq!(count, 2);
        }
        let layout = ColumnLayout {
            widths: (0..count)
                .map(|c| 100 + slot as i32 * 20 + c as i32 * 10)
                .collect(),
            order: (0..count as i32).rev().collect(),
        };
        layout.apply(lv, count, 144);
        assert_eq!(ColumnLayout::capture(lv, count, 144), Some(layout.clone()));
        settings.column_layouts[slot] = Some(layout);
        settings.manual_columns[slot] = (0..count).map(|col| col % 2 == 0).collect();
    }
    let path = std::env::temp_dir().join(format!(
        "amwall-layout-regression-{}.txt",
        std::process::id()
    ));
    settings.save(&path).unwrap();
    let loaded = super::super::settings::Settings::load(&path);
    std::fs::remove_file(path).unwrap();
    assert_eq!(loaded, settings);
    for (slot, id) in TAB_LISTVIEW_IDS.iter().copied().enumerate() {
        let lv = window.listview(id);
        let layout = loaded.column_layouts[slot].as_ref().unwrap();
        layout.apply(lv, layout.widths.len(), 192);
        assert_eq!(
            ColumnLayout::capture(lv, layout.widths.len(), 192).as_ref(),
            Some(layout)
        );
        assert_eq!(
            unsafe { SendMessageW(lv, LVM_GETCOLUMNWIDTH, WPARAM(0), LPARAM(0)) }.0 as i32,
            layout.widths[0] * 2
        );
    }
}

#[test]
fn menu_bar_has_four_groups_and_one_toolbar_settings_entry() {
    use windows::Win32::UI::Controls::{TB_COMMANDTOINDEX, TB_GETBUTTON, TB_BUTTONCOUNT, TBBUTTON};
    use windows::Win32::UI::Input::KeyboardAndMouse::VK_F5;
    use windows::Win32::UI::WindowsAndMessaging::{
        ACCEL, CopyAcceleratorTableW, FVIRTKEY, GetMenuItemCount, GetMenuState, GetMenuStringW,
        GetSubMenu, IsMenu, LoadAcceleratorsW, MF_BYPOSITION,
    };
    let window = TestWindow::new();
    attach_main_menu(window.0).unwrap();
    let controls = toolbar::create(window.0, 96).unwrap();
    let menu = unsafe { GetMenu(window.0) };
    assert_eq!(unsafe { GetMenuItemCount(menu) }, 4);
    let keys = ["menu.file", "menu.edit", "menu.view", "menu.help"];
    for (i, key) in keys.iter().enumerate() {
        let mut label = [0u16; 128];
        let len = unsafe { GetMenuStringW(menu, i as u32, Some(&mut label), MF_BYPOSITION) };
        assert!(len > 0);
        assert_eq!(String::from_utf16_lossy(&label[..len as usize]).trim(), t!(*key));
        assert!(unsafe { GetMenuItemCount(GetSubMenu(menu, i as i32)) } > 0);
    }
    assert_eq!(unsafe { GetMenuState(menu, IDM_SETTINGS as u32, MF_BYCOMMAND) }, u32::MAX);
    // Reload is an explicit File operation. Read the actual F5 resource
    // without translating keystrokes or invoking either menu item.
    for (group, expected, absent) in [
        (0, IDM_RELOAD_PROFILE, IDM_REFRESH),
        (1, IDM_REFRESH, IDM_RELOAD_PROFILE),
        (1, IDM_SELECT_ALL, IDM_RELOAD_PROFILE),
    ] {
        let submenu = unsafe { GetSubMenu(menu, group) };
        assert_ne!(unsafe { GetMenuState(submenu, expected as u32, MF_BYCOMMAND) }, u32::MAX);
        assert_eq!(unsafe { GetMenuState(submenu, absent as u32, MF_BYCOMMAND) }, u32::MAX);
    }
    unsafe {
        let module = GetModuleHandleW(PCWSTR::null()).unwrap();
        let table = LoadAcceleratorsW(module, PCWSTR(300usize as *const u16)).unwrap();
        let len = CopyAcceleratorTableW(table, None);
        assert!(len > 0);
        let mut keys = vec![ACCEL::default(); len as usize];
        assert_eq!(CopyAcceleratorTableW(table, Some(&mut keys)), len);
        let f5 = keys.iter().filter(|key| key.fVirt == FVIRTKEY && key.key == VK_F5.0);
        assert_eq!(f5.map(|key| key.cmd).collect::<Vec<_>>(), [IDM_REFRESH]);
        assert!(keys.iter().all(|key| key.cmd != IDM_RELOAD_PROFILE));
    }
    let bar = controls.toolbar;
    let count = unsafe { SendMessageW(bar, TB_BUTTONCOUNT, WPARAM(0), LPARAM(0)) }.0;
    let mut settings = 0;
    for i in 0..count {
        let mut button = TBBUTTON::default();
        assert_ne!(unsafe {
            SendMessageW(bar, TB_GETBUTTON, WPARAM(i as usize), LPARAM(&mut button as *mut _ as isize))
        }.0, 0);
        if button.idCommand == IDM_SETTINGS as i32 { settings += 1; }
    }
    assert_eq!(settings, 1);
    assert_ne!(unsafe { SendMessageW(bar, TB_COMMANDTOINDEX, WPARAM(IDM_SETTINGS as usize), LPARAM(0)) }.0, -1);
    assert_ne!(unsafe { SendMessageW(bar, TB_COMMANDTOINDEX, WPARAM(IDM_REFRESH as usize), LPARAM(0)) }.0, -1);
    assert_eq!(unsafe { SendMessageW(bar, TB_COMMANDTOINDEX, WPARAM(IDM_RELOAD_PROFILE as usize), LPARAM(0)) }.0, -1);
    for id in [IDM_AUTOSIZECOLUMNS_CHK, IDM_SHOWFILENAMESONLY_CHK, IDM_SHOWSEARCHBAR_CHK] {
        for checked in [true, false] {
            set_menu_check(window.0, id, checked);
            let flags = unsafe { GetMenuState(menu, id as u32, MF_BYCOMMAND) };
            assert_ne!(flags, u32::MAX);
            assert_eq!(flags & MF_CHECKED.0 != 0, checked);
        }
    }
    drop(window);
    assert!(!unsafe { IsMenu(menu) }.as_bool());
}

#[test]
fn refresh_command_preserves_prompts_profile_and_native_rows_on_every_tab() {
    use windows::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};

    unsafe extern "system" fn watch_refills(
        hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM, _: usize, data: usize,
    ) -> LRESULT {
        if msg == LVM_DELETEALLITEMS || (msg == WM_SETREDRAW && wp.0 == 0) {
            // The flag is owned by this UI thread and outlives the test window.
            unsafe { (*(data as *const Cell<bool>)).set(true) };
        }
        unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
    }

    let (state, app) = prompt_test_state();
    let refilled = Cell::new(false);
    let window = TestWindow::new();
    let tab = create_tab_control(window.0).unwrap();
    insert_tabs(tab).unwrap();
    state.tab.set(tab);
    state.status.set(create_status_bar(window.0).unwrap());
    update_status_parts(state.status.get(), 800);
    // No WM_CREATE, live inventory, DNS, signature or network workers.
    state.app.settings.borrow_mut().use_network_resolution = false;
    assert!(state.signed_tx.borrow().is_none() && state.network_worker.borrow().is_none());
    for (slot, id) in TAB_LISTVIEW_IDS.iter().copied().enumerate() {
        state.listviews[slot].set(window.listview(id));
        state.rows_dirty[slot].set(false);
    }
    let apps = state.listviews[0].get();
    let log = state.listviews[7].get();
    rows(apps, [41, 42]);
    state.event_log.borrow_mut().extend([log_test_event(1), log_test_event(2)]);
    populate_log_tab(&state);
    select_only_row(apps, 1);
    select_only_row(log, 1);
    reserve_test_prompt(&state, &app, 7);
    let profile = state.app.profile.borrow().clone();
    state.initializing.set(false);
    unsafe {
        SetWindowLongPtrW(window.0, GWLP_USERDATA, &state as *const _ as isize);
        for lv in &state.listviews {
            assert!(SetWindowSubclass(
                lv.get(), Some(watch_refills), 1, &refilled as *const _ as usize,
            ).as_bool());
        }
    }
    for (round, notification) in [0, 1, 0, 1].into_iter().enumerate() {
        // A waiting event must remain invisible until the event page itself
        // is refreshed. Its existing rows should survive the incremental append.
        let previous = 2 + round;
        state.event_log.borrow_mut().push_back(log_test_event(previous + 1));
        for slot in 0..TAB_LISTVIEW_IDS.len() {
            unsafe { SendMessageW(tab, TCM_SETCURSEL, WPARAM(slot), LPARAM(0)) };
            on_command(window.0, u32::from(IDM_REFRESH), notification);
            assert!(!refilled.get(), "slot {slot} rebuilt or froze a list");
            let count = unsafe { SendMessageW(log, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0;
            assert_eq!(count as usize, previous + usize::from(slot == 7));
            for (lv, source) in [(apps, 42), (log, 1)] {
                assert_eq!(selected_rows(lv, -1), [1]);
                assert_eq!(listview_item_param(lv, 1), Some(source));
            }
            assert_eq!(*state.app.profile.borrow(), profile);
            let pending = state.pending_prompts.borrow();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[&app.path].id, 7);
            assert_eq!(pending[&app.path].app, app);
        }
    }
    unsafe { SetWindowLongPtrW(window.0, GWLP_USERDATA, 0) };
}

#[test]
fn native_toolbar_wrap_uses_its_real_rectangle() {
    let window = TestWindow::new();
    let controls = toolbar::create(window.0, 96).unwrap();
    let wide_height = toolbar::layout(controls.toolbar, 1200);
    let narrow_height = toolbar::layout(controls.toolbar, 300);
    assert!(
        narrow_height > wide_height,
        "buttons must wrap at narrow widths"
    );
    for width in [1000, 450, 300, 700, 1200] {
        let height = toolbar::layout(controls.toolbar, width);
        let mut rect = RECT::default();
        unsafe {
            GetClientRect(controls.toolbar, &mut rect).unwrap();
        }
        assert_eq!(rect.right, width);
        assert_eq!(rect.bottom, height);
        assert_eq!(height, toolbar::toolbar_layout_height(controls.toolbar));
    }
}

#[test]
fn header_hover_invalidates_only_changed_columns_after_reorder() {
    use crate::gui::theme;
    use windows::Win32::Graphics::Gdi::{GetUpdateRect, ValidateRect};
    use windows::Win32::UI::Controls::{HDM_GETITEMRECT, NMLISTVIEW, WM_MOUSELEAVE};
    use windows::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
    use windows::Win32::UI::WindowsAndMessaging::{
        GWL_EXSTYLE, GetSystemMetrics, SM_XVIRTUALSCREEN, SW_SHOWNOACTIVATE,
        WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    };

    // Observe the genuine sort notification without dispatching any app commands.
    unsafe extern "system" fn observe_click(
        hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM, _: usize, _: usize,
    ) -> LRESULT {
        if msg == WM_NOTIFY && lp.0 != 0 && unsafe { (*(lp.0 as *const NMHDR)).code } == LVN_COLUMNCLICK {
            let column = unsafe { (*(lp.0 as *const NMLISTVIEW)).iSubItem };
            unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, column as isize) };
        }
        unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
    }

    let window = TestWindow::new();
    let lv = window.listview(IDC_NETWORK);
    let header = HWND(unsafe { SendMessageW(lv, LVM_GETHEADER, WPARAM(0), LPARAM(0)) }.0);
    assert_ne!(header.0, 0);
    // Hidden ancestors discard invalidations. Keep this test off the virtual
    // desktop with no activation, taskbar entry or system pointer movement.
    unsafe {
        SetWindowLongPtrW(window.0, GWL_EXSTYLE, (WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW).0 as isize);
        MoveWindow(window.0, GetSystemMetrics(SM_XVIRTUALSCREEN) - 800, 0, 640, 350, false).unwrap();
        assert!(SetWindowSubclass(window.0, Some(observe_click), 1, 0).as_bool());
        let _ = ShowWindow(lv, SW_SHOWNOACTIVATE);
        let _ = ShowWindow(window.0, SW_SHOWNOACTIVATE);
    }
    let send = |msg, wp, lp| unsafe { SendMessageW(header, msg, WPARAM(wp), LPARAM(lp)) }.0;
    let column_rect = |column: i32| {
        let mut rect = RECT::default();
        assert_ne!(send(HDM_GETITEMRECT, column as usize, &mut rect as *mut _ as isize), 0);
        rect
    };
    let point = |rect: RECT, dx: i32| {
        let x = (rect.left + rect.right) / 2 + dx;
        let y = (rect.top + rect.bottom) / 2;
        (x | (y << 16)) as isize
    };
    let take_update = || unsafe {
        let mut rect = RECT::default();
        let changed = GetUpdateRect(header, Some(&mut rect), false).as_bool();
        let _ = ValidateRect(header, None);
        changed.then_some(rect)
    };
    let expect_update = |expected: RECT| {
        let actual = take_update().expect("missing header hover update");
        // Native hot borders may extend slightly beyond the column divider.
        assert!(
            (actual.left - expected.left).abs() <= 6 && (actual.right - expected.right).abs() <= 6,
            "header update {actual:?} should cover only {expected:?}"
        );
    };
    let count = listview_column_count(lv) as usize;
    let original = ColumnLayout::capture(lv, count, 96).unwrap();
    let mut reordered = original.clone();
    reordered.widths[1] += 17;
    reordered.order.swap(1, 2);
    for dark in [false, true] {
        theme::apply(window.0, dark);
        assert_eq!(theme::is_dark(header), dark);
        for layout in [&original, &reordered] {
            layout.apply(lv, count, 96);
            let a = column_rect(layout.order[1]);
            let b = column_rect(layout.order[2]);
            assert_eq!(a.right, b.left);
            send(WM_MOUSELEAVE, 0, 0);
            take_update();
            send(WM_MOUSEMOVE, 0, point(a, 0));
            expect_update(a);
            for i in 0..200 {
                send(WM_MOUSEMOVE, 0, point(a, i % 9 - 4));
            }
            assert_eq!(take_update(), None, "motion inside one header caused repaints");
            send(WM_MOUSEMOVE, 0, point(b, 0));
            expect_update(RECT { right: b.right, ..a });
            send(WM_MOUSELEAVE, 0, 0);
            expect_update(b);

            unsafe { SetWindowLongPtrW(window.0, GWLP_USERDATA, -1) };
            send(WM_LBUTTONDOWN, 1, point(a, 0));
            send(WM_LBUTTONUP, 0, point(a, 0));
            assert_eq!(unsafe { GetWindowLongPtrW(window.0, GWLP_USERDATA) }, layout.order[1] as isize);
            assert_eq!(ColumnLayout::capture(lv, count, 96).as_ref(), Some(layout));
        }
    }
}

/// Route only persistence messages in this fixture. In particular WM_CREATE,
/// WM_DESTROY and firewall/event timer handlers never run.
unsafe extern "system" fn persistence_parent_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id: usize,
    _data: usize,
) -> LRESULT {
    if msg == WM_SAVE_COLUMN_LAYOUT || (msg == WM_TIMER && wparam.0 == TIMER_SAVE_COLUMNS) {
        unsafe { wnd_proc(hwnd, msg, wparam, lparam) }
    } else {
        unsafe { windows::Win32::UI::Shell::DefSubclassProc(hwnd, msg, wparam, lparam) }
    }
}

#[test]
fn native_header_changes_save_after_commit_and_survive_auto_refresh() {
    use std::cell::RefCell;
    use windows::Win32::UI::Controls::{
        HDN_ENDDRAG, LVM_SETCOLUMNORDERARRAY, LVM_SETCOLUMNWIDTH, NMHEADERW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{DispatchMessageW, MSG, PM_REMOVE, PeekMessageW};
    let window = TestWindow::new();
    let path = std::env::temp_dir().join(format!(
        "amwall-header-regression-{}.txt",
        std::process::id()
    ));
    let app = Box::new(App {
        profile: RefCell::new(super::super::empty_profile()),
        profile_path: RefCell::new(Default::default()),
        internal_profile: super::super::empty_profile(),
        settings: RefCell::new(Default::default()),
        settings_path: RefCell::new(path.clone()),
    });
    let state = WndState::with_net_meter(app, None);
    state.initializing.set(false);
    let lv = window.listview(IDC_NETWORK);
    let count = crate::gui::column_sizing::NETWORK_COLUMNS.len();
    state.listviews[6].set(lv);
    unsafe {
        SetWindowLongPtrW(window.0, GWLP_USERDATA, &state as *const _ as isize);
        let suggested = RECT {
            left: 0,
            top: 0,
            right: 800,
            bottom: 400,
        };
        on_dpi_changed(
            window.0,
            WPARAM(192),
            LPARAM(&suggested as *const _ as isize),
        );
        assert!(
            state.app.settings.borrow().column_layouts[6].is_none(),
            "DPI changes must not mark an unvisited view as initialized"
        );
        assert_eq!(
            SendMessageW(lv, LVM_GETCOLUMNWIDTH, WPARAM(0), LPARAM(0)).0,
            360
        );
        on_dpi_changed(
            window.0,
            WPARAM(96),
            LPARAM(&suggested as *const _ as isize),
        );
        assert!(
            windows::Win32::UI::Shell::SetWindowSubclass(
                window.0,
                Some(persistence_parent_proc),
                1,
                0
            )
            .as_bool()
        );
        assert!(
            windows::Win32::UI::Shell::SetWindowSubclass(lv, Some(listview_header_proc), 1, 0)
                .as_bool()
        );
        // The native header emits ITEMCHANGED, just as it does during a divider drag.
        SendMessageW(lv, LVM_SETCOLUMNWIDTH, WPARAM(0), LPARAM(375));
        let header = HWND(SendMessageW(lv, LVM_GETHEADER, WPARAM(0), LPARAM(0)).0);
        let mut item = windows::Win32::UI::Controls::HDITEMW {
            mask: windows::Win32::UI::Controls::HDI_ORDER,
            iOrder: count as i32 - 1,
            ..Default::default()
        };
        let notice = NMHEADERW {
            hdr: NMHDR {
                hwndFrom: header,
                idFrom: 0,
                code: HDN_ENDDRAG,
            },
            pitem: &mut item,
            ..Default::default()
        };
        // ENDDRAG arrives before the control commits the new order.
        SendMessageW(
            lv,
            WM_NOTIFY,
            WPARAM(0),
            LPARAM(&notice as *const _ as isize),
        );
        let order: Vec<i32> = (0..count as i32).rev().collect();
        SendMessageW(
            lv,
            LVM_SETCOLUMNORDERARRAY,
            WPARAM(count),
            LPARAM(order.as_ptr() as isize),
        );
        let mut msg = MSG::default();
        let mut saves = 0;
        while PeekMessageW(
            &mut msg,
            window.0,
            WM_SAVE_COLUMN_LAYOUT,
            WM_SAVE_COLUMN_LAYOUT,
            PM_REMOVE,
        )
        .as_bool()
        {
            DispatchMessageW(&msg);
            saves += 1;
        }
        assert!(saves > 0, "header notifications must reach persistence");
        SendMessageW(window.0, WM_TIMER, WPARAM(TIMER_SAVE_COLUMNS), LPARAM(0));
        let _ = KillTimer(window.0, TIMER_SAVE_COLUMNS);
    }
    let loaded = super::super::settings::Settings::load(&path);
    let layout = loaded.column_layouts[6]
        .as_ref()
        .expect("saved connections layout");
    assert_eq!(layout.widths[0], 375);
    assert_eq!(layout.order, (0..count as i32).rev().collect::<Vec<_>>());
    autosize_listview_slot(&state, 6);
    let refreshed = ColumnLayout::capture(lv, count, 96).unwrap();
    assert_eq!(
        refreshed.widths[0], layout.widths[0],
        "refresh must respect manual width"
    );
    assert_eq!(
        refreshed.order, layout.order,
        "refresh must respect column order"
    );
    assert!(
        loaded.manual_columns[6][0],
        "manual divider change must persist"
    );
    assert!(loaded.manual_columns[6][1..].iter().all(|fixed| !fixed));
    unsafe {
        SetWindowLongPtrW(window.0, GWLP_USERDATA, 0);
        windows::Win32::UI::Shell::RemoveWindowSubclass(window.0, Some(persistence_parent_proc), 1);
    }
    std::fs::remove_file(path).unwrap();
}
