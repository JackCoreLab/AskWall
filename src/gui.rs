// AskWall — Win32 GUI entry point.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.
//
// Direct Win32 via `windows-rs`. Programmatic UI (no .rc files).
// Layout matches upstream simplewall 3.8.7 — same menu structure,
// same eight tabs in the same order, same per-tab columns. See
// `main_window` for the structural rewrite; `app` for the in-memory
// state; `ids` for the IDM_* / IDC_* constants mirrored from
// upstream's resource.h.
//
// `run` enables Per-Monitor v2 DPI awareness up-front so the window
// is sharp on hi-DPI displays (4K @ 200%+ scaling), then drives the
// standard Win32 message loop until WM_QUIT.

pub mod app;
pub mod app_icons;
pub(crate) mod app_metadata;
pub mod app_properties;
pub mod apps_context_menu;
pub mod column_layout;
pub mod column_sizing;
pub mod connect_dialog;
pub mod connections;
pub mod dialogs;
pub mod dns_resolve;
pub mod event_log;
pub mod first_run_wizard;
pub mod font;
mod hash_baseline;
pub mod icons;
pub mod ids;
pub mod listview_groups;
pub mod main_window;
pub mod msg_slab;
pub mod net_log_context_menu;
pub mod net_meter;
mod network_snapshot;
pub mod notification;
mod prompt_checks;
mod refresh_batch;
pub mod rule_editor;
pub mod rules_context_menu;
pub mod services_enum;
pub mod settings;
pub mod settings_dialog;
mod single_instance;
mod snapshot_worker;
pub mod startup;
pub mod theme;
pub mod toolbar;
pub mod tray;
mod trusted_update;
pub mod update_check;
pub mod uwp_enum;
mod window_state;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::Input::KeyboardAndMouse::GetFocus;
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetDlgCtrlID, GetMessageW, LoadAcceleratorsW, MSG, PostQuitMessage,
    TranslateAcceleratorW, TranslateMessage,
};
use windows::core::PCWSTR;

use crate::profile::{self, Profile};
use app::App;

static RESTART_REQUESTED: AtomicBool = AtomicBool::new(false);

/// End the current GUI normally before starting its replacement. In particular,
/// the old window and instance guard must be gone before the new process checks
/// for an existing GUI, or it can activate this window and exit during restart.
/// The caller saves window placement and settings before requesting shutdown.
pub(super) fn request_restart(hwnd: HWND) {
    RESTART_REQUESTED.store(true, Ordering::Relaxed);
    if let Err(error) = unsafe { windows::Win32::UI::WindowsAndMessaging::DestroyWindow(hwnd) } {
        RESTART_REQUESTED.store(false, Ordering::Relaxed);
        eprintln!("AskWall: cannot close the current window for restart: {error}");
    }
}

/// Cached process-elevation check. `IsUserAnAdmin()` is stable for the
/// process lifetime (UAC elevation is decided at launch), so cache it
/// in a `OnceLock`. Used by security gates that must fail safe when
/// AskWall holds the admin token — e.g. refusing to execute a
/// user-writable log viewer, or to write a log outside the data dir.
/// Security audit finding D.
pub(crate) fn is_elevated() -> bool {
    static ELEVATED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ELEVATED.get_or_init(|| {
        use windows::Win32::UI::Shell::IsUserAnAdmin;
        unsafe { IsUserAnAdmin() }.as_bool()
    })
}

fn protection_status_key(active: Option<bool>) -> &'static str {
    match active {
        Some(true) => "status.filters_enabled",
        Some(false) => "status.filters_disabled",
        None => "status.filters_unknown",
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Launch {
    /// A shortcut or the existing task, which starts without arguments.
    Default,
    /// An explicit request to open the GUI, including a language restart.
    Show,
    SignIn,
}

impl Launch {
    fn elevated_arg(self) -> &'static str {
        match self {
            Self::SignIn => startup::LOGIN_ARG,
            Self::Default | Self::Show => "--show",
        }
    }

    fn resolve(self, admin: bool, take_login: impl FnOnce() -> bool) -> Self {
        if self == Self::Default && admin && take_login() { Self::SignIn } else { self }
    }
}

/// Entry point invoked from `main.rs` for GUI launches.
/// Owns the lifetime of the `App` and drives the standard Win32
/// message loop until `WM_QUIT`.
///
/// `default_profile_path` is the same `%APPDATA%\AskWall\profile.xml`
/// path the CLI uses; if the file isn't present yet, the GUI starts
/// with an empty `Profile`.
pub fn run(default_profile_path: PathBuf, launch: Launch) -> ExitCode {
    // Log elevation up front so the user can tell at a glance
    // whether filter-management actions will succeed (admin) or
    // bounce off ERROR_ACCESS_DENIED (user-mode). `IsUserAnAdmin`
    // returns TRUE only when the process is running with the
    // unfiltered admin token under UAC — i.e. true elevation.
    let admin = {
        use windows::Win32::UI::Shell::IsUserAnAdmin;
        let v = unsafe { IsUserAnAdmin() }.as_bool();
        eprintln!(
            "AskWall: starting GUI ({})",
            if v {
                "elevated / admin"
            } else {
                "user mode — filter management + WFP event subscription will fail"
            }
        );
        v
    };

    let launch = launch.resolve(admin, || single_instance::LOGIN_HANDOFF.take());
    if single_instance::handle_existing(admin, launch) {
        return ExitCode::SUCCESS;
    }

    // "Skip UAC warning" silent elevation. When the user has
    // previously enabled this option (one-time UAC prompt to
    // register a Task Scheduler task with RunLevel = HIGHEST),
    // we relaunch ourselves through that task and exit. The new
    // process spawns elevated without a UAC prompt — same trick
    // upstream simplewall uses (`_r_skipuac_run`).
    //
    // Skipped when we're already elevated (no need) or when the
    // task isn't registered (toggle was never enabled, or was
    // unenabled).
    let skipuac_registered = crate::skipuac::is_registered();
    let mut skipuac_failed = false;
    if !admin && skipuac_registered {
        let task = if launch == Launch::SignIn {
            single_instance::LOGIN_HANDOFF.run(crate::skipuac::run_via_task)
        } else {
            crate::skipuac::run_via_task()
        };
        match task {
            Ok(()) => {
                eprintln!("AskWall: relaunching elevated via skipuac task; exiting unelevated copy");
                return ExitCode::from(0);
            }
            Err(e) => {
                eprintln!("AskWall: skipuac relaunch failed ({e}); continuing as unelevated GUI");
                skipuac_failed = true;
            }
        }
    }

    // Read once, before the first localized dialog. Report any settings
    // failure only after the process has acquired its instance guard.
    let settings_path = settings::default_settings_path();
    let startup_settings = settings::Settings::try_load(&settings_path);
    let locale = startup_settings.as_ref().ok()
        .filter(|s| !s.language.is_empty())
        .map(|s| s.language.clone())
        .or_else(detect_system_locale)
        .or_else(|| install_lcid_from_file().and_then(lcid_to_available_locale))
        .unwrap_or_else(|| "en".to_owned());
    rust_i18n::set_locale(&locale);

    // Still unelevated. Without the admin token the Base Filtering
    // Engine will not open, so filter management, the WFP event
    // subscription, connect prompts and the packets log are all dead —
    // amwall is a firewall that cannot firewall. Offer to restart with
    // rights rather than leaving the user in a silently crippled window
    // with only a status-bar hint (issue #12).
    //
    // Deliberately NOT solved by putting `requestedExecutionLevel
    // requireAdministrator` in the manifest: upstream simplewall ships
    // `asInvoker` (simplewall-master/src/res/manifest.xml:12) and we
    // match it, because a manifest requirement would force a UAC prompt
    // on every launch and would make the Skip-UAC feature — whose whole
    // purpose is to obtain rights *without* a prompt — meaningless.
    if should_offer_elevation(admin, skipuac_registered, skipuac_failed) && offer_elevation() {
        match relaunch_self_elevated(launch) {
            Ok(()) => {
                eprintln!("AskWall: relaunched elevated; exiting unelevated copy");
                return ExitCode::from(0);
            }
            Err(e) => {
                // Most often the user dismissed the UAC prompt. Carry
                // on unelevated — the status bar surfaces what is
                // unavailable, and File → Exit still works.
                eprintln!("AskWall: elevation declined or failed ({e}); continuing unelevated");
            }
        }
    }

    // Acquire only after the elevation handoff so the unelevated launcher
    // cannot prevent its elevated replacement from starting.
    let instance_guard = match single_instance::acquire(admin, launch) {
        Ok(Some(guard)) => guard,
        Ok(None) => return ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("AskWall: {error}");
            let message = wide(&error);
            unsafe {
                use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK};
                window_state::message_box(
                    HWND::default(),
                    PCWSTR(message.as_ptr()),
                    windows::core::w!("AskWall"),
                    MB_OK | MB_ICONERROR,
                );
            }
            return ExitCode::FAILURE;
        }
    };

    // Per-Monitor v2 DPI awareness: hi-DPI displays (4K @ 200%+ scaling)
    // get sharp text and correctly-scaled controls. Must be set before
    // any HWND is created, otherwise Win32 caches "system DPI" mode.
    // Failure (e.g. older Windows that doesn't expose v2) is non-fatal —
    // we fall back to the system default scaling.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }

    let settings = match startup_settings {
        Ok(s) => s,
        Err(error) => {
            report_profile_error(HWND::default(), &error, true);
            return ExitCode::FAILURE;
        }
    };
    let profile = match try_load_profile(&default_profile_path) {
        Ok(p) => p,
        Err(error) => {
            report_profile_error(HWND::default(), &error, true);
            return ExitCode::FAILURE;
        }
    };

    // Initialise COM in apartment-threaded mode so the standard Win32
    // file-open / file-save dialogs (IFileOpenDialog / IFileSaveDialog)
    // can be created from the GUI thread. STA is the right model for
    // single-threaded UI; MTA breaks the dialog's interaction with
    // shell objects. CoUninitialize at end of run pairs with this.
    // RPC_E_CHANGED_MODE (0x80010106) means COM is already initialised
    // in another mode — harmless, ignore.
    let com_initialized = unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        hr.is_ok() || hr.0 == 0x8001_0106u32 as i32
    };

    let internal_xml = include_str!("../assets/profile_internal.xml");
    let internal_profile = match profile::parse_str(internal_xml) {
        Ok(p) => p,
        Err(error) => {
            report_profile_error(HWND::default(), &std::io::Error::other(error), true);
            if com_initialized {
                unsafe { CoUninitialize() };
            }
            return ExitCode::FAILURE;
        }
    };

    // An existing Run command without arguments is indistinguishable from a
    // double-click. Update only this installation's entry for the next sign-in.
    if settings.load_on_startup && launch != Launch::SignIn {
        if let Err(error) = startup::upgrade_login_entry() {
            eprintln!("AskWall: cannot update sign-in command: {error}");
        }
    }

    let app = Box::new(App {
        profile: std::cell::RefCell::new(profile),
        profile_path: std::cell::RefCell::new(default_profile_path),
        internal_profile,
        settings: std::cell::RefCell::new(settings),
        settings_path: std::cell::RefCell::new(settings_path),
    });

    let hwnd = match main_window::create(app, launch) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("AskWall: failed to create main window: {e}");
            return ExitCode::from(1);
        }
    };
    instance_guard.bind(hwnd, admin);
    // hwnd kept alive by Win32 until WM_DESTROY → PostQuitMessage.
    let _ = hwnd;

    // Load the accelerator table (Ctrl+T / Ctrl+P / F5 / etc.).
    // Failure is non-fatal — the menu still works without
    // shortcuts.
    let haccel = unsafe {
        let hi = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();
        // IDR_MAIN_ACCEL = 300 in assets/amwall.rc.
        LoadAcceleratorsW(hi, PCWSTR(300usize as *const u16)).unwrap_or_default()
    };

    // Standard message loop with accelerator translation. The
    // accelerator translator runs first; if it consumed the
    // keystroke (returns nonzero), skip the regular dispatch.
    let mut msg = MSG::default();
    unsafe {
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            // Skip accelerator translation while the search edit box has
            // focus, so Del / Ctrl+A / Ctrl+C / Enter edit the search text
            // normally instead of firing listview commands (Fable #33).
            let focus_is_search = {
                let f = GetFocus();
                f.0 != 0 && GetDlgCtrlID(f) == crate::gui::ids::IDC_SEARCH
            };
            if !focus_is_search
                && !haccel.is_invalid()
                && TranslateAcceleratorW(hwnd, haccel, &msg) != 0
            {
                continue;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if com_initialized {
        unsafe {
            CoUninitialize();
        }
    }

    // WM_NCDESTROY has already released the App and its worker handles. Release
    // the final single-instance handle before the replacement can start.
    drop(instance_guard);
    if RESTART_REQUESTED.swap(false, Ordering::Relaxed) {
        let restarted = std::env::current_exe()
            .and_then(|exe| std::process::Command::new(exe).arg("--show").spawn());
        if let Err(error) = restarted {
            eprintln!("AskWall: cannot restart the GUI: {error}");
            return ExitCode::FAILURE;
        }
    }

    ExitCode::from(msg.wParam.0 as u8)
}

pub(crate) fn detect_system_locale() -> Option<String> {
    // Follow Windows display language independently of date and number formats.
    let id = unsafe { windows::Win32::Globalization::GetUserDefaultUILanguage() };
    lcid_to_available_locale(u32::from(id))
}

/// An empty choice follows Windows. Unknown languages use English.
/// Keep Chinese script and region variants distinct.
fn match_available_locale(name: &str) -> Option<String> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut parts = name.split(['-', '_']);
    let base = parts.next().unwrap_or_default();
    let code = if base.eq_ignore_ascii_case("zh") {
        match parts.next().unwrap_or_default().to_ascii_lowercase().as_str() {
            "tw" | "hk" | "mo" | "hant" => "zh-TW",
            _ => "zh-CN",
        }
    } else {
        crate::languages::SUPPORTED.iter()
            .find(|(code, _)| code.eq_ignore_ascii_case(base))
            .map_or("en", |(code, _)| code)
    };
    Some(code.to_owned())
}

#[test]
fn system_and_saved_locale_use_the_same_nine_languages() {
    assert_eq!(match_available_locale(" "), None);
    for (name, code) in [
        ("zh", "zh-CN"), ("zh-Hans-SG", "zh-CN"), ("zh-Hant-HK", "zh-TW"),
        ("zh_TW", "zh-TW"), ("zh-hK", "zh-TW"), ("zh-MO", "zh-TW"),
        ("de-DE", "de"), ("EN_us", "en"), ("es-MX", "es"), ("fr-CA", "fr"),
        ("ja-JP", "ja"), ("ko-KR", "ko"), ("ru-RU", "ru"), ("pt-BR", "en"),
    ] {
        assert_eq!(match_available_locale(name).as_deref(), Some(code));
    }
}

/// Read `<exe_dir>\installerlocale.txt` — written by the MSI's
/// InstallerLocaleFile component via `<IniFile>` at install time. The
/// file is INI-formatted by the standard WriteIniValues action:
///
/// ```text
/// [install]
/// lcid=1049
/// ```
///
/// `[UserLanguageID]` (the user's UI-language LCID at install time, set
/// by Windows itself, the same property Windows Installer uses to pick
/// which embedded transform to auto-apply) is written into the `lcid`
/// value. We tried two simpler shapes first and both failed: a plain
/// REG_SZ HKLM value with `Value="[ProductLanguage]"` was unreliable,
/// and a File component whose source content was rewritten per culture
/// by build-msi.ps1 was silently stripped from each transform by
/// `torch -t language`.
///
/// Returns None when the file is missing (portable mode, pre-
/// multilingual install, or user deleted it) or has no parseable
/// `lcid=` line. Used only when Windows cannot report a user locale.
fn install_lcid_from_file() -> Option<u32> {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("AskWall: install-lcid: current_exe() failed: {e}");
            return None;
        }
    };
    let path = match exe.parent() {
        Some(dir) => dir.join("installerlocale.txt"),
        None => {
            eprintln!("AskWall: install-lcid: exe has no parent dir, skipping override");
            return None;
        }
    };
    let content = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "AskWall: install-lcid: {} not present (skipping override)",
                path.display()
            );
            return None;
        }
        Err(e) => {
            eprintln!(
                "AskWall: install-lcid: read failed for {}: {e}",
                path.display()
            );
            return None;
        }
    };

    // Find the first `lcid=<digits>` line. Tolerant of section
    // headers, comments, surrounding whitespace, and Windows CRLF —
    // INI parsers vary, so do the minimum that actually works for
    // our file's known shape.
    for raw in content.lines() {
        let line = raw.trim();
        if let Some(value) = line.strip_prefix("lcid=") {
            let trimmed = value.trim();
            return match trimmed.parse::<u32>() {
                Ok(n) if n > 0 => {
                    eprintln!("AskWall: install-lcid: read {n} from {}", path.display());
                    Some(n)
                }
                Ok(_) => {
                    eprintln!(
                        "AskWall: install-lcid: {} `lcid=` is 0, skipping override",
                        path.display()
                    );
                    None
                }
                Err(e) => {
                    eprintln!(
                        "AskWall: install-lcid: {} `lcid={trimmed}` not parseable as u32: {e}",
                        path.display()
                    );
                    None
                }
            };
        }
    }
    eprintln!(
        "AskWall: install-lcid: {} has no `lcid=` line, skipping override",
        path.display()
    );
    None
}

/// Map a Windows LCID (e.g. 1049) to the closest BCP-47 culture name
/// we ship a translation for (e.g. "ru" or "ru-RU"). Uses the system
/// `LCIDToLocaleName` for the LCID→name conversion, then runs the
/// same fuzzy match as system-locale detection.
fn lcid_to_available_locale(lcid: u32) -> Option<String> {
    let mut buf = [0u16; 85];
    let len = unsafe { windows::Win32::Globalization::LCIDToLocaleName(lcid, Some(&mut buf), 0) };
    if len <= 0 {
        return None;
    }
    let name = String::from_utf16_lossy(&buf[..(len as usize).saturating_sub(1)]);
    match_available_locale(&name)
}

fn try_load_profile(path: &std::path::Path) -> std::io::Result<Profile> {
    if crate::storage::is_new(path)? {
        Ok(empty_profile())
    } else {
        profile::load_user(path)
    }
}

pub(super) fn report_profile_error(parent: HWND, error: &std::io::Error, startup: bool) {
    use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK};
    eprintln!("AskWall: profile: {error}");
    let text = if matches!(
        error.get_ref().and_then(|e| e.downcast_ref::<profile::ParseError>()),
        Some(profile::ParseError::Encrypted)
    ) {
        rust_i18n::t!("error.profile_encrypted")
    } else if startup {
        rust_i18n::t!("error.profile_load")
    } else {
        rust_i18n::t!("error.profile_import")
    };
    let message = wide(&format!("{text}\n\n{error}"));
    unsafe {
        window_state::message_box(parent, PCWSTR(message.as_ptr()), windows::core::w!("AskWall"), MB_OK | MB_ICONERROR);
    }
}

fn empty_profile() -> Profile {
    Profile {
        timestamp: 0,
        kind: profile::ProfileKind::User,
        version: 5,
        apps: Vec::new(),
        rule_configs: Vec::new(),
        system_rules: Vec::new(),
        custom_rules: Vec::new(),
        blocklist_rules: Vec::new(),
    }
}

/// Helper: convert a Rust `&str` to a NUL-terminated `Vec<u16>` for
/// passing to Win32 W-suffixed APIs. Used widely by main_window.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Helper: post a `WM_QUIT` to break out of the message loop. Used by
/// menu handlers and the close button.
#[inline]
pub(crate) fn post_quit(code: i32) {
    unsafe {
        PostQuitMessage(code);
    }
}

// ---- Runtime elevation (issue #12) ----------------------------------

/// Should startup offer to restart with administrator rights?
///
/// Pure so the policy is pinned by tests rather than by reading the
/// startup sequence. Offer only when we are genuinely stuck: not
/// already elevated, and the silent Skip-UAC route either is not armed
/// or has just failed. (When Skip-UAC works the process has already
/// re-launched and exited, so this is never reached in that case; the
/// parameter is kept so the decision is total rather than relying on
/// control flow.)
pub(crate) fn should_offer_elevation(
    is_admin: bool,
    skipuac_registered: bool,
    skipuac_failed: bool,
) -> bool {
    if is_admin {
        return false;
    }
    !skipuac_registered || skipuac_failed
}

/// Ask the user whether to restart elevated. `true` = yes.
///
/// Declining is a supported choice — upstream's manifest is
/// `asInvoker`, so an unelevated amwall must remain usable (read-only:
/// the app lists still populate, the window still runs). The user's
/// permanent escape from this prompt is Settings → Skip UAC, which
/// elevates silently on every later launch.
fn offer_elevation() -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{IDYES, MB_ICONWARNING, MB_YESNO};
    use windows::core::PCWSTR;
    let title = wide(&rust_i18n::t!("dialog.admin_required"));
    let body = wide(&rust_i18n::t!("message.elevate_offer_body"));
    let answer = unsafe {
        window_state::message_box(
            windows::Win32::Foundation::HWND::default(),
            PCWSTR(body.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_YESNO | MB_ICONWARNING,
        )
    };
    answer == IDYES
}

/// Relaunch this exe elevated via the `runas` verb and return once the
/// child has *started*.
///
/// Unlike the CLI's `-install` elevation (`main.rs`), which blocks and
/// forwards the child's exit code because the caller needs the result,
/// the GUI hands over and quits immediately — waiting would leave a
/// dead unelevated process pinned for the entire session.
fn relaunch_self_elevated(launch: Launch) -> Result<(), String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::PCWSTR;

    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let exe_w = wide(&exe.to_string_lossy());
    let verb = wide("runas");
    let params = wide(launch.elevated_arg());

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(exe_w.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };

    // Fails with ERROR_CANCELLED when the user dismisses the UAC
    // prompt — the common, non-exceptional case.
    unsafe { ShellExecuteExW(&mut sei) }
        .map_err(|e| format!("ShellExecuteExW(runas) failed: {e}"))?;

    if sei.hProcess.0 != 0 {
        // We do not wait; just release our handle to the child.
        let _ = unsafe { CloseHandle(sei.hProcess) };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Launch, should_offer_elevation, startup};

    #[test]
    fn gui_launch_preserves_intent_across_elevation() {
        let unexpected = || panic!("only the elevated no-argument task may take a login request");
        assert_eq!(Launch::Default.resolve(false, unexpected), Launch::Default);
        assert_eq!(Launch::Default.resolve(true, || false), Launch::Default);
        assert_eq!(Launch::Default.resolve(true, || true), Launch::SignIn);
        assert_eq!(Launch::Show.resolve(true, unexpected), Launch::Show);
        assert_eq!(Launch::SignIn.resolve(true, unexpected), Launch::SignIn);
        assert_eq!(Launch::Default.elevated_arg(), "--show");
        assert_eq!(Launch::Show.elevated_arg(), "--show");
        assert_eq!(Launch::SignIn.elevated_arg(), startup::LOGIN_ARG);
    }

    #[test]
    fn restart_destroys_the_old_window_before_a_replacement_is_requested() {
        use super::{Ordering, RESTART_REQUESTED, request_restart};
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, HMENU, IsWindow, WINDOW_EX_STYLE, WS_OVERLAPPEDWINDOW,
        };
        use windows::core::w;

        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("AskWall restart regression"),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                200,
                100,
                HWND::default(),
                HMENU::default(),
                None,
                None,
            )
        };
        assert_ne!(hwnd.0, 0);
        request_restart(hwnd);
        assert!(!unsafe { IsWindow(hwnd) }.as_bool());
        assert!(RESTART_REQUESTED.swap(false, Ordering::Relaxed));

        // A failed shutdown must not leave a delayed restart armed for some
        // later ordinary exit. No child process is spawned by this request.
        request_restart(HWND::default());
        assert!(!RESTART_REQUESTED.load(Ordering::Relaxed));
    }

    #[test]
    fn elevated_process_is_never_offered_elevation() {
        assert!(!should_offer_elevation(true, false, false));
        assert!(!should_offer_elevation(true, true, true));
    }

    #[test]
    fn unelevated_without_skipuac_is_offered() {
        // The reported case: plain double-click, no Skip-UAC task, so
        // nothing else is going to obtain rights for us.
        assert!(should_offer_elevation(false, false, false));
    }

    #[test]
    fn unelevated_with_working_skipuac_is_not_offered() {
        // Skip-UAC handles it silently; prompting would be the very
        // UAC interruption that feature exists to avoid.
        assert!(!should_offer_elevation(false, true, false));
    }

    #[test]
    fn unelevated_with_broken_skipuac_falls_back_to_the_offer() {
        // Task registered but firing it failed (deleted task, policy).
        // Without this the user would be stuck unelevated with no
        // prompt at all.
        assert!(should_offer_elevation(false, true, true));
    }
}
