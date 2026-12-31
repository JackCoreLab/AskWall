//! Main-window restoration and one-time placement of the application's popups.
use std::cell::Cell;
use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint, MonitorFromWindow,
};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Controls::{TASKDIALOG_NOTIFICATIONS, TDN_CREATED};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, GA_ROOT, GW_OWNER, GetAncestor, GetClassNameW, GetCursorPos, GetWindow,
    GetWindowRect, HCBT_ACTIVATE, HHOOK, MESSAGEBOX_RESULT, MESSAGEBOX_STYLE, MessageBoxW,
    GetPropW, GetWindowPlacement, IsIconic, IsWindowVisible, RemovePropW, SW_HIDE, SW_RESTORE,
    SWP_NOACTIVATE, SWP_NOOWNERZORDER, SWP_NOSIZE, SWP_NOZORDER, SetWindowPos,
    SW_SHOW, SW_SHOWMAXIMIZED, SW_SHOWMINIMIZED, SetForegroundWindow, SetPropW, ShowWindow,
    SetWindowsHookExW, UnhookWindowsHookEx, WH_CBT, WINDOWPLACEMENT, WPF_RESTORETOMAXIMIZED,
};
use windows::core::{HRESULT, PCWSTR, w};

fn centered(work: RECT, owner: Option<RECT>, width: i32, height: i32) -> (i32, i32) {
    let anchor = owner.filter(|r| {
        r.left < r.right && r.top < r.bottom && r.right > work.left && r.left < work.right
            && r.bottom > work.top && r.top < work.bottom
    }).unwrap_or(work);
    // Use signed virtual-screen coordinates. An oversized dialog keeps its
    // title bar accessible instead of moving the top off the screen.
    let axis = |start: i32, end: i32, low: i32, high: i32, size: i32| {
        let pos = (start as i64 + end as i64 - size as i64).div_euclid(2);
        pos.clamp(low as i64, (high as i64 - size as i64).max(low as i64)) as i32
    };
    (axis(anchor.left, anchor.right, work.left, work.right, width),
     axis(anchor.top, anchor.bottom, work.top, work.bottom, height))
}

pub(super) fn popup_position(parent: HWND, width: i32, height: i32) -> Option<(i32, i32)> {
    unsafe {
        // A tab page belongs to its own top-level dialog. GA_ROOT never
        // follows that dialog's owner back to the main application window.
        let owner = GetAncestor(parent, GA_ROOT);
        let monitor = if owner.0 != 0 {
            // For iconic windows Win32 uses the pre-minimize rectangle.
            MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST)
        } else {
            let mut point = POINT::default();
            let _ = GetCursorPos(&mut point);
            MonitorFromPoint(point, MONITOR_DEFAULTTONEAREST)
        };
        let mut info = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if !GetMonitorInfoW(monitor, &mut info).as_bool() {
            return None;
        }
        let mut bounds = RECT::default();
        let visible = owner.0 != 0 && IsWindowVisible(owner).as_bool() && !IsIconic(owner).as_bool()
            && GetWindowRect(owner, &mut bounds).is_ok();
        Some(centered(info.rcWork, visible.then_some(bounds), width, height))
    }
}

/// Run once at initialization, never on later activation, dragging or resize.
pub(super) fn center_popup(hwnd: HWND, parent: HWND) {
    let mut bounds = RECT::default();
    unsafe {
        if GetWindowRect(hwnd, &mut bounds).is_err() {
            return;
        }
        // Crossing to a monitor at another DPI can resize the dialog during
        // SetWindowPos. Only then correct for the new size, at most once.
        for pass in 0..2 {
            let size = (bounds.right - bounds.left, bounds.bottom - bounds.top);
            let Some((x, y)) = popup_position(parent, size.0, size.1) else { return };
            if (x, y) == (bounds.left, bounds.top) {
                break;
            }
            let _ = SetWindowPos(hwnd, HWND::default(), x, y, 0, 0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_NOACTIVATE);
            if pass != 0 || GetWindowRect(hwnd, &mut bounds).is_err()
                || size == (bounds.right - bounds.left, bounds.bottom - bounds.top)
            {
                break;
            }
        }
    }
}

pub(super) fn center_owned(hwnd: HWND) {
    center_popup(hwnd, unsafe { GetWindow(hwnd, GW_OWNER) });
}

pub(super) unsafe extern "system" fn center_task_dialog(
    hwnd: HWND, msg: TASKDIALOG_NOTIFICATIONS, _: WPARAM, _: LPARAM, parent: isize,
) -> HRESULT {
    if msg == TDN_CREATED {
        center_popup(hwnd, HWND(parent));
    }
    HRESULT(0)
}

// MessageBoxW has no initialization callback. Limit the one-shot notification
// to our own UI thread and the expected owner. Remove it before moving the box.
thread_local! {
    static PENDING_BOX: Cell<Option<(HWND, HHOOK)>> = const { Cell::new(None) };
}

fn release_box_hook() {
    if let Some((_, hook)) = PENDING_BOX.take() {
        unsafe { let _ = UnhookWindowsHookEx(hook); }
    }
}

unsafe extern "system" fn box_activation(code: i32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if code == HCBT_ACTIVATE as i32 {
        if let Some((owner, _)) = PENDING_BOX.get() {
            let hwnd = HWND(wp.0 as isize);
            let mut name = [0u16; 16];
            let len = unsafe { GetClassNameW(hwnd, &mut name) };
            if len == 6 && name[..6].iter().copied().eq("#32770".encode_utf16())
                && unsafe { GetWindow(hwnd, GW_OWNER) } == owner
            {
                release_box_hook();
                center_popup(hwnd, owner);
            }
        }
    }
    unsafe { CallNextHookEx(None, code, wp, lp) }
}

pub(super) unsafe fn message_box(
    owner: HWND, text: PCWSTR, title: PCWSTR, style: MESSAGEBOX_STYLE,
) -> MESSAGEBOX_RESULT {
    unsafe {
        if PENDING_BOX.get().is_some() {
            return MessageBoxW(owner, text, title, style);
        }
        if let Ok(hook) = SetWindowsHookExW(WH_CBT, Some(box_activation), None, GetCurrentThreadId()) {
            PENDING_BOX.set(Some((owner, hook)));
        }
        let result = MessageBoxW(owner, text, title, style);
        release_box_hook(); // Includes failure before activation.
        result
    }
}

/// A window started hidden has no Win32 maximized state yet. Keep that intended
/// state on the window itself until the first reveal, also covering tray hides.
pub(super) fn remember_hidden(hwnd: HWND, maximized: bool) {
    unsafe {
        let _ = SetPropW(
            hwnd,
            w!("AskWall.HiddenMaximized"),
            HANDLE(if maximized { 2 } else { 1 }),
        );
    }
}

fn placement_maximized(placement: &WINDOWPLACEMENT) -> bool {
    placement.showCmd == SW_SHOWMAXIMIZED.0 as u32
        || (placement.showCmd == SW_SHOWMINIMIZED.0 as u32
            && placement.flags.0 & WPF_RESTORETOMAXIMIZED.0 != 0)
}

/// Maximization survives both minimizing to the taskbar and hiding to the tray.
pub(super) fn restore_maximized(hwnd: HWND, placement: &WINDOWPLACEMENT) -> bool {
    if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
        match unsafe { GetPropW(hwnd, w!("AskWall.HiddenMaximized")) }.0 {
            1 => return false,
            2 => return true,
            _ => {}
        }
    }
    placement_maximized(placement)
}

pub(super) fn hide(hwnd: HWND) {
    let mut placement = WINDOWPLACEMENT {
        length: std::mem::size_of::<WINDOWPLACEMENT>() as u32,
        ..Default::default()
    };
    if unsafe { GetWindowPlacement(hwnd, &mut placement) }.is_ok() {
        remember_hidden(hwnd, restore_maximized(hwnd, &placement));
    }
    unsafe {
        let _ = ShowWindow(hwnd, SW_HIDE);
    }
}

pub(super) fn show(hwnd: HWND) {
    let mut placement = WINDOWPLACEMENT {
        length: std::mem::size_of::<WINDOWPLACEMENT>() as u32,
        ..Default::default()
    };
    let command = if unsafe { IsIconic(hwnd) }.as_bool() {
        // Windows honors WPF_RESTORETOMAXIMIZED for a minimized window.
        SW_RESTORE
    } else if !unsafe { IsWindowVisible(hwnd) }.as_bool()
        && unsafe { GetWindowPlacement(hwnd, &mut placement) }.is_ok()
        && restore_maximized(hwnd, &placement)
    {
        SW_SHOWMAXIMIZED
    } else {
        // SW_RESTORE here would unmaximize an already maximized hidden window.
        SW_SHOW
    };
    unsafe {
        let _ = RemovePropW(hwnd, w!("AskWall.HiddenMaximized"));
        let _ = ShowWindow(hwnd, command);
        let _ = SetForegroundWindow(hwnd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    #[test]
    fn popup_centers_on_owner_and_clamps_to_the_signed_work_area() {
        let work = RECT { left: -1920, top: -200, right: 0, bottom: 840 };
        let owner = RECT { left: -1600, top: -80, right: -800, bottom: 520 };
        assert_eq!(centered(work, Some(owner), 400, 200), (-1400, 120));
        assert_eq!(centered(work, None, 400, 200), (-1160, 220));
        let unplugged = RECT { left: -32000, top: -32000, right: -31000, bottom: -31000 };
        assert_eq!(centered(work, Some(unplugged), 400, 200), (-1160, 220));
        let edge = RECT { left: -110, top: 780, right: 90, bottom: 910 };
        assert_eq!(centered(work, Some(edge), 400, 200), (-400, 640));
        assert_eq!(centered(work, Some(owner), 2100, 1200), (-1920, -200));
    }

    #[test]
    fn hidden_owner_centers_a_popup_on_its_monitor_without_activation() {
        use windows::Win32::UI::Input::KeyboardAndMouse::GetFocus;
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, HMENU, WINDOW_EX_STYLE, WS_POPUP,
        };
        unsafe {
            let before = GetFocus();
            let create = |parent| CreateWindowExW(
                WINDOW_EX_STYLE(0), w!("STATIC"), w!(""), WS_POPUP,
                0, 0, 320, 120, parent, HMENU::default(), None, None,
            );
            let owner = create(HWND::default());
            let popup = create(owner);
            assert_ne!(owner.0, 0);
            assert_ne!(popup.0, 0);
            let mut info = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default()
            };
            let monitor = MonitorFromWindow(owner, MONITOR_DEFAULTTONEAREST);
            assert!(GetMonitorInfoW(monitor, &mut info).as_bool());
            center_owned(popup);
            let mut rect = RECT::default();
            GetWindowRect(popup, &mut rect).unwrap();
            assert_eq!((rect.left, rect.top), centered(info.rcWork, None, 320, 120));
            assert_eq!((rect.right - rect.left, rect.bottom - rect.top), (320, 120));
            assert!(!IsWindowVisible(popup).as_bool());
            assert_eq!(GetFocus(), before);
            DestroyWindow(popup).unwrap();
            DestroyWindow(owner).unwrap();
        }
    }

    #[test]
    fn minimized_maximized_window_keeps_its_restore_state() {
        let mut placement = WINDOWPLACEMENT {
            showCmd: SW_SHOWMAXIMIZED.0 as u32,
            ..Default::default()
        };
        assert!(placement_maximized(&placement));
        placement.showCmd = SW_SHOWMINIMIZED.0 as u32;
        assert!(!placement_maximized(&placement));
        placement.flags = WPF_RESTORETOMAXIMIZED;
        assert!(placement_maximized(&placement));
        placement.showCmd = SW_SHOWNORMAL.0 as u32;
        assert!(
            !placement_maximized(&placement),
            "a restored normal window wins over stale flags"
        );
    }

    #[test]
    fn hidden_startup_retains_maximized_intent_without_showing_a_window() {
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, HMENU, WINDOW_EX_STYLE, WS_OVERLAPPEDWINDOW,
        };
        unsafe {
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("AskWall placement regression"),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                300,
                200,
                HWND::default(),
                HMENU::default(),
                None,
                None,
            );
            assert_ne!(hwnd.0, 0);
            let placement = WINDOWPLACEMENT {
                showCmd: SW_HIDE.0 as u32,
                ..Default::default()
            };
            remember_hidden(hwnd, true);
            assert!(restore_maximized(hwnd, &placement));
            hide(hwnd);
            assert!(restore_maximized(hwnd, &placement));
            assert!(!IsWindowVisible(hwnd).as_bool());
            remember_hidden(hwnd, false);
            assert!(!restore_maximized(hwnd, &placement));
            let _ = DestroyWindow(hwnd);
        }
    }

    #[test]
    fn native_tray_reveal_and_taskbar_restore_keep_maximization() {
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, HMENU, IsZoomed, SW_MINIMIZE, WINDOW_EX_STYLE,
            WS_CHILD, WS_OVERLAPPEDWINDOW,
        };
        unsafe {
            // A hidden ancestor lets us exercise real show/minimize/maximize
            // transitions without exposing test windows on the user's desktop.
            let parent = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("placement parent"),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                800,
                600,
                HWND::default(),
                HMENU::default(),
                None,
                None,
            );
            assert_ne!(parent.0, 0);
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("placement child"),
                WS_OVERLAPPEDWINDOW | WS_CHILD,
                0,
                0,
                300,
                200,
                parent,
                HMENU::default(),
                None,
                None,
            );
            assert_ne!(hwnd.0, 0);
            let _ = ShowWindow(hwnd, SW_SHOWMAXIMIZED);
            assert!(IsZoomed(hwnd).as_bool());
            hide(hwnd);
            show(hwnd);
            assert!(
                IsZoomed(hwnd).as_bool(),
                "tray reveal must not normalize maximized windows"
            );
            let _ = ShowWindow(hwnd, SW_MINIMIZE);
            assert!(IsIconic(hwnd).as_bool());
            show(hwnd);
            assert!(
                IsZoomed(hwnd).as_bool(),
                "minimized windows retain maximized restore state"
            );
            let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
            hide(hwnd);
            show(hwnd);
            assert!(
                !IsZoomed(hwnd).as_bool(),
                "restored normal size must remain normal"
            );
            let _ = DestroyWindow(parent);
        }
    }
}
