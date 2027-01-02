//! A GUI owns one profile/WFP writer per desktop session and elevation level.
//! Reopening a shortcut requests activation on the existing window's own thread.
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    BOOL, CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, WAIT_ABANDONED,
    WAIT_OBJECT_0, WAIT_TIMEOUT, WPARAM,
};
use windows::Win32::System::Threading::{
    CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, OpenEventW, ReleaseMutex,
    SYNCHRONIZATION_SYNCHRONIZE, SetEvent, WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, ChangeWindowMessageFilterEx, EnumWindows, GetPropW,
    GetWindowThreadProcessId, MSGFLT_ALLOW, PostMessageW, RegisterWindowMessageW, SetPropW,
};
use windows::core::{PCWSTR, w};

use super::Launch;

// The existing scheduled task starts the GUI without command-line arguments.
// Transfer only a one-shot window preference within this logon session. No
// task arguments, executable paths or authorization decisions cross here.
pub(super) const LOGIN_HANDOFF: LoginHandoff = LoginHandoff {
    request: w!(r"Local\AskWall.SignIn.Request"),
    received: w!(r"Local\AskWall.SignIn.Received"),
};

struct Event(HANDLE);

impl Drop for Event {
    fn drop(&mut self) {
        unsafe { let _ = CloseHandle(self.0); }
    }
}

impl Event {
    fn create(name: PCWSTR, manual_reset: bool, signaled: bool) -> Option<(Self, bool)> {
        let event = Self(unsafe { CreateEventW(None, manual_reset, signaled, name) }.ok()?);
        Some((event, unsafe { GetLastError() } == ERROR_ALREADY_EXISTS))
    }

    fn wait(&self, millis: u32) -> bool {
        unsafe { WaitForSingleObject(self.0, millis) == WAIT_OBJECT_0 }
    }
}

pub(super) struct LoginHandoff {
    request: PCWSTR,
    received: PCWSTR,
}

impl LoginHandoff {
    pub(super) fn run<E>(&self, start: impl FnOnce() -> Result<(), E>) -> Result<(), E> {
        // Only the exiting launcher waits. Concurrent sign-in requests share
        // the acknowledgement so a second task won't reveal the first GUI.
        const TIMEOUT: u32 = 8_000;
        let Some((received, pending)) = Event::create(self.received, true, false) else {
            return start();
        };
        if pending {
            return if received.wait(TIMEOUT) { Ok(()) } else { start() };
        }
        // Publish last. Auto-reset gives the request to just one GUI. Keep
        // both handles alive until it responds, the task fails or we time out.
        let Some((_request, false)) = Event::create(self.request, false, true) else {
            return start();
        };
        start()?;
        received.wait(TIMEOUT);
        Ok(())
    }

    pub(super) fn take(&self) -> bool {
        unsafe {
            let Ok(handle) = OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, false, self.request) else { return false };
            let request = Event(handle);
            if !request.wait(0) { return false; }
            let Ok(handle) = OpenEventW(EVENT_MODIFY_STATE, false, self.received) else { return false };
            let received = Event(handle);
            SetEvent(received.0).is_ok()
        }
    }
}

pub(super) fn activation_message() -> u32 {
    static MESSAGE: OnceLock<u32> = OnceLock::new();
    *MESSAGE.get_or_init(|| unsafe {
        RegisterWindowMessageW(w!(
            "AskWall.ActivateExisting.35AAB182-BC0A-4360-9731-5A3AA2F69C8B"
        ))
    })
}

struct Search {
    elevated: bool,
    window: HWND,
    priority: isize,
}

unsafe extern "system" fn find_window(hwnd: HWND, data: LPARAM) -> BOOL {
    let search = unsafe { &mut *(data.0 as *mut Search) };
    let level = unsafe { GetPropW(hwnd, w!("AskWall.GuiElevation")) }.0;
    // An elevated restart must not be swallowed by the unelevated process that
    // requested it. An ordinary shortcut can always reveal the elevated GUI.
    if matches!(level, 1 | 2) && (!search.elevated || level == 2) && level > search.priority {
        search.window = hwnd;
        search.priority = level;
    }
    BOOL(1)
}

/// Call before elevation prompts/tasks so an ordinary shortcut can reveal the
/// already-running elevated GUI without producing another UAC prompt.
pub(super) fn handle_existing(elevated: bool, launch: Launch) -> bool {
    let mut search = Search {
        elevated,
        window: HWND::default(),
        priority: 0,
    };
    unsafe {
        let _ = EnumWindows(
            Some(find_window),
            LPARAM(&mut search as *mut Search as isize),
        );
    }
    handle_window(search.window, launch)
}

fn handle_window(window: HWND, launch: Launch) -> bool {
    if window.0 == 0 { return false; }
    if launch == Launch::SignIn { return true; }
    let message = activation_message();
    if message == 0 { return false; }
    unsafe {
        let mut pid = 0;
        GetWindowThreadProcessId(window, Some(&mut pid));
        if pid != 0 {
            let _ = AllowSetForegroundWindow(pid);
        }
        PostMessageW(window, message, WPARAM(0), LPARAM(0)).is_ok()
    }
}

pub(super) struct InstanceGuard {
    handle: HANDLE,
    owned: bool,
    // Windows mutex ownership belongs to the acquiring thread. Keep Drop on
    // that thread so it can release ownership before closing the final handle.
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        unsafe {
            if self.owned {
                let _ = ReleaseMutex(self.handle);
            }
            let _ = CloseHandle(self.handle);
        }
    }
}

impl InstanceGuard {
    /// Bind only after creation succeeds. The only lower-integrity message we
    /// permit merely reveals the window; it never changes firewall state.
    pub(super) fn bind(&self, hwnd: HWND, elevated: bool) {
        unsafe {
            let _ = SetPropW(
                hwnd,
                w!("AskWall.GuiElevation"),
                HANDLE(if elevated { 2 } else { 1 }),
            );
            let message = activation_message();
            if message != 0 {
                let _ = ChangeWindowMessageFilterEx(hwnd, message, MSGFLT_ALLOW, None);
            }
        }
    }
}

/// Acquire after the elevation handoff, before reading/writing the profile or
/// starting WFP/ETW. Keep the returned guard alive for the complete message loop.
/// None means an existing process handled this launch.
pub(super) fn acquire(elevated: bool, launch: Launch) -> Result<Option<InstanceGuard>, String> {
    let name = if elevated {
        w!("Local\\AskWall.Gui.Elevated.35AAB182-BC0A-4360-9731-5A3AA2F69C8B")
    } else {
        w!("Local\\AskWall.Gui.User.35AAB182-BC0A-4360-9731-5A3AA2F69C8B")
    };
    acquire_named(name, || handle_existing(elevated, launch))
}

fn acquire_named(
    name: PCWSTR,
    mut activate: impl FnMut() -> bool,
) -> Result<Option<InstanceGuard>, String> {
    let mutex = unsafe { CreateMutexW(None, true, name) }
        .map_err(|e| format!("Cannot open the AskWall instance guard: {e}"))?;
    let already_running = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let mut guard = InstanceGuard {
        handle: mutex,
        owned: !already_running,
        _thread: std::marker::PhantomData,
    };
    if !already_running {
        return Ok(Some(guard));
    }
    // Cover two simultaneous launches: the first owns the mutex before its
    // HWND exists. This wait runs only in the extra process, never the live UI.
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if activate() {
            return Ok(None);
        }
        match unsafe { WaitForSingleObject(guard.handle, 25) } {
            WAIT_OBJECT_0 | WAIT_ABANDONED => {
                // The previous GUI exited or crashed before it had a window
                // to activate. Existing waiter handles do not prevent takeover.
                guard.owned = true;
                return Ok(Some(guard));
            }
            WAIT_TIMEOUT => {}
            _ => {
                return Err(format!(
                    "Cannot wait for the AskWall instance guard: {}",
                    unsafe { GetLastError() }.0,
                ));
            }
        }
        if Instant::now() >= deadline {
            return Err(
                "Another AskWall window is still starting. Try reopening it in a moment.".into(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, HMENU, WINDOW_EX_STYLE, WS_OVERLAPPEDWINDOW,
    };

    fn private_mutex_name() -> Vec<u16> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        super::super::wide(&format!(
            "Local\\AskWall.Test.Instance.{}.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ))
    }

    #[test]
    fn login_handoff_is_consumed_once_and_discarded_on_failure() {
        let request_name = private_mutex_name();
        let received_name = private_mutex_name();
        let handoff = LoginHandoff {
            request: PCWSTR(request_name.as_ptr()),
            received: PCWSTR(received_name.as_ptr()),
        };
        assert!(!handoff.take());
        assert_eq!(handoff.run(|| Err("task failed")), Err("task failed"));
        assert!(!handoff.take());
        handoff.run(|| {
            assert!(handoff.take());
            assert!(!handoff.take());
            let duplicate: Result<(), ()> = handoff.run(|| panic!("second task started"));
            duplicate
        }).unwrap();
        assert!(!handoff.take());
    }

    #[test]
    fn login_leaves_an_existing_window_alone_and_shortcuts_activate_it() {
        use windows::Win32::UI::WindowsAndMessaging::{MSG, PM_REMOVE, PeekMessageW};
        assert!(!handle_window(HWND::default(), Launch::SignIn));
        unsafe {
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0), w!("STATIC"), w!("AskWall launch test"),
                WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, HWND::default(), HMENU::default(), None, None,
            );
            assert_ne!(hwnd.0, 0);
            let id = activation_message();
            assert_ne!(id, 0);
            let mut msg = MSG::default();
            for launch in [Launch::SignIn, Launch::Default, Launch::Show] {
                assert!(handle_window(hwnd, launch));
                let posted = PeekMessageW(&mut msg, hwnd, id, id, PM_REMOVE).as_bool();
                assert_eq!(posted, launch != Launch::SignIn);
            }
            DestroyWindow(hwnd).unwrap();
        }
    }

    fn assert_waiter_takes_over(abandon: bool) {
        let name = private_mutex_name();
        let owner_name = name.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (exit_tx, exit_rx) = std::sync::mpsc::channel();
        let owner = std::thread::spawn(move || {
            let mut guard = acquire_named(PCWSTR(owner_name.as_ptr()), || false)
                .unwrap()
                .unwrap();
            ready_tx.send(()).unwrap();
            exit_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            if abandon {
                // Simulate a terminating owner's handle cleanup without an
                // explicit ReleaseMutex. Thread exit abandons its ownership.
                guard.owned = false;
            }
        });
        ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut exit_tx = Some(exit_tx);
        let replacement = acquire_named(PCWSTR(name.as_ptr()), || {
            // This callback runs only after the waiter opened its own handle,
            // keeping the same mutex object alive across the old owner's exit.
            if let Some(sender) = exit_tx.take() {
                sender.send(()).unwrap();
            }
            false
        })
        .unwrap()
        .unwrap();
        assert!(replacement.owned);
        owner.join().unwrap();
    }

    #[test]
    fn waiter_takes_over_a_released_mutex() {
        assert_waiter_takes_over(false);
    }

    #[test]
    fn waiter_takes_over_an_abandoned_mutex() {
        assert_waiter_takes_over(true);
    }

    #[test]
    fn activating_existing_window_does_not_release_its_mutex() {
        let name = private_mutex_name();
        let _owner = acquire_named(PCWSTR(name.as_ptr()), || false)
            .unwrap()
            .unwrap();
        std::thread::spawn(move || {
            assert!(
                acquire_named(PCWSTR(name.as_ptr()), || true)
                    .unwrap()
                    .is_none()
            );
            let handle = unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) }.unwrap();
            assert_eq!(unsafe { WaitForSingleObject(handle, 0) }, WAIT_TIMEOUT);
            unsafe { CloseHandle(handle) }.unwrap();
        })
        .join()
        .unwrap();
    }

    #[test]
    fn elevation_handoff_does_not_target_unelevated_window() {
        unsafe {
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("AskWall instance regression"),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                200,
                100,
                HWND::default(),
                HMENU::default(),
                None,
                None,
            );
            assert_ne!(hwnd.0, 0);
            SetPropW(hwnd, w!("AskWall.GuiElevation"), HANDLE(1)).unwrap();
            let mut search = Search {
                elevated: true,
                window: HWND::default(),
                priority: 0,
            };
            find_window(hwnd, LPARAM(&mut search as *mut Search as isize));
            assert_eq!(search.window.0, 0);
            search.elevated = false;
            find_window(hwnd, LPARAM(&mut search as *mut Search as isize));
            assert_eq!(search.window, hwnd);
            SetPropW(hwnd, w!("AskWall.GuiElevation"), HANDLE(2)).unwrap();
            search.elevated = true;
            find_window(hwnd, LPARAM(&mut search as *mut Search as isize));
            assert_eq!(search.priority, 2);
            let _ = DestroyWindow(hwnd);
        }
    }
}
