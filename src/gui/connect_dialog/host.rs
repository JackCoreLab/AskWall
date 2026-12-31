//! A separate native message loop keeps prompts responsive during main-window work.
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{VK_ESCAPE, VK_RETURN};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, w};

const SHOW_PROMPT: u32 = WM_APP + 1;
const CANCEL_PROMPT: u32 = WM_APP + 2;
const SET_THEME: u32 = WM_APP + 3;
const UPDATE_IDENTITY: u32 = WM_APP + 4;
static HOST: OnceLock<Option<isize>> = OnceLock::new();
static STOPPING: AtomicBool = AtomicBool::new(false);
// A successful post may still be discarded when the host is destroyed.
// Reclaim pending snapshots (including their HICONs) in that case.
static PENDING_IDENTITIES: Mutex<Vec<usize>> = Mutex::new(Vec::new());

thread_local! {
    static PROMPTS: RefCell<HashMap<(isize, u64), HWND>> = RefCell::new(HashMap::new());
}

pub(super) struct Request {
    pub parent: isize,
    pub prompt: super::Prompt,
    pub visible: bool,
    pub dark: bool,
    #[cfg(test)]
    pub reply: Option<mpsc::Sender<isize>>,
}

pub(super) fn post(request: Request) -> bool {
    if STOPPING.load(Ordering::Acquire) {
        return false;
    }
    let Some(raw) = *HOST.get_or_init(start) else {
        return false;
    };
    let token = crate::gui::msg_slab::stash(request);
    if unsafe { PostMessageW(HWND(raw), SHOW_PROMPT, WPARAM(token), LPARAM(0)) }.is_err() {
        let _ = crate::gui::msg_slab::take::<Request>(token);
        return false;
    }
    true
}

pub(super) fn update_identity(update: super::IdentityUpdate) {
    let Some(Some(raw)) = HOST.get() else {
        return;
    };
    let mut pending = PENDING_IDENTITIES.lock().unwrap_or_else(|e| e.into_inner());
    if STOPPING.load(Ordering::Acquire) {
        return;
    }
    let token = crate::gui::msg_slab::stash(update);
    if unsafe { PostMessageW(HWND(*raw), UPDATE_IDENTITY, WPARAM(token), LPARAM(0)) }.is_err() {
        let _ = crate::gui::msg_slab::take::<super::IdentityUpdate>(token);
    } else {
        pending.push(token);
    }
}

fn take_identity(token: usize) -> Option<super::IdentityUpdate> {
    let mut pending = PENDING_IDENTITIES.lock().unwrap_or_else(|e| e.into_inner());
    let index = pending.iter().position(|&entry| entry == token)?;
    pending.swap_remove(index);
    crate::gui::msg_slab::take(token)
}

pub(super) fn cancel(parent: HWND, id: u64) {
    let Some(Some(raw)) = HOST.get() else {
        return;
    };
    let token = crate::gui::msg_slab::stash((parent.0, id));
    if unsafe { PostMessageW(HWND(*raw), CANCEL_PROMPT, WPARAM(token), LPARAM(0)) }.is_err() {
        let _ = crate::gui::msg_slab::take::<(isize, u64)>(token);
    }
}

pub(super) fn set_dark_mode(dark: bool) {
    if let Some(Some(raw)) = HOST.get() {
        unsafe {
            let _ = PostMessageW(HWND(*raw), SET_THEME, WPARAM(usize::from(dark)), LPARAM(0));
        }
    }
}

/// Called by the prompt's NCDESTROY on this same thread.
pub(super) fn forget(parent: HWND, id: u64) {
    PROMPTS.with(|prompts| prompts.borrow_mut().remove(&(parent.0, id)));
}

/// The host owns this transition. Repaints, theme changes and metadata
/// updates must never produce another visibility acknowledgement.
fn finish_creation(request: Request, dialog: HWND) {
    let parent = HWND(request.parent);
    if dialog.0 == 0 {
        for item in request.prompt.items() {
            super::post_event(parent, super::WM_USER_CONNECT_PROMPT_CLOSED, item.event());
        }
    } else if request.visible && !unsafe { IsWindowVisible(dialog) }.as_bool() {
        // A hidden window must not keep the app's reservation forever.
        // WM_NCDESTROY releases it just as it does on cancellation.
        unsafe { let _ = DestroyWindow(dialog); }
    } else {
        PROMPTS.with(|prompts| {
            let mut prompts = prompts.borrow_mut();
            for item in request.prompt.items() {
                prompts.insert((request.parent, item.id), dialog);
            }
        });
        if request.visible {
            for item in request.prompt.items() {
                super::post_event(
                    parent,
                    super::WM_USER_CONNECT_PROMPT_SHOWN,
                    super::PromptShown(item.event()),
                );
            }
        }
    }
    #[cfg(test)]
    if let Some(reply) = request.reply {
        let _ = reply.send(dialog.0);
    }
}

pub(super) fn shutdown() {
    STOPPING.store(true, Ordering::Release);
    if let Some(Some(raw)) = HOST.get() {
        unsafe {
            let _ = PostMessageW(HWND(*raw), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
    }
}

fn start() -> Option<isize> {
    let (ready, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("AskWall-prompts".into())
        .spawn(move || unsafe {
            let com = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let instance = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();
            let class = WNDCLASSW {
                lpfnWndProc: Some(host_proc),
                hInstance: instance.into(),
                lpszClassName: w!("AskWallPromptHost"),
                ..Default::default()
            };
            RegisterClassW(&class);
            // Hidden owner on this thread. Owning prompts from the main HWND would
            // introduce cross-thread SendMessage waits while that window is busy.
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW,
                class.lpszClassName,
                w!(""),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                HWND::default(),
                HMENU::default(),
                instance,
                None,
            );
            let _ = ready.send((hwnd.0 != 0).then_some(hwnd.0));
            if hwnd.0 != 0 {
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, HWND::default(), 0, 0).0 > 0 {
                    let dialog = GetAncestor(msg.hwnd, GA_ROOT);
                    let is_prompt = PROMPTS
                        .with(|prompts| prompts.borrow().values().any(|hwnd| *hwnd == dialog));
                    // Reading or copying a path must never trigger IDOK.
                    if is_prompt && msg.message == WM_KEYDOWN && msg.wParam.0 == VK_RETURN.0 as usize
                        && msg.hwnd != GetDlgItem(dialog, super::IDC_PROMPT_ALLOW)
                        && msg.hwnd != GetDlgItem(dialog, super::IDC_PROMPT_BLOCK)
                    {
                        continue;
                    }
                    // Dismissal leaves the decision pending.
                    if is_prompt
                        && msg.message == WM_KEYDOWN
                        && msg.wParam.0 == VK_ESCAPE.0 as usize
                    {
                        SendMessageW(dialog, WM_CLOSE, WPARAM(0), LPARAM(0));
                        continue;
                    }
                    if is_prompt && IsDialogMessageW(dialog, &msg).as_bool() {
                        continue;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            if com.is_ok() {
                CoUninitialize();
            }
        })
        .ok()?;
    rx.recv().ok().flatten()
}

unsafe extern "system" fn host_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        SET_THEME => {
            let mut windows: Vec<_> =
                PROMPTS.with(|prompts| prompts.borrow().values().copied().collect());
            windows.sort_unstable_by_key(|window| window.0);
            windows.dedup();
            for dialog in windows {
                crate::gui::theme::apply(dialog, wparam.0 != 0);
            }
            LRESULT(0)
        }
        SHOW_PROMPT => {
            if let Some(request) = crate::gui::msg_slab::take::<Request>(wparam.0) {
                if STOPPING.load(Ordering::Acquire)
                    || !unsafe { IsWindow(HWND(request.parent)) }.as_bool()
                {
                    finish_creation(request, HWND::default());
                    return LRESULT(0);
                }
                let created = super::create_prompt(hwnd, &request);
                finish_creation(request, created);
            }
            LRESULT(0)
        }
        UPDATE_IDENTITY => {
            if let Some(mut update) = take_identity(wparam.0) {
                let prompt = PROMPTS.with(|prompts| {
                    prompts.borrow().get(&(update.parent, update.id)).copied()
                });
                if let Some(prompt) = prompt {
                    super::apply_identity(prompt, &mut update);
                }
            }
            LRESULT(0)
        }
        CANCEL_PROMPT => {
            if let Some(key) = crate::gui::msg_slab::take::<(isize, u64)>(wparam.0) {
                let prompt = PROMPTS.with(|prompts| prompts.borrow_mut().remove(&key));
                if let Some(prompt) = prompt {
                    unsafe {
                        let _ = DestroyWindow(prompt);
                    }
                }
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            STOPPING.store(true, Ordering::Release);
            let mut pending = PENDING_IDENTITIES.lock().unwrap_or_else(|e| e.into_inner());
            for token in pending.drain(..) {
                let _ = crate::gui::msg_slab::take::<super::IdentityUpdate>(token);
            }
            unsafe {
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::connect_dialog as dialog;
    use super::super::{
        Prompt, PromptEvent, PromptShown, WM_USER_CONNECT_PROMPT_CLOSED, WM_USER_CONNECT_PROMPT_SHOWN,
    };
    use crate::gui::msg_slab;
    use std::path::Path;
    use std::time::{Duration, Instant};

    fn group_request(parent: HWND, count: usize) -> Request {
        let items = (0..count).map(|i| dialog::GroupItem {
            path: format!(r"c:\apps\sample\bin\Tool{i}.exe").into(),
            remote: format!("[2001:db8::{i}]:443"),
            id: 7200 + i as u64,
        }).collect();
        Request {
            parent: parent.0,
            prompt: Prompt::Group(dialog::group::Group::new(
                "Sample", "Example & Co.", Path::new(r"C:\Apps\Sample"), items,
            ).unwrap()),
            visible: false,
            dark: false,
            reply: None,
        }
    }

    #[test]
    fn grouped_requests_require_distinct_items_and_an_unambiguous_relative_path() {
        let request = group_request(HWND::default(), 2);
        let items = request.prompt.items();
        let group = |items| dialog::group::Group::new(
            "Sample", "", Path::new(r"C:\Apps\Sample"), items,
        );
        assert!(group(items.to_vec()).is_some());
        assert!(group(items[..1].to_vec()).is_none());
        let mut invalid = items.to_vec();
        invalid[1].id = items[0].id;
        assert!(group(invalid).is_none());
        for path in [
            r"C:\Apps\Sample\bin\tool0.exe",
            r"C:\Apps\SampleOther\tool.exe",
            r"C:\Apps\Sample\..\tool.exe",
            "C:\\Apps\\Sample\\tool\u{202e}.exe",
        ] {
            let mut invalid = items.to_vec();
            invalid[1].path = path.into();
            assert!(group(invalid).is_none());
        }
    }

    #[test]
    fn grouped_clicks_only_decide_checked_requests_and_cancel_releases_every_member() {
        use dialog::group::{CHECK, PATH, REMOTE};
        use windows::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
        unsafe {
            let parent = CreateWindowExW(
                WS_EX_TOOLWINDOW, w!("STATIC"), w!(""), WS_POPUP,
                0, 0, 0, 0, HWND::default(), HMENU::default(), None, None,
            );
            assert_ne!(parent.0, 0);
            let next = || {
                let mut msg = MSG::default();
                if !PeekMessageW(&mut msg, parent, dialog::WM_USER_CONNECT_ALLOW,
                    WM_USER_CONNECT_PROMPT_SHOWN, PM_REMOVE).as_bool()
                {
                    return None;
                }
                Some((msg.message, msg_slab::take::<PromptEvent>(msg.wParam.0).unwrap()))
            };
            for (button, message) in [
                (dialog::IDC_PROMPT_ALLOW, dialog::WM_USER_CONNECT_ALLOW),
                (dialog::IDC_PROMPT_BLOCK, dialog::WM_USER_CONNECT_BLOCK),
                (0, 0),
            ] {
                let request = group_request(parent, 5);
                let items = request.prompt.items().to_vec();
                let hwnd = dialog::create_prompt(HWND::default(), &request);
                assert_ne!(hwnd.0, 0);
                finish_creation(request, hwnd);
                assert!(!IsWindowVisible(hwnd).as_bool());
                let read = |id| {
                    let mut text = [0u16; 256];
                    let len = GetWindowTextW(GetDlgItem(hwnd, id), &mut text);
                    String::from_utf16_lossy(&text[..len as usize])
                };
                let mut update = dialog::IdentityUpdate {
                    parent: parent.0, id: items[0].id, path: items[0].path.clone(),
                    name: "Unrelated name".into(), publisher: "Unrelated publisher".into(),
                    signer: None, icon: None,
                };
                dialog::apply_identity(hwnd, &mut update);
                assert_eq!(read(dialog::IDC_PROMPT_APP), "Sample");
                assert!(read(dialog::IDC_PROMPT_SIGNER).contains("Example & Co."));
                assert_eq!(read(PATH + 4), r"bin\Tool4.exe");
                assert_eq!(read(REMOTE + 4), items[4].remote);
                let state = &*(GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const dialog::DialogState);
                assert!(state.details.borrow().contains(&items[4].remote));
                let buttons = |enabled| {
                    for id in [dialog::IDC_PROMPT_ALLOW, dialog::IDC_PROMPT_BLOCK] {
                        assert_eq!(IsWindowEnabled(GetDlgItem(hwnd, id)).as_bool(), enabled);
                    }
                };
                let notify = |id| {
                    SendMessageW(hwnd, WM_COMMAND, WPARAM(id as usize), LPARAM(GetDlgItem(hwnd, id).0));
                };
                let check = |index, selected| {
                    let id = CHECK + index;
                    SendMessageW(GetDlgItem(hwnd, id), BM_SETCHECK, WPARAM(selected), LPARAM(0));
                    notify(id);
                };
                buttons(false);
                notify(dialog::IDC_PROMPT_ALLOW);
                assert!(next().is_none());
                state.shown_at.set(Instant::now() - Duration::from_secs(1));
                SendMessageW(hwnd, WM_TIMER, WPARAM(dialog::TIMER_SAFETY), LPARAM(0));
                buttons(true);
                for i in 0..5 {
                    assert!(dialog::group::checked(hwnd, i));
                    check(i as i32, 0);
                }
                buttons(false);
                notify(dialog::IDC_PROMPT_BLOCK);
                assert!(IsWindow(hwnd).as_bool());
                assert!(next().is_none());
                check(1, 1);
                check(4, 1);
                buttons(true);
                if button == 0 {
                    let token = msg_slab::stash((parent.0, items[2].id));
                    host_proc(HWND::default(), CANCEL_PROMPT, WPARAM(token), LPARAM(0));
                } else {
                    notify(button);
                    for index in [1, 4] {
                        assert_eq!(next(), Some((message, items[index].event())));
                    }
                }
                assert!(!IsWindow(hwnd).as_bool());
                for item in &items {
                    assert_eq!(next(), Some((WM_USER_CONNECT_PROMPT_CLOSED, item.event())));
                    assert!(!PROMPTS.with(|map| map.borrow().contains_key(&(parent.0, item.id))));
                }
                assert!(next().is_none());
            }
            DestroyWindow(parent).unwrap();
        }
    }

    #[test]
    fn visibility_receipt_requires_a_successfully_shown_window() {
        unsafe {
            // A zero-size native window exercises IsWindowVisible without
            // displaying a real approval prompt or taking keyboard focus.
            let window = || CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, w!("STATIC"), w!(""), WS_POPUP,
                0, 0, 0, 0, HWND::default(), HMENU::default(), None, None,
            );
            let parent = window();
            assert_ne!(parent.0, 0);
            let request = |id| Request {
                parent: parent.0,
                prompt: Prompt::single("visibility-test.exe", "127.0.0.1", false, id),
                visible: true,
                dark: false,
                reply: None,
            };
            let next = |message| {
                let mut msg = MSG::default();
                PeekMessageW(&mut msg, parent, message, message, PM_REMOVE)
                    .as_bool().then_some(msg.wParam.0)
            };
            let event = |id| PromptEvent { path: "visibility-test.exe".into(), id };

            finish_creation(request(7101), HWND::default());
            let mut hidden = request(7102);
            hidden.visible = false;
            let dialog = super::super::create_prompt(HWND::default(), &hidden);
            assert_ne!(dialog.0, 0);
            finish_creation(request(7102), dialog);
            assert!(!IsWindow(dialog).as_bool());
            for id in [7101, 7102] {
                let token = next(WM_USER_CONNECT_PROMPT_CLOSED).unwrap();
                assert_eq!(msg_slab::take::<PromptEvent>(token), Some(event(id)));
            }
            assert!(next(WM_USER_CONNECT_PROMPT_SHOWN).is_none());

            let visible = window();
            assert_ne!(visible.0, 0);
            let _ = ShowWindow(visible, SW_SHOWNA);
            finish_creation(request(7103), visible);
            let token = next(WM_USER_CONNECT_PROMPT_SHOWN).unwrap();
            assert_eq!(msg_slab::take::<PromptShown>(token), Some(PromptShown(event(7103))));
            assert!(next(WM_USER_CONNECT_PROMPT_SHOWN).is_none());
            assert!(next(WM_USER_CONNECT_PROMPT_CLOSED).is_none());
            forget(parent, 7103);
            let mut group = group_request(parent, 2);
            let items = group.prompt.items().to_vec();
            group.visible = true;
            finish_creation(group, visible);
            for item in items {
                let token = next(WM_USER_CONNECT_PROMPT_SHOWN).unwrap();
                assert_eq!(msg_slab::take::<PromptShown>(token), Some(PromptShown(item.event())));
                forget(parent, item.id);
            }
            assert!(next(WM_USER_CONNECT_PROMPT_SHOWN).is_none());
            DestroyWindow(visible).unwrap();
            DestroyWindow(parent).unwrap();
        }
    }

    #[test]
    fn native_cancel_is_scoped_and_escape_dismisses() {
        unsafe {
            let parent = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("prompt cancellation test"),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                HWND::default(),
                HMENU::default(),
                None,
                None,
            );
            assert_ne!(parent.0, 0);
            let create = |id| {
                let (reply, receive) = mpsc::channel();
                assert!(post(Request {
                    parent: parent.0,
                    prompt: Prompt::single("cancel-test.exe", "127.0.0.1", false, id),
                    visible: false,
                    dark: false,
                    reply: Some(reply),
                }));
                let hwnd = HWND(receive.recv_timeout(Duration::from_secs(3)).unwrap());
                assert_ne!(hwnd.0, 0);
                hwnd
            };
            let first = create(7001);
            super::super::update_identity(super::super::prepare_identity(
                parent,
                7001,
                std::path::Path::new("cancel-test.exe"),
                "Example Studio",
                "Example & Co.",
                None,
                &Default::default(),
            ));
            cancel(parent, 9999);
            // The reply is a queue barrier for the late metadata and wrong-ID cancel.
            let second = create(7002);
            assert!(IsWindow(first).as_bool());
            let mut buf = [0u16; 128];
            let field = GetDlgItem(first, super::super::IDC_PROMPT_APP);
            let n = GetWindowTextW(field, &mut buf) as usize;
            assert_eq!(String::from_utf16_lossy(&buf[..n]), "Example Studio");
            let wait_closed = |hwnd| {
                let deadline = Instant::now() + Duration::from_secs(3);
                while IsWindow(hwnd).as_bool() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert!(!IsWindow(hwnd).as_bool());
            };
            cancel(parent, 7001);
            wait_closed(first);
            assert!(
                IsWindow(second).as_bool(),
                "an old cancellation must not close a later prompt"
            );
            PostMessageW(second, WM_KEYDOWN, WPARAM(VK_ESCAPE.0 as usize), LPARAM(0)).unwrap();
            wait_closed(second);
            let mut msg = MSG::default();
            assert!(
                !PeekMessageW(
                    &mut msg,
                    parent,
                    super::super::WM_USER_CONNECT_ALLOW,
                    super::super::WM_USER_CONNECT_BLOCK,
                    PM_REMOVE
                )
                .as_bool(),
                "neither Escape nor programmatic cancellation may send a firewall choice"
            );
            let mut closed_ids = Vec::new();
            while PeekMessageW(
                &mut msg,
                parent,
                super::super::WM_USER_CONNECT_PROMPT_CLOSED,
                super::super::WM_USER_CONNECT_PROMPT_CLOSED,
                PM_REMOVE,
            )
            .as_bool()
            {
                if let Some(event) =
                    crate::gui::msg_slab::take::<super::super::PromptEvent>(msg.wParam.0)
                {
                    closed_ids.push(event.id);
                }
            }
            closed_ids.sort_unstable();
            assert_eq!(closed_ids, vec![7001, 7002]);
            assert!(
                !PeekMessageW(
                    &mut msg, parent, WM_USER_CONNECT_PROMPT_SHOWN,
                    WM_USER_CONNECT_PROMPT_SHOWN, PM_REMOVE,
                ).as_bool(),
                "hidden prompts must not issue a visibility acknowledgement"
            );
            let _ = DestroyWindow(parent);
        }
    }
}
