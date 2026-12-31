// AskWall — modeless first-connection prompt shown without activation.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.
//
// Pops centered on the main window or its monitor's work area when:
//   1. AskWall's per-app filter set is active (default-deny is
//      installed at FW_WEIGHT_LOWEST).
//   2. Notifications are enabled (`Settings.enable_notifications`).
//   3. An eligible drop surfaces an undecided app that hasn't been
//      shown a prompt yet. Cataloging alone does not count as showing.
//
// Modeless on purpose: upstream simplewall's notification window
// doesn't grab focus from the user, and stealing focus from
// whatever they were typing into is awful UX. Show without activation,
// then let Windows activate the prompt on a user's click.
//
// Visibility, decisions and closure are delivered as tokenized messages.
// An explicit Block is a durable decision. Escape, Alt+F4 and the title-bar
// close button dismiss this prompt without deciding for the user.

#![cfg(windows)]

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

mod group;
mod host;

pub(super) const MAX_GROUP_ITEMS: usize = 5;

use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::Controls::EM_SETSEL;
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::Shell::ExtractIconExW;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateDialogParamW, CreatePopupMenu, DestroyMenu, DestroyWindow, GWLP_USERDATA,
    EN_SETFOCUS, GetDlgItem, GetWindowLongPtrW, HWND_NOTOPMOST, HWND_TOPMOST, KillTimer, MF_STRING,
    CopyIcon, DestroyIcon, GetSystemMetrics, HICON, IDI_APPLICATION, IMAGE_ICON, LR_SHARED,
    LoadImageW, SM_CXSMICON, SM_CYSMICON, STM_GETICON, STM_SETICON, SendMessageW, WM_DESTROY,
    PostMessageW, SW_SHOWNA, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SetTimer, SetWindowLongPtrW,
    SetWindowPos, SetWindowTextW, ShowWindow, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_TOPALIGN,
    TrackPopupMenu, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_INITDIALOG, WM_NCDESTROY,
    WM_TIMER,
};
use windows::core::PCWSTR;

use super::wide;

const IDD_CONNECT_PROMPT: u16 = 120;
const IDC_PROMPT_PATH: i32 = 1200;
const IDC_PROMPT_REMOTE: i32 = 1201;
const IDC_PROMPT_COUNTDOWN: i32 = 1202;
const IDC_PROMPT_ALLOW: i32 = 1;
const IDC_PROMPT_BLOCK: i32 = 2;
/// Context-menu command IDs. Picked above the IDC_PROMPT_* range
/// so a stray click never conflicts with the dialog's own
/// controls. Returned via TPM_RETURNCMD so the menu's value lives
/// only inside `dialog_proc`'s WM_CONTEXTMENU branch.
const IDC_PROMPT_HEADER: i32 = 1203;
const IDC_PROMPT_QUESTION: i32 = 1204;
const IDC_PROMPT_SIGNER: i32 = 1205;
const IDC_PATH_LABEL: i32 = 1206;
const IDC_REMOTE_LABEL: i32 = 1207;
const IDC_SIGNER_LABEL: i32 = 1208;
const IDC_APP_LABEL: i32 = 1209;
const IDC_PROMPT_APP: i32 = 1210;
const IDC_PROMPT_ICON: i32 = 1211;
const IDM_PROMPT_COPY_DETAILS: i32 = 4001;

/// Safety timer — buttons are visibly disabled (greyed) for this
/// many milliseconds after the dialog appears. Prevents the user
/// from accidentally clicking when the prompt pops over a click
/// they were already executing. Matches upstream simplewall's
/// `NOTIFY_TIMER_SAFETY_TIMEOUT = 900`.
const SAFETY_TIMEOUT_MS: u32 = 900;

/// Timer tick rate while counting down. 100 ms gives a smooth
/// "0.9s → 0.8s → 0.7s …" countdown text without doing much
/// repaint work.
const COUNTDOWN_TICK_MS: u32 = 100;

/// Timer ID for the safety countdown.
const TIMER_SAFETY: usize = 0x1A1A;

/// An explicit Allow click posts a single-use PromptEvent token.
pub const WM_USER_CONNECT_ALLOW: u32 = windows::Win32::UI::WindowsAndMessaging::WM_USER + 0x102;

/// Only an explicit Block click records a durable denial.
pub const WM_USER_CONNECT_BLOCK: u32 = windows::Win32::UI::WindowsAndMessaging::WM_USER + 0x103;

/// Release the reservation on closure or failed creation. This is neither
/// a visibility acknowledgement nor a decision. DNS refresh owns 0x104.
pub const WM_USER_CONNECT_PROMPT_CLOSED: u32 =
    windows::Win32::UI::WindowsAndMessaging::WM_USER + 0x105;

/// Sent once by the host after the requested prompt becomes visible.
pub const WM_USER_CONNECT_PROMPT_SHOWN: u32 =
    windows::Win32::UI::WindowsAndMessaging::WM_USER + 0x106;

/// Keep the visibility token distinct from tokens accepted for user choices.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PromptShown(pub PromptEvent);

/// Original request identity sent back for decisions and dismissals.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PromptEvent {
    pub path: PathBuf,
    pub id: u64,
}

#[derive(Clone)]
pub(super) struct GroupItem {
    pub path: PathBuf,
    pub id: u64,
    pub remote: String,
}

impl GroupItem {
    fn event(&self) -> PromptEvent {
        PromptEvent { path: self.path.clone(), id: self.id }
    }
}

#[derive(Clone)]
enum Prompt {
    Single { item: GroupItem, review_change: bool },
    Group(group::Group),
}

impl Prompt {
    fn single(path: impl Into<PathBuf>, remote: &str, review_change: bool, id: u64) -> Self {
        Self::Single {
            item: GroupItem { path: path.into(), id, remote: remote.to_owned() },
            review_change,
        }
    }

    fn items(&self) -> &[GroupItem] {
        match self {
            Self::Single { item, .. } => std::slice::from_ref(item),
            Self::Group(group) => &group.items,
        }
    }
}

/// Stored in GWLP_USERDATA until WM_NCDESTROY on the prompt thread.
struct DialogState {
    parent: HWND,
    prompt: Prompt,
    icon: Cell<Option<PromptIcon>>,
    // TrackPopupMenu can pump updates or destroy the dialog while the menu is open.
    details: Rc<RefCell<String>>,
    path_focused_once: Cell<bool>,
    /// Safety-armed flag. `false` until the SAFETY_TIMEOUT_MS
    /// countdown completes; while false, the buttons render
    /// greyed-out and clicks are ignored. Cell because the
    /// dialog state is borrowed re-entrantly across paint and
    /// timer callbacks.
    armed: Cell<bool>,
    /// Elapsed wall time, independent of delayed/coalesced WM_TIMER messages.
    shown_at: Cell<Instant>,
}

/// Show the centered Allow/Block prompt for `app_path`
/// connecting to `remote`. Returns immediately (modeless) — the
/// user's Allow choice arrives at `parent` as
/// `WM_USER_CONNECT_ALLOW`, and explicit denial as `WM_USER_CONNECT_BLOCK`.
/// On close (any reason) the dialog posts `WM_USER_CONNECT_PROMPT_CLOSED` so the
/// parent can clear its per-app "prompt already open" guard.
///
/// Returns `true` once creation is queued on the host thread. Only
/// `WM_USER_CONNECT_PROMPT_SHOWN` confirms that the prompt appeared.
pub fn show_async(
    parent: HWND,
    app_path: &Path,
    remote: &str,
    review_change: bool,
    id: u64,
) -> bool {
    queue(parent, Prompt::single(app_path, remote, review_change, id))
}

/// The caller has independently verified the common signer and install root.
/// Each decision still targets exactly one original request.
pub(super) fn show_group(
    parent: HWND,
    name: &str,
    publisher: &str,
    root: &Path,
    items: Vec<GroupItem>,
) -> bool {
    group::Group::new(name, publisher, root, items)
        .is_some_and(|group| queue(parent, Prompt::Group(group)))
}

fn queue(parent: HWND, prompt: Prompt) -> bool {
    host::post(host::Request {
        parent: parent.0,
        prompt,
        dark: super::theme::requested(parent),
        visible: true,
        #[cfg(test)]
        reply: None,
    })
}

/// Only private icons go here. Shared Windows resources are copied first.
struct PromptIcon(HICON);

impl Drop for PromptIcon {
    fn drop(&mut self) {
        unsafe { let _ = DestroyIcon(self.0); }
    }
}

impl PromptIcon {
    /// Run on the metadata worker. No shell associations, overlays or execution.
    fn from_executable(path: &Path, inventory: &super::app_metadata::Inventory) -> Option<Self> {
        let path = crate::profile::App::resolve(path);
        let _local_file = super::app_metadata::local_executable(&path)?;
        Self::extract(&path).or_else(|| {
            let icon = inventory.install_icon(&path)?;
            let _resource = super::app_metadata::local_executable(icon)?;
            Self::extract(icon)
        })
    }

    fn extract(path: &Path) -> Option<Self> {
        let path_w = wide(path.to_str()?);
        let mut small = HICON::default();
        let count = unsafe {
            ExtractIconExW(PCWSTR(path_w.as_ptr()), 0, None, Some(&mut small), 1)
        };
        if small.is_invalid() {
            return None;
        }
        (count == 1).then_some(Self(small))
    }

    fn generic() -> Option<Self> {
        unsafe {
            let shared = LoadImageW(
                None, IDI_APPLICATION, IMAGE_ICON,
                GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED,
            ).ok()?;
            CopyIcon(HICON(shared.0)).ok().map(Self)
        }
    }
}

pub(super) struct IdentityUpdate {
    parent: isize,
    id: u64,
    path: PathBuf,
    name: String,
    publisher: String,
    signer: Option<String>,
    icon: Option<PromptIcon>,
}

/// A complete display snapshot. Only an independently verified signer
/// may populate `signer`. The host never uses these values for decisions.
pub(super) fn prepare_identity(
    parent: HWND,
    id: u64,
    path: &Path,
    name: &str,
    publisher: &str,
    signer: Option<&str>,
    inventory: &super::app_metadata::Inventory,
) -> IdentityUpdate {
    IdentityUpdate {
        parent: parent.0,
        id,
        path: path.to_path_buf(),
        name: name.to_owned(),
        publisher: publisher.to_owned(),
        signer: signer.map(str::to_owned),
        icon: PromptIcon::from_executable(path, inventory),
    }
}

pub(super) fn update_identity(update: IdentityUpdate) {
    host::update_identity(update);
}

fn apply_identity(hwnd: HWND, update: &mut IdentityUpdate) {
    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw == 0 {
        return;
    }
    // Called on the host thread for a live prompt from its own window map.
    let state = unsafe { &*(raw as *const DialogState) };
    let item = &state.prompt.items()[0];
    if state.parent.0 == update.parent
        && item.id == update.id
        && item.path.as_os_str() == update.path.as_os_str()
    {
        state.set_icon(hwnd, update.icon.take().or_else(PromptIcon::generic));
        // A component icon can represent this batch, but its version strings
        // must never replace the verified common publisher or product name.
        if matches!(state.prompt, Prompt::Single { .. }) {
            state.show_identity(hwnd, &update.name, &update.publisher, update.signer.as_deref());
        }
    }
}

/// Untrusted version strings must stay on one line and cannot change
/// the direction of the executable name or verification prefix.
fn identity_text(value: &str) -> String {
    value
        .replace(
            |c: char| {
                c.is_control()
                    || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
            },
            " ",
        )
        .trim()
        .to_owned()
}

impl DialogState {
    fn selected(&self, hwnd: HWND) -> impl Iterator<Item = &GroupItem> {
        self.prompt.items().iter().enumerate().filter_map(move |(index, item)| {
            (matches!(self.prompt, Prompt::Single { .. }) || group::checked(hwnd, index))
                .then_some(item)
        })
    }

    fn sync_buttons(&self, hwnd: HWND) {
        let enabled = self.armed.get() && self.selected(hwnd).next().is_some();
        unsafe {
            let _ = EnableWindow(GetDlgItem(hwnd, IDC_PROMPT_ALLOW), enabled);
            let _ = EnableWindow(GetDlgItem(hwnd, IDC_PROMPT_BLOCK), enabled);
        }
    }

    fn set_icon(&self, hwnd: HWND, icon: Option<PromptIcon>) {
        let ctrl = unsafe { GetDlgItem(hwnd, IDC_PROMPT_ICON) };
        if ctrl.0 == 0 {
            return;
        }
        let requested = icon.as_ref().map(|i| i.0).unwrap_or_default();
        let installed = unsafe {
            SendMessageW(ctrl, STM_SETICON, WPARAM(requested.0 as usize), LPARAM(0));
            HICON(SendMessageW(ctrl, STM_GETICON, WPARAM(0), LPARAM(0)).0)
        };
        // SS_REALSIZECONTROL may install a resized copy. Retain only the handle
        // in the control. A rejected replacement may also leave the old one there.
        let old = self.icon.take();
        self.icon.set(if installed.is_invalid() {
            None
        } else if installed == requested {
            icon
        } else if old.as_ref().is_some_and(|old| installed == old.0) {
            old
        } else {
            Some(PromptIcon(installed))
        });
    }

    fn show_identity(&self, hwnd: HWND, name: &str, publisher: &str, signer: Option<&str>) {
        let items = self.prompt.items();
        let file = identity_text(&items[0].path.file_name().unwrap_or_default().to_string_lossy());
        let name = identity_text(name);
        // The path remains visible on its own line, including the real executable.
        let application = if name.is_empty() { file } else { name };
        let signer = identity_text(signer.unwrap_or_default());
        let publisher = identity_text(publisher);
        let company = if !signer.is_empty() {
            format!("{} · {signer}", rust_i18n::t!("rc_prompt.verified"))
        } else if matches!(self.prompt, Prompt::Group(_)) {
            rust_i18n::t!("rc_prompt.verified").to_string()
        } else if !publisher.is_empty() {
            format!("{} · {publisher}", rust_i18n::t!("rc_prompt.unverified"))
        } else {
            rust_i18n::t!("rc_prompt.unknown").to_string()
        };
        let mut details = format!(
            "{}  {application}\r\n{}  {}\r\n{}  {company}\r\n{}  {}",
            rust_i18n::t!("rc_prompt.app"),
            rust_i18n::t!("rc_prompt.path"),
            items[0].path.display(),
            rust_i18n::t!("rc_prompt.publisher"),
            rust_i18n::t!("rc_prompt.remote"),
            items[0].remote,
        );
        for item in &items[1..] {
            details.push_str(&format!(
                "\r\n{}  {}\r\n{}  {}",
                rust_i18n::t!("rc_prompt.path"), item.path.display(),
                rust_i18n::t!("rc_prompt.remote"), item.remote,
            ));
        }
        *self.details.borrow_mut() = details;
        set_text(hwnd, IDC_PROMPT_APP, &application);
        set_text(hwnd, IDC_PROMPT_SIGNER, &company);
    }
}

pub(super) fn shutdown() {
    host::shutdown();
}

pub(super) fn cancel(parent: HWND, id: u64) {
    host::cancel(parent, id);
}

pub(super) fn set_dark_mode(dark: bool) {
    host::set_dark_mode(dark);
}

fn create_prompt(owner: HWND, request: &host::Request) -> HWND {
    let parent = HWND(request.parent);
    let mut state = Some(Box::new(DialogState {
        parent,
        prompt: request.prompt.clone(),
        icon: Cell::new(None),
        details: Rc::default(),
        path_focused_once: Cell::new(false),
        armed: Cell::new(false),
        shown_at: Cell::new(Instant::now()),
    }));

    let hi = match unsafe { GetModuleHandleW(PCWSTR::null()) } {
        Ok(h) => h,
        Err(_) => return HWND::default(),
    };

    let hwnd = unsafe {
        CreateDialogParamW(
            hi,
            PCWSTR(IDD_CONNECT_PROMPT as usize as *const u16),
            owner,
            Some(dialog_proc),
            LPARAM(&mut state as *mut Option<Box<DialogState>> as isize),
        )
    };
    if hwnd.0 == 0 {
        return HWND::default();
    }
    if let Prompt::Group(group) = &request.prompt {
        if group.layout(hwnd).is_err() {
            // Never show an incomplete set of components. The host destroys
            // hidden dialogs and releases every reservation without a receipt.
            return hwnd;
        }
    }
    super::theme::apply(hwnd, request.dark);
    super::theme::heading(hwnd, IDC_PROMPT_HEADER);
    // Keep the hidden prompt-thread owner. Only use the main HWND for geometry.
    super::window_state::center_popup(hwnd, parent);
    if !request.visible {
        return hwnd;
    }
    unsafe {
        let raw = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
        let state = &*(raw as *const DialogState);
        state.shown_at.set(Instant::now());
    }
    // Suppress activation only while showing and positioning the prompt.
    // The default WM_MOUSEACTIVATE handler must still accept a later click.
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOWNA);
    }

    // Raise once so a maximized window does not hide the prompt, then
    // restore normal z-order. Both moves leave the active window alone.
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
        let _ = SetWindowPos(
            hwnd,
            HWND_NOTOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
    hwnd
}

unsafe extern "system" fn dialog_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> isize {
    match msg {
        WM_INITDIALOG => {
            // Transfer ownership only once initialization begins. If creation
            // fails before/after this point either the caller or NCDESTROY frees it.
            let pending = unsafe { &mut *(lparam.0 as *mut Option<Box<DialogState>>) };
            let Some(state) = pending.take() else {
                return 0;
            };
            let raw = Box::into_raw(state);
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);
            }
            let state = unsafe { &*raw };
            set_text(hwnd, IDC_APP_LABEL, &rust_i18n::t!("rc_prompt.app"));
            set_text(hwnd, IDC_PATH_LABEL, &rust_i18n::t!("rc_prompt.path"));
            set_text(hwnd, IDC_REMOTE_LABEL, &rust_i18n::t!("rc_prompt.remote"));
            set_text(hwnd, IDC_SIGNER_LABEL, &rust_i18n::t!("rc_prompt.publisher"));
            state.set_icon(hwnd, PromptIcon::generic());
            let (header, hint) = match &state.prompt {
                Prompt::Single { item, review_change } => {
                    set_text(hwnd, IDC_PROMPT_PATH, &item.path.to_string_lossy());
                    set_text(hwnd, IDC_PROMPT_REMOTE, &item.remote);
                    state.show_identity(hwnd, "", "", None);
                    let header = if *review_change { "rc_prompt.changed" } else { "rc_prompt.header" };
                    (header, "rc_prompt.question")
                }
                Prompt::Group(group) => {
                    set_text(hwnd, IDC_PROMPT_PATH, &group.root.to_string_lossy());
                    set_text(hwnd, IDC_REMOTE_LABEL, &rust_i18n::t!("rc_prompt.component"));
                    set_text(hwnd, IDC_PROMPT_REMOTE, &rust_i18n::t!("rc_prompt.remote"));
                    state.show_identity(hwnd, &group.name, "", Some(&group.publisher));
                    ("rc_prompt.group_header", "rc_prompt.group_hint")
                }
            };
            set_text(
                hwnd,
                IDC_PROMPT_COUNTDOWN,
                &countdown_label(SAFETY_TIMEOUT_MS),
            );
            set_text(hwnd, IDC_PROMPT_HEADER, &rust_i18n::t!(header));
            set_text(hwnd, IDC_PROMPT_ALLOW, &rust_i18n::t!("rc_prompt.allow"));
            set_text(hwnd, IDC_PROMPT_BLOCK, &rust_i18n::t!("rc_prompt.block"));
            set_text(hwnd, IDC_PROMPT_QUESTION, &rust_i18n::t!(hint));
            let title_w = wide(&rust_i18n::t!("rc_prompt.title"));
            unsafe {
                let _ = SetWindowTextW(hwnd, PCWSTR(title_w.as_ptr()));
            }
            // Native disabled controls provide the accessibility state too.
            unsafe {
                SetTimer(hwnd, TIMER_SAFETY, COUNTDOWN_TICK_MS, None);
            }
            // Do not set keyboard focus during creation.
            0
        }
        WM_CLOSE => {
            unsafe { let _ = DestroyWindow(hwnd); }
            1
        }
        WM_TIMER => {
            if wparam.0 != TIMER_SAFETY {
                return 0;
            }
            let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
            if raw == 0 {
                return 0;
            }
            let state = unsafe { &*(raw as *const DialogState) };
            let remaining = remaining_safety_ms(state.shown_at.get().elapsed());
            if remaining == 0 {
                state.armed.set(true);
                set_text(hwnd, IDC_PROMPT_COUNTDOWN, "");
                unsafe {
                    let _ = KillTimer(hwnd, TIMER_SAFETY);
                }
                state.sync_buttons(hwnd);
            } else {
                set_text(hwnd, IDC_PROMPT_COUNTDOWN, &countdown_label(remaining));
            }
            1
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as i32;
            // The dialog manager also routes title-bar Close and keyboard
            // cancellation through IDCANCEL (2), our Block button's ID.
            // Only an actual button notification carries its HWND in lParam.
            // A stray Enter while inspecting the path is not an Allow click.
            if id == IDC_PROMPT_ALLOW && lparam.0 == 0 {
                return 1;
            }
            if id == IDC_PROMPT_BLOCK && lparam.0 == 0 {
                unsafe { let _ = DestroyWindow(hwnd); }
                return 1;
            }
            let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
            if raw == 0 {
                return 0;
            }
            let state = unsafe { &*(raw as *const DialogState) };
            // On first activation the dialog manager selects the entire first
            // tab stop before EN_SETFOCUS, even for a read-only edit. Leave
            // focus there and preserve subsequent mouse and Tab selections.
            if id == IDC_PROMPT_PATH && (wparam.0 >> 16) as u32 == EN_SETFOCUS
                && !state.path_focused_once.replace(true)
            {
                unsafe {
                    SendMessageW(GetDlgItem(hwnd, IDC_PROMPT_PATH), EM_SETSEL, WPARAM(0), LPARAM(0));
                }
                return 1;
            }
            if group::is_checkbox(id) && matches!(state.prompt, Prompt::Group(_)) {
                state.sync_buttons(hwnd);
                return 1;
            }
            let message = match id {
                IDC_PROMPT_ALLOW => WM_USER_CONNECT_ALLOW,
                IDC_PROMPT_BLOCK => WM_USER_CONNECT_BLOCK,
                _ => return 0,
            };
            if !state.armed.get() || wparam.0 >> 16 != 0 || unsafe { GetDlgItem(hwnd, id) }.0 != lparam.0 {
                return 0;
            }
            let mut selected = state.selected(hwnd).peekable();
            if selected.peek().is_none() {
                return 1;
            }
            for item in selected {
                post_event(state.parent, message, item.event());
            }
            unsafe { let _ = DestroyWindow(hwnd); }
            1
        }
        WM_CONTEXTMENU => {
            // Right-click anywhere on the dialog body. Show a small
            // "Copy details" popup so the user can grab the path +
            // remote endpoint + signer (if known) as a multi-line
            // string. Ctrl+C in the path edit copies only its selection.
            let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
            if raw == 0 {
                return 0;
            }
            let state = unsafe { &*(raw as *const DialogState) };
            // TrackPopupMenu pumps messages; cancellation can destroy this
            // dialog and its state while the menu is open.
            let details = Rc::clone(&state.details);
            let clipboard_owner = state.parent;
            // lparam packs cursor coords (LOWORD = x, HIWORD = y) in
            // screen coordinates already, which is what TrackPopupMenu
            // wants.
            let raw_xy = lparam.0 as u32;
            let mut x = (raw_xy & 0xFFFF) as i16 as i32;
            let mut y = ((raw_xy >> 16) & 0xFFFF) as i16 as i32;
            // Some right-click sources (Shift+F10 keyboard chord,
            // for example) pass `(-1, -1)` meaning "use the
            // default location". Map that to the dialog's own
            // top-left so the menu still appears somewhere
            // visible. Mouse right-clicks always pass real coords.
            if x == -1 && y == -1 {
                use windows::Win32::Foundation::RECT;
                use windows::Win32::UI::WindowsAndMessaging::GetWindowRect;
                let mut rect = RECT::default();
                if unsafe { GetWindowRect(hwnd, &mut rect) }.is_ok() {
                    x = rect.left + 8;
                    y = rect.top + 32;
                }
            }
            let menu = match unsafe { CreatePopupMenu() } {
                Ok(m) => m,
                Err(_) => return 0,
            };
            let mut wlabel = super::wide(&rust_i18n::t!("context.copy_details"));
            unsafe {
                let _ = AppendMenuW(
                    menu,
                    MF_STRING,
                    IDM_PROMPT_COPY_DETAILS as usize,
                    windows::core::PCWSTR(wlabel.as_mut_ptr()),
                );
            }
            let cmd = unsafe {
                TrackPopupMenu(
                    menu,
                    TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD,
                    x,
                    y,
                    0,
                    hwnd,
                    None,
                )
            };
            unsafe {
                let _ = DestroyMenu(menu);
            }
            if cmd.0 as i32 == IDM_PROMPT_COPY_DETAILS {
                let bundle = details.borrow().clone();
                super::main_window::set_clipboard_text(clipboard_owner, &bundle);
            }
            1
        }
        WM_DESTROY => {
            // Detach while the child still exists, before freeing its private icon.
            let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
            if raw != 0 {
                let state = unsafe { &*(raw as *const DialogState) };
                state.set_icon(hwnd, None);
            }
            0
        }
        WM_NCDESTROY => {
            // Reclaim the heap-allocated state so we don't leak.
            let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
            if raw != 0 {
                // Release this window's reservation for every close path.
                let state = unsafe { &*(raw as *const DialogState) };
                for item in state.prompt.items() {
                    host::forget(state.parent, item.id);
                    post_event(state.parent, WM_USER_CONNECT_PROMPT_CLOSED, item.event());
                }
                unsafe {
                    let _ = Box::from_raw(raw as *mut DialogState);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                }
            }
            0
        }
        _ => 0,
    }
}

fn countdown_label(remaining_ms: u32) -> String {
    if remaining_ms == 0 {
        String::new()
    } else {
        format!("{:.1} s", remaining_ms as f32 / 1000.0)
    }
}

fn remaining_safety_ms(elapsed: Duration) -> u32 {
    u128::from(SAFETY_TIMEOUT_MS).saturating_sub(elapsed.as_millis()) as u32
}

fn post_event<T: Send + 'static>(parent: HWND, message: u32, event: T) {
    if parent.0 == 0 {
        return;
    }
    let token = super::msg_slab::stash(event);
    if unsafe { PostMessageW(parent, message, WPARAM(token), LPARAM(0)) }.is_err() {
        let _ = super::msg_slab::take::<T>(token);
    }
}

fn set_text(hwnd: HWND, id: i32, text: &str) {
    let ctrl = unsafe { GetDlgItem(hwnd, id) };
    if ctrl.0 == 0 {
        return;
    }
    let mut wbuf = wide(text);
    unsafe {
        let _ = SetWindowTextW(ctrl, PCWSTR(wbuf.as_mut_ptr()));
    }
}

/// A test-only local binary with real embedded AskWall icon resources.
#[cfg(test)]
fn sample_executable_icon() -> PromptIcon {
    let exe = std::env::current_exe().expect("test executable path");
    PromptIcon::from_executable(&exe, &Default::default())
        .expect("embedded icon of the local AskWall test executable")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_timer_uses_elapsed_time_and_keeps_initial_click_guard() {
        assert_eq!(remaining_safety_ms(Duration::from_millis(0)), 900);
        assert_eq!(remaining_safety_ms(Duration::from_millis(899)), 1);
        assert_eq!(remaining_safety_ms(Duration::from_millis(900)), 0);
        assert_eq!(remaining_safety_ms(Duration::from_secs(5)), 0);
    }

    #[test]
    fn native_close_leaves_the_decision_pending() {
        use windows::Win32::UI::WindowsAndMessaging::*;
        use windows::core::w;
        unsafe {
            let parent = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("prompt close regression"),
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
            for (id, message, command) in [
                (901, WM_CLOSE, 0),
                (902, WM_COMMAND, IDC_PROMPT_BLOCK as usize),
                (903, WM_SYSCOMMAND, SC_CLOSE as usize),
            ] {
                let (reply, receive) = std::sync::mpsc::channel();
                assert!(host::post(host::Request {
                    parent: parent.0,
                    prompt: Prompt::single(r"C:\close-test.exe", "127.0.0.1", false, id),
                    visible: false,
                    dark: false,
                    reply: Some(reply),
                }));
                let dialog = HWND(receive.recv_timeout(Duration::from_secs(3)).unwrap());
                assert_ne!(dialog.0, 0);
                assert_ne!(
                    SendMessageTimeoutW(
                        dialog,
                        message,
                        WPARAM(command),
                        LPARAM(0),
                        SMTO_ABORTIFHUNG,
                        1000,
                        None
                    )
                    .0,
                    0
                );
                assert!(
                    !IsWindow(dialog).as_bool(),
                    "dismiss must not wait for the safety countdown"
                );
                let mut msg = MSG::default();
                assert!(
                    !PeekMessageW(&mut msg, parent, WM_USER_CONNECT_ALLOW, WM_USER_CONNECT_BLOCK, PM_REMOVE).as_bool(),
                    "Dismissing the dialog must not record an answer"
                );
                assert!(
                    PeekMessageW(
                        &mut msg,
                        parent,
                        WM_USER_CONNECT_PROMPT_CLOSED,
                        WM_USER_CONNECT_PROMPT_CLOSED,
                        PM_REMOVE
                    )
                    .as_bool()
                );
                assert_eq!(
                    super::super::msg_slab::take::<PromptEvent>(msg.wParam.0),
                    Some(PromptEvent {
                        path: r"C:\close-test.exe".into(),
                        id
                    })
                );
            }
            DestroyWindow(parent).unwrap();
        }
    }

    #[test]
    fn native_prompt_runs_while_parent_thread_does_not_pump_messages() {
        use windows::Win32::UI::Input::KeyboardAndMouse::{IsWindowEnabled, VK_RETURN, VK_SPACE};
        use windows::Win32::UI::WindowsAndMessaging::*;
        use windows::core::w;
        unsafe {
            let parent = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("prompt test"),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                HWND::default(),
                HMENU::default(),
                GetModuleHandleW(PCWSTR::null()).unwrap(),
                None,
            );
            assert_ne!(parent.0, 0);
            let (reply, receive) = std::sync::mpsc::channel();
            assert!(host::post(host::Request {
                parent: parent.0,
                prompt: Prompt::single(r"C:\test.exe", "127.0.0.1:443", false, 900),
                visible: false,
                dark: false,
                reply: Some(reply)
            }));
            // Deliberately block the owning/main thread, as profile hashing or
            // rebuilding filters used to do. The hidden real dialog must still initialize.
            let dialog = HWND(receive.recv_timeout(Duration::from_secs(3)).unwrap());
            assert_ne!(dialog.0, 0);
            assert!(!IsWindowVisible(dialog).as_bool());
            let send = |msg, wp, lp| {
                assert_ne!(
                    SendMessageTimeoutW(dialog, msg, wp, lp, SMTO_ABORTIFHUNG, 1000, None).0,
                    0,
                    "prompt message loop must stay responsive"
                );
            };
            let allow = GetDlgItem(dialog, IDC_PROMPT_ALLOW);
            let block = GetDlgItem(dialog, IDC_PROMPT_BLOCK);
            assert_ne!(allow.0, 0);
            assert_ne!(block.0, 0);
            assert!(!IsWindowEnabled(allow).as_bool() && !IsWindowEnabled(block).as_bool());
            send(WM_COMMAND, WPARAM(IDC_PROMPT_ALLOW as usize), LPARAM(allow.0));
            assert!(
                IsWindow(dialog).as_bool(),
                "early Allow click must be ignored"
            );
            // The shared prompt thread may receive WM_TIMER late under load.
            // Observe actual readiness without pumping the parent message queue.
            let deadline = Instant::now() + Duration::from_secs(3);
            while !IsWindowEnabled(allow).as_bool() || !IsWindowEnabled(block).as_bool() {
                assert!(Instant::now() < deadline, "prompt buttons did not become enabled");
                std::thread::sleep(Duration::from_millis(10));
            }
            for key in [VK_RETURN, VK_SPACE] {
                PostMessageW(
                    GetDlgItem(dialog, IDC_PROMPT_PATH), WM_KEYDOWN,
                    WPARAM(key.0 as usize), LPARAM(0),
                ).unwrap();
            }
            std::thread::sleep(Duration::from_millis(50));
            send(WM_COMMAND, WPARAM(IDC_PROMPT_ALLOW as usize), LPARAM(0));
            assert!(IsWindow(dialog).as_bool(), "Enter or Space in the path must not decide");
            send(WM_COMMAND, WPARAM(IDC_PROMPT_BLOCK as usize), LPARAM(block.0));
            assert!(!IsWindow(dialog).as_bool());
            let mut msg = MSG::default();
            assert!(
                PeekMessageW(
                    &mut msg,
                    parent,
                    WM_USER_CONNECT_BLOCK,
                    WM_USER_CONNECT_BLOCK,
                    PM_REMOVE
                )
                .as_bool()
            );
            assert_eq!(
                super::super::msg_slab::take::<PromptEvent>(msg.wParam.0),
                Some(PromptEvent {
                    path: r"C:\test.exe".into(),
                    id: 900
                })
            );
            assert!(
                PeekMessageW(
                    &mut msg,
                    parent,
                    WM_USER_CONNECT_PROMPT_CLOSED,
                    WM_USER_CONNECT_PROMPT_CLOSED,
                    PM_REMOVE
                )
                .as_bool()
            );
            let _ = super::super::msg_slab::take::<PromptEvent>(msg.wParam.0);
            DestroyWindow(parent).unwrap();
        }
    }

    #[test]
    fn late_identity_updates_match_the_prompt_and_refresh_copy_details() {
        use windows::Win32::UI::WindowsAndMessaging::GetWindowTextW;
        let request = host::Request {
            parent: 0,
            prompt: Prompt::single(r"C:\Preview\Example.exe", "203.0.113.42:443", false, 334),
            dark: false,
            visible: false,
            reply: None,
        };
        let hwnd = create_prompt(HWND::default(), &request);
        assert_ne!(hwnd.0, 0);
        let read = |id| {
            let mut buf = [0u16; 512];
            let len = unsafe { GetWindowTextW(GetDlgItem(hwnd, id), &mut buf) } as usize;
            String::from_utf16_lossy(&buf[..len])
        };
        let state = unsafe { &*(GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const DialogState) };
        let started = state.shown_at.get();
        let displayed_icon = || unsafe {
            let control = GetDlgItem(hwnd, IDC_PROMPT_ICON);
            HICON(SendMessageW(control, STM_GETICON, WPARAM(0), LPARAM(0)).0)
        };
        let generic = displayed_icon();
        assert!(!generic.is_invalid());
        assert_eq!(read(IDC_PROMPT_APP), "Example.exe");
        assert_eq!(read(IDC_PROMPT_HEADER), rust_i18n::t!("rc_prompt.header").to_string());
        let mut update = IdentityUpdate {
            parent: request.parent,
            id: request.prompt.items()[0].id,
            path: r"C:\Other\Example.exe".into(),
            name: "Example\u{202e}Studio".into(),
            publisher: "Example\n& Co.\u{2067}".into(),
            signer: None,
            icon: Some(sample_executable_icon()),
        };
        apply_identity(hwnd, &mut update);
        update.path = request.prompt.items()[0].path.clone();
        update.parent = 123;
        apply_identity(hwnd, &mut update);
        update.parent = request.parent;
        update.id += 1;
        apply_identity(hwnd, &mut update);
        assert_eq!(displayed_icon(), generic);
        assert!(update.icon.is_some());
        assert_eq!(read(IDC_PROMPT_APP), "Example.exe");
        assert_eq!(read(IDC_PROMPT_SIGNER), rust_i18n::t!("rc_prompt.unknown").to_string());

        update.id = request.prompt.items()[0].id;
        apply_identity(hwnd, &mut update);
        let embedded = displayed_icon();
        assert!(!embedded.is_invalid());
        assert_ne!(embedded, generic);
        assert!(update.icon.is_none());
        assert_eq!(read(IDC_PROMPT_APP), "Example Studio");
        let company = format!("{} · Example & Co.", rust_i18n::t!("rc_prompt.unverified"));
        assert_eq!(read(IDC_PROMPT_SIGNER), company);
        assert!(state.details.borrow().contains(&company));
        assert!(state.details.borrow().contains("Example Studio"));
        update.signer = Some("Verified\u{200f}Org".into());
        apply_identity(hwnd, &mut update);
        assert!(!displayed_icon().is_invalid());
        assert_ne!(displayed_icon(), embedded);
        let verified = format!("{} · Verified Org", rust_i18n::t!("rc_prompt.verified"));
        assert_eq!(read(IDC_PROMPT_SIGNER), verified);
        assert!(state.details.borrow().contains(&verified));
        assert!(!state.details.borrow().contains("Example & Co."));
        assert!(state.details.borrow().contains(r"C:\Preview\Example.exe"));
        assert!(state.details.borrow().contains("203.0.113.42:443"));
        update.signer = Some("\u{0}\u{202a}".into());
        apply_identity(hwnd, &mut update);
        assert_eq!(read(IDC_PROMPT_SIGNER), company);
        assert_eq!(state.shown_at.get(), started);
        assert!(!state.armed.get());
        unsafe { DestroyWindow(hwnd).unwrap() };
    }

    #[test]
    fn prompt_accepts_direct_clicks_without_taking_focus_on_creation() {
        use windows::Win32::UI::Input::KeyboardAndMouse::GetFocus;
        use windows::Win32::UI::WindowsAndMessaging::*;
        let request = host::Request {
            parent: 0,
            prompt: Prompt::single(r"C:\Preview\Example.exe", "203.0.113.42:443", true, 335),
            dark: false, visible: false, reply: None,
        };
        unsafe {
            let before = GetFocus();
            let hwnd = create_prompt(HWND::default(), &request);
            assert_ne!(hwnd.0, 0);
            assert_eq!(GetFocus(), before);
            let mut header = [0u16; 256];
            let n = GetWindowTextW(GetDlgItem(hwnd, IDC_PROMPT_HEADER), &mut header) as usize;
            assert_eq!(String::from_utf16_lossy(&header[..n]), rust_i18n::t!("rc_prompt.changed"));
            let style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
            assert_eq!(style & (WS_EX_NOACTIVATE | WS_EX_TOPMOST).0, 0);
            let click = LPARAM(((WM_LBUTTONDOWN << 16) | HTCLIENT) as isize);
            for target in [hwnd, GetDlgItem(hwnd, IDC_PROMPT_PATH)] {
                let response = SendMessageW(target, WM_MOUSEACTIVATE, WPARAM(hwnd.0 as usize), click);
                assert_eq!(response.0, MA_ACTIVATE as isize);
            }
            DestroyWindow(hwnd).unwrap();
        }
    }

    #[test]
    fn long_unicode_paths_remain_selectable_without_inserted_breaks() {
        use windows::Win32::UI::Controls::EM_GETSEL;
        use windows::Win32::UI::Input::KeyboardAndMouse::GetFocus;
        use windows::Win32::UI::WindowsAndMessaging::*;
        let path = format!(r"C:\{}\Example.exe", "版本 & stable\\".repeat(20));
        let request = host::Request {
            parent: 0,
            prompt: Prompt::single(path.clone(), "[2001:db8::1]:443", false, 333),
            dark: false, visible: false, reply: None,
        };
        let hwnd = create_prompt(HWND::default(), &request);
        assert_ne!(hwnd.0, 0);
        unsafe {
            let edit = GetDlgItem(hwnd, IDC_PROMPT_PATH);
            let mut buf = vec![0u16; path.encode_utf16().count() + 1];
            let len = GetWindowTextW(edit, &mut buf) as usize;
            assert_eq!(String::from_utf16_lossy(&buf[..len]), path);
            let style = GetWindowLongPtrW(edit, GWL_STYLE) as i32;
            assert_ne!(style & ES_READONLY, 0);
            assert_ne!(style & ES_AUTOHSCROLL, 0);
            assert_ne!(style & WS_TABSTOP.0 as i32, 0);
            let selection = || SendMessageW(edit, EM_GETSEL, WPARAM(0), LPARAM(0)).0;
            // Exercise the dialog manager's real default-focus path, without
            // showing the dialog or sending a command to either button.
            SendMessageW(hwnd, WM_SETFOCUS, WPARAM(0), LPARAM(0));
            assert_eq!(GetFocus(), edit);
            assert_eq!(selection(), 0, "initial focus should leave the path unselected");
            SendMessageW(edit, EM_SETSEL, WPARAM(3), LPARAM(9));
            assert_eq!(selection(), (9 << 16) | 3);
            SendMessageW(hwnd, WM_NEXTDLGCTL, WPARAM(edit.0 as usize), LPARAM(1));
            assert_eq!(selection(), (len as isize) << 16, "later Tab navigation remains native");
            DestroyWindow(hwnd).unwrap();
        }
    }
}

/// The real modeless dialog, without a host thread or a visible popup.
#[cfg(test)]
pub(super) fn hidden_prompt_preview(owner: HWND, grouped: bool) -> (HWND, HWND) {
    let path = Path::new(r"C:\AskWall-Preview\Example.exe");
    let remote = "203.0.113.42:443";
    let prompt = if grouped {
        let root = path.parent().unwrap();
        let items = [
            ("Example.exe", remote),
            (r"bin\ExampleAgent.exe", "[2001:db8::8]:443"),
            (r"bin\ExampleService.exe", "192.0.2.15:8443"),
            (r"bin\ExampleMonitor.exe", "198.51.100.5:80"),
            ("ExampleUpdate.exe", "203.0.113.7:443"),
        ].into_iter().enumerate().map(|(i, (file, address))| GroupItem {
            id: i as u64 + 1, path: root.join(file), remote: address.into(),
        }).collect();
        Prompt::Group(group::Group::new("Example Studio", "Example & Co.", root, items).unwrap())
    } else {
        Prompt::single(path, remote, false, 1)
    };
    let dialog = create_prompt(
        owner,
        &host::Request {
            parent: owner.0,
            prompt,
            dark: false,
            visible: false,
            reply: None,
        },
    );
    assert_ne!(dialog.0, 0);
    apply_identity(dialog, &mut IdentityUpdate {
        parent: owner.0,
        id: 1,
        path: path.into(),
        name: "Example Studio".into(),
        publisher: "Example & Co.".into(),
        signer: None,
        icon: Some(sample_executable_icon()),
    });
    // Advance only the hidden fixture's clock. Exercise the real safety timer.
    unsafe {
        let state = &*(GetWindowLongPtrW(dialog, GWLP_USERDATA) as *const DialogState);
        state.shown_at.set(Instant::now() - Duration::from_secs(1));
        SendMessageW(dialog, WM_TIMER, WPARAM(TIMER_SAFETY), LPARAM(0));
        let label = if grouped { group::REMOTE } else { IDC_PROMPT_REMOTE };
        (dialog, GetDlgItem(dialog, label))
    }
}
