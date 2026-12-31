//! A short list of already verified requests. No path outside the list is grantable.

use super::*;
use crate::package_identity::{drive_path, folded_eq};
use windows::Win32::Foundation::RECT;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::w;

pub(super) const CHECK: i32 = 1220;
pub(super) const PATH: i32 = 1230;
pub(super) const REMOTE: i32 = 1240;

#[derive(Clone)]
pub(super) struct Group {
    pub name: String,
    pub publisher: String,
    pub root: PathBuf,
    pub items: Vec<GroupItem>,
}

pub(super) fn is_checkbox(id: i32) -> bool {
    (CHECK..CHECK + MAX_GROUP_ITEMS as i32).contains(&id)
}

pub(super) fn checked(hwnd: HWND, index: usize) -> bool {
    unsafe {
        let button = GetDlgItem(hwnd, CHECK + index as i32);
        SendMessageW(button, BM_GETCHECK, WPARAM(0), LPARAM(0)).0 == 1
    }
}

impl Group {
    pub fn new(name: &str, publisher: &str, root: &Path, items: Vec<GroupItem>) -> Option<Self> {
        let name = identity_text(name);
        if name.is_empty() || !(2..=MAX_GROUP_ITEMS).contains(&items.len()) {
            return None;
        }
        // The family root may have filesystem casing while WFP paths are
        // lowercase. Compare whole parents, then preserve the original suffix.
        drive_path(root)?;
        let depth = root.components().count();
        for (index, item) in items.iter().enumerate() {
            drive_path(&item.path)?;
            let parent: PathBuf = item.path.components().take(depth).collect();
            let text = item.path.to_str()?;
            if !folded_eq(root, &parent) || item.path.components().count() <= depth
                || identity_text(text) != text
                || items[..index].iter().any(|other|
                    item.id == other.id || folded_eq(&item.path, &other.path))
            {
                return None;
            }
        }
        Some(Self { name, publisher: identity_text(publisher), root: root.into(), items })
    }

    /// Use the existing dialog font and dialog units. Read-only edits keep
    /// long relative paths and IPv6 endpoints scrollable and selectable.
    pub fn layout(&self, hwnd: HWND) -> windows::core::Result<()> {
        const WIDTH: i32 = 360;
        const LEFT: i32 = 12;
        const RIGHT: i32 = WIDTH - LEFT;
        const SECOND: i32 = 222;
        const FIRST_ROW: i32 = 98;
        const STEP: i32 = 17;
        let hint = FIRST_ROW + STEP * self.items.len() as i32 + 2;
        let actions = hint + 20;
        let units = |left, top, right, bottom| -> windows::core::Result<RECT> {
            let mut rect = RECT { left, top, right, bottom };
            unsafe { MapDialogRect(hwnd, &mut rect)?; }
            Ok(rect)
        };
        let position = |id, x, y, right, height| {
            let rect = units(x, y, right, y + height)?;
            unsafe {
                SetWindowPos(
                    GetDlgItem(hwnd, id), HWND_BOTTOM, rect.left, rect.top,
                    rect.right - rect.left, rect.bottom - rect.top, SWP_NOACTIVATE,
                )
            }
        };
        unsafe {
            let mut outer = RECT::default();
            let mut client = RECT::default();
            GetWindowRect(hwnd, &mut outer)?;
            GetClientRect(hwnd, &mut client)?;
            let size = units(0, 0, WIDTH, actions + 27)?;
            SetWindowPos(
                hwnd, HWND::default(), 0, 0,
                size.right + outer.right - outer.left - client.right,
                size.bottom + outer.bottom - outer.top - client.bottom,
                SWP_NOMOVE | SWP_NOACTIVATE | SWP_NOZORDER,
            )?;
        }
        position(IDC_PROMPT_HEADER, LEFT, 10, RIGHT, 14)?;
        position(IDC_PROMPT_APP, 84, 30, RIGHT, 12)?;
        position(IDC_PROMPT_SIGNER, 68, 47, RIGHT, 12)?;
        position(IDC_PROMPT_PATH, 68, 63, RIGHT, 12)?;
        position(IDC_REMOTE_LABEL, LEFT, 82, SECOND - 5, 12)?;
        position(IDC_PROMPT_REMOTE, SECOND, 82, RIGHT, 12)?;
        let font = unsafe {
            SendMessageW(GetDlgItem(hwnd, IDC_PROMPT_PATH), WM_GETFONT, WPARAM(0), LPARAM(0))
        };
        let instance = unsafe { GetModuleHandleW(PCWSTR::null())? };
        let depth = self.root.components().count();
        for (index, item) in self.items.iter().enumerate() {
            let id = index as i32;
            let top = FIRST_ROW + STEP * id;
            let relative: PathBuf = item.path.components().skip(depth).collect();
            let path = relative.to_string_lossy();
            // The compact checkbox has an accessible name. The adjacent edit
            // presents the unescaped, copyable text at the native font size.
            let caption = path.replace('&', "&&");
            for (base, x, right, text) in [
                (CHECK, LEFT, LEFT + 10, caption.as_str()),
                (PATH, LEFT + 13, SECOND - 5, path.as_ref()),
                (REMOTE, SECOND, RIGHT, item.remote.as_str()),
            ] {
                let (class, style) = if base == CHECK {
                    (w!("Button"), BS_AUTOCHECKBOX)
                } else {
                    (w!("Edit"), ES_READONLY | ES_AUTOHSCROLL)
                };
                let text = wide(text);
                unsafe {
                    let control = CreateWindowExW(
                        WINDOW_EX_STYLE(0), class, PCWSTR(text.as_ptr()),
                        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(style as u32),
                        0, 0, 0, 0, hwnd, HMENU((base + id) as isize), instance, None,
                    );
                    if control.0 == 0 {
                        return Err(windows::core::Error::from_win32());
                    }
                    SendMessageW(control, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(0));
                    if base == CHECK {
                        SendMessageW(control, BM_SETCHECK, WPARAM(1), LPARAM(0));
                    }
                }
                position(base + id, x, top, right, 12)?;
            }
        }
        position(IDC_PROMPT_QUESTION, LEFT, hint, RIGHT, 16)?;
        position(IDC_PROMPT_COUNTDOWN, LEFT, actions, RIGHT - 112, 15)?;
        position(IDC_PROMPT_BLOCK, RIGHT - 105, actions, RIGHT - 55, 15)?;
        position(IDC_PROMPT_ALLOW, RIGHT - 50, actions, RIGHT, 15)
    }
}
