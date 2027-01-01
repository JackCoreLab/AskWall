// AskWall — native command bar and search field.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.

#![cfg(windows)]

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{
    BTNS_AUTOSIZE, BTNS_BUTTON, BTNS_SHOWTEXT, CCS_NODIVIDER, I_IMAGENONE, TBBUTTON,
    TBSTATE_CHECKED, TBSTATE_ENABLED, TBSTYLE_EX_DOUBLEBUFFER, TBSTYLE_EX_MIXEDBUTTONS,
    TBSTYLE_FLAT, TBSTYLE_LIST,
    TBSTYLE_TOOLTIPS, TBSTYLE_WRAPABLE, TB_ADDBUTTONS, TB_AUTOSIZE,
    TB_BUTTONSTRUCTSIZE, TB_SETEXTENDEDSTYLE, TOOLBARCLASSNAMEW, WC_EDITW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CW_USEDEFAULT, CreateWindowExW, ES_AUTOHSCROLL, ES_LEFT, HMENU, SendMessageW, WINDOW_EX_STYLE,
    WINDOW_STYLE, WS_BORDER, WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS,
    WS_TABSTOP, WS_VISIBLE,
};
use windows::core::{PCWSTR, PWSTR};

use super::ids::{
    IDC_SEARCH, IDC_TOOLBAR, IDM_ADD_FILE, IDM_OPENRULESEDITOR, IDM_REFRESH,
    IDM_SETTINGS, IDM_TRAY_ENABLENOTIFICATIONS_CHK, IDM_TRAY_START,
};

/// The toolbar and edit are siblings so a wrapped bar never covers search.
pub struct Toolbar {
    pub toolbar: HWND,
    pub search: HWND,
}

/// Build the toolbar + search edit as direct children of `parent`.
/// Caller positions them via `MoveWindow` in `on_size`.
pub fn create(parent: HWND, dpi: u32) -> Result<Toolbar, String> {
    let toolbar = create_toolbar(parent)?;
    let search = create_search(parent)?;
    apply_spacing(toolbar, search, dpi);
    let icons = super::icons::build(dpi);
    if let Err(error) = populate_toolbar(toolbar, &icons) {
        release_icons(icons);
        return Err(error);
    }
    install_icons(toolbar, icons)?;
    let hint = super::wide(&rust_i18n::t!("toolbar.search"));
    unsafe {
        SendMessageW(
            search,
            windows::Win32::UI::Controls::EM_SETCUEBANNER,
            WPARAM(0),
            LPARAM(hint.as_ptr() as isize),
        );
    }
    Ok(Toolbar { toolbar, search })
}

fn scaled(value: i32, dpi: u32) -> i32 {
    ((value as i64 * dpi.max(1) as i64 + 48) / 96) as i32
}

fn apply_spacing(toolbar: HWND, search: HWND, dpi: u32) {
    use windows::Win32::UI::Controls::{EM_SETMARGINS, TB_SETLISTGAP, TB_SETPADDING};
    use windows::Win32::UI::WindowsAndMessaging::{EC_LEFTMARGIN, EC_RIGHTMARGIN};
    let pack = |x, y| LPARAM(scaled(x, dpi) as isize | ((scaled(y, dpi) as isize) << 16));
    unsafe {
        SendMessageW(toolbar, TB_SETPADDING, WPARAM(0), pack(20, 12));
        SendMessageW(toolbar, TB_SETLISTGAP, WPARAM(scaled(6, dpi) as usize), LPARAM(0));
        SendMessageW(
            search,
            EM_SETMARGINS,
            WPARAM((EC_LEFTMARGIN | EC_RIGHTMARGIN) as usize),
            pack(8, 8),
        );
    }
}

fn release_icons(icons: super::icons::IconSet) {
    if !icons.himagelist.is_invalid() {
        unsafe { let _ = windows::Win32::UI::Controls::ImageList_Destroy(icons.himagelist); }
    }
}

// Toolbar controls borrow their image lists. Keep the mapping and handle
// together until the toolbar is destroyed, including hidden preview windows.
unsafe extern "system" fn icon_owner(
    hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM, id: usize, data: usize,
) -> LRESULT {
    use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass};
    if msg == windows::Win32::UI::WindowsAndMessaging::WM_NCDESTROY {
        unsafe {
            let _ = RemoveWindowSubclass(hwnd, Some(icon_owner), id);
            let result = DefSubclassProc(hwnd, msg, w, l);
            release_icons(*Box::from_raw(data as *mut super::icons::IconSet));
            return result;
        }
    }
    unsafe { DefSubclassProc(hwnd, msg, w, l) }
}

fn icon_data(toolbar: HWND) -> *mut super::icons::IconSet {
    use windows::Win32::UI::Shell::GetWindowSubclass;
    let mut ptr = 0;
    unsafe { let _ = GetWindowSubclass(toolbar, Some(icon_owner), 1, Some(&mut ptr)); }
    ptr as *mut _
}

fn install_icons(toolbar: HWND, icons: super::icons::IconSet) -> Result<(), String> {
    use windows::Win32::UI::Shell::SetWindowSubclass;
    let old = icon_data(toolbar);
    if !old.is_null() && icons.himagelist.is_invalid() {
        return Err("Could not resize toolbar icons".into());
    }
    let handle = icons.himagelist;
    let ptr = Box::into_raw(Box::new(icons));
    if !unsafe { SetWindowSubclass(toolbar, Some(icon_owner), 1, ptr as usize) }.as_bool() {
        release_icons(*unsafe { Box::from_raw(ptr) });
        return Err("Cannot attach toolbar icons".into());
    }
    super::icons::attach_to_toolbar(toolbar, handle);
    if !old.is_null() {
        release_icons(*unsafe { Box::from_raw(old) });
    }
    Ok(())
}

fn protection_key(active: Option<bool>) -> &'static str {
    match active {
        Some(true) => "toolbar.protection_on",
        Some(false) => "toolbar.protection_off",
        None => "toolbar.protection_unknown",
    }
}

pub(super) fn notifications_key(enabled: bool) -> &'static str {
    if enabled { "toolbar.notifications_on" } else { "toolbar.notifications_off" }
}

fn button_state(toolbar: HWND, id: u16) -> Option<u8> {
    use windows::Win32::UI::Controls::TB_GETSTATE;
    if toolbar.0 == 0 { return None; }
    let value = unsafe { SendMessageW(toolbar, TB_GETSTATE, WPARAM(id as usize), LPARAM(0)) }.0;
    u8::try_from(value).ok()
}

pub(super) fn is_checked(toolbar: HWND, id: u16) -> bool {
    button_state(toolbar, id).is_some_and(|flags| flags & TBSTATE_CHECKED as u8 != 0)
}

/// These remain normal push buttons: BTNS_CHECK would optimistically flip
/// the protection state before the command had succeeded. Publish text, icon and the
/// native checked flag together, preserving disabled, focus and wrap flags.
pub(super) fn set_switches(toolbar: HWND, active: Option<bool>, notifications: bool, enabling: bool) {
    use windows::Win32::UI::Controls::{
        TBBUTTONINFOW, TBIF_IMAGE, TBIF_STATE, TBIF_TEXT, TB_SETBUTTONINFOW,
    };
    let protection = if enabling { "toolbar.cancel_enable" } else { protection_key(active) };
    for (id, checked, key) in [
        (IDM_TRAY_START, active == Some(true), protection),
        (IDM_TRAY_ENABLENOTIFICATIONS_CHK, notifications, notifications_key(notifications)),
    ] {
        let Some(flags) = button_state(toolbar, id) else { continue };
        let mut text = super::wide(&rust_i18n::t!(key));
        let mut info = TBBUTTONINFOW {
            cbSize: std::mem::size_of::<TBBUTTONINFOW>() as u32,
            dwMask: TBIF_STATE | TBIF_TEXT,
            fsState: if checked { flags | TBSTATE_CHECKED as u8 } else { flags & !(TBSTATE_CHECKED as u8) },
            pszText: PWSTR(text.as_mut_ptr()),
            ..Default::default()
        };
        // Read only on the owning GUI thread. No reference escapes this block.
        if let Some(icons) = unsafe { icon_data(toolbar).as_ref() } {
            info.dwMask |= TBIF_IMAGE;
            info.iImage = super::icons::button_index(icons, id, checked);
        }
        unsafe {
            SendMessageW(toolbar, TB_SETBUTTONINFOW, WPARAM(id as usize), LPARAM(&info as *const _ as isize));
        }
    }
}

pub(super) fn dpi_changed(toolbar: HWND, search: HWND, dpi: u32, active: bool) {
    use windows::Win32::UI::Controls::{TB_SETBUTTONINFOW, TBBUTTONINFOW, TBIF_IMAGE};
    if toolbar.0 == 0 {
        return;
    }
    apply_spacing(toolbar, search, dpi);
    let icons = super::icons::build(dpi);
    let indices = [
        IDM_TRAY_START, IDM_TRAY_ENABLENOTIFICATIONS_CHK, IDM_ADD_FILE,
        IDM_OPENRULESEDITOR, IDM_REFRESH, IDM_SETTINGS,
    ].map(|id| {
        // The notification button mirrors the last published settings value.
        let checked = match id {
            IDM_TRAY_START => active,
            IDM_TRAY_ENABLENOTIFICATIONS_CHK => is_checked(toolbar, id),
            _ => false,
        };
        (id, super::icons::button_index(&icons, id, checked))
    });
    if install_icons(toolbar, icons).is_err() {
        return;
    }
    for (id, index) in indices {
        let info = TBBUTTONINFOW {
            cbSize: std::mem::size_of::<TBBUTTONINFOW>() as u32,
            dwMask: TBIF_IMAGE,
            iImage: index,
            ..Default::default()
        };
        unsafe {
            SendMessageW(toolbar, TB_SETBUTTONINFOW, WPARAM(id as usize), LPARAM(&info as *const _ as isize));
        }
    }
}

/// Toolbar's content height in device pixels — bottom-most pixel
/// occupied by any button or separator after wrap. The toolbar's
/// own reported size has comctl32-internal trailing padding (~16
/// px on Win11), so reading `GetClientRect` over-allocates. Walk
/// the items and take `max(rect.bottom)` instead — that's the
/// true bottom of rendered content.
pub fn toolbar_layout_height(toolbar: HWND) -> i32 {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::Controls::{TB_BUTTONCOUNT, TB_GETITEMRECT};
    if toolbar.0 == 0 {
        return 0;
    }
    let count =
        unsafe { SendMessageW(toolbar, TB_BUTTONCOUNT, WPARAM(0), LPARAM(0)) }.0 as i32;
    if count <= 0 {
        return 0;
    }
    let mut max_bottom = 0i32;
    for i in 0..count {
        let mut rect = RECT::default();
        let r = unsafe {
            SendMessageW(
                toolbar,
                TB_GETITEMRECT,
                WPARAM(i as usize),
                LPARAM(&mut rect as *mut _ as isize),
            )
        };
        if r.0 != 0 && rect.bottom > max_bottom {
            max_bottom = rect.bottom;
        }
    }
    max_bottom.max(1)
}

/// Lay out native wrapping buttons, then use their measured extent as the
/// toolbar's real height. CCS_NORESIZE/NOPARENTALIGN keep ownership of the
/// window rectangle with the parent; no clipping region is needed.
#[cfg(test)]
pub fn layout(toolbar: HWND, width: i32) -> i32 {
    layout_at(toolbar, 0, 0, width)
}

fn layout_at(toolbar: HWND, x: i32, y: i32, width: i32) -> i32 {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::WindowsAndMessaging::{GetClientRect, MoveWindow};
    let mut rect = RECT::default();
    unsafe {
        let _ = GetClientRect(toolbar, &mut rect);
        let _ = MoveWindow(toolbar, x, y, width.max(0), rect.bottom.max(1), false);
        SendMessageW(toolbar, TB_AUTOSIZE, WPARAM(0), LPARAM(0));
    }
    let height = toolbar_layout_height(toolbar);
    unsafe { let _ = MoveWindow(toolbar, x, y, width.max(0), height, true); }
    height
}

/// Prefer one row of commands. Give the search field a compact width before
/// moving it below the toolbar, using the actual translated button bounds.
pub(super) fn layout_header(
    toolbar: HWND, search: HWND, show_search: bool, inset: i32, width: i32, dpi: u32,
) -> i32 {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::Controls::{TB_GETRECT, TB_GETROWS};
    use windows::Win32::UI::WindowsAndMessaging::MoveWindow;
    let gap = scaled(10, dpi);
    let top = gap;
    let show_search = show_search && search.0 != 0;
    let mut inline_width = None;
    let mut bar_height = 0;
    if toolbar.0 != 0 {
        if show_search {
            let preferred = (width / 4).clamp(scaled(192, dpi), scaled(280, dpi));
            for candidate in [preferred, scaled(164, dpi)] {
                let available = width - candidate - gap;
                if available < scaled(440, dpi) {
                    continue;
                }
                bar_height = layout_at(toolbar, inset, top, available);
                let mut last = RECT::default();
                let fits = unsafe {
                    SendMessageW(toolbar, TB_GETROWS, WPARAM(0), LPARAM(0)).0 == 1
                        && SendMessageW(
                            toolbar, TB_GETRECT, WPARAM(IDM_SETTINGS as usize),
                            LPARAM(&mut last as *mut _ as isize),
                        ).0 != 0
                        && last.right <= available
                };
                if fits {
                    inline_width = Some(candidate);
                    break;
                }
            }
        }
        if inline_width.is_none() {
            bar_height = layout_at(toolbar, inset, top, width);
        }
    }
    let mut bottom = top + bar_height;
    if show_search {
        let h = scaled(26, dpi);
        let (x, y, w) = if let Some(search_width) = inline_width {
            (inset + width - search_width, top + (bar_height - h).max(0) / 2, search_width)
        } else {
            (inset, bottom + gap, width)
        };
        unsafe { let _ = MoveWindow(search, x, y, w, h, true); }
        bottom = bottom.max(y + h);
    }
    bottom + gap
}

fn create_toolbar(parent: HWND) -> Result<HWND, String> {
    unsafe {
        let hinstance = GetModuleHandleW(PCWSTR::null())
            .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
        // Parent owns placement; the toolbar owns button wrapping. These
        // documented styles stop WM_SIZE from fighting the parent's height.
        let style = WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_TABSTOP
            | WINDOW_STYLE((CCS_NODIVIDER | windows::Win32::UI::Controls::CCS_NORESIZE
                | windows::Win32::UI::Controls::CCS_NOPARENTALIGN) as u32)
            | WINDOW_STYLE(TBSTYLE_FLAT | TBSTYLE_LIST | TBSTYLE_TOOLTIPS | TBSTYLE_WRAPABLE);
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            TOOLBARCLASSNAMEW,
            PCWSTR::null(),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            parent,
            HMENU(IDC_TOOLBAR as isize),
            hinstance,
            None,
        );
        if hwnd.0 == 0 {
            return Err("CreateWindowExW(TOOLBARCLASSNAMEW) failed".into());
        }

        // Required boilerplate before TB_ADDBUTTONS — tells the
        // control which TBBUTTON struct version we're sending.
        let _ = SendMessageW(
            hwnd,
            TB_BUTTONSTRUCTSIZE,
            WPARAM(std::mem::size_of::<TBBUTTON>()),
            LPARAM(0),
        );

        let ext = TBSTYLE_EX_DOUBLEBUFFER | TBSTYLE_EX_MIXEDBUTTONS;
        let _ = SendMessageW(
            hwnd,
            TB_SETEXTENDEDSTYLE,
            WPARAM(0),
            LPARAM(ext as isize),
        );
        Ok(hwnd)
    }
}

fn populate_toolbar(toolbar: HWND, icons: &super::icons::IconSet) -> Result<(), String> {
    // Keep daily decisions here. Log management stays in the menu and tray.
    let action = |id, key: &str| -> Result<TBBUTTON, String> {
        // The toolbar owns a double-NUL terminated copy, so no pointer
        // to a temporary translated string survives this call.
        let mut label = super::wide(&rust_i18n::t!(key));
        label.push(0);
        let index = unsafe {
            SendMessageW(toolbar, windows::Win32::UI::Controls::TB_ADDSTRINGW,
                WPARAM(0), LPARAM(label.as_ptr() as isize)).0
        };
        if index < 0 { return Err(format!("Cannot add toolbar text for {key}")); }
        Ok(button(id, index, super::icons::button_index(icons, id, false)))
    };
    let buttons = [
        action(IDM_TRAY_START, protection_key(None))?,
        action(IDM_TRAY_ENABLENOTIFICATIONS_CHK, notifications_key(false))?,
        separator(),
        action(IDM_ADD_FILE, "toolbar.add_app")?,
        action(IDM_OPENRULESEDITOR, "toolbar.new_rule")?,
        separator(),
        action(IDM_REFRESH, "toolbar.refresh")?,
        action(IDM_SETTINGS, "toolbar.settings")?,
    ];
    let res = unsafe {
        SendMessageW(
            toolbar,
            TB_ADDBUTTONS,
            WPARAM(buttons.len()),
            LPARAM(buttons.as_ptr() as isize),
        )
    };
    if res.0 == 0 {
        return Err("TB_ADDBUTTONS failed".into());
    }
    // Let the control measure translated labels before the first layout.
    unsafe {
        let _ = SendMessageW(toolbar, TB_AUTOSIZE, WPARAM(0), LPARAM(0));
    }
    Ok(())
}

fn button(id: u16, label: isize, image_index: i32) -> TBBUTTON {
    TBBUTTON {
        // image_index is the imagelist slot from `icons::build`,
        // or `I_IMAGENONE` (-2) if that icon failed to decode —
        // the toolbar then renders text-only for that button.
        iBitmap: if image_index < 0 { I_IMAGENONE } else { image_index },
        idCommand: id as i32,
        fsState: TBSTATE_ENABLED as u8,
        // BTNS_SHOWTEXT keeps the label visible alongside the
        // icon under TBSTYLE_LIST. Without it the toolbar would
        // hide text once we provided icons.
        fsStyle: (BTNS_BUTTON | BTNS_AUTOSIZE | BTNS_SHOWTEXT) as u8,
        bReserved: [0; 6],
        dwData: 0,
        iString: label,
    }
}

fn separator() -> TBBUTTON {
    TBBUTTON {
        iBitmap: 0,
        idCommand: 0,
        fsState: TBSTATE_ENABLED as u8,
        // BTNS_SEP is 1; not re-exported by Controls module in
        // windows-rs 0.54, so spelt as the literal bit.
        fsStyle: 1, // BTNS_SEP
        bReserved: [0; 6],
        dwData: 0,
        iString: 0,
    }
}

fn create_search(parent: HWND) -> Result<HWND, String> {
    unsafe {
        let hinstance = GetModuleHandleW(PCWSTR::null())
            .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
        // Keep one native border. The extra sunken client edge creates a second frame.
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            WC_EDITW,
            PCWSTR::null(),
            WS_CHILD
                | WS_VISIBLE
                | WS_TABSTOP
                | WS_CLIPSIBLINGS
                | WS_CLIPCHILDREN
                | WS_BORDER
                | WINDOW_STYLE(ES_LEFT as u32)
                | WINDOW_STYLE(ES_AUTOHSCROLL as u32),
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            parent,
            HMENU(IDC_SEARCH as isize),
            hinstance,
            None,
        );
        if hwnd.0 == 0 {
            return Err("CreateWindowExW(WC_EDITW) failed".into());
        }
        Ok(hwnd)
    }
}

