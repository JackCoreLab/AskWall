// amwall — single-window settings with six native child dialogs.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.
//
// The host owns a draft. Pages are created on first visit and kept alive
// across navigation. Only Save reads the controls back into that draft.

#![cfg(windows)]

use std::cell::{Cell, RefCell};
use std::mem::size_of;
use std::rc::Rc;

use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, POINT, RECT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::Dialogs::{
    CC_FULLOPEN, CC_RGBINIT, CHOOSECOLORW, ChooseColorW,
};
use windows::Win32::UI::Controls::{
    BST_CHECKED, BST_UNCHECKED, CDDS_ITEMPREPAINT, CDDS_PREPAINT, CDRF_DODEFAULT, CDRF_NEWFONT,
    CDRF_NOTIFYITEMDRAW, LIST_VIEW_ITEM_STATE_FLAGS, LVCF_TEXT, LVCF_WIDTH, LVCFMT_LEFT, LVCOLUMNW,
    LVIF_TEXT, LVIS_STATEIMAGEMASK, LVITEMW, LVM_DELETEALLITEMS, LVM_GETITEMCOUNT,
    LVM_GETITEMSTATE, LVM_INSERTCOLUMNW, LVM_INSERTITEMW, LVM_REDRAWITEMS,
    LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMSTATE,
    LVS_EX_CHECKBOXES, LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, NM_CUSTOMDRAW, NM_DBLCLK,
    NMHDR, NMITEMACTIVATE, NMLVCUSTOMDRAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    BM_GETCHECK, BM_SETCHECK, CBN_SELCHANGE, CreateDialogParamW, DWLP_MSGRESULT, DialogBoxParamW,
    EndDialog, GWLP_ID, GWLP_USERDATA, GetDlgItem, GetParent, GetWindowLongPtrW, GetWindowRect,
    IDCANCEL, IDOK, LBN_SELCHANGE, LB_ADDSTRING, LB_GETCURSEL, LB_SETCURSEL, LB_SETITEMHEIGHT,
    SW_HIDE, SW_SHOWNA, SWP_NOACTIVATE, SendDlgItemMessageW, SendMessageW, SetWindowLongPtrW,
    SetWindowPos, ShowWindow, WINDOW_LONG_PTR_INDEX, WM_CLOSE, WM_COMMAND, WM_DRAWITEM,
    WM_INITDIALOG, WM_MEASUREITEM, WM_NCDESTROY, WM_NOTIFY,
};
use windows::core::{PCWSTR, PWSTR};

use rust_i18n::t;

use super::settings::{BlocklistMode, Settings, ThemeMode};
use super::wide;

fn set_text(hwnd: HWND, id: i32, key: &str) {
    let s = t!(key);
    let w = wide(&s);
    unsafe {
        let _ = windows::Win32::UI::WindowsAndMessaging::SetDlgItemTextW(
            hwnd, id, PCWSTR(w.as_ptr()),
        );
    }
}

fn set_caption(hwnd: HWND, key: &str) {
    let s = t!(key);
    let w = wide(&s);
    unsafe {
        let _ = windows::Win32::UI::WindowsAndMessaging::SetWindowTextW(
            hwnd, PCWSTR(w.as_ptr()),
        );
    }
}

// ---- Resource IDs hand-synced with assets/amwall.rc ----

const IDD_SETTINGS_GENERAL: u16 = 201;

const IDD_SETTINGS_HIGHLIGHTING: u16 = 203;
const IDD_SETTINGS_RULES: u16 = 204;
const IDD_SETTINGS_BLOCKLIST: u16 = 205;
const IDD_SETTINGS_NOTIFICATIONS: u16 = 206;
const IDD_SETTINGS_LOGGING: u16 = 207;
const IDD_SETTINGS: u16 = 209;
pub(super) const IDC_SETTINGS_NAV: i32 = 1541;
const IDC_SETTINGS_PAGE: i32 = 1542;
const IDC_S_RULE_ALLOW_WINDOWS_UPDATE: i32 = 1543;
const IDC_QUICK_THEME: i32 = 915;
const IDC_QUICK_THEME_LABEL: i32 = 916;

// General
const IDC_ALWAYSONTOP_CHK: i32 = 720;
const IDC_LOADONSTARTUP_CHK: i32 = 721;
const IDC_STARTMINIMIZED_CHK: i32 = 722;
const IDC_SKIPUACWARNING_CHK: i32 = 723;
const IDC_LANGUAGE: i32 = 725;
// General: confirmations and tray
const IDC_CONFIRMEXIT_CHK: i32 = 730;
const IDC_CONFIRMEXITTIMER_CHK: i32 = 731;
const IDC_CONFIRMLOGCLEAR_CHK: i32 = 732;
const IDC_TRAYICONSINGLECLICK_CHK: i32 = 734;
// Rules
const IDC_S_RULE_BLOCKOUTBOUND: i32 = 750;
const IDC_S_RULE_BLOCKINBOUND: i32 = 751;
const IDC_S_RULE_ALLOWLOOPBACK: i32 = 752;
const IDC_S_RULE_ALLOW6TO4: i32 = 753;
const IDC_USESTEALTHMODE_CHK: i32 = 754;
const IDC_INSTALLBOOTTIMEFILTERS_CHK: i32 = 755;
const IDC_USECERTIFICATES_CHK: i32 = 756;
const IDC_USEHASHES_CHK: i32 = 757;
const IDC_USENETWORKRESOLUTION_CHK: i32 = 758;
// Blocklist (3 radio groups, 3 buttons each)
const IDC_S_BLOCKLIST_SPY_DISABLE: i32 = 760;
const IDC_S_BLOCKLIST_SPY_ALLOW: i32 = 761;
const IDC_S_BLOCKLIST_SPY_BLOCK: i32 = 762;
const IDC_S_BLOCKLIST_UPDATE_DISABLE: i32 = 770;
const IDC_S_BLOCKLIST_UPDATE_ALLOW: i32 = 771;
const IDC_S_BLOCKLIST_UPDATE_BLOCK: i32 = 772;
const IDC_S_BLOCKLIST_EXTRA_DISABLE: i32 = 780;
const IDC_S_BLOCKLIST_EXTRA_ALLOW: i32 = 781;
const IDC_S_BLOCKLIST_EXTRA_BLOCK: i32 = 782;
// Notifications
const IDC_ENABLENOTIFICATIONS_CHK: i32 = 790;
const IDC_NOTIFICATIONSOUND_CHK: i32 = 791;
const IDC_NOTIF_FULLSCREEN_CHK: i32 = 792;
const IDC_NOTIFICATIONONTRAY_CHK: i32 = 793;
// Logging
const IDC_ENABLELOG_CHK: i32 = 800;
const IDC_LOGPATH: i32 = 801;
const IDC_LOGPATH_BTN: i32 = 802;
const IDC_LOGSIZELIMIT_CTRL: i32 = 803;
const IDC_LOGVIEWER: i32 = 804;
const IDC_LOGVIEWER_BTN: i32 = 805;
const IDC_ENABLEUILOG_CHK: i32 = 806;
// Exclude
const IDC_EXCLUDEBLOCKLIST_CHK: i32 = 810;
const IDC_EXCLUDECUSTOM_CHK: i32 = 811;
const IDC_EXCLUDESTEALTH_CHK: i32 = 812;
const IDC_EXCLUDECLASSIFYALLOW_CHK: i32 = 813;

// Groupbox / label IDs added for localization (synced with amwall.rc 900+)
const IDC_GRP_GENERAL_CONFIG: i32 = 726;
const IDC_GRP_LANGUAGE: i32 = 727;
const IDC_LBL_SELECT_LANGUAGE: i32 = 728;
const IDC_GRP_CONFIRMATIONS: i32 = 735;
const IDC_GRP_TRAYICON: i32 = 736;
const IDC_COLORS: i32 = 740;
const IDC_GRP_HIGHLIGHTING: i32 = 741;
const IDC_LBL_HIGHLIGHT_HINT: i32 = 742;
const IDC_GRP_CONNECTIONS: i32 = 900;
const IDC_GRP_SECURITY: i32 = 901;
const IDC_GRP_ADVANCED: i32 = 902;
const IDC_GRP_BLOCKLIST_SPY: i32 = 903;
const IDC_GRP_BLOCKLIST_UPDATE: i32 = 904;
const IDC_GRP_BLOCKLIST_EXTRA: i32 = 905;
const IDC_GRP_NOTIFICATIONS: i32 = 906;
const IDC_LBL_NOTIF_HINT: i32 = 907;
const IDC_GRP_PACKETS_LOG: i32 = 908;
const IDC_LBL_MAX_LOG_SIZE: i32 = 909;
const IDC_GRP_LOG_VIEWER: i32 = 910;
const IDC_GRP_LOG_UI: i32 = 911;
const IDC_GRP_EXCLUDE_NOTIF: i32 = 912;
const IDC_GRP_EXCLUDE_LOG: i32 = 913;

fn make_int_resource(id: u16) -> PCWSTR {
    PCWSTR(id as usize as *const u16)
}

const PAGES: [(u16, &str); 6] = [
    (IDD_SETTINGS_GENERAL, "settings_tab.general"),
    (IDD_SETTINGS_HIGHLIGHTING, "settings_tab.appearance"),
    (IDD_SETTINGS_RULES, "settings_tab.rules"),
    (IDD_SETTINGS_BLOCKLIST, "settings_tab.blocklist"),
    (IDD_SETTINGS_NOTIFICATIONS, "settings_tab.notifications"),
    (IDD_SETTINGS_LOGGING, "settings_tab.logging"),
];

struct DialogState {
    result: RefCell<Settings>,
    pages: [Cell<HWND>; PAGES.len()],
    current: Cell<usize>,
}

impl DialogState {
    fn new(initial: Settings) -> Rc<Self> {
        Rc::new(Self {
            result: RefCell::new(initial),
            pages: Default::default(),
            current: Cell::new(0),
        })
    }

    fn collect(&self) {
        // No borrow crosses a native notification or color picker.
        let mut draft = self.result.borrow().clone();
        for ((template, _), page) in PAGES.iter().zip(&self.pages) {
            if page.get().0 != 0 {
                read_page(page.get(), *template, &mut draft);
            }
        }
        self.result.replace(draft);
    }
}

/// The caller commits one accepted draft, including fields on unvisited pages.
pub fn open(parent: HWND, initial: &Settings) -> Option<Settings> {
    let hi = unsafe { GetModuleHandleW(PCWSTR::null()) }.ok()?;
    let state = DialogState::new(initial.clone());
    let result = unsafe {
        DialogBoxParamW(
            hi, make_int_resource(IDD_SETTINGS), parent, Some(settings_proc),
            LPARAM(Rc::as_ptr(&state) as isize),
        )
    };
    (result == IDOK.0 as isize).then(|| state.result.borrow().clone())
}

// A temporary strong reference keeps the draft alive across reentrant
// notifications, including a native color picker with a nested message loop.
unsafe fn state_ref(dialog: HWND) -> Option<Rc<DialogState>> {
    let ptr = unsafe { GetWindowLongPtrW(dialog, GWLP_USERDATA) } as *const DialogState;
    if ptr.is_null() { return None; }
    unsafe {
        Rc::increment_strong_count(ptr);
        Some(Rc::from_raw(ptr))
    }
}

fn nav_height(dialog: HWND) -> u32 {
    use windows::Win32::UI::WindowsAndMessaging::MapDialogRect;
    let mut units = RECT { bottom: 23, ..Default::default() };
    unsafe { let _ = MapDialogRect(dialog, &mut units); }
    units.bottom.max(1) as u32
}

fn draw_category(item: &windows::Win32::UI::Controls::DRAWITEMSTRUCT) {
    use windows::Win32::Graphics::Gdi::*;
    use windows::Win32::UI::Controls::{ODS_DISABLED, ODS_FOCUS, ODS_NOFOCUSRECT, ODS_SELECTED};
    let Some(&(_, key)) = PAGES.get(item.itemID as usize) else { return };
    let selected = item.itemState.0 & ODS_SELECTED.0 != 0;
    let disabled = item.itemState.0 & ODS_DISABLED.0 != 0;
    let dark = super::theme::is_dark(item.hwndItem);
    let dc = item.hDC;
    unsafe {
        let saved = SaveDC(dc);
        if saved == 0 { return; }
        // Preserve the system's highlight and foreground pair in high contrast.
        let system = |index| COLORREF(GetSysColor(index));
        let (ink, paper) = if disabled {
            (system(COLOR_GRAYTEXT), super::theme::list_background(item.hwndItem))
        } else if selected {
            let tint = if dark { 0x00ff8d25 } else { 0x00ffe9d6 };
            super::theme::row_colors(item.hwndItem, COLORREF(tint))
                .unwrap_or_else(|| (system(COLOR_HIGHLIGHTTEXT), system(COLOR_HIGHLIGHT)))
        } else {
            let text = if dark { super::theme::TEXT } else { system(COLOR_WINDOWTEXT) };
            (text, super::theme::list_background(item.hwndItem))
        };
        let mut area = item.rcItem;
        let inset = ((area.bottom - area.top) / 4).max(2);
        SetDCBrushColor(dc, paper);
        FillRect(dc, &area, HBRUSH(GetStockObject(DC_BRUSH).0));
        if selected && !disabled && super::theme::row_colors(item.hwndItem, paper).is_some() {
            let stripe = RECT { right: area.left + (inset / 3).max(2), ..area };
            SetDCBrushColor(dc, if dark { COLORREF(0x00ffa34d) } else { COLORREF(0x00cc6600) });
            FillRect(dc, &stripe, HBRUSH(GetStockObject(DC_BRUSH).0));
        }
        area.left += inset;
        area.right -= inset / 2;
        let mut label: Vec<u16> = t!(key).encode_utf16().collect();
        SetTextColor(dc, ink);
        SetBkMode(dc, TRANSPARENT);
        DrawTextW(dc, &mut label, &mut area, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX);
        if item.itemState.0 & ODS_FOCUS.0 != 0 && item.itemState.0 & ODS_NOFOCUSRECT.0 == 0 {
            let _ = DrawFocusRect(dc, &item.rcItem);
        }
        let _ = RestoreDC(dc, saved);
    }
}

fn show_page(dialog: HWND, state: &DialogState, index: usize) -> bool {
    use windows::Win32::Graphics::Gdi::{
        RDW_ALLCHILDREN, RDW_ERASE, RDW_INVALIDATE, RDW_UPDATENOW, RedrawWindow, ScreenToClient,
    };
    let Some(&(template, _)) = PAGES.get(index) else { return false };
    let slot = &state.pages[index];
    let old = state.pages[state.current.get()].get();
    unsafe {
        let nav = GetDlgItem(dialog, IDC_SETTINGS_NAV);
        if slot.get().0 == 0 {
            let Ok(hi) = GetModuleHandleW(PCWSTR::null()) else { return false };
            let mut rect = RECT::default();
            if GetWindowRect(GetDlgItem(dialog, IDC_SETTINGS_PAGE), &mut rect).is_err() {
                return false;
            }
            let mut origin = POINT { x: rect.left, y: rect.top };
            if !ScreenToClient(dialog, &mut origin).as_bool() { return false; }
            let page = CreateDialogParamW(
                hi, make_int_resource(template), dialog, Some(page_proc), LPARAM(template as isize),
            );
            if page.0 == 0 { return false; }
            SetWindowLongPtrW(page, GWLP_ID, template as isize);
            // Place after the navigator in native Tab order. The placeholder
            // supplies pixel bounds after dialog font and DPI mapping.
            if SetWindowPos(page, nav, origin.x, origin.y, rect.right - rect.left,
                            rect.bottom - rect.top, SWP_NOACTIVATE).is_err() {
                let _ = windows::Win32::UI::WindowsAndMessaging::DestroyWindow(page);
                return false;
            }
            super::theme::inherit(page, dialog);
            slot.set(page);
        }
        let page = slot.get();
        SendMessageW(nav, LB_SETCURSEL, WPARAM(index), LPARAM(0));
        if old == page { return true; }
        if old.0 != 0 { let _ = ShowWindow(old, SW_HIDE); }
        state.current.set(index);
        let _ = ShowWindow(page, SW_SHOWNA);
        let _ = RedrawWindow(page, None, None,
            RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_UPDATENOW);
    }
    true
}

fn initialize(dialog: HWND, state: &DialogState) -> bool {
    set_caption(dialog, "dialog.settings_title");
    set_text(dialog, IDOK.0, "rc_properties.save");
    set_text(dialog, IDCANCEL.0, "dialog.cancel");
    let nav = unsafe { GetDlgItem(dialog, IDC_SETTINGS_NAV) };
    unsafe {
        SendMessageW(nav, LB_SETITEMHEIGHT, WPARAM(0), LPARAM(nav_height(dialog) as isize));
        for (index, &(_, key)) in PAGES.iter().enumerate() {
            let label = wide(&t!(key));
            if SendMessageW(nav, LB_ADDSTRING, WPARAM(0), LPARAM(label.as_ptr() as isize)).0
                != index as isize
            {
                return false;
            }
        }
    }
    super::window_state::center_owned(dialog);
    let mode = state.result.borrow().theme;
    super::theme::apply_mode(dialog, mode);
    show_page(dialog, state, 0)
}

unsafe extern "system" fn settings_proc(
    hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM,
) -> isize {
    match msg {
        WM_MEASUREITEM if wp.0 == IDC_SETTINGS_NAV as usize && lp.0 != 0 => {
            let item = unsafe { &mut *(lp.0 as *mut windows::Win32::UI::Controls::MEASUREITEMSTRUCT) };
            item.itemHeight = nav_height(hwnd);
            1
        }
        WM_DRAWITEM if wp.0 == IDC_SETTINGS_NAV as usize && lp.0 != 0 => {
            unsafe { draw_category(&*(lp.0 as *const windows::Win32::UI::Controls::DRAWITEMSTRUCT)); }
            1
        }
        WM_INITDIALOG => {
            let ptr = lp.0 as *const DialogState;
            if ptr.is_null() { return 0; }
            // Both modal and modeless preview hosts release this reference on
            // WM_NCDESTROY, even if a page fails during initialization.
            unsafe {
                Rc::increment_strong_count(ptr);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, lp.0);
                if !initialize(hwnd, &*ptr) {
                    let _ = EndDialog(hwnd, IDCANCEL.0 as isize);
                }
            }
            1
        }
        WM_COMMAND if wp.0 as u16 == IDC_SETTINGS_NAV as u16 && (wp.0 >> 16) as u32 == LBN_SELCHANGE => {
            let Some(state) = (unsafe { state_ref(hwnd) }) else { return 0 };
            let nav = unsafe { GetDlgItem(hwnd, IDC_SETTINGS_NAV) };
            let index = unsafe { SendMessageW(nav, LB_GETCURSEL, WPARAM(0), LPARAM(0)) }.0;
            if !show_page(hwnd, &state, index as usize) {
                unsafe { SendMessageW(nav, LB_SETCURSEL, WPARAM(state.current.get()), LPARAM(0)); }
            }
            1
        }
        WM_COMMAND if wp.0 as u16 == IDOK.0 as u16 => {
            let Some(state) = (unsafe { state_ref(hwnd) }) else { return 0 };
            state.collect();
            unsafe { let _ = EndDialog(hwnd, IDOK.0 as isize); }
            1
        }
        WM_CLOSE | WM_COMMAND if msg == WM_CLOSE || wp.0 as u16 == IDCANCEL.0 as u16 => {
            unsafe { let _ = EndDialog(hwnd, IDCANCEL.0 as isize); }
            1
        }
        WM_NCDESTROY => {
            let ptr = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) } as *const DialogState;
            if !ptr.is_null() { unsafe { drop(Rc::from_raw(ptr)); } }
            0
        }
        _ => 0,
    }
}

const THEME_CHOICES: [(ThemeMode, &str); 3] = [
    (ThemeMode::System, "theme.system"),
    (ThemeMode::Light, "theme.light"),
    (ThemeMode::Dark, "theme.dark"),
];

fn populate_theme_combo(hwnd: HWND, selected: ThemeMode) {
    use windows::Win32::UI::WindowsAndMessaging::{CB_ADDSTRING, CB_SETCURSEL};
    let combo = unsafe { GetDlgItem(hwnd, IDC_QUICK_THEME) };
    let mut current = 0;
    for (index, (mode, key)) in THEME_CHOICES.into_iter().enumerate() {
        let label = wide(&t!(key));
        let item = unsafe {
            SendMessageW(combo, CB_ADDSTRING, WPARAM(0), LPARAM(label.as_ptr() as isize))
        };
        if item.0 != index as isize {
            // Do not let an incomplete list silently remap a user's choice.
            unsafe {
                let _ = windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow(combo, false);
            }
            return;
        }
        if selected == mode {
            current = index;
        }
    }
    unsafe { SendMessageW(combo, CB_SETCURSEL, WPARAM(current), LPARAM(0)); }
}

fn read_theme_combo(hwnd: HWND) -> Option<ThemeMode> {
    use windows::Win32::UI::WindowsAndMessaging::CB_GETCURSEL;
    let index = unsafe {
        SendDlgItemMessageW(hwnd, IDC_QUICK_THEME, CB_GETCURSEL, WPARAM(0), LPARAM(0))
    };
    THEME_CHOICES.get(index.0 as usize).map(|&(mode, _)| mode)
}


/// Disabling alerts leaves the user's individual preferences intact.
fn sync_notification_controls(hwnd: HWND) {
    use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;

    let active = read_check(hwnd, IDC_ENABLENOTIFICATIONS_CHK);
    for id in [
        IDC_NOTIFICATIONSOUND_CHK,
        IDC_NOTIF_FULLSCREEN_CHK,
        IDC_NOTIFICATIONONTRAY_CHK,
        IDC_GRP_EXCLUDE_NOTIF,
        IDC_EXCLUDEBLOCKLIST_CHK,
        IDC_EXCLUDECUSTOM_CHK,
    ] {
        unsafe { let _ = EnableWindow(GetDlgItem(hwnd, id), active); }
    }
}


fn populate_language_combo(hwnd: HWND, current: &str) {
    use windows::Win32::UI::WindowsAndMessaging::{
        CB_ADDSTRING, CB_RESETCONTENT, CB_SETCURSEL,
    };

    let combo = unsafe {
        windows::Win32::UI::WindowsAndMessaging::GetDlgItem(hwnd, IDC_LANGUAGE)
    };
    if combo.0 == 0 {
        return;
    }

    unsafe {
        windows::Win32::UI::WindowsAndMessaging::SendMessageW(
            combo,
            CB_RESETCONTENT,
            WPARAM(0),
            LPARAM(0),
        );
    }

    let system = rust_i18n::t!("rc_general.system_language");
    let choices = std::iter::once(("", system.as_ref()))
        .chain(crate::languages::SUPPORTED.iter().copied());
    let mut sel = 0;
    for (idx, (code, label)) in choices.enumerate() {
        let mut wbuf = wide(label);
        unsafe {
            windows::Win32::UI::WindowsAndMessaging::SendMessageW(
                combo,
                CB_ADDSTRING,
                WPARAM(0),
                LPARAM(wbuf.as_mut_ptr() as isize),
            );
        }
        if current == code {
            sel = idx;
        }
    }

    unsafe {
        windows::Win32::UI::WindowsAndMessaging::SendMessageW(
            combo,
            CB_SETCURSEL,
            WPARAM(sel),
            LPARAM(0),
        );
    }
}

fn read_language_combo(hwnd: HWND) -> String {
    let combo = unsafe {
        windows::Win32::UI::WindowsAndMessaging::GetDlgItem(hwnd, IDC_LANGUAGE)
    };
    if combo.0 == 0 {
        return String::new();
    }

    let sel = unsafe {
        windows::Win32::UI::WindowsAndMessaging::SendMessageW(
            combo,
            windows::Win32::UI::WindowsAndMessaging::CB_GETCURSEL,
            WPARAM(0),
            LPARAM(0),
        )
    }
    .0 as isize;
    if sel <= 0 {
        return String::new();
    }

    crate::languages::SUPPORTED
        .get(sel as usize - 1)
        .map(|(code, _)| (*code).to_owned())
        .unwrap_or_default()
}


// ---- Highlighting page: the 7 row-color categories (Fable #31) ----
//
// Order matches upstream's _app_addcolor calls (main.c:2116-2122) and
// the row order in the IDC_COLORS listview: row index == category index.
const HIGHLIGHT_LABELS: [&str; 7] = [
    "rc_highlight.invalid",
    "rc_highlight.special",
    "rc_highlight.signed",
    "rc_highlight.pico",
    "rc_highlight.system",
    "rc_highlight.connection",
    "rc_highlight.undelete",
];

/// The current (result) color for category `idx`, packed COLORREF.
fn highlight_color(s: &Settings, idx: usize) -> u32 {
    match idx {
        0 => s.color_invalid,
        1 => s.color_special,
        2 => s.color_signed,
        3 => s.color_pico,
        4 => s.color_system,
        5 => s.color_connection,
        6 => s.color_undelete,
        _ => 0,
    }
}

fn set_highlight_color(s: &mut Settings, idx: usize, c: u32) {
    match idx {
        0 => s.color_invalid = c,
        1 => s.color_special = c,
        2 => s.color_signed = c,
        3 => s.color_pico = c,
        4 => s.color_system = c,
        5 => s.color_connection = c,
        6 => s.color_undelete = c,
        _ => {}
    }
}

fn highlight_enabled(s: &Settings, idx: usize) -> bool {
    match idx {
        0 => s.highlight_invalid,
        1 => s.highlight_special,
        2 => s.highlight_signed,
        3 => s.highlight_pico,
        4 => s.highlight_system,
        5 => s.highlight_connection,
        6 => s.highlight_undelete,
        _ => false,
    }
}

fn set_highlight_enabled(s: &mut Settings, idx: usize, on: bool) {
    match idx {
        0 => s.highlight_invalid = on,
        1 => s.highlight_special = on,
        2 => s.highlight_signed = on,
        3 => s.highlight_pico = on,
        4 => s.highlight_system = on,
        5 => s.highlight_connection = on,
        6 => s.highlight_undelete = on,
        _ => {}
    }
}

fn set_highlight_check(lv: HWND, idx: usize, checked: bool) -> bool {
    let item = LVITEMW {
        stateMask: LVIS_STATEIMAGEMASK,
        state: LIST_VIEW_ITEM_STATE_FLAGS(if checked { 2 << 12 } else { 1 << 12 }),
        ..Default::default()
    };
    unsafe {
        SendMessageW(lv, LVM_SETITEMSTATE, WPARAM(idx), LPARAM(&item as *const _ as isize)).0 != 0
    }
}

fn init_page(hwnd: HWND, template: u16, s: &Settings) {
    match template {
        IDD_SETTINGS_GENERAL => {
            set_check(hwnd, IDC_ALWAYSONTOP_CHK, s.always_on_top);
            set_check(hwnd, IDC_LOADONSTARTUP_CHK, s.load_on_startup);
            set_check(hwnd, IDC_STARTMINIMIZED_CHK, s.start_minimized);
            set_check(hwnd, IDC_SKIPUACWARNING_CHK, s.skip_uac_warning);
            populate_language_combo(hwnd, &s.language);

            set_text(hwnd, IDC_GRP_GENERAL_CONFIG, "rc_general.group_config");
            set_text(hwnd, IDC_ALWAYSONTOP_CHK, "rc_general.always_on_top");
            set_text(hwnd, IDC_LOADONSTARTUP_CHK, "rc_general.load_on_startup");
            set_text(hwnd, IDC_STARTMINIMIZED_CHK, "rc_general.start_minimized");
            set_text(hwnd, IDC_SKIPUACWARNING_CHK, "rc_general.skip_uac");
            set_text(hwnd, IDC_GRP_LANGUAGE, "rc_general.group_language");
            set_text(hwnd, IDC_LBL_SELECT_LANGUAGE, "rc_general.select_language");
            set_check(hwnd, IDC_CONFIRMEXIT_CHK, s.confirm_exit);
            set_check(hwnd, IDC_CONFIRMEXITTIMER_CHK, s.confirm_exit_timer);
            set_check(hwnd, IDC_CONFIRMLOGCLEAR_CHK, s.confirm_log_clear);
            set_check(hwnd, IDC_TRAYICONSINGLECLICK_CHK, s.tray_single_click);

            set_text(hwnd, IDC_GRP_CONFIRMATIONS, "rc_interface.group_confirm");
            set_text(hwnd, IDC_CONFIRMEXIT_CHK, "rc_interface.confirm_exit");
            set_text(hwnd, IDC_CONFIRMEXITTIMER_CHK, "rc_interface.confirm_exit_timer");
            set_text(hwnd, IDC_CONFIRMLOGCLEAR_CHK, "rc_interface.confirm_log_clear");
            set_text(hwnd, IDC_GRP_TRAYICON, "rc_interface.group_tray");
            set_text(hwnd, IDC_TRAYICONSINGLECLICK_CHK, "rc_interface.tray_single_click");
        }
        IDD_SETTINGS_HIGHLIGHTING => {
            set_text(hwnd, IDC_QUICK_THEME_LABEL, "theme.title");
            populate_theme_combo(hwnd, s.theme);
            set_text(hwnd, IDC_GRP_HIGHLIGHTING, "rc_highlight.group");
            set_text(hwnd, IDC_LBL_HIGHLIGHT_HINT, "rc_highlight.hint");
            let lv = unsafe { GetDlgItem(hwnd, IDC_COLORS) };
            if lv.0 != 0 {
                unsafe {
                    SendMessageW(
                        lv,
                        LVM_SETEXTENDEDLISTVIEWSTYLE,
                        WPARAM(0),
                        LPARAM(
                            (LVS_EX_CHECKBOXES
                                | LVS_EX_DOUBLEBUFFER
                                | LVS_EX_FULLROWSELECT)
                                as isize,
                        ),
                    );
                }
                // Single full-width, header-less column.
                let mut bounds = windows::Win32::Foundation::RECT::default();
                unsafe { let _ = windows::Win32::UI::WindowsAndMessaging::GetClientRect(lv, &mut bounds); }
                let mut colbuf = wide("");
                let col = LVCOLUMNW {
                    mask: LVCF_TEXT | LVCF_WIDTH,
                    fmt: LVCFMT_LEFT,
                    cx: bounds.right - bounds.left,
                    pszText: PWSTR(colbuf.as_mut_ptr()),
                    ..Default::default()
                };
                unsafe {
                    SendMessageW(
                        lv,
                        LVM_INSERTCOLUMNW,
                        WPARAM(0),
                        LPARAM(&col as *const _ as isize),
                    );
                }
                for (idx, key) in HIGHLIGHT_LABELS.iter().enumerate() {
                    let mut text = wide(&t!(*key));
                    let item = LVITEMW {
                        mask: LVIF_TEXT,
                        iItem: idx as i32,
                        iSubItem: 0,
                        pszText: PWSTR(text.as_mut_ptr()),
                        ..Default::default()
                    };
                    let inserted = unsafe {
                        SendMessageW(
                            lv,
                            LVM_INSERTITEMW,
                            WPARAM(0),
                            LPARAM(&item as *const _ as isize),
                        )
                    };
                    // LVS_EX_CHECKBOXES always inserts unchecked rows. Apply the
                    // saved state afterwards, keeping the row-to-setting map intact.
                    if inserted.0 != idx as isize || !set_highlight_check(lv, idx, highlight_enabled(s, idx)) {
                        unsafe { SendMessageW(lv, LVM_DELETEALLITEMS, WPARAM(0), LPARAM(0)); }
                        break;
                    }
                }
            }
        }
        IDD_SETTINGS_RULES => {
            set_check(hwnd, IDC_S_RULE_BLOCKOUTBOUND, s.rule_block_outbound);
            set_check(hwnd, IDC_S_RULE_BLOCKINBOUND, s.rule_block_inbound);
            set_check(hwnd, IDC_S_RULE_ALLOWLOOPBACK, s.rule_allow_loopback);
            set_check(hwnd, IDC_S_RULE_ALLOW6TO4, s.rule_allow_6to4);
            set_check(hwnd, IDC_USESTEALTHMODE_CHK, s.use_stealth_mode);
            set_check(hwnd, IDC_INSTALLBOOTTIMEFILTERS_CHK, s.install_boottime_filters);
            set_check(hwnd, IDC_USECERTIFICATES_CHK, s.use_certificates);
            set_check(hwnd, IDC_USEHASHES_CHK, s.use_hashes);
            set_check(hwnd, IDC_USENETWORKRESOLUTION_CHK, s.use_network_resolution);

            set_text(hwnd, IDC_GRP_CONNECTIONS, "rc_rules.group_connections");
            set_text(hwnd, IDC_S_RULE_BLOCKOUTBOUND, "rc_rules.block_outbound");
            set_text(hwnd, IDC_S_RULE_BLOCKINBOUND, "rc_rules.block_inbound");
            set_text(hwnd, IDC_S_RULE_ALLOWLOOPBACK, "rc_rules.allow_loopback");
            set_text(hwnd, IDC_S_RULE_ALLOW6TO4, "rc_rules.allow_6to4");
            set_text(hwnd, IDC_GRP_SECURITY, "rc_rules.group_security");
            set_text(hwnd, IDC_USESTEALTHMODE_CHK, "rc_rules.stealth_mode");
            set_text(hwnd, IDC_INSTALLBOOTTIMEFILTERS_CHK, "rc_rules.boottime_filters");
            set_text(hwnd, IDC_GRP_ADVANCED, "rc_rules.group_advanced");
            set_text(hwnd, IDC_USECERTIFICATES_CHK, "rc_rules.check_signatures");
            set_text(hwnd, IDC_USEHASHES_CHK, "rc_rules.use_hashes");
            set_text(hwnd, IDC_USENETWORKRESOLUTION_CHK, "rc_rules.resolve_addresses");
            set_check(hwnd, IDC_S_RULE_ALLOW_WINDOWS_UPDATE, s.rule_allow_windows_update);
            set_text(hwnd, IDC_S_RULE_ALLOW_WINDOWS_UPDATE, "rules.allow_windows_update");
        }
        IDD_SETTINGS_BLOCKLIST => {
            set_radio_blocklist(
                hwnd,
                s.blocklist_spy,
                IDC_S_BLOCKLIST_SPY_DISABLE,
                IDC_S_BLOCKLIST_SPY_ALLOW,
                IDC_S_BLOCKLIST_SPY_BLOCK,
            );
            set_radio_blocklist(
                hwnd,
                s.blocklist_update,
                IDC_S_BLOCKLIST_UPDATE_DISABLE,
                IDC_S_BLOCKLIST_UPDATE_ALLOW,
                IDC_S_BLOCKLIST_UPDATE_BLOCK,
            );
            set_radio_blocklist(
                hwnd,
                s.blocklist_extra,
                IDC_S_BLOCKLIST_EXTRA_DISABLE,
                IDC_S_BLOCKLIST_EXTRA_ALLOW,
                IDC_S_BLOCKLIST_EXTRA_BLOCK,
            );

            set_text(hwnd, IDC_GRP_BLOCKLIST_SPY, "rc_blocklist.group_spy");
            set_text(hwnd, IDC_GRP_BLOCKLIST_UPDATE, "rc_blocklist.group_update");
            set_text(hwnd, IDC_GRP_BLOCKLIST_EXTRA, "rc_blocklist.group_apps");
            set_text(hwnd, IDC_S_BLOCKLIST_SPY_DISABLE, "blocklist.disable");
            set_text(hwnd, IDC_S_BLOCKLIST_SPY_ALLOW, "blocklist.allow");
            set_text(hwnd, IDC_S_BLOCKLIST_SPY_BLOCK, "blocklist.block");
            set_text(hwnd, IDC_S_BLOCKLIST_UPDATE_DISABLE, "blocklist.disable");
            set_text(hwnd, IDC_S_BLOCKLIST_UPDATE_ALLOW, "blocklist.allow");
            set_text(hwnd, IDC_S_BLOCKLIST_UPDATE_BLOCK, "blocklist.block");
            set_text(hwnd, IDC_S_BLOCKLIST_EXTRA_DISABLE, "blocklist.disable");
            set_text(hwnd, IDC_S_BLOCKLIST_EXTRA_ALLOW, "blocklist.allow");
            set_text(hwnd, IDC_S_BLOCKLIST_EXTRA_BLOCK, "blocklist.block");
        }
        IDD_SETTINGS_NOTIFICATIONS => {
            set_check(hwnd, IDC_ENABLENOTIFICATIONS_CHK, s.enable_notifications);
            set_check(hwnd, IDC_NOTIFICATIONSOUND_CHK, s.notification_sound);
            set_check(hwnd, IDC_NOTIF_FULLSCREEN_CHK, s.notification_fullscreen_silent);
            set_check(hwnd, IDC_NOTIFICATIONONTRAY_CHK, s.notification_on_tray);

            set_text(hwnd, IDC_GRP_NOTIFICATIONS, "rc_notifications.group");
            set_text(hwnd, IDC_ENABLENOTIFICATIONS_CHK, "rc_notifications.enable");
            set_text(hwnd, IDC_NOTIFICATIONSOUND_CHK, "rc_notifications.sound");
            set_text(hwnd, IDC_NOTIF_FULLSCREEN_CHK, "rc_notifications.fullscreen");
            set_text(hwnd, IDC_NOTIFICATIONONTRAY_CHK, "rc_notifications.on_tray");
            set_text(hwnd, IDC_LBL_NOTIF_HINT, "rc_notifications.hint");
            set_check(hwnd, IDC_EXCLUDEBLOCKLIST_CHK, s.exclude_blocklist);
            set_check(hwnd, IDC_EXCLUDECUSTOM_CHK, s.exclude_custom);
            set_text(hwnd, IDC_GRP_EXCLUDE_NOTIF, "rc_exclude.group_notif");
            set_text(hwnd, IDC_EXCLUDEBLOCKLIST_CHK, "rc_exclude.blocklist");
            set_text(hwnd, IDC_EXCLUDECUSTOM_CHK, "rc_exclude.user_rules");
            sync_notification_controls(hwnd);
        }
        IDD_SETTINGS_LOGGING => {
            set_check(hwnd, IDC_ENABLELOG_CHK, s.enable_log);
            set_edit(hwnd, IDC_LOGPATH, &s.log_path);
            set_edit(hwnd, IDC_LOGSIZELIMIT_CTRL, &s.log_size_limit.to_string());
            set_edit(hwnd, IDC_LOGVIEWER, &s.log_viewer);
            set_check(hwnd, IDC_ENABLEUILOG_CHK, s.enable_ui_log);

            set_text(hwnd, IDC_GRP_PACKETS_LOG, "rc_logging.group_log");
            set_text(hwnd, IDC_ENABLELOG_CHK, "rc_logging.enable");
            set_text(hwnd, IDC_LBL_MAX_LOG_SIZE, "rc_logging.max_size");
            set_text(hwnd, IDC_GRP_LOG_VIEWER, "rc_logging.group_viewer");
            set_text(hwnd, IDC_GRP_LOG_UI, "rc_logging.group_ui");
            set_text(hwnd, IDC_ENABLEUILOG_CHK, "tooltip.enable_ui_log");
            set_check(hwnd, IDC_EXCLUDESTEALTH_CHK, s.exclude_stealth);
            set_check(hwnd, IDC_EXCLUDECLASSIFYALLOW_CHK, s.exclude_classify_allow);
            set_text(hwnd, IDC_GRP_EXCLUDE_LOG, "rc_exclude.group_log");
            set_text(hwnd, IDC_EXCLUDESTEALTH_CHK, "rc_exclude.stealth");
            set_text(hwnd, IDC_EXCLUDECLASSIFYALLOW_CHK, "rc_exclude.allowed");
        }
        _ => {}
    }
}

fn read_page(hwnd: HWND, template: u16, s: &mut Settings) {
    match template {
        IDD_SETTINGS_GENERAL => {
            s.always_on_top = read_check(hwnd, IDC_ALWAYSONTOP_CHK);
            s.load_on_startup = read_check(hwnd, IDC_LOADONSTARTUP_CHK);
            s.start_minimized = read_check(hwnd, IDC_STARTMINIMIZED_CHK);
            s.skip_uac_warning = read_check(hwnd, IDC_SKIPUACWARNING_CHK);
            s.language = read_language_combo(hwnd);
            s.confirm_exit = read_check(hwnd, IDC_CONFIRMEXIT_CHK);
            s.confirm_exit_timer = read_check(hwnd, IDC_CONFIRMEXITTIMER_CHK);
            s.confirm_log_clear = read_check(hwnd, IDC_CONFIRMLOGCLEAR_CHK);
            s.tray_single_click = read_check(hwnd, IDC_TRAYICONSINGLECLICK_CHK);
        }
        IDD_SETTINGS_HIGHLIGHTING => {
            if let Some(mode) = read_theme_combo(hwnd) {
                s.theme = mode;
            }
            let lv = unsafe { GetDlgItem(hwnd, IDC_COLORS) };
            if lv.0 != 0 && unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0
                == HIGHLIGHT_LABELS.len() as isize
            {
                for idx in 0..HIGHLIGHT_LABELS.len() {
                    let bits = unsafe {
                        SendMessageW(lv, LVM_GETITEMSTATE, WPARAM(idx), LPARAM(LVIS_STATEIMAGEMASK.0 as isize))
                    }.0 as u32;
                    match (bits >> 12) & 0xf {
                        1 => set_highlight_enabled(s, idx, false),
                        2 => set_highlight_enabled(s, idx, true),
                        _ => {}
                    }
                }
            }
        }
        IDD_SETTINGS_RULES => {
            s.rule_block_outbound = read_check(hwnd, IDC_S_RULE_BLOCKOUTBOUND);
            s.rule_block_inbound = read_check(hwnd, IDC_S_RULE_BLOCKINBOUND);
            s.rule_allow_loopback = read_check(hwnd, IDC_S_RULE_ALLOWLOOPBACK);
            s.rule_allow_6to4 = read_check(hwnd, IDC_S_RULE_ALLOW6TO4);
            s.use_stealth_mode = read_check(hwnd, IDC_USESTEALTHMODE_CHK);
            s.install_boottime_filters = read_check(hwnd, IDC_INSTALLBOOTTIMEFILTERS_CHK);
            s.use_certificates = read_check(hwnd, IDC_USECERTIFICATES_CHK);
            s.use_hashes = read_check(hwnd, IDC_USEHASHES_CHK);
            s.use_network_resolution = read_check(hwnd, IDC_USENETWORKRESOLUTION_CHK);
            s.rule_allow_windows_update = read_check(hwnd, IDC_S_RULE_ALLOW_WINDOWS_UPDATE);
        }
        IDD_SETTINGS_BLOCKLIST => {
            s.blocklist_spy = read_radio_blocklist(
                hwnd,
                IDC_S_BLOCKLIST_SPY_DISABLE,
                IDC_S_BLOCKLIST_SPY_ALLOW,
                IDC_S_BLOCKLIST_SPY_BLOCK,
            );
            s.blocklist_update = read_radio_blocklist(
                hwnd,
                IDC_S_BLOCKLIST_UPDATE_DISABLE,
                IDC_S_BLOCKLIST_UPDATE_ALLOW,
                IDC_S_BLOCKLIST_UPDATE_BLOCK,
            );
            s.blocklist_extra = read_radio_blocklist(
                hwnd,
                IDC_S_BLOCKLIST_EXTRA_DISABLE,
                IDC_S_BLOCKLIST_EXTRA_ALLOW,
                IDC_S_BLOCKLIST_EXTRA_BLOCK,
            );
        }
        IDD_SETTINGS_NOTIFICATIONS => {
            s.enable_notifications = read_check(hwnd, IDC_ENABLENOTIFICATIONS_CHK);
            s.notification_sound = read_check(hwnd, IDC_NOTIFICATIONSOUND_CHK);
            s.notification_fullscreen_silent = read_check(hwnd, IDC_NOTIF_FULLSCREEN_CHK);
            s.notification_on_tray = read_check(hwnd, IDC_NOTIFICATIONONTRAY_CHK);
            s.exclude_blocklist = read_check(hwnd, IDC_EXCLUDEBLOCKLIST_CHK);
            s.exclude_custom = read_check(hwnd, IDC_EXCLUDECUSTOM_CHK);
        }
        IDD_SETTINGS_LOGGING => {
            s.enable_log = read_check(hwnd, IDC_ENABLELOG_CHK);
            s.log_path = read_edit(hwnd, IDC_LOGPATH);
            if let Some(v) = read_u32(hwnd, IDC_LOGSIZELIMIT_CTRL) {
                s.log_size_limit = v;
            }
            s.log_viewer = read_edit(hwnd, IDC_LOGVIEWER);
            s.enable_ui_log = read_check(hwnd, IDC_ENABLEUILOG_CHK);
            s.exclude_stealth = read_check(hwnd, IDC_EXCLUDESTEALTH_CHK);
            s.exclude_classify_allow = read_check(hwnd, IDC_EXCLUDECLASSIFYALLOW_CHK);
        }
        _ => {}
    }
}

fn browse_log_setting(page: HWND, field: i32) {
    let owner = unsafe { GetParent(page) };
    let path = if field == IDC_LOGPATH {
        super::dialogs::choose_log_file(owner, &read_edit(page, field))
    } else {
        super::dialogs::open_executable(owner)
    };
    let Some(path) = path else { return };
    let value = path.to_string_lossy();
    let invalid = if field == IDC_LOGPATH {
        super::event_log::effective_log_path(&value) != path
    } else {
        super::is_elevated() && !crate::paths::is_admin_only_location(&path)
    };
    if invalid {
        use windows::Win32::UI::WindowsAndMessaging::{MB_ICONWARNING, MB_OK};
        let message = if field == IDC_LOGPATH {
            t!("message.log_location", path = crate::paths::data_dir().display().to_string())
        } else {
            t!("message.viewer_location")
        };
        let body = wide(&message);
        unsafe {
            super::window_state::message_box(owner, PCWSTR(body.as_ptr()), windows::core::w!("AskWall"), MB_OK | MB_ICONWARNING);
        }
        return;
    }
    // Edit the draft only. Cancel discards both picked paths.
    set_edit(page, field, &value);
}

unsafe extern "system" fn page_proc(hwnd: HWND, msg: u32, wp: WPARAM, lparam: LPARAM) -> isize {
    match msg {
        WM_INITDIALOG => {
            let Some(state) = (unsafe { state_ref(GetParent(hwnd)) }) else { return 0 };
            let initial = state.result.borrow().clone();
            init_page(hwnd, lparam.0 as u16, &initial);
            1
        }
        WM_COMMAND if wp.0 as u16 == IDC_QUICK_THEME as u16 && (wp.0 >> 16) as u32 == CBN_SELCHANGE => {
            if let Some(mode) = read_theme_combo(hwnd) {
                super::theme::apply_mode(unsafe { GetParent(hwnd) }, mode);
            }
            1
        }
        WM_COMMAND if wp.0 as u16 == IDC_ENABLENOTIFICATIONS_CHK as u16 => {
            sync_notification_controls(hwnd);
            1
        }
        WM_COMMAND if wp.0 == IDC_LOGPATH_BTN as usize || wp.0 == IDC_LOGVIEWER_BTN as usize => {
            let field = if wp.0 == IDC_LOGPATH_BTN as usize { IDC_LOGPATH } else { IDC_LOGVIEWER };
            browse_log_setting(hwnd, field);
            1
        }
        WM_NOTIFY if lparam.0 != 0 => {
            let nmhdr = unsafe { &*(lparam.0 as *const NMHDR) };
            if nmhdr.idFrom != IDC_COLORS as usize {
                return 0;
            }
            match nmhdr.code {
                // Paint each row in its category's current color so the
                // listview doubles as a live swatch (messages.c:1081-1088).
                NM_CUSTOMDRAW => {
                    let nmlv = unsafe { &mut *(lparam.0 as *mut NMLVCUSTOMDRAW) };
                    let cdrf = match nmlv.nmcd.dwDrawStage {
                        x if x == CDDS_PREPAINT => CDRF_NOTIFYITEMDRAW,
                        x if x == CDDS_ITEMPREPAINT => {
                            let row = nmlv.nmcd.dwItemSpec;
                            use windows::Win32::UI::Controls::{LVCDI_ITEM, LVIS_SELECTED};
                            let lv = nmlv.nmcd.hdr.hwndFrom;
                            let colors = unsafe { state_ref(GetParent(hwnd)) }.and_then(|state| {
                                if row >= HIGHLIGHT_LABELS.len() || nmlv.dwItemType != LVCDI_ITEM {
                                    return None;
                                }
                                let selected = unsafe {
                                    SendMessageW(lv, LVM_GETITEMSTATE, WPARAM(row), LPARAM(LVIS_SELECTED.0 as isize))
                                };
                                if selected.0 != 0 { return None; }
                                let c = highlight_color(&state.result.borrow(), row);
                                super::theme::row_colors(lv, COLORREF(c))
                            });
                            if let Some((text, fill)) = colors {
                                nmlv.clrText = text;
                                nmlv.clrTextBk = fill;
                                CDRF_NEWFONT
                            } else {
                                CDRF_DODEFAULT
                            }
                        }
                        _ => CDRF_DODEFAULT,
                    };
                    unsafe {
                        SetWindowLongPtrW(
                            hwnd,
                            WINDOW_LONG_PTR_INDEX(DWLP_MSGRESULT as i32),
                            cdrf as isize,
                        );
                    }
                    1
                }
                // Double-click a row → pick a new color for that category.
                NM_DBLCLK => {
                    let nmia = unsafe { &*(lparam.0 as *const NMITEMACTIVATE) };
                    let row = nmia.iItem;
                    if row < 0 || row as usize >= HIGHLIGHT_LABELS.len() {
                        return 0;
                    }
                    let row = row as usize;
                    let Some(state) = (unsafe { state_ref(GetParent(hwnd)) }) else {
                        return 0;
                    };
                    // Read the current color WITHOUT holding the borrow
                    // across the modal ChooseColorW (which pumps messages
                    // and would re-enter our NM_CUSTOMDRAW borrow()).
                    let current = highlight_color(&state.result.borrow(), row);
                    // Custom-color palette seeded with the 7 defaults so
                    // the user can restore any category's stock color.
                    let defaults = Settings::default();
                    let mut custom: [COLORREF; 16] = [COLORREF(0); 16];
                    for (i, slot) in custom
                        .iter_mut()
                        .take(HIGHLIGHT_LABELS.len())
                        .enumerate()
                    {
                        *slot = COLORREF(highlight_color(&defaults, i));
                    }
                    let mut cc = CHOOSECOLORW {
                        lStructSize: size_of::<CHOOSECOLORW>() as u32,
                        hwndOwner: hwnd,
                        rgbResult: COLORREF(current),
                        lpCustColors: custom.as_mut_ptr(),
                        Flags: CC_RGBINIT | CC_FULLOPEN,
                        ..Default::default()
                    };
                    let picked = unsafe { ChooseColorW(&mut cc) }.as_bool();
                    if picked {
                        let new = cc.rgbResult.0 & 0x00FF_FFFF;
                        set_highlight_color(&mut state.result.borrow_mut(), row, new);
                        let lv = unsafe { GetDlgItem(hwnd, IDC_COLORS) };
                        if lv.0 != 0 {
                            unsafe {
                                SendMessageW(
                                    lv,
                                    LVM_REDRAWITEMS,
                                    WPARAM(row),
                                    LPARAM(row as isize),
                                );
                            }
                        }
                    }
                    1
                }
                _ => 0,
            }
        }
        _ => 0,
    }
}

// =================================================================
// Helpers.
// =================================================================

fn set_check(parent: HWND, id: i32, checked: bool) {
    let state = if checked { BST_CHECKED.0 } else { BST_UNCHECKED.0 };
    unsafe {
        SendDlgItemMessageW(
            parent,
            id,
            BM_SETCHECK,
            WPARAM(state as usize),
            LPARAM(0),
        );
    }
}

fn read_check(parent: HWND, id: i32) -> bool {
    if parent.0 == 0 {
        return false;
    }
    let r = unsafe { SendDlgItemMessageW(parent, id, BM_GETCHECK, WPARAM(0), LPARAM(0)) };
    r.0 == BST_CHECKED.0 as isize
}

fn set_radio_blocklist(parent: HWND, mode: BlocklistMode, dis: i32, allow: i32, block: i32) {
    // CheckRadioButton is the canonical Win32 idiom for radio
    // groups: it unchecks every button in the [first..=last] id
    // range and checks the chosen one in a single call. Plain
    // BM_SETCHECK on each radio individually leaves AUTORADIOBUTTON's
    // internal "current group member" state out of sync, which
    // shows up as the visual dot not appearing on reload even
    // though the underlying check state is correct.
    use windows::Win32::UI::Controls::CheckRadioButton;
    let pick = match mode {
        BlocklistMode::Disable => dis,
        BlocklistMode::Allow => allow,
        BlocklistMode::Block => block,
    };
    let lo = dis.min(allow).min(block);
    let hi = dis.max(allow).max(block);
    unsafe {
        let _ = CheckRadioButton(parent, lo, hi, pick);
    }
}

fn read_radio_blocklist(parent: HWND, _dis: i32, allow: i32, block: i32) -> BlocklistMode {
    if read_check(parent, allow) {
        BlocklistMode::Allow
    } else if read_check(parent, block) {
        BlocklistMode::Block
    } else {
        BlocklistMode::Disable
    }
}

fn set_edit(parent: HWND, id: i32, text: &str) {
    use windows::Win32::UI::WindowsAndMessaging::SetDlgItemTextW;
    let buf = wide(text);
    let _ = unsafe { SetDlgItemTextW(parent, id, PCWSTR(buf.as_ptr())) };
}

fn read_edit(parent: HWND, id: i32) -> String {
    use windows::Win32::UI::WindowsAndMessaging::{GetDlgItemTextW, GetWindowTextLengthW};
    let len = unsafe { GetWindowTextLengthW(GetDlgItem(parent, id)) }.max(0) as usize;
    let mut buf = vec![0u16; len + 1];
    let n = unsafe { GetDlgItemTextW(parent, id, &mut buf) } as usize;
    String::from_utf16_lossy(&buf[..n])
}

fn read_u32(parent: HWND, id: i32) -> Option<u32> {
    let s = read_edit(parent, id);
    s.trim().parse::<u32>().ok()
}

#[cfg(test)]
fn initialize_controls() {
    use windows::Win32::UI::Controls::{ICC_LISTVIEW_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx};
    let ok = unsafe {
        InitCommonControlsEx(&INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES,
        })
    };
    assert!(ok.as_bool());
}

/// The caller owns the host only. DestroyWindow(host) also destroys the
/// active and cached child pages and releases the host's draft.
#[cfg(test)]
pub(super) fn hidden_settings_preview_for(owner: HWND, mode: ThemeMode, index: usize) -> (HWND, HWND) {
    initialize_controls();
    let state = DialogState::new(Settings { theme: mode, ..Settings::default() });
    let dialog = unsafe {
        CreateDialogParamW(
            GetModuleHandleW(PCWSTR::null()).unwrap(), make_int_resource(IDD_SETTINGS),
            owner, Some(settings_proc), LPARAM(Rc::as_ptr(&state) as isize),
        )
    };
    assert_ne!(dialog.0, 0);
    assert!(show_page(dialog, &state, index));
    (dialog, state.pages[index].get())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
    use windows::Win32::UI::WindowsAndMessaging::{
        BM_CLICK, CB_GETCOUNT, CB_SETCURSEL, DestroyWindow, GWL_STYLE, IsWindow,
        LB_GETCOUNT, WS_VISIBLE,
    };

    fn select(host: HWND, index: usize) -> HWND {
        unsafe {
            let nav = GetDlgItem(host, IDC_SETTINGS_NAV);
            SendMessageW(nav, LB_SETCURSEL, WPARAM(index), LPARAM(0));
            let command = IDC_SETTINGS_NAV as usize | ((LBN_SELCHANGE as usize) << 16);
            SendMessageW(host, WM_COMMAND, WPARAM(command), LPARAM(nav.0));
            GetDlgItem(host, PAGES[index].0 as i32)
        }
    }

    fn choose_theme(page: HWND, index: usize) {
        unsafe {
            let combo = GetDlgItem(page, IDC_QUICK_THEME);
            SendMessageW(combo, CB_SETCURSEL, WPARAM(index), LPARAM(0));
            let command = IDC_QUICK_THEME as usize | ((CBN_SELCHANGE as usize) << 16);
            SendMessageW(page, WM_COMMAND, WPARAM(command), LPARAM(combo.0));
        }
    }

    #[test]
    fn six_pages_share_one_host_keep_edits_and_release_the_draft_on_destroy() {
        let (host, first) = hidden_settings_preview_for(HWND::default(), ThemeMode::Light, 0);
        let state = unsafe { state_ref(host).unwrap() };
        let weak = Rc::downgrade(&state);
        let initial = state.result.borrow().clone();
        unsafe {
            let nav = GetDlgItem(host, IDC_SETTINGS_NAV);
            assert_eq!(SendMessageW(nav, LB_GETCOUNT, WPARAM(0), LPARAM(0)).0, 6);
            let mut area = RECT::default();
            GetWindowRect(GetDlgItem(host, IDC_SETTINGS_PAGE), &mut area).unwrap();
            for index in [0, 1, 2, 3, 4, 5, 2, 0] {
                let page = select(host, index);
                assert_ne!(page.0, 0);
                assert_eq!(GetParent(page), host);
                assert_eq!(state.current.get(), index);
                let mut bounds = RECT::default();
                GetWindowRect(page, &mut bounds).unwrap();
                assert_eq!(bounds, area);
                for slot in &state.pages {
                    if slot.get().0 != 0 {
                        let visible = GetWindowLongPtrW(slot.get(), GWL_STYLE) as u32 & WS_VISIBLE.0 != 0;
                        assert_eq!(visible, slot.get() == page);
                    }
                }
            }
            state.collect();
            assert_eq!(*state.result.borrow(), initial);
            set_check(first, IDC_CONFIRMLOGCLEAR_CHK, !initial.confirm_log_clear);
            select(host, 5);
            assert_eq!(select(host, 0), first);
            assert_eq!(read_check(first, IDC_CONFIRMLOGCLEAR_CHK), !initial.confirm_log_clear);
            assert_eq!(*state.result.borrow(), initial);
            drop(state);
            DestroyWindow(host).unwrap();
            assert!(!IsWindow(first).as_bool());
            assert!(weak.upgrade().is_none());
        }
    }

    #[test]
    fn saving_one_highlight_toggle_preserves_the_other_settings() {
        let (host, page) = hidden_settings_preview_for(HWND::default(), ThemeMode::Light, 1);
        let state = unsafe { state_ref(host).unwrap() };
        let lv = unsafe { GetDlgItem(page, IDC_COLORS) };
        let mut expected = state.result.borrow().clone();
        for _ in 0..2 {
            expected.highlight_signed = !expected.highlight_signed;
            assert!(set_highlight_check(lv, 2, expected.highlight_signed));
            select(host, 0);
            state.collect();
            assert_eq!(*state.result.borrow(), expected);
            assert_eq!(select(host, 1), page);
        }
        unsafe { DestroyWindow(host).unwrap(); }
    }

    #[test]
    fn incomplete_or_missing_highlight_list_keeps_the_saved_flags() {
        use windows::Win32::UI::Controls::LVM_DELETEITEM;
        let (host, page) = hidden_settings_preview_for(HWND::default(), ThemeMode::Light, 1);
        let state = unsafe { state_ref(host).unwrap() };
        let lv = unsafe { GetDlgItem(page, IDC_COLORS) };
        let initial = state.result.borrow().clone();
        assert!(set_highlight_check(lv, 2, !initial.highlight_signed));
        assert_ne!(unsafe { SendMessageW(lv, LVM_DELETEITEM, WPARAM(0), LPARAM(0)) }.0, 0);
        state.collect();
        assert_eq!(*state.result.borrow(), initial);
        unsafe { DestroyWindow(lv).unwrap(); }
        state.collect();
        assert_eq!(*state.result.borrow(), initial);
        unsafe { DestroyWindow(host).unwrap(); }
    }

    #[test]
    fn notifications_toggle_keeps_options_and_exclusions_while_disabled() {
        let (host, _) = hidden_settings_preview_for(HWND::default(), ThemeMode::System, 0);
        let state = unsafe { state_ref(host).unwrap() };
        let mut expected = Settings {
            enable_notifications: false,
            notification_sound: true,
            notification_fullscreen_silent: false,
            notification_on_tray: true,
            exclude_blocklist: true,
            exclude_custom: false,
            ..state.result.borrow().clone()
        };
        state.result.replace(expected.clone());
        let page = select(host, 4);
        let master = unsafe { GetDlgItem(page, IDC_ENABLENOTIFICATIONS_CHK) };
        for enabled in [false, true, false] {
            if expected.enable_notifications != enabled {
                unsafe { SendMessageW(master, BM_CLICK, WPARAM(0), LPARAM(0)); }
                expected.enable_notifications = enabled;
            }
            assert!(unsafe { IsWindowEnabled(master).as_bool() });
            for id in [
                IDC_NOTIFICATIONSOUND_CHK, IDC_NOTIF_FULLSCREEN_CHK, IDC_NOTIFICATIONONTRAY_CHK,
                IDC_GRP_EXCLUDE_NOTIF, IDC_EXCLUDEBLOCKLIST_CHK, IDC_EXCLUDECUSTOM_CHK,
            ] {
                let control = unsafe { GetDlgItem(page, id) };
                assert_ne!(control.0, 0);
                assert_eq!(unsafe { IsWindowEnabled(control).as_bool() }, enabled, "control {id}");
            }
            state.collect();
            assert_eq!(*state.result.borrow(), expected);
        }
        unsafe { DestroyWindow(host).unwrap(); }
    }

    #[test]
    fn theme_combo_previews_existing_and_later_pages_without_changing_the_owner() {
        let (owner, _) = hidden_settings_preview_for(HWND::default(), ThemeMode::Light, 0);
        for mode in [ThemeMode::System, ThemeMode::Light, ThemeMode::Dark] {
            let (host, page) = hidden_settings_preview_for(owner, mode, 1);
            let count = unsafe {
                SendDlgItemMessageW(page, IDC_QUICK_THEME, CB_GETCOUNT, WPARAM(0), LPARAM(0))
            };
            assert_eq!(count.0, 3);
            assert_eq!(read_theme_combo(page), Some(mode));
            for (index, dark) in [(2, true), (1, false)] {
                choose_theme(page, index);
                let next = select(host, 4);
                for control in [host, page, next, unsafe { GetDlgItem(host, IDC_SETTINGS_NAV) }] {
                    assert_eq!(super::super::theme::requested(control), dark);
                }
                assert!(!super::super::theme::requested(owner));
                assert_eq!(select(host, 1), page);
            }
            unsafe { DestroyWindow(host).unwrap(); }
        }
        unsafe { DestroyWindow(owner).unwrap(); }
    }

    #[test]
    fn language_defaults_to_system_and_restores_each_manual_choice() {
        use windows::Win32::UI::WindowsAndMessaging::{CB_GETCURSEL};
        let (host, dialog) = hidden_settings_preview_for(HWND::default(), ThemeMode::System, 0);
        let selected = || unsafe {
            SendDlgItemMessageW(dialog, IDC_LANGUAGE, CB_GETCURSEL, WPARAM(0), LPARAM(0)).0
        };
        let count = unsafe {
            SendDlgItemMessageW(dialog, IDC_LANGUAGE, CB_GETCOUNT, WPARAM(0), LPARAM(0)).0
        };
        assert_eq!(count as usize, crate::languages::SUPPORTED.len() + 1);
        assert_eq!(selected(), 0);
        assert!(read_language_combo(dialog).is_empty());
        for (index, &(code, _)) in crate::languages::SUPPORTED.iter().enumerate() {
            populate_language_combo(dialog, code);
            assert_eq!(selected(), (index + 1) as isize);
            assert_eq!(read_language_combo(dialog), code);
        }
        unsafe { SendDlgItemMessageW(dialog, IDC_LANGUAGE, CB_SETCURSEL, WPARAM(0), LPARAM(0)); }
        assert!(read_language_combo(dialog).is_empty());
        unsafe { DestroyWindow(host).unwrap(); }
    }

    struct Fixture {
        state: Rc<DialogState>,
        command: i32,
    }

    // Drive real modal save/cancel during initialization, before display.
    unsafe extern "system" fn drive_dialog(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
        if msg != WM_INITDIALOG {
            return unsafe { settings_proc(hwnd, msg, wp, lp) };
        }
        let fixture = unsafe { &*(lp.0 as *const Fixture) };
        unsafe {
            settings_proc(hwnd, msg, wp, LPARAM(Rc::as_ptr(&fixture.state) as isize));
            let general = select(hwnd, 0);
            set_check(general, IDC_LOADONSTARTUP_CHK, true);
            set_check(general, IDC_STARTMINIMIZED_CHK, true);
            set_check(general, IDC_TRAYICONSINGLECLICK_CHK, true);
            SendDlgItemMessageW(general, IDC_LANGUAGE, CB_SETCURSEL, WPARAM(1), LPARAM(0));
            choose_theme(select(hwnd, 1), 2);
            set_check(select(hwnd, 2), IDC_S_RULE_ALLOW_WINDOWS_UPDATE, true);
            let notifications = select(hwnd, 4);
            set_check(notifications, IDC_NOTIF_FULLSCREEN_CHK, true);
            set_check(notifications, IDC_EXCLUDECUSTOM_CHK, true);
            SendDlgItemMessageW(notifications, IDC_ENABLENOTIFICATIONS_CHK, BM_CLICK, WPARAM(0), LPARAM(0));
            set_check(select(hwnd, 5), IDC_EXCLUDESTEALTH_CHK, true);
            let message = if fixture.command == 0 { WM_CLOSE } else { WM_COMMAND };
            settings_proc(hwnd, message, WPARAM(fixture.command as usize), LPARAM(0))
        }
    }

    #[test]
    fn save_collects_visited_pages_only_and_cancel_or_close_discards_changes() {
        initialize_controls();
        let initial = Settings {
            theme: ThemeMode::Light, language: String::new(),
            load_on_startup: false, start_minimized: false, tray_single_click: false,
            enable_notifications: true, notification_fullscreen_silent: false,
            exclude_custom: false, exclude_stealth: false, rule_allow_windows_update: false,
            blocklist_spy: BlocklistMode::Allow, log_path: "路径".repeat(700),
            ..Settings::default()
        };
        let expected = Settings {
            theme: ThemeMode::Dark, language: crate::languages::SUPPORTED[0].0.to_owned(),
            load_on_startup: true, start_minimized: true, tray_single_click: true,
            enable_notifications: false, notification_fullscreen_silent: true,
            exclude_custom: true, exclude_stealth: true, rule_allow_windows_update: true,
            ..initial.clone()
        };
        for command in [IDOK.0, IDCANCEL.0, 0] {
            let fixture = Fixture { state: DialogState::new(initial.clone()), command };
            let result = unsafe {
                DialogBoxParamW(
                    GetModuleHandleW(PCWSTR::null()).unwrap(), make_int_resource(IDD_SETTINGS),
                    HWND::default(), Some(drive_dialog), LPARAM(&fixture as *const Fixture as isize),
                )
            };
            assert_eq!(fixture.state.pages[3].get().0, 0);
            assert_eq!(Rc::strong_count(&fixture.state), 1);
            if command == IDOK.0 {
                assert_eq!(result, IDOK.0 as isize);
                assert_eq!(*fixture.state.result.borrow(), expected);
            } else {
                assert_eq!(result, IDCANCEL.0 as isize);
                assert_eq!(*fixture.state.result.borrow(), initial);
            }
        }
    }
}
