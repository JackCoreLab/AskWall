// amwall — native dark theme.
// Copyright (C) 2026 amwall contributors. Licensed GPL-3.0-or-later.
//
// Mirrors simplewall's shared routine/src/rapp.c:4693-4933: theme the
// window tree, use explicit list-view colors and custom native-control
// painting where Windows has no dark theme. Palette: routine/src/rapp.h:29-36.
// Input, layout, accessibility and focus remain owned by the native controls.

#![cfg(windows)]

use std::cell::Cell;
use std::mem::size_of;
use std::sync::OnceLock;

use windows::Win32::Foundation::{COLORREF, HANDLE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::System::SystemInformation::OSVERSIONINFOW;
use windows::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows::Win32::UI::Controls::*;
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetCapture, GetFocus, IsWindowEnabled, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent,
};
use windows::Win32::UI::Shell::{
    DefSubclassProc, GetWindowSubclass, RemoveWindowSubclass, SetWindowSubclass,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCSTR, PCWSTR, PWSTR, s, w};

use super::settings::ThemeMode;

// COLORREF uses BGR ordering. Native high contrast bypasses these palettes.
pub const BACKGROUND: COLORREF = COLORREF(0x001e1c1c);
pub const SURFACE: COLORREF = COLORREF(0x00312d2c);
pub const TEXT: COLORREF = COLORREF(0x00f7f5f5);
const MUTED: COLORREF = COLORREF(0x00c6bcbc);
const BORDER: COLORREF = COLORREF(0x00665c5b);
const ACCENT: COLORREF = COLORREF(0x00ffa34d);

#[derive(Clone, Copy)]
struct Palette {
    background: COLORREF,
    surface: COLORREF,
    text: COLORREF,
    muted: COLORREF,
    border: COLORREF,
    accent: COLORREF,
    hover: COLORREF,
    pressed: COLORREF,
}
const DARK: Palette = Palette {
    background: BACKGROUND, surface: SURFACE, text: TEXT, muted: MUTED,
    border: BORDER, accent: ACCENT, hover: COLORREF(0x0045403d), pressed: COLORREF(0x00534e49),
};
const LIGHT: Palette = Palette {
    background: COLORREF(0x00f7f5f5), surface: COLORREF(0x00ffffff),
    text: COLORREF(0x001f1d1d), muted: COLORREF(0x00655e5b),
    border: COLORREF(0x00d4cdca), accent: COLORREF(0x00cc6600),
    hover: COLORREF(0x00ffefe0), pressed: COLORREF(0x00f9e0c9),
};

#[derive(Clone, Copy, PartialEq, Debug)]
struct Appearance {
    mode: ThemeMode,
    requested: bool,
    high_contrast: bool,
}

impl Appearance {
    fn resolve(mode: ThemeMode, system: impl FnOnce() -> bool, high_contrast: bool) -> Self {
        let requested = match mode {
            ThemeMode::System => system(),
            ThemeMode::Light => false,
            ThemeMode::Dark => true,
        };
        Self { mode, requested, high_contrast }
    }

    fn dark(self) -> bool {
        self.requested && !self.high_contrast
    }

    fn menu_mode(self) -> i32 {
        // UxTheme PreferredAppMode values (routine/src/ntapi.h:1072-1079).
        // Preserve the existing resolved System behaviour and never force
        // either palette while Windows owns high-contrast colours.
        if self.dark() {
            2 // ForceDark
        } else if self.mode == ThemeMode::Light && !self.high_contrast {
            3 // ForceLight
        } else {
            0 // Default
        }
    }

    fn palette(self) -> Palette {
        if self.dark() { DARK } else { LIGHT }
    }
}

fn system_dark() -> bool {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    let mut light = 1u32;
    let mut len = size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
            w!("AppsUseLightTheme"), RRF_RT_REG_DWORD, None,
            Some((&mut light as *mut u32).cast()), Some(&mut len),
        )
    };
    status.is_ok() && len == size_of::<u32>() as u32 && light == 0
}
const SUBCLASS_ID: usize = 0x414d_5448;

// Optional native menu-bar paint messages (routine/src/rtypes.h:245-299).
// Only read the prefix through UAHMENUITEM.iPosition. Windows still owns
// sizing, hit testing, keyboard navigation and every popup menu.
const WM_UAHDRAWMENU: u32 = 0x91;
const WM_UAHDRAWMENUITEM: u32 = 0x92;
#[repr(C)]
struct UahMenu {
    menu: HMENU,
    dc: HDC,
    flags: u32,
}
#[repr(C)]
struct UahDrawMenuItem {
    draw: DRAWITEMSTRUCT,
    menu: UahMenu,
    position: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Window,
    List,
    Header,
    Tab,
    Toolbar,
    Status,
    Button,
    GroupBox,
    Combo,
    Other,
}

struct State {
    appearance: Cell<Appearance>,
    kind: Kind,
    hot_item: Cell<isize>,
    buffered: bool,
    heading: Cell<HFONT>,
}

impl Drop for State {
    fn drop(&mut self) {
        unsafe {
            let heading = self.heading.get();
            if !heading.is_invalid() {
                let _ = DeleteObject(heading);
            }
            if self.buffered {
                let _ = BufferedPaintUnInit();
            }
        }
    }
}

fn class(hwnd: HWND) -> String {
    let mut name = [0u16; 96];
    let len = unsafe { GetClassNameW(hwnd, &mut name) }.max(0) as usize;
    String::from_utf16_lossy(&name[..len])
}

fn kind(hwnd: HWND) -> Kind {
    match class(hwnd).as_str() {
        "SysListView32" => Kind::List,
        "SysHeader32" => Kind::Header,
        "SysTabControl32" => Kind::Tab,
        "ToolbarWindow32" => Kind::Toolbar,
        "msctls_statusbar32" => Kind::Status,
        "Button" if unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } as i32 & BS_TYPEMASK
            == BS_GROUPBOX => Kind::GroupBox,
        "Button" => Kind::Button,
        "ComboBox"
            if unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } as i32 & 3 == CBS_DROPDOWNLIST =>
        {
            Kind::Combo
        }
        "#32770" | "AskWallMainWindow" => Kind::Window,
        _ if unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } as u32 & WS_CHILD.0 == 0 => Kind::Window,
        _ => Kind::Other,
    }
}

fn state_ptr(hwnd: HWND) -> Option<*const State> {
    let mut data = 0;
    let installed =
        unsafe { GetWindowSubclass(hwnd, Some(subclass), SUBCLASS_ID, Some(&mut data)) }.as_bool();
    (installed && data != 0).then_some(data as *const State)
}

/// Derive an emphasized font from the dialog's own DPI and script.
/// The control's theme state releases the handle at WM_NCDESTROY.
pub(super) fn heading(dialog: HWND, id: i32) {
    unsafe {
        let control = GetDlgItem(dialog, id);
        let Some(state) = state_ptr(control) else { return };
        if !(*state).heading.get().is_invalid() { return; }
        let font = HFONT(SendMessageW(control, WM_GETFONT, WPARAM(0), LPARAM(0)).0);
        let mut lf = LOGFONTW::default();
        let size = size_of::<LOGFONTW>() as i32;
        if GetObjectW(font, size, Some((&mut lf as *mut LOGFONTW).cast())) != size {
            return;
        }
        lf.lfWeight = 600;
        lf.lfHeight = lf.lfHeight * 7 / 6;
        let heading = CreateFontIndirectW(&lf);
        if !heading.is_invalid() {
            (*state).heading.set(heading);
            SendMessageW(control, WM_SETFONT, WPARAM(heading.0 as usize), LPARAM(1));
        }
    }
}

pub fn is_dark(hwnd: HWND) -> bool {
    state_ptr(hwnd).is_some_and(|state| unsafe { (*state).appearance.get().dark() })
}

/// Content lists and the settings sidebar share the surrounding window's canvas.
pub(super) fn list_background(hwnd: HWND) -> COLORREF {
    if let Some(state) = state_ptr(hwnd) {
        let appearance = unsafe { (*state).appearance.get() };
        if !appearance.high_contrast {
            return appearance.palette().background;
        }
    }
    COLORREF(unsafe { GetSysColor(COLOR_WINDOW) })
}

/// The saved preference, which survives a temporary high-contrast override.
/// Query on the window's owning thread before sending it to another UI thread.
pub fn requested(hwnd: HWND) -> bool {
    state_ptr(hwnd).is_some_and(|state| unsafe { (*state).appearance.get().requested })
}

fn high_contrast() -> bool {
    let mut value = HIGHCONTRASTW {
        cbSize: size_of::<HIGHCONTRASTW>() as u32,
        ..Default::default()
    };
    unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            value.cbSize,
            Some(&mut value as *mut _ as *mut _),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
        .is_ok()
            && value.dwFlags.contains(HCF_HIGHCONTRASTON)
    }
}

/// Newly created dialogs and lazy property pages inherit their owner's preference.
/// Preserve the preference even while Windows high-contrast mode overrides it.
pub fn inherit(hwnd: HWND, parent: HWND) {
    let mode = state_ptr(parent)
        .map(|ptr| unsafe { (*ptr).appearance.get().mode })
        .unwrap_or_default();
    apply_mode(hwnd, mode);
}

/// A prompt on its own thread receives the resolved app preference.
pub fn apply(hwnd: HWND, requested: bool) {
    apply_mode(hwnd, if requested { ThemeMode::Dark } else { ThemeMode::Light });
}

pub fn apply_mode(hwnd: HWND, mode: ThemeMode) {
    if hwnd.0 == 0 { return; }
    let appearance = Appearance::resolve(mode, system_dark, high_contrast());
    install_appearance(hwnd, appearance);
}

fn install_appearance(hwnd: HWND, appearance: Appearance) {
    let main = class(hwnd) == "AskWallMainWindow";
    let previous = state_ptr(hwnd).map(|s| unsafe { (*s).appearance.get() });
    if main && previous != Some(appearance) {
        set_native_menu_mode(appearance);
    }
    style_tree(hwnd, appearance);
    unsafe {
        let top_level = GetWindowLongPtrW(hwnd, GWL_STYLE) as u32 & WS_CHILD.0 == 0;
        if top_level && previous != Some(appearance) {
            // Let DWM own the caption. Applying Explorer's control theme to the
            // frame can leave a stale, partly black non-client area on Win10.
            let dark = i32::from(appearance.dark());
            let updated = DwmSetWindowAttribute(
                hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark as *const _ as *const _,
                size_of::<i32>() as u32,
            );
            if main && GetMenu(hwnd).0 != 0 {
                let _ = DrawMenuBar(hwnd);
            }
            if updated.is_ok() && IsWindowVisible(hwnd).as_bool() && !IsIconic(hwnd).as_bool() {
                // Windows 10 can keep old caption colours after RDW_FRAME.
                // Invalidate the cached active appearance without painting (-1),
                // then draw the actual state once. Never move or activate the window.
                let active = GetForegroundWindow() == hwnd;
                DefWindowProcW(hwnd, WM_NCACTIVATE, WPARAM(usize::from(!active)), LPARAM(-1));
                DefWindowProcW(hwnd, WM_NCACTIVATE, WPARAM(usize::from(active)), LPARAM(0));
            }
        }
        let mut flags = RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN;
        if IsWindowVisible(hwnd).as_bool() { flags |= RDW_UPDATENOW; }
        let _ = RedrawWindow(hwnd, None, None, flags);
    }
}

#[cfg(test)]
fn apply_tree(hwnd: HWND, requested: bool, dark: bool) {
    let mode = if requested { ThemeMode::Dark } else { ThemeMode::Light };
    style_tree(hwnd, Appearance { mode, requested, high_contrast: requested && !dark });
}

fn style_tree(hwnd: HWND, appearance: Appearance) {
    apply_one(hwnd, appearance);
    let mut child = unsafe { GetWindow(hwnd, GW_CHILD) };
    while child.0 != 0 {
        style_tree(child, appearance);
        child = unsafe { GetWindow(child, GW_HWNDNEXT) };
    }
}

fn apply_one(hwnd: HWND, appearance: Appearance) {
    let dark = appearance.dark();
    let control_kind = kind(hwnd);
    if let Some(state) = state_ptr(hwnd) {
        unsafe {
            let state = &*state;
            state.appearance.set(appearance);
            if appearance.high_contrast {
                state.hot_item.set(-1);
            }
        }
    } else {
        let state = Box::new(State {
            appearance: Cell::new(appearance),
            kind: control_kind,
            heading: Cell::new(HFONT::default()),
            hot_item: Cell::new(-1),
            buffered: matches!(control_kind, Kind::Tab | Kind::Header)
                && unsafe { BufferedPaintInit().is_ok() },
        });
        let raw = Box::into_raw(state);
        if !unsafe { SetWindowSubclass(hwnd, Some(subclass), SUBCLASS_ID, raw as usize) }.as_bool()
        {
            unsafe {
                drop(Box::from_raw(raw));
            }
            return;
        }
    }
    unsafe {
        let theme = control_theme(appearance);
        if control_kind != Kind::Window {
            let _ = SetWindowTheme(hwnd, theme, PCWSTR::null());
        }
        if control_kind == Kind::List {
            let bg = list_background(hwnd).0;
            let text = if dark {
                TEXT.0
            } else {
                GetSysColor(COLOR_WINDOWTEXT)
            };
            for (msg, color) in [
                (LVM_SETBKCOLOR, bg),
                (LVM_SETTEXTBKCOLOR, bg),
                (LVM_SETTEXTCOLOR, text),
            ] {
                SendMessageW(hwnd, msg, WPARAM(0), LPARAM(color as isize));
            }
            let mut metrics = LVGROUPMETRICS {
                cbSize: size_of::<LVGROUPMETRICS>() as u32,
                mask: LVGMF_TEXTCOLOR,
                crHeader: COLORREF(text),
                crFooter: COLORREF(text),
                ..Default::default()
            };
            SendMessageW(
                hwnd,
                LVM_SETGROUPMETRICS,
                WPARAM(0),
                LPARAM(&mut metrics as *mut _ as isize),
            );
        } else if control_kind == Kind::Combo {
            let mut info = COMBOBOXINFO {
                cbSize: size_of::<COMBOBOXINFO>() as u32,
                ..Default::default()
            };
            if GetComboBoxInfo(hwnd, &mut info).is_ok() && info.hwndList.0 != 0 {
                let _ = SetWindowTheme(info.hwndList, theme, PCWSTR::null());
            }
        }
        let query = match control_kind {
            Kind::List => LVM_GETTOOLTIPS,
            Kind::Toolbar => TB_GETTOOLTIPS,
            Kind::Tab => TCM_GETTOOLTIPS,
            _ => return,
        };
        let tip = HWND(SendMessageW(hwnd, query, WPARAM(0), LPARAM(0)).0);
        if tip.0 != 0 {
            let _ = SetWindowTheme(tip, theme, PCWSTR::null());
        }
    }
}

fn control_theme(appearance: Appearance) -> PCWSTR {
    if appearance.dark() { w!("DarkMode_Explorer") } else { PCWSTR::null() }
}

type PreferredAppMode = unsafe extern "system" fn(i32) -> i32;
type FlushMenuThemes = unsafe extern "system" fn();

fn set_native_menu_mode(appearance: Appearance) {
    // Same optional uxtheme exports as routine/rapp.c:4886-4922. Ordinal 135
    // changed signature in Windows 10 1903: never call it on older systems.
    // The system DLL remains loaded for the lifetime of the cached functions.
    static FUNCTIONS: OnceLock<Option<(PreferredAppMode, FlushMenuThemes)>> = OnceLock::new();
    let functions = FUNCTIONS.get_or_init(|| unsafe {
        let ntdll = GetModuleHandleW(w!("ntdll.dll")).ok()?;
        let rtl = GetProcAddress(ntdll, s!("RtlGetVersion"))?;
        let rtl: unsafe extern "system" fn(*mut OSVERSIONINFOW) -> i32 = std::mem::transmute(rtl);
        let mut version = OSVERSIONINFOW {
            dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
            ..Default::default()
        };
        if rtl(&mut version) != 0 || version.dwBuildNumber < 18362 {
            return None;
        }
        let module =
            LoadLibraryExW(w!("uxtheme.dll"), HANDLE(0), LOAD_LIBRARY_SEARCH_SYSTEM32).ok()?;
        let mode = GetProcAddress(module, PCSTR(135usize as *const u8))?;
        let flush = GetProcAddress(module, PCSTR(136usize as *const u8))?;
        Some((
            std::mem::transmute::<unsafe extern "system" fn() -> isize, PreferredAppMode>(mode),
            std::mem::transmute::<unsafe extern "system" fn() -> isize, FlushMenuThemes>(flush),
        ))
    });
    if let Some((mode, flush)) = functions {
        unsafe {
            mode(appearance.menu_mode());
            flush();
        }
    }
}

// Paint only the requested bar or item, using the DC and hot state supplied
// by Windows. Fall back to native drawing for unfamiliar or non-text items.
unsafe fn paint_menu_bar(hwnd: HWND, msg: u32, lparam: LPARAM, colors: Palette) -> bool {
    let handle = unsafe { GetMenu(hwnd) };
    if handle.0 == 0 || lparam.0 == 0 {
        return false;
    }
    if msg == WM_UAHDRAWMENU {
        let menu = unsafe { &*(lparam.0 as *const UahMenu) };
        let mut info = MENUBARINFO {
            cbSize: size_of::<MENUBARINFO>() as u32,
            ..Default::default()
        };
        let mut window = RECT::default();
        if menu.menu != handle
            || unsafe { GetMenuBarInfo(hwnd, OBJID_MENU, 0, &mut info) }.is_err()
            || unsafe { GetWindowRect(hwnd, &mut window) }.is_err()
        {
            return false;
        }
        unsafe {
            let _ = OffsetRect(&mut info.rcBar, -window.left, -window.top);
            let previous = SetDCBrushColor(menu.dc, colors.background);
            FillRect(menu.dc, &info.rcBar, HBRUSH(GetStockObject(DC_BRUSH).0));
            SetDCBrushColor(menu.dc, previous);
        }
        return true;
    }
    let item = unsafe { &*(lparam.0 as *const UahDrawMenuItem) };
    if item.menu.menu != handle || item.position < 0 {
        return false;
    }
    let mut label = [0u16; 256];
    let len = unsafe { GetMenuStringW(handle, item.position as u32, Some(&mut label), MF_BYPOSITION) };
    if len <= 0 || len as usize >= label.len() - 1 {
        return false;
    }
    let state = item.draw.itemState.0;
    let disabled = state & (ODS_GRAYED.0 | ODS_DISABLED.0) != 0;
    let background = if !disabled && state & ODS_SELECTED.0 != 0 {
        colors.pressed
    } else if !disabled && state & ODS_HOTLIGHT.0 != 0 {
        colors.hover
    } else {
        colors.background
    };
    let mut flags = DT_CENTER | DT_SINGLELINE | DT_VCENTER;
    if state & ODS_NOACCEL.0 != 0 {
        flags |= DT_HIDEPREFIX;
    }
    let dc = item.menu.dc;
    let saved = unsafe { SaveDC(dc) };
    if saved == 0 { return false; }
    let mut rect = item.draw.rcItem;
    fill(dc, &rect, background);
    draw_text(dc, &mut label[..len as usize], &mut rect, flags,
              if disabled { colors.muted } else { colors.text });
    unsafe { let _ = RestoreDC(dc, saved); }
    true
}

/// Preserve the semantic hue of configured row highlighting, with enough
/// contrast for the dark foreground. Original settings are never rewritten.
pub fn dark_highlight(color: COLORREF) -> COLORREF {
    let channel = |shift: u32| (((color.0 >> shift) & 255) * 3 / 10 + 24).min(100);
    COLORREF(channel(0) | (channel(8) << 8) | (channel(16) << 16))
}

/// Resolve both colors together. Native high contrast owns the whole row.
pub(super) fn row_colors(hwnd: HWND, configured: COLORREF) -> Option<(COLORREF, COLORREF)> {
    let state = state_ptr(hwnd)?;
    highlight_colors(unsafe { (*state).appearance.get() }, configured)
}

pub(super) fn connection_row_colors(hwnd: HWND, configured: u32) -> Option<(COLORREF, COLORREF)> {
    let state = state_ptr(hwnd)?;
    connection_colors(unsafe { (*state).appearance.get() }, configured)
}

fn connection_colors(appearance: Appearance, configured: u32) -> Option<(COLORREF, COLORREF)> {
    use super::settings::rgb;
    if appearance.high_contrast {
        return None;
    }
    // The legacy default belongs to the Apps tab. Keep explicit overrides
    // and the stored setting intact while tinting the Connections tab blue.
    if configured == rgb(237, 224, 214) {
        return Some(if appearance.dark() {
            (TEXT, COLORREF(rgb(24, 60, 97)))
        } else {
            (LIGHT.text, LIGHT.hover)
        });
    }
    highlight_colors(appearance, COLORREF(configured))
}

fn highlight_colors(appearance: Appearance, configured: COLORREF) -> Option<(COLORREF, COLORREF)> {
    if appearance.high_contrast {
        return None;
    }
    let background = COLORREF(configured.0 & 0x00ff_ffff);
    if appearance.dark() {
        return Some((TEXT, dark_highlight(background)));
    }
    // For arbitrary light-mode custom fills, choose the higher contrast
    // of black and white using relative sRGB luminance.
    let linear = |shift: u32| {
        let v = f64::from((background.0 >> shift) & 255) / 255.0;
        if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    let y = 0.2126 * linear(0) + 0.7152 * linear(8) + 0.0722 * linear(16);
    Some((COLORREF(if y > 0.179 { 0 } else { 0xffffff }), background))
}

unsafe extern "system" fn subclass(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id: usize,
    data: usize,
) -> LRESULT {
    if msg == WM_NCDESTROY {
        unsafe {
            let _ = RemoveWindowSubclass(hwnd, Some(subclass), SUBCLASS_ID);
            let result = DefSubclassProc(hwnd, msg, wparam, lparam);
            drop(Box::from_raw(data as *mut State));
            return result;
        }
    }
    let state = unsafe { &*(data as *const State) };
    let appearance = state.appearance.get();
    if matches!(msg, WM_SETTINGCHANGE | WM_THEMECHANGED | WM_SYSCOLORCHANGE)
        && state.kind == Kind::Window
        && unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } as u32 & WS_CHILD.0 == 0
    {
        // SetWindowTheme itself emits WM_THEMECHANGED. Compare the resolved
        // state first, so re-entrant messages and unrelated updates do no work.
        let current = Appearance::resolve(appearance.mode, system_dark, high_contrast());
        if current != appearance {
            install_appearance(hwnd, current);
            if class(hwnd) == "AskWallMainWindow" {
                super::connect_dialog::set_dark_mode(current.requested);
            }
        }
        return unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
    }
    // A status bar with SBARS_TOOLTIPS has no tooltip-handle query. Use
    // the real notification from its own tooltip, including when restoring
    // the system theme after leaving an explicit dark appearance.
    if state.kind == Kind::Status && msg == WM_NOTIFY && lparam.0 != 0 {
        let header = unsafe { &*(lparam.0 as *const NMHDR) };
        if header.code == TTN_SHOW
            && unsafe { GetWindowThreadProcessId(header.hwndFrom, None) == GetWindowThreadProcessId(hwnd, None) }
            && class(header.hwndFrom).eq_ignore_ascii_case("tooltips_class32")
        {
            unsafe {
                let _ = SetWindowTheme(header.hwndFrom, control_theme(appearance), PCWSTR::null());
            }
        }
    }
    if appearance.high_contrast {
        return unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
    }
    let colors = appearance.palette();
    match msg {
        WM_UAHDRAWMENU | WM_UAHDRAWMENUITEM if state.kind == Kind::Window => {
            if unsafe { paint_menu_bar(hwnd, msg, lparam, colors) } {
                return LRESULT(1);
            }
        }
        WM_CTLCOLORBTN | WM_CTLCOLORDLG | WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT
        | WM_CTLCOLORLISTBOX => {
            let dc = HDC(wparam.0 as isize);
            // An embedded ListBox owns the empty space below its items.
            // ComboLBox popups retain the same surface as the input field.
            let edit = msg == WM_CTLCOLOREDIT || (msg == WM_CTLCOLORLISTBOX
                && !class(HWND(lparam.0)).eq_ignore_ascii_case("ListBox"));
            let enabled = lparam.0 == 0 || unsafe { IsWindowEnabled(HWND(lparam.0)) }.as_bool();
            unsafe {
                let bg = if edit { colors.surface } else { colors.background };
                SetTextColor(dc, if enabled { colors.text } else { colors.muted });
                SetBkColor(dc, bg);
                SetBkMode(dc, TRANSPARENT);
                SetDCBrushColor(dc, bg);
                return LRESULT(GetStockObject(DC_BRUSH).0);
            }
        }
        // The painters already cover the background. A separate erase would
        // expose a blank frame before the labels have been drawn.
        WM_ERASEBKGND if matches!(state.kind, Kind::Tab | Kind::Header | Kind::GroupBox) => {
            return LRESULT(1);
        }
        WM_ERASEBKGND
            if matches!(
                state.kind,
                Kind::Window
                    | Kind::Status
                    | Kind::Toolbar
                    | Kind::Combo
            ) =>
        {
            let mut rect = RECT::default();
            unsafe {
                let _ = GetClientRect(hwnd, &mut rect);
                fill(HDC(wparam.0 as isize), &rect, colors.background);
            }
            return LRESULT(1);
        }
        WM_PAINT | WM_PRINTCLIENT
            if matches!(
                state.kind,
                Kind::Tab | Kind::Header | Kind::Status | Kind::Combo | Kind::GroupBox
            ) =>
        {
            let mut paint = PAINTSTRUCT::default();
            let dc = if msg == WM_PAINT {
                unsafe { BeginPaint(hwnd, &mut paint) }
            } else {
                HDC(wparam.0 as isize)
            };
            if !dc.is_invalid() {
                if msg == WM_PAINT && state.buffered {
                    paint_buffered_update(hwnd, dc, state, &paint.rcPaint);
                } else {
                    paint_control(hwnd, dc, state);
                }
                if msg == WM_PAINT {
                    unsafe {
                        let _ = EndPaint(hwnd, &paint);
                    }
                }
            }
            return LRESULT(0);
        }
        WM_MOUSEMOVE if state.kind == Kind::Tab => {
            let mut hit = TCHITTESTINFO {
                pt: POINT { x: lparam.0 as i16 as i32, y: (lparam.0 >> 16) as i16 as i32 },
                ..Default::default()
            };
            let index = unsafe {
                SendMessageW(hwnd, TCM_HITTEST, WPARAM(0), LPARAM(&mut hit as *mut _ as isize))
            }.0;
            update_hot_item(hwnd, state, index);
            // The native hover handler also invalidates an expanded, erased
            // rectangle. Only our painter owns hover; keep native handling
            // during capture and for any tab with a tooltip control.
            if unsafe { GetCapture() } != hwnd
                && unsafe { SendMessageW(hwnd, TCM_GETTOOLTIPS, WPARAM(0), LPARAM(0)) }.0 == 0
            {
                return LRESULT(0);
            }
        }
        WM_MOUSEMOVE if state.kind == Kind::Header => {
            // The native hit test returns the logical column even after a
            // reorder. Forward the move for dividers, tooltips and dragging.
            let mut hit = HDHITTESTINFO {
                pt: POINT { x: lparam.0 as i16 as i32, y: (lparam.0 >> 16) as i16 as i32 },
                ..Default::default()
            };
            let index = unsafe {
                SendMessageW(hwnd, HDM_HITTEST, WPARAM(0), LPARAM(&mut hit as *mut _ as isize))
            }.0;
            update_hot_item(hwnd, state, index);
        }
        WM_MOUSELEAVE if matches!(state.kind, Kind::Tab | Kind::Header) => {
            update_hot_item(hwnd, state, -1);
        }
        WM_MOUSELEAVE => {
            unsafe {
                let _ = InvalidateRect(hwnd, None, false);
            }
        }
        WM_NOTIFY if lparam.0 != 0 => {
            let header = unsafe { &*(lparam.0 as *const NMHDR) };
            if header.code == NM_CUSTOMDRAW {
                let original = unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
                return unsafe { custom_draw(lparam, original, appearance) };
            }
        }
        _ => {}
    }
    unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
}

unsafe fn custom_draw(lparam: LPARAM, original: LRESULT, appearance: Appearance) -> LRESULT {
    let colors = appearance.palette();
    let draw = unsafe { &mut *(lparam.0 as *mut NMCUSTOMDRAW) };
    let control_kind = state_ptr(draw.hdr.hwndFrom)
        .map(|state| unsafe { (*state).kind })
        .unwrap_or_else(|| kind(draw.hdr.hwndFrom));
    match control_kind {
        Kind::List if appearance.dark() => {
            let draw = unsafe { &mut *(lparam.0 as *mut NMLVCUSTOMDRAW) };
            // ComCtl32 v6 ignores LVGROUPMETRICS.crHeader and clrText for
            // themed groups. Their draw stages are PRE/POSTPAINT, not the
            // ITEMPREPAINT used for ordinary rows. Keep native group drawing
            // and accessibility, then recolor its label, divider and glyph.
            if draw.dwItemType == LVCDI_GROUP {
                if draw.nmcd.dwDrawStage == CDDS_PREPAINT {
                    return LRESULT(original.0 | CDRF_NOTIFYPOSTPAINT as isize);
                }
                if draw.nmcd.dwDrawStage == CDDS_POSTPAINT {
                    paint_group_heading(draw);
                }
                return original;
            }
            if draw.nmcd.dwDrawStage == CDDS_PREPAINT {
                return LRESULT(original.0 | CDRF_NOTIFYITEMDRAW as isize);
            }
            if draw.nmcd.dwDrawStage == CDDS_ITEMPREPAINT {
                // The parent can supply a complete pair from row_colors.
                // Do not darken that background a second time.
                if draw.nmcd.hdr.idFrom == super::ids::IDC_NETWORK as usize
                    || (original.0 & CDRF_NEWFONT as isize != 0 && draw.clrText == TEXT)
                {
                    return original;
                }
                if draw.clrTextBk != BACKGROUND && draw.clrTextBk.0 != CLR_DEFAULT as u32 {
                    draw.clrTextBk = dark_highlight(draw.clrTextBk);
                }
                draw.clrText = TEXT;
                return LRESULT(original.0 | CDRF_NEWFONT as isize);
            }
        }
        Kind::Toolbar => {
            let draw = unsafe { &mut *(lparam.0 as *mut NMTBCUSTOMDRAW) };
            if draw.nmcd.dwDrawStage == CDDS_PREPAINT {
                fill(draw.nmcd.hdc, &draw.nmcd.rc, colors.background);
                return LRESULT(CDRF_NOTIFYITEMDRAW as isize);
            }
            if draw.nmcd.dwDrawStage == CDDS_ITEMPREPAINT {
                draw.clrText = colors.text;
                draw.clrTextHighlight = colors.text;
                draw.clrBtnFace = colors.background;
                draw.nStringBkMode = TRANSPARENT.0 as i32;
                draw.nHLStringBkMode = TRANSPARENT.0 as i32;
                let id = draw.nmcd.dwItemSpec as u16;
                if matches!(id, super::ids::IDM_TRAY_START | super::ids::IDM_TRAY_ENABLENOTIFICATIONS_CHK) {
                    paint_switch(draw, id, appearance);
                } else if !draw.nmcd.uItemState.contains(CDIS_DISABLED) {
                    let state = draw.nmcd.uItemState;
                    if state.contains(CDIS_SELECTED) {
                        fill(draw.nmcd.hdc, &draw.nmcd.rc, colors.pressed);
                    } else if state.contains(CDIS_HOT) {
                        fill(draw.nmcd.hdc, &draw.nmcd.rc, colors.hover);
                    }
                }
                return LRESULT((TBCDRF_USECDCOLORS | TBCDRF_NOBACKGROUND
                    | TBCDRF_NOEDGES | TBCDRF_NOOFFSET) as isize);
            }
        }
        Kind::Button if draw.dwDrawStage == CDDS_PREPAINT && paint_button(draw, colors) => {
            return LRESULT(CDRF_SKIPDEFAULT as isize);
        }
        _ => {}
    }
    original
}

/// Paint the persistent state underneath the native icon, text and focus cue.
fn paint_switch(draw: &mut NMTBCUSTOMDRAW, id: u16, appearance: Appearance) {
    use super::settings::rgb;
    let hwnd = draw.nmcd.hdr.hwndFrom;
    let on = super::toolbar::is_checked(hwnd, id);
    let state = draw.nmcd.uItemState;
    let colors = appearance.palette();
    let (face, edge, text) = match (on, appearance.dark()) {
        (true, false) => (rgb(229, 241, 255), rgb(174, 208, 247), rgb(14, 75, 143)),
        (true, true) => (rgb(30, 52, 78), rgb(53, 91, 135), rgb(190, 222, 255)),
        (false, false) => (rgb(239, 240, 243), rgb(206, 210, 218), rgb(66, 73, 85)),
        (false, true) => (rgb(48, 49, 54), rgb(79, 82, 90), rgb(215, 218, 225)),
    };
    let disabled = state.contains(CDIS_DISABLED);
    let pressed = state.contains(CDIS_SELECTED);
    let edge = if !disabled && state.contains(CDIS_HOT) && !pressed {
        COLORREF(text)
    } else {
        COLORREF(edge)
    };
    let inset = scale(hwnd, 2);
    let mut rect = draw.nmcd.rc;
    rect.left += inset;
    rect.right -= inset;
    rect.top += inset;
    rect.bottom -= inset;
    let face = if pressed { colors.pressed } else { COLORREF(face) };
    draw.clrText = if disabled { colors.muted } else if pressed { colors.text } else { COLORREF(text) };
    draw.clrTextHighlight = draw.clrText;
    draw.clrBtnFace = face;
    rounded_face(draw.nmcd.hdc, rect, scale(hwnd, 10), face, edge);
}

fn rounded_face(dc: HDC, rect: RECT, diameter: i32, face: COLORREF, edge: COLORREF) {
    unsafe {
        let saved = SaveDC(dc);
        SelectObject(dc, GetStockObject(DC_PEN));
        SelectObject(dc, GetStockObject(DC_BRUSH));
        SetDCPenColor(dc, edge);
        SetDCBrushColor(dc, face);
        let _ = RoundRect(dc, rect.left, rect.top, rect.right, rect.bottom, diameter, diameter);
        let _ = RestoreDC(dc, saved);
    }
}

fn paint_group_heading(draw: &NMLVCUSTOMDRAW) {
    let hwnd = draw.nmcd.hdr.hwndFrom;
    let group_id = draw.nmcd.dwItemSpec;
    let mut label = [0u16; 1024];
    let mut group = LVGROUP {
        cbSize: size_of::<LVGROUP>() as u32,
        mask: LVGF_HEADER | LVGF_STATE,
        pszHeader: PWSTR(label.as_mut_ptr()),
        cchHeader: label.len() as i32,
        stateMask: LIST_VIEW_GROUP_STATE_FLAGS(LVGS_COLLAPSED.0 | LVGS_COLLAPSIBLE.0),
        ..Default::default()
    };
    let mut rect = RECT {
        top: LVGGR_LABEL as i32,
        ..Default::default()
    };
    unsafe {
        if SendMessageW(
            hwnd,
            LVM_GETGROUPINFO,
            WPARAM(group_id),
            LPARAM(&mut group as *mut _ as isize),
        )
        .0 == -1
            || SendMessageW(
                hwnd,
                LVM_GETGROUPRECT,
                WPARAM(group_id),
                LPARAM(&mut rect as *mut _ as isize),
            )
            .0 == 0
            || rect.right <= rect.left
            || rect.bottom <= rect.top
        {
            return;
        }
        let len = label.iter().position(|&ch| ch == 0).unwrap_or(label.len());
        let label_rect = rect;
        let saved = SaveDC(draw.nmcd.hdc);
        // Bounds come from the native group layout; only rendering changes.
        fill(draw.nmcd.hdc, &rect, BACKGROUND);
        let theme = OpenThemeData(hwnd, w!("ListView"));
        let options = DTTOPTS {
            dwSize: size_of::<DTTOPTS>() as u32,
            dwFlags: DTT_TEXTCOLOR,
            crText: TEXT,
            ..Default::default()
        };
        let flags = DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS;
        let state = if group.state.0 & LVGS_COLLAPSED.0 != 0 {
            LVGH_CLOSE
        } else {
            LVGH_OPEN
        };
        if theme.is_invalid()
            || DrawThemeTextEx(
                theme,
                draw.nmcd.hdc,
                LVP_GROUPHEADER.0,
                state.0,
                &label[..len],
                flags,
                &mut rect,
                Some(&options),
            )
            .is_err()
        {
            let font = SendMessageW(hwnd, WM_GETFONT, WPARAM(0), LPARAM(0));
            if font.0 != 0 {
                SelectObject(draw.nmcd.hdc, HFONT(font.0));
            }
            draw_text(draw.nmcd.hdc, &mut label[..len], &mut rect, flags, TEXT);
        }
        if !theme.is_invalid() {
            let _ = CloseThemeData(theme);
        }
        let chevron = if group.state.0 & LVGS_COLLAPSIBLE.0 != 0 {
            paint_group_chevron(
                hwnd,
                draw.nmcd.hdc,
                draw.rcText,
                group.state.0 & LVGS_COLLAPSED.0 != 0,
            )
        } else {
            None
        };
        paint_group_divider(hwnd, draw.nmcd.hdc, draw.rcText, label_rect, chevron);
        let _ = RestoreDC(draw.nmcd.hdc, saved);
    }
}

fn paint_group_chevron(hwnd: HWND, dc: HDC, header: RECT, collapsed: bool) -> Option<RECT> {
    // The hit-test target is maintained by the native ListView. Find that
    // target instead of assuming a glyph offset that changes with DPI, font,
    // theme, or RTL layout. Only the edge containing the target is searched;
    // binary searches then find its exact rectangle with a few local messages.
    let hit = |x: i32, y: i32| {
        let mut info = LVHITTESTINFO {
            pt: POINT { x, y },
            ..Default::default()
        };
        unsafe {
            SendMessageW(
                hwnd,
                LVM_HITTEST,
                WPARAM(usize::MAX),
                LPARAM(&mut info as *mut _ as isize),
            );
        }
        info.flags.0 & LVHT_EX_GROUP_COLLAPSE.0 != 0
    };
    let y = (header.top + header.bottom) / 2;
    let rtl = unsafe { GetWindowLongPtrW(hwnd, GWL_EXSTYLE) } as u32 & WS_EX_LAYOUTRTL.0 != 0;
    let search_width = scale(hwnd, 64).min(header.right - header.left).max(0);
    let x = (0..search_width)
        .step_by(scale(hwnd, 2).max(1) as usize)
        .map(|offset| {
            if rtl {
                header.left + offset
            } else {
                header.right - 1 - offset
            }
        })
        .find(|&x| hit(x, y));
    let x = x?;
    let first_true = |mut low: i32, mut high: i32, horizontal: bool| {
        while low < high {
            let middle = low + (high - low) / 2;
            if if horizontal {
                hit(middle, y)
            } else {
                hit(x, middle)
            } {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        low
    };
    let last_true = |mut low: i32, mut high: i32, horizontal: bool| {
        while low < high {
            let middle = low + (high - low + 1) / 2;
            if if horizontal {
                hit(middle, y)
            } else {
                hit(x, middle)
            } {
                low = middle;
            } else {
                high = middle - 1;
            }
        }
        low
    };
    let rect = RECT {
        left: first_true(header.left, x, true),
        right: last_true(x, header.right - 1, true) + 1,
        top: first_true(header.top, y, false),
        bottom: last_true(y, header.bottom - 1, false) + 1,
    };
    let center_x = (rect.left + rect.right) / 2;
    let center_y = (rect.top + rect.bottom) / 2;
    let half_width = scale(hwnd, 4).min((rect.right - rect.left) / 2);
    let half_height = scale(hwnd, 2).min((rect.bottom - rect.top) / 2);
    if half_width <= 0 || half_height <= 0 {
        return Some(rect);
    }
    fill(dc, &rect, BACKGROUND);
    let direction = if collapsed { 1 } else { -1 };
    unsafe {
        let pen = CreatePen(PS_SOLID, scale(hwnd, 2), TEXT);
        let previous = SelectObject(dc, pen);
        let _ = MoveToEx(
            dc,
            center_x - half_width,
            center_y - direction * half_height,
            None,
        );
        let _ = LineTo(dc, center_x, center_y + direction * half_height);
        let _ = LineTo(
            dc,
            center_x + half_width,
            center_y - direction * half_height,
        );
        SelectObject(dc, previous);
        let _ = DeleteObject(pen);
    }
    Some(rect)
}

fn paint_group_divider(hwnd: HWND, dc: HDC, header: RECT, label: RECT, chevron: Option<RECT>) {
    // The space between the native label and collapse target contains the
    // themed blue separator. Clear that strip and draw a neutral divider,
    // keeping both native content rectangles and all hit targets intact.
    let rtl = unsafe { GetWindowLongPtrW(hwnd, GWL_EXSTYLE) } as u32 & WS_EX_LAYOUTRTL.0 != 0;
    let mut strip = if rtl {
        RECT {
            left: chevron.map_or(header.left, |rect| rect.right),
            right: label.left,
            ..header
        }
    } else {
        RECT {
            left: label.right,
            right: chevron.map_or(header.right, |rect| rect.left),
            ..header
        }
    };
    if strip.right <= strip.left {
        return;
    }
    fill(dc, &strip, BACKGROUND);
    let gap = scale(hwnd, 5);
    strip.left += gap;
    strip.right -= gap;
    if strip.right <= strip.left {
        return;
    }
    strip.top = (header.top + header.bottom) / 2;
    strip.bottom = strip.top + scale(hwnd, 1).max(1);
    fill(dc, &strip, BORDER);
}

fn text(hwnd: HWND) -> Vec<u16> {
    let len = unsafe { GetWindowTextLengthW(hwnd) }.max(0) as usize;
    let mut value = vec![0; len + 1];
    let len = unsafe { GetWindowTextW(hwnd, &mut value) }.max(0) as usize;
    value.truncate(len);
    value
}

fn fill(dc: HDC, rect: &RECT, color: COLORREF) {
    unsafe {
        SetDCBrushColor(dc, color);
        FillRect(dc, rect, HBRUSH(GetStockObject(DC_BRUSH).0));
    }
}

fn frame(dc: HDC, rect: &RECT, color: COLORREF) {
    unsafe {
        SetDCBrushColor(dc, color);
        FrameRect(dc, rect, HBRUSH(GetStockObject(DC_BRUSH).0));
    }
}

fn draw_text(dc: HDC, text: &mut [u16], rect: &mut RECT, flags: DRAW_TEXT_FORMAT, color: COLORREF) {
    unsafe {
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, color);
        DrawTextW(dc, text, rect, flags);
    }
}

fn scale(hwnd: HWND, value: i32) -> i32 {
    value * unsafe { GetDpiForWindow(hwnd) }.max(96) as i32 / 96
}

/// The common control's empty markup uses the same gray on both surfaces.
/// Draw the localized text in the viewport, independent of column scrolling.
pub(super) fn paint_empty_message(hwnd: HWND, dc: HDC, message: &str) {
    let mut area = RECT::default();
    if unsafe { GetClientRect(hwnd, &mut area) }.is_err() {
        return;
    }
    let inset = scale(hwnd, 20);
    area.left += inset;
    area.right -= inset;
    area.top += scale(hwnd, 28);
    if area.right <= area.left || area.bottom <= area.top {
        return;
    }
    let color = state_ptr(hwnd)
        .map(|state| unsafe { (*state).appearance.get() })
        .filter(|appearance| !appearance.high_contrast)
        .map(|appearance| appearance.palette().muted)
        .unwrap_or_else(|| COLORREF(unsafe { GetSysColor(COLOR_WINDOWTEXT) }));
    let flags = DT_WORDBREAK | DT_CENTER | DT_NOPREFIX;
    let mut text: Vec<_> = message.encode_utf16().collect();
    let mut measured = area;
    unsafe {
        let saved = SaveDC(dc);
        let font = SendMessageW(hwnd, WM_GETFONT, WPARAM(0), LPARAM(0));
        if font.0 != 0 {
            SelectObject(dc, HFONT(font.0));
        }
        let height = DrawTextW(dc, &mut text, &mut measured, flags | DT_CALCRECT);
        area.top += ((area.bottom - area.top - height) / 2).max(0);
        draw_text(dc, &mut text, &mut area, flags, color);
        let _ = RestoreDC(dc, saved);
    }
}

// A group box is a sibling of the fields it surrounds. WS_CLIPCHILDREN
// prevents the dialog from painting under it, so cover its own background
// but leave each visible field (including its nonclient border) untouched.
fn exclude_group_fields(hwnd: HWND, dc: HDC, client: RECT) {
    unsafe {
        let mut sibling = GetWindow(GetParent(hwnd), GW_CHILD);
        while sibling.0 != 0 {
            let mut rect = RECT::default();
            if sibling != hwnd
                && GetWindowLongPtrW(sibling, GWL_STYLE) as u32 & WS_VISIBLE.0 != 0
                && GetWindowRect(sibling, &mut rect).is_ok()
            {
                let mut edges = [
                    POINT { x: rect.left, y: rect.top },
                    POINT { x: rect.right, y: rect.bottom },
                ];
                MapWindowPoints(HWND::default(), hwnd, &mut edges);
                let [a, b] = edges;
                if a.x >= 0 && a.y >= 0 && b.x <= client.right && b.y <= client.bottom {
                    ExcludeClipRect(dc, a.x, a.y, b.x, b.y);
                }
            }
            sibling = GetWindow(sibling, GW_HWNDNEXT);
        }
    }
}

fn paint_control(hwnd: HWND, dc: HDC, state: &State) {
    let colors = state.appearance.get().palette();
    let saved = unsafe { SaveDC(dc) };
    if saved == 0 { return; }
    let font = unsafe { SendMessageW(hwnd, WM_GETFONT, WPARAM(0), LPARAM(0)) };
    if font.0 != 0 {
        unsafe {
            SelectObject(dc, HFONT(font.0));
        }
    }
    let mut client = RECT::default();
    unsafe {
        let _ = GetClientRect(hwnd, &mut client);
    }
    if state.kind == Kind::GroupBox {
        exclude_group_fields(hwnd, dc, client);
    }
    fill(dc, &client, colors.background);
    match state.kind {
        Kind::Tab => paint_tabs(hwnd, dc, state),
        Kind::Header => paint_headers(hwnd, dc, state),
        Kind::Status => paint_status(hwnd, dc, colors),
        Kind::Combo => paint_combo(hwnd, dc, client, colors),
        Kind::GroupBox => {
            client.top += scale(hwnd, 7);
            frame(dc, &client, colors.border);
            let mut label = text(hwnd);
            let mut rect = client;
            rect.left += scale(hwnd, 10);
            rect.top = 0;
            unsafe {
                DrawTextW(dc, &mut label, &mut rect, DT_CALCRECT | DT_SINGLELINE);
            }
            fill(dc, &rect, colors.background);
            let ink = if unsafe { IsWindowEnabled(hwnd) }.as_bool() { colors.text } else { colors.muted };
            draw_text(dc, &mut label, &mut rect, DT_SINGLELINE, ink);
        }
        _ => {}
    }
    unsafe {
        let _ = RestoreDC(dc, saved);
    }
}

fn item_rect(hwnd: HWND, message: u32, index: isize) -> Option<RECT> {
    let mut rect = RECT::default();
    let ok = unsafe {
        SendMessageW(hwnd, message, WPARAM(index as usize), LPARAM(&mut rect as *mut _ as isize))
    };
    (ok.0 != 0).then_some(rect)
}

fn update_hot_item(hwnd: HWND, state: &State, index: isize) {
    let old = state.hot_item.replace(index);
    if index == old {
        return;
    }
    if old < 0 && index >= 0 {
        let mut tracking = TRACKMOUSEEVENT {
            cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
            dwFlags: TME_LEAVE,
            hwndTrack: hwnd,
            ..Default::default()
        };
        unsafe { let _ = TrackMouseEvent(&mut tracking); }
    }
    let message = if state.kind == Kind::Header { HDM_GETITEMRECT } else { TCM_GETITEMRECT };
    for item in [old, index] {
        if item >= 0 {
            if let Some(rect) = item_rect(hwnd, message, item) {
                unsafe { let _ = InvalidateRect(hwnd, Some(&rect), false); }
            }
        }
    }
}

/// Buffer only the invalidated bounds. WM_PRINTCLIENT already receives an
/// offscreen DC, whose caller-provided origin and clipping must be preserved.
fn paint_buffered_update(hwnd: HWND, dc: HDC, state: &State, dirty: &RECT) {
    if dirty.left >= dirty.right || dirty.top >= dirty.bottom {
        return;
    }
    let mut memory = HDC::default();
    let buffer = unsafe {
        BeginBufferedPaint(dc, dirty, BPBF_COMPATIBLEBITMAP, None, &mut memory)
    };
    if buffer != 0 {
        paint_control(hwnd, memory, state);
        if unsafe { EndBufferedPaint(buffer, true) }.is_ok() {
            return;
        }
    }
    paint_control(hwnd, dc, state);
}

fn paint_tabs(hwnd: HWND, dc: HDC, state: &State) {
    let colors = state.appearance.get().palette();
    let count = unsafe { SendMessageW(hwnd, TCM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0;
    let selected = unsafe { SendMessageW(hwnd, TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0;
    for index in 0..count {
        let Some(mut rect) = item_rect(hwnd, TCM_GETITEMRECT, index) else { continue };
        if !unsafe { RectVisible(dc, &rect) }.as_bool() {
            continue;
        }
        let mut label = vec![0u16; 512];
        let mut item = TCITEMW {
            mask: TCIF_TEXT,
            pszText: PWSTR(label.as_mut_ptr()),
            cchTextMax: label.len() as i32,
            ..Default::default()
        };
        unsafe {
            SendMessageW(
                hwnd,
                TCM_GETITEMW,
                WPARAM(index as usize),
                LPARAM(&mut item as *mut _ as isize),
            );
        }
        label.truncate(label.iter().position(|&x| x == 0).unwrap_or(label.len()));
        // Selection stays visible independently of pointer feedback.
        if index == state.hot_item.get() {
            fill(dc, &rect, colors.hover);
        }
        if index == selected {
            let stripe = RECT {
                top: rect.bottom - scale(hwnd, 2),
                ..rect
            };
            fill(dc, &stripe, colors.accent);
            if unsafe { GetFocus() } == hwnd {
                let mut focus = rect;
                focus.left += 3;
                focus.right -= 3;
                focus.top += 3;
                focus.bottom -= 3;
                unsafe {
                    let _ = DrawFocusRect(dc, &focus);
                }
            }
        }
        draw_text(
            dc,
            &mut label,
            &mut rect,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_HIDEPREFIX,
            if index == selected && !state.appearance.get().dark() { colors.accent } else { colors.text },
        );
    }
}

fn paint_headers(hwnd: HWND, dc: HDC, state: &State) {
    let colors = state.appearance.get().palette();
    let count = unsafe { SendMessageW(hwnd, HDM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0;
    for index in 0..count {
        let Some(mut rect) = item_rect(hwnd, HDM_GETITEMRECT, index) else { continue };
        if !unsafe { RectVisible(dc, &rect) }.as_bool() {
            continue;
        }
        let mut label = [0u16; 512];
        let mut item = HDITEMW {
            mask: HDI_TEXT | HDI_FORMAT,
            pszText: PWSTR(label.as_mut_ptr()),
            cchTextMax: label.len() as i32,
            ..Default::default()
        };
        unsafe {
            SendMessageW(
                hwnd,
                HDM_GETITEMW,
                WPARAM(index as usize),
                LPARAM(&mut item as *mut _ as isize),
            );
        }
        let len = label.iter().position(|&x| x == 0).unwrap_or(label.len());
        if index == state.hot_item.get() {
            fill(dc, &rect, colors.hover);
        }
        let line = RECT {
            left: rect.right - 1,
            ..rect
        };
        fill(dc, &line, colors.surface);
        rect.left += scale(hwnd, 7);
        rect.right -= scale(hwnd, 7);
        if item.fmt.0 & (HDF_SORTUP.0 | HDF_SORTDOWN.0) != 0 {
            let mut arrow = RECT {
                left: rect.right - scale(hwnd, 12),
                ..rect
            };
            let mut glyph = if item.fmt.0 & HDF_SORTUP.0 != 0 {
                "▲"
            } else {
                "▼"
            }
            .encode_utf16()
            .collect::<Vec<_>>();
            draw_text(
                dc,
                &mut glyph,
                &mut arrow,
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
                colors.muted,
            );
            rect.right = arrow.left;
        }
        let align = if item.fmt.0 & HDF_RIGHT.0 != 0 {
            DT_RIGHT
        } else if item.fmt.0 & HDF_CENTER.0 != 0 {
            DT_CENTER
        } else {
            DT_LEFT
        };
        draw_text(
            dc,
            &mut label[..len],
            &mut rect,
            align | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
            colors.text,
        );
    }
}

fn paint_status(hwnd: HWND, dc: HDC, colors: Palette) {
    let count = unsafe { SendMessageW(hwnd, SB_GETPARTS, WPARAM(0), LPARAM(0)) }.0;
    for index in 0..count {
        let mut rect = RECT::default();
        unsafe {
            SendMessageW(
                hwnd,
                SB_GETRECT,
                WPARAM(index as usize),
                LPARAM(&mut rect as *mut _ as isize),
            );
        }
        let len =
            unsafe { SendMessageW(hwnd, SB_GETTEXTLENGTHW, WPARAM(index as usize), LPARAM(0)) }.0
                as usize
                & 0xffff;
        let mut label = vec![0u16; len + 1];
        unsafe {
            SendMessageW(
                hwnd,
                SB_GETTEXTW,
                WPARAM(index as usize),
                LPARAM(label.as_mut_ptr() as isize),
            );
        }
        label.truncate(len);
        let line = RECT {
            left: rect.right - 1,
            ..rect
        };
        fill(dc, &line, colors.surface);
        rect.left += scale(hwnd, 5);
        rect.right -= scale(hwnd, 5);
        draw_text(
            dc,
            &mut label,
            &mut rect,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
            colors.text,
        );
    }
}

fn paint_combo(hwnd: HWND, dc: HDC, client: RECT, colors: Palette) {
    let enabled = unsafe { IsWindowEnabled(hwnd) }.as_bool();
    let color = if enabled { colors.text } else { colors.muted };
    fill(dc, &client, colors.surface);
    frame(
        dc,
        &client,
        if unsafe { GetFocus() } == hwnd {
            colors.accent
        } else {
            colors.border
        },
    );
    let button_width = scale(hwnd, 24);
    let mut arrow = RECT {
        left: client.right - button_width,
        ..client
    };
    draw_text(
        dc,
        &mut [0x25bc],
        &mut arrow,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        color,
    );
    let index = unsafe { SendMessageW(hwnd, CB_GETCURSEL, WPARAM(0), LPARAM(0)) }.0;
    if index < 0 {
        return;
    }
    let len = unsafe { SendMessageW(hwnd, CB_GETLBTEXTLEN, WPARAM(index as usize), LPARAM(0)) }.0;
    if !(0..=32767).contains(&len) {
        return;
    }
    let mut label = vec![0; len as usize + 1];
    unsafe {
        SendMessageW(
            hwnd,
            CB_GETLBTEXT,
            WPARAM(index as usize),
            LPARAM(label.as_mut_ptr() as isize),
        );
    }
    label.truncate(len as usize);
    let mut rect = RECT {
        left: client.left + scale(hwnd, 6),
        right: arrow.left,
        ..client
    };
    draw_text(
        dc,
        &mut label,
        &mut rect,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
        color,
    );
}

fn paint_button(draw: &NMCUSTOMDRAW, colors: Palette) -> bool {
    let hwnd = draw.hdr.hwndFrom;
    let style = unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } as i32;
    let kind = style & BS_TYPEMASK;
    if kind == BS_OWNERDRAW || kind == BS_GROUPBOX {
        return false;
    }
    let check = matches!(
        kind,
        BS_CHECKBOX
            | BS_AUTOCHECKBOX
            | BS_3STATE
            | BS_AUTO3STATE
            | BS_RADIOBUTTON
            | BS_AUTORADIOBUTTON
    );
    let pressed = draw.uItemState.contains(CDIS_SELECTED);
    let hot = draw.uItemState.contains(CDIS_HOT);
    let disabled = draw.uItemState.contains(CDIS_DISABLED);
    let saved = unsafe { SaveDC(draw.hdc) };
    let mut rect = draw.rc;
    let primary = kind == BS_DEFPUSHBUTTON && !disabled;
    fill(draw.hdc, &rect, colors.background);
    if check {
        let side = scale(hwnd, 16);
        let glyph = RECT {
            left: rect.left,
            top: rect.top + (rect.bottom - rect.top - side) / 2,
            right: rect.left + side,
            bottom: rect.top + (rect.bottom - rect.top + side) / 2,
        };
        let checked = unsafe { SendMessageW(hwnd, BM_GETCHECK, WPARAM(0), LPARAM(0)) }.0 as u32;
        let radio = matches!(kind, BS_RADIOBUTTON | BS_AUTORADIOBUTTON);
        let theme = unsafe { OpenThemeData(hwnd, w!("Button")) };
        if !theme.is_invalid() {
            let state = if disabled {
                4
            } else if pressed {
                3
            } else if hot {
                2
            } else {
                1
            } + if checked == BST_INDETERMINATE.0 {
                8
            } else if checked == BST_CHECKED.0 {
                4
            } else {
                0
            };
            unsafe {
                let _ = DrawThemeBackground(
                    theme,
                    draw.hdc,
                    if radio {
                        BP_RADIOBUTTON.0
                    } else {
                        BP_CHECKBOX.0
                    },
                    state,
                    &glyph,
                    None,
                );
                let _ = CloseThemeData(theme);
            }
        }
        rect.left += side + scale(hwnd, 5);
    } else {
        let face = if primary {
            if pressed { COLORREF(0x00914900) } else if hot { COLORREF(0x00ab5600) }
            else { LIGHT.accent }
        } else if disabled { colors.background } else if pressed { colors.pressed }
        else if hot { colors.hover } else { colors.surface };
        let edge = if primary { face } else if hot { colors.accent } else { colors.border };
        rounded_face(draw.hdc, rect, scale(hwnd, 12), face, edge);
    }
    let mut label = text(hwnd);
    draw_text(
        draw.hdc,
        &mut label,
        &mut rect,
        if check {
            DT_LEFT | DT_VCENTER | DT_SINGLELINE
        } else {
            DT_CENTER | DT_VCENTER | DT_SINGLELINE
        },
        if disabled { colors.muted } else if primary { LIGHT.surface } else { colors.text },
    );
    if draw.uItemState.contains(CDIS_FOCUS) {
        rect.left += 3;
        rect.right -= 3;
        rect.top += 3;
        rect.bottom -= 3;
        unsafe {
            let _ = DrawFocusRect(draw.hdc, &rect);
        }
    }
    unsafe {
        let _ = RestoreDC(draw.hdc, saved);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestWindow(HWND);
    impl TestWindow {
        fn new(class: PCWSTR, parent: HWND, style: WINDOW_STYLE) -> Self {
            let hwnd = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    class,
                    w!("Theme test"),
                    style,
                    0,
                    0,
                    420,
                    160,
                    parent,
                    None,
                    None,
                    None,
                )
            };
            assert_ne!(hwnd.0, 0);
            Self(hwnd)
        }
    }
    impl Drop for TestWindow {
        fn drop(&mut self) {
            unsafe {
                let _ = DestroyWindow(self.0);
            }
        }
    }

    fn initialize() {
        unsafe {
            let _ = InitCommonControlsEx(&INITCOMMONCONTROLSEX {
                dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_WIN95_CLASSES,
            });
        }
    }

    #[test]
    fn system_manual_and_high_contrast_preferences() {
        assert!(Appearance::resolve(ThemeMode::System, || true, false).dark());
        assert!(!Appearance::resolve(ThemeMode::System, || false, false).dark());
        assert!(!Appearance::resolve(ThemeMode::Light, || panic!("manual"), false).dark());
        assert!(Appearance::resolve(ThemeMode::Dark, || panic!("manual"), false).dark());
        assert!(!Appearance::resolve(ThemeMode::Dark, || true, true).dark());
    }

    #[test]
    fn popup_menu_honours_explicit_light_and_native_high_contrast() {
        for system_dark in [false, true] {
            let resolve = |mode, high_contrast| {
                Appearance::resolve(mode, || system_dark, high_contrast).menu_mode()
            };
            assert_eq!(resolve(ThemeMode::Light, false), 3);
            assert_eq!(resolve(ThemeMode::Dark, false), 2);
            assert_eq!(resolve(ThemeMode::System, false), if system_dark { 2 } else { 0 });
            for mode in [ThemeMode::Light, ThemeMode::Dark, ThemeMode::System] {
                assert_eq!(resolve(mode, true), 0);
            }
        }
    }

    #[test]
    #[ignore = "Requires Windows desktop composition and standard caption colours"]
    fn native_caption_repaints_during_the_theme_change() {
        use windows::Win32::Storage::Xps::{PRINT_WINDOW_FLAGS, PrintWindow};
        initialize();
        assert!(!high_contrast());
        unsafe {
            let root = TestWindow(CreateWindowExW(
                WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                w!("STATIC"), w!("AskWall"), WS_OVERLAPPEDWINDOW,
                GetSystemMetrics(SM_XVIRTUALSCREEN) - 640, 0, 480, 180,
                None, None, None, None,
            ));
            assert_ne!(root.0.0, 0);
            apply_mode(root.0, ThemeMode::Light);
            let _ = ShowWindow(root.0, SW_SHOWNOACTIVATE);
            let mut before = RECT::default();
            GetWindowRect(root.0, &mut before).unwrap();
            let dc = CreateCompatibleDC(None);
            let bitmap = CreateBitmap(480, 180, 1, 32, None);
            let previous = SelectObject(dc, bitmap);
            let mut samples = Vec::new();
            for mode in [ThemeMode::Dark, ThemeMode::Light].into_iter().cycle().take(24) {
                apply_mode(root.0, mode);
                // Read back only this window, without waiting or pumping messages.
                let captured = PrintWindow(root.0, dc, PRINT_WINDOW_FLAGS(PW_RENDERFULLCONTENT));
                let y = GetSystemMetrics(SM_CYSMCAPTION) / 2 + GetSystemMetrics(SM_CYFRAME);
                samples.push((mode, captured.as_bool(), GetPixel(dc, 240, y).0));
            }
            SelectObject(dc, previous);
            let _ = DeleteObject(bitmap);
            let _ = DeleteDC(dc);
            let mut after = RECT::default();
            GetWindowRect(root.0, &mut after).unwrap();
            assert_eq!(before, after);
            assert_ne!(GetForegroundWindow(), root.0);
            for (mode, captured, rgb) in samples {
                assert!(captured && rgb != u32::MAX);
                let brightness = ((rgb & 255) + 2 * ((rgb >> 8) & 255) + ((rgb >> 16) & 255)) / 4;
                assert_eq!(brightness < 128, mode == ThemeMode::Dark, "{mode:?} caption {rgb:#08x}");
            }
        }
    }

    #[test]
    fn system_change_restyles_window_and_children_in_one_message() {
        initialize();
        let root = TestWindow::new(w!("STATIC"), HWND(0), WS_OVERLAPPEDWINDOW);
        let child = TestWindow::new(w!("BUTTON"), root.0, WS_CHILD);
        let actual = system_dark();
        let stale = Appearance::resolve(ThemeMode::System, || !actual, high_contrast());
        style_tree(root.0, stale);
        unsafe { SendMessageW(root.0, WM_SETTINGCHANGE, WPARAM(0), LPARAM(0)); }
        assert_eq!(requested(root.0), actual);
        assert_eq!(requested(child.0), actual);
        apply(root.0, !actual);
        unsafe { SendMessageW(root.0, WM_SETTINGCHANGE, WPARAM(0), LPARAM(0)); }
        assert_eq!(requested(root.0), !actual);
        assert_eq!(requested(child.0), !actual);
    }

    #[test]
    fn native_theme_toggles_colors_without_recreating_controls_or_losing_state() {
        initialize();
        let root = TestWindow::new(w!("STATIC"), HWND(0), WS_OVERLAPPEDWINDOW);
        let lv = TestWindow::new(WC_LISTVIEWW, root.0, WS_CHILD | WINDOW_STYLE(LVS_REPORT));
        let check = TestWindow::new(
            w!("BUTTON"),
            root.0,
            WS_CHILD | WINDOW_STYLE(BS_AUTOCHECKBOX as u32),
        );
        unsafe {
            SendMessageW(
                check.0,
                BM_SETCHECK,
                WPARAM(BST_CHECKED.0 as usize),
                LPARAM(0),
            );
        }
        // Bypass the user's current accessibility preference only in this
        // isolated control-tree test; public apply always honors it.
        apply_tree(root.0, true, true);
        assert!(is_dark(lv.0));
        assert_eq!(
            unsafe { SendMessageW(lv.0, LVM_GETBKCOLOR, WPARAM(0), LPARAM(0)) }.0,
            BACKGROUND.0 as isize
        );
        assert_eq!(
            unsafe { SendMessageW(lv.0, LVM_GETTEXTCOLOR, WPARAM(0), LPARAM(0)) }.0,
            TEXT.0 as isize
        );
        let state = state_ptr(lv.0).unwrap();
        for _ in 0..3 {
            apply_tree(root.0, false, false);
            assert!(!is_dark(lv.0));
            for msg in [LVM_GETBKCOLOR, LVM_GETTEXTBKCOLOR] {
                assert_eq!(
                    unsafe { SendMessageW(lv.0, msg, WPARAM(0), LPARAM(0)) }.0,
                    LIGHT.background.0 as isize
                );
            }
            apply_tree(root.0, true, true);
            for msg in [LVM_GETBKCOLOR, LVM_GETTEXTBKCOLOR] {
                assert_eq!(
                    unsafe { SendMessageW(lv.0, msg, WPARAM(0), LPARAM(0)) }.0,
                    DARK.background.0 as isize
                );
            }
            assert_eq!(state_ptr(lv.0).unwrap(), state);
            assert_eq!(
                unsafe { SendMessageW(check.0, BM_GETCHECK, WPARAM(0), LPARAM(0)) }.0,
                BST_CHECKED.0 as isize
            );
            assert_eq!(
                unsafe { GetWindowLongPtrW(lv.0, GWL_STYLE) } as u32 & WS_VISIBLE.0,
                0
            );
        }
        // The subclass is removed on teardown (its State owns the brushes).
        let old_hwnd = lv.0;
        drop(lv);
        assert!(state_ptr(old_hwnd).is_none());
    }

    #[test]
    fn search_edit_keeps_one_native_border_and_scaled_margins_across_themes() {
        use super::super::toolbar;
        initialize();
        let root = TestWindow::new(w!("STATIC"), HWND(0), WS_OVERLAPPEDWINDOW);
        let bar = toolbar::create(root.0, 96).unwrap();
        let edit = bar.search;
        unsafe {
            SetWindowTextW(edit, w!("client")).unwrap();
            for dpi in [96, 144, 192] {
                toolbar::layout_header(bar.toolbar, edit, true, 10, 1200, dpi);
                toolbar::dpi_changed(bar.toolbar, edit, dpi, false);
                for (requested, dark) in [(false, false), (true, true), (true, false)] {
                    apply_tree(root.0, requested, dark);
                    let ex_style = GetWindowLongPtrW(edit, GWL_EXSTYLE) as u32;
                    assert_eq!(ex_style & WS_EX_CLIENTEDGE.0, 0);
                    // Single-line EDIT can consume WS_BORDER at creation.
                    // Check the pixels it actually paints, including non-client edges.
                    let mut bounds = RECT::default();
                    GetWindowRect(edit, &mut bounds).unwrap();
                    let width = bounds.right - bounds.left;
                    let height = bounds.bottom - bounds.top;
                    let dc = CreateCompatibleDC(None);
                    let bitmap = CreateBitmap(width, height, 1, 32, None);
                    let previous = SelectObject(dc, bitmap);
                    SendMessageW(edit, WM_PRINT, WPARAM(dc.0 as usize),
                        LPARAM((PRF_CLIENT | PRF_NONCLIENT | PRF_ERASEBKGND) as isize));
                    let samples = [0, 1, 2, 3].map(|y| GetPixel(dc, width / 2, y));
                    SelectObject(dc, previous);
                    let _ = DeleteObject(bitmap);
                    let _ = DeleteDC(dc);
                    assert_ne!(samples[0], samples[1], "{samples:?}");
                    assert_eq!(samples[1..], [samples[3]; 3], "{samples:?}");
                    let margins = SendMessageW(edit, EM_GETMARGINS, WPARAM(0), LPARAM(0)).0 as u32;
                    let pad = 8 * dpi / 96;
                    assert_eq!(margins, pad | (pad << 16));
                    SendMessageW(edit, EM_SETSEL, WPARAM(0), LPARAM(-1));
                    assert_eq!(SendMessageW(edit, EM_GETSEL, WPARAM(0), LPARAM(0)).0, 6 << 16);
                }
            }
        }
    }

    #[test]
    fn settings_sidebar_unselected_rows_and_empty_space_share_the_page_background() {
        use super::super::settings_dialog::{IDC_SETTINGS_NAV, hidden_settings_preview_for};
        let dialog = TestWindow(hidden_settings_preview_for(HWND(0), ThemeMode::Light, 0).0);
        unsafe {
            let nav = GetDlgItem(dialog.0, IDC_SETTINGS_NAV);
            let mut bounds = RECT::default();
            GetClientRect(nav, &mut bounds).unwrap();
            let height = SendMessageW(nav, LB_GETITEMHEIGHT, WPARAM(0), LPARAM(0)).0 as i32;
            assert!(height > 0 && bounds.bottom > 6 * height);
            let dc = CreateCompatibleDC(None);
            let bitmap = CreateBitmap(bounds.right, bounds.bottom, 1, 32, None);
            let previous = SelectObject(dc, bitmap);
            for dark in [false, true, false] {
                apply_tree(dialog.0, dark, dark);
                let background = if dark { DARK.background } else { LIGHT.background };
                fill(dc, &bounds, COLORREF(0x00ff00ff));
                SendMessageW(nav, WM_PRINT, WPARAM(dc.0 as usize), LPARAM((PRF_CLIENT | PRF_ERASEBKGND) as isize));
                let pixel = |y| GetPixel(dc, bounds.right - 4, y);
                assert_ne!(pixel(height / 2), background, "selected row");
                assert_eq!(pixel(height + height / 2), background, "unselected row");
                assert_eq!(pixel(bounds.bottom - 4), background, "below the last row");
            }
            SelectObject(dc, previous);
            let _ = DeleteObject(bitmap);
            let _ = DeleteDC(dc);
        }
    }

    #[test]
    fn native_property_groups_repaint_without_covering_sibling_controls() {
        use windows::Win32::System::LibraryLoader::{
            FindResourceW, LoadResource, LockResource, SizeofResource,
        };
        initialize();
        let owner = TestWindow::new(w!("STATIC"), HWND(0), WS_OVERLAPPEDWINDOW);
        unsafe {
            let module = GetModuleHandleW(PCWSTR::null()).unwrap();
            // Real App properties and Advanced > Rules templates. No application
            // dialog procedure, profile, settings or filtering operations.
            for (id, pairs) in [
                (110, [(1104, 1100), (1105, 1101), (1106, 1102)]),
                (204, [(900, 750), (901, 754), (902, 756)]),
            ] {
                let resource = FindResourceW(module, PCWSTR(id as *const u16), RT_DIALOG);
                let bytes = SizeofResource(module, resource) as usize;
                let src = LockResource(LoadResource(module, resource).unwrap());
                assert!(!src.is_null() && bytes >= 16);
                // Clear WS_VISIBLE in a private, DWORD-aligned copy of the
                // DLGTEMPLATEEX header before creating any native windows.
                let mut template = vec![0u32; bytes.div_ceil(4)];
                std::ptr::copy_nonoverlapping(src.cast::<u8>(), template.as_mut_ptr().cast(), bytes);
                assert_eq!(template[0], 0xffff_0001);
                template[3] &= !WS_VISIBLE.0;
                let page = TestWindow(CreateDialogIndirectParamW(
                    module, template.as_ptr().cast(), owner.0, None, LPARAM(0),
                ));
                assert_ne!(page.0.0, 0);
                assert!(!IsWindowVisible(page.0).as_bool());
                for (group_id, field_id) in pairs {
                    let group = GetDlgItem(page.0, group_id);
                    let field = GetDlgItem(page.0, field_id);
                    let mut bounds = RECT::default();
                    GetClientRect(group, &mut bounds).unwrap();
                    let mut inside = POINT { x: 4, y: 4 };
                    MapWindowPoints(field, group, std::slice::from_mut(&mut inside));
                    assert!(inside.x > 4 && inside.y > 4);
                    let dc = CreateCompatibleDC(None);
                    let bitmap = CreateBitmap(bounds.right, bounds.bottom, 1, 32, None);
                    let previous = SelectObject(dc, bitmap);
                    let marker = COLORREF(0x00ff00ff);
                    let print = || {
                        fill(dc, &bounds, marker);
                        SendMessageW(group, WM_ERASEBKGND, WPARAM(dc.0 as usize), LPARAM(0));
                        SendMessageW(group, WM_PRINTCLIENT, WPARAM(dc.0 as usize), LPARAM(PRF_CLIENT as isize));
                        (
                            GetPixel(dc, 4, bounds.bottom / 2),
                            GetPixel(dc, 0, bounds.bottom / 2),
                            GetPixel(dc, inside.x, inside.y),
                        )
                    };
                    let native = print();
                    for dark in [true, false, true] {
                        apply_tree(page.0, dark, dark);
                        let palette = if dark { DARK } else { LIGHT };
                        assert_eq!(
                            print(), (palette.background, palette.border, marker),
                            "group {group_id} background, border and field {field_id}, dark={dark}"
                        );
                    }
                    apply_tree(page.0, true, false);
                    assert_eq!(print(), native, "group {group_id} high-contrast override");
                    SelectObject(dc, previous);
                    let _ = DeleteObject(bitmap);
                    let _ = DeleteDC(dc);
                }
            }
        }
    }

    #[test]
    fn tab_hover_invalidates_only_changed_items_and_preserves_native_navigation() {
        use windows::Win32::UI::Input::KeyboardAndMouse::VK_RIGHT;
        initialize();
        // Hidden ancestors discard update regions. Keep the control visible
        // outside the virtual desktop without activating it or showing a task.
        let root = TestWindow(unsafe {
            CreateWindowExW(
                WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW, w!("STATIC"), w!("Tab test"), WS_POPUP,
                GetSystemMetrics(SM_XVIRTUALSCREEN) - 640, 0, 420, 160, None, None, None, None,
            )
        });
        assert_ne!(root.0.0, 0);
        let tab = TestWindow::new(WC_TABCONTROLW, root.0, WS_CHILD | WS_VISIBLE | WS_TABSTOP);
        unsafe { let _ = ShowWindow(root.0, SW_SHOWNOACTIVATE); }
        let hwnd = tab.0;
        let send = |msg, wp, lp| unsafe { SendMessageW(hwnd, msg, WPARAM(wp), LPARAM(lp)) }.0;
        for (index, name) in ["Apps", "Services", "Store", "Rules"].iter().enumerate() {
            let mut label = super::super::wide(name);
            let item = TCITEMW {
                mask: TCIF_TEXT,
                pszText: PWSTR(label.as_mut_ptr()),
                ..Default::default()
            };
            assert_eq!(send(TCM_INSERTITEMW, index, &item as *const _ as isize), index as isize);
        }
        let point = |rect: RECT, dx: i32| {
            let x = (rect.left + rect.right) / 2 + dx;
            let y = (rect.top + rect.bottom) / 2;
            (x | (y << 16)) as isize
        };
        let take_update = || unsafe {
            let mut rect = RECT::default();
            let changed = GetUpdateRect(hwnd, Some(&mut rect), false).as_bool();
            let _ = ValidateRect(hwnd, None);
            changed.then_some(rect)
        };
        for dark in [false, true] {
            apply_tree(root.0, dark, dark);
            send(TCM_SETCURSEL, 0, 0);
            let a = item_rect(hwnd, TCM_GETITEMRECT, 1).unwrap();
            let b = item_rect(hwnd, TCM_GETITEMRECT, 2).unwrap();
            take_update();
            send(WM_MOUSEMOVE, 0, point(a, 0));
            assert_eq!(unsafe { (*state_ptr(hwnd).unwrap()).hot_item.get() }, 1);
            assert_eq!(take_update(), Some(a));
            for n in 0..200 {
                send(WM_MOUSEMOVE, 0, point(a, n % 5 - 2));
            }
            assert_eq!(take_update(), None, "moving within one tab repainted it");
            unsafe {
                let state = &*state_ptr(hwnd).unwrap();
                let colors = state.appearance.get().palette();
                let dc = CreateCompatibleDC(None);
                let bitmap = CreateBitmap(420, 160, 1, 32, None);
                let previous = SelectObject(dc, bitmap);
                let sentinel = COLORREF(0x00ff00ff);
                fill(dc, &RECT { left: 0, top: 0, right: 420, bottom: 160 }, sentinel);
                send(WM_ERASEBKGND, dc.0 as usize, 0);
                let before = GetPixel(dc, a.left + 1, a.top + 1);
                paint_buffered_update(hwnd, dc, state, &a);
                let hot = GetPixel(dc, a.left + 1, a.top + 1);
                let next = GetPixel(dc, b.left + 1, b.top + 1);
                let caption = (a.top..a.bottom).any(|y| {
                    (a.left..a.right).any(|x| GetPixel(dc, x, y) == colors.text)
                });
                SelectObject(dc, previous);
                let _ = DeleteObject(bitmap);
                let _ = DeleteDC(dc);
                assert_eq!(before, sentinel, "erase exposed a blank strip");
                assert_eq!(hot, colors.hover);
                assert_eq!(next, sentinel, "painting one tab disturbed its neighbour");
                assert!(caption, "buffered update lost the caption");
            }
            send(WM_MOUSEMOVE, 0, point(b, 0));
            assert_eq!(take_update(), Some(RECT { right: b.right, ..a }));
            send(WM_MOUSELEAVE, 0, 0);
            assert_eq!(take_update(), Some(b));
            send(WM_MOUSELEAVE, 0, 0);
            assert_eq!(take_update(), None);
            assert_eq!(send(TCM_GETCURSEL, 0, 0), 0);
            send(WM_LBUTTONDOWN, 1, point(a, 0));
            send(WM_LBUTTONUP, 0, point(a, 0));
            assert_eq!(send(TCM_GETCURSEL, 0, 0), 1);
            send(WM_KEYDOWN, VK_RIGHT.0 as usize, 0);
            send(WM_KEYUP, VK_RIGHT.0 as usize, 0);
            assert_eq!(send(TCM_GETCURSEL, 0, 0), 2);
        }
        apply_tree(root.0, true, false);
        send(WM_MOUSEMOVE, 0, point(item_rect(hwnd, TCM_GETITEMRECT, 1).unwrap(), 0));
        assert_eq!(unsafe { (*state_ptr(hwnd).unwrap()).hot_item.get() }, -1);
    }

    #[test]
    fn toolbar_actions_use_the_same_hover_color_as_tabs_and_headers() {
        use super::super::{ids::IDM_REFRESH, toolbar};
        initialize();
        let root = TestWindow::new(w!("STATIC"), HWND(0), WS_OVERLAPPEDWINDOW);
        let bar = toolbar::create(root.0, 96).unwrap();
        let hwnd = bar.toolbar;
        let send = |msg, wp, lp| unsafe { SendMessageW(hwnd, msg, WPARAM(wp), LPARAM(lp)) }.0;
        let index = send(TB_COMMANDTOINDEX, IDM_REFRESH as usize, 0);
        assert!(index >= 0);
        unsafe {
            for (dark, colors) in [(false, LIGHT), (true, DARK)] {
                apply_tree(root.0, dark, dark);
                toolbar::layout_header(hwnd, bar.search, false, 10, 1200, 96);
                let rect = item_rect(hwnd, TB_GETITEMRECT, index).unwrap();
                let dc = CreateCompatibleDC(None);
                let bitmap = CreateBitmap(rect.right, rect.bottom, 1, 32, None);
                let previous = SelectObject(dc, bitmap);
                for (hot, expected) in [(index, colors.hover), (-1, colors.background)] {
                    send(TB_SETHOTITEM, hot as usize, 0);
                    send(WM_PRINTCLIENT, dc.0 as usize, PRF_CLIENT as isize);
                    assert_eq!(GetPixel(dc, rect.left + 4, rect.top + 4), expected,
                        "toolbar hot={hot} dark={dark}");
                }
                SelectObject(dc, previous);
                let _ = DeleteObject(bitmap);
                let _ = DeleteDC(dc);
            }
        }
    }

    #[test]
    fn native_controls_paint_their_surface_text_and_shared_hover_color() {
        initialize();
        let root = TestWindow::new(w!("STATIC"), HWND(0), WS_OVERLAPPEDWINDOW);
        let tab = TestWindow::new(WC_TABCONTROLW, root.0, WS_CHILD);
        let header = TestWindow::new(WC_HEADERW, root.0, WS_CHILD);
        let status = TestWindow::new(STATUSCLASSNAMEW, root.0, WS_CHILD);
        let combo = TestWindow::new(
            w!("COMBOBOX"),
            root.0,
            WS_CHILD | WINDOW_STYLE((CBS_DROPDOWNLIST | CBS_HASSTRINGS) as u32),
        );
        let mut label = super::super::wide("Connections");
        let mut tab_item = TCITEMW {
            mask: TCIF_TEXT,
            pszText: PWSTR(label.as_mut_ptr()),
            ..Default::default()
        };
        let mut header_item = HDITEMW {
            mask: HDI_TEXT | HDI_WIDTH | HDI_FORMAT,
            cxy: 210,
            pszText: PWSTR(label.as_mut_ptr()),
            fmt: HDF_STRING,
            ..Default::default()
        };
        unsafe {
            SendMessageW(
                tab.0,
                TCM_INSERTITEMW,
                WPARAM(0),
                LPARAM(&mut tab_item as *mut _ as isize),
            );
            SendMessageW(
                header.0,
                HDM_INSERTITEMW,
                WPARAM(0),
                LPARAM(&mut header_item as *mut _ as isize),
            );
            SendMessageW(
                status.0,
                SB_SETTEXTW,
                WPARAM(0),
                LPARAM(label.as_mut_ptr() as isize),
            );
            SendMessageW(
                combo.0,
                CB_ADDSTRING,
                WPARAM(0),
                LPARAM(label.as_mut_ptr() as isize),
            );
            SendMessageW(combo.0, CB_SETCURSEL, WPARAM(0), LPARAM(0));
        }
        apply_tree(root.0, true, true);
        unsafe {
            let dc = CreateCompatibleDC(None);
            let bitmap = CreateBitmap(420, 160, 1, 32, None);
            let previous = SelectObject(dc, bitmap);
            for control in [tab.0, header.0, status.0, combo.0] {
                let mut bounds = RECT::default();
                GetClientRect(control, &mut bounds).unwrap();
                fill(
                    dc,
                    &RECT {
                        left: 0,
                        top: 0,
                        right: 420,
                        bottom: 160,
                    },
                    COLORREF(0x00ff00ff),
                );
                SendMessageW(
                    control,
                    WM_PRINTCLIENT,
                    WPARAM(dc.0 as usize),
                    LPARAM(PRF_CLIENT as isize),
                );
                assert_eq!(
                    GetPixel(dc, bounds.right - 2, 2),
                    if control == combo.0 {
                        SURFACE
                    } else {
                        BACKGROUND
                    },
                    "{} surface",
                    class(control)
                );
                let text_pixels = (0..bounds.bottom)
                    .flat_map(|y| (0..210.min(bounds.right)).map(move |x| (x, y)))
                    .filter(|&(x, y)| GetPixel(dc, x, y) == TEXT)
                    .count();
                assert!(
                    text_pixels > 0,
                    "{} did not paint readable text",
                    class(control)
                );
            }
            for (dark, colors) in [(false, LIGHT), (true, DARK)] {
                apply_tree(root.0, dark, dark);
                for (control, message) in [(header.0, HDM_GETITEMRECT), (tab.0, TCM_GETITEMRECT)] {
                    let rect = item_rect(control, message, 0).unwrap();
                    let point = (rect.left + 20) | ((rect.top + 8) << 16);
                    for (event, expected) in [(WM_MOUSEMOVE, colors.hover), (WM_MOUSELEAVE, colors.background)] {
                        SendMessageW(control, event, WPARAM(0), LPARAM(point as isize));
                        SendMessageW(control, WM_PRINTCLIENT, WPARAM(dc.0 as usize), LPARAM(PRF_CLIENT as isize));
                        assert_eq!(GetPixel(dc, rect.left + 3, rect.top + 3), expected,
                            "{} event={event} dark={dark}", class(control));
                    }
                }
            }
            SelectObject(dc, previous);
            let _ = DeleteObject(bitmap);
            let _ = DeleteDC(dc);
        }
    }

    #[test]
    fn custom_rows_use_contrasting_text_and_apply_dark_tint_once() {
        initialize();
        let root = TestWindow::new(w!("STATIC"), HWND(0), WS_OVERLAPPEDWINDOW);
        let list = TestWindow::new(WC_LISTVIEWW, root.0, WS_CHILD | WINDOW_STYLE(LVS_REPORT));
        let white = COLORREF(0xffffff);
        let black = COLORREF(0);
        assert_eq!(row_colors(list.0, white), None);
        apply_tree(root.0, false, false);
        assert_eq!(row_colors(list.0, white), Some((black, white)));
        assert_eq!(row_colors(list.0, black), Some((white, black)));
        apply_tree(root.0, true, true);
        let pair = row_colors(list.0, white).unwrap();
        assert_eq!(pair, (TEXT, dark_highlight(white)));
        let mut row = NMLVCUSTOMDRAW::default();
        row.nmcd.hdr.hwndFrom = list.0;
        row.nmcd.dwDrawStage = CDDS_ITEMPREPAINT;
        row.dwItemType = LVCDI_ITEM;
        (row.clrText, row.clrTextBk) = pair;
        unsafe {
            custom_draw(
                LPARAM(&mut row as *mut _ as isize),
                LRESULT(CDRF_NEWFONT as isize),
                Appearance::resolve(ThemeMode::Dark, || false, false),
            );
        }
        assert_eq!((row.clrText, row.clrTextBk), pair);
        apply_tree(root.0, true, false);
        assert_eq!(row_colors(list.0, white), None);
        assert_eq!(row_colors(list.0, black), None);
        assert_eq!(
            unsafe { SendMessageW(list.0, LVM_GETBKCOLOR, WPARAM(0), LPARAM(0)).0 },
            unsafe { GetSysColor(COLOR_WINDOW) } as isize,
        );
    }

    #[test]
    fn connection_colors_keep_user_overrides_and_defer_to_high_contrast() {
        use super::super::settings::{Settings, rgb};
        let default = Settings::default().color_connection;
        let light = Appearance::resolve(ThemeMode::Light, || true, false);
        let dark = Appearance::resolve(ThemeMode::Dark, || false, false);
        assert_eq!(connection_colors(light, default), Some((LIGHT.text, COLORREF(rgb(224, 239, 255)))));
        assert_eq!(connection_colors(dark, default), Some((TEXT, COLORREF(rgb(24, 60, 97)))));
        for appearance in [light, dark] {
            let hc = Appearance { high_contrast: true, ..appearance };
            assert_eq!(connection_colors(hc, default), None);
            assert_eq!(connection_colors(hc, 0), None);
        }
        assert_eq!(connection_colors(light, 0), Some((COLORREF(0xffffff), COLORREF(0))));
        let custom = rgb(240, 220, 120);
        assert_eq!(connection_colors(light, custom), Some((COLORREF(0), COLORREF(custom))));
        assert_eq!(connection_colors(dark, custom), Some((TEXT, dark_highlight(COLORREF(custom)))));
    }

    #[test]
    fn semantic_highlights_keep_hue_and_readable_dark_brightness() {
        let green = dark_highlight(COLORREF(0x0088ff88));
        assert!(((green.0 >> 8) & 255) > (green.0 & 255));
        for color in [
            COLORREF(0),
            COLORREF(0x00ffffff),
            COLORREF(0x00ffff00),
            COLORREF(0x0000ffff),
        ] {
            let mapped = dark_highlight(color);
            for shift in [0, 8, 16] {
                assert!(((mapped.0 >> shift) & 255) <= 100);
            }
        }
    }

    #[test]
    fn native_group_heading_is_readable_in_dark_mode_and_restores_native_light() {
        initialize();
        let root = TestWindow::new(w!("STATIC"), HWND(0), WS_OVERLAPPEDWINDOW);
        let list = TestWindow::new(
            WC_LISTVIEWW,
            root.0,
            WS_CHILD | WS_VISIBLE | WINDOW_STYLE(LVS_REPORT),
        );
        let font = super::super::font::load_message_font();
        let mut column = LVCOLUMNW {
            mask: LVCF_WIDTH,
            cx: 380,
            ..Default::default()
        };
        let mut label = super::super::wide("Blocked (1/1)");
        let mut row_text = super::super::wide("browser.exe");
        let mut row = LVITEMW {
            mask: LVIF_TEXT | LVIF_GROUPID,
            iItem: 0,
            iGroupId: 37,
            pszText: PWSTR(row_text.as_mut_ptr()),
            ..Default::default()
        };
        unsafe {
            SendMessageW(
                list.0,
                LVM_INSERTCOLUMNW,
                WPARAM(0),
                LPARAM(&mut column as *mut _ as isize),
            );
            super::super::listview_groups::enable(list.0);
            assert!(super::super::listview_groups::insert(list.0, 37, &mut label) >= 0);
            SendMessageW(
                list.0,
                LVM_INSERTITEMW,
                WPARAM(0),
                LPARAM(&mut row as *mut _ as isize),
            );
            super::super::font::apply_recursive(root.0, font);
            let dc = CreateCompatibleDC(None);
            let bitmap = CreateBitmap(420, 160, 1, 32, None);
            let previous = SelectObject(dc, bitmap);
            let render = || {
                fill(
                    dc,
                    &RECT {
                        left: 0,
                        top: 0,
                        right: 420,
                        bottom: 160,
                    },
                    COLORREF(SendMessageW(list.0, LVM_GETBKCOLOR, WPARAM(0), LPARAM(0)).0 as u32),
                );
                SendMessageW(
                    list.0,
                    WM_PRINTCLIENT,
                    WPARAM(dc.0 as usize),
                    LPARAM(PRF_CLIENT as isize),
                );
                let mut rect = RECT {
                    top: LVGGR_LABEL as i32,
                    ..Default::default()
                };
                assert_ne!(
                    SendMessageW(
                        list.0,
                        LVM_GETGROUPRECT,
                        WPARAM(37),
                        LPARAM(&mut rect as *mut _ as isize)
                    )
                    .0,
                    0
                );
                (rect.top..rect.bottom)
                    .flat_map(|y| (rect.left..rect.right).map(move |x| GetPixel(dc, x, y).0))
                    .collect::<Vec<_>>()
            };
            let glyph_pixels = || {
                let mut header = RECT {
                    top: LVGGR_HEADER as i32,
                    ..Default::default()
                };
                assert_ne!(
                    SendMessageW(
                        list.0,
                        LVM_GETGROUPRECT,
                        WPARAM(37),
                        LPARAM(&mut header as *mut _ as isize)
                    )
                    .0,
                    0
                );
                let mut pixels = Vec::new();
                for y in header.top..header.bottom {
                    for x in header.left..header.right {
                        let mut hit = LVHITTESTINFO {
                            pt: POINT { x, y },
                            ..Default::default()
                        };
                        SendMessageW(
                            list.0,
                            LVM_HITTEST,
                            WPARAM(usize::MAX),
                            LPARAM(&mut hit as *mut _ as isize),
                        );
                        if hit.flags.0 & LVHT_EX_GROUP_COLLAPSE.0 != 0 {
                            pixels.push(GetPixel(dc, x, y).0);
                        }
                    }
                }
                pixels
            };
            let header_pixels = || {
                let mut header = RECT {
                    top: LVGGR_HEADER as i32,
                    ..Default::default()
                };
                assert_ne!(
                    SendMessageW(
                        list.0,
                        LVM_GETGROUPRECT,
                        WPARAM(37),
                        LPARAM(&mut header as *mut _ as isize)
                    )
                    .0,
                    0
                );
                (header.top..header.bottom)
                    .flat_map(|y| (header.left..header.right).map(move |x| GetPixel(dc, x, y).0))
                    .collect::<Vec<_>>()
            };
            // High contrast uses the system canvas, which can differ from LIGHT.
            apply_tree(root.0, true, false);
            let native = render();
            let native_glyph = glyph_pixels();
            let native_header = header_pixels();
            apply_tree(root.0, false, false);
            let light = render();
            let light_glyph = glyph_pixels();
            let light_header = header_pixels();
            apply_tree(root.0, true, true);
            let dark = render();
            let readable = |pixels: &[u32]| {
                pixels
                    .iter()
                    .filter(|&&color| {
                        (color & 255) > 200
                            && ((color >> 8) & 255) > 200
                            && ((color >> 16) & 255) > 200
                    })
                    .count()
            };
            assert!(
                readable(&dark) > 20,
                "native group heading lacks readable foreground pixels"
            );
            let blue_pixels = |pixels: &[u32]| {
                pixels
                    .iter()
                    .filter(|&&color| {
                        ((color >> 16) & 255) > (color & 255) + 20
                            && ((color >> 16) & 255) > ((color >> 8) & 255) + 20
                    })
                    .count()
            };
            let dark_glyph = glyph_pixels();
            // ClearType white text has colored subpixel edges. No native
            // blue may remain outside that already-verified white label.
            assert_eq!(
                blue_pixels(&header_pixels()),
                blue_pixels(&dark),
                "expanded group header retained blue pixels outside white text anti-aliasing"
            );
            assert!(
                header_pixels().contains(&BORDER.0),
                "expanded group separator is missing its neutral color"
            );
            assert!(
                readable(&dark_glyph) > 5,
                "expanded group arrow lacks readable foreground pixels"
            );
            assert_eq!(
                blue_pixels(&dark_glyph),
                0,
                "expanded group arrow retained native blue pixels"
            );
            // Compare exact native pixels before clicking changes the
            // ListView's own focus/hot state on the collapse button.
            apply_tree(root.0, false, false);
            assert!(render() == light);
            assert!(
                header_pixels() == light_header,
                "dark toggle changed native light header rendering"
            );
            assert!(
                glyph_pixels() == light_glyph,
                "dark toggle changed native light arrow rendering"
            );
            apply_tree(root.0, true, false);
            assert!(render() == native);
            assert!(
                header_pixels() == native_header,
                "high-contrast override changed native header rendering"
            );
            assert!(
                glyph_pixels() == native_glyph,
                "high-contrast override changed the native arrow"
            );
            apply_tree(root.0, true, true);
            render();

            // Find and click the actual native collapse hit target. Group
            // painting must not consume or shift the chevron's input region.
            let mut header = RECT {
                top: LVGGR_HEADER as i32,
                ..Default::default()
            };
            assert_ne!(
                SendMessageW(
                    list.0,
                    LVM_GETGROUPRECT,
                    WPARAM(37),
                    LPARAM(&mut header as *mut _ as isize)
                )
                .0,
                0
            );
            let y = (header.top + header.bottom) / 2;
            let x = (header.left..header.right)
                .find(|&x| {
                    let mut hit = LVHITTESTINFO {
                        pt: POINT { x, y },
                        ..Default::default()
                    };
                    SendMessageW(
                        list.0,
                        LVM_HITTEST,
                        WPARAM(usize::MAX),
                        LPARAM(&mut hit as *mut _ as isize),
                    );
                    hit.flags.0 & LVHT_EX_GROUP_COLLAPSE.0 != 0
                })
                .expect("native group collapse target");
            let point = LPARAM((((y as u32) << 16) | x as u32) as isize);
            let click = || {
                // MK_LBUTTON = 1 (Win32 SystemServices modifier flags).
                // Native group tracking pumps messages inside LBUTTONDOWN;
                // queue release before entering that native tracking loop.
                PostMessageW(list.0, WM_LBUTTONUP, WPARAM(0), point).unwrap();
                SendMessageW(list.0, WM_LBUTTONDOWN, WPARAM(1), point);
            };
            click();
            assert_ne!(
                SendMessageW(
                    list.0,
                    LVM_GETGROUPSTATE,
                    WPARAM(37),
                    LPARAM(LVGS_COLLAPSED.0 as isize)
                )
                .0,
                0
            );
            let collapsed_label = render();
            assert!(
                readable(&collapsed_label) > 20,
                "collapsed group heading lacks readable foreground pixels"
            );
            let collapsed_glyph = glyph_pixels();
            assert_eq!(
                blue_pixels(&header_pixels()),
                blue_pixels(&collapsed_label),
                "collapsed group header retained blue pixels outside white text anti-aliasing"
            );
            assert!(
                header_pixels().contains(&BORDER.0),
                "collapsed group separator is missing its neutral color"
            );
            assert!(
                readable(&collapsed_glyph) > 5,
                "collapsed group arrow lacks readable foreground pixels"
            );
            assert_eq!(
                blue_pixels(&collapsed_glyph),
                0,
                "collapsed group arrow retained native blue pixels"
            );
            assert!(
                collapsed_glyph != dark_glyph,
                "collapsed and expanded arrows should point in different directions"
            );
            click();
            assert_eq!(
                SendMessageW(
                    list.0,
                    LVM_GETGROUPSTATE,
                    WPARAM(37),
                    LPARAM(LVGS_COLLAPSED.0 as isize)
                )
                .0,
                0
            );
            apply_tree(root.0, false, false);
            assert!(
                render() == light,
                "disabling dark mode changed native light heading rendering"
            );
            // Clicking changes the native hover/focus glyph. Compare each
            // palette against its own rendering with that same input state.
            let light_after_click = glyph_pixels();
            apply_tree(root.0, true, false);
            assert!(requested(list.0));
            assert!(!is_dark(list.0));
            assert!(
                render() == native,
                "high-contrast override did not restore native colors"
            );
            let contrast_after_click = glyph_pixels();
            apply_tree(root.0, true, true);
            render();
            apply_tree(root.0, false, false);
            assert!(render() == light && glyph_pixels() == light_after_click);
            apply_tree(root.0, true, false);
            assert!(render() == native && glyph_pixels() == contrast_after_click);
            SelectObject(dc, previous);
            let _ = DeleteObject(bitmap);
            let _ = DeleteDC(dc);
        }
        drop(root);
        unsafe {
            let _ = DeleteObject(font);
        }
    }

    #[test]
    #[ignore = "writes local native-control rendering artifacts for visual review"]
    fn render_theme_preview() {
        initialize();
        unsafe extern "system" fn preview_proc(
            hwnd: HWND,
            msg: u32,
            wp: WPARAM,
            lp: LPARAM,
        ) -> LRESULT {
            unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
        }
        let font = super::super::font::load_message_font();
        let class_name = w!("AmwallThemePreview");
        unsafe {
            RegisterClassW(&WNDCLASSW {
                lpfnWndProc: Some(preview_proc),
                lpszClassName: class_name,
                hbrBackground: HBRUSH((COLOR_WINDOW.0 + 1) as isize),
                ..Default::default()
            });
        }
        let root = TestWindow::new(class_name, HWND(0), WS_OVERLAPPEDWINDOW);
        unsafe {
            MoveWindow(root.0, 0, 0, 920, 620, false).unwrap();
        }
        let toolbar = super::super::toolbar::create(root.0, 96).unwrap();
        let toolbar_height = super::super::toolbar::layout(toolbar.toolbar, 900);
        unsafe {
            MoveWindow(toolbar.search, 650, toolbar_height + 8, 240, 24, false).unwrap();
        }
        let tabs = TestWindow::new(
            WC_TABCONTROLW,
            root.0,
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
        );
        let list = TestWindow::new(
            WC_LISTVIEWW,
            root.0,
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WINDOW_STYLE(LVS_REPORT),
        );
        let group = TestWindow::new(
            w!("BUTTON"),
            root.0,
            WS_CHILD | WS_VISIBLE | WINDOW_STYLE(BS_GROUPBOX as u32),
        );
        let check = TestWindow::new(
            w!("BUTTON"),
            root.0,
            WS_CHILD | WS_VISIBLE | WINDOW_STYLE(BS_AUTOCHECKBOX as u32),
        );
        let edit = TestWindow::new(w!("EDIT"), root.0, WS_CHILD | WS_VISIBLE | WS_BORDER);
        let combo = TestWindow::new(
            w!("COMBOBOX"),
            root.0,
            WS_CHILD | WS_VISIBLE | WINDOW_STYLE(CBS_DROPDOWNLIST as u32),
        );
        let button = TestWindow::new(
            w!("BUTTON"),
            root.0,
            WS_CHILD | WS_VISIBLE | WINDOW_STYLE(BS_PUSHBUTTON as u32),
        );
        let status = TestWindow::new(STATUSCLASSNAMEW, root.0, WS_CHILD | WS_VISIBLE);
        unsafe {
            let tab_y = toolbar_height + 42;
            MoveWindow(tabs.0, 8, tab_y, 886, 340, false).unwrap();
            MoveWindow(list.0, 10, tab_y + 30, 610, 290, false).unwrap();
            MoveWindow(group.0, 638, tab_y + 38, 245, 243, false).unwrap();
            SetWindowTextW(group.0, w!("Connection settings")).unwrap();
            MoveWindow(check.0, 650, tab_y + 64, 220, 26, false).unwrap();
            SetWindowTextW(check.0, w!("Notify for blocked connections")).unwrap();
            SendMessageW(
                check.0,
                BM_SETCHECK,
                WPARAM(BST_CHECKED.0 as usize),
                LPARAM(0),
            );
            MoveWindow(edit.0, 650, tab_y + 110, 220, 25, false).unwrap();
            SetWindowTextW(edit.0, w!("Search applications")).unwrap();
            MoveWindow(combo.0, 650, tab_y + 152, 220, 100, false).unwrap();
            SendMessageW(
                combo.0,
                CB_ADDSTRING,
                WPARAM(0),
                LPARAM(w!("TCP / UDP").as_ptr() as isize),
            );
            SendMessageW(combo.0, CB_SETCURSEL, WPARAM(0), LPARAM(0));
            MoveWindow(button.0, 710, tab_y + 210, 100, 30, false).unwrap();
            SetWindowTextW(button.0, w!("Apply")).unwrap();
            MoveWindow(status.0, 0, 570, 900, 25, false).unwrap();
            SendMessageW(
                status.0,
                SB_SETTEXTW,
                WPARAM(0),
                LPARAM(w!("3 connections — native dark-mode preview").as_ptr() as isize),
            );
            for (i, title) in ["Apps", "Services", "Connections", "Log"]
                .iter()
                .enumerate()
            {
                let mut text = super::super::wide(title);
                let mut item = TCITEMW {
                    mask: TCIF_TEXT,
                    pszText: PWSTR(text.as_mut_ptr()),
                    ..Default::default()
                };
                SendMessageW(
                    tabs.0,
                    TCM_INSERTITEMW,
                    WPARAM(i),
                    LPARAM(&mut item as *mut _ as isize),
                );
            }
            SendMessageW(tabs.0, TCM_SETCURSEL, WPARAM(2), LPARAM(0));
            for (i, title) in ["Application", "Remote address", "Protocol"]
                .iter()
                .enumerate()
            {
                let mut text = super::super::wide(title);
                let mut item = LVCOLUMNW {
                    mask: LVCF_TEXT | LVCF_WIDTH,
                    pszText: PWSTR(text.as_mut_ptr()),
                    cx: if i == 2 { 110 } else { 235 },
                    ..Default::default()
                };
                SendMessageW(
                    list.0,
                    LVM_INSERTCOLUMNW,
                    WPARAM(i),
                    LPARAM(&mut item as *mut _ as isize),
                );
            }
            super::super::listview_groups::enable(list.0);
            let mut heading = super::super::wide("Blocked (3/3)");
            assert!(super::super::listview_groups::insert(list.0, 37, &mut heading) >= 0);
            for (row, cells) in [
                ["browser.exe", "93.184.215.14:443", "TCP"],
                ["AskWall.exe", "127.0.0.1:8080", "TCP"],
                ["svchost.exe", "192.168.1.1:53", "UDP"],
            ]
            .iter()
            .enumerate()
            {
                for (column, value) in cells.iter().enumerate() {
                    let mut text = super::super::wide(value);
                    let mut item = LVITEMW {
                        mask: if column == 0 {
                            LVIF_TEXT | LVIF_GROUPID
                        } else {
                            LVIF_TEXT
                        },
                        iItem: row as i32,
                        iGroupId: 37,
                        iSubItem: column as i32,
                        pszText: PWSTR(text.as_mut_ptr()),
                        ..Default::default()
                    };
                    SendMessageW(
                        list.0,
                        if column == 0 {
                            LVM_INSERTITEMW
                        } else {
                            LVM_SETITEMW
                        },
                        WPARAM(0),
                        LPARAM(&mut item as *mut _ as isize),
                    );
                }
            }
            super::super::font::apply_recursive(root.0, font);
            let dc = CreateCompatibleDC(None);
            let mut pixels = std::ptr::null_mut();
            let info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: 904,
                    biHeight: -581,
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut pixels, None, 0).unwrap();
            let previous = SelectObject(dc, bitmap);
            for dark in [false, true] {
                apply_tree(root.0, dark, dark);
                fill(
                    dc,
                    &RECT {
                        left: 0,
                        top: 0,
                        right: 904,
                        bottom: 581,
                    },
                    if dark {
                        BACKGROUND
                    } else {
                        COLORREF(0x00ffffff)
                    },
                );
                SendMessageW(
                    root.0,
                    WM_PRINT,
                    WPARAM(dc.0 as usize),
                    LPARAM((PRF_CLIENT | PRF_ERASEBKGND | PRF_CHILDREN) as isize),
                );
                let _ = GdiFlush();
                let mut rgba =
                    std::slice::from_raw_parts(pixels as *const u8, 904 * 581 * 4).to_vec();
                for pixel in rgba.chunks_exact_mut(4) {
                    pixel.swap(0, 2);
                    pixel[3] = 255;
                }
                image::RgbaImage::from_raw(904, 581, rgba)
                    .unwrap()
                    .save(format!(
                        "target/theme-preview-{}.png",
                        if dark { "dark" } else { "light" }
                    ))
                    .unwrap();
            }
            SelectObject(dc, previous);
            let _ = DeleteObject(bitmap);
            let _ = DeleteDC(dc);
        }
        drop(root);
        unsafe {
            let _ = DeleteObject(font);
        }
    }
}
