// amwall — main window class + WndProc.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.
//
// Programmatic Win32 (no .rc resources). Layout mirrors upstream
// simplewall 3.8.7 exactly — same menu structure (File / Edit / View /
// Settings / Blocklist / Help), same eight tabs in the same order
// (Apps / Services / UWP apps / Blocklist / System rules / User rules /
// Connections / Packets log), same column sets per tab. The point of
// matching upstream this closely is that anyone who's used the
// original sees the same UI here without retraining.
//
// One Win32 trick worth knowing: tab controls don't host their own
// children. Each tab's contents are siblings of the tab control, all
// children of the main window — we show/hide them when the user
// switches tabs. So `_listviews[8]` are siblings, not children, of
// `_tab`. `TabCtrl_AdjustRect` (TCM_ADJUSTRECT) is the supported way
// to compute the inner content rect.
//
// State plumbing follows the standard Win32-via-Rust pattern:
//   - `create` heap-allocates a `WndState` (caller passes us the
//     `Box<App>`; we wrap it).
//   - `WM_NCCREATE` parks the WndState pointer in `GWLP_USERDATA`.
//   - Every other handler reads it back via `GetWindowLongPtrW`.
//   - `WM_NCDESTROY` reclaims the Box so it drops cleanly.
//
// Panics inside a WndProc would unwind through Win32 (UB across the
// FFI boundary), so handlers use `match`/`Result`, not `?`/`expect`.

use std::cell::Cell;

use windows::Win32::Foundation::{FILETIME, HWND, LPARAM, LRESULT, RECT, SYSTEMTIME, WPARAM};
use windows::Win32::Graphics::Gdi::{DeleteObject, HBRUSH, HFONT, UpdateWindow};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
use windows::Win32::UI::Controls::{
    CDDS_ITEMPREPAINT, CDDS_PREPAINT, CDRF_DODEFAULT, CDRF_NEWFONT, CDRF_NOTIFYITEMDRAW,
    HDM_GETITEMCOUNT, HIMAGELIST, ICC_BAR_CLASSES, ICC_COOL_CLASSES, ICC_LISTVIEW_CLASSES,
    ICC_TAB_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx, LIST_VIEW_ITEM_STATE_FLAGS,
    LVCF_TEXT, LVCF_WIDTH, LVCFMT_LEFT, LVCFMT_RIGHT, LVCOLUMNW, LVIF_GROUPID, LVIF_IMAGE,
    LVIF_PARAM, LVIF_TEXT, LVIS_SELECTED, LVIS_STATEIMAGEMASK, LVITEMW,
    LVM_DELETEALLITEMS, LVM_ENSUREVISIBLE, LVM_GETCOUNTPERPAGE, LVM_GETHEADER, LVM_GETITEM,
    LVM_GETITEMCOUNT, LVM_GETITEMSTATE, LVM_GETITEMTEXTW, LVM_GETNEXTITEM, LVM_GETTOPINDEX,
    LVM_INSERTCOLUMNW, LVM_INSERTITEMW, LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETIMAGELIST,
    LVM_SETITEMSTATE, LVM_SETITEMTEXTW, LVN_COLUMNCLICK, LVN_ITEMCHANGED, LVN_KEYDOWN,
    LVNI_SELECTED, LVS_EX_CHECKBOXES, LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_REPORT,
    LVS_SHAREIMAGELISTS, LVS_SHOWSELALWAYS, LVSIL_SMALL, NM_CUSTOMDRAW, NM_DBLCLK, NM_RCLICK,
    NMHDR, NMITEMACTIVATE, NMLVCUSTOMDRAW, NMLVKEYDOWN, NMTBGETINFOTIPW, SB_SETPARTS, SB_SETTEXTW,
    SBARS_TOOLTIPS, STATUSCLASSNAMEW, TBN_GETINFOTIPW, TCIF_TEXT, TCITEMW, TCM_ADJUSTRECT,
    TCM_GETCURSEL, TCM_INSERTITEMW, TCM_SETCURSEL, TCN_SELCHANGE, WC_LISTVIEWW, WC_TABCONTROLW,
};
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Input::KeyboardAndMouse::VK_DELETE;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CREATESTRUCTW, CW_USEDEFAULT, CheckMenuItem, CreateMenu, CreatePopupMenu, GetMenu,
    CreateWindowExW, DefWindowProcW, DestroyWindow, GWLP_USERDATA, GetClientRect,
    GetWindowLongPtrW, HMENU, HWND_NOTOPMOST, HWND_TOPMOST, IDC_ARROW, KillTimer, LoadCursorW,
    MB_ICONERROR, MB_OK, MF_BYCOMMAND, MF_CHECKED, MF_POPUP, MF_SEPARATOR, MF_STRING, MF_UNCHECKED,
    MoveWindow, RegisterClassExW, SW_HIDE, SW_SHOW, SW_SHOWNORMAL, SWP_NOACTIVATE,
    SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SendMessageW, SetTimer, SetWindowLongPtrW, SetWindowPos,
    ShowWindow, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY,
    WM_DPICHANGED, WM_NCCREATE, WM_NCDESTROY, WM_NOTIFY, WM_SETREDRAW, WM_SHOWWINDOW, WM_SIZE,
    WM_TIMER, WNDCLASSEXW, WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS,
    WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};
use windows::core::{PCWSTR, PWSTR, w};

use super::app::App;
use super::net_meter::{Scope, Traffic};
use super::window_state::message_box as MessageBoxW;
use super::ids::{
    IDC_APPS_PROFILE, IDC_APPS_SERVICE, IDC_APPS_UWP, IDC_LOG, IDC_NETWORK, IDC_RULES_BLOCKLIST,
    IDC_RULES_CUSTOM, IDC_RULES_SYSTEM, IDC_SEARCH, IDC_STATUSBAR, IDC_TAB, IDM_ABOUT,
    IDM_ADD_FILE, IDM_ALLOW, IDM_AUTOSIZECOLUMNS_CHK, IDM_BLOCK,
    IDM_CHECK, IDM_CHECKUPDATES, IDM_CLOSE_CONNECTION,
    IDM_CONTEXT_RULE_FIRST, IDM_CONTEXT_RULE_LAST, IDM_COPY, IDM_COPY_VALUE, IDM_DELETE,
    IDM_EMERGENCY_RESET, IDM_EXIT, IDM_EXPLORE, IDM_EXPORT, IDM_FIND, IDM_FONT, IDM_IMPORT,
    IDM_HOST_CONNECTIONS, IDM_HOST_SERVICES,
    IDM_LOGCLEAR, IDM_OPENRULESEDITOR, IDM_PROPERTIES, IDM_PURGE_TIMERS,
    IDM_PURGE_MISSING, IDM_PURGE_UNUSED, IDM_REFRESH, IDM_RELEASES, IDM_RELOAD_PROFILE, IDM_REMOVE_FROM_PROFILE,
    IDM_SELECT_ALL, IDM_SETTINGS, IDM_SHOW_IN_LIST,
    IDM_SHOWFILENAMESONLY_CHK, IDM_SHOWSEARCHBAR_CHK, IDM_SIZE_EXTRALARGE, IDM_SIZE_LARGE,
    IDM_SIZE_SMALL, IDM_TAB_NEXT, IDM_TAB_PREV,
    IDM_TIMER_1HR, IDM_TIMER_4HR, IDM_TIMER_15MIN, IDM_TIMER_30MIN, IDM_TOGGLE_SILENT,
    IDM_TOGGLE_UNDELETABLE, IDM_TRAY_ENABLENOTIFICATIONS_CHK, IDM_TRAY_LOGCLEAR,
    IDM_TRAY_LOGCLEAR_ERR, IDM_TRAY_LOGSHOW, IDM_TRAY_LOGSHOW_ERR,
    IDM_TRAY_SHOW, IDM_TRAY_START, IDM_UNCHECK,
    IDM_VIEW_DETAILS, IDM_VIEW_ICON, IDM_VIEW_TILE, IDM_ZOOM, TAB_LISTVIEW_IDS,
};
use rust_i18n::t;
mod families;
mod first_alerts;
mod inventory;
mod startup;
use inventory::app_metadata;

use super::dialogs;
use super::toolbar::{self, Toolbar};
use super::{post_quit, wide};

#[cfg(test)]
mod ui_regression_tests;

/// Window class name. Win32 uses this string to look up our class
/// registration.
use super::settings::ThemeMode;

const CLASS_NAME: PCWSTR = w!("AskWallMainWindow");
const MAIN_WINDOW_TITLE: PCWSTR = w!("AskWall");

/// Sort state for the Apps Profile listview. Click a column
/// header → toggle sort direction (or switch column). Drives
/// `populate_apps_tab`'s iteration order.
#[derive(Debug, Clone, Copy)]
struct AppsSortState {
    /// Stable logical ID from column_sizing::APPS_COLUMNS, regardless of drag order.
    column: i32,
    /// `true` = small → large; `false` = large → small. Default
    /// is descending on Added so the most recent activity shows
    /// at the top of each group.
    ascending: bool,
}

impl Default for AppsSortState {
    fn default() -> Self {
        Self {
            column: 1,
            ascending: false,
        }
    }
}

/// Sort state for the Connections listview. Click a column header to
/// sort by it; click again to flip direction. `column == -1` means
/// "no sort" — rows stay in IP-Helper enumeration order (the default).
/// A fresh click starts descending, so clicking a Speed / Total header
/// puts the busiest connection at the top.
#[derive(Debug, Clone, Copy)]
struct NetworkSortState {
    column: i32,
    ascending: bool,
}

impl Default for NetworkSortState {
    fn default() -> Self {
        Self {
            column: -1,
            ascending: false,
        }
    }
}

/// Apps shows network rates and the names of adapters on live sockets.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct AppTraffic {
    rate: Traffic,
    interfaces: Vec<String>,
    // One or more live outbound connections to a configured local proxy.
    has_local_proxy: bool,
}

impl AppTraffic {
    fn measured(&self, speed: u64) -> Option<u64> {
        (speed != 0 || self.rate.scope != Scope::Incomplete).then_some(speed)
    }

    fn interface_label(&self) -> String {
        if self.has_local_proxy {
            let proxy = t!("rc_prompt.local_proxy");
            if self.interfaces.is_empty() {
                proxy.into_owned()
            } else {
                format!("{proxy} · {}", self.interfaces.join(", "))
            }
        } else if self.rate.scope == Scope::OnDevice {
            t!("column.loopback_only").into_owned()
        } else {
            self.interfaces.join(", ")
        }
    }
}

/// Win32 timer id used to drive Connections-tab live refresh.
/// Distinct from any IDC_* control id since Win32 routes timers
/// through the same WM_TIMER queue.
const TIMER_CONNECTIONS_REFRESH: usize = 9001;

/// Win32 timer id driving the Apps-tab live traffic/interface columns.
/// MUST be unique across all TIMER_* ids below (9002 collided with
/// TIMER_EVENT_DRAIN, which silently killed the event-drain / connect-
/// prompt pipeline). Keep this list collision-free.
const TIMER_APPS_REFRESH: usize = 9008;

/// Refresh interval for the Connections tab in milliseconds.
/// 2 seconds matches upstream's `_app_network_refresh_timer`.
const CONNECTIONS_REFRESH_MS: u32 = 2000;

/// Reference DPI (96 DPI = 100% scaling). Windows reports actual DPI
/// via `GetDpiForWindow`; we scale our hardcoded pixel values by
/// `actual_dpi / REFERENCE_DPI`. So a 900px-wide window at 225%
/// scaling becomes 900 * 2.25 = 2025px.
const REFERENCE_DPI: u32 = 96;

/// Logical (96-DPI) initial window dimensions. Real pixels are computed
/// in `create` once we know the monitor DPI. Width chosen to fit the
/// full toolbar (last button "Releases" ends around x=870 device px at
/// 96 DPI) plus the window's non-client frame on either side, with a
/// little margin so the toolbar doesn't wrap to a second row at the
/// default size.
const LOGICAL_INITIAL_W: i32 = 1024;
const LOGICAL_INITIAL_H: i32 = 600;

// Per-tab column definitions (localized title, creation-time width,
// alignment) now live in `gui::column_sizing` — one table shared by the
// listview creator, the DPI rescaler, and the diagnostics report, so a
// column added in one place cannot go missing in another. The widths
// there are the creation-time starting point; upstream-parity
// auto-sizing re-fits them to the actual header text on first paint.

/// Per-window state pointed to from `GWLP_USERDATA`. Holds the App
/// (heap-allocated by `gui::run`) plus cached child HWNDs and the
/// last-known DPI. We cache the toolbar/listview/status HWNDs to
/// avoid `GetDlgItem` lookups on every WM_SIZE.
struct PendingPrompt {
    id: u64,
    app: crate::profile::App,
    parent: HWND,
    queued_at: Option<std::time::Instant>,
    displayed_hash: Option<String>,
    remote: String,
    sound: bool,
}

/// A host link narrows one page by executable path. The ordinary search
/// remains intact so switching back restores the user's previous query.
struct HostView {
    slot: usize,
    path_key: String,
    name: String,
    previous_query: String,
}

struct WndState {
    app: Box<App>,
    startup: std::cell::RefCell<Option<startup::Check>>,
    grants: std::cell::RefCell<Vec<startup::Request>>,
    background_review: std::cell::RefCell<Option<startup::Review>>,
    unverified: std::cell::RefCell<std::collections::BTreeSet<std::path::PathBuf>>,
    /// HWND of the toolbar (the action-buttons row). Cached so
    /// `on_size` can MoveWindow it directly without `GetDlgItem`.
    toolbar: Cell<HWND>,
    /// HWND of the search edit. Lives directly under the toolbar.
    search: Cell<HWND>,
    /// HWND of the tab control. `Cell` because we set it in WM_CREATE
    /// from a `&WndState` (`GWLP_USERDATA` only hands us a `*const`).
    tab: Cell<HWND>,
    /// HWNDs of the eight tab listviews, in `TAB_LISTVIEW_IDS` order.
    listviews: [Cell<HWND>; 8],
    /// HWND of the status bar.
    status: Cell<HWND>,
    /// Monitor DPI as last reported by `GetDpiForWindow`. Cached so
    /// non-WM_DPICHANGED handlers can scale without another syscall.
    dpi: Cell<u32>,
    /// Cached HFONT for the system message font (Segoe UI 9pt on
    /// modern Windows). Loaded once at WM_CREATE and broadcast to
    /// every child via WM_SETFONT — `CreateWindowEx`-built
    /// controls otherwise default to the legacy bitmap "System"
    /// font and render without anti-aliasing.
    /// Deleted on WM_NCDESTROY.
    font: Cell<HFONT>,
    /// Current substring entered in the rebar's search edit. The
    /// populator helpers read this and skip rows whose name
    /// doesn't contain it (case-insensitive). Empty string = no
    /// filtering.
    search_text: std::cell::RefCell<String>,
    host_view: std::cell::RefCell<Option<HostView>>,
    /// Defer the first render and subsequent global search changes on hidden pages.
    rows_dirty: [Cell<bool>; TAB_LISTVIEW_IDS.len()],
    widths_dirty: [Cell<bool>; TAB_LISTVIEW_IDS.len()],
    /// Intrinsic widths at this DPI, independent of the current viewport.
    measured_widths: [std::cell::RefCell<Vec<i32>>; TAB_LISTVIEW_IDS.len()],

    // ---- WFP net-event subscription (M5.10 / M6.1) ----
    //
    // Drop order matters: `event_subscription` must drop BEFORE
    // `event_engine` so unsubscribe runs against a still-open
    // engine handle. Rust drops fields in declaration order,
    // hence subscription before rx before engine.
    event_subscription: std::cell::RefCell<Option<crate::wfp::events::EventSubscription>>,
    event_rx: std::cell::RefCell<Option<std::sync::mpsc::Receiver<crate::wfp::events::NetEvent>>>,
    /// Owner of the WFP engine handle the event subscription
    /// borrows from. `Option` because subscribe can fail (most
    /// commonly: not running as admin) and we want the GUI to
    /// keep working with an empty Packets log tab in that case.
    event_engine: std::cell::RefCell<Option<crate::wfp::WfpEngine>>,
    /// Capped ring of decoded events for the Packets log tab.
    /// New events get pushed at the back; if the buffer is full,
    /// the oldest is dropped. `EVENT_LOG_CAP` rows is enough to
    /// see recent activity without unbounded memory growth.
    event_log: std::cell::RefCell<std::collections::VecDeque<crate::wfp::events::NetEvent>>,
    /// Stable sequence numbers for ring entries, and the last rendered
    /// [head, end) range. Retained log rows keep their keys across evictions.
    log_head: Cell<usize>,
    rendered_log: Cell<(usize, usize)>,
    log_hosts_dirty: Cell<bool>,
    log_resolution: Cell<bool>,
    log_widths: std::cell::RefCell<super::column_sizing::LogWidths>,
    /// The connection snapshot most recently rendered on the Network
    /// tab. Populate stamps each row's lParam with its index into this
    /// Vec so a right-click can round-trip row → Connection (Fable #27).
    connections: std::cell::RefCell<Vec<super::connections::Connection>>,
    connections_dirty: Cell<bool>,
    connection_hosts_dirty: Cell<bool>,
    connection_resolution: Cell<bool>,
    /// IP Helper, adapter and process queries run on one background
    /// worker. None during native UI tests, which supply cached data.
    network_worker: std::cell::RefCell<
        Option<super::snapshot_worker::SnapshotWorker<super::network_snapshot::NetworkSnapshot>>,
    >,
    /// Latest complete observation, reused by sorting, DNS updates and
    /// tab switches without blocking the message loop or resampling rates.
    network_snapshot: std::cell::RefCell<super::network_snapshot::NetworkSnapshot>,
    /// Sort column/direction for the Connections listview (column
    /// header clicks). Default: unsorted (enumeration order).
    network_sort: Cell<NetworkSortState>,
    /// Per-app network rollup (aggregate speed + interfaces) keyed by
    /// the **ASCII-lowercased** full image path, feeding the Apps tab's
    /// Speed / Interface columns. Lowercased because `profile.apps[].path`
    /// is stored lowercase while `process_full_path` returns the OS's real
    /// casing, and Windows paths are case-insensitive — an exact `PathBuf`
    /// key would never match (same normalization as the rule/colorizer
    /// matching elsewhere). Refreshed on the apps-tab timer.
    app_traffic: std::cell::RefCell<std::collections::HashMap<String, AppTraffic>>,
    app_traffic_dirty: Cell<bool>,
    /// Per-process network meter (ETW Kernel-Network). Drives the Apps
    /// tab's Speed columns with real TCP+UDP throughput — unlike the
    /// per-connection ESTATS view it captures UDP (µTP torrents, etc.).
    /// `None` when the trace couldn't start (not elevated), in which case
    /// the Speed columns fall back to blank. Stops its session + thread
    /// on drop.
    net_meter: std::cell::RefCell<Option<super::net_meter::NetMeter>>,
    /// File-backed event log writer (M6.3). Lazily opens / rotates
    /// the on-disk log per `Settings.enable_log` + `log_path` +
    /// `log_size_limit`. Mirrors the in-memory `event_log` ring,
    /// but persists across app restarts.
    event_log_writer: std::cell::RefCell<super::event_log::EventLogWriter>,
    /// Suppress persistence notifications while applying a layout ourselves.
    applying_columns: Cell<bool>,
    /// LVM_SETITEMSTATE synchronously emits the same notification as a click.
    applying_checkbox: Cell<bool>,
    initializing: Cell<bool>,
    /// `filterId`s of every filter currently installed under
    /// amwall's `PROVIDER_KEY`. Drop-packet toast is gated on
    /// `event.filter_id ∈ this set` so we don't pop notifications
    /// for Windows Firewall / third-party WFP-provider drops.
    /// Populated at WM_CREATE and refreshed after every successful
    /// install / uninstall.
    amwall_filter_ids: std::cell::RefCell<std::collections::HashSet<u64>>,
    /// Known filter categories drive notification and file-log exclusions
    /// independently. Populated only by fresh installs
    /// (the startup-detection path can't recover categories from
    /// a previous session, so this stays empty until the user
    /// next clicks Enable filters).
    categorized_filter_ids: std::cell::RefCell<crate::install::CategorizedFilterIds>,
    /// Last observed WFP state. An unreadable provider is not evidence of an empty one.
    protection: Cell<Option<bool>>,
    policy_pending: Cell<bool>,
    /// None until this window has committed its own loopback policy.
    local_proxies: std::cell::RefCell<Option<crate::install::proxy::Endpoints>>,
    /// Cached SCM enumeration for the Apps → Services tab. Populated
    /// on WM_CREATE and refreshed by IDM_REFRESH (F5). Kept in
    /// memory so tab-switch + search-filter repaints don't re-walk
    /// SCM for every keystroke.
    services: std::cell::RefCell<Vec<super::services_enum::ServiceEntry>>,
    /// Cached registry walk of installed UWP packages for the Apps
    /// → UWP tab. Same population/refresh model as `services`.
    uwp_packages: std::cell::RefCell<Vec<super::uwp_enum::PackageEntry>>,
    /// Sort state for the Apps Profile tab, toggled by clicking
    /// a column header (LVN_COLUMNCLICK). Default: most-recent
    /// Added first, so the user sees fresh activity at the top
    /// of each group (especially "Blocked" once auto-cataloging
    /// of new drops lands in the next commit).
    apps_sort: Cell<AppsSortState>,
    /// Set of full image paths currently owning at least one
    /// active TCP / UDP connection. Refreshed periodically by
    /// the connections-tab timer; consumed by the apps-tab row
    /// colorizer to highlight "this app is talking right now"
    /// in pink.
    connected_paths: std::cell::RefCell<std::collections::HashSet<std::path::PathBuf>>,
    /// Cache of `WinVerifyTrust` results per binary path. Filled
    /// asynchronously by a background worker thread (see
    /// `signed_tx`). The colorizer takes a brief lock per row to
    /// read; missing entries paint as "not signed" until the
    /// worker fills them in. `Arc<Mutex<...>>` instead of
    /// `RefCell` because the worker writes from another thread.
    ///
    /// The `SignedInfo` value carries both the chain-valid bool
    /// (used by the row colorizer) and an optional signer-display
    /// name (filled when `Settings.use_certificates` is on,
    /// surfaced in App Properties / connect prompt / Connections
    /// "Signature" column). The pair lives in a single cache
    /// entry so we don't re-walk the trust state machine twice.
    signed_cache:
        std::sync::Arc<std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, SignedInfo>>>,
    /// Mirror of `Settings.use_certificates` shared with the
    /// signed worker. Atomic so the toggle handler can flip it
    /// without restarting the thread; the worker reads it
    /// per-path before deciding whether to extract the signer
    /// display name.
    use_certificates_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Sends file paths to the background WinVerifyTrust worker.
    /// `None` until the worker spawns at WM_CREATE; populator
    /// code enqueues every File-kind app path once.
    signed_tx: std::cell::RefCell<Option<std::sync::mpsc::Sender<std::path::PathBuf>>>,
    app_inventory: std::cell::RefCell<inventory::Entries>,
    inventory_checked: Cell<Option<std::time::Instant>>,
    families: std::cell::RefCell<Vec<families::Family>>,
    /// Same total as the Apps group headers. An expanded child is not another app.
    apps_top_level: Cell<i32>,
    expanded_families: std::cell::RefCell<std::collections::HashSet<std::path::PathBuf>>,
    package_icons: std::cell::RefCell<std::collections::HashMap<String, i32>>,
    inventory_job: std::cell::RefCell<Option<inventory::Job>>,
    /// Most recently right-clicked listview row, set on NM_RCLICK
    /// before the popup menu shows and consumed by the IDM_*
    /// handlers. None after the menu dismisses (or never opened).
    context_target: std::cell::RefCell<Option<super::apps_context_menu::ContextTarget>>,
    /// One live dialog per app. Closing without a decision leaves the app pending.
    pending_prompts:
        std::cell::RefCell<std::collections::HashMap<std::path::PathBuf, PendingPrompt>>,
    pending_upgrades: std::cell::RefCell<Vec<PendingUpgrade>>,
    next_prompt_id: Cell<u64>,
    /// Cached per-path icon indices into the system small-icon
    /// imagelist (same global imagelist Explorer uses). Filled
    /// lazily on first row-render and reused across repaints,
    /// so the populator pays the SHGetFileInfo cost once per
    /// distinct path per session.
    app_icon_cache: super::app_icons::IconCache,
    /// `true` once Shell_NotifyIcon(NIM_ADD) has accepted our
    /// tray icon. Gates NIM_MODIFY / NIM_DELETE so we don't
    /// double-add (which silently fails) or remove an icon we
    /// never registered.
    tray_added: Cell<bool>,
    /// Runtime ID of the registered "TaskbarCreated" broadcast.
    /// Cached at WM_CREATE so the wndproc can compare incoming
    /// messages against it cheaply (it's a per-process constant
    /// once registered).
    taskbar_created_msg: Cell<u32>,
    /// Reverse-DNS cache shared with the
    /// [`dns_resolve`](super::dns_resolve) worker thread.
    /// `Some(host)` = PTR record resolved; `None` = queried but
    /// no record / lookup failed (so the populator doesn't
    /// re-enqueue dead IPs every refresh). Only consulted when
    /// `Settings.use_network_resolution` is on; the worker
    /// itself runs unconditionally and is cheap while idle.
    dns_cache: std::sync::Arc<std::sync::Mutex<super::dns_resolve::DnsCacheMap>>,
    /// Sends new IPs to the DNS worker. `None` until the worker
    /// spawns at WM_CREATE.
    dns_tx: std::cell::RefCell<Option<std::sync::mpsc::Sender<std::net::IpAddr>>>,
}

impl WndState {
    fn filters_active(&self) -> bool {
        self.protection.get() == Some(true)
    }

    fn search_visible(&self, configured: bool) -> bool {
        configured || self.host_view.borrow().is_some() || !self.search_text.borrow().is_empty()
    }

    fn new(app: Box<App>) -> Self {
        Self::with_net_meter(app, super::net_meter::NetMeter::start())
    }

    fn with_net_meter(app: Box<App>, net_meter: Option<super::net_meter::NetMeter>) -> Self {
        Self {
            app,
            startup: Default::default(),
            grants: Default::default(),
            background_review: Default::default(),
            unverified: Default::default(),
            toolbar: Cell::new(HWND::default()),
            search: Cell::new(HWND::default()),
            tab: Cell::new(HWND::default()),
            listviews: [
                Cell::new(HWND::default()),
                Cell::new(HWND::default()),
                Cell::new(HWND::default()),
                Cell::new(HWND::default()),
                Cell::new(HWND::default()),
                Cell::new(HWND::default()),
                Cell::new(HWND::default()),
                Cell::new(HWND::default()),
            ],
            status: Cell::new(HWND::default()),
            dpi: Cell::new(REFERENCE_DPI),
            font: Cell::new(HFONT::default()),
            search_text: std::cell::RefCell::new(String::new()),
            host_view: Default::default(),
            rows_dirty: std::array::from_fn(|_| Cell::new(true)),
            widths_dirty: std::array::from_fn(|_| Cell::new(true)),
            measured_widths: Default::default(),
            event_subscription: std::cell::RefCell::new(None),
            event_rx: std::cell::RefCell::new(None),
            event_engine: std::cell::RefCell::new(None),
            event_log: std::cell::RefCell::new(std::collections::VecDeque::new()),
            log_head: Cell::new(0),
            rendered_log: Cell::new((0, 0)),
            log_hosts_dirty: Cell::new(false),
            log_resolution: Cell::new(false),
            log_widths: Default::default(),
            connections: std::cell::RefCell::new(Vec::new()),
            connections_dirty: Cell::new(true),
            connection_hosts_dirty: Cell::new(false),
            connection_resolution: Cell::new(false),
            network_worker: std::cell::RefCell::new(None),
            network_snapshot: std::cell::RefCell::new(
                super::network_snapshot::NetworkSnapshot::default(),
            ),
            network_sort: Cell::new(NetworkSortState::default()),
            app_traffic: std::cell::RefCell::new(std::collections::HashMap::new()),
            app_traffic_dirty: Cell::new(false),
            net_meter: std::cell::RefCell::new(net_meter),
            event_log_writer: std::cell::RefCell::new(super::event_log::EventLogWriter::new()),
            applying_columns: Cell::new(false),
            applying_checkbox: Cell::new(false),
            initializing: Cell::new(true),
            amwall_filter_ids: std::cell::RefCell::new(std::collections::HashSet::new()),
            categorized_filter_ids: std::cell::RefCell::new(
                crate::install::CategorizedFilterIds::default(),
            ),
            protection: Cell::new(None),
            policy_pending: Cell::new(false),
            local_proxies: std::cell::RefCell::new(None),
            services: std::cell::RefCell::new(Vec::new()),
            uwp_packages: std::cell::RefCell::new(Vec::new()),
            context_target: std::cell::RefCell::new(None),
            pending_prompts: std::cell::RefCell::new(std::collections::HashMap::new()),
            pending_upgrades: Default::default(),
            next_prompt_id: Cell::new(1),
            apps_sort: Cell::new(AppsSortState::default()),
            connected_paths: std::cell::RefCell::new(std::collections::HashSet::new()),
            signed_cache: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            use_certificates_flag: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            signed_tx: std::cell::RefCell::new(None),
            app_inventory: Default::default(),
            inventory_checked: Cell::new(None),
            families: Default::default(),
            apps_top_level: Cell::new(0),
            expanded_families: Default::default(),
            package_icons: Default::default(),
            inventory_job: Default::default(),
            tray_added: Cell::new(false),
            taskbar_created_msg: Cell::new(0),
            app_icon_cache: Default::default(),
            dns_cache: Default::default(),
            dns_tx: std::cell::RefCell::new(None),
        }
    }
}

/// Maximum number of events kept in `WndState.event_log`. Older
/// events are dropped as new ones arrive.
const EVENT_LOG_CAP: usize = 1000;

/// Win32 timer id for the event-drain pump. Picks up any
/// callback-pushed events from `event_rx` and appends them to
/// `event_log`, refreshing the listview if the Log tab is visible.
const TIMER_EVENT_DRAIN: usize = 9002;

/// Pick up first-connection events promptly and yield between bounded batches.
const EVENT_DRAIN_INTERVAL_MS: u32 = 100;
const EVENT_DRAIN_BATCH: usize = 256;

/// Periodic pump that scans `profile.apps` for entries whose
/// `timer` field has elapsed and rolls them back to `is_enabled
/// = false`. Mirrors upstream's "timed Allow" feature where the
/// user grants an app an N-minute window. 60-second tick is
/// coarse enough that idle CPU stays unmeasurable; finer
/// granularity isn't useful since timers are usually set in
/// minutes.
const TIMER_APP_EXPIRY: usize = 9005;
const TIMER_POLICY_RETRY: usize = 9010;
const TIMER_PROXY_CHECK: usize = 9011;
const PROXY_CHECK_MS: u32 = 5_000;


/// Save header changes after the native control finishes committing its order.
const TIMER_SAVE_COLUMNS: usize = 9009;
const WM_SAVE_COLUMN_LAYOUT: u32 = windows::Win32::UI::WindowsAndMessaging::WM_APP + 30;

/// use_hashes drift-enforcement tick id. Every 10 minutes (matching
/// upstream's app-monitor cadence, helper.c:1778) `check_hash_drift`
/// disables any enabled File app whose binary changed on disk and
/// rebuilds filters so the tampered binary loses its permit. Security
/// audit finding F.1.
const TIMER_HASH_CHECK: usize = 9007;
const HASH_CHECK_INTERVAL_MS: u32 = 10 * 60 * 1000;

/// Register the window class, create the main window, show it.
/// Ownership of `app` is transferred into the window's
/// `GWLP_USERDATA` and reclaimed on `WM_NCDESTROY`.
pub fn create(app: Box<App>, force_show: bool) -> Result<HWND, String> {
    unsafe {
        // ComCtl32 v6: tab/listview/status/toolbar/rebar all live in
        // comctl32 and need this initialiser before first use. The
        // application manifest pulls in v6 visual styles; this call
        // wakes each class up. Rebar (the M5.3 toolbar container) is
        // gated behind ICC_COOL_CLASSES, separate from ICC_BAR_CLASSES
        // which only covers toolbar/status/trackbar — easy to miss
        // until RB_INSERTBANDW silently fails.
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES | ICC_COOL_CLASSES,
        };
        if !InitCommonControlsEx(&icc).as_bool() {
            return Err("InitCommonControlsEx failed".into());
        }

        let hinstance = GetModuleHandleW(PCWSTR::null())
            .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance.into(),
            lpszClassName: CLASS_NAME,
            hCursor: LoadCursorW(None, IDC_ARROW)
                .map_err(|e| format!("LoadCursorW failed: {e}"))?,
            // COLOR_WINDOW + 1 — Win32's "use this system color as
            // the brush" idiom. The +1 is required by the API.
            hbrBackground: HBRUSH(6),
            ..Default::default()
        };
        let atom = RegisterClassExW(&wc);
        if atom == 0 {
            return Err("RegisterClassExW failed".into());
        }

        // Pull `start_minimized` before consuming `app` so we can
        // skip the SW_SHOW below and let the tray icon be the
        // sole entry point on first paint.
        let start_minimized = app.settings.borrow().start_minimized && !force_show;

        // Wrap the App in WndState and pass the raw pointer through
        // CreateWindowExW. Consumed by WM_NCCREATE; reclaimed by
        // WM_NCDESTROY.
        let state = Box::new(WndState::new(app));
        let state_ptr = Box::into_raw(state) as *mut std::ffi::c_void;

        // Initial size in logical pixels — Win32 will create the
        // window at system DPI. We re-apply per-monitor DPI scaling
        // in WM_CREATE/WM_SIZE.
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            CLASS_NAME,
            MAIN_WINDOW_TITLE,
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            LOGICAL_INITIAL_W,
            LOGICAL_INITIAL_H,
            None,
            HMENU::default(),
            hinstance,
            Some(state_ptr),
        );
        if hwnd.0 == 0 {
            // State leaked here, but we're failing creation entirely;
            // process exit reaps it.
            return Err("CreateWindowExW failed".into());
        }

        // Restore the saved window position + size before the window is
        // shown, so it appears where the user left it instead of at the
        // system default. No-op when nothing valid was saved (fresh
        // install) — the show block below then uses CW_USEDEFAULT.
        // Mirrors upstream simplewall `_r_window_restoreposition`
        // (main.c:2201). When starting minimized we still set the normal
        // rect (so a later restore-from-tray lands in the right spot) but
        // keep the window hidden.
        restore_window_placement(hwnd, start_minimized);

        // Tray icon is added during WM_CREATE so it's already
        // registered by the time we either show or hide the
        // window — keeps "Start minimized" honest (the user
        // sees the tray icon as soon as the process is up).
        let state = state_ref(hwnd).ok_or("Missing main window state")?;
        if start_minimized && state.tray_added.get() {
            // Don't paint the main window — the tray icon is
            // the only entry point until the user clicks it.
            // No SW_SHOW means the window never lands on the
            // taskbar in the first place.
            let _ = UpdateWindow(hwnd);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = UpdateWindow(hwnd);
        }
        // Starting hidden still needs the same checks. Never wait for a paint
        // message (or for a tray click) to start protecting a saved profile.
        start_session(hwnd, state)?;
        Ok(hwnd)
    }
}

/// Until a menu is attached, its creator owns it and any attached submenus.
struct OwnedMenu(HMENU);

impl Drop for OwnedMenu {
    fn drop(&mut self) {
        unsafe { let _ = windows::Win32::UI::WindowsAndMessaging::DestroyMenu(self.0); }
    }
}

fn attach_main_menu(hwnd: HWND) -> Result<(), String> {
    use windows::Win32::UI::WindowsAndMessaging::SetMenu;
    let root = build_main_menu().map_err(|e| format!("Create menu bar: {e}"))?;
    unsafe { SetMenu(hwnd, root.0) }.map_err(|e| format!("SetMenu: {e}"))?;
    // Windows now handles the menu keyboard loop and destroys the tree with the window.
    std::mem::forget(root);
    Ok(())
}

fn build_main_menu() -> windows::core::Result<OwnedMenu> {
    unsafe {
        let root = OwnedMenu(CreateMenu()?);
        let menu = root.0;
        // Native menu items size to their labels. One en on each side keeps
        // the hit areas spaced in proportion to the user's menu font.
        let heading = |text: &str| append_popup(menu, &format!("\u{2002}{text}\u{2002}"));

        // ---- File ----
        let file = heading(&t!("menu.file"))?;
        append_string(file, IDM_ADD_FILE, &t!("file.add_app"))?;
        append_separator(file)?;
        append_string(file, IDM_RELOAD_PROFILE, &t!("file.reload_profile"))?;
        append_string(file, IDM_IMPORT, &t!("file.import"))?;
        append_string(file, IDM_EXPORT, &t!("file.export"))?;
        append_separator(file)?;
        append_string(file, IDM_EXIT, &t!("file.exit"))?;

        // ---- Edit ----
        let edit = heading(&t!("menu.edit"))?;
        append_string(edit, IDM_SELECT_ALL, &t!("context.select_all"))?;
        append_separator(edit)?;
        append_string(edit, IDM_PURGE_UNUSED, &t!("edit.purge_unused"))?;
        append_string(edit, IDM_PURGE_MISSING, &t!("edit.purge_missing"))?;
        append_string(edit, IDM_PURGE_TIMERS, &t!("edit.purge_timers"))?;
        append_separator(edit)?;
        append_string(edit, IDM_TRAY_LOGSHOW, &t!("tooltip.open_log_file"))?;
        append_string(edit, IDM_LOGCLEAR, &t!("edit.clear_log"))?;
        append_separator(edit)?;
        append_string(edit, IDM_REFRESH, &t!("edit.refresh"))?;

        // ---- View ----
        let view = heading(&t!("menu.view"))?;
        append_string(view, IDM_AUTOSIZECOLUMNS_CHK, &t!("view.autosize_columns"))?;
        append_string(view, IDM_SHOWFILENAMESONLY_CHK, &t!("view.filenames_only"))?;
        append_string(view, IDM_SHOWSEARCHBAR_CHK, &t!("view.show_search"))?;
        append_separator(view)?;
        append_string(view, IDM_VIEW_DETAILS, &t!("view.layout_details"))?;
        append_string(view, IDM_VIEW_ICON, &t!("view.layout_icons"))?;
        append_string(view, IDM_VIEW_TILE, &t!("view.layout_tiles"))?;
        append_separator(view)?;
        append_string(view, IDM_SIZE_SMALL, &t!("view.icon_small"))?;
        append_string(view, IDM_SIZE_LARGE, &t!("view.icon_large"))?;
        append_string(view, IDM_SIZE_EXTRALARGE, &t!("view.icon_extralarge"))?;
        append_separator(view)?;
        append_string(view, IDM_FONT, &t!("view.font"))?;

        // ---- Help ----
        let help = heading(&t!("menu.help"))?;
        if super::update_check::configured() {
            append_string(help, IDM_RELEASES, &t!("tooltip.open_releases"))?;
        }
        append_string(help, IDM_CHECKUPDATES, &t!("help.check_updates"))?;
        append_string(help, IDM_ABOUT, &t!("help.about"))?;
        append_separator(help)?;
        append_string(help, IDM_EMERGENCY_RESET, &t!("help.emergency_reset"))?;

        Ok(root)
    }
}

unsafe fn append_string(menu: HMENU, id: u16, label: &str) -> windows::core::Result<()> {
    let buf = wide(label);
    unsafe { AppendMenuW(menu, MF_STRING, id as usize, PCWSTR(buf.as_ptr())) }
}

unsafe fn append_separator(menu: HMENU) -> windows::core::Result<()> {
    unsafe { AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null()) }
}

unsafe fn append_popup(parent: HMENU, label: &str) -> windows::core::Result<HMENU> {
    let child = OwnedMenu(unsafe { CreatePopupMenu()? });
    let handle = child.0;
    let buf = wide(label);
    unsafe { AppendMenuW(parent, MF_POPUP, handle.0 as usize, PCWSTR(buf.as_ptr()))? };
    std::mem::forget(child);
    Ok(handle)
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        m if m != 0 && m == super::single_instance::activation_message() => {
            super::window_state::show(hwnd);
            LRESULT(0)
        }
        WM_NCCREATE => {
            // CREATESTRUCTW.lpCreateParams holds the WndState pointer
            // we passed via lpParam. Park it into GWLP_USERDATA so
            // every later message can find it.
            let cs = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
            let state_ptr = cs.lpCreateParams;
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_CREATE => match on_create(hwnd) {
            Ok(()) => LRESULT(0),
            Err(e) => {
                eprintln!("amwall: WM_CREATE failed: {e}");
                LRESULT(-1)
            }
        },
        WM_SIZE => {
            on_size(hwnd);
            LRESULT(0)
        }
        WM_SAVE_COLUMN_LAYOUT => {
            if let Some(state) = unsafe { state_ref(hwnd) } {
                fit_cached_columns(state, wparam.0);
                remember_column_layout(state, wparam.0, false);
                unsafe {
                    SetTimer(hwnd, TIMER_SAVE_COLUMNS, 250, None);
                }
            }
            LRESULT(0)
        }
        WM_SHOWWINDOW => {
            // wparam=TRUE means we're becoming visible. The
            // listviews were ShowWindow(SW_SHOW)'d during WM_CREATE
            // (via on_tab_change) but their first WM_PAINT was
            // dropped because the parent was still hidden — so
            // re-trigger the active-listview reveal now that the
            // parent is up. Idempotent: subsequent visibility
            // changes (minimize/restore) just re-show the same lv.
            if wparam.0 != 0 {
                on_tab_change(hwnd);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_NOTIFY => {
            let nmhdr = unsafe { &*(lparam.0 as *const NMHDR) };
            if let Some(state) = unsafe { state_ref(hwnd) } {
                if state.startup.borrow().is_some() {
                    if let Some(result) = startup::guard_notification(state, nmhdr, lparam) {
                        return result;
                    }
                }
            }
            if nmhdr.code == NM_CUSTOMDRAW && nmhdr.idFrom == IDC_LOG as usize {
                use windows::Win32::UI::Controls::{CDDS_POSTPAINT, CDRF_NOTIFYPOSTPAINT};
                if let Some(state) = unsafe { state_ref(hwnd) } {
                    let draw = unsafe { &*(lparam.0 as *const NMLVCUSTOMDRAW) };
                    let lv = nmhdr.hwndFrom;
                    if lv == state.listviews[7].get() && lv.0 != 0 {
                        match draw.nmcd.dwDrawStage {
                            CDDS_PREPAINT if unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0 == 0 => {
                                return LRESULT(CDRF_NOTIFYPOSTPAINT as isize);
                            }
                            CDDS_POSTPAINT => {
                                super::theme::paint_empty_message(lv, draw.nmcd.hdc, &t!(empty_log_message(state)));
                            }
                            _ => {}
                        }
                    }
                }
                return LRESULT(CDRF_DODEFAULT as isize);
            }
            // TCN_SELCHANGE: user clicked a different tab — show
            // the matching listview, hide the others.
            if nmhdr.idFrom == IDC_TAB as usize && nmhdr.code == TCN_SELCHANGE {
                on_tab_change(hwnd);
            }
            // RBN_HEIGHTCHANGE: the rebar's overall height grew
            // or shrank — typically because the toolbar's
            // TBSTYLE_WRAPABLE wrapped buttons to a new row. Re-
            // run on_size so the tab control + listview shift
            // down (or up) to match the new rebar height. Without
            // this the wrapped second row of buttons paints over
            // whatever sits below the rebar.
            if nmhdr.code == windows::Win32::UI::Controls::RBN_HEIGHTCHANGE {
                on_size(hwnd);
            }
            // TBN_GETINFOTIPW: toolbar wants tooltip text for a
            // button. Describe the action, leaving the current state on the button.
            if nmhdr.code == TBN_GETINFOTIPW {
                let info = unsafe { &mut *(lparam.0 as *mut NMTBGETINFOTIPW) };
                fill_toolbar_tooltip(hwnd, info);
            }
            if nmhdr.idFrom == IDC_APPS_PROFILE as usize
                && matches!(nmhdr.code, windows::Win32::UI::Controls::NM_CLICK | NM_DBLCLK)
            {
                let activate = unsafe { &*(lparam.0 as *const NMITEMACTIVATE) };
                if let Some(state) = unsafe { state_ref(hwnd) } {
                    let double = nmhdr.code == NM_DBLCLK;
                    if families::click(state, activate, double) || !double {
                        return LRESULT(0);
                    }
                    if let Some(path) = host_row_path(state, activate.iItem) {
                        show_host_view(hwnd, state, &path, IDC_NETWORK);
                    }
                }
            }
            // NM_DBLCLK on the User rules listview opens the rule
            // editor for the clicked row.
            if nmhdr.idFrom == IDC_RULES_CUSTOM as usize && nmhdr.code == NM_DBLCLK {
                on_edit_selected_rule(hwnd);
            }
            // NM_RCLICK on any of the Apps tabs (Profile / Service /
            // UWP) shows the right-click context menu (M5.4c).
            if nmhdr.code == NM_RCLICK
                && (nmhdr.idFrom == IDC_APPS_PROFILE as usize
                    || nmhdr.idFrom == IDC_APPS_SERVICE as usize
                    || nmhdr.idFrom == IDC_APPS_UWP as usize)
            {
                let activate = unsafe { &*(lparam.0 as *const NMITEMACTIVATE) };
                on_apps_context_menu(hwnd, nmhdr.idFrom as i32, activate);
            }
            // NM_RCLICK on a Rules tab (Blocklist / System / Custom)
            // shows the Rules context menu (Fable #27).
            if nmhdr.code == NM_RCLICK
                && (nmhdr.idFrom == IDC_RULES_BLOCKLIST as usize
                    || nmhdr.idFrom == IDC_RULES_SYSTEM as usize
                    || nmhdr.idFrom == IDC_RULES_CUSTOM as usize)
            {
                let activate = unsafe { &*(lparam.0 as *const NMITEMACTIVATE) };
                on_rules_context_menu(hwnd, nmhdr.idFrom as i32, activate);
            }
            // NM_RCLICK on the Network / Log tabs (Fable #27 parts 2/3).
            if nmhdr.code == NM_RCLICK && nmhdr.idFrom == IDC_NETWORK as usize {
                let activate = unsafe { &*(lparam.0 as *const NMITEMACTIVATE) };
                on_network_context_menu(hwnd, activate);
            }
            if nmhdr.code == NM_RCLICK && nmhdr.idFrom == IDC_LOG as usize {
                let activate = unsafe { &*(lparam.0 as *const NMITEMACTIVATE) };
                on_log_context_menu(hwnd, activate);
            }
            if nmhdr.code == NM_CUSTOMDRAW && nmhdr.idFrom == IDC_NETWORK as usize {
                if let Some(state) = unsafe { state_ref(hwnd) } {
                    return on_connection_custom_draw(state, lparam);
                }
            }
            // NM_CUSTOMDRAW on the Apps tabs — pick a row
            // background color per upstream simplewall's
            // highlighting scheme. pick_app_row_color drives all
            // categories from the (Fable #31) Highlighting settings
            // page: Invalid / Connection / Signed / Undelete / System
            // are live; Pico is reserved (not path-detectable) and
            // Special applies only to Rules/Net/Log rows (not colorized).
            if nmhdr.code == NM_CUSTOMDRAW
                && (nmhdr.idFrom == IDC_APPS_PROFILE as usize
                    || nmhdr.idFrom == IDC_APPS_SERVICE as usize
                    || nmhdr.idFrom == IDC_APPS_UWP as usize)
            {
                return on_apps_custom_draw(hwnd, lparam, nmhdr.idFrom as i32);
            }
            // LVN_COLUMNCLICK on the Apps Profile listview
            // toggles sort. iSubItem on NMLISTVIEW carries the
            // column index. Repeating click on the same column
            // flips ascending/descending; clicking a different
            // column resets to descending (so most-recent-first
            // is the default for Added).
            if nmhdr.code == LVN_COLUMNCLICK && nmhdr.idFrom == IDC_APPS_PROFILE as usize {
                let nmlv =
                    unsafe { &*(lparam.0 as *const windows::Win32::UI::Controls::NMLISTVIEW) };
                on_apps_column_click(hwnd, nmlv.iSubItem);
            }
            // LVN_COLUMNCLICK on the Connections listview sorts by the
            // clicked column (toggling direction on repeat clicks). Lets
            // the user rank by download / upload / total to surface the
            // busiest connections.
            if nmhdr.code == LVN_COLUMNCLICK && nmhdr.idFrom == IDC_NETWORK as usize {
                let nmlv =
                    unsafe { &*(lparam.0 as *const windows::Win32::UI::Controls::NMLISTVIEW) };
                on_network_column_click(hwnd, nmlv.iSubItem);
            }
            // Apps tab keyboard shortcuts (Ctrl+A select all,
            // Del bulk delete from profile).
            if nmhdr.code == LVN_KEYDOWN
                && (nmhdr.idFrom == IDC_APPS_PROFILE as usize
                    || nmhdr.idFrom == IDC_APPS_SERVICE as usize
                    || nmhdr.idFrom == IDC_APPS_UWP as usize)
            {
                let kd = unsafe { &*(lparam.0 as *const NMLVKEYDOWN) };
                let id = nmhdr.idFrom as i32;
                if kd.wVKey == VK_DELETE.0 {
                    on_apps_delete_selected(hwnd, id);
                } else if kd.wVKey == ('A' as u16) && ctrl_is_down() {
                    on_apps_select_all(hwnd, id);
                }
            }
            // LVN_ITEMCHANGED: checkbox state-image change on an
            // Apps / Rules listview. We discriminate user clicks
            // from our own populate inserts via the old-state-image
            // value: a fresh insert lands with old state image = 0
            // ("no state"), whereas a real click flips from 1<->2.
            // Without this gate, every populator round-trip would
            // re-fire the toggle handler and instantly re-write
            // settings / overrides we just rendered from.
            if nmhdr.code == LVN_ITEMCHANGED
                && (nmhdr.idFrom == IDC_APPS_PROFILE as usize
                    || nmhdr.idFrom == IDC_APPS_SERVICE as usize
                    || nmhdr.idFrom == IDC_APPS_UWP as usize
                    || nmhdr.idFrom == IDC_RULES_BLOCKLIST as usize
                    || nmhdr.idFrom == IDC_RULES_SYSTEM as usize
                    || nmhdr.idFrom == IDC_RULES_CUSTOM as usize)
            {
                let nmlv =
                    unsafe { &*(lparam.0 as *const windows::Win32::UI::Controls::NMLISTVIEW) };
                let old_image = (nmlv.uOldState & LVIS_STATEIMAGEMASK.0) >> 12;
                let new_image = (nmlv.uNewState & LVIS_STATEIMAGEMASK.0) >> 12;
                // Ignore insertion/deletion transitions involving state 0.
                // Programmatic checkbox writes also have an explicit guard.
                let is_user_click = matches!((old_image, new_image), (1, 2) | (2, 1));
                if is_user_click {
                    let new_checked = new_image == 2;
                    on_listview_checkbox_toggle(hwnd, nmhdr.idFrom as i32, nmlv.iItem, new_checked);
                }
            }
            // Delete key on the User rules listview removes the
            // selected row (with confirm).
            if nmhdr.idFrom == IDC_RULES_CUSTOM as usize && nmhdr.code == LVN_KEYDOWN {
                let kd = unsafe { &*(lparam.0 as *const NMLVKEYDOWN) };
                if kd.wVKey == VK_DELETE.0 {
                    on_delete_selected_rule(hwnd);
                }
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 as u32) & 0xFFFF;
            let notif = ((wparam.0 as u32) >> 16) & 0xFFFF;
            on_command(hwnd, id, notif);
            LRESULT(0)
        }
        WM_DPICHANGED => {
            on_dpi_changed(hwnd, wparam, lparam);
            LRESULT(0)
        }
        m if m == super::notification::WM_USER_TOAST_MOVED => {
            on_toast_moved(hwnd, wparam, lparam);
            LRESULT(0)
        }
        m if m == super::connect_dialog::WM_USER_CONNECT_ALLOW => {
            on_connect_allow(hwnd, wparam);
            LRESULT(0)
        }
        m if m == super::connect_dialog::WM_USER_CONNECT_BLOCK => {
            on_connect_block(hwnd, wparam);
            LRESULT(0)
        }
        m if m == super::connect_dialog::WM_USER_CONNECT_PROMPT_SHOWN => {
            if let Some(state) = unsafe { state_ref(hwnd) } {
                on_connect_prompt_shown(hwnd, state, wparam);
            }
            LRESULT(0)
        }
        m if m == super::connect_dialog::WM_USER_CONNECT_PROMPT_CLOSED => {
            on_connect_prompt_closed(hwnd, wparam);
            LRESULT(0)
        }
        m if m == super::update_check::WM_USER_UPDATE_AVAILABLE => {
            on_update_available(hwnd, wparam);
            LRESULT(0)
        }
        m if m == super::update_check::WM_USER_UPDATE_UPTODATE => {
            on_update_uptodate(hwnd, wparam);
            LRESULT(0)
        }
        m if m == super::update_check::WM_USER_UPDATE_ERROR => {
            on_update_error(hwnd);
            LRESULT(0)
        }
        m if m == super::tray::WM_USER_TRAYICON => {
            on_tray_message(hwnd, lparam);
            LRESULT(0)
        }
        m if m == WM_USER_SIGNED_REFRESH => {
            // Color changes need a paint, not a destructive row rebuild.
            if let Some(state) = unsafe { state_ref(hwnd) } {
                repaint_active_apps_listview(hwnd, state);
            }
            LRESULT(0)
        }
        m if m == super::network_snapshot::READY => {
            if let Some(state) = unsafe { state_ref(hwnd) } {
                render_ready_network_snapshot(hwnd, state);
            }
            LRESULT(0)
        }
        m if m == super::dns_resolve::WM_USER_DNS_REFRESH => {
            // DNS worker resolved a batch of hostnames; if the
            // Connections tab is visible re-populate so the new
            // names appear in the Host columns. Tab indices 6 +
            // 7 are Connections + Log; both consume hostnames.
            if let Some(state) = unsafe { state_ref(hwnd) } {
                state.log_hosts_dirty.set(true);
                state.connection_hosts_dirty.set(true);
                let tab = state.tab.get();
                if tab.0 != 0 {
                    let sel = unsafe { SendMessageW(tab, TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0
                        as isize;
                    if sel == 6 {
                        populate_connections_tab(state);
                    } else if sel == 7 {
                        populate_log_tab(state);
                    }
                }
            }
            LRESULT(0)
        }
        windows::Win32::UI::WindowsAndMessaging::WM_TIMECHANGE => {
            if let Some(state) = unsafe { state_ref(hwnd) } {
                reconcile_timers(hwnd, state);
            }
            LRESULT(0)
        }
        windows::Win32::UI::WindowsAndMessaging::WM_POWERBROADCAST => {
            if matches!(wparam.0, 7 | 18) {
                if let Some(state) = unsafe { state_ref(hwnd) } {
                    reconcile_timers(hwnd, state);
                }
            }
            LRESULT(1)
        }
        windows::Win32::UI::WindowsAndMessaging::WM_SETTINGCHANGE => {
            // Do not rebuild inside a synchronous system-wide broadcast.
            if unsafe { state_ref(hwnd) }.is_some_and(|s| s.local_proxies.borrow().is_some()) {
                unsafe { SetTimer(hwnd, TIMER_PROXY_CHECK, 150, None); }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_TIMER => {
            if let Some(state) = unsafe { state_ref(hwnd) } {
                if state.startup.borrow().is_some() {
                    match wparam.0 {
                        TIMER_EVENT_DRAIN => {
                            // The WFP subscription continues to queue events. Do not
                            // change the profile or show a prompt for a stale row.
                            startup::poll(hwnd, state);
                            inventory::drain(state);
                            return LRESULT(0);
                        }
                        TIMER_HASH_CHECK | TIMER_POLICY_RETRY | TIMER_PROXY_CHECK => return LRESULT(0),
                        _ => {}
                    }
                }
            }
            if wparam.0 == TIMER_SAVE_COLUMNS {
                unsafe {
                    let _ = KillTimer(hwnd, TIMER_SAVE_COLUMNS);
                }
                if let Some(state) = unsafe { state_ref(hwnd) } {
                    let path = state.app.settings_path.borrow().clone();
                    if let Err(e) = state.app.settings.borrow().save(&path) {
                        eprintln!("amwall: column layout: settings save failed: {e}");
                    }
                }
            } else if matches!(wparam.0, TIMER_CONNECTIONS_REFRESH | TIMER_APPS_REFRESH) {
                if let Some(state) = unsafe { state_ref(hwnd) } {
                    render_ready_network_snapshot(hwnd, state);
                    request_network_snapshot(state);
                }
            } else if wparam.0 == TIMER_EVENT_DRAIN {
                if let Some(state) = unsafe { state_ref(hwnd) } {
                    startup::poll_grants(hwnd, state);
                    startup::collect_background(state);
                    drain_events(hwnd, state);
                    inventory::drain(state);
                    inventory::tick(state);
                }
            } else if wparam.0 == TIMER_PROXY_CHECK {
                if let Some(state) = unsafe { state_ref(hwnd) } {
                    check_proxy_settings(hwnd, state);
                }
            } else if wparam.0 == TIMER_POLICY_RETRY {
                unsafe { let _ = KillTimer(hwnd, TIMER_POLICY_RETRY); }
                if let Some(state) = unsafe { state_ref(hwnd) } {
                    if state.policy_pending.get() && state.filters_active() {
                        startup::retry(hwnd, state);
                    }
                }
            } else if wparam.0 == TIMER_APP_EXPIRY {
                if let Some(state) = unsafe { state_ref(hwnd) } {
                    expire_timed_apps(hwnd, state);
                }
            } else if wparam.0 == TIMER_HASH_CHECK {
                if let Some(state) = unsafe { state_ref(hwnd) } {
                    check_hash_drift(hwnd, state, false);
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            // X / Alt+F4 hides to the tray instead of exiting,
            // matching simplewall's behavior. The user keeps
            // IDM_EXIT (File → Exit, Ctrl+Q, tray "Exit amwall")
            // as the real quit path. Without a tray icon the window
            // must stay reachable, so use the usual exit confirmation.
            if let Some(state) = unsafe { state_ref(hwnd) } {
                if state.tray_added.get() {
                    super::window_state::hide(hwnd);
                } else {
                    on_exit(hwnd);
                }
                return LRESULT(0);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_DESTROY => {
            super::connect_dialog::shutdown();
            // Tear down the tray icon before quitting so the
            // notification area doesn't keep a stale slot for
            // the dead HWND until the user hovers over it.
            if let Some(state) = unsafe { state_ref(hwnd) } {
                if state.tray_added.get() {
                    super::tray::remove(hwnd);
                    state.tray_added.set(false);
                }
            }
            post_quit(0);
            LRESULT(0)
        }
        WM_NCDESTROY => {
            // Reclaim WndState so it (and the App inside) drops.
            let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut WndState;
            if !raw.is_null() {
                unsafe {
                    let state = Box::from_raw(raw);
                    let f = state.font.get();
                    if !f.is_invalid() {
                        let _ = DeleteObject(f);
                    }
                    drop(state);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        _ => {
            // explorer.exe restart broadcast — re-register the
            // tray icon since the previous notification area is
            // gone. Cached registered-message id lives on
            // `state.taskbar_created_msg`.
            if let Some(state) = unsafe { state_ref(hwnd) } {
                let tcm = state.taskbar_created_msg.get();
                if tcm != 0 && msg == tcm {
                    state.tray_added.set(false);
                    let active = state.protection.get();
                    if super::tray::add(hwnd, active) {
                        state.tray_added.set(true);
                    }
                    return LRESULT(0);
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

/// Handle a tray-icon callback message. lparam's LOWORD carries
/// the underlying mouse / keyboard event the shell observed.
/// `tray_single_click` decides which gesture toggles the window:
///  - true (new profiles): single-click toggles, double-click is a no-op (the
///    second click of a double-click also dispatches WM_LBUTTONUP,
///    so the toggle just bounces back to the previous state — the
///    user effectively sees nothing happen).
///  - false: single-click only
///    foregrounds the window (when visible); double-click toggles.
///
/// Right-click always pops the context menu.
fn on_tray_message(hwnd: HWND, lparam: LPARAM) {
    use windows::Win32::UI::WindowsAndMessaging::{
        IsWindowVisible, SetForegroundWindow, WM_CONTEXTMENU, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
        WM_RBUTTONUP,
    };
    let event = (lparam.0 as u32) & 0xFFFF;
    // A wizard or confirmation dialog owns input, even when the tray
    // icon has already been published.
    if !unsafe { windows::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled(hwnd) }.as_bool() {
        return;
    }
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let single_click = state.app.settings.borrow().tray_single_click;
    match event {
        WM_LBUTTONUP => {
            if single_click {
                super::tray::toggle_main_window(hwnd);
            } else if unsafe { IsWindowVisible(hwnd).as_bool() } {
                unsafe {
                    let _ = SetForegroundWindow(hwnd);
                }
            }
        }
        WM_LBUTTONDBLCLK if !single_click => {
            super::tray::toggle_main_window(hwnd);
        }
        WM_RBUTTONUP | WM_CONTEXTMENU => {
            let tray_state = {
                let s = state.app.settings.borrow();
                super::tray::TrayMenuState {
                    checking: state.startup.borrow().is_some(),
                    enabling: startup::enabling(state),
                    protection: state.protection.get(),
                    enable_notifications: s.enable_notifications,
                    error_log_exists: error_log_target().is_file(),
                }
            };
            super::tray::show_context_menu(hwnd, &tray_state);
        }
        _ => {}
    }
}

/// `WM_CREATE`: build the tab control, the eight tab listviews, and
/// the status bar; populate the User rules tab from
/// `app.profile.custom_rules`.
fn on_create(hwnd: HWND) -> Result<(), String> {
    let state = unsafe { state_ref(hwnd) }.ok_or("WndState missing in WM_CREATE")?;
    create_controls(hwnd, state)?;
    initialize_protection_and_events(hwnd, state);

    // Publish the observed state before any full-file reads. The tray is
    // also the only visible surface for a minimized sign-in launch.
    state.taskbar_created_msg.set(super::tray::taskbar_created_message());
    state.tray_added.set(super::tray::add(hwnd, state.protection.get()));
    Ok(())
}

fn create_controls(hwnd: HWND, state: &WndState) -> Result<(), String> {
    // Pick up the actual DPI now that we have an HWND. M5.2 applies
    // it once at create + WM_SIZE; full WM_DPICHANGED handling
    // (window-rect adjust on monitor change) is M5.9 polish.
    let dpi = unsafe { GetDpiForWindow(hwnd) };
    state.dpi.set(if dpi == 0 { REFERENCE_DPI } else { dpi });

    attach_main_menu(hwnd)?;
    // The menu occupies the non-client area. The toolbar starts below it.
    let Toolbar { toolbar, search } = toolbar::create(hwnd, state.dpi.get())?;
    state.toolbar.set(toolbar);
    state.search.set(search);

    // Tab control — listviews are siblings, not children.
    let tab = create_tab_control(hwnd)?;
    state.tab.set(tab);
    insert_tabs(tab)?;

    // Per-tab listviews. Created in TAB_LISTVIEW_IDS order, all
    // hidden initially; the `on_tab_change` call at the end shows
    // the one matching the selected tab.
    //
    // Give the header a usable initial rectangle before inserting columns;
    // the first layout pass below sizes every view to the tab content area.
    for (slot, &id) in TAB_LISTVIEW_IDS.iter().enumerate() {
        let lv = create_tab_listview(hwnd, id)?;
        unsafe {
            let _ = MoveWindow(lv, 0, 0, 800, 600, false);
        }
        configure_listview(lv, id, state.dpi.get())?;
        if !unsafe {
            windows::Win32::UI::Shell::SetWindowSubclass(lv, Some(listview_header_proc), 1, 0)
        }
        .as_bool()
        {
            return Err("Could not attach column layout notifications".into());
        }
        state.listviews[slot].set(lv);
        if let Some(layout) = state.app.settings.borrow().column_layouts[slot].clone() {
            state.applying_columns.set(true);
            layout.apply(lv, listview_column_count(lv) as usize, state.dpi.get());
            state.applying_columns.set(false);
        }
    }

    // Status bar at the bottom. Two parts: filter state, item count.
    let status = create_status_bar(hwnd)?;
    state.status.set(status);
    set_status_text(status, 0, &t!("status.filters_unknown"));
    set_status_text(status, 1, "");

    // Apply persisted UI settings: menu checks + always-on-top +
    // search-bar visibility. After this the window mirrors what
    // the user left set last time.
    apply_initial_settings(hwnd, state);

    // Bind the system message font (Segoe UI 9pt + ClearType on
    // Windows 10/11) to every child created so far — toolbar
    // buttons, tab labels, listview items, status-bar text. Modal
    // dialogs handle this via DS_SHELLFONT in their templates;
    // raw CreateWindowEx-built controls need WM_SETFONT.
    // Persisted user choice (View → Font…) wins over the system
    // message font. Falls back when the saved face is empty
    // (default install) or load_named_font returns None (face
    // uninstalled since last save).
    let font = {
        let s = state.app.settings.borrow();
        super::font::load_named_font(&s.font_face, s.font_height)
            .unwrap_or_else(super::font::load_message_font)
    };
    state.font.set(font);
    super::font::apply_recursive(hwnd, font);

    // Triggers on_size (which lays out children) and on_tab_change.
    state.initializing.set(false);
    on_size(hwnd);
    on_tab_change(hwnd);
    Ok(())
}

fn start_session(hwnd: HWND, state: &WndState) -> Result<(), String> {
    let ready = maybe_run_first_run_wizard(hwnd, state);
    unsafe {
        if SetTimer(hwnd, TIMER_EVENT_DRAIN, EVENT_DRAIN_INTERVAL_MS, None) == 0 {
            return Err("Could not start the event timer".into());
        }
        // use_hashes drift enforcement, every 10 min (check_hash_drift
        // no-ops when use_hashes is off). Security audit finding F.1.
        SetTimer(hwnd, TIMER_HASH_CHECK, HASH_CHECK_INTERVAL_MS, None);
    }

    // A pending migration must not trigger automatic installation.
    // Existing filters still need their normal integrity checks.
    if ready || state.filters_active() {
        expire_timed_apps(hwnd, state);
        startup::begin(hwnd, state, ready);
    }

    // Spawn the WinVerifyTrust background worker so the apps-
    // tab signed-row colorizer can fill its cache without
    // blocking the GUI thread. Stores the sender on `state` so
    // populator code can enqueue paths.
    state.use_certificates_flag.store(
        state.app.settings.borrow().use_certificates,
        std::sync::atomic::Ordering::Relaxed,
    );
    let tx = spawn_signed_worker(
        hwnd,
        state.signed_cache.clone(),
        state.use_certificates_flag.clone(),
    );
    *state.signed_tx.borrow_mut() = Some(tx);
    inventory::start(state);

    // Reverse-DNS worker: fills `dns_cache` on a background
    // thread and pings the GUI back via WM_USER_DNS_REFRESH after
    // each batch. Only consulted when
    // `Settings.use_network_resolution` is on, but always alive
    // so toggling the setting from off→on doesn't need a respawn.
    let dns_tx = super::dns_resolve::spawn_worker(hwnd, state.dns_cache.clone());
    *state.dns_tx.borrow_mut() = Some(dns_tx);
    start_network_worker(hwnd, state);

    Ok(())
}

/// Only a fresh, inactive installation is eligible for automatic discovery.
fn maybe_run_first_run_wizard(hwnd: HWND, state: &WndState) -> bool {
    use super::first_run_wizard::Choice;
    if state.app.settings.borrow().first_run_done || state.filters_active() {
        return true;
    }
    let path = state.app.profile_path.borrow().clone();
    let migration = crate::storage::is_new(&path).and_then(|fresh| {
        if fresh {
            super::first_run_wizard::maybe_run(hwnd)
        } else {
            Ok(Choice::NotApplicable)
        }
    });
    match migration {
        Ok(Choice::Imported(profile)) => {
            if let Err(error) = crate::profile::save_user(&path, &profile) {
                super::report_profile_error(hwnd, &error, false);
                return false;
            }
            state.app.profile.replace(profile);
            refresh_profile_views(hwnd, state);
            set_status_text(state.status.get(), 0, &t!("status.imported_simplewall"));
        }
        Ok(Choice::StartFresh | Choice::NotApplicable) => {}
        Ok(Choice::Skipped) => return false,
        Err(error) => {
            super::report_profile_error(hwnd, &error, false);
            return false;
        }
    }
    state.app.settings.borrow_mut().first_run_done = true;
    let path = state.app.settings_path.borrow().clone();
    let result = state.app.settings.borrow().save(&path);
    if let Err(error) = result {
        state.app.settings.borrow_mut().first_run_done = false;
        eprintln!("AskWall: cannot persist first-run state: {error}");
        set_status_text(state.status.get(), 0, &t!("status.autosave_failed"));
        return false;
    }
    true
}

/// Probe installed filters even when Windows rejects the event subscription.
fn initialize_protection_and_events(hwnd: HWND, state: &WndState) {
    let engine = match crate::wfp::WfpEngine::open() {
        Ok(e) => e,
        Err(e) => {
            publish_filter_probe(hwnd, state, Err(e));
            return;
        }
    };
    publish_filter_probe(hwnd, state, engine.enumerate_filter_ids_for_provider(&crate::install::PROVIDER_KEY));
    match crate::wfp::events::subscribe(&engine) {
        Ok((sub, rx)) => {
            *state.event_subscription.borrow_mut() = Some(sub);
            *state.event_rx.borrow_mut() = Some(rx);
            *state.event_engine.borrow_mut() = Some(engine);
        }
        Err(e) => {
            eprintln!("amwall: net-event subscribe failed (admin may be required): {e}");
            if state.protection.get().is_some() { note_events_unavailable(state); }
            // Drop the engine — no subscription means no point
            // holding it open.
        }
    }
}

/// Surface a net-event subscribe failure in the status bar. Without an
/// event feed the Packets log stays empty and no connection toasts fire,
/// but the log / notification toggles still look active -- so a silent
/// stderr-only failure leaves the user believing amwall is watching
/// traffic when it isn't. Fable sweep finding #16.
fn note_events_unavailable(state: &WndState) {
    set_status_text(state.status.get(), 0, &t!("status.events_unavailable"));
}

fn publish_protection(hwnd: HWND, state: &WndState, active: Option<bool>) {
    state.protection.set(active);
    if active != Some(true) { state.pending_upgrades.borrow_mut().clear(); }
    if active == Some(false) {
        track_proxy_settings(hwnd, state, None);
    }
    sync_toolbar_switches(state);
    update_titlebar_icon(hwnd, state.filters_active());
    for lv in &state.listviews[..3] {
        if lv.get().0 != 0 {
            refresh_apps_group_headers(lv.get(), state.filters_active());
        }
    }
    set_status_text(state.status.get(), 0, &t!(super::protection_status_key(active)));
}

fn publish_filter_probe(
    hwnd: HWND,
    state: &WndState,
    result: Result<Vec<u64>, crate::wfp::WfpError>,
) {
    let active = match result {
        Ok(ids) => {
            let active = !ids.is_empty();
            *state.amwall_filter_ids.borrow_mut() = ids.into_iter().collect();
            Some(active)
        }
        Err(error) => {
            eprintln!("AskWall: cannot verify installed filters: {error}");
            None
        }
    };
    publish_protection(hwnd, state, active);
    // Changes saved while the state was unreadable can only use the existing
    // retry path after an active policy has actually been observed.
    if state.policy_pending.get() && active.is_some() {
        mark_policy_pending(hwnd, state, state.filters_active());
    }
}

/// Swap the window's title-bar icon between the active (color)
/// and inactive (monochrome) forms whenever filter state
/// changes. Mirrors upstream simplewall's "fire icon goes gray
/// when filters are off" cue. Both icons are embedded in the
/// .rc as resources `1` and `2`; we LoadIcon at swap time
/// rather than caching since this fires at most once per user
/// click.
fn update_titlebar_icon(hwnd: HWND, active: bool) {
    use windows::Win32::UI::WindowsAndMessaging::{ICON_BIG, ICON_SMALL, LoadIconW, WM_SETICON};
    let hi =
        match unsafe { windows::Win32::System::LibraryLoader::GetModuleHandleW(PCWSTR::null()) } {
            Ok(h) => h,
            Err(_) => return,
        };
    let res_id = if active { 1usize } else { 2usize };
    let icon = match unsafe { LoadIconW(hi, PCWSTR(res_id as *const u16)) } {
        Ok(i) => i,
        Err(_) => return,
    };
    unsafe {
        SendMessageW(
            hwnd,
            WM_SETICON,
            WPARAM(ICON_SMALL as usize),
            LPARAM(icon.0),
        );
        SendMessageW(hwnd, WM_SETICON, WPARAM(ICON_BIG as usize), LPARAM(icon.0));
    }

    // Keep the tray icon's color/mono variant in sync with the
    // title bar so both surfaces tell the same story.
    if let Some(state) = unsafe { state_ref(hwnd) } {
        if state.tray_added.get() {
            super::tray::update(hwnd, state.protection.get());
        }
    }
}

/// Reflect the live switches. Toolbar, tray and settings all converge here
/// after a state change. Never derive policy from a pressed button.
fn sync_toolbar_switches(state: &WndState) {
    let toolbar = state.toolbar.get();
    if toolbar.0 == 0 { return; }
    let notifications = state.app.settings.borrow().enable_notifications;
    toolbar::set_switches(toolbar, state.protection.get(), notifications, startup::enabling(state));
    // A changed translated label can move commands or search to another row.
    if !state.initializing.get() {
        let parent = unsafe { windows::Win32::UI::WindowsAndMessaging::GetParent(toolbar) };
        if parent.0 != 0 { on_size(parent); }
    }
}

/// Toolbar / menu Notifications click handler: flip
/// `Settings.enable_notifications`, persist, and reflect the new
/// state on the toolbar button via TBSTATE_CHECKED.
fn on_toggle_notifications(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let mut updated = state.app.settings.borrow().clone();
    let new_value = !updated.enable_notifications;
    updated.enable_notifications = new_value;
    let path = state.app.settings_path.borrow().clone();
    if let Err(error) = updated.save(&path) {
        set_status_text(state.status.get(), 0, &t!("error.save_failed", reason = error.to_string()));
        return;
    }
    state.app.settings.replace(updated);
    if !new_value { silence_upgrades(state); }
    sync_toolbar_switches(state);
    let key = toolbar::notifications_key(new_value);
    set_status_text(state.status.get(), 0, &t!(key));
}

/// Handler for `notification::WM_USER_TOAST_MOVED`. Posted by the
/// toast wndproc when the user finishes dragging — wparam carries
/// the new top-left x, lparam carries y, both as i32 round-tripped
/// through usize/isize. Cast back symmetrically and persist to
/// settings so the position survives across runs.
fn on_toast_moved(hwnd: HWND, wparam: WPARAM, lparam: LPARAM) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let x = wparam.0 as isize as i32;
    let y = lparam.0 as i32;

    {
        let mut s = state.app.settings.borrow_mut();
        s.notification_x = x;
        s.notification_y = y;
    }

    // Same per-toggle persistence pattern used by on_toggle —
    // disk write failures stay in-memory-correct, just don't
    // survive a restart, and we log to stderr.
    let path = state.app.settings_path.borrow().clone();
    if let Err(e) = state.app.settings.borrow().save(&path) {
        eprintln!("amwall: settings: save failed for {}: {e}", path.display());
    }
}

/// Convert a kernel-reported NT path (e.g.
/// `\device\harddiskvolume3\windows\system32\svchost.exe`) into
/// the Win32 drive-letter form (`C:\Windows\System32\svchost.exe`)
/// that `profile.apps[].path` and `FwpmGetAppIdFromFileName0`
/// both work with. Walks every assigned DOS drive letter, asks
/// the kernel for its NT root via `QueryDosDeviceW`, picks the
/// matching prefix.
///
/// Returns `None` for paths that don't resolve to any current
/// drive — could happen when a now-unmounted volume produced the
/// drop, or for non-disk app ids. Caller skips the catalog in
/// that case.
fn nt_path_to_win32(nt_path: &str) -> Option<String> {
    use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let drive_w: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = vec![0u16; 1024];
        let n = unsafe { QueryDosDeviceW(PCWSTR(drive_w.as_ptr()), Some(&mut buf)) };
        if n == 0 {
            continue;
        }
        // QueryDosDeviceW returns a double-NUL-terminated list of
        // NT names; the first entry is the canonical mapping. Find
        // the first NUL to slice it.
        let first_end = buf[..n as usize]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(n as usize);
        let nt_root = String::from_utf16_lossy(&buf[..first_end]);
        if let Some(mapped) = map_device_root(nt_path, &nt_root, drive.as_str()) {
            return Some(mapped);
        }
    }
    None
}

// A volume name is a complete path component. Volume1 must not
// accidentally consume an event from Volume10.
fn map_device_root(path: &str, root: &str, drive: &str) -> Option<String> {
    let (prefix, suffix) = path.split_at_checked(root.len())?;
    (!root.is_empty() && prefix.eq_ignore_ascii_case(root) && suffix.starts_with('\\'))
        .then(|| format!("{drive}{suffix}"))
}

/// Log commands must never treat an unmapped device name as a new app
/// or turn a missing rule target into an all-applications rule.
fn log_app_path(
    raw: Option<&str>,
    map_device: impl FnOnce(&str) -> Option<String>,
) -> Option<String> {
    let raw = raw.filter(|s| !s.is_empty())?;
    let path = if raw.starts_with('\\') {
        map_device(raw)?
    } else {
        raw.to_owned()
    };
    let drive = path.get(..3)?;
    if !drive.as_bytes()[0].is_ascii_alphabetic() || !drive.ends_with(":\\") {
        return None;
    }
    if path[3..].split('\\').any(|part| {
        part.is_empty() || part.ends_with([' ', '.']) || part.contains(['/', ':', '|', '\0'])
    }) {
        return None;
    }
    Some(path)
}

/// Custom WM message posted by the WinVerifyTrust worker after
/// it determines a batch of paths' signed status. Triggers an
/// apps-tab repaint so freshly-verified rows pick up the green
/// "signed" highlight.
// 0x120 is in a deliberately empty range. Used to be 0x103 — same
// value as connect_dialog::WM_USER_CONNECT_BLOCK. The worker would
// PostMessageW(0x103) thinking it was kicking the apps-tab repaint;
// the wnd_proc match-arm dispatch picked the connect_block arm first
// (declared earlier in the file), and on_connect_block silently
// returned because wparam was 0 (worker passes null). Net result:
// every WM_USER_SIGNED_REFRESH the worker has ever posted since
// M11.5 was silently dropped, which is why row colours never
// appeared on cold launch — the four attempts in v1.1.10–v1.1.13
// were all editing a handler that was never being called.
const WM_USER_SIGNED_REFRESH: u32 = windows::Win32::UI::WindowsAndMessaging::WM_USER + 0x120;

/// Worker-thread entry. Drains `rx` for paths to verify,
/// updates `cache` with each result, and posts
/// `WM_USER_SIGNED_REFRESH` to the main HWND so the apps tab
/// repaints. Coalesces refresh notifications: only posts one
/// every ~10 paths or after `rx` returns Empty for >50 ms,
/// which keeps the GUI responsive without spamming repaints.
///
/// `extract_signer_flag` is a shared atomic that mirrors
/// `Settings.use_certificates`. The main thread flips it when
/// the toggle changes; the worker reads it per-path so the
/// signer field gets populated/skipped without restarting the
/// worker.
fn spawn_signed_worker(
    main_hwnd: HWND,
    cache: std::sync::Arc<
        std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, SignedInfo>>,
    >,
    extract_signer_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::sync::mpsc::Sender<std::path::PathBuf> {
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::{Receiver, Sender, channel};
    let (tx, rx): (Sender<std::path::PathBuf>, Receiver<std::path::PathBuf>) = channel();
    // Snapshot the HWND as a usize since HWND isn't Send. We
    // re-wrap it on the worker side; PostMessage is thread-safe
    // by Win32 contract.
    let hwnd_raw = main_hwnd.0 as usize;
    std::thread::spawn(move || {
        let mut batch = super::refresh_batch::RefreshBatch::new();
        loop {
            let path = match batch.recv(&rx) {
                Ok(path) => path,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if batch.flush(std::time::Instant::now(), false) {
                        post_signed_refresh(hwnd_raw);
                    }
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    if batch.flush(std::time::Instant::now(), true) {
                        post_signed_refresh(hwnd_raw);
                    }
                    break;
                }
            };
            // Skip if already cached AND the cached entry has
            // (or doesn't need) a signer. Re-verify when the
            // user just turned use_certificates on so we
            // backfill the signer for previously-cached rows.
            let want_signer = extract_signer_flag.load(Ordering::Relaxed);
            if let Ok(g) = cache.lock() {
                if let Some(prev) = g.get(&path) {
                    let already_complete = !want_signer || prev.signer.is_some() || !prev.signed;
                    if already_complete {
                        continue;
                    }
                }
            }
            // Display-only signer worker: no revocation network check
            // (fast, offline-safe). Security audit finding F.2.
            if batch.flush(std::time::Instant::now(), true) {
                post_signed_refresh(hwnd_raw);
            }
            let info = verify_signature(&path, want_signer);
            if let Ok(mut g) = cache.lock() {
                g.insert(path, info);
            }
            if batch.changed(std::time::Instant::now()) {
                post_signed_refresh(hwnd_raw);
            }
        }
    });
    tx
}

fn post_signed_refresh(hwnd_raw: usize) {
    use windows::Win32::UI::WindowsAndMessaging::PostMessageW;
    let h = HWND(hwnd_raw as isize);
    unsafe {
        let _ = PostMessageW(h, WM_USER_SIGNED_REFRESH, WPARAM(0), LPARAM(0));
    }
}

/// Start observation only after a real main window exists. Tests keep
/// this optional and render their own snapshots without touching the OS.
fn start_network_worker(hwnd: HWND, state: &WndState) {
    *state.network_worker.borrow_mut() = Some(super::network_snapshot::start(hwnd));
    request_network_snapshot(state);
}

/// Refresh requests coalesce while collection is running. A slow IP
/// Helper call never queues a backlog of obsolete snapshots.
fn request_network_snapshot(state: &WndState) {
    if let Some(worker) = state.network_worker.borrow().as_ref() {
        worker.request();
    }
}

/// Adopt one complete observation. ETW rates are sampled once per new
/// snapshot so a header click or DNS repaint cannot consume the next
/// interval and make every speed briefly fall to zero.
fn consume_network_snapshot(hwnd: HWND, state: &WndState) -> bool {
    let snapshot = state
        .network_worker
        .borrow()
        .as_ref()
        .and_then(|worker| worker.take_ready());
    let Some(mut snapshot) = snapshot else {
        return false;
    };
    if let Some(meter) = state.net_meter.borrow_mut().as_mut() {
        let reused = snapshot.reused_pids(&state.network_snapshot.borrow());
        snapshot.app_sample = meter.sample(&mut snapshot.connections, &reused, &snapshot.interfaces);
    }
    let interfaces_changed = state.network_snapshot.borrow().interfaces != snapshot.interfaces;
    // A reused PID can have the same basename and endpoints but a different
    // executable. Rebind the row image when the observed path changes.
    let paths_changed = state.network_snapshot.borrow().process_paths != snapshot.process_paths;
    if paths_changed {
        state.rows_dirty[6].set(true);
    }
    *state.network_snapshot.borrow_mut() = snapshot;
    if interfaces_changed {
        redraw_listview(state.listviews[6].get());
    }
    state.connections_dirty.set(true);
    if paths_changed {
        refresh_connected_paths(state);
        repaint_active_apps_listview(hwnd, state);
    }
    refresh_app_traffic(state);
    true
}

/// Update the row-color cache from the last complete observation. No
/// network table or process queries are performed on the GUI thread.
fn refresh_connected_paths(state: &WndState) {
    *state.connected_paths.borrow_mut() = state
        .network_snapshot
        .borrow()
        .process_paths
        .values()
        .map(std::path::PathBuf::from)
        .collect();
}

/// Queue one native repaint for the visible apps view. Hidden tabs stay hidden.
fn repaint_active_apps_listview(_hwnd: HWND, state: &WndState) {
    let selected = unsafe { SendMessageW(state.tab.get(), TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0;
    if (0..=2).contains(&selected) {
        redraw_listview(state.listviews[selected as usize].get());
    }
}

/// Invalidate client, header and border together. The message loop coalesces
/// updates; forcing synchronous paints during mutation caused visible flicker.
fn redraw_listview(lv: HWND) {
    use windows::Win32::Graphics::Gdi::{
        RDW_ALLCHILDREN, RDW_ERASE, RDW_FRAME, RDW_INVALIDATE, RedrawWindow,
    };
    if lv.0 != 0 {
        unsafe {
            let _ = RedrawWindow(
                lv,
                None,
                None,
                RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN,
            );
        }
    }
}

/// Walk this drain tick's batch and return one `(path, remote)`
/// pair per *newly seen* app — i.e., an app whose drop fires
/// from amwall's filters AND whose path isn't yet in
/// `profile.apps`. Auto-catalog adds each as a disabled (blocked)
/// entry as a side-effect so the Apps Profile tab fills with
/// "everything that's tried to connect since filters went on";
/// the returned `(path, remote)` list is what the caller hands
/// to the connect-prompt dialog (one prompt per app, ever — apps
/// already in the profile suppress further prompts naturally).
///
/// Dedup runs against `profile.apps` AND within the batch
/// itself (a single app dropping 100 packets in one 500 ms
/// tick only produces one entry).
///
/// Returning `(path, remote)` lets the caller show "brave.exe
/// → 142.250.65.74:443" in the dialog without re-walking the
/// drop event.
/// Sweep `profile.apps` for entries whose `timer` field has
/// elapsed (Unix timestamp <= now). Each expired entry rolls
/// back to `is_enabled = false` and clears its timer, then a
/// single reinstall pushes the new posture to the kernel. No-op
/// when nothing has expired so the 60-second tick stays cheap.
/// Mirrors upstream's "timed Allow" feature.
fn arm_expiry(hwnd: HWND, state: &WndState) {
    let delay = crate::decisions::next_deadline(&state.app.profile.borrow().apps, crate::decisions::now());
    unsafe {
        let _ = KillTimer(hwnd, TIMER_APP_EXPIRY);
        if let Some(ms) = delay {
            SetTimer(hwnd, TIMER_APP_EXPIRY, ms, None);
        }
    }
}

fn reconcile_timers(hwnd: HWND, state: &WndState) {
    // Temporary permits are volatile. Restore unexpired ones on restart.
    let pending = state.app.profile.borrow().apps.iter().any(|a| a.timer != 0);
    if !pending { return; }
    if !expire_timed_apps(hwnd, state) && state.startup.borrow().is_none() && state.filters_active() {
        reinstall_filters_if_active(hwnd, state);
    }
}

fn expire_timed_apps(hwnd: HWND, state: &WndState) -> bool {
    let expired = take_expired(&mut state.app.profile.borrow_mut().apps, crate::decisions::now());
    arm_expiry(hwnd, state);
    if expired.is_empty() { return false; }
    let saved = save_profile_to_disk(state);
    let applied = apply_target_rules(hwnd, state, &expired);
    populate_apps_tab(state);
    on_tab_change(hwnd);
    repaint_active_apps_listview(hwnd, state);
    if applied && saved && !state.policy_pending.get() {
        set_status_text(state.status.get(), 0, &t!("status.cleared_timers", count = expired.len()));
    }
    true
}

fn take_expired(apps: &mut [crate::profile::App], now: i64) -> Vec<crate::profile::App> {
    let mut expired = Vec::new();
    for app in apps.iter_mut().filter(|a| crate::decisions::is_expired(a, now)) {
        crate::decisions::choose(app, false);
        expired.push(app.clone());
    }
    expired
}

/// Classify drops without touching the window or the filtering engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropDisposition {
    Ignore,
    CatalogOnly,
    CatalogNew,
    FirstPrompt,
}

struct DropContext<'a> {
    has_filter_id: bool,
    has_resolved_path: bool,
    exclude_blocklist: bool,
    in_blocklist: bool,
    exclude_custom: bool,
    in_user_rules: bool,
    existing: Option<&'a crate::profile::App>,
    prompt_open: bool,
}

/// A notification exclusion never hides an application from the user.
/// Foreign providers' drops are also eligible when the filter ID is known.
fn classify_drop(ctx: &DropContext<'_>) -> DropDisposition {
    if !ctx.has_filter_id || !ctx.has_resolved_path {
        return DropDisposition::Ignore;
    }
    let quiet = (ctx.exclude_blocklist && ctx.in_blocklist)
        || (ctx.exclude_custom && ctx.in_user_rules);
    match ctx.existing {
        None if quiet => DropDisposition::CatalogOnly,
        Some(_) if quiet => DropDisposition::Ignore,
        None => DropDisposition::CatalogNew,
        Some(app) if should_show_connect_prompt(app, ctx.prompt_open) => DropDisposition::FirstPrompt,
        Some(_) => DropDisposition::Ignore,
    }
}

/// For proxy traffic the event identifies the local hop, not a final website.
fn format_remote(
    details: &crate::wfp::events::NetEventDetails,
    proxies: Option<&crate::install::proxy::Endpoints>,
) -> String {
    match (details.remote_addr, details.remote_port) {
        (Some(addr), Some(port)) => {
            let endpoint = std::net::SocketAddr::new(addr.to_canonical(), port);
            if details.protocol == Some(6)
                && details.direction != Some(crate::wfp::events::NetDirection::Inbound)
                && proxies.is_some_and(|set| set.contains(&endpoint))
            {
                format!("{} · {endpoint}", t!("rc_prompt.local_proxy"))
            } else {
                format!("-> {endpoint}")
            }
        }
        (Some(addr), None) => format!("-> {addr}"),
        _ => String::new(),
    }
}

#[cfg(test)]
mod catalog_decision_tests {
    use super::{DropContext, DropDisposition, classify_drop};

    /// A drop that SHOULD be cataloged: real filter id, resolvable path,
    /// not excluded, not yet in the profile. Tests tweak one field.
    fn fresh_drop<'a>() -> DropContext<'a> {
        DropContext {
            has_filter_id: true,
            has_resolved_path: true,
            exclude_blocklist: false,
            in_blocklist: false,
            exclude_custom: false,
            in_user_rules: false,
            existing: None,
            prompt_open: false,
        }
    }

    #[test]
    fn ignores_drop_without_filter_id() {
        let c = DropContext {
            has_filter_id: false,
            ..fresh_drop()
        };
        assert_eq!(classify_drop(&c), DropDisposition::Ignore);
    }

    #[test]
    fn ignores_drop_without_resolvable_path() {
        let c = DropContext {
            has_resolved_path: false,
            ..fresh_drop()
        };
        assert_eq!(classify_drop(&c), DropDisposition::Ignore);
    }

    #[test]
    fn catalogs_a_new_app() {
        assert_eq!(classify_drop(&fresh_drop()), DropDisposition::CatalogNew);
    }

    /// THE v1.1.19 guard. A drop owned by a foreign WFP provider — its
    /// filter id is in NONE of amwall's categorized sets — is still
    /// cataloged; there is no own-provider gate. Re-adding one fails here.
    #[test]
    fn catalogs_foreign_provider_drop() {
        let c = DropContext {
            has_filter_id: true, // a real drop...
            in_blocklist: false, // ...whose filter is not one of ours
            in_user_rules: false,
            ..fresh_drop()
        };
        assert_eq!(classify_drop(&c), DropDisposition::CatalogNew);
    }

    #[test]
    fn excludes_category_only_when_its_flag_is_on() {
        // Blocklist-sourced drop, but exclude flag off -> still cataloged.
        let c = DropContext {
            in_blocklist: true,
            exclude_blocklist: false,
            ..fresh_drop()
        };
        assert_eq!(classify_drop(&c), DropDisposition::CatalogNew);
        // Suppressing the alert must still create a pending row.
        let c = DropContext {
            in_blocklist: true,
            exclude_blocklist: true,
            ..fresh_drop()
        };
        assert_eq!(classify_drop(&c), DropDisposition::CatalogOnly);
    }

    #[test]
    fn custom_rules_can_silence_an_alert_without_hiding_the_app() {
        let c = DropContext {
            in_user_rules: true,
            exclude_custom: true,
            ..fresh_drop()
        };
        assert_eq!(classify_drop(&c), DropDisposition::CatalogOnly);
    }
}

fn app_index(apps: &[crate::profile::App], path: &std::path::Path) -> Option<usize> {
    apps.iter().position(|a| a.path == path).or_else(|| {
        apps.iter().position(|a| crate::package_identity::same_application(&a.resolved_path(), path))
    })
}

fn path_is_referenced(
    state: &WndState,
    profile: &crate::profile::Profile,
    old: &std::path::Path,
    new: &std::path::Path,
) -> bool {
    let keys = [path_match_key(old), path_match_key(new)];
    [profile, &state.app.internal_profile].into_iter().any(|source| {
        let paths = families::references(source);
        keys.iter().any(|key| paths.contains(key))
    })
}

fn upgrade_index(
    state: &WndState, profile: &crate::profile::Profile, path: &std::path::Path,
) -> Option<usize> {
    let pin = state.app.settings.borrow().use_hashes;
    let index = super::trusted_update::predecessor(&profile.apps, path, pin, crate::decisions::now())?;
    let old = &profile.apps[index];
    if startup::changing(state, old) || state.pending_prompts.borrow().contains_key(&old.path)
        || path_is_referenced(state, profile, &old.path, path)
    {
        return None;
    }
    Some(index)
}

// Hold neither a write lock on the installation nor an allowance for the new
// path while an updater is removing its old image. Duplicate drops do not
// restart the grace period. Only the UI thread can publish a decision.
struct PendingUpgrade {
    old: crate::profile::App,
    path: std::path::PathBuf,
    remote: Option<String>,
    observed: std::fs::File,
    deadline: std::time::Instant,
    retry: std::time::Instant,
    reader: Option<std::thread::JoinHandle<Option<super::trusted_update::Replacement>>>,
    cancelled: bool,
}

fn silence_upgrades(state: &WndState) {
    for check in state.pending_upgrades.borrow_mut().iter_mut() { check.remote = None; }
}

impl PendingUpgrade {
    fn ready(&mut self, pin: bool, available: &mut usize) -> bool {
        use crate::package_identity::{definitely_missing, present_file};
        if self.cancelled { return true; }
        if let Some(reader) = &self.reader { return reader.is_finished(); }
        let now = std::time::Instant::now();
        if now < self.retry { return false; }
        if !definitely_missing(&self.old.path) {
            if now >= self.deadline || !present_file(&self.old.path) { return true; }
            self.retry = now + std::time::Duration::from_millis(200);
            return false;
        }
        if *available == 0 { return false; }
        let old = self.old.clone();
        let path = self.path.clone();
        self.reader = std::thread::Builder::new().name("AskWall upgrade".into())
            .spawn(move || super::trusted_update::replacement(&old, &path, pin)).ok();
        if self.reader.is_none() { return true; }
        *available -= 1;
        false
    }

    fn finish(
        &mut self, state: &WndState, profile: &crate::profile::Profile,
    ) -> Option<(usize, super::trusted_update::Replacement)> {
        if self.cancelled { return None; }
        let checked = self.reader.take()?.join().ok()??;
        let index = upgrade_index(state, profile, &self.path)?;
        if profile.apps[index] != self.old || !checked.matches(&self.old, &self.observed) {
            return None;
        }
        Some((index, checked))
    }
}

fn undecided(path: &std::path::Path) -> crate::profile::App {
    crate::profile::App {
        path: path.to_owned(),
        is_enabled: false,
        is_silent: false,
        explicit_block: false,
        prompt_shown: false,
        is_undeletable: false,
        timestamp: crate::decisions::now(),
        timer: 0,
        hash: None,
        update_identity: None,
        review_change: false,
        comment: None,
    }
}

// Share one check between connection events and "Show in list". Return
// the existing row so viewing a pending update cannot create a duplicate.
fn queue_upgrade(
    state: &WndState, profile: &crate::profile::Profile, path: &std::path::Path, remote: Option<&String>,
) -> Option<std::path::PathBuf> {
    let mut upgrades = state.pending_upgrades.borrow_mut();
    if let Some(check) = upgrades.iter_mut().find(|c| c.path == path
        || crate::package_identity::same_application(&c.path, path))
    {
        if check.remote.is_none() { check.remote = remote.cloned(); }
        return Some(check.old.path.clone());
    }
    // Check for competing versions before accepting any completed result.
    if let Some(other) = upgrades.iter_mut().find(|c|
        super::trusted_update::same_component_path(&c.path, path)
            || crate::package_identity::same_package_component(&c.path, path))
    {
        other.cancelled = true;
        return None;
    }
    let index = upgrade_index(state, profile, path)?;
    let observed = super::app_metadata::local_executable(path)?;
    let now = std::time::Instant::now();
    let old = &profile.apps[index];
    upgrades.push(PendingUpgrade {
        old: old.clone(), path: path.to_owned(), observed, remote: remote.cloned(),
        deadline: now + std::time::Duration::from_secs(2), retry: now,
        reader: None, cancelled: false,
    });
    Some(old.path.clone())
}

fn catalog_drops(
    hwnd: HWND,
    state: &WndState,
    events: &[crate::wfp::events::NetEvent],
) -> (Vec<(std::path::PathBuf, String)>, bool) {
    use crate::wfp::events::NetEvent;
    let mut new_apps: Vec<(std::path::PathBuf, Option<String>)> = Vec::new();
    let mut new_indices = std::collections::HashMap::new();
    let mut seen = std::collections::HashSet::new();
    let mut resolved_paths = std::collections::HashMap::new();
    // Quiet mode may have cataloged an app without ever showing its first prompt.
    let mut for_prompt = Vec::new();

    {
        let profile = state.app.profile.borrow();
        let cats = state.categorized_filter_ids.borrow();
        let proxies = state.local_proxies.borrow();
        let settings = state.app.settings.borrow();
        let pending = state.pending_prompts.borrow();
        for event in events {
            let NetEvent::Drop(details) = event else {
                continue;
            };

            // Resolve each distinct executable once per batch. Always reuse
            // the stored spelling for the pending-prompt key.
            let resolved = details
                .app_path
                .as_deref()
                .filter(|s| !s.is_empty())
                .and_then(|raw| {
                    resolved_paths
                        .entry(raw)
                        .or_insert_with(|| {
                            let p = std::path::PathBuf::from(nt_path_to_win32(raw)?);
                            let idx = app_index(&profile.apps, &p);
                            Some((idx.map_or(p, |i| profile.apps[i].path.clone()), idx))
                        }).as_ref()
                });
            let ctx = DropContext {
                has_filter_id: details.filter_id.is_some(),
                has_resolved_path: resolved.is_some(),
                exclude_blocklist: settings.exclude_blocklist,
                in_blocklist: details.filter_id.is_some_and(|id| cats.blocklist.contains(&id)),
                exclude_custom: settings.exclude_custom,
                in_user_rules: details.filter_id.is_some_and(|id| cats.user_rules.contains(&id)),
                existing: resolved.and_then(|(_, i)| *i).map(|i| &profile.apps[i]),
                prompt_open: resolved.is_some_and(|(path, _)| pending.contains_key(path)),
            };
            let action = classify_drop(&ctx);
            let Some((path, _)) = resolved else { continue };
            match action {
                DropDisposition::Ignore => {}
                action @ (DropDisposition::CatalogOnly | DropDisposition::CatalogNew) => {
                    // Preserve the first eligible destination even when the first
                    // drop in this batch was from an excluded rule.
                    let slot = match new_indices.get(path) {
                        Some(&slot) => slot,
                        None => {
                            let slot = new_apps.len();
                            new_indices.insert(path.clone(), slot);
                            new_apps.push((path.clone(), None));
                            slot
                        }
                    };
                    if action == DropDisposition::CatalogNew && new_apps[slot].1.is_none() {
                        new_apps[slot].1 = Some(format_remote(details, proxies.as_ref()));
                    }
                }
                DropDisposition::FirstPrompt => {
                    if seen.insert(path.clone()) {
                        for_prompt.push((path.clone(), format_remote(details, proxies.as_ref())));
                    }
                }
            }
        }
    }

    if new_apps.is_empty() && state.pending_upgrades.borrow().is_empty() {
        return (for_prompt, false);
    }
    let mut profile = state.app.profile.borrow_mut();
    let settings = state.app.settings.borrow();
    let quiet = !settings.enable_notifications
        || (!new_apps.is_empty() && settings.notification_fullscreen_silent && is_user_in_fullscreen());
    for (path, remote) in new_apps {
        if app_index(&profile.apps, &path).is_some() { continue; }
        if queue_upgrade(state, &profile, &path, remote.as_ref().filter(|_| !quiet)).is_some() {
            continue;
        }
        profile.apps.push(undecided(&path));
        if let Some(remote) = remote { for_prompt.push((path, remote)); }
    }

    let mut upgrades = state.pending_upgrades.borrow_mut();
    if upgrades.is_empty() || (state.tab.get().0 != 0 && !inventory::can_update_rows(state)) {
        return (for_prompt, false);
    }
    let mut upgraded = Vec::new();
    let mut available = 2usize.saturating_sub(upgrades.iter().filter(|c| c.reader.is_some()).count());
    upgrades.retain_mut(|check| {
        if !check.ready(settings.use_hashes, &mut available) { return true; }
        if app_index(&profile.apps, &check.path).is_some() { return false; }
        let prompt = if let Some((index, checked)) = check.finish(state, &profile) {
            let prompt = should_show_connect_prompt(&checked.next, false);
            upgraded.push((index, checked));
            prompt
        } else {
            profile.apps.push(undecided(&check.path));
            true
        };
        if prompt {
            if let Some(remote) = check.remote.take() { for_prompt.push((check.path.clone(), remote)); }
        }
        false
    });
    drop(settings);
    drop(profile);
    drop(upgrades);

    if upgraded.is_empty() { return (for_prompt, false); }
    let saved = commit_upgrades(state, upgraded, || refresh_active_policy(hwnd, state));
    if !saved {
        // An error dialog can pump the expiry timer during the attempted
        // install. Schedule the restored path even if its deadline just passed.
        arm_expiry(hwnd, state);
        let profile = state.app.profile.borrow();
        for_prompt.retain(|(p, _)| profile.apps.iter().any(|a| a.path == *p));
    }
    (for_prompt, saved)
}

// The transaction replaces both paths. Keep every file locked until it
// returns. On failure the old path must still receive revocations and expiry.
fn commit_upgrades(
    state: &WndState,
    mut changes: Vec<(usize, super::trusted_update::Replacement)>,
    submit: impl FnOnce() -> bool,
) -> bool {
    let mut swap = || {
        let mut profile = state.app.profile.borrow_mut();
        for (index, checked) in &mut changes {
            std::mem::swap(&mut profile.apps[*index], &mut checked.next);
        }
    };
    swap();
    // Check the proposed paths. This upgrade can resolve a missing timed
    // permit, but it cannot authorize another file awaiting a fresh check.
    let ready = !state.policy_pending.get()
        || startup::installable_profile(state, &state.app.profile.borrow()).is_some();
    let saved = ready && save_profile_to_disk(state);
    if saved && submit() { return true; }
    swap();
    if saved { save_profile_to_disk(state); }
    false
}

fn should_show_connect_prompt(app: &crate::profile::App, already_pending: bool) -> bool {
    !app.is_enabled && !app.explicit_block && !app.is_silent && !app.prompt_shown && !already_pending
}

/// Reserving a slot does not count as displaying the prompt. Only the
/// dialog's successful display receipt consumes the first reminder.
fn process_connect_prompts(
    hwnd: HWND,
    state: &WndState,
    new_apps: &[(std::path::PathBuf, String)],
) {
    let profile = state.app.profile.borrow();
    let now = std::time::Instant::now();
    for (path, remote) in new_apps {
        let Some(app) = profile.apps.iter().find(|a| a.path == *path) else {
            continue;
        };
        if !should_show_connect_prompt(app, state.pending_prompts.borrow().contains_key(path)) {
            continue;
        }
        // Reserve the one-window-per-app slot before showing.
        let id = state.next_prompt_id.get();
        state.next_prompt_id.set(id.wrapping_add(1));
        state.pending_prompts.borrow_mut().insert(
            path.clone(),
            PendingPrompt {
                id,
                app: app.clone(),
                parent: hwnd,
                queued_at: Some(now),
                displayed_hash: None,
                remote: remote.clone(),
                sound: false,
            },
        );
    }
}

/// True when the foreground application is in a fullscreen state
/// the shell tells us we shouldn't disturb — D3D-fullscreen games,
/// PowerPoint presentations, etc. Used by `drain_events` to gate
/// the connect-prompt dialog when `notification_fullscreen_silent`
/// is on. Falls back to "not fullscreen" on any API failure so a
/// missing shell32 entry point doesn't suppress all prompts.
fn is_user_in_fullscreen() -> bool {
    use windows::Win32::UI::Shell::{
        QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN,
        SHQueryUserNotificationState,
    };
    let state = match unsafe { SHQueryUserNotificationState() } {
        Ok(s) => s,
        Err(_) => return false,
    };
    matches!(
        state,
        QUNS_RUNNING_D3D_FULL_SCREEN | QUNS_PRESENTATION_MODE | QUNS_BUSY
    )
}

/// A manual update check found a newer release. Only open its page on confirmation.
fn on_update_available(hwnd: HWND, wparam: WPARAM) {
    use windows::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_ICONINFORMATION, MB_YESNO,
    };

    // take() the payload by token; a forged / stale wparam is a safe
    // miss (no Box::from_raw on an attacker integer). Fable sweep #19.
    let Some(info) = super::msg_slab::take::<super::update_check::UpdateInfo>(wparam.0) else {
        return;
    };

    // Preserve upstream tags internally and format both labels consistently.
    let current_display = format!("V{}", env!("CARGO_PKG_VERSION"));
    let latest_display = display_version(&info.latest_tag);
    let body = t!(
        "message.update_available_body",
        latest = &latest_display,
        current = &current_display
    );
    let mut wbody = wide(&body);
    let mut wtitle = wide(&t!("dialog.update_available"));
    let result = unsafe {
        MessageBoxW(
            hwnd,
            windows::core::PCWSTR(wbody.as_mut_ptr()),
            windows::core::PCWSTR(wtitle.as_mut_ptr()),
            MB_YESNO | MB_ICONINFORMATION,
        )
    };
    if result == IDYES {
        let mut wurl = wide(&info.releases_url);
        let mut wverb = wide("open");
        unsafe {
            windows::Win32::UI::Shell::ShellExecuteW(
                hwnd,
                windows::core::PCWSTR(wverb.as_mut_ptr()),
                windows::core::PCWSTR(wurl.as_mut_ptr()),
                windows::core::PCWSTR::null(),
                windows::core::PCWSTR::null(),
                windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
            );
        }
    }
}

/// Run a user-initiated check only when a release source is configured.
fn on_check_updates_manual(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    if !super::update_check::configured() {
        set_status_text(state.status.get(), 0, &t!("status.local_build"));
        return;
    }
    set_status_text(state.status.get(), 0, &t!("status.checking_updates"));
    super::update_check::check_async_manual(hwnd, env!("CARGO_PKG_VERSION"));
}

/// Handler for `WM_USER_UPDATE_UPTODATE` — manual check
/// concluded amwall is already on the latest tag. Shows a
/// MessageBox with both the running version and the GitHub
/// `releases/latest` tag so the user can verify the comparison.
/// Auto-check at startup never reaches this path.
fn on_update_uptodate(hwnd: HWND, wparam: WPARAM) {
    use windows::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK};

    // take() the payload by token; a forged / stale wparam is a safe
    // miss (no Box::from_raw on an attacker integer). Fable sweep #19.
    let Some(info) = super::msg_slab::take::<super::update_check::UpdateInfo>(wparam.0) else {
        return;
    };

    let current_display = format!("V{}", env!("CARGO_PKG_VERSION"));
    let latest_display = display_version(&info.latest_tag);
    let body = t!(
        "message.update_uptodate_body",
        current = &current_display,
        latest = &latest_display
    );
    let mut wbody = wide(&body);
    let mut wtitle = wide(&t!("dialog.check_updates"));
    unsafe {
        MessageBoxW(
            hwnd,
            windows::core::PCWSTR(wbody.as_mut_ptr()),
            windows::core::PCWSTR(wtitle.as_mut_ptr()),
            MB_OK | MB_ICONINFORMATION,
        );
    }
    if let Some(state) = unsafe { state_ref(hwnd) } {
        set_status_text(state.status.get(), 0, &t!("status.up_to_date"));
    }
}

/// Handler for `WM_USER_UPDATE_ERROR` — the manual check
/// couldn't reach GitHub (offline, DNS, rate limit, etc.).
/// Shows an explanatory MessageBox so the user knows the click
/// produced a real failure, not a silent no-op.
fn on_update_error(hwnd: HWND) {
    use windows::Win32::UI::WindowsAndMessaging::{MB_ICONWARNING, MB_OK};
    let mut wbody = wide(&t!("message.update_error_body"));
    let mut wtitle = wide(&t!("dialog.check_updates"));
    unsafe {
        MessageBoxW(
            hwnd,
            windows::core::PCWSTR(wbody.as_mut_ptr()),
            windows::core::PCWSTR(wtitle.as_mut_ptr()),
            MB_OK | MB_ICONWARNING,
        );
    }
    if let Some(state) = unsafe { state_ref(hwnd) } {
        set_status_text(state.status.get(), 0, &t!("status.update_check_failed"));
    }
}

/// Explicit denial is durable and independent of notification preferences.
fn on_connect_block(hwnd: HWND, wparam: WPARAM) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    // take() the path by token; a forged / stale wparam is a safe miss
    // (no Box::from_raw on an attacker integer). Fable sweep #19.
    let Some((path, _reviewed_file)) = take_current_prompt(state, wparam) else {
        return;
    };

    let previous = state.app.profile.borrow().apps.clone();
    {
        let mut profile = state.app.profile.borrow_mut();
        if let Some(app) = profile.apps.iter_mut().find(|a| a.path == path) {
            crate::decisions::choose(app, false);
        } else {
            return;
        }
    }
    let saved = save_app_choices(state, previous);
    populate_apps_tab(state);
    on_tab_change(hwnd);
    if !saved { return; }
    // An explicit app block also overrides lower priority allow rules.
    if !reinstall_filters_if_active(hwnd, state) { return; }
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    set_status_text(state.status.get(), 0, &t!("status.silenced", name = name));
}

/// Apply one explicit Allow without rebuilding unrelated firewall rules.
/// The profile and filter caches change only after all four permits commit.
fn allow_prompt_app(
    state: &WndState,
    path: &std::path::Path,
    install: impl FnOnce(&crate::profile::App) -> Result<Vec<u64>, crate::install::InstallError>,
) -> Result<bool, crate::install::InstallError> {
    let Some(mut candidate) = state
        .app
        .profile
        .borrow()
        .apps
        .iter()
        .find(|app| app.path == path && !app.is_enabled)
        .cloned()
    else {
        return Ok(false);
    };
    crate::decisions::choose(&mut candidate, true);
    if state.app.settings.borrow().use_hashes {
        super::hash_baseline::capture_missing(
            std::slice::from_mut(&mut candidate),
            crate::hash::sha256_file,
        );
    }
    let ids = if state.filters_active() {
        install(&candidate)?
    } else {
        Vec::new()
    };
    // No message dispatch occurs between taking this snapshot and committing.
    // A failed transaction leaves the saved decision blocked and can be retried.
    if let Some(app) = state
        .app
        .profile
        .borrow_mut()
        .apps
        .iter_mut()
        .find(|app| app.path == path)
    {
        *app = candidate;
    }
    state
        .amwall_filter_ids
        .borrow_mut()
        .extend(ids.iter().copied());
    state
        .categorized_filter_ids
        .borrow_mut()
        .per_app
        .extend(ids);
    Ok(true)
}

/// Handler for an Allow click from the notification's dedicated message loop.
fn on_connect_allow(hwnd: HWND, wparam: WPARAM) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    // take() the path by token; a forged / stale wparam is a safe miss
    // (no Box::from_raw on an attacker integer). Fable sweep #19.
    let Some((path, _reviewed_file)) = take_current_prompt(state, wparam) else {
        return;
    };

    let previous = state.app.profile.borrow().apps.clone();
    let started = std::time::Instant::now();
    match allow_prompt_app(state, &path, |app| {
        let engine = crate::wfp::WfpEngine::open()?;
        crate::install::install_app_permit(&engine, app, true)
    }) {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            eprintln!("amwall: notification Allow failed; app remains blocked: {e}");
            warn_filter_update_failed(hwnd, state);
            return;
        }
    }
    eprintln!(
        "amwall: notification permission committed in {:?}",
        started.elapsed()
    );
    let saved = save_app_choices(state, previous);
    populate_apps_tab(state);
    if !saved {
        // A persistent permit must never outlive a failed save.
        if !reinstall_filters_if_active(hwnd, state) { return; }
        set_status_text(state.status.get(), 0, &t!("status.autosave_failed"));
        return;
    }
    state.rows_dirty[1].set(true);
    state.rows_dirty[2].set(true);
    let selected = unsafe { SendMessageW(state.tab.get(), TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0;
    match selected {
        1 => populate_services_tab(state),
        2 => populate_uwp_tab(state),
        _ => {}
    }
    if selected >= 0 {
        update_item_count(state, selected as usize);
    }
    eprintln!(
        "amwall: notification Allow saved and displayed in {:?}",
        started.elapsed()
    );
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    set_status_text(
        state.status.get(),
        0,
        &t!("status.allowed_count", name = name),
    );
}

/// A delayed or duplicated display receipt must never affect another request.
/// Persist only the reminder state. No authorization or filter refresh is needed.
fn on_connect_prompt_shown(hwnd: HWND, state: &WndState, token: WPARAM) {
    use super::connect_dialog::PromptShown;
    let Some(PromptShown(event)) = super::msg_slab::take::<PromptShown>(token.0) else {
        return;
    };
    let (sound, remote) = {
        let pending = state.pending_prompts.borrow();
        let Some(prompt) = pending.get(&event.path).filter(|p| p.id == event.id) else { return };
        let mut profile = state.app.profile.borrow_mut();
        let Some(app) = profile.apps.iter_mut().find(|a| {
            super::prompt_checks::decision_unchanged(a, &prompt.app)
        }) else { return };
        if !should_show_connect_prompt(app, false) { return; }
        app.prompt_shown = true;
        (prompt.sound, prompt.remote.clone())
    };
    // Keep the in-memory receipt even if saving fails. The normal save path
    // reports the error and subsequent profile writes will include it.
    save_profile_to_disk(state);
    let settings = state.app.settings.borrow();
    if !settings.enable_notifications { return; }
    if sound && settings.notification_sound { play_notification_sound(); }
    if settings.notification_on_tray {
        let name = event.path.file_name().unwrap_or(event.path.as_os_str()).to_string_lossy();
        super::tray::show_balloon(
            hwnd,
            &t!("status.tray_blocked", name = name),
            &t!("status.connecting", remote = remote),
        );
    }
}

/// Handler for `WM_USER_CONNECT_PROMPT_CLOSED`, posted by the connect-
/// prompt dialog's `WM_NCDESTROY` when its window closes for any reason.
/// A dismissal only clears the matching reservation, without recording a choice.
fn on_connect_prompt_closed(hwnd: HWND, wparam: WPARAM) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    // take() the path by token; a forged / stale wparam is a safe miss.
    let Some(event) = super::msg_slab::take::<super::connect_dialog::PromptEvent>(wparam.0) else {
        return;
    };
    let mut pending = state.pending_prompts.borrow_mut();
    if pending.get(&event.path).is_some_and(|p| p.id == event.id) {
        pending.remove(&event.path);
    }
}

/// A queued click is valid only for the prompt and app decision it displayed.
fn take_current_prompt(
    state: &WndState,
    token: WPARAM,
) -> Option<(std::path::PathBuf, Option<std::fs::File>)> {
    let event = super::msg_slab::take::<super::connect_dialog::PromptEvent>(token.0)?;
    let mut pending = state.pending_prompts.borrow_mut();
    let prompt = pending.get(&event.path)?;
    if prompt.id != event.id {
        return None;
    }
    let unchanged = state
        .app
        .profile
        .borrow()
        .apps
        .iter()
        .any(|app| super::prompt_checks::decision_unchanged(app, &prompt.app));
    let prompt = pending.remove(&event.path)?;
    drop(pending);
    if !unchanged { return None; }
    let reviewed = if let Some(expected) = prompt.displayed_hash {
        let path = crate::profile::App::resolve(&event.path);
        let Some(file) = super::trusted_update::lock_sample(&path, &expected) else {
            // The click applied to a different image. Leave its replacement pending.
            if let Some(app) = state.app.profile.borrow_mut().apps.iter_mut()
                .find(|a| a.path == event.path)
            {
                app.prompt_shown = false;
                app.review_change = true;
            }
            save_profile_to_disk(state);
            let name = event.path.file_name().unwrap_or_default().to_string_lossy();
            set_status_text(state.status.get(), 0, &t!("status.hash_drift_one", name = name));
            return None;
        };
        Some(file)
    } else {
        None
    };
    Some((event.path, reviewed))
}

fn cancel_changed_prompts(state: &WndState) {
    let profile = state.app.profile.borrow();
    for check in state.pending_upgrades.borrow_mut().iter_mut() {
        check.cancelled |= !profile.apps.contains(&check.old)
            || profile.apps.iter().any(|app| app.path == check.path);
    }
    state.pending_prompts.borrow_mut().retain(|_, prompt| {
        let unchanged = profile
            .apps
            .iter()
            .any(|app| super::prompt_checks::decision_unchanged(app, &prompt.app));
        if !unchanged {
            super::connect_dialog::cancel(prompt.parent, prompt.id);
        }
        unchanged
    });
}

fn cancel_all_prompts(state: &WndState) {
    state.pending_upgrades.borrow_mut().clear();
    for (_, prompt) in state.pending_prompts.borrow_mut().drain() {
        super::connect_dialog::cancel(prompt.parent, prompt.id);
    }
}

fn render_ready_network_snapshot(hwnd: HWND, state: &WndState) {
    if !consume_network_snapshot(hwnd, state) {
        return;
    }
    let slot = unsafe { SendMessageW(state.tab.get(), TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0;
    match slot {
        0 => refresh_apps_traffic_columns(state),
        6 => populate_connections_tab(state),
        _ => {}
    }
}

/// Drain any pending events from the channel into the log buffer,
/// trimming the front to keep the buffer at most `EVENT_LOG_CAP`
/// entries. If the Log tab is currently visible, repopulate the
/// listview so the new rows show up live.
/// Which per-app flag `on_toggle_app_flag` flips. Fable sweep #28.
enum AppFlag {
    /// `is_silent` — suppresses the connect re-prompt for this app.
    Silent,
    /// `is_undeletable` — Purge-unused / manual delete skip it.
    Undeletable,
}

/// Toggle a per-app flag across the selected app(s) (Fable #28 — bulk).
/// Neither flag affects the installed filters, so no reinstall is needed
/// -- just persist and repopulate so the check mark reflects the change.
/// The new value is computed ONCE from the first selected app so a mixed
/// selection all moves the same way (upstream _app_command_disable,
/// messages.c:2489); falls back to the single right-clicked row.
fn on_toggle_app_flag(hwnd: HWND, flag: AppFlag) {
    let Some(state) = (unsafe { state_ref(hwnd) }) else {
        return;
    };
    let target = match state.context_target.borrow().clone() {
        Some(t) => t,
        None => return,
    };
    let paths = collect_selection_paths(state, target.listview_id, &target);
    if paths.is_empty() {
        return;
    }
    let previous = state.app.profile.borrow().apps.clone();
    {
        let mut profile = state.app.profile.borrow_mut();
        // New value from the first selected app that exists in the profile.
        let new_val = paths.iter().find_map(|p| {
            profile
                .apps
                .iter()
                .find(|a| &a.path == p)
                .map(|a| match flag {
                    AppFlag::Silent => !a.is_silent,
                    AppFlag::Undeletable => !a.is_undeletable,
                })
        });
        let Some(new_val) = new_val else {
            return;
        };
        for p in &paths {
            if let Some(app) = profile.apps.iter_mut().find(|a| &a.path == p) {
                match flag {
                    AppFlag::Silent => app.is_silent = new_val,
                    AppFlag::Undeletable => app.is_undeletable = new_val,
                }
            }
        }
    }
    if !save_app_choices(state, previous) { return; }
    populate_apps_tab(state);
    on_tab_change(hwnd);
}

/// Ctrl+F — move keyboard focus to the search box so the user can filter
/// the active list without reaching for the mouse. IDM_FIND was a defined
/// but unwired stub. Fable sweep finding #33.
fn on_focus_search(hwnd: HWND) {
    use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
    let Some(state) = (unsafe { state_ref(hwnd) }) else {
        return;
    };
    let search = state.search.get();
    if search.0 != 0 {
        unsafe {
            let _ = SetFocus(search);
            SendMessageW(search, windows::Win32::UI::Controls::EM_SETSEL, WPARAM(0), LPARAM(-1));
        }
    }
}

/// Play the system "MailBeep" event sound for a connect prompt when
/// Settings -> notification sound is enabled. Best-effort and async so it
/// never blocks the event drain. Mirrors upstream simplewall's connect-
/// prompt cue. Fable sweep finding #29 (the toggle was a dead no-op).
fn play_notification_sound() {
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::Media::Audio::{PlaySoundW, SND_ALIAS, SND_ASYNC};
    let alias = wide("MailBeep");
    unsafe {
        let _ = PlaySoundW(
            PCWSTR(alias.as_ptr()),
            HMODULE::default(),
            SND_ALIAS | SND_ASYNC,
        );
    }
}

/// Collect at most one bounded batch. A busy producer cannot monopolize the UI.
fn receive_event_batch(
    rx: &std::sync::mpsc::Receiver<crate::wfp::events::NetEvent>,
) -> Vec<crate::wfp::events::NetEvent> {
    rx.try_iter().take(EVENT_DRAIN_BATCH).collect()
}

fn drain_events(hwnd: HWND, state: &WndState) {
    let batch = state
        .event_rx
        .borrow()
        .as_ref()
        .map(receive_event_batch)
        .unwrap_or_default();
    // Backlogs use a short timer, leaving input and paint messages ahead of
    // each continuation. Never post a self-perpetuating high-priority loop.
    unsafe {
        SetTimer(
            hwnd,
            TIMER_EVENT_DRAIN,
            if batch.len() == EVENT_DRAIN_BATCH {
                10
            } else {
                EVENT_DRAIN_INTERVAL_MS
            },
            None,
        );
    }
    // A verified replacement can install a new set of filter IDs. Classify
    // the original events for the file log before processing replacements.
    if !batch.is_empty() {
        let settings = state.app.settings.borrow();
        let categories = state.categorized_filter_ids.borrow();
        let mut writer = state.event_log_writer.borrow_mut();
        for event in &batch { writer.append(event, &settings, &categories); }
    }
    let filters_active = state.filters_active();
    let old_count = state.app.profile.borrow().apps.len();
    let (new_apps, upgraded) = if (filters_active && !batch.is_empty()) || !state.pending_upgrades.borrow().is_empty() {
        catalog_drops(hwnd, state, if filters_active { &batch } else { &[] })
    } else {
        (Vec::new(), false)
    };
    let profile_changed = upgraded || state.app.profile.borrow().apps.len() != old_count;

    // Reserve before list updates. The inventory worker prepares each alert.
    let notify = state.app.settings.borrow().enable_notifications;
    if filters_active && notify && !new_apps.is_empty()
        && !(state.app.settings.borrow().notification_fullscreen_silent && is_user_in_fullscreen())
    {
        process_connect_prompts(hwnd, state, &new_apps);
    }

    let new_arrivals = !batch.is_empty() && state.app.settings.borrow().enable_ui_log;
    if new_arrivals {
        let mut log = state.event_log.borrow_mut();
        for event in batch { append_ui_event(&state.log_head, &mut log, event); }
    }

    if profile_changed {
        if !upgraded { save_profile_to_disk(state); }
        populate_apps_tab(state);
    }
    // Do not run on_tab_change here: it re-enumerates the selected tab and
    // used to refill the log twice on every batch.
    let selected = unsafe { SendMessageW(state.tab.get(), TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0;
    if new_arrivals && selected == 7 {
        populate_log_tab(state);
    }
    if (profile_changed && selected == 0) || (new_arrivals && selected == 7) {
        update_item_count(state, selected as usize);
    }
}

/// Apply the persisted Settings to the live window: menu check
/// marks, always-on-top, search-bar visibility, autosize-columns,
/// and a repopulate of the Apps tab so `show_filenames_only` /
/// path-display preferences kick in.
///
/// Called at startup (from on_create) and after Settings-dialog
/// Save so toggles take effect without a restart.
fn apply_initial_settings(hwnd: HWND, state: &WndState) {
    let s = state.app.settings.borrow();
    let pairs = [
        (IDM_AUTOSIZECOLUMNS_CHK, s.autosize_columns),
        (IDM_SHOWSEARCHBAR_CHK, s.show_search_bar),
        (IDM_SHOWFILENAMESONLY_CHK, s.show_filenames_only),
    ];
    for (id, v) in pairs {
        set_menu_check(hwnd, id, v);
    }
    apply_always_on_top(hwnd, s.always_on_top);
    apply_search_bar_visibility(hwnd, s.show_search_bar);
    let theme = s.theme;
    drop(s);
    apply_theme(hwnd, theme);

    sync_toolbar_switches(state);
    redraw_listview(state.listviews[7].get());
    // Title-bar icon reflects current filter state (color when
    // active, monochrome when off).
    update_titlebar_icon(hwnd, state.filters_active());

    // Install the view and icon sizes before fitting the rebuilt Apps rows.
    apply_view_settings(hwnd, state);
    populate_apps_tab(state);
    let slot = unsafe { SendMessageW(state.tab.get(), TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0;
    if slot > 0 {
        autosize_active_listview_columns(state, false);
    }
}

/// Lay out toolbar, search, tabs and status bar on each size change.
/// Child-window moves are batched; resizing never rebuilds list contents.
fn on_size(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };

    let mut client = RECT::default();
    if unsafe { GetClientRect(hwnd, &mut client) }.is_err() {
        return;
    }
    let total_w = client.right - client.left;
    let total_h = client.bottom - client.top;

    let dpi = state.dpi.get();
    let inset = scale_dpi(12, dpi).min((total_w / 20).max(0));
    let inner_w = (total_w - 2 * inset).max(0);
    let tab_y = toolbar::layout_header(
        state.toolbar.get(),
        state.search.get(),
        state.search_visible(state.app.settings.borrow().show_search_bar),
        inset,
        inner_w,
        dpi,
    );

    // Status bar pins to bottom and self-sizes too.
    let status = state.status.get();
    let mut status_h = 0;
    if status.0 != 0 {
        unsafe {
            let _ = SendMessageW(status, WM_SIZE, WPARAM(0), LPARAM(0));
            let mut sr = RECT::default();
            if GetClientRect(status, &mut sr).is_ok() {
                status_h = sr.bottom - sr.top;
            }
        }
        update_status_parts(status, total_w);
    }

    let tab = state.tab.get();
    if tab.0 == 0 {
        return;
    }
    let tab_h = (total_h - tab_y - status_h - scale_dpi(8, dpi)).max(0);

    // Compute the tab's content rect (the area inside the tab
    // strip) so we can size listviews to fill it.
    let mut content = RECT {
        left: inset,
        top: tab_y,
        right: inset + inner_w,
        bottom: tab_y + tab_h,
    };
    unsafe {
        let _ = SendMessageW(
            tab,
            TCM_ADJUSTRECT,
            WPARAM(0),
            LPARAM(&mut content as *mut _ as isize),
        );
    }
    // Keep the native tab frame clear of the list and its scrollbar.
    let gutter = scale_dpi(6, dpi).min((inner_w / 20).max(0));
    content.left += gutter;
    content.right -= gutter;
    content.top += gutter;
    content.bottom -= gutter;
    let cw = content.right - content.left;
    let ch = content.bottom - content.top;

    use windows::Win32::UI::WindowsAndMessaging::{
        BeginDeferWindowPos, DeferWindowPos, EndDeferWindowPos,
    };
    let positions = std::iter::once((tab, inset, tab_y, inner_w, tab_h))
        .chain(
            state
                .listviews
                .iter()
                .map(|lv| (lv.get(), content.left, content.top, cw.max(0), ch.max(0))),
        )
        .filter(|(h, ..)| h.0 != 0)
        .collect::<Vec<_>>();
    // If allocation fails, fall back to ordinary positioning, never use an
    // invalid HDWP after a failed DeferWindowPos.
    let mut batch = unsafe { BeginDeferWindowPos(positions.len() as i32) }.ok();
    for &(child, x, y, w, h) in &positions {
        batch = batch.and_then(|b| {
            unsafe {
                DeferWindowPos(
                    b,
                    child,
                    HWND::default(),
                    x,
                    y,
                    w,
                    h,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                )
            }
            .ok()
        });
    }
    let applied = batch.is_some_and(|b| unsafe { EndDeferWindowPos(b) }.is_ok());
    if !applied {
        for (child, x, y, w, h) in positions {
            unsafe {
                let _ = SetWindowPos(
                    child,
                    HWND::default(),
                    x,
                    y,
                    w,
                    h,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
        }
    }
    if cw > 0 && ch > 0 && tab.0 != 0 {
        let slot = unsafe { SendMessageW(tab, TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0;
        if slot >= 0 { fit_cached_columns(state, slot as usize); }
    }
}

/// `WM_DPICHANGED`: user dragged the window onto a monitor with a
/// different scaling factor. Win32 hands us:
///   - LOWORD(wparam) = new X DPI (Y matches; we use X).
///   - lparam = pointer to RECT with the suggested new window
///     position+size preserving the window's logical size on the
///     new monitor.
///
/// We update the cached DPI, move the window to the suggested rect,
/// then re-issue the column-width scaling so the listview content
/// stays readable at the new ratio. WM_SIZE fires automatically off
/// SetWindowPos and re-lays out the children.
fn on_dpi_changed(hwnd: HWND, wparam: WPARAM, lparam: LPARAM) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let new_dpi = (wparam.0 & 0xFFFF) as u32;
    let new_dpi = if new_dpi == 0 { REFERENCE_DPI } else { new_dpi };
    // Snapshot physical widths at the old DPI without marking unvisited tabs
    // as customized. They still need first-show sizing for localized headings.
    let layouts: Vec<_> = (0..state.listviews.len())
        .map(|slot| base_column_layout(state, slot)).collect();
    for widths in &state.measured_widths {
        widths.borrow_mut().clear();
    }
    state.dpi.set(new_dpi);
    invalidate_column_widths(state);
    toolbar::dpi_changed(
        state.toolbar.get(),
        state.search.get(),
        new_dpi,
        state.filters_active(),
    );
    set_tab_padding(state.tab.get(), new_dpi);

    let suggested = unsafe { &*(lparam.0 as *const RECT) };
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            HWND::default(),
            suggested.left,
            suggested.top,
            suggested.right - suggested.left,
            suggested.bottom - suggested.top,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }

    // Re-scale all per-tab listview columns to the new DPI so the
    // content doesn't end up squished or stretched.
    for (slot, layout) in layouts.into_iter().enumerate() {
        let lv = state.listviews[slot].get();
        if lv.0 == 0 {
            continue;
        }
        set_list_spacing(lv, TAB_LISTVIEW_IDS[slot], new_dpi);
        if let Some(layout) = layout {
            state.applying_columns.set(true);
            layout.apply(lv, listview_column_count(lv) as usize, new_dpi);
            state.applying_columns.set(false);
        }
    }
    autosize_active_listview_columns(state, false);
}

/// Show the listview matching the currently-selected tab; hide the
/// rest. Called once at startup and from WM_NOTIFY/TCN_SELCHANGE.
/// Also starts/stops the Connections-tab refresh timer so we only
/// poll IP Helper when the user is actually looking at it.
fn on_tab_change(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let tab = state.tab.get();
    if tab.0 == 0 {
        return;
    }
    let sel = unsafe { SendMessageW(tab, TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0 as isize;
    let sel_slot = if sel < 0 { 0 } else { sel as usize };
    if sel_slot >= state.listviews.len() {
        return;
    }
    if state.host_view.borrow().as_ref().is_some_and(|view| view.slot != sel_slot) {
        leave_host_view(hwnd, state, true);
    }
    if matches!(sel_slot, 0 | 1 | 2 | 6) {
        request_network_snapshot(state);
    }

    // Hide inactive siblings before revealing the active one. The listview
    // must sit above the tab's content surface in sibling z-order.
    for (slot, lv_cell) in state.listviews.iter().enumerate() {
        let lv = lv_cell.get();
        if lv.0 != 0 && slot != sel_slot {
            unsafe {
                let _ = ShowWindow(lv, SW_HIDE);
            }
        }
    }
    let refresh_rows = sel_slot < 6 && state.rows_dirty[sel_slot].get();
    if refresh_rows {
        repopulate_tab(state, sel_slot);
    }
    if sel_slot == 2 {
        inventory::schedule(state);
    }
    if let Some(lv) = state.listviews.get(sel_slot).map(Cell::get) {
        unsafe {
            let _ = SetWindowPos(
                lv,
                windows::Win32::UI::WindowsAndMessaging::HWND_TOP,
                0,
                0,
                0,
                0,
                SWP_NOMOVE
                    | SWP_NOSIZE
                    | SWP_NOACTIVATE
                    | windows::Win32::UI::WindowsAndMessaging::SWP_SHOWWINDOW,
            );
        }
        redraw_listview(lv);
    }

    // Slot 7 is IDC_LOG (Packets log) — populate from the
    // accumulated event_log buffer when user lands on the tab. The
    // drain timer keeps it live while the tab stays visible.
    if sel_slot == 7 {
        populate_log_tab(state);
    }

    // Index 6 in TAB_LISTVIEW_IDS is IDC_NETWORK (Connections tab).
    let on_network = sel_slot == 6;
    if on_network {
        // Populate immediately so the user doesn't wait for the
        // first timer tick, then arm the periodic refresh.
        populate_connections_tab(state);
        unsafe {
            SetTimer(
                hwnd,
                TIMER_CONNECTIONS_REFRESH,
                CONNECTIONS_REFRESH_MS,
                None,
            );
        }
    } else {
        // Stop polling when the user navigates away — avoids
        // hammering IP Helper for tabs the user can't see.
        unsafe {
            let _ = KillTimer(hwnd, TIMER_CONNECTIONS_REFRESH);
        }
    }

    // Slot 0 is IDC_APPS_PROFILE — drive the live Speed / Interface
    // columns while it's showing, off the same traffic sample the
    // Connections tab uses.
    if sel_slot == 0 {
        if !refresh_rows {
            refresh_apps_traffic_columns(state);
        }
        unsafe {
            SetTimer(hwnd, TIMER_APPS_REFRESH, CONNECTIONS_REFRESH_MS, None);
        }
    } else {
        unsafe {
            let _ = KillTimer(hwnd, TIMER_APPS_REFRESH);
        }
    }

    update_item_count(state, sel_slot);

    // A visible refill may already have fitted this page. Unchanged pages
    // reuse measured widths until content, view, font or DPI changes.
    if state.widths_dirty[sel_slot].get() {
        autosize_active_listview_columns(state, false);
    } else {
        fit_cached_columns(state, sel_slot);
    }
}

/// Update the count without rebuilding or re-enumerating the selected view.
fn update_item_count(state: &WndState, slot: usize) {
    if let Some(key) = startup::status(state) {
        set_status_text(state.status.get(), 1, &t!(key));
        return;
    }
    show_item_count(state, slot);
}

fn show_item_count(state: &WndState, slot: usize) {
    let Some(lv) = state.listviews.get(slot).map(Cell::get) else {
        return;
    };
    if lv.0 != 0 && state.status.get().0 != 0 {
        let count = if slot == 0 {
            state.apps_top_level.get()
        } else {
            unsafe { SendMessageW(lv, windows_lvm_getitemcount(), WPARAM(0), LPARAM(0)).0 as i32 }
        };
        let text = if count == 0 {
            t!("status.empty").to_string()
        } else {
            t!("status.count", count = count).to_string()
        };
        let text = if slot == 0 && count > 0 {
            format!("{}   ·   {}", text, t!("status.traffic_hint"))
        } else {
            text
        };
        set_status_text(state.status.get(), 1, &text);
    }
}

/// `WM_COMMAND` dispatch. `id` is LOWORD(wParam) — the menu /
/// control identifier. `notif` is HIWORD(wParam) — for control
/// notifications (EN_CHANGE, etc.); 0 for menu / accelerator
/// messages.
fn on_command(hwnd: HWND, id: u32, notif: u32) {
    // Search edit (the toolbar rebar's filter box). EN_CHANGE
    // refilters the active tab as the user types; the other
    // edit-control notifications (EN_SETFOCUS=0x0100,
    // EN_KILLFOCUS=0x0200, EN_UPDATE=0x0400, etc.) we don't
    // care about — but we must still early-return on them so
    // they don't fall through to the menu-id match below and
    // hit the "menu id 104 not yet wired up" catchall.
    const EN_CHANGE: u32 = 0x0300;
    if (id as i32) == IDC_SEARCH {
        if notif == EN_CHANGE {
            on_search_changed(hwnd);
        }
        return;
    }
    let id = id as u16;
    if !startup::available(id)
        && unsafe { state_ref(hwnd) }.is_some_and(|s| s.startup.borrow().is_some())
    {
        return;
    }
    // Apps "Rules" submenu — a contiguous range of per-rule commands
    // (Fable #28). Range-checked before the match, mirroring upstream's
    // IDX_RULES_SPECIAL guard (main.c:3094).
    if (IDM_CONTEXT_RULE_FIRST..=IDM_CONTEXT_RULE_LAST).contains(&id) {
        on_context_assign_rule(hwnd, id);
        return;
    }
    // Keyboard-accelerator context commands act on the active tab's
    // listview (Fable #33). The apps right-click path re-dispatches with
    // notif==0 and a live context_target, so gate on notif==1 (the
    // accelerator marker) to avoid intercepting that.
    if notif == 1
        && matches!(
            id,
            IDM_DELETE
                | IDM_ZOOM
                | IDM_TAB_NEXT
                | IDM_TAB_PREV
                | IDM_PROPERTIES
                | IDM_COPY
                | IDM_COPY_VALUE
                | IDM_EXPLORE
        )
    {
        accel_dispatch(hwnd, id);
        return;
    }
    match id {
        IDM_SELECT_ALL => accel_dispatch(hwnd, id),
        IDM_EXIT => on_exit(hwnd),
        IDM_RELEASES => open_releases_page(hwnd),
        IDM_REFRESH => on_refresh(hwnd),
        IDM_RELOAD_PROFILE => on_reload_profile(hwnd),
        IDM_IMPORT => on_import(hwnd),
        IDM_EXPORT => on_export(hwnd),
        IDM_ABOUT => on_about(hwnd),
        IDM_EMERGENCY_RESET => on_emergency_reset(hwnd),
        IDM_CHECKUPDATES => on_check_updates_manual(hwnd),
        IDM_PURGE_UNUSED => on_purge_unused(hwnd),
        IDM_PURGE_MISSING => families::purge_missing(hwnd),
        IDM_PURGE_TIMERS => on_purge_timers(hwnd),
        IDM_FIND => on_focus_search(hwnd),
        IDM_LOGCLEAR | IDM_TRAY_LOGCLEAR => on_log_clear(hwnd),
        IDM_TRAY_LOGSHOW => on_log_show(hwnd),
        // Errors-log (swaplog.txt) show / clear from the tray (Fable #30).
        IDM_TRAY_LOGSHOW_ERR => on_log_err_show(hwnd),
        IDM_TRAY_LOGCLEAR_ERR => on_log_err_clear(hwnd),

        IDM_AUTOSIZECOLUMNS_CHK | IDM_SHOWSEARCHBAR_CHK | IDM_SHOWFILENAMESONLY_CHK => {
            on_view_toggle(hwnd, id)
        }

        IDM_TRAY_START => on_enable_filters(hwnd),
        IDM_TRAY_SHOW => super::tray::toggle_main_window(hwnd),
        IDM_FONT => on_pick_font(hwnd),
        IDM_VIEW_DETAILS | IDM_VIEW_ICON | IDM_VIEW_TILE => on_pick_view_type(hwnd, id),
        IDM_SIZE_SMALL | IDM_SIZE_LARGE | IDM_SIZE_EXTRALARGE => on_pick_icon_size(hwnd, id),
        IDM_OPENRULESEDITOR => on_create_rule(hwnd),
        IDM_SETTINGS => on_open_settings(hwnd),
        IDM_ADD_FILE => on_add_app(hwnd),
        IDM_TRAY_ENABLENOTIFICATIONS_CHK => on_toggle_notifications(hwnd),

        // Apps tab right-click menu (M5.4c). All of these consume
        // `state.context_target` populated at NM_RCLICK time.
        IDM_REMOVE_FROM_PROFILE => on_context_remove(hwnd),
        IDM_EXPLORE => on_context_explore(hwnd),
        IDM_COPY => on_context_copy(hwnd),
        IDM_COPY_VALUE => on_context_copy_value(hwnd),
        IDM_PROPERTIES => on_context_properties(hwnd),
        IDM_TOGGLE_SILENT => on_toggle_app_flag(hwnd, AppFlag::Silent),
        IDM_TOGGLE_UNDELETABLE => on_toggle_app_flag(hwnd, AppFlag::Undeletable),

        other => eprintln!("amwall: menu id {other} not yet wired up"),
    }
}

/// Build + show the apps context menu, then route the chosen
/// command through `on_command`. Stores the right-clicked target on
/// `state.context_target` for the IDM_* handlers to read.
fn on_apps_context_menu(hwnd: HWND, listview_id: i32, activate: &NMITEMACTIVATE) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    if listview_id == IDC_APPS_PROFILE && families::menu(hwnd, state, activate.iItem) {
        return;
    }
    // Map the clicked listview row back to its source-vec index
    // via the `lParam` the populator stamped at insert time. The
    // listview row index alone is stale once filters skip rows.
    let source_idx = {
        let lv_listview = match listview_id {
            id if id == IDC_APPS_PROFILE => state.listviews[0].get(),
            id if id == IDC_APPS_SERVICE => state.listviews[1].get(),
            id if id == IDC_APPS_UWP => state.listviews[2].get(),
            _ => return,
        };
        if lv_listview.0 == 0 {
            return;
        }
        match listview_item_param(lv_listview, activate.iItem) {
            Some(p) => p as usize,
            None => return,
        }
    };
    let target = {
        let profile = state.app.profile.borrow();
        let services = state.services.borrow();
        let uwp = state.uwp_packages.borrow();
        super::apps_context_menu::target_from_source(
            listview_id,
            activate.iItem,
            source_idx,
            &profile,
            &services,
            &uwp,
        )
    };
    let mut target = match target {
        Some(t) => t,
        // Right-click on empty area / out-of-range row — nothing
        // to act on. Could show a different "create new" menu but
        // that's M5.4 polish.
        None => return,
    };
    // Capture the clicked column + its text so "Copy value" (Fable #28)
    // can label itself and copy that column across the selection.
    target.column = activate.iSubItem;
    let lv = apps_listview_hwnd(state, listview_id);
    if !is_row_selected(lv, activate.iItem) {
        select_only_row(lv, activate.iItem);
    }
    target.column_text = listview_item_text(lv, activate.iItem, activate.iSubItem);
    // Build the "Rules" submenu entries for this app (togglable rules).
    let rule_items = {
        let profile = state.app.profile.borrow();
        build_rule_menu_items(&profile, &target.binary_path.to_string_lossy())
    };
    *state.context_target.borrow_mut() = Some(target.clone());

    let paths = collect_selection_paths(state, listview_id, &target);
    let selection = AccessSelection::new(&state.app.profile.borrow(), paths);
    match super::apps_context_menu::show(
        hwnd, &target, &rule_items, selection.paths.len(), selection.hosts > 0,
    ) {
        Some(id @ (IDM_ALLOW | IDM_BLOCK | IDM_TIMER_15MIN | IDM_TIMER_30MIN | IDM_TIMER_1HR | IDM_TIMER_4HR)) => {
            if selection.paths.contains(&target.binary_path) {
                apply_access(hwnd, state, &target.display_name, &selection, id);
            }
        }
        Some(IDM_HOST_CONNECTIONS) => show_host_view(hwnd, state, &target.binary_path, IDC_NETWORK),
        Some(IDM_HOST_SERVICES) => show_host_view(hwnd, state, &target.binary_path, IDC_APPS_SERVICE),
        Some(id) => on_command(hwnd, id as u32, 0),
        None => {}
    }

    // Always clear after the menu — even if no item was picked, the
    // captured target shouldn't persist into the next interaction.
    *state.context_target.borrow_mut() = None;
}

// ===================================================================
// Rules-tab right-click context menu (Fable #27).
// ===================================================================

/// Resolve one of the three Rules-tab listview ids to its HWND
/// (TAB_LISTVIEW_IDS slots 3=Blocklist, 4=System, 5=Custom).
fn rules_listview_hwnd(state: &WndState, listview_id: i32) -> HWND {
    match listview_id {
        x if x == IDC_RULES_BLOCKLIST => state.listviews[3].get(),
        x if x == IDC_RULES_SYSTEM => state.listviews[4].get(),
        x if x == IDC_RULES_CUSTOM => state.listviews[5].get(),
        _ => HWND(0),
    }
}

/// A Rules-tab row resolved to the rule it drives. `CustomUser` mutates
/// `profile.custom_rules[idx].is_enabled` directly; `Override` records a
/// state override keyed by rule name (system / blocklist / preset-custom
/// rules are read-only, so their enabled state lives in
/// profile.rule_configs).
enum RuleTarget {
    CustomUser(usize),
    Override {
        name: String,
        default: bool,
    },
}

/// Checkbox and bulk actions resolve the exact source stamped into the
/// displayed item. A new search must never reinterpret an existing row.
fn resolve_rule_row(state: &WndState, listview_id: i32, row: i32) -> Option<RuleTarget> {
    if row < 0 {
        return None;
    }
    let lv = rules_listview_hwnd(state, listview_id);
    if lv.0 == 0 {
        return None;
    }
    let source = listview_item_param(lv, row)?;
    let internal = &state.app.internal_profile;
    let rule = match listview_id {
        IDC_RULES_CUSTOM if source < 0 => internal.custom_rules.get(!source as usize)?,
        IDC_RULES_CUSTOM => {
            let idx = source as usize;
            let profile = state.app.profile.try_borrow().ok()?;
            profile.custom_rules.get(idx)?;
            return Some(RuleTarget::CustomUser(idx));
        }
        IDC_RULES_SYSTEM => internal.system_rules.get(source as usize)?,
        IDC_RULES_BLOCKLIST => internal.blocklist_rules.get(source as usize)?,
        _ => return None,
    };
    Some(RuleTarget::Override {
        name: rule.name.clone(),
        default: if listview_id == IDC_RULES_BLOCKLIST {
            state.app.settings.try_borrow().ok()?.policy().0.action_for(&rule.name)
                != crate::install::BlocklistAction::Disable
        } else {
            rule.is_enabled
        },
    })
}

/// True if `row` currently carries LVIS_SELECTED.
fn is_row_selected(lv: HWND, row: i32) -> bool {
    if lv.0 == 0 || row < 0 {
        return false;
    }
    let st = unsafe {
        SendMessageW(
            lv,
            LVM_GETITEMSTATE,
            WPARAM(row as usize),
            LPARAM(LVIS_SELECTED.0 as isize),
        )
    }
    .0 as u32;
    (st & LVIS_SELECTED.0) != 0
}

/// Clear the selection and select+focus just `row` (Explorer-style, for
/// a right-click on a not-yet-selected row).
fn select_only_row(lv: HWND, row: i32) {
    if lv.0 == 0 || row < 0 {
        return;
    }
    let clear = LVITEMW {
        state: LIST_VIEW_ITEM_STATE_FLAGS(0),
        stateMask: LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0),
        ..Default::default()
    };
    use windows::Win32::UI::Controls::LVIS_FOCUSED;
    let sel = LVITEMW {
        state: LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0 | LVIS_FOCUSED.0),
        stateMask: LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0 | LVIS_FOCUSED.0),
        ..Default::default()
    };
    unsafe {
        SendMessageW(
            lv,
            LVM_SETITEMSTATE,
            WPARAM(usize::MAX),
            LPARAM(&clear as *const _ as isize),
        );
        SendMessageW(
            lv,
            LVM_SETITEMSTATE,
            WPARAM(row as usize),
            LPARAM(&sel as *const _ as isize),
        );
    }
}

/// Show the Rules-tab context menu and dispatch the chosen command
/// through a dedicated, tab-aware match (NOT on_command — the shared
/// ids would otherwise hit the Apps handlers). Mirrors upstream
/// _app_message_contextmenu's rules branch (messages.c:622-675).
fn on_rules_context_menu(hwnd: HWND, listview_id: i32, activate: &NMITEMACTIVATE) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let lv = rules_listview_hwnd(state, listview_id);
    if lv.0 == 0 {
        return;
    }
    let row = activate.iItem;
    if row < 0 {
        return;
    }
    // A right-click doesn't auto-select in a listview. Ensure the clicked
    // row is selected so selection-based Edit/Delete act on it; if it was
    // already part of a multi-selection, leave that intact for bulk
    // Check/Uncheck.
    if !is_row_selected(lv, row) {
        select_only_row(lv, row);
    }

    let is_custom = listview_id == IDC_RULES_CUSTOM;
    // Only user-added Custom rows are editable/deletable; presets and all
    // system/blocklist rows are read-only.
    let is_deletable = is_custom
        && matches!(
            listview_item_param(lv, row).map(classify_user_rule_row),
            Some(UserRuleRow::User(_))
        );
    let column_text = listview_item_text(lv, row, activate.iSubItem);

    let target = super::rules_context_menu::RulesContextTarget {
        listview_id,
        row,
        column: activate.iSubItem,
        is_custom,
        is_deletable,
        column_text,
    };
    let Some(id) = super::rules_context_menu::show(hwnd, &target) else {
        return;
    };
    match id {
        IDM_OPENRULESEDITOR => on_create_rule(hwnd),
        IDM_PROPERTIES => on_edit_selected_rule(hwnd),
        IDM_DELETE => on_delete_selected_rule(hwnd),
        IDM_CHECK => on_rules_bulk_enable(hwnd, listview_id, true),
        IDM_UNCHECK => on_rules_bulk_enable(hwnd, listview_id, false),
        IDM_SELECT_ALL => on_rules_select_all(hwnd, listview_id),
        IDM_COPY => on_rules_copy(hwnd, listview_id, None),
        IDM_COPY_VALUE => on_rules_copy(hwnd, listview_id, Some(activate.iSubItem)),
        _ => {}
    }
}

/// Enable / disable every selected rule (Fable #27 — Check / Uncheck).
/// Resolves all selected rows to rule identities first, then applies and
/// persists once (a single reinstall), reusing the exact row→rule
/// mapping via `resolve_rule_row`.
fn on_rules_bulk_enable(hwnd: HWND, listview_id: i32, enable: bool) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let lv = rules_listview_hwnd(state, listview_id);
    if lv.0 == 0 {
        return;
    }
    let rows = selected_rows(lv, -1);
    if rows.is_empty() {
        return;
    }
    let targets: Vec<RuleTarget> = rows
        .iter()
        .filter_map(|&r| resolve_rule_row(state, listview_id, r))
        .collect();
    if targets.is_empty() {
        return;
    }
    let previous = state.app.profile.borrow().clone();
    let mut profile_dirty = false;
    for t in &targets {
        match t {
            RuleTarget::CustomUser(idx) => {
                let mut profile = state.app.profile.borrow_mut();
                if let Some(rule) = profile.custom_rules.get_mut(*idx) {
                    if rule.is_enabled != enable {
                        rule.is_enabled = enable;
                        profile_dirty = true;
                    }
                }
            }
            RuleTarget::Override { name, default } => {
                profile_dirty |= crate::internal_rules_state::set_enabled(
                    &mut state.app.profile.borrow_mut(), name, enable, *default,
                );
            }
        }
    }
    if !profile_dirty { return; }
    if !save_profile_to_disk(state) {
        state.app.profile.replace(previous);
        return;
    }
    populate_user_rules(state);
    populate_internal_rules(state, IDC_RULES_SYSTEM);
    populate_internal_rules(state, IDC_RULES_BLOCKLIST);
    on_tab_change(hwnd);
    reinstall_filters_if_active(hwnd, state);
}

/// Select every row on the given Rules listview (Ctrl+A / menu).
fn on_rules_select_all(hwnd: HWND, listview_id: i32) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let lv = rules_listview_hwnd(state, listview_id);
    if lv.0 == 0 {
        return;
    }
    let item = LVITEMW {
        state: LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0),
        stateMask: LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0),
        ..Default::default()
    };
    unsafe {
        SendMessageW(
            lv,
            LVM_SETITEMSTATE,
            WPARAM(usize::MAX),
            LPARAM(&item as *const _ as isize),
        );
    }
}

/// Copy selected Rules rows to the clipboard. `column = None` joins all
/// columns per row with ", "; `Some(c)` copies just that column. One row
/// per line (Fable #27, mirrors upstream _app_command_copy).
fn on_rules_copy(hwnd: HWND, listview_id: i32, column: Option<i32>) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let lv = rules_listview_hwnd(state, listview_id);
    if lv.0 == 0 {
        return;
    }
    let rows = selected_rows(lv, -1);
    if rows.is_empty() {
        return;
    }
    let lines: Vec<String> = match column {
        Some(c) => rows
            .iter()
            .map(|&r| listview_item_text(lv, r, c).unwrap_or_default())
            .collect(),
        None => {
            let ncols = listview_column_count(lv).max(1);
            rows.iter()
                .map(|&r| {
                    (0..ncols)
                        .map(|c| listview_item_text(lv, r, c).unwrap_or_default())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .collect()
        }
    };
    set_clipboard_text(hwnd, &lines.join("\r\n"));
}

// ===================================================================
// Network + Log tab context menus (Fable #27 parts 2 & 3).
// ===================================================================

/// Copy the selected rows of any report listview. `column = None` joins
/// all columns per row with ", "; `Some(c)` copies just that column.
fn copy_selected(hwnd: HWND, lv: HWND, column: Option<i32>) {
    if lv.0 == 0 {
        return;
    }
    let rows = selected_rows(lv, -1);
    if rows.is_empty() {
        return;
    }
    let lines: Vec<String> = match column {
        Some(c) => rows
            .iter()
            .map(|&r| listview_item_text(lv, r, c).unwrap_or_default())
            .collect(),
        None => {
            let ncols = listview_column_count(lv).max(1);
            rows.iter()
                .map(|&r| {
                    (0..ncols)
                        .map(|c| listview_item_text(lv, r, c).unwrap_or_default())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .collect()
        }
    };
    set_clipboard_text(hwnd, &lines.join("\r\n"));
}

/// Select every row of a report listview.
fn select_all_rows(lv: HWND) {
    if lv.0 == 0 {
        return;
    }
    let item = LVITEMW {
        state: LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0),
        stateMask: LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0),
        ..Default::default()
    };
    unsafe {
        SendMessageW(
            lv,
            LVM_SETITEMSTATE,
            WPARAM(usize::MAX),
            LPARAM(&item as *const _ as isize),
        );
    }
}

/// Open a file's containing folder in Explorer with it pre-selected.
fn explore_path(hwnd: HWND, path: &std::path::Path) {
    if path.as_os_str().is_empty() {
        return;
    }
    let args = format!("/select,\"{}\"", path.display());
    let mut wargs = wide(&args);
    let mut wexe = wide("explorer.exe");
    let mut wverb = wide("open");
    unsafe {
        ShellExecuteW(
            hwnd,
            windows::core::PCWSTR(wverb.as_mut_ptr()),
            windows::core::PCWSTR(wexe.as_mut_ptr()),
            windows::core::PCWSTR(wargs.as_mut_ptr()),
            windows::core::PCWSTR::null(),
            windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
        );
    }
}

/// Select + scroll to the Apps-Profile row whose stamped source index
/// maps to `path`.
fn select_apps_row_by_path(state: &WndState, path: &std::path::Path) {
    families::reveal(state, path);
    let lv = state.listviews[0].get();
    if lv.0 == 0 {
        return;
    }
    let count = unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0 as i32;
    let profile = state.app.profile.borrow();
    for row in 0..count {
        if let Some(src) = listview_item_param(lv, row).map(|p| p as usize) {
            if profile.apps.get(src).is_some_and(|a| a.path == path) {
                drop(profile);
                select_only_row(lv, row);
                unsafe {
                    SendMessageW(lv, LVM_ENSUREVISIBLE, WPARAM(row as usize), LPARAM(0));
                }
                return;
            }
        }
    }
}

/// "Show in list": add the app to the profile if it isn't there, switch
/// to the Apps Profile tab, and select the app's row. Mirrors upstream's
/// _app_command_properties network/log cases (messages.c:2789/2820).
fn show_app_in_list(hwnd: HWND, state: &WndState, path: &std::path::Path) {
    if path.as_os_str().is_empty() {
        return;
    }
    let mut known = {
        let profile = state.app.profile.borrow();
        app_index(&profile.apps, path).map(|i| profile.apps[i].path.clone())
    };
    if known.is_none() {
        known = queue_upgrade(state, &state.app.profile.borrow(), path, None);
    }
    let path = known.as_deref().unwrap_or(path);
    let added = {
        let mut profile = state.app.profile.borrow_mut();
        if known.is_some() {
            false
        } else {
            profile.apps.push(undecided(path));
            true
        }
    };
    if added {
        save_profile_to_disk(state);
        state.rows_dirty[0].set(true);
    }
    // Switch the tab control to Apps Profile (index 0) and repopulate.
    let tab = state.tab.get();
    if tab.0 != 0 {
        unsafe {
            SendMessageW(tab, TCM_SETCURSEL, WPARAM(0), LPARAM(0));
        }
    }
    on_tab_change(hwnd);
    if added {
        reinstall_filters_if_active(hwnd, state);
    }
    select_apps_row_by_path(state, path);
}

/// Render an (ip, port) pair as an amwall rule-string matcher. `None`
/// for the unspecified address (nothing to match).
fn addr_port_rule_string(ip: std::net::IpAddr, port: u16) -> Option<String> {
    if ip.is_unspecified() {
        return None;
    }
    Some(if port == 0 {
        ip.to_string()
    } else {
        match ip {
            std::net::IpAddr::V4(a) => format!("{a}:{port}"),
            std::net::IpAddr::V6(a) => format!("[{a}]:{port}"),
        }
    })
}

/// Build a BLOCK rule pre-filled from an endpoint pair + app, for the
/// Network / Log "Create rule..." command (upstream _app_command_openeditor,
/// messages.c:2587/2635).
fn build_endpoint_rule(
    name: &str,
    local: Option<(std::net::IpAddr, u16)>,
    remote: Option<(std::net::IpAddr, u16)>,
    protocol: Option<u8>,
    direction: crate::profile::Direction,
    app_path: Option<&str>,
) -> crate::profile::Rule {
    crate::profile::Rule {
        name: name.to_string(),
        remote: remote.and_then(|(ip, p)| addr_port_rule_string(ip, p)),
        local: local.and_then(|(ip, p)| addr_port_rule_string(ip, p)),
        direction,
        action: crate::profile::Action::Block,
        protocol,
        address_family: None,
        apps: app_path.map(|s| s.to_string()),
        is_services: false,
        is_enabled: true,
        os_version: None,
        comment: None,
    }
}

/// Open the rule editor pre-filled with `rule`; on OK push it to
/// custom_rules and persist/repopulate/reinstall.
fn create_rule_prefilled(hwnd: HWND, state: &WndState, rule: crate::profile::Rule) {
    let apps_snapshot = state.app.profile.borrow().apps.clone();
    let new_rule = match super::rule_editor::open(hwnd, Some(&rule), &apps_snapshot) {
        Some(r) => r,
        None => return,
    };
    let previous = state.app.profile.borrow().clone();
    state.app.profile.borrow_mut().custom_rules.push(new_rule);
    if !commit_rule_change(hwnd, state, previous) { return; }
    populate_user_rules(state);
    on_tab_change(hwnd);
    reinstall_filters_if_active(hwnd, state);
    set_status_text(state.status.get(), 0, &t!("status.rule_added"));
}

/// Tear down the selected live connection (Network "Close connection").
/// Needs elevation and only works for IPv4 established TCP.
fn on_close_connection(hwnd: HWND, state: &WndState, conn: &super::connections::Connection) {
    match super::connections::close_connection(conn) {
        Ok(()) => {
            populate_connections_tab(state);
            on_tab_change(hwnd);
            set_status_text(state.status.get(), 0, "Connection closed.");
        }
        Err(code) => {
            eprintln!("amwall: close_connection failed: 0x{code:08x}");
            let msg = if !super::is_elevated() {
                "Closing a connection requires running AskWall as administrator."
            } else {
                "Failed to close the connection."
            };
            set_status_text(state.status.get(), 0, msg);
        }
    }
}

/// Show the Network-tab context menu and dispatch its command.
fn on_network_context_menu(hwnd: HWND, activate: &NMITEMACTIVATE) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let lv = state.listviews[6].get();
    let row = activate.iItem;
    if lv.0 == 0 || row < 0 {
        return;
    }
    if !is_row_selected(lv, row) {
        select_only_row(lv, row);
    }
    let Some(src) = listview_item_param(lv, row).map(|p| p as usize) else {
        return;
    };
    let conn = state.connections.borrow().get(src).cloned();
    let Some(conn) = conn else {
        return;
    };
    // A recent flow may outlive its process. Resolve actions from this
    // observation only, never by looking up a potentially recycled PID.
    let path = connection_path(&state.network_snapshot.borrow().process_paths, &conn)
        .map(std::path::Path::to_owned);
    let target = super::net_log_context_menu::NetContextTarget {
        has_path: path.is_some(),
        is_closable: conn.is_closable(),
        column: activate.iSubItem,
        column_text: listview_item_text(lv, row, activate.iSubItem),
    };
    let Some(id) = super::net_log_context_menu::show_network(hwnd, &target) else {
        return;
    };
    match id {
        IDM_SHOW_IN_LIST => {
            if let Some(p) = &path {
                show_app_in_list(hwnd, state, p);
            }
        }
        IDM_OPENRULESEDITOR => {
            let proto = match conn.protocol {
                super::connections::Protocol::Tcp => Some(6u8),
                super::connections::Protocol::Udp => Some(17u8),
            };
            let app_str = path.as_ref().map(|p| p.to_string_lossy().into_owned());
            let rule = build_endpoint_rule(
                &conn.process,
                Some((conn.local.ip, conn.local.port)),
                Some((conn.remote.ip, conn.remote.port)),
                proto,
                crate::profile::Direction::Any,
                app_str.as_deref(),
            );
            create_rule_prefilled(hwnd, state, rule);
        }
        IDM_EXPLORE => {
            if let Some(p) = &path {
                explore_path(hwnd, p);
            }
        }
        IDM_CLOSE_CONNECTION => on_close_connection(hwnd, state, &conn),
        IDM_SELECT_ALL => select_all_rows(lv),
        IDM_COPY => copy_selected(hwnd, lv, None),
        IDM_COPY_VALUE => copy_selected(hwnd, lv, Some(activate.iSubItem)),
        _ => {}
    }
}

/// Show the Log-tab context menu and dispatch its command.
fn on_log_context_menu(hwnd: HWND, activate: &NMITEMACTIVATE) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let lv = state.listviews[7].get();
    let row = activate.iItem;
    if lv.0 == 0 || row < 0 {
        return;
    }
    if !is_row_selected(lv, row) {
        select_only_row(lv, row);
    }
    let Some(evt_idx) = log_event_index(state, lv, row) else {
        return;
    };
    // Clone the detail we need so the event_log borrow drops before the
    // menu (which pumps messages and could re-enter the log).
    let details = {
        let log = state.event_log.borrow();
        match log.get(evt_idx) {
            Some(crate::wfp::events::NetEvent::Drop(d))
            | Some(crate::wfp::events::NetEvent::Allow(d)) => Some(d.clone()),
            _ => None,
        }
    };
    let Some(details) = details else {
        return;
    };
    let app_path = log_app_path(details.app_path.as_deref(), nt_path_to_win32);
    let target = super::net_log_context_menu::LogContextTarget {
        has_path: app_path.is_some(),
        column: activate.iSubItem,
        column_text: listview_item_text(lv, row, activate.iSubItem),
    };
    let Some(id) = super::net_log_context_menu::show_log(hwnd, &target) else {
        return;
    };
    match id {
        IDM_SHOW_IN_LIST => {
            if let Some(p) = app_path.as_deref() {
                show_app_in_list(hwnd, state, std::path::Path::new(p));
            }
        }
        IDM_OPENRULESEDITOR => {
            let dir = match details.direction {
                Some(crate::wfp::events::NetDirection::Inbound) => {
                    crate::profile::Direction::Inbound
                }
                Some(crate::wfp::events::NetDirection::Outbound) => {
                    crate::profile::Direction::Outbound
                }
                None => crate::profile::Direction::Any,
            };
            let Some(path) = app_path.as_deref() else { return };
            // Use the spelling stored in the profile (including %variables%)
            // for the editor's exact checkbox match. Explorer uses the real path.
            let target = {
                let profile = state.app.profile.borrow();
                app_index(&profile.apps, std::path::Path::new(path))
                    .map(|i| profile.apps[i].path.to_string_lossy().into_owned())
            };
            let rule = build_endpoint_rule(
                log_basename(path),
                details.local_addr.zip(details.local_port),
                details.remote_addr.zip(details.remote_port),
                details.protocol,
                dir,
                Some(target.as_deref().unwrap_or(path)),
            );
            create_rule_prefilled(hwnd, state, rule);
        }
        IDM_EXPLORE => {
            if let Some(p) = app_path.as_deref() {
                explore_path(hwnd, std::path::Path::new(p));
            }
        }
        IDM_TRAY_LOGCLEAR => on_log_clear(hwnd),
        IDM_SELECT_ALL => select_all_rows(lv),
        IDM_COPY => copy_selected(hwnd, lv, None),
        IDM_COPY_VALUE => copy_selected(hwnd, lv, Some(activate.iSubItem)),
        _ => {}
    }
}

// ===================================================================
// Keyboard-accelerator dispatch for context commands (Fable #33).
// ===================================================================

/// First selected row of a listview, or -1.
fn first_selected_row(lv: HWND) -> i32 {
    if lv.0 == 0 {
        return -1;
    }
    unsafe {
        SendMessageW(
            lv,
            LVM_GETNEXTITEM,
            WPARAM(usize::MAX),
            LPARAM(LVNI_SELECTED as isize),
        )
    }
    .0 as i32
}

/// Run an Apps-tab context command fired from a keyboard accelerator:
/// synthesize a ContextTarget from the first selected row, stash it,
/// dispatch through the existing context handler, then clear — the same
/// set/dispatch/clear pattern on_apps_context_menu uses for the mouse.
fn run_focused_apps_command(hwnd: HWND, state: &WndState, listview_id: i32, cmd: u16) {
    let lv = apps_listview_hwnd(state, listview_id);
    let row = first_selected_row(lv);
    if row < 0 {
        return;
    }
    if listview_id == IDC_APPS_PROFILE && cmd == IDM_PROPERTIES && families::toggle(state, row) {
        return;
    }
    let Some(src) = listview_item_param(lv, row).map(|p| p as usize) else {
        return;
    };
    let target = {
        let profile = state.app.profile.borrow();
        let services = state.services.borrow();
        let uwp = state.uwp_packages.borrow();
        super::apps_context_menu::target_from_source(
            listview_id,
            row,
            src,
            &profile,
            &services,
            &uwp,
        )
    };
    let Some(target) = target else {
        return;
    };
    *state.context_target.borrow_mut() = Some(target);
    match cmd {
        IDM_PROPERTIES => on_context_properties(hwnd),
        IDM_COPY | IDM_COPY_VALUE => on_context_copy(hwnd),
        IDM_EXPLORE => on_context_explore(hwnd),
        _ => {}
    }
    *state.context_target.borrow_mut() = None;
}

/// Dispatch a keyboard-accelerator context command to the active tab.
/// Tab-switch and zoom are tab-independent; the rest act on the active
/// tab's listview (upstream dispatches these by focus, main.c:3844+).
fn accel_dispatch(hwnd: HWND, cmd: u16) {
    use windows::Win32::UI::WindowsAndMessaging::{IsZoomed, SW_MAXIMIZE, SW_RESTORE, ShowWindow};
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let tab_ctl = state.tab.get();
    if tab_ctl.0 == 0 {
        return;
    }
    let sel = unsafe { SendMessageW(tab_ctl, TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0 as isize;
    if sel < 0 {
        return;
    }
    // Tab-independent commands.
    match cmd {
        IDM_TAB_NEXT | IDM_TAB_PREV => {
            let n = TAB_LISTVIEW_IDS.len() as isize;
            let next = if cmd == IDM_TAB_NEXT {
                (sel + 1) % n
            } else {
                (sel - 1 + n) % n
            };
            unsafe {
                SendMessageW(tab_ctl, TCM_SETCURSEL, WPARAM(next as usize), LPARAM(0));
            }
            on_tab_change(hwnd);
            return;
        }
        IDM_ZOOM => {
            let zoomed = unsafe { IsZoomed(hwnd).as_bool() };
            unsafe {
                let _ = ShowWindow(hwnd, if zoomed { SW_RESTORE } else { SW_MAXIMIZE });
            }
            return;
        }
        _ => {}
    }
    let tab = sel as usize;
    let listview_id = TAB_LISTVIEW_IDS.get(tab).copied().unwrap_or(0);
    match tab {
        0..=2 => match cmd {
            IDM_SELECT_ALL => on_apps_select_all(hwnd, listview_id),
            IDM_DELETE => on_apps_delete_selected(hwnd, listview_id),
            IDM_PROPERTIES | IDM_COPY | IDM_COPY_VALUE | IDM_EXPLORE => {
                run_focused_apps_command(hwnd, state, listview_id, cmd)
            }
            _ => {}
        },
        3..=5 => match cmd {
            IDM_SELECT_ALL => on_rules_select_all(hwnd, listview_id),
            IDM_COPY | IDM_COPY_VALUE => on_rules_copy(hwnd, listview_id, None),
            // Edit/Delete hardcode the Custom listview (listviews[5]) and
            // read its selection, so they must fire ONLY when the Custom
            // tab is active — otherwise Del/Enter on the System/Blocklist
            // tabs would act on a stale Custom-tab selection (review
            // finding). System/Blocklist rules aren't editable/deletable.
            IDM_PROPERTIES if tab == 5 => on_edit_selected_rule(hwnd),
            IDM_DELETE if tab == 5 => on_delete_selected_rule(hwnd),
            _ => {}
        },
        6 | 7 => {
            let lv = state.listviews[tab].get();
            match cmd {
                IDM_SELECT_ALL => select_all_rows(lv),
                IDM_COPY | IDM_COPY_VALUE => copy_selected(hwnd, lv, None),
                // Enter → Show-in-list, the menu's bold default (review
                // finding — was dropped to the no-op arm).
                IDM_PROPERTIES => accel_show_in_list(hwnd, state, tab),
                _ => {}
            }
        }
        _ => {}
    }
}

/// Enter on the Network/Log tab: resolve the first selected row to its
/// app path and jump to it in the Apps list (Show-in-list) — the bold
/// default of both context menus (review finding).
fn accel_show_in_list(hwnd: HWND, state: &WndState, tab: usize) {
    let lv = state.listviews[tab].get();
    let row = first_selected_row(lv);
    if row < 0 {
        return;
    }
    let path = if tab == 6 {
        let Some(src) = listview_item_param(lv, row).map(|p| p as usize) else {
            return;
        };
        let snapshot = state.network_snapshot.borrow();
        state.connections.borrow().get(src)
            .and_then(|c| connection_path(&snapshot.process_paths, c))
            .map(std::path::Path::to_owned)
    } else {
        let Some(index) = log_event_index(state, lv, row) else { return };
        let log = state.event_log.borrow();
        match log.get(index) {
            Some(crate::wfp::events::NetEvent::Drop(d))
            | Some(crate::wfp::events::NetEvent::Allow(d)) => {
                log_app_path(d.app_path.as_deref(), nt_path_to_win32).map(std::path::PathBuf::from)
            }
            _ => None,
        }
    };
    if let Some(p) = path {
        if !p.as_os_str().is_empty() {
            show_app_in_list(hwnd, state, &p);
        }
    }
}

/// The item parameter indexes the sorted source snapshot, not the filtered
/// row number. Use the native selection and avoid any process or socket I/O.
fn on_connection_custom_draw(state: &WndState, lparam: LPARAM) -> LRESULT {
    use windows::Win32::UI::Controls::LVCDI_ITEM;
    let default = LRESULT(CDRF_DODEFAULT as isize);
    let draw = unsafe { &mut *(lparam.0 as *mut NMLVCUSTOMDRAW) };
    let lv = draw.nmcd.hdr.hwndFrom;
    if lv.0 == 0 || lv != state.listviews[6].get() {
        return default;
    }
    if draw.nmcd.dwDrawStage == CDDS_PREPAINT {
        return LRESULT(CDRF_NOTIFYITEMDRAW as isize);
    }
    // A themed report list can set CDIS_SELECTED on every item during
    // WM_PRINT. Query LVIS_SELECTED for the actual visible row instead.
    if draw.nmcd.dwDrawStage != CDDS_ITEMPREPAINT || draw.dwItemType != LVCDI_ITEM
        || is_row_selected(lv, draw.nmcd.dwItemSpec as i32)
    {
        return default;
    }
    let Ok(settings) = state.app.settings.try_borrow() else { return default };
    if !settings.highlight_connection {
        return default;
    }
    let Ok(connections) = state.connections.try_borrow() else { return default };
    let Some(conn) = connections.get(draw.nmcd.lItemlParam.0 as usize) else { return default };
    let Ok(snapshot) = state.network_snapshot.try_borrow() else { return default };
    if !conn.has_remote_tcp_peer(&snapshot.interfaces) {
        return default;
    }
    let Some((text, fill)) = super::theme::connection_row_colors(lv, settings.color_connection)
        else { return default };
    draw.clrText = text;
    draw.clrTextBk = fill;
    LRESULT(CDRF_NEWFONT as isize)
}

/// The notification supplies this list's own item stamp. Never resolve a
/// synthetic group through another window or treat its root as a program.
fn on_apps_custom_draw(hwnd: HWND, lparam: LPARAM, listview_id: i32) -> LRESULT {
    use windows::Win32::UI::Controls::{CDDS_ITEMPOSTPAINT, CDRF_NOTIFYPOSTPAINT, LVCDI_ITEM};
    let draw = unsafe { &mut *(lparam.0 as *mut NMLVCUSTOMDRAW) };
    let default = LRESULT(CDRF_DODEFAULT as isize);
    let stage = draw.nmcd.dwDrawStage;
    if stage == CDDS_PREPAINT { return LRESULT(CDRF_NOTIFYITEMDRAW as isize); }
    if draw.dwItemType != LVCDI_ITEM { return default; }
    let Some(state) = (unsafe { state_ref(hwnd) }) else { return default };
    let lv = draw.nmcd.hdr.hwndFrom;
    if lv != apps_listview_hwnd(state, listview_id) { return default; }
    let stamp = draw.nmcd.lItemlParam.0;
    if listview_id == IDC_APPS_PROFILE && stamp < 0 {
        let mixed = state.families.try_borrow()
            .is_ok_and(|groups| groups.get((!stamp) as usize).is_some_and(families::Family::mixed));
        if !mixed { return default; }
        if stage == CDDS_ITEMPREPAINT {
            return LRESULT(CDRF_NOTIFYPOSTPAINT as isize);
        }
        if stage == CDDS_ITEMPOSTPAINT {
            families::paint_mixed(draw);
        }
        return default;
    }
    if stage != CDDS_ITEMPREPAINT || is_row_selected(lv, draw.nmcd.dwItemSpec as i32) {
        return default;
    }
    let path = match listview_id {
        IDC_APPS_PROFILE => state.app.profile.try_borrow().ok()
            .and_then(|profile| profile.apps.get(stamp as usize).map(|app| app.path.clone())),
        IDC_APPS_SERVICE => state.services.try_borrow().ok()
            .and_then(|services| services.get(stamp as usize).map(|service| service.image_path.clone())),
        _ => None,
    };
    let Some(path) = path.filter(|p| !p.as_os_str().is_empty()) else { return default };
    let Some((text, fill)) = pick_app_row_color(&path, state)
        .and_then(|color| super::theme::row_colors(lv, color)) else { return default };
    draw.clrText = text;
    draw.clrTextBk = fill;
    LRESULT(CDRF_NEWFONT as isize)
}

/// Pick a row color following upstream's `_app_getappcolor` priority
/// ladder (profile.c:714-795), first match wins. Every category is now
/// gated on its per-category enable flag and reads its color from
/// `Settings` (Fable #31 — was hard-coded and un-gated). Order:
///   1. Invalid   — file doesn't exist on disk (uninstalled app).
///   2. Connection — an active TCP/UDP endpoint right now.
///   3. Signed    — passes `WinVerifyTrust` (cached).
///   4. Pico      — WSL/Linux subsystem process. Detection isn't
///      path-driven (every Pico process spawns from `wsl.exe`), so this
///      step is reserved — `is_pico` always returns false today.
///   5. Undelete  — a "Prevent removal" (is_undeletable) app.
///   6. System    — OS-bundled binary under `C:\Windows\`.
///
/// The `Special` (User rules) category is intentionally NOT applied
/// here: upstream gates it on `!is_profilelist`, i.e. it colors only
/// Network / Log / Rules rows, which amwall does not yet colorize (no
/// NM_CUSTOMDRAW is wired for those tabs). First match wins; `None`
/// leaves the listview's default background.
fn pick_app_row_color(
    path: &std::path::Path,
    state: &WndState,
) -> Option<windows::Win32::Foundation::COLORREF> {
    use windows::Win32::Foundation::COLORREF;
    let s = state.app.settings.borrow();
    // Resolve `%VAR%` before touching the filesystem — a profile
    // imported from simplewall stores most entries as
    // `%ProgramFiles%\…`, and testing the literal string marked every
    // one of them "does not exist" (issue #11's sibling, issue #12).
    let resolved = crate::profile::App::resolve(path);
    // 1. Invalid (path doesn't exist on disk).
    if s.highlight_invalid && !path.as_os_str().is_empty() && !resolved.is_file() {
        return Some(COLORREF(s.color_invalid));
    }
    // 2. Active connection — refreshed by populate_apps_tab.
    //    Compare lowercased: connected_paths is stored lowercase to match
    //    the lowercase profile path (Windows paths are case-insensitive).
    if s.highlight_connection && !path.as_os_str().is_empty() {
        let lc = std::path::PathBuf::from(path_match_key(path));
        if state.connected_paths.borrow().contains(&lc) {
            return Some(COLORREF(s.color_connection));
        }
    }
    // 3. Signed (cached — first paint slow, subsequent fast).
    if s.highlight_signed && path_is_signed_cached(state, path) {
        return Some(COLORREF(s.color_signed));
    }
    // 4. Pico — reserved; detection isn't path-driven (always false).
    if s.highlight_pico && is_pico(path) {
        return Some(COLORREF(s.color_pico));
    }
    // 5. Undelete — app flagged "Prevent removal". Looked up by exact
    //    path (profile-tab rows key on app.path; service/UWP rows don't
    //    match a path-keyed entry, so they stay uncolored — parity with
    //    upstream, which gates Undelete on ptr_app->is_undeletable).
    if s.highlight_undelete
        && state
            .app
            .profile
            .borrow()
            .apps
            .iter()
            .any(|a| a.is_undeletable && a.path == path)
    {
        return Some(COLORREF(s.color_undelete));
    }
    // 6. System (Windows-bundled binaries).
    if s.highlight_system {
        if let Some(txt) = path.to_str() {
            if txt.to_lowercase().starts_with(r"c:\windows\") {
                return Some(COLORREF(s.color_system));
            }
        }
    }
    None
}

/// Returns the cached `WinVerifyTrust` result for `path`, or
/// `false` if the worker hasn't gotten to it yet. The colorizer
/// uses this — paint stays fast, and the apps tab repaints
/// once the worker fills the cache. Verification itself happens
/// on a background thread fed by `signed_tx` (queued from
/// `populate_apps_tab`).
/// Normalized key for matching a stored app path against some *other*
/// path — an OS-reported image path, or a rule's `apps=` token.
///
/// Two normalizations, both load-bearing:
///   * `%VAR%` expansion (issue #12) — a profile entry stored as
///     `%ProgramFiles%\App\app.exe` never equalled the OS's
///     `C:\Program Files\App\app.exe`, so the "talking now" highlight,
///     the Speed/Interface columns and rule cross-references were all
///     silently dead for every imported entry.
///   * lowercasing — the profile stores lowercase while
///     `process_full_path` returns the OS's real casing, and Windows
///     paths are case-insensitive.
fn path_match_key(path: &std::path::Path) -> String {
    crate::profile::App::resolve(path)
        .to_string_lossy()
        .to_ascii_lowercase()
}

fn path_is_signed_cached(state: &WndState, path: &std::path::Path) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    match state.signed_cache.lock() {
        Ok(g) => g.get(path).map(|info| info.signed).unwrap_or(false),
        Err(_) => false,
    }
}

/// Cached signer display name for `path`, or `None` if the
/// worker hasn't seen it yet, the binary isn't signed, or
/// `Settings.use_certificates` is off (worker skipped the
/// extraction). Used by App Properties / Connections / connect-
/// prompt for the signer surface.
fn path_signer_cached(state: &WndState, path: &std::path::Path) -> Option<String> {
    if path.as_os_str().is_empty() {
        return None;
    }
    match state.signed_cache.lock() {
        Ok(g) => g.get(path).and_then(|info| info.signer.clone()),
        Err(_) => None,
    }
}

use super::trusted_update::{SignedInfo, verify_signature};

/// WSL "Pico" process detection. Path-only classification can't
/// distinguish Pico from regular processes (every Pico instance
/// hangs off `wsl.exe` / `wslhost.exe` and the actual Linux
/// binary lives in the per-distro filesystem). Detecting at row-
/// paint time would need a process snapshot + per-PID query of
/// `ProcessSubsystemInformation` via `NtQueryInformationProcess`,
/// which is heavier than the row-color decision warrants.
/// Returning `false` here reserves the color slot in the
/// priority chain so the structure stays parallel to upstream
/// without surfacing the (always-empty) blue.
fn is_pico(_path: &std::path::Path) -> bool {
    false
}

/// Keep the menu, confirmation and saved decision on the same identities even
/// if a nested message loop refreshes or reorders the list.
struct AccessSelection {
    paths: std::collections::BTreeSet<std::path::PathBuf>,
    saved: Vec<crate::profile::App>,
    hosts: usize,
}

impl AccessSelection {
    fn new(
        profile: &crate::profile::Profile,
        paths: impl IntoIterator<Item = std::path::PathBuf>,
    ) -> Self {
        let paths: std::collections::BTreeSet<_> =
            paths.into_iter().filter(|p| !p.as_os_str().is_empty()).collect();
        let saved: Vec<_> = profile.apps.iter().filter(|a| paths.contains(&a.path)).cloned().collect();
        let hosts = saved.iter().filter(|a| super::apps_context_menu::is_system_host(a)).count();
        Self { paths, saved, hosts }
    }

    fn approve(
        &self,
        profile: &std::cell::RefCell<crate::profile::Profile>,
        allow: bool,
        ask: impl FnOnce(&Self) -> bool,
    ) -> bool {
        let current = || profile.try_borrow().is_ok_and(|p| {
            p.apps.iter().filter(|a| self.paths.contains(&a.path)).eq(&self.saved)
        });
        if self.paths.is_empty() || !current() {
            return false;
        }
        if !allow || (self.paths.len() == 1 && self.hosts == 0) {
            return true;
        }
        ask(self) && current()
    }

    fn apply(&self, profile: &mut crate::profile::Profile, enable: bool, now: i64, expiry: i64) {
        let mut pending = self.paths.clone();
        for app in &mut profile.apps {
            if pending.remove(&app.path) {
                crate::decisions::choose(app, enable);
                app.timer = expiry;
            }
        }
        // Services and Store packages may not have a profile entry yet.
        profile.apps.extend(pending.into_iter().map(|path| crate::profile::App {
            path,
            is_enabled: enable,
            is_silent: false,
            explicit_block: !enable,
            prompt_shown: false,
            is_undeletable: false,
            timestamp: now,
            timer: expiry,
            hash: None,
            update_identity: None,
            review_change: false,
            comment: None,
        }));
    }
}

fn approve_host_access(hwnd: HWND, state: &WndState, path: &std::path::Path) -> bool {
    let selection = AccessSelection::new(&state.app.profile.borrow(), [path.to_owned()]);
    selection.hosts == 1 && selection.approve(&state.app.profile, true, |items| confirm_access(hwnd, items))
}

/// Resolve a checkbox through its stamped source, save the complete decision,
/// then update the enabled policy and the visible group.
fn on_listview_checkbox_toggle(hwnd: HWND, listview_id: i32, row: i32, new_enabled: bool) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    if row < 0 || state.applying_checkbox.get() {
        return;
    }
    // Resolve the identity before opening a modal dialog. A refresh may reorder
    // the rows while waiting. Shared services use their short name, never the host.
    let app_path = if matches!(listview_id, IDC_APPS_PROFILE | IDC_APPS_SERVICE | IDC_APPS_UWP) {
        let lv = apps_listview_hwnd(state, listview_id);
        let Some(source) = listview_item_param(lv, row) else { return; };
        if listview_id == IDC_APPS_PROFILE && source < 0 {
            families::check(hwnd, state, row, new_enabled);
            return;
        }
        let target = {
            let Ok(profile) = state.app.profile.try_borrow() else { return; };
            let Ok(services) = state.services.try_borrow() else { return; };
            let Ok(packages) = state.uwp_packages.try_borrow() else { return; };
            super::apps_context_menu::target_from_source(
                listview_id, row, source as usize, &profile, &services, &packages,
            )
        };
        let Some(target) = target else { return; };
        if listview_id == IDC_APPS_PROFILE {
            let selection = AccessSelection::new(&state.app.profile.borrow(), [target.binary_path]);
            if new_enabled && target.system_host {
                set_checkbox_image(&state.applying_checkbox, lv, row, 1);
            }
            if selection.approve(&state.app.profile, new_enabled, |items| confirm_access(hwnd, items)) {
                startup::stage(hwnd, state, &selection, new_enabled, true);
            }
            return;
        }
        if new_enabled && target.system_host {
            // Restore the saved image before the modal loop. Only a committed
            // decision repaints the checkbox as checked.
            set_checkbox_image(&state.applying_checkbox, lv, row, 1);
            if !approve_host_access(hwnd, state, &target.binary_path) {
                return;
            }
        }
        Some(target.binary_path)
    } else {
        None
    };
    let Ok(previous) = state.app.profile.try_borrow().map(|p| p.clone()) else { return; };

    let mut profile_dirty = false;
    let mut repopulate_apps_id: Option<i32> = None;
    let mut repopulate_user_rules = false;
    let mut repopulate_internal_id: Option<i32> = None;

    match listview_id {
        IDC_APPS_SERVICE | IDC_APPS_UWP => {
            if let Some(path) = app_path.as_ref().filter(|p| !p.as_os_str().is_empty()) {
                let Ok(mut profile) = state.app.profile.try_borrow_mut() else { return; };
                if let Some(app) = profile.apps.iter_mut().find(|a| a.path == *path) {
                    profile_dirty = super::app_properties::set_app_checkbox(app, new_enabled);
                } else {
                    profile.apps.push(crate::profile::App {
                        path: path.clone(),
                        is_enabled: new_enabled,
                        is_silent: false,
                        explicit_block: !new_enabled,
                        prompt_shown: false,
                        is_undeletable: false,
                        timestamp: crate::decisions::now(),
                        timer: 0,
                        hash: None,
                        update_identity: None,
                        review_change: false,
                        comment: None,
                    });
                    profile_dirty = true;
                }
            }
            repopulate_apps_id = Some(listview_id);
        }
        IDC_RULES_CUSTOM | IDC_RULES_SYSTEM | IDC_RULES_BLOCKLIST => {
            match resolve_rule_row(state, listview_id, row) {
                Some(RuleTarget::CustomUser(idx)) => {
                    let Ok(mut profile) = state.app.profile.try_borrow_mut() else {
                        return;
                    };
                    if let Some(rule) = profile.custom_rules.get_mut(idx) {
                        if rule.is_enabled != new_enabled {
                            rule.is_enabled = new_enabled;
                            profile_dirty = true;
                        }
                    }
                }
                Some(RuleTarget::Override { name, default }) => {
                    let Ok(mut profile) = state.app.profile.try_borrow_mut() else {
                        return;
                    };
                    profile_dirty = crate::internal_rules_state::set_enabled(
                        &mut profile, &name, new_enabled, default,
                    );
                }
                None => return,
            }
            if listview_id == IDC_RULES_CUSTOM {
                repopulate_user_rules = true;
            } else {
                repopulate_internal_id = Some(listview_id);
            }
        }
        _ => {}
    }

    let saved = profile_dirty && save_profile_to_disk(state);
    if profile_dirty && !saved {
        state.app.profile.replace(previous);
    }
    if let Some(id) = repopulate_apps_id {
        state.rows_dirty[1].set(true);
        state.rows_dirty[2].set(true);
        populate_apps_tab(state);
        match id {
            IDC_APPS_SERVICE => populate_services_tab(state),
            IDC_APPS_UWP => populate_uwp_tab(state),
            _ => {}
        }
    }
    if repopulate_user_rules {
        populate_user_rules(state);
    }
    if let Some(id) = repopulate_internal_id {
        populate_internal_rules(state, id);
    }
    if saved {
        arm_expiry(hwnd, state);
        if repopulate_apps_id.is_some() {
            // Services and Store packages are keyed by service name / SID.
            let targets = state.app.profile.borrow().apps.iter()
                .filter(|a| Some(&a.path) == app_path.as_ref()).cloned().collect::<Vec<_>>();
            apply_target_rules(hwnd, state, &targets);
        } else {
            reinstall_filters_if_active(hwnd, state);
        }
    }
}

fn on_apps_column_click(hwnd: HWND, column: i32) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let mut sort = state.apps_sort.get();
    if sort.column == column {
        sort.ascending = !sort.ascending;
    } else {
        sort.column = column;
        sort.ascending = false;
    }
    state.apps_sort.set(sort);
    populate_apps_tab(state);
}

/// Column-header click on the Connections tab: set/toggle the sort and
/// re-render. First click on a column sorts descending; clicking the
/// same column again flips to ascending.
fn on_network_column_click(hwnd: HWND, column: i32) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let mut sort = state.network_sort.get();
    if sort.column == column {
        sort.ascending = !sort.ascending;
    } else {
        sort.column = column;
        sort.ascending = false;
    }
    state.network_sort.set(sort);
    state.connections_dirty.set(true);
    populate_connections_tab(state);
}

/// Order the connection rows per the current [`NetworkSortState`].
/// `column == -1` leaves enumeration order untouched. Numeric columns
/// (ports, speeds, total) compare as numbers; the rest compare as
/// strings. The async Host columns (2, 5) have no stable sort key, so
/// they're treated as equal (no-op) rather than sorting on a
/// half-populated cache.
fn sort_connections(conns: &mut [super::connections::Connection], sort: NetworkSortState) {
    use std::cmp::Ordering;
    if sort.column < 0 {
        return;
    }
    conns.sort_by(|a, b| {
        let ord = match sort.column {
            0 => a
                .process
                .to_ascii_lowercase()
                .cmp(&b.process.to_ascii_lowercase()),
            1 => a.local.ip.cmp(&b.local.ip),
            3 => a.local.port.cmp(&b.local.port),
            4 => a.remote.ip.cmp(&b.remote.ip),
            6 => a.remote.port.cmp(&b.remote.port),
            7 => a.protocol.label().cmp(b.protocol.label()),
            8 => a.direction.cmp(&b.direction),
            9 => a.state.cmp(b.state),
            10 => a.download_speed.cmp(&b.download_speed),
            11 => a.upload_speed.cmp(&b.upload_speed),
            12 => a.total_bytes.cmp(&b.total_bytes),
            _ => Ordering::Equal,
        };
        if sort.ascending { ord } else { ord.reverse() }
    });
}

/// `true` if either Ctrl key is currently pressed. Used to
/// disambiguate plain-A from Ctrl-A in LVN_KEYDOWN handlers
/// (NMLVKEYDOWN doesn't carry modifier state).
fn ctrl_is_down() -> bool {
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, VK_CONTROL};
    let s = unsafe { GetKeyState(VK_CONTROL.0 as i32) };
    (s as u16 & 0x8000) != 0
}

fn on_apps_select_all(hwnd: HWND, listview_id: i32) {
    if let Some(state) = unsafe { state_ref(hwnd) } {
        select_all_rows(apps_listview_hwnd(state, listview_id));
    }
}

/// Walk the active apps-tab listview's selected rows, recover
/// each row's source-vec index via the lParam stamp, and remove
/// the corresponding profile entries. Reinstalls filters
/// afterwards if filters are active.
///
/// Per-tab semantics:
///   - Apps Profile: drops the matching `profile.apps[]` slots.
///   - Services: removes any `profile.apps[]` whose `path`
///     matches the selected services' SCM short name — does NOT
///     touch the SCM service itself.
///   - UWP: removes any `profile.apps[]` whose `path` matches
///     the selected packages' SID. SID-less rows (registry hive
///     incomplete) silently no-op.
fn on_apps_delete_selected(hwnd: HWND, listview_id: i32) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let lv = match listview_id {
        x if x == IDC_APPS_PROFILE => state.listviews[0].get(),
        x if x == IDC_APPS_SERVICE => state.listviews[1].get(),
        x if x == IDC_APPS_UWP => state.listviews[2].get(),
        _ => return,
    };
    if lv.0 == 0 {
        return;
    }

    // Walk LVM_GETNEXTITEM(LVNI_SELECTED) until we run out of
    // selected rows, collecting source indices via lParam.
    let mut source_indices: Vec<usize> = Vec::new();
    let mut next: i32 = -1;
    loop {
        next = unsafe {
            SendMessageW(
                lv,
                LVM_GETNEXTITEM,
                WPARAM(next as isize as usize),
                LPARAM(LVNI_SELECTED as isize),
            )
        }
        .0 as i32;
        if next < 0 {
            break;
        }
        if let Some(p) = listview_item_param(lv, next) {
            if p >= 0 {
                source_indices.push(p as usize);
            }
        }
    }
    if source_indices.is_empty() {
        return;
    }

    // Confirm only on bulk deletes (>1 row) to keep single-row
    // delete responsive — same key (Del) the user already uses
    // for individual removal via the right-click menu.
    if source_indices.len() > 1 && !confirm_bulk_delete(hwnd, source_indices.len()) {
        return;
    }

    let previous = state.app.profile.borrow().apps.clone();
    let mut removed = 0usize;
    match listview_id {
        x if x == IDC_APPS_PROFILE => {
            // Sort indices descending so removals don't shift
            // later indices we still need to read.
            source_indices.sort_unstable_by(|a, b| b.cmp(a));
            let mut profile = state.app.profile.borrow_mut();
            for idx in source_indices {
                if idx < profile.apps.len() {
                    // Skip apps flagged "Prevent removal" (is_undeletable),
                    // matching on_context_remove and upstream
                    // (messages.c:2382) — the Del accelerator now routes
                    // here, so this path must honor the flag too (review
                    // finding).
                    if profile.apps[idx].is_undeletable {
                        continue;
                    }
                    profile.apps.remove(idx);
                    removed += 1;
                }
            }
        }
        x if x == IDC_APPS_SERVICE => {
            // Collect the matched service short-names first, then
            // retain-by-not-in-set on profile.apps. Avoids the
            // index-shift issue and cleanly handles services
            // whose name doesn't have a profile entry (no-op for
            // those rows).
            let services = state.services.borrow();
            let paths: Vec<std::path::PathBuf> = source_indices
                .into_iter()
                .filter_map(|i| {
                    services
                        .get(i)
                        .map(|s| std::path::PathBuf::from(&s.service_name))
                })
                .collect();
            let mut profile = state.app.profile.borrow_mut();
            let before = profile.apps.len();
            // Keep "Prevent removal" apps even when matched (review finding).
            profile
                .apps
                .retain(|a| a.is_undeletable || !paths.contains(&a.path));
            removed = before - profile.apps.len();
        }
        x if x == IDC_APPS_UWP => {
            // Match by package SID — same identifier the right-
            // click and install paths use.
            let uwp = state.uwp_packages.borrow();
            let sids: Vec<std::path::PathBuf> = source_indices
                .into_iter()
                .filter_map(|i| {
                    uwp.get(i)
                        .and_then(|p| p.package_sid.as_deref())
                        .map(std::path::PathBuf::from)
                })
                .collect();
            if !sids.is_empty() {
                let mut profile = state.app.profile.borrow_mut();
                let before = profile.apps.len();
                // Keep "Prevent removal" apps even when matched (review finding).
                profile
                    .apps
                    .retain(|a| a.is_undeletable || !sids.contains(&a.path));
                removed = before - profile.apps.len();
            }
        }
        _ => return,
    }

    if removed == 0 {
        set_status_text(state.status.get(), 0, &t!("status.nothing_to_remove"));
        return;
    }

    let saved = save_app_choices(state, previous);
    populate_apps_tab(state);
    populate_services_tab(state);
    populate_uwp_tab(state);
    on_tab_change(hwnd);
    // Repaint after the profile mutation.
    repaint_active_apps_listview(hwnd, state);
    if !saved || !reinstall_filters_if_active(hwnd, state) { return; }
    set_status_text(
        state.status.get(),
        0,
        &t!("status.removed_entries", count = removed),
    );
}

/// MessageBox confirm for bulk-delete. Yes/No, default No so a
/// stray Enter doesn't wipe the list.
fn confirm_bulk_delete(hwnd: HWND, count: usize) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO};
    let msg = wide(&t!("message.bulk_delete_confirm", count = count));
    let title = wide(&t!("dialog.confirm_bulk_delete"));
    let r = unsafe {
        MessageBoxW(
            hwnd,
            PCWSTR(msg.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    };
    r == IDYES
}

/// Apply one menu command to the identities shown when the menu opened.
fn apply_access(
    hwnd: HWND,
    state: &WndState,
    display_name: &str,
    selection: &AccessSelection,
    command: u16,
) {
    let duration = match command {
        IDM_ALLOW | IDM_BLOCK => 0,
        IDM_TIMER_15MIN => 15 * 60,
        IDM_TIMER_30MIN => 30 * 60,
        IDM_TIMER_1HR => 60 * 60,
        IDM_TIMER_4HR => 4 * 60 * 60,
        _ => return,
    };
    let affected = selection.paths.len();
    let enable = command != IDM_BLOCK;
    if (duration != 0 && affected != 1)
        || !selection.approve(&state.app.profile, enable, |items| confirm_access(hwnd, items))
    {
        return;
    }
    if duration == 0 && selection.saved.len() == affected
        && selection.saved.iter().all(|a| a.kind() == crate::profile::AppKind::File)
    {
        startup::stage(hwnd, state, selection, enable, false);
        return;
    }

    let now = crate::decisions::now();
    let expiry = if duration == 0 { 0 } else { now + duration };
    let previous = state.app.profile.borrow().apps.clone();
    selection.apply(&mut state.app.profile.borrow_mut(), enable, now, expiry);

    let saved = save_app_choices(state, previous);
    populate_apps_tab(state);
    populate_services_tab(state);
    populate_uwp_tab(state);
    on_tab_change(hwnd);
    if !saved { return; }
    arm_expiry(hwnd, state);
    if !reinstall_filters_if_active(hwnd, state) { return; }

    let msg = match (enable, affected) {
        (true, 1) if duration != 0 => t!("status.timed_allow", name = display_name),
        (true, 1) => t!("status.allowed_count", name = display_name),
        (false, 1) => t!("message.blocked_notification", app = display_name),
        (true, _) => t!("status.selection_allowed", count = affected),
        (false, _) => t!("status.selection_blocked", count = affected),
    };
    set_status_text(state.status.get(), 0, &msg);
}

/// Walk the listview's selected rows and return the corresponding
/// binary paths via the source-vec lookup the populator stamped
/// into LVITEMW.lParam. Empty selection falls back to the single
/// right-clicked target so a bare right-click still works on
/// just that row.
fn collect_selection_paths(
    state: &WndState,
    listview_id: i32,
    fallback_target: &super::apps_context_menu::ContextTarget,
) -> Vec<std::path::PathBuf> {
    let lv = apps_listview_hwnd(state, listview_id);
    let source_indices: Vec<_> = selected_rows(lv, -1)
        .into_iter()
        .filter_map(|row| listview_item_param(lv, row).map(|idx| idx as usize))
        .collect();

    if source_indices.is_empty() {
        return vec![fallback_target.binary_path.clone()];
    }

    let mut out: Vec<std::path::PathBuf> = Vec::new();
    match listview_id {
        x if x == IDC_APPS_PROFILE => {
            let profile = state.app.profile.borrow();
            for idx in source_indices {
                if let Some(app) = profile.apps.get(idx) {
                    if !app.path.as_os_str().is_empty() {
                        out.push(app.path.clone());
                    }
                }
            }
        }
        x if x == IDC_APPS_SERVICE => {
            let services = state.services.borrow();
            for idx in source_indices {
                if let Some(svc) = services.get(idx) {
                    if !svc.service_name.is_empty() {
                        out.push(std::path::PathBuf::from(&svc.service_name));
                    }
                }
            }
        }
        x if x == IDC_APPS_UWP => {
            // Map each selected UWP row to its package SID (carried as a
            // SID-shaped path, same as the single-row context target).
            // App::kind() detects the S-1-15-2-... form as AppKind::Uwp,
            // so these route through the FWPM_CONDITION_ALE_PACKAGE_ID
            // install path. Rows whose SID didn't resolve are skipped.
            // Fable sweep finding #21 (multi-select half).
            let uwp = state.uwp_packages.borrow();
            for idx in source_indices {
                if let Some(sid) = uwp.get(idx).and_then(|p| p.package_sid.as_deref()) {
                    out.push(std::path::PathBuf::from(sid));
                }
            }
        }
        _ => {}
    }
    out
}

/// Resolve one of the three Apps-tab listview ids to its HWND.
fn apps_listview_hwnd(state: &WndState, listview_id: i32) -> HWND {
    match listview_id {
        x if x == IDC_APPS_PROFILE => state.listviews[0].get(),
        x if x == IDC_APPS_SERVICE => state.listviews[1].get(),
        x if x == IDC_APPS_UWP => state.listviews[2].get(),
        _ => HWND(0),
    }
}

// ---- Apps "Rules" submenu support (Fable #28) ----
//
// The submenu lists togglable rules; a click assigns/unassigns the
// selected app(s) to that rule. Both the menu build and the dispatch
// must decode the same combined index space, so both go through
// `togglable_rules` — the single source of order + filtering.

/// A rule referenced by the Apps "Rules" submenu — either a system or a
/// custom rule, by its index within that vector.
#[derive(Clone, Copy)]
enum RuleRef {
    System(usize),
    Custom(usize),
}

/// A "global" rule is enabled with no app list — it applies to every
/// app, so it must not appear as a per-app toggle (assigning an app
/// would silently narrow it). Mirrors upstream's helper.c:1211-1220.
fn is_global_rule(r: &crate::profile::Rule) -> bool {
    r.is_enabled && r.apps.as_deref().is_none_or(|a| a.trim().is_empty())
}

/// The combined, filtered list of togglable rules in menu order:
/// system rules first, then custom rules, globals excluded. The index
/// into this Vec is the submenu command offset from IDM_CONTEXT_RULE_FIRST.
///
/// KNOWN PARITY GAP (review finding): this takes the USER profile, whose
/// `system_rules` is always empty (only the bundled internal profile has
/// a `<rules_system>` section) — so in practice only user-added Custom
/// rules appear. Upstream's submenu also lists the built-in preset rules
/// (marked `*`). amwall can't yet do that: presets live read-only in the
/// internal profile and have no per-app app-list override mechanism
/// (internal_rules_state tracks only enabled/disabled), so offering them
/// here would produce a no-op. They remain toggleable on the Rules tab.
/// The RuleRef::System branch is kept for forward-compat if a migrated
/// user profile ever carries `<rules_system>`.
fn togglable_rules(profile: &crate::profile::Profile) -> Vec<RuleRef> {
    let mut out = Vec::new();
    for (i, r) in profile.system_rules.iter().enumerate() {
        if !is_global_rule(r) {
            out.push(RuleRef::System(i));
        }
    }
    for (i, r) in profile.custom_rules.iter().enumerate() {
        if !is_global_rule(r) {
            out.push(RuleRef::Custom(i));
        }
    }
    out
}

/// Whether a rule's `apps` list (`|`-separated) already references
/// `token`. Case-insensitive to match Windows path semantics.
fn rule_apps_contains(apps: Option<&str>, token: &str) -> bool {
    apps.is_some_and(|a| {
        a.split('|')
            .map(str::trim)
            .any(|t| t.eq_ignore_ascii_case(token))
    })
}

/// Add or remove `token` in a rule's `apps` string, normalizing back to
/// `None` when the list empties. Mirrors upstream `_app_setruletoapp`
/// (helper.c:1298).
fn set_rule_app(rule: &mut crate::profile::Rule, token: &str, add: bool) {
    let mut apps: Vec<String> = rule
        .apps
        .as_deref()
        .map(|a| {
            a.split('|')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let pos = apps.iter().position(|s| s.eq_ignore_ascii_case(token));
    if add {
        if pos.is_none() {
            apps.push(token.to_string());
        }
    } else if let Some(p) = pos {
        apps.remove(p);
    }
    rule.apps = if apps.is_empty() {
        None
    } else {
        Some(apps.join("|"))
    };
}

/// Build the "Rules" submenu entries for `app_token`: one per togglable
/// rule, in the same order `togglable_rules` yields, with a `*` suffix
/// on system (built-in) rules and a check when the rule already applies
/// to the app.
fn build_rule_menu_items(
    profile: &crate::profile::Profile,
    app_token: &str,
) -> Vec<super::apps_context_menu::RuleMenuItem> {
    togglable_rules(profile)
        .iter()
        .map(|rref| {
            let (rule, is_system) = match rref {
                RuleRef::System(i) => (&profile.system_rules[*i], true),
                RuleRef::Custom(i) => (&profile.custom_rules[*i], false),
            };
            let checked = rule_apps_contains(rule.apps.as_deref(), app_token);
            let mut label = t!("context.apply_rule", name = &rule.name).to_string();
            if is_system {
                // SZ_RULE_INTERNAL_MENU marker (main.h:101).
                label.push_str(" *");
            }
            super::apps_context_menu::RuleMenuItem { label, checked }
        })
        .collect()
}

/// Assign / unassign the selected app(s) to the rule the submenu id
/// decodes to (Fable #28). Add-vs-remove is decided ONCE from the first
/// selected app's current membership so a mixed selection all moves the
/// same way (upstream _app_command_idtorules, messages.c:1852); adding
/// the first app auto-enables the rule, removing the last disables it.
fn on_context_assign_rule(hwnd: HWND, id: u16) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let target = match state.context_target.borrow().clone() {
        Some(t) => t,
        None => return,
    };
    let paths = collect_selection_paths(state, target.listview_id, &target);
    let tokens: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return;
    }
    let previous = state.app.profile.borrow().clone();
    let k = (id - IDM_CONTEXT_RULE_FIRST) as usize;
    {
        let mut profile = state.app.profile.borrow_mut();
        // Copy out the RuleRef so the immutable borrow ends before the
        // mutable one below (togglable_rules returns an owned Vec).
        let rref = togglable_rules(&profile).get(k).copied();
        let Some(rref) = rref else {
            return;
        };
        let rule: &mut crate::profile::Rule = match rref {
            RuleRef::System(i) => &mut profile.system_rules[i],
            RuleRef::Custom(i) => &mut profile.custom_rules[i],
        };
        let add = !rule_apps_contains(rule.apps.as_deref(), &tokens[0]);
        for tk in &tokens {
            set_rule_app(rule, tk, add);
        }
        let has_apps = rule.apps.as_deref().is_some_and(|a| !a.trim().is_empty());
        if add && has_apps {
            rule.is_enabled = true;
        } else if !add && !has_apps {
            rule.is_enabled = false;
        }
    }
    if !commit_rule_change(hwnd, state, previous) { return; }
    populate_user_rules(state);
    populate_internal_rules(state, IDC_RULES_SYSTEM);
    populate_apps_tab(state);
    on_tab_change(hwnd);
    set_status_text(state.status.get(), 0, &t!("status.rule_updated"));
}

/// Remove the selected app entries from the profile (Fable #28 — bulk).
/// Apps flagged "Prevent removal" (is_undeletable) are skipped, matching
/// the flag's documented purpose and upstream graying Delete on them.
/// Falls back to the single right-clicked row when nothing is selected.
fn on_context_remove(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let target = match state.context_target.borrow().clone() {
        Some(t) => t,
        None => return,
    };
    let paths = collect_selection_paths(state, target.listview_id, &target);
    if paths.is_empty() {
        return;
    }
    let previous = state.app.profile.borrow().apps.clone();
    let removed;
    {
        let mut profile = state.app.profile.borrow_mut();
        let before = profile.apps.len();
        profile.apps.retain(|a| {
            if a.is_undeletable {
                return true;
            }
            !paths.iter().any(|p| p == &a.path)
        });
        removed = before - profile.apps.len();
    }
    if !save_app_choices(state, previous) { return; }
    populate_apps_tab(state);
    populate_services_tab(state);
    populate_uwp_tab(state);
    on_tab_change(hwnd);
    repaint_active_apps_listview(hwnd, state);
    if !reinstall_filters_if_active(hwnd, state) { return; }
    let msg = if removed == 1 {
        format!("Removed: {}", target.display_name)
    } else {
        format!("Removed {removed} app(s).")
    };
    set_status_text(state.status.get(), 0, &msg);
}

/// Open the binary's containing folder in Explorer with the file
/// pre-selected. Uses `ShellExecuteW("open", "explorer.exe",
/// "/select, <path>")` — the canonical idiom that handles paths
/// with spaces, NT-style native paths, and missing folders gracefully
/// (Explorer just opens at the closest existing parent).
fn on_context_explore(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let target = match state.context_target.borrow().clone() {
        Some(t) => t,
        None => return,
    };
    if target.binary_path.as_os_str().is_empty() {
        return;
    }
    let path_str = target.binary_path.display().to_string();
    let args = format!("/select,\"{path_str}\"");
    let mut wargs = wide(&args);
    let mut wexe = wide("explorer.exe");
    let mut wverb = wide("open");
    unsafe {
        windows::Win32::UI::Shell::ShellExecuteW(
            hwnd,
            windows::core::PCWSTR(wverb.as_mut_ptr()),
            windows::core::PCWSTR(wexe.as_mut_ptr()),
            windows::core::PCWSTR(wargs.as_mut_ptr()),
            windows::core::PCWSTR::null(),
            windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
        );
    }
}

/// Copy all columns of every selected row to the clipboard, one row per
/// line, columns joined by ", " (Fable #28 — was display-name only).
/// Mirrors upstream _app_command_copy / IDM_COPY (messages.c:2091).
fn on_context_copy(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let target = match state.context_target.borrow().clone() {
        Some(t) => t,
        None => return,
    };
    let lv = apps_listview_hwnd(state, target.listview_id);
    if lv.0 == 0 {
        // No listview (shouldn't happen) — fall back to the name.
        set_clipboard_text(hwnd, &target.display_name);
        return;
    }
    let ncols = listview_column_count(lv).max(1);
    let rows = selected_rows(lv, target.row);
    let lines: Vec<String> = rows
        .iter()
        .map(|&row| {
            (0..ncols)
                .map(|c| listview_item_text(lv, row, c).unwrap_or_default())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .collect();
    set_clipboard_text(hwnd, &lines.join("\r\n"));
}

/// Copy just the right-clicked column's value across the selected rows,
/// one per line (Fable #28 — IDM_COPY_VALUE, messages.c:2091). The
/// column index rides on the captured ContextTarget.
fn on_context_copy_value(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let target = match state.context_target.borrow().clone() {
        Some(t) => t,
        None => return,
    };
    let lv = apps_listview_hwnd(state, target.listview_id);
    if lv.0 == 0 {
        return;
    }
    let col = target.column.max(0);
    let rows = selected_rows(lv, target.row);
    let lines: Vec<String> = rows
        .iter()
        .map(|&row| listview_item_text(lv, row, col).unwrap_or_default())
        .collect();
    set_clipboard_text(hwnd, &lines.join("\r\n"));
}

/// Properties: open the App properties modal for the right-clicked
/// row's profile entry. Grayed out in the menu for UWP and not-yet-
/// added rows, so when this fires we know `target.in_profile` is
/// true and `target.binary_path` matches an `App` in the profile.
/// On Save, replace the matched entry, persist, repopulate.
fn on_context_properties(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let target = match state.context_target.borrow().clone() {
        Some(t) => t,
        None => return,
    };
    if !target.in_profile || target.binary_path.as_os_str().is_empty() {
        return;
    }

    let initial = {
        let profile = state.app.profile.borrow();
        match profile.apps.iter().find(|a| a.path == target.binary_path) {
            Some(a) => a.clone(),
            None => return,
        }
    };

    let signer = path_signer_cached(state, &target.binary_path);
    let updated = match super::app_properties::open(hwnd, &initial, signer.as_deref()) {
        Some(u) => u,
        None => return, // Close / no edits.
    };
    if target.system_host && !initial.is_enabled && updated.is_enabled
        && !approve_host_access(hwnd, state, &target.binary_path)
    {
        return;
    }

    let previous = state.app.profile.borrow().apps.clone();
    {
        let mut profile = state.app.profile.borrow_mut();
        if let Some(slot) = profile
            .apps
            .iter_mut()
            .find(|a| a.path == target.binary_path)
        {
            if *slot != initial { return; }
            *slot = updated;
        } else { return; }
    }
    let saved = save_app_choices(state, previous);
    populate_apps_tab(state);
    populate_services_tab(state);
    populate_uwp_tab(state);
    on_tab_change(hwnd);
    if !saved { return; }
    arm_expiry(hwnd, state);
    if !reinstall_filters_if_active(hwnd, state) { return; }
    set_status_text(
        state.status.get(),
        0,
        &format!("Saved: {}", target.display_name),
    );
}

/// Push UTF-16 text to the clipboard. Standard Win32 idiom:
/// `OpenClipboard` → `EmptyClipboard` → `GlobalAlloc(GMEM_MOVEABLE)`
/// → `GlobalLock` + memcpy → `GlobalUnlock` → `SetClipboardData`
/// (which takes ownership of the HGLOBAL on success). On failure the
/// HGLOBAL is freed locally so we don't leak.
pub(crate) fn set_clipboard_text(hwnd: HWND, text: &str) {
    use windows::Win32::Foundation::{GlobalFree, HANDLE};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    use windows::Win32::System::Ole::CF_UNICODETEXT;

    let mut wide_text: Vec<u16> = text.encode_utf16().collect();
    wide_text.push(0);
    let bytes = std::mem::size_of_val(wide_text.as_slice());

    let hmem = match unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes) } {
        Ok(h) => h,
        Err(_) => return,
    };
    let dst = unsafe { GlobalLock(hmem) } as *mut u16;
    if dst.is_null() {
        unsafe {
            let _ = GlobalFree(hmem);
        }
        return;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(wide_text.as_ptr(), dst, wide_text.len());
        let _ = GlobalUnlock(hmem);
    }

    if unsafe { OpenClipboard(hwnd) }.is_err() {
        unsafe {
            let _ = GlobalFree(hmem);
        }
        return;
    }
    unsafe {
        let _ = EmptyClipboard();
        // Clipboard takes ownership of the HGLOBAL on success;
        // free it ourselves on failure to avoid leaking.
        let handle = HANDLE(hmem.0 as isize);
        if SetClipboardData(CF_UNICODETEXT.0 as u32, handle).is_err() {
            let _ = GlobalFree(hmem);
        }
        let _ = CloseClipboard();
    }
}

/// Flip the `Settings` field tied to this menu id, persist, update
/// the menu's check mark, apply any window-level side effect.
fn on_view_toggle(hwnd: HWND, id: u16) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let new_value = {
        let mut s = state.app.settings.borrow_mut();
        let field = match id {
            IDM_AUTOSIZECOLUMNS_CHK => &mut s.autosize_columns,
            IDM_SHOWSEARCHBAR_CHK => &mut s.show_search_bar,
            IDM_SHOWFILENAMESONLY_CHK => &mut s.show_filenames_only,
            _ => return,
        };
        *field = !*field;
        *field
    };

    set_menu_check(hwnd, id, new_value);

    // Persist immediately. A failure to write isn't user-visible
    // beyond the stderr line — the in-memory state still reflects
    // the toggle, just won't survive restart.
    let path = state.app.settings_path.borrow().clone();
    if let Err(e) = state.app.settings.borrow().save(&path) {
        eprintln!("amwall: settings: save failed for {}: {e}", path.display());
    }

    // Visual side effects.
    match id {
        IDM_SHOWSEARCHBAR_CHK => apply_search_bar_visibility(hwnd, new_value),
        IDM_SHOWFILENAMESONLY_CHK => {
            // Short names / full paths affect Apps tab rendering.
            populate_apps_tab(state);
        }
        IDM_AUTOSIZECOLUMNS_CHK if new_value => {
            // Explicit user request — apply immediately rather than
            // waiting for the next refill (upstream's `is_forced`).
            invalidate_column_widths(state);
            autosize_active_listview_columns(state, true);
        }
        _ => {}
    }
}

/// Skip-UAC toggle: register or unregister the Task Scheduler
/// entry that lets future amwall launches elevate without a UAC
/// prompt. The first time this is enabled, Windows shows a UAC
/// prompt because writing a HIGHEST-runlevel task requires admin;
/// every subsequent launch is silent.
///
/// Implementation: the actual register/unregister calls happen in
/// a child amwall.exe process (via `-skipuac-register` /
/// `-skipuac-unregister`) so we get auto-elevation through the
/// existing `ensure_admin` ShellExecuteEx-runas helper. We wait
/// for the child, then read back the actual task state even on cancellation.
fn apply_skipuac_toggle(state: &WndState, requested: bool) {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{INFINITE, WaitForSingleObject};
    use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    use windows::core::PCWSTR;

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("amwall: skipuac: cannot resolve own exe: {e}");
            sync_skipuac_setting(state);
            return;
        }
    };
    let exe_w: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let arg = if requested {
        "-skipuac-register"
    } else {
        "-skipuac-unregister"
    };
    let arg_w: Vec<u16> = arg.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(exe_w.as_ptr()),
        lpParameters: PCWSTR(arg_w.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    let exec_ok = unsafe { ShellExecuteExW(&mut sei) };
    if exec_ok.is_err() || sei.hProcess.0 == 0 {
        eprintln!("amwall: skipuac: ShellExecuteExW(runas) failed (UAC denied?)");
        sync_skipuac_setting(state);
        return;
    }
    unsafe {
        let _ = WaitForSingleObject(sei.hProcess, INFINITE);
        let _ = CloseHandle(sei.hProcess);
    }

    sync_skipuac_setting(state);
}

fn sync_skipuac_setting(state: &WndState) {
    let actual = crate::skipuac::is_registered();
    {
        let mut s = state.app.settings.borrow_mut();
        s.skip_uac_warning = actual;
    }
    let path = state.app.settings_path.borrow().clone();
    if let Err(e) = state.app.settings.borrow().save(&path) {
        eprintln!("amwall: settings: save skip_uac_warning failed: {e}");
    }
    let label = if actual {
        t!("status.skip_uac_enabled")
    } else {
        t!("status.skip_uac_disabled")
    };
    set_status_text(state.status.get(), 0, &label);
}

/// Re-enqueue every File-kind app's path on the signed worker so
/// the cache gets refreshed with the newly-requested signer
/// metadata. Used when the user flips `use_certificates` on
/// after launch — the worker's per-path "already cached?" check
/// recognises that the cached entry lacks a signer and re-runs
/// the trust state machine to extract one.
fn requeue_signed_paths(state: &WndState) {
    use crate::profile::AppKind;
    let tx_borrow = state.signed_tx.borrow();
    let tx = match tx_borrow.as_ref() {
        Some(t) => t,
        None => return,
    };
    let profile = state.app.profile.borrow();
    for app in &profile.apps {
        if app.kind() == AppKind::File && !app.path.as_os_str().is_empty() {
            let _ = tx.send(app.path.clone());
        }
    }
}

fn on_enable_filters(hwnd: HWND) {
    use windows::Win32::UI::Shell::IsUserAnAdmin;
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    if !unsafe { IsUserAnAdmin() }.as_bool() {
        let title = wide(&t!("dialog.admin_required"));
        let body = wide(&t!("message.admin_required_body"));
        unsafe {
            MessageBoxW(
                hwnd,
                PCWSTR(body.as_ptr()),
                PCWSTR(title.as_ptr()),
                MB_OK | MB_ICONERROR,
            );
        }
        return;
    }

    if state.protection.get() == Some(false) {
        if startup::toggle_enable(hwnd, state) || startup::prepare_enable(hwnd, state) { return; }
    }

    let engine = match crate::wfp::WfpEngine::open() {
        Ok(e) => e,
        Err(e) => {
            show_filter_error(hwnd, state, &t!("status.engine_failed"), &e.to_string());
            return;
        }
    };

    if state.filters_active() {
        let report = match crate::install::uninstall(&engine) {
            Ok(report) => report,
            Err(e) => {
                show_filter_error(hwnd, state, &t!("status.uninstall_failed"), &e.to_string());
                return;
            }
        };
        startup::cancel_enable(state);
        mark_policy_pending(hwnd, state, false);
        track_proxy_settings(hwnd, state, None);
        state.amwall_filter_ids.borrow_mut().clear();
        *state.categorized_filter_ids.borrow_mut() = crate::install::CategorizedFilterIds::default();
        let probe = engine.enumerate_filter_ids_for_provider(&crate::install::PROVIDER_KEY);
        publish_filter_probe(hwnd, state, probe);
        // Persist the explicit off request even when readback fails.
        if !persist_filters_active(hwnd, state, false) { return; }
        match state.protection.get() {
            Some(false) => {}
            Some(true) => {
                set_status_text(state.status.get(), 0, &t!("status.filters_remaining"));
                return;
            }
            None => return,
        }
        set_status_text(
            state.status.get(),
            1,
            &t!(
                "status.filters_removed",
                filters = report.filters_deleted,
                sublayers = report.sublayers_deleted
            ),
        );
        return;
    }
    enable_if_off(hwnd, state, &engine);
}

// A deferred enable is an explicit request, never another toggle. An
// unknown state is a read-only retry even if the probe now finds no filters.
fn enable_if_off(hwnd: HWND, state: &WndState, engine: &crate::wfp::WfpEngine) {
    let probe = engine.enumerate_filter_ids_for_provider(&crate::install::PROVIDER_KEY);
    if state.protection.get().is_none() || !matches!(&probe, Ok(ids) if ids.is_empty()) {
        publish_filter_probe(hwnd, state, probe);
        return;
    }
    if apply_current_policy(hwnd, state, engine) {
        persist_filters_active(hwnd, state, true);
    }
}

/// A failed save must be visible: the next launch may restore an older choice.
fn save_protection_intent(state: &WndState, value: bool) -> std::io::Result<()> {
    state.app.settings.borrow_mut().filters_active_persisted = value;
    state.app.settings.borrow().save(&state.app.settings_path.borrow())
}

fn persist_filters_active(hwnd: HWND, state: &WndState, value: bool) -> bool {
    if let Err(error) = save_protection_intent(state, value) {
        show_filter_error(hwnd, state, &t!("status.filters_save_failed"), &error.to_string());
        return false;
    }
    true
}

fn show_filter_error(hwnd: HWND, state: &WndState, summary: &str, detail: &str) {
    use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK};
    set_status_text(state.status.get(), 0, summary);
    set_status_text(state.status.get(), 1, detail);
    // Retry failures must not interrupt the user every 30 seconds.
    if state.policy_pending.get() { return; }
    let title = wide("AskWall");
    let body = wide(&format!("{summary}\n\n{detail}"));
    unsafe {
        MessageBoxW(hwnd, PCWSTR(body.as_ptr()), PCWSTR(title.as_ptr()), MB_OK | MB_ICONERROR);
    }
}

fn warn_filter_update_failed(hwnd: HWND, state: &WndState) {
    show_filter_error(hwnd, state, &t!("status.install_failed"), &t!("message.filter_update_failed"));
}

fn track_proxy_settings(
    hwnd: HWND, state: &WndState, targets: Option<crate::install::proxy::Endpoints>,
) {
    // Some clients change WinINet settings without a WM_SETTINGCHANGE.
    // A timer remains active in the tray independently of list refreshes.
    unsafe {
        if targets.is_some() {
            SetTimer(hwnd, TIMER_PROXY_CHECK, PROXY_CHECK_MS, None);
        } else {
            let _ = KillTimer(hwnd, TIMER_PROXY_CHECK);
        }
    }
    *state.local_proxies.borrow_mut() = targets;
}

fn proxy_settings_changed(
    state: &WndState,
    read: impl FnOnce() -> std::io::Result<crate::install::proxy::Endpoints>,
) -> std::io::Result<bool> {
    if !state.filters_active() || state.policy_pending.get() || state.local_proxies.borrow().is_none() {
        return Ok(false);
    }
    let current = read()?;
    Ok(state.local_proxies.borrow().as_ref() != Some(&current))
}

fn check_proxy_settings(hwnd: HWND, state: &WndState) {
    if state.local_proxies.borrow().is_none() { return; }
    unsafe { SetTimer(hwnd, TIMER_PROXY_CHECK, PROXY_CHECK_MS, None); }
    // Modal dialogs can pump timers in the middle of a user command.
    if state.app.profile.try_borrow_mut().is_err() || state.app.settings.try_borrow_mut().is_err() {
        return;
    }
    match proxy_settings_changed(state, crate::install::proxy::current) {
        Ok(false) => return,
        Ok(true) => {}
        Err(error) => {
            eprintln!("AskWall: cannot read proxy settings: {error}");
            mark_policy_pending(hwnd, state, true);
            return;
        }
    }
    // Defer another refresh while handling an install error. The normal
    // policy retry keeps the old snapshot until a transaction succeeds.
    state.policy_pending.set(true);
    reinstall_filters_if_active(hwnd, state);
}

/// Never turn a failed or stale incremental write into a full install while
/// other applications are still being verified.
fn apply_target_rules(hwnd: HWND, state: &WndState, apps: &[crate::profile::App]) -> bool {
    startup::forget_revoked(state, apps);
    if apps.is_empty() || state.protection.get() == Some(false) { return true; }
    if !state.filters_active() {
        state.policy_pending.set(true);
        set_status_text(state.status.get(), 0, &t!("status.filters_unknown"));
        return false;
    }
    let result = commit_target_rules(state, |ids| {
        let engine = crate::wfp::WfpEngine::open()?;
        let (_, defaults) = state.app.settings.borrow().policy();
        crate::install::replace_app_filters(&engine, apps, &defaults, ids)
    });
    if let Err(error) = result {
        let stale = matches!(error, crate::install::InstallError::PolicyChanged);
        if stale {
            policy_changed(hwnd, state);
        } else {
            startup::cancel_enable(state);
        }
        show_filter_error(hwnd, state, &t!("status.install_failed"), &error.to_string());
        if !stale && state.filters_active() { mark_policy_pending(hwnd, state, true); }
        return false;
    }
    true
}

// Never restore over an external policy change. In particular a delayed
// retry must not re-enable protection after another instance disabled it.
fn policy_changed(hwnd: HWND, state: &WndState) {
    state.pending_upgrades.borrow_mut().clear();
    startup::cancel_enable(state);
    mark_policy_pending(hwnd, state, false);
    track_proxy_settings(hwnd, state, None);
    let probe = crate::wfp::WfpEngine::open().and_then(|engine| {
        engine.enumerate_filter_ids_for_provider(&crate::install::PROVIDER_KEY)
    });
    *state.categorized_filter_ids.borrow_mut() = Default::default();
    publish_filter_probe(hwnd, state, probe);
}

fn commit_target_rules(
    state: &WndState,
    commit: impl FnOnce(&std::collections::HashSet<u64>)
        -> Result<(Vec<u64>, Vec<u64>), crate::install::InstallError>,
) -> Result<(), crate::install::InstallError> {
    let (removed, added) = commit(&state.amwall_filter_ids.borrow())?;
    let mut ids = state.amwall_filter_ids.borrow_mut();
    for id in &removed { ids.remove(id); }
    ids.extend(&added);
    let mut categories = state.categorized_filter_ids.borrow_mut();
    categories.per_app.retain(|id| ids.contains(id));
    categories.per_app.extend(added);
    Ok(())
}

/// All GUI installs use one transaction. Publish IDs only after the commit
/// so a failed rebuild leaves both the previous policy and its caches intact.
fn apply_current_policy(hwnd: HWND, state: &WndState, engine: &crate::wfp::WfpEngine) -> bool {
    let result = {
        let (blocklist, global_rules) = state.app.settings.borrow().policy();
        let saved = state.app.profile.borrow();
        let Some(profile) = startup::installable_profile(state, &saved) else {
            set_status_text(state.status.get(), 0, &t!("status.startup_unverified"));
            return false;
        };
        crate::install::install_with_snapshot(
            engine,
            &profile,
            Some(&state.app.internal_profile),
            &blocklist,
            &global_rules,
            true,
            Some(&state.amwall_filter_ids.borrow()),
        )
    };
    let report = match result {
        Ok(report) => report,
        Err(crate::install::InstallError::Incomplete { failed, detail, .. }) => {
            show_filter_error(hwnd, state, &t!("status.install_incomplete", failed = failed), &detail);
            return false;
        }
        Err(e) => {
            if matches!(e, crate::install::InstallError::PolicyChanged) {
                policy_changed(hwnd, state);
            }
            eprintln!("AskWall: install failed: {e}");
            show_filter_error(hwnd, state, &t!("status.install_failed"), &e.to_string());
            return false;
        }
    };

    *state.amwall_filter_ids.borrow_mut() = report.filter_ids.all().collect();
    *state.categorized_filter_ids.borrow_mut() = report.filter_ids;
    track_proxy_settings(hwnd, state, report.local_proxies);
    if !state.filters_active() {
        publish_protection(hwnd, state, Some(true));
    }
    set_status_text(state.status.get(), 0, &t!("status.filters_enabled"));
    set_status_text(
        state.status.get(),
        1,
        &t!(
            "status.filters_installed",
            added = report.filters_added,
            skipped = report.rules_skipped
        ),
    );
    true
}

fn mark_policy_pending(hwnd: HWND, state: &WndState, pending: bool) {
    use windows::Win32::UI::WindowsAndMessaging::SetWindowTextW;

    let changed = state.policy_pending.replace(pending) != pending;
    unsafe {
        let _ = KillTimer(hwnd, TIMER_POLICY_RETRY);
        if pending {
            SetTimer(hwnd, TIMER_POLICY_RETRY, 30_000, None);
        }
    }
    if pending {
        let text = t!("status.policy_pending");
        set_status_text(state.status.get(), 0, &text);
        let title = wide(&format!("AskWall · {text}"));
        unsafe {
            let _ = SetWindowTextW(hwnd, PCWSTR(title.as_ptr()));
        }
    } else if changed {
        unsafe {
            let _ = SetWindowTextW(hwnd, MAIN_WINDOW_TITLE);
        }
    }
}

fn reinstall_filters_if_active(hwnd: HWND, state: &WndState) -> bool {
    if state.filters_active() && capture_decision_baselines(state) { save_profile_to_disk(state); }
    refresh_active_policy(hwnd, state)
}

fn refresh_active_policy(hwnd: HWND, state: &WndState) -> bool {
    match state.protection.get() {
        Some(false) => return true,
        None => {
            state.policy_pending.set(true);
            set_status_text(state.status.get(), 0, &t!("status.filters_unknown"));
            return false;
        }
        Some(true) => {}
    }
    let previous = state.amwall_filter_ids.borrow().clone();
    let applied = match crate::wfp::WfpEngine::open() {
        Ok(engine) => apply_current_policy(hwnd, state, &engine),
        Err(e) => {
            show_filter_error(hwnd, state, &t!("status.engine_failed"), &e.to_string());
            false
        }
    };
    let retry = !applied && state.filters_active() && *state.amwall_filter_ids.borrow() == previous;
    mark_policy_pending(hwnd, state, retry);
    applied
}

fn apply_theme(hwnd: HWND, mode: ThemeMode) {
    super::theme::apply_mode(hwnd, mode);
    super::connect_dialog::set_dark_mode(super::theme::requested(hwnd));
}

/// The same native menu tree is used for clicks, Alt/F10 and mnemonics.
fn set_menu_check(hwnd: HWND, id: u16, checked: bool) {
    let menu = unsafe { GetMenu(hwnd) };
    if menu.0 == 0 {
        return;
    }
    let flag = if checked { MF_CHECKED } else { MF_UNCHECKED };
    unsafe {
        let _ = CheckMenuItem(menu, id as u32, (MF_BYCOMMAND | flag).0);
    }
}

/// Toggle HWND_TOPMOST / HWND_NOTOPMOST without resizing or moving
/// the window. SWP_NOMOVE | SWP_NOSIZE keeps the rect untouched.
fn apply_always_on_top(hwnd: HWND, on: bool) {
    let after = if on { HWND_TOPMOST } else { HWND_NOTOPMOST };
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            after,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

/// Show or hide the rebar's search edit. Simplest visible
/// behaviour for now; keeps the rebar band layout intact —
/// upstream uses RB_SHOWBAND to collapse the band entirely, which
/// can land later when we revisit search-bar polish.
fn apply_search_bar_visibility(hwnd: HWND, visible: bool) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    // The search edit is a child of the rebar; its HWND is
    // Search edit is now a direct child of the main window,
    // cached in WndState — no GetDlgItem hop.
    let search = state.search.get();
    if search.0 != 0 {
        unsafe {
            let show = state.search_visible(visible);
            let _ = ShowWindow(search, if show { SW_SHOW } else { SW_HIDE });
        }
        if !state.initializing.get() {
            on_size(hwnd);
        }
    }
}

/// Auto-size the currently-visible listview's columns to fit both
/// their header text and their content.
///
/// Mirrors upstream `_app_listview_resize` (listview.c:789-925),
/// including its `is_forced` escape hatch: the View menu item applies
/// the sizing once even while the persisted setting is off, everything
/// else respects the setting.
///
/// The previous implementation sent `LVSCW_AUTOSIZE`, which fits a
/// column to its *items* and ignores the header — so a locale whose
/// header words are wider than the data clipped them (issue #11).
fn autosize_active_listview_columns(state: &WndState, force: bool) {
    let tab = state.tab.get();
    if tab.0 == 0 {
        return;
    }
    let sel = unsafe { SendMessageW(tab, TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0 as isize;
    let slot = if sel < 0 { 0 } else { sel as usize };
    if force {
        state.app.settings.borrow_mut().manual_columns[slot].clear();
    }
    autosize_listview_slot(state, slot);
}

/// Auto-size the listview in `slot` (index into `TAB_LISTVIEW_IDS`).
/// Callers that already know which tab they just refilled use this
/// directly so a background tab is not resized on another's behalf.
fn autosize_listview_slot(state: &WndState, slot: usize) {
    if state.initializing.get() {
        return;
    }
    let Some(lv) = state.listviews.get(slot).map(|c| c.get()) else {
        return;
    };
    if lv.0 == 0 {
        return;
    }
    let auto = state.app.settings.borrow().autosize_columns;
    if auto {
        let manual = state.app.settings.borrow().manual_columns[slot].clone();
        let mut log = (slot == 7).then(|| state.log_widths.borrow_mut());
        let measured = super::column_sizing::measure(lv, state.dpi.get(), &manual, log.as_deref_mut());
        if measured.is_empty() { return; }
        state.measured_widths[slot].replace(measured);
    } else if state.measured_widths[slot].borrow().is_empty() {
        // Content measurement is optional. The stored/default widths are
        // still a stable base for fitting the current report to the viewport.
        use windows::Win32::UI::Controls::LVM_GETCOLUMNWIDTH;
        let base = (0..listview_column_count(lv) as usize).map(|i| unsafe {
            SendMessageW(lv, LVM_GETCOLUMNWIDTH, WPARAM(i), LPARAM(0)).0 as i32
        }).collect();
        state.measured_widths[slot].replace(base);
    }
    state.widths_dirty[slot].set(false);
    if fit_cached_columns(state, slot) {
        remember_column_layout(state, slot, false);
        redraw_listview(lv);
    }
}

fn fit_cached_columns(state: &WndState, slot: usize) -> bool {
    if state.initializing.get() || state.applying_columns.get()
        || state.widths_dirty.get(slot).is_none_or(Cell::get)
    {
        return false;
    }
    let lv = state.listviews[slot].get();
    let Ok(settings) = state.app.settings.try_borrow() else { return false };
    if lv.0 == 0 { return false; }
    let manual = settings.manual_columns[slot].clone();
    drop(settings);
    state.applying_columns.set(true);
    let changed = super::column_sizing::fit(lv, &state.measured_widths[slot].borrow(), &manual);
    state.applying_columns.set(false);
    changed
}

/// Persist manual dividers and the underlying widths, never the temporary
/// surplus of a maximized window. Use the same basis for DPI transitions.
fn base_column_layout(state: &WndState, slot: usize) -> Option<super::column_layout::ColumnLayout> {
    use super::column_layout::{ColumnLayout, rescale};
    let lv = state.listviews.get(slot)?.get();
    if lv.0 == 0 { return None; }
    let dpi = state.dpi.get();
    let mut layout = ColumnLayout::capture(lv, listview_column_count(lv) as usize, dpi)?;
    let settings = state.app.settings.borrow();
    let manual = &settings.manual_columns[slot];
    let base = state.measured_widths[slot].borrow();
    for (i, (width, &px)) in layout.widths.iter_mut().zip(base.iter()).enumerate() {
        if manual.get(i) != Some(&true) {
            *width = rescale(px, dpi, 96).clamp(1, i16::MAX as i32);
        }
    }
    Some(layout)
}

fn remember_column_layout(state: &WndState, slot: usize, save: bool) {
    let Some(layout) = base_column_layout(state, slot) else { return };
    state.app.settings.borrow_mut().column_layouts[slot] = Some(layout);
    if save {
        let path = state.app.settings_path.borrow().clone();
        if let Err(e) = state.app.settings.borrow().save(&path) {
            eprintln!("amwall: column layout: settings save failed: {e}");
        }
    }
}

unsafe extern "system" fn listview_header_proc(
    lv: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    id: usize,
    _data: usize,
) -> LRESULT {
    use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass};
    if msg == WM_NOTIFY && lparam.0 != 0 {
        let parent = unsafe { windows::Win32::UI::WindowsAndMessaging::GetParent(lv) };
        unsafe {
            on_header_change(parent, &*(lparam.0 as *const NMHDR));
        }
    }
    if msg == WM_NCDESTROY {
        unsafe {
            RemoveWindowSubclass(lv, Some(listview_header_proc), id);
        }
    }
    unsafe { DefSubclassProc(lv, msg, wparam, lparam) }
}

/// `header` must point into the native WM_NOTIFY payload (NMHEADER for HDN_*).
unsafe fn on_header_change(hwnd: HWND, header: &NMHDR) {
    use windows::Win32::UI::Controls::{
        HDN_ENDDRAG, HDN_ENDTRACKA, HDN_ENDTRACKW, HDN_ITEMCHANGEDA, HDN_ITEMCHANGEDW,
    };
    if ![
        HDN_ENDDRAG,
        HDN_ENDTRACKW,
        HDN_ENDTRACKA,
        HDN_ITEMCHANGEDW,
        HDN_ITEMCHANGEDA,
    ]
    .contains(&header.code)
    {
        return;
    }
    if [HDN_ITEMCHANGEDW, HDN_ITEMCHANGEDA].contains(&header.code) {
        let notification =
            unsafe { &*(header as *const NMHDR as *const windows::Win32::UI::Controls::NMHEADERW) };
        if notification.pitem.is_null() {
            return;
        }
        let mask = unsafe { (*notification.pitem).mask };
        if mask.0
            & (windows::Win32::UI::Controls::HDI_WIDTH.0
                | windows::Win32::UI::Controls::HDI_ORDER.0)
            == 0
        {
            return;
        }
    }
    let Some(state) = (unsafe { state_ref(hwnd) }) else {
        return;
    };
    if state.applying_columns.get() || state.initializing.get() {
        return;
    }
    for (slot, lv) in state.listviews.iter().enumerate() {
        if lv.get().0 == 0 {
            continue;
        }
        let h = unsafe { SendMessageW(lv.get(), LVM_GETHEADER, WPARAM(0), LPARAM(0)) }.0;
        if h == header.hwndFrom.0 {
            let n = unsafe {
                &*(header as *const NMHDR as *const windows::Win32::UI::Controls::NMHEADERW)
            };
            let width_changed = [HDN_ENDTRACKA, HDN_ENDTRACKW].contains(&header.code)
                || (!n.pitem.is_null()
                    && unsafe { (*n.pitem).mask.0 } & windows::Win32::UI::Controls::HDI_WIDTH.0
                        != 0);
            let count = listview_column_count(lv.get()) as usize;
            if width_changed && n.iItem >= 0 && (n.iItem as usize) < count {
                let mut settings = state.app.settings.borrow_mut();
                settings.manual_columns[slot].resize(count, false);
                settings.manual_columns[slot][n.iItem as usize] = true;
            }
            // END(DRAG/TRACK) runs before the final value is committed.
            unsafe {
                let _ = windows::Win32::UI::WindowsAndMessaging::PostMessageW(
                    hwnd,
                    WM_SAVE_COLUMN_LAYOUT,
                    WPARAM(slot),
                    LPARAM(0),
                );
            }
            break;
        }
    }
}

fn invalidate_column_widths(state: &WndState) {
    state.log_widths.borrow_mut().clear();
    for dirty in &state.widths_dirty {
        dirty.set(true);
    }
}

/// Record a completed full render even when the page is currently hidden.
fn rows_populated(state: &WndState, slot: usize) {
    state.rows_dirty[slot].set(false);
    autosize_slot_if_visible(state, slot);
}

fn autosize_slot_if_visible(state: &WndState, slot: usize) {
    state.widths_dirty[slot].set(true);
    let tab = state.tab.get();
    if tab.0 == 0 {
        return;
    }
    let sel = unsafe { SendMessageW(tab, TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0 as isize;
    if sel >= 0 && sel as usize == slot {
        autosize_listview_slot(state, slot);
    }
}

/// File → Add app: pick an .exe path, append it to
/// `profile.apps` (if not already present), persist + repopulate.
fn on_add_app(hwnd: HWND) {
    use crate::profile::App as ProfileApp;
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let path = match super::dialogs::open_executable(hwnd) {
        Some(p) => p,
        None => return,
    };

    // Skip if the rule already references this exact path.
    {
        let profile = state.app.profile.borrow();
        if app_index(&profile.apps, &path).is_some() {
            set_status_text(state.status.get(), 0, &t!("status.app_exists"));
            return;
        }
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let new_app = ProfileApp {
        path,
        is_enabled: true,
        is_silent: false,
        explicit_block: false,
        prompt_shown: false,
        is_undeletable: false,
        timestamp: now,
        timer: 0,
        hash: None,
        update_identity: None,
        review_change: false,
        comment: None,
    };
    state.app.profile.borrow_mut().apps.push(new_app);
    capture_decision_baselines(state);
    if !save_profile_to_disk(state) { state.app.profile.borrow_mut().apps.pop(); return; }
    if !reinstall_filters_if_active(hwnd, state) { populate_apps_tab(state); return; }
    populate_apps_tab(state);
    on_tab_change(hwnd);
    set_status_text(state.status.get(), 0, &t!("status.app_added"));
}

/// File → Settings / toolbar Settings: open the multi-tab modal
/// Settings dialog. On Save, replace the in-memory Settings,
/// persist to disk, and re-apply window-level effects (always-
/// on-top, search-bar visibility, menu check marks).
fn on_open_settings(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let mut snapshot = state.app.settings.borrow().clone();
    snapshot.skip_uac_warning = crate::skipuac::is_registered();
    let old_language = snapshot.language.clone();
    let mut updated = match super::settings_dialog::open(hwnd, &snapshot) {
        Some(s) => s,
        None => return, // Close
    };
    // The tray can receive commands during a modal dialog. The settings
    // window does not own the protection switch, including during rollback.
    snapshot.filters_active_persisted = state.app.settings.borrow().filters_active_persisted;
    updated.filters_active_persisted = snapshot.filters_active_persisted;
    let language_changed = updated.language != old_language;
    let path = state.app.settings_path.borrow().clone();
    if let Err(e) = updated.save(&path) {
        set_status_text(state.status.get(), 0, &t!("error.save_failed", reason = e.to_string()));
        return;
    }
    if updated.load_on_startup != snapshot.load_on_startup {
        if let Err(error) = super::startup::set_load_on_startup(updated.load_on_startup) {
            let reason = match snapshot.save(&path) {
                Ok(()) => error.to_string(),
                Err(e) => format!("{error} / {e}"),
            };
            set_status_text(state.status.get(), 0, &t!("error.save_failed", reason = reason));
            return;
        }
    }
    state.app.settings.replace(updated.clone());
    if updated.use_hashes != snapshot.use_hashes {
        for check in state.pending_upgrades.borrow_mut().iter_mut() { check.cancelled = true; }
    }
    if !updated.enable_notifications { silence_upgrades(state); }
    if updated.highlight_connection != snapshot.highlight_connection
        || updated.color_connection != snapshot.color_connection
    {
        redraw_listview(state.listviews[6].get());
    }
    // A later policy rebuild or restart may return before apply_initial_settings.
    if updated.enable_notifications != snapshot.enable_notifications {
        sync_toolbar_switches(state);
    }
    if updated.theme != snapshot.theme {
        apply_theme(hwnd, updated.theme);
    }
    if updated.skip_uac_warning != snapshot.skip_uac_warning {
        apply_skipuac_toggle(state, updated.skip_uac_warning);
    }
    if updated.use_certificates != snapshot.use_certificates {
        state.use_certificates_flag.store(updated.use_certificates, std::sync::atomic::Ordering::Relaxed);
        if updated.use_certificates {
            requeue_signed_paths(state);
        }
    }
    if snapshot.policy() != updated.policy() {
        populate_internal_rules(state, IDC_RULES_BLOCKLIST);
        if !reinstall_filters_if_active(hwnd, state) {
            return;
        }
    }
    if updated.use_hashes && !snapshot.use_hashes {
        check_hash_drift(hwnd, state, true);
    }

    if language_changed {
        restart_self(hwnd);
        return;
    }

    apply_initial_settings(hwnd, state);
    // Highlighting colors / enables may have changed — force the active
    // Apps listview to repaint so new row colors apply immediately
    // instead of only after the next populate (Fable #31). A repaint
    // is what reliably pierces LVS_EX_DOUBLEBUFFER's cached surface.
    repaint_active_apps_listview(hwnd, state);
}

fn restart_self(hwnd: HWND) {
    if let Some(state) = unsafe { state_ref(hwnd) } {
        for slot in 0..TAB_LISTVIEW_IDS.len() {
            if state.app.settings.borrow().column_layouts[slot].is_some() {
                remember_column_layout(state, slot, false);
            }
        }
    }
    save_window_placement(hwnd);
    super::request_restart(hwnd);
}

/// Toolbar "Create rule" / Edit menu equivalent: open the rule
/// editor on a fresh blank rule. On OK, append to
/// `profile.custom_rules`, persist, repopulate the User rules tab.
fn commit_rule_change(hwnd: HWND, state: &WndState, previous: crate::profile::Profile) -> bool {
    if !save_profile_to_disk(state) {
        state.app.profile.replace(previous);
        return false;
    }
    state.rows_dirty[0].set(true);
    state.rows_dirty[5].set(true);
    if !reinstall_filters_if_active(hwnd, state) {
        populate_user_rules(state);
        return false;
    }
    true
}

fn on_create_rule(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let apps_snapshot = state.app.profile.borrow().apps.clone();
    let new_rule = match super::rule_editor::open(hwnd, None, &apps_snapshot) {
        Some(r) => r,
        None => return, // Cancel
    };
    let previous = state.app.profile.borrow().clone();
    state.app.profile.borrow_mut().custom_rules.push(new_rule);
    if !commit_rule_change(hwnd, state, previous) { return; }
    populate_user_rules(state);
    on_tab_change(hwnd);
    set_status_text(state.status.get(), 0, &t!("status.rule_added"));
}

/// Double-click handler for the User rules listview — opens the
/// editor pre-filled with the clicked row's rule. On OK, swap the
/// rule in place; persist and repopulate.
fn on_edit_selected_rule(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let lv = state.listviews[5].get(); // index 5 = IDC_RULES_CUSTOM
    if lv.0 == 0 {
        return;
    }
    let idx = unsafe {
        SendMessageW(
            lv,
            LVM_GETNEXTITEM,
            WPARAM(usize::MAX), // -1 = start from before first item
            LPARAM(LVNI_SELECTED as isize),
        )
    }
    .0;
    if idx < 0 {
        return;
    }
    // Resolve the selected VISUAL row to its source index in
    // profile.custom_rules via the lParam the populator stamped. A
    // preset row (negative sentinel) or a row with no lParam is
    // toggle-only and must not open the editor on an unrelated user
    // rule. Security audit finding C.
    let idx = match listview_item_param(lv, idx as i32).map(classify_user_rule_row) {
        Some(UserRuleRow::User(i)) => i,
        _ => return,
    };

    // Clone for the editor — we need the borrow to drop before
    // calling open() (which pumps Win32 messages and could
    // re-entrantly touch the profile).
    let existing = match state.app.profile.borrow().custom_rules.get(idx) {
        Some(r) => r.clone(),
        None => return,
    };

    let apps_snapshot = state.app.profile.borrow().apps.clone();
    let updated = match super::rule_editor::open(hwnd, Some(&existing), &apps_snapshot) {
        Some(r) => r,
        None => return,
    };
    let previous = state.app.profile.borrow().clone();
    if previous.custom_rules.get(idx) != Some(&existing) { return; }
    state.app.profile.borrow_mut().custom_rules[idx] = updated;
    if !commit_rule_change(hwnd, state, previous) { return; }
    populate_user_rules(state);
    on_tab_change(hwnd);
    set_status_text(state.status.get(), 0, &t!("status.rule_updated"));
}

/// Delete-key handler for the User rules listview — confirm,
/// then remove the selected row. Persist + repopulate.
fn on_delete_selected_rule(hwnd: HWND) {
    use windows::Win32::UI::WindowsAndMessaging::{IDYES, MB_ICONQUESTION, MB_YESNO};
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let lv = state.listviews[5].get();
    if lv.0 == 0 {
        return;
    }
    let idx = unsafe {
        SendMessageW(
            lv,
            LVM_GETNEXTITEM,
            WPARAM(usize::MAX),
            LPARAM(LVNI_SELECTED as isize),
        )
    }
    .0;
    if idx < 0 {
        return;
    }
    // Resolve the selected VISUAL row to its source index via the
    // stamped lParam; a preset row (negative sentinel) or a row with
    // no lParam is a no-op so Del never removes an unrelated user
    // rule. Security audit finding C.
    let idx = match listview_item_param(lv, idx as i32).map(classify_user_rule_row) {
        Some(UserRuleRow::User(i)) => i,
        _ => return,
    };

    let title = wide(&t!("dialog.delete_rule"));
    let rule_name = state
        .app
        .profile
        .borrow()
        .custom_rules
        .get(idx)
        .map(|r| r.name.clone())
        .unwrap_or_default();
    let body = wide(&t!("message.delete_rule_confirm", name = &rule_name));
    let answer = unsafe {
        MessageBoxW(
            hwnd,
            PCWSTR(body.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_YESNO | MB_ICONQUESTION,
        )
    };
    if answer != IDYES {
        return;
    }

    let previous = state.app.profile.borrow().clone();
    if idx >= previous.custom_rules.len() { return; }
    state.app.profile.borrow_mut().custom_rules.remove(idx);
    if !commit_rule_change(hwnd, state, previous) { return; }
    populate_user_rules(state);
    on_tab_change(hwnd);
    set_status_text(state.status.get(), 0, &t!("status.rule_deleted"));
}

/// Only the application's own profile is writable by ordinary edits.
fn save_profile_to_disk(state: &WndState) -> bool {
    let path = state.app.profile_path.borrow().clone();
    let result = crate::profile::save_user(&path, &state.app.profile.borrow());
    if let Err(error) = result {
        eprintln!("AskWall: profile auto-save failed for {}: {error}", path.display());
        set_status_text(state.status.get(), 0, &t!("status.autosave_failed"));
        return false;
    }
    cancel_changed_prompts(state);
    true
}

/// A rejected write must not turn into a silent policy change at the next auto-save.
fn save_app_choices(state: &WndState, previous: Vec<crate::profile::App>) -> bool {
    capture_decision_baselines(state);
    if save_profile_to_disk(state) {
        return true;
    }
    state.app.profile.borrow_mut().apps = previous;
    false
}

/// Record a choice even when protection is off. Only drift checks may
/// change an existing baseline.
fn capture_decision_baselines(state: &WndState) -> bool {
    state.app.settings.borrow().use_hashes && super::hash_baseline::capture_missing(
        &mut state.app.profile.borrow_mut().apps,
        crate::hash::sha256_file,
    )
}

/// Verdict for a File-app's stored hash vs the current on-disk binary.
/// Pure, so the drift policy is unit-testable without disk or a live
/// BFE. Security audit finding F.1.
#[derive(Debug, PartialEq, Eq)]
enum HashVerdict {
    /// No stored hash yet — adopt the current hash as the baseline.
    Store,
    /// Stored hash matches the current binary (case-insensitive hex).
    Match,
    /// Stored hash differs — the binary at this path changed.
    Drift,
}

fn hash_drift_verdict(stored: Option<&str>, current: &str) -> HashVerdict {
    match stored {
        None => HashVerdict::Store,
        Some(s) if s.eq_ignore_ascii_case(current) => HashVerdict::Match,
        Some(_) => HashVerdict::Drift,
    }
}

/// Revoke a changed permit unless the same verified program was upgraded in place.
fn review_baselines(profile: &mut crate::profile::Profile, complete_identities: bool) -> (bool, Vec<String>) {
    review_apps(&mut profile.apps, complete_identities)
}

fn review_apps(apps: &mut [crate::profile::App], complete_identities: bool) -> (bool, Vec<String>) {
    use crate::profile::AppKind;
    let mut disabled = Vec::new();
    let mut changed = false;
    for app in apps {
        if app.kind() != AppKind::File {
            continue;
        }
        let Some(current) = crate::hash::sha256_file(&app.resolved_path()) else {
            // Unreadable (perhaps uninstalled) — leave it alone;
            // don't treat a missing file as drift.
            continue;
        };
        let enabled = app.is_enabled;
        changed |= review_digest(app, current, complete_identities, None);
        if enabled && !app.is_enabled {
            disabled.push(app.path.file_name().unwrap_or(app.path.as_os_str())
                .to_string_lossy().into_owned());
        }
    }
    (changed, disabled)
}

fn review_digest(
    app: &mut crate::profile::App, current: String, complete_identities: bool,
    locked: Option<&std::fs::File>,
) -> bool {
    let verdict = hash_drift_verdict(app.hash.as_deref(), &current);
    if verdict == HashVerdict::Match {
        return complete_identities && super::hash_baseline::verify_missing_identity(app, super::trusted_update::inspect);
    }
    let identity = (app.is_enabled || app.explicit_block).then(|| match locked {
        Some(file) => super::trusted_update::locked_identity(&app.resolved_path(), file),
        None => super::trusted_update::inspect(&app.resolved_path(), &current),
    }).flatten();
    super::hash_baseline::record(app, current, identity, verdict == HashVerdict::Drift);
    true
}

fn check_hash_drift(hwnd: HWND, state: &WndState, complete_identities: bool) {
    if !state.app.settings.borrow().use_hashes { return; }
    let (changed, disabled) = review_baselines(&mut state.app.profile.borrow_mut(), complete_identities);
    publish_hash_review(hwnd, state, changed, disabled);
}

fn publish_hash_review(hwnd: HWND, state: &WndState, changed: bool, disabled: Vec<String>) {
    if changed {
        save_profile_to_disk(state);
    }
    if disabled.is_empty() {
        return;
    }
    eprintln!(
        "amwall: hash drift: disabled {} app(s) whose binary changed: {}",
        disabled.len(),
        disabled.join(", ")
    );
    populate_apps_tab(state);
    on_tab_change(hwnd);
    repaint_active_apps_listview(hwnd, state);
    reinstall_filters_if_active(hwnd, state);
    show_revoked(state, &disabled);
}

fn show_revoked(state: &WndState, disabled: &[String]) {
    let message = if disabled.len() == 1 {
        t!("status.hash_drift_one", name = &disabled[0])
    } else {
        t!("status.hash_drift_many", count = disabled.len())
    };
    set_status_text(state.status.get(), 0, &message);
}

fn refresh_profile_views(hwnd: HWND, state: &WndState) {
    arm_expiry(hwnd, state);
    populate_apps_tab(state);
    populate_services_tab(state);
    populate_uwp_tab(state);
    populate_user_rules(state);
    populate_internal_rules(state, IDC_RULES_SYSTEM);
    populate_internal_rules(state, IDC_RULES_BLOCKLIST);
    on_tab_change(hwnd);
}

/// Import a validated, independent snapshot. The active path never changes.
fn on_import(hwnd: HWND) {
    let Some(state) = (unsafe { state_ref(hwnd) }) else { return };
    let Some(source) = dialogs::open_profile(hwnd) else { return };
    let path = state.app.profile_path.borrow().clone();
    let mut candidate = match crate::profile::import_user(&source, &path) {
        Ok(profile) => profile,
        Err(error) => {
            super::report_profile_error(hwnd, &error, false);
            return;
        }
    };
    let changed = state.app.settings.borrow().use_hashes && review_baselines(&mut candidate, true).0;
    cancel_all_prompts(state);
    let previous = state.app.profile.replace(candidate);
    if state.filters_active() && !reinstall_filters_if_active(hwnd, state) {
        state.app.profile.replace(previous);
        save_profile_to_disk(state);
        refresh_profile_views(hwnd, state);
        return;
    }
    refresh_profile_views(hwnd, state);
    if changed && !save_profile_to_disk(state) { return; }
    set_status_text(state.status.get(), 0, &t!("status.imported"));
}

/// Export a snapshot without redirecting future edits to the export file.
fn on_export(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    // Suggest the current filename so quick "save a copy" flows
    // don't make the user retype it.
    let default_name = state
        .app
        .profile_path
        .borrow()
        .file_name()
        .map(|s| s.to_string_lossy().into_owned());
    let Some(target) = dialogs::save_profile(hwnd, default_name.as_deref()) else {
        return;
    };

    let xml = crate::profile::to_string(&state.app.profile.borrow());
    if let Err(error) = crate::storage::atomic_write(&target, xml.as_bytes()) {
        eprintln!("AskWall: export failed for {}: {error}", target.display());
        set_status_text(state.status.get(), 0, &t!("status.export_write_error"));
        return;
    }
    set_status_text(state.status.get(), 0, &t!("status.exported"));
}

/// F5 and the toolbar request fresh data for the selected page only.
/// No profile reads, policy updates or prompt cancellation on this path.
fn on_refresh(hwnd: HWND) {
    let Some(state) = (unsafe { state_ref(hwnd) }) else { return };
    let tab = state.tab.get();
    if tab.0 == 0 {
        return;
    }
    let slot = unsafe { SendMessageW(tab, TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0 as usize;
    let Some(lv) = state.listviews.get(slot).map(Cell::get) else { return };
    if lv.0 == 0 {
        return;
    }
    if matches!(slot, 0..=2 | 6) {
        request_network_snapshot(state);
    }
    match slot {
        0..=2 => inventory::refresh(state, slot),
        3..=5 if state.rows_dirty[slot].get() => repopulate_tab(state, slot),
        3..=5 => unsafe {
            // Rules are already in memory. Repaint without deleting rows.
            let _ = windows::Win32::Graphics::Gdi::InvalidateRect(lv, None, false);
        },
        7 => populate_log_tab(state),
        _ => {}
    }
    update_item_count(state, slot);
    set_status_text(state.status.get(), 0, &t!("status.view_refreshed"));
}

/// Only an explicit File command can reload from disk. A failed reload
/// never promotes a partial parse or writes over an externally edited source.
fn on_reload_profile(hwnd: HWND) {
    let Some(state) = (unsafe { state_ref(hwnd) }) else { return };
    let path = state.app.profile_path.borrow().clone();
    let mut candidate = match crate::profile::load_user(&path) {
        Ok(profile) => profile,
        Err(error) => {
            eprintln!("AskWall: refresh failed for {}: {error}", path.display());
            set_status_text(state.status.get(), 0, &t!("status.refresh_parse_error"));
            return;
        }
    };
    let changed = state.app.settings.borrow().use_hashes && review_baselines(&mut candidate, true).0;
    cancel_all_prompts(state);
    let previous = state.app.profile.replace(candidate);
    if state.filters_active() && !reinstall_filters_if_active(hwnd, state) {
        state.app.profile.replace(previous);
        refresh_profile_views(hwnd, state);
        return;
    }
    inventory::invalidate(state);
    refresh_system_app_caches(state);
    refresh_profile_views(hwnd, state);
    if changed && !save_profile_to_disk(state) { return; }
    set_status_text(state.status.get(), 0, &t!("status.profile_reloaded"));
}

/// Fill in the tooltip text for a toolbar button. The toolbar
/// notifies us with `TBN_GETINFOTIPW` carrying `iItem` (the
/// button's command ID) and a writeable `pszText` / `cchTextMax`
/// buffer. We copy the matching tooltip into the buffer; if the
/// button isn't recognised we leave the buffer untouched (Win32
/// then falls back to the button label).
fn fill_toolbar_tooltip(hwnd: HWND, info: &mut NMTBGETINFOTIPW) {
    let text = match info.iItem as u16 {
        IDM_TRAY_START if unsafe { state_ref(hwnd) }.is_some_and(startup::enabling) => {
            t!("toolbar.cancel_enable")
        }
        IDM_TRAY_START if unsafe { state_ref(hwnd) }.is_some_and(|s| s.protection.get().is_none()) => {
            t!("tray.check_protection")
        }
        IDM_TRAY_START if toolbar::is_checked(info.hdr.hwndFrom, IDM_TRAY_START) => {
            t!("tooltip.disable_filters")
        }
        IDM_TRAY_START => t!("tooltip.enable_filters"),
        IDM_ADD_FILE => t!("toolbar.add_app"),
        IDM_OPENRULESEDITOR => t!("tooltip.new_rule"),
        IDM_TRAY_ENABLENOTIFICATIONS_CHK
            if toolbar::is_checked(info.hdr.hwndFrom, IDM_TRAY_ENABLENOTIFICATIONS_CHK) =>
        {
            t!("tooltip.disable_notifications")
        }
        IDM_TRAY_ENABLENOTIFICATIONS_CHK => t!("tooltip.enable_notifications"),
        IDM_REFRESH => t!("tooltip.refresh"),
        IDM_SETTINGS => t!("tooltip.open_settings"),
        IDM_TRAY_LOGSHOW => t!("tooltip.open_log_file"),
        IDM_TRAY_LOGCLEAR => t!("tooltip.clear_log"),
        IDM_RELEASES => t!("tooltip.open_releases"),
        _ => return,
    };
    if info.pszText.is_null() || info.cchTextMax <= 0 {
        return;
    }
    let wide: Vec<u16> = text.encode_utf16().collect();
    let max = (info.cchTextMax as usize).saturating_sub(1);
    let n = wide.len().min(max);
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), info.pszText.0, n);
        *info.pszText.0.add(n) = 0;
    }
}

struct ExitPrompt {
    body: String,
    offer_tray: bool,
}

fn exit_confirmation(
    settings: &super::settings::Settings,
    apps: &[crate::profile::App],
    protected: Option<bool>,
    tray_available: bool,
    now: i64,
) -> Option<ExitPrompt> {
    let temporary = apps.iter().any(|app| app.is_enabled && app.timer > now);
    let confirm = if temporary { settings.confirm_exit_timer } else { settings.confirm_exit };
    if !confirm { return None; }

    let mut lines = vec![match protected {
        Some(true) => t!("message.exit_body").into_owned(),
        Some(false) => t!("message.exit_plain_body").into_owned(),
        None => t!("message.exit_unknown").into_owned(),
    }];
    if protected != Some(false) && settings.enable_notifications {
        lines.push(t!("message.exit_alerts").into_owned());
    }
    if temporary {
        let key = if protected == Some(false) { "message.exit_timer_saved" } else { "message.exit_timer_body" };
        lines.push(t!(key).into_owned());
    }
    Some(ExitPrompt {
        body: lines.join("\n"),
        offer_tray: tray_available && protected != Some(false),
    })
}

#[derive(Debug, PartialEq, Eq)]
enum ExitChoice { Stay, Exit, Cancel }

const STAY_IN_TRAY: i32 = 100;
const EXIT_FULLY: i32 = 101;

fn ask_exit(hwnd: HWND, prompt: &ExitPrompt) -> ExitChoice {
    use windows::Win32::UI::Controls::{
        TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TDF_ALLOW_DIALOG_CANCELLATION,
        TDF_POSITION_RELATIVE_TO_WINDOW, TaskDialogIndirect,
    };
    use windows::Win32::UI::WindowsAndMessaging::{IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_YESNO};
    let title = wide(&t!("dialog.exit"));
    let body = wide(&prompt.body);
    if !prompt.offer_tray {
        let answer = unsafe {
            MessageBoxW(hwnd, PCWSTR(body.as_ptr()), PCWSTR(title.as_ptr()),
                MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2)
        };
        return if answer == IDYES { ExitChoice::Exit } else { ExitChoice::Cancel };
    }
    let stay = wide(&t!("message.stay_tray"));
    let exit = wide(&t!("message.exit_fully"));
    let buttons = [
        TASKDIALOG_BUTTON { nButtonID: STAY_IN_TRAY, pszButtonText: PCWSTR(stay.as_ptr()) },
        TASKDIALOG_BUTTON { nButtonID: EXIT_FULLY, pszButtonText: PCWSTR(exit.as_ptr()) },
    ];
    let cfg = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: hwnd,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW,
        pfCallback: Some(super::window_state::center_task_dialog),
        lpCallbackData: hwnd.0,
        pszWindowTitle: PCWSTR(title.as_ptr()),
        pszContent: PCWSTR(body.as_ptr()),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: STAY_IN_TRAY,
        ..Default::default()
    };
    let mut pressed = 0;
    if unsafe { TaskDialogIndirect(&cfg, Some(&mut pressed), None, None) }.is_err() {
        return ExitChoice::Cancel;
    }
    match pressed {
        STAY_IN_TRAY => ExitChoice::Stay,
        EXIT_FULLY => ExitChoice::Exit,
        _ => ExitChoice::Cancel,
    }
}

/// File, tray and keyboard exit commands share one confirmation.
fn on_exit(hwnd: HWND) {
    // A modal dialog still pumps tray messages. Never open a second exit prompt.
    if !unsafe { windows::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled(hwnd) }.as_bool() {
        return;
    }
    let Some(state) = (unsafe { state_ref(hwnd) }) else { return };
    let prompt = exit_confirmation(
        &state.app.settings.borrow(), &state.app.profile.borrow().apps,
        state.protection.get(), state.tray_added.get(), crate::decisions::now(),
    );
    let choice = prompt.as_ref().map_or(ExitChoice::Exit, |p| ask_exit(hwnd, p));
    let Some(state) = (unsafe { state_ref(hwnd) }) else { return };
    if choice != ExitChoice::Exit {
        if choice == ExitChoice::Stay && state.tray_added.get() {
            super::window_state::hide(hwnd);
        }
        return;
    }
    // Persist the current window position + size so the next launch
    // restores it. Done here (the real exit path) rather than on WM_CLOSE,
    // which only hides to the tray. Mirrors upstream simplewall
    // `_r_window_saveposition` (main.c close handler).
    for slot in 0..TAB_LISTVIEW_IDS.len() {
        if state.app.settings.borrow().column_layouts[slot].is_some() {
            remember_column_layout(state, slot, false);
        }
    }
    save_window_placement(hwnd);
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
}

/// Apply the saved main-window placement (position + size + maximized
/// state) recorded by [`save_window_placement`]. The saved rectangle is
/// clamped to a currently-visible monitor's work area first, so a rect
/// saved on a monitor that has since been unplugged or resized can never
/// strand the window off-screen. No-op when nothing valid is saved (fresh
/// install) — the caller's show path then uses the system default.
///
/// `start_minimized` keeps the window hidden (only the normal restored
/// rect is set, for a later restore-from-tray) instead of showing it.
/// Mirrors upstream simplewall `_r_window_restoreposition` (main.c:2201).
fn restore_window_placement(hwnd: HWND, start_minimized: bool) {
    use windows::Win32::UI::WindowsAndMessaging::{
        SW_HIDE, SW_SHOWMAXIMIZED, SW_SHOWNORMAL, SetWindowPlacement, WINDOWPLACEMENT,
    };

    let Some(state) = (unsafe { state_ref(hwnd) }) else {
        return;
    };
    let (x, y, w, h, maximized) = {
        let s = state.app.settings.borrow();
        if !s.has_window_placement() {
            eprintln!("amwall: window placement: none saved; using system default position");
            return;
        }
        (
            s.window_x,
            s.window_y,
            s.window_w,
            s.window_h,
            s.window_maximized,
        )
    };

    let mut rect = RECT {
        left: x,
        top: y,
        right: x + w,
        bottom: y + h,
    };
    clamp_rect_to_work_area(&mut rect);

    let show = if start_minimized {
        super::window_state::remember_hidden(hwnd, maximized);
        SW_HIDE
    } else if maximized {
        SW_SHOWMAXIMIZED
    } else {
        SW_SHOWNORMAL
    };
    // GetWindowPlacement/SetWindowPlacement use the *normal* rect; showCmd
    // carries the maximized/hidden state separately.
    let wp = WINDOWPLACEMENT {
        length: std::mem::size_of::<WINDOWPLACEMENT>() as u32,
        showCmd: show.0 as u32,
        rcNormalPosition: rect,
        ..Default::default()
    };
    match unsafe { SetWindowPlacement(hwnd, &wp) } {
        Ok(()) => eprintln!(
            "amwall: window placement: restored {}x{} at ({},{}) maximized={maximized} start_minimized={start_minimized}",
            rect.right - rect.left,
            rect.bottom - rect.top,
            rect.left,
            rect.top,
        ),
        Err(e) => eprintln!("amwall: window placement: SetWindowPlacement failed: {e}"),
    }
}

/// Record the current main-window position + size into settings and
/// persist them, so the next launch restores the window where the user
/// left it. Reads `GetWindowPlacement` (not `GetWindowRect`) so the saved
/// rectangle is always the *normal* restored rect even when the window is
/// currently maximized, minimized, or hidden to the tray. On any failure
/// the previously-saved values are left untouched. Mirrors upstream
/// simplewall `_r_window_saveposition`.
fn save_window_placement(hwnd: HWND) {
    use windows::Win32::UI::WindowsAndMessaging::{GetWindowPlacement, WINDOWPLACEMENT};

    let Some(state) = (unsafe { state_ref(hwnd) }) else {
        return;
    };

    let mut wp = WINDOWPLACEMENT {
        length: std::mem::size_of::<WINDOWPLACEMENT>() as u32,
        ..Default::default()
    };
    if let Err(e) = unsafe { GetWindowPlacement(hwnd, &mut wp) } {
        eprintln!("amwall: window placement: GetWindowPlacement failed, not saving: {e}");
        return;
    }
    let r = wp.rcNormalPosition;
    let (w, h) = (r.right - r.left, r.bottom - r.top);
    if w <= 0 || h <= 0 {
        eprintln!("amwall: window placement: degenerate rect {w}x{h}, not saving");
        return;
    }
    let maximized = super::window_state::restore_maximized(hwnd, &wp);

    {
        let mut s = state.app.settings.borrow_mut();
        s.window_x = r.left;
        s.window_y = r.top;
        s.window_w = w;
        s.window_h = h;
        s.window_maximized = maximized;
    }
    eprintln!(
        "amwall: window placement: saving {w}x{h} at ({},{}) maximized={maximized}",
        r.left, r.top,
    );
    let path = state.app.settings_path.borrow().clone();
    if let Err(e) = state.app.settings.borrow().save(&path) {
        eprintln!(
            "amwall: window placement: settings save failed for {}: {e}",
            path.display()
        );
    }
}

/// Shove `rect` fully inside the work area of the monitor nearest to it,
/// shrinking it if it is larger than that work area. Prevents a rect
/// saved on a now-absent or resized monitor from restoring off-screen.
/// Mirrors upstream `_r_wnd_adjustrectangletoworkingarea`.
fn clamp_rect_to_work_area(rect: &mut RECT) {
    use windows::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromRect,
    };

    let hmon = unsafe { MonitorFromRect(&*rect, MONITOR_DEFAULTTONEAREST) };
    let mut mi = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    if !unsafe { GetMonitorInfoW(hmon, &mut mi) }.as_bool() {
        return; // can't validate against a monitor — leave the rect as-is
    }
    let work = mi.rcWork;
    let work_w = work.right - work.left;
    let work_h = work.bottom - work.top;
    // Never larger than the work area; never smaller than 1px.
    let w = (rect.right - rect.left).min(work_w).max(1);
    let h = (rect.bottom - rect.top).min(work_h).max(1);
    // Clamp the top-left so the whole window sits inside the work area.
    let x = rect.left.clamp(work.left, (work.right - w).max(work.left));
    let y = rect.top.clamp(work.top, (work.bottom - h).max(work.top));
    rect.left = x;
    rect.top = y;
    rect.right = x + w;
    rect.bottom = y + h;
}

/// Edit → Purge unused apps. Mirrors upstream `_app_isappunused`
/// (profile.c:1473-1500): removes every app that is genuinely unused —
/// a File app whose binary is gone, or any app that is neither enabled,
/// silent, undeletable, nor referenced by a custom rule. `is_undeletable`
/// apps and Service/UWP apps (whose "path" is a SID / service name, not
/// an on-disk file) are NEVER purged for "not existing" — the old
/// `retain(|a| a.path.exists())` silently deleted exactly those. Confirms
/// first, since it's destructive. Re-installs filters if active so the
/// kernel forgets the deleted apps' permits.
/// Should this app be removed by `Edit → Purge unused`?
///
/// Split out of `on_purge_unused` as a pure predicate because this is
/// the most destructive decision in the program and the only one whose
/// failure mode is silent data loss. Mirrors upstream `_app_isappunused`
/// (simplewall-master/src/profile.c:1473-1500).
///
/// `resolved_exists` must be the filesystem answer for the app's
/// **resolved** path. Issue #12: testing the stored `%VAR%` string
/// reported every entry imported from simplewall as missing, and this
/// predicate then classed them all as purgeable — a single menu click
/// from deleting a freshly migrated profile.
fn is_app_unused(
    is_undeletable: bool,
    kind: crate::profile::AppKind,
    is_enabled: bool,
    is_silent: bool,
    _resolved_exists: bool,
    referenced_by_rule: bool,
) -> bool {
    if is_undeletable {
        return false; // never purge
    }
    // Service / UWP apps have no on-disk file, so they never count as
    // "missing"; only a File app can be gone.
    // A temporarily missing drive or an updating package is not a revocation.
    !is_enabled && !is_silent && !referenced_by_rule && kind == crate::profile::AppKind::File
}

fn on_purge_unused(hwnd: HWND) {
    use windows::Win32::UI::WindowsAndMessaging::{IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO};
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };

    // Decide what WOULD be purged (dry run) so we can show a count and
    // confirm before touching anything. Build the set of app paths any
    // custom rule targets first, so a rule's app isn't purged out from
    // under it (case-insensitive, matching Windows path semantics).
    let doomed: Vec<std::path::PathBuf> = {
        let profile = state.app.profile.borrow();
        // Normalize rule tokens the same way app paths are normalized,
        // so a rule written with `%ProgramFiles%\…` still protects an
        // app stored absolutely (and vice versa).
        let referenced: std::collections::HashSet<String> = profile
            .custom_rules
            .iter()
            .filter_map(|r| r.apps.as_deref())
            .chain(profile.rule_configs.iter().filter_map(|r| r.apps.as_deref()))
            .flat_map(|apps| apps.split('|'))
            .map(|tok| tok.trim())
            .filter(|t| !t.is_empty())
            .map(|tok| path_match_key(std::path::Path::new(tok)))
            .collect();
        profile
            .apps
            .iter()
            .filter(|a| {
                is_app_unused(
                    a.is_undeletable,
                    a.kind(),
                    a.is_enabled,
                    a.is_silent || a.explicit_block,
                    // `resolved_path`, not `path`: testing the literal
                    // `%ProgramFiles%\…` string reported every imported
                    // entry as missing, which classed the whole
                    // migrated profile as purgeable (issue #12).
                    a.resolved_path().exists(),
                    referenced.contains(&path_match_key(&a.path)),
                )
            })
            .map(|a| a.path.clone())
            .collect()
    };

    if doomed.is_empty() {
        set_status_text(state.status.get(), 0, &t!("status.no_unused"));
        return;
    }

    let title = wide(&t!("edit.purge_unused"));
    let body = wide(&t!("message.bulk_delete_confirm", count = doomed.len()));
    let answer = unsafe {
        MessageBoxW(
            hwnd,
            PCWSTR(body.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    };
    if answer != IDYES {
        return;
    }

    let removed = {
        let mut profile = state.app.profile.borrow_mut();
        let doomed_set: std::collections::HashSet<&std::path::PathBuf> = doomed.iter().collect();
        let before = profile.apps.len();
        profile.apps.retain(|a| !doomed_set.contains(&a.path));
        before - profile.apps.len()
    };
    if removed == 0 {
        set_status_text(state.status.get(), 0, &t!("status.no_unused"));
        return;
    }
    let saved = save_profile_to_disk(state);
    populate_apps_tab(state);
    on_tab_change(hwnd);
    repaint_active_apps_listview(hwnd, state);
    if !reinstall_filters_if_active(hwnd, state) || !saved { return; }
    set_status_text(
        state.status.get(),
        0,
        &t!("status.purged_apps", count = removed),
    );
}

/// Edit → Purge timers. Clears every app's expiration timer
/// (the "this rule expires at <timestamp>" field on `App.timer`).
/// Mirrors upstream's IDM_PURGE_TIMERS, which surfaces in the
/// menu but never as a feature anyone reaches for unless they've
/// been using timed Allow rules. Profile saved + filters
/// re-installed so the kernel matches.
fn on_purge_timers(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let cleared = crate::decisions::revoke_timers(&mut state.app.profile.borrow_mut().apps, i64::MAX);
    arm_expiry(hwnd, state);
    if cleared == 0 {
        set_status_text(state.status.get(), 0, &t!("status.no_timers"));
        return;
    }
    let saved = save_profile_to_disk(state);
    populate_apps_tab(state);
    on_tab_change(hwnd);
    repaint_active_apps_listview(hwnd, state);
    if !reinstall_filters_if_active(hwnd, state) || !saved { return; }
    set_status_text(
        state.status.get(),
        0,
        &t!("status.cleared_timers", count = cleared),
    );
}

/// Edit → Clear log (also reachable via the toolbar's "Clear
/// log" button). Wipes the in-memory event ring and truncates
/// the on-disk log file. Honors `confirm_log_clear`.
fn on_log_clear(hwnd: HWND) {
    use windows::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_YESNO,
    };
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    if state.app.settings.borrow().confirm_log_clear {
        let body = wide(&t!("message.clear_log_body"));
        let title = wide(&t!("dialog.clear_log"));
        let answer = unsafe {
            MessageBoxW(
                hwnd,
                PCWSTR(body.as_ptr()),
                PCWSTR(title.as_ptr()),
                MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
            )
        };
        if answer != IDYES {
            return;
        }
    }
    state
        .log_head
        .set(state.log_head.get().wrapping_add(state.event_log.borrow().len()));
    state.event_log.borrow_mut().clear();
    state.rows_dirty[7].set(true);
    state.event_log_writer.borrow_mut().truncate();
    populate_log_tab(state);
    on_tab_change(hwnd);
    set_status_text(state.status.get(), 0, &t!("status.log_cleared"));
}

/// Toolbar "Show log" button. Opens the log file in the
/// configured external viewer (`Settings.log_viewer`); falls back
/// to the OS default handler when the viewer field is empty.
/// Reports a status-bar message if the log path doesn't resolve
/// (most commonly: `enable_log` is off and nothing has been
/// written yet).
fn on_log_show(hwnd: HWND) {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let (log_path, viewer) = {
        let s = state.app.settings.borrow();
        (s.log_path.clone(), s.log_viewer.clone())
    };
    let resolved = super::event_log::effective_log_path(&log_path);
    if !resolved.is_file() {
        set_status_text(
            state.status.get(),
            0,
            &t!("status.log_file_missing"),
        );
        return;
    }

    // When amwall holds the admin token, a custom log_viewer taken from
    // the user-writable settings file is a code-execution vector: a
    // Medium-integrity user could plant a binary and have "Show log"
    // launch it elevated. Refuse a viewer that isn't in an admin-only
    // location and fall back to the OS default handler (the
    // viewer.is_empty() branch below). Security audit finding D.
    let viewer = if !viewer.is_empty()
        && super::is_elevated()
        && !crate::paths::is_admin_only_location(std::path::Path::new(&viewer))
    {
        eprintln!(
            "amwall: refusing to launch configured log viewer {viewer:?} while elevated \
             (not in an admin-only-writable location); opening with the default handler"
        );
        String::new()
    } else {
        viewer
    };

    let path_w = wide(&resolved.display().to_string());
    let result = if viewer.is_empty() {
        // No configured viewer → ShellExecute "open" the file
        // through whatever handler is registered for .log /
        // text files (notepad on a default install).
        unsafe {
            ShellExecuteW(
                hwnd,
                w!("open"),
                PCWSTR(path_w.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        }
    } else {
        // User picked a viewer (e.g. baretail.exe / mtputty) —
        // pass the log path as that exe's command-line argument.
        let viewer_w = wide(&viewer);
        let arg_w = wide(&format!("\"{}\"", resolved.display()));
        unsafe {
            ShellExecuteW(
                hwnd,
                w!("open"),
                PCWSTR(viewer_w.as_ptr()),
                PCWSTR(arg_w.as_ptr()),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        }
    };
    // ShellExecute returns an HINSTANCE encoding the result —
    // > 32 means success, <= 32 is a SE_ERR_* code.
    if (result.0 as isize) <= 32 {
        set_status_text(
            state.status.get(),
            0,
            "Failed to launch log viewer (check Settings → Logging).",
        );
    }
}

/// The file the tray "Errors log" feature acts on: amwall's real runtime
/// session log (logs\amwall-<ts>.log) when this GUI process opened one,
/// else the dev-capture `swaplog.txt` fallback. The earlier wiring
/// pointed only at swaplog.txt, which the app never writes — so the
/// submenu never appeared for installed users (review finding).
fn error_log_target() -> std::path::PathBuf {
    crate::logging::current_log_path().unwrap_or_else(crate::paths::error_log_path)
}

/// Tray Errors-log "Show log" (Fable #30). Opens amwall's session log
/// (see error_log_target) with the OS default handler. The submenu is
/// only shown when the file exists. Mirrors upstream's
/// `_app_command_logerrshow` (main.c:3628).
fn on_log_err_show(hwnd: HWND) {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let path = error_log_target();
    if !path.is_file() {
        set_status_text(state.status.get(), 0, "Error log not found.");
        return;
    }
    let path_w = wide(&path.display().to_string());
    let result = unsafe {
        ShellExecuteW(
            hwnd,
            w!("open"),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (result.0 as isize) <= 32 {
        set_status_text(state.status.get(), 0, "Failed to open the error log.");
    }
}

/// Tray Errors-log "Clear log" (Fable #30). Truncates the session log
/// (see error_log_target) in place. Best-effort: this process holds the
/// log open via SetStdHandle, so a truncate leaves the open handle's
/// write offset unchanged — subsequent lines resume past a short zero
/// region until the next launch reopens fresh; acceptable for a
/// diagnostic log. Honors confirm_log_clear like `on_log_clear`. Mirrors
/// upstream's `_app_command_logerrclear` (main.c:3634).
fn on_log_err_clear(hwnd: HWND) {
    use windows::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_YESNO,
    };
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let path = error_log_target();
    if !path.is_file() {
        return;
    }
    if state.app.settings.borrow().confirm_log_clear {
        let body = wide(&t!("message.clear_error_log_body"));
        let title = wide(&t!("dialog.clear_log"));
        let answer = unsafe {
            MessageBoxW(
                hwnd,
                PCWSTR(body.as_ptr()),
                PCWSTR(title.as_ptr()),
                MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
            )
        };
        if answer != IDYES {
            return;
        }
    }
    match std::fs::write(&path, b"") {
        Ok(()) => set_status_text(state.status.get(), 0, &t!("status.log_cleared")),
        Err(e) => {
            eprintln!("amwall: failed to clear error log {}: {e}", path.display());
            set_status_text(state.status.get(), 0, "Failed to clear the error log.");
        }
    }
}

/// View → Font…. Shows the system Choose Font dialog seeded
/// with the currently-applied font, and on OK builds a fresh
/// HFONT, swaps it onto every child of the main window via
/// `font::apply_recursive`, deletes the old HFONT, and persists
/// the user's choice into `Settings.font_face` /
/// `Settings.font_height` so it survives restart.
/// View → Layout radio-pick handler. Updates `Settings.view_type`,
/// persists, and reapplies to all three apps-tab listviews via
/// `LVM_SETVIEW`. Mirrors upstream simplewall's `IDM_VIEW_*` arm
/// at `main.c:3337-3363`.
fn on_pick_view_type(hwnd: HWND, id: u16) {
    use crate::gui::settings::ViewType;
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let new_view = match id {
        IDM_VIEW_ICON => ViewType::Icon,
        IDM_VIEW_TILE => ViewType::Tile,
        _ => ViewType::Details,
    };
    {
        let mut s = state.app.settings.borrow_mut();
        if s.view_type == new_view {
            return;
        }
        s.view_type = new_view;
    }
    let path = state.app.settings_path.borrow().clone();
    if let Err(e) = state.app.settings.borrow().save(&path) {
        eprintln!("amwall: settings: save view_type failed: {e}");
    }
    apply_view_settings(hwnd, state);
    autosize_active_listview_columns(state, false);
}

/// View → Size radio-pick handler. Updates `Settings.icon_size`,
/// persists, and reapplies. Mirrors upstream's `IDM_SIZE_*` arm
/// at `main.c:3365`.
fn on_pick_icon_size(hwnd: HWND, id: u16) {
    use crate::gui::settings::IconSize;
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let new_size = match id {
        IDM_SIZE_LARGE => IconSize::Large,
        IDM_SIZE_EXTRALARGE => IconSize::ExtraLarge,
        _ => IconSize::Small,
    };
    {
        let mut s = state.app.settings.borrow_mut();
        if s.icon_size == new_size {
            return;
        }
        s.icon_size = new_size;
    }
    let path = state.app.settings_path.borrow().clone();
    if let Err(e) = state.app.settings.borrow().save(&path) {
        eprintln!("amwall: settings: save icon_size failed: {e}");
    }
    apply_view_settings(hwnd, state);
    autosize_active_listview_columns(state, false);
}

/// Push the current `view_type` + `icon_size` settings to the
/// three Apps tab listviews via `LVM_SETVIEW` and `LVM_SETIMAGELIST`.
/// Also sets the radio check marks on the View menu.
///
/// Listviews other than Apps (Rules / Connections / Log) stay
/// in `LV_VIEW_DETAILS` always — those are pure tabular data,
/// the icon/tile modes don't make sense there.
fn apply_view_settings(hwnd: HWND, state: &WndState) {
    invalidate_column_widths(state);
    use crate::gui::settings::{IconSize, ViewType};
    use windows::Win32::UI::Controls::{LV_VIEW_DETAILS, LV_VIEW_ICON, LV_VIEW_TILE, LVSIL_NORMAL};
    use windows::Win32::UI::WindowsAndMessaging::CheckMenuRadioItem;

    const LVM_SETVIEW: u32 = 0x108E; // see CommCtrl.h: LVM_FIRST + 142

    let s = state.app.settings.borrow();
    let view_value: u32 = match s.view_type {
        ViewType::Details => LV_VIEW_DETAILS,
        ViewType::Icon => LV_VIEW_ICON,
        ViewType::Tile => LV_VIEW_TILE,
    };
    let large_il = match s.icon_size {
        IconSize::Small => super::app_icons::system_small_imagelist(),
        IconSize::Large => super::app_icons::system_large_imagelist(),
        IconSize::ExtraLarge => state.app_icon_cache.extralarge(),
    };
    drop(s);

    // Apply view + LVSIL_NORMAL on Apps Profile / Services / UWP.
    for slot in 0..=2 {
        let lv = state.listviews[slot].get();
        if lv.0 == 0 {
            continue;
        }
        unsafe {
            SendMessageW(lv, LVM_SETVIEW, WPARAM(view_value as usize), LPARAM(0));
            if large_il != HIMAGELIST::default() {
                SendMessageW(
                    lv,
                    LVM_SETIMAGELIST,
                    WPARAM(LVSIL_NORMAL as usize),
                    LPARAM(large_il.0),
                );
            }
        }
    }

    // Radio-check the menu items so the user sees the current
    // pick. CheckMenuRadioItem operates on a contiguous range of
    // IDs; we have two ranges (3 view types, 3 icon sizes).
    let s = state.app.settings.borrow();
    let view_id = match s.view_type {
        ViewType::Details => IDM_VIEW_DETAILS,
        ViewType::Icon => IDM_VIEW_ICON,
        ViewType::Tile => IDM_VIEW_TILE,
    };
    let size_id = match s.icon_size {
        IconSize::Small => IDM_SIZE_SMALL,
        IconSize::Large => IDM_SIZE_LARGE,
        IconSize::ExtraLarge => IDM_SIZE_EXTRALARGE,
    };
    drop(s);
    let menu = unsafe { GetMenu(hwnd) };
    if !menu.is_invalid() {
        unsafe {
            let _ = CheckMenuRadioItem(
                menu,
                IDM_VIEW_DETAILS as u32,
                IDM_VIEW_TILE as u32,
                view_id as u32,
                windows::Win32::UI::WindowsAndMessaging::MF_BYCOMMAND.0,
            );
            let _ = CheckMenuRadioItem(
                menu,
                IDM_SIZE_SMALL as u32,
                IDM_SIZE_EXTRALARGE as u32,
                size_id as u32,
                windows::Win32::UI::WindowsAndMessaging::MF_BYCOMMAND.0,
            );
        }
    }
}

fn on_pick_font(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let (face, height) = {
        let s = state.app.settings.borrow();
        (s.font_face.clone(), s.font_height)
    };
    let (new_face, new_height) = match super::font::pick_font(hwnd, &face, height) {
        Some(pair) => pair,
        None => return, // user cancelled
    };

    let new_font = match super::font::load_named_font(&new_face, new_height) {
        Some(f) => f,
        None => {
            set_status_text(state.status.get(), 0, &t!("status.font_failed"));
            return;
        }
    };

    // Swap onto the live tree, then delete the old handle so we
    // don't leak GDI objects across font changes.
    let old = state.font.get();
    state.font.set(new_font);
    invalidate_column_widths(state);
    super::font::apply_recursive(hwnd, new_font);
    on_size(hwnd);
    autosize_active_listview_columns(state, false);
    if !old.is_invalid() {
        unsafe {
            let _ = DeleteObject(old);
        }
    }

    {
        let mut s = state.app.settings.borrow_mut();
        s.font_face = new_face;
        s.font_height = new_height;
    }
    let path = state.app.settings_path.borrow().clone();
    if let Err(e) = state.app.settings.borrow().save(&path) {
        eprintln!("amwall: settings: save font choice failed: {e}");
    }
    set_status_text(state.status.get(), 0, &t!("status.font_updated"));
}

fn access_question(selection: &AccessSelection) -> String {
    let count = selection.paths.len();
    if count == 1 {
        let path = selection.paths.first().unwrap();
        let name = path.file_name().unwrap_or(path.as_os_str()).to_string_lossy();
        return t!("message.allow_host", name = name).into_owned();
    }
    let mut body = t!("message.allow_selection", count = count).into_owned();
    if selection.hosts > 0 {
        body.push_str("\n\n");
        body.push_str(&t!("message.includes_hosts", count = selection.hosts));
    }
    body
}

fn confirm_access(hwnd: HWND, selection: &AccessSelection) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_YESNO,
    };
    let body = wide(&access_question(selection));
    let title = wide(&t!("dialog.confirm_access"));
    let answer = unsafe {
        MessageBoxW(
            hwnd,
            PCWSTR(body.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2,
        )
    };
    answer == IDYES
}

/// Help → Emergency WFP reset. Confirms before clearing the policy.
fn on_emergency_reset(hwnd: HWND) {
    use windows::Win32::UI::Shell::IsUserAnAdmin;
    use windows::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_DEFBUTTON2, MB_ICONERROR, MB_ICONWARNING, MB_OK, MB_YESNO,
    };
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };

    let body = wide(&t!("message.emergency_reset_body"));
    let title = wide(&t!("dialog.emergency_reset"));
    let answer = unsafe {
        MessageBoxW(
            hwnd,
            PCWSTR(body.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    };
    if answer != IDYES {
        return;
    }

    // Emergency reset tears down kernel filters, which requires admin.
    // Without it the teardown can't run -- and we must NOT wipe the
    // profile or claim "off" while the filters are still live (that
    // strands the user: traffic blocked, config gone, UI lying). Mirror
    // the on_enable_filters elevation gate.
    if !unsafe { IsUserAnAdmin() }.as_bool() {
        let title = wide(&t!("dialog.admin_required"));
        let body = wide(&t!("message.admin_required_body"));
        unsafe {
            MessageBoxW(
                hwnd,
                PCWSTR(body.as_ptr()),
                PCWSTR(title.as_ptr()),
                MB_OK | MB_ICONERROR,
            );
        }
        return;
    }

    // 1. Tear down every filter, sublayer, and the provider itself.
    //    This is the whole point of the reset, so a failure here is
    //    FATAL: surface it and bail BEFORE wiping the profile or
    //    flipping the UI. cleanup_provider still succeeds when the
    //    provider is already gone (already-disabled), so a genuine Err
    //    means the teardown really did not happen.
    let engine = match crate::wfp::WfpEngine::open() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("amwall: emergency reset: WFP engine open failed: {e:?}");
            set_status_text(state.status.get(), 0, &t!("status.engine_failed"));
            return;
        }
    };
    if let Err(e) = engine.cleanup_provider(&crate::install::PROVIDER_KEY) {
        eprintln!("amwall: emergency reset: cleanup_provider failed: {e:?}");
        set_status_text(state.status.get(), 0, &t!("status.uninstall_failed"));
        return;
    }

    // 2. Empty the in-memory profile + persist (only after a
    //    successful teardown).
    {
        let mut profile = state.app.profile.borrow_mut();
        profile.apps.clear();
        profile.custom_rules.clear();
        profile.rule_configs.clear();
    }
    save_profile_to_disk(state);

    // 3. Reflect the disabled state on the toolbar + caches.
    publish_protection(hwnd, state, Some(false));
    state.amwall_filter_ids.borrow_mut().clear();
    *state.categorized_filter_ids.borrow_mut() = crate::install::CategorizedFilterIds::default();

    // Honour the panic-button intent across restarts: don't let
    // the startup auto-enable silently re-install everything we
    // just tore down.
    let saved = persist_filters_active(hwnd, state, false);

    // 4. Repaint the affected tabs.
    populate_apps_tab(state);
    populate_user_rules(state);
    on_tab_change(hwnd);

    if saved {
        set_status_text(state.status.get(), 0, &t!("status.emergency_done"));
        set_status_text(state.status.get(), 1, "");
    }
}

fn about_heading() -> String {
    format!("{} V{}", t!("dialog.about_app"), env!("CARGO_PKG_VERSION"))
}

const ABOUT_CONTENT: &str = concat!(
    "<a href=\"", env!("CARGO_PKG_REPOSITORY"), "\">GitHub</a>\n\n",
    "A Rust port of simplewall, a Windows Filtering Platform (WFP) firewall.\n\n",
    "Copyright \u{00A9} 2026 amwall contributors.\n",
    "Licensed under the GNU General Public License v3.0 or later.\n\n",
    "Original simplewall \u{00A9} 2016\u{2013}2026 Henry++.",
);

unsafe extern "system" fn about_callback(
    hwnd: HWND,
    msg: windows::Win32::UI::Controls::TASKDIALOG_NOTIFICATIONS,
    _: WPARAM,
    _: LPARAM,
    parent: isize,
) -> windows::core::HRESULT {
    use windows::Win32::UI::Controls::{TDN_CREATED, TDN_HYPERLINK_CLICKED};

    match msg {
        TDN_CREATED => super::window_state::center_popup(hwnd, HWND(parent)),
        TDN_HYPERLINK_CLICKED => {
            // This dialog has one link. Open only the project's fixed URL.
            shell_open_url(hwnd, PCWSTR(wide(env!("CARGO_PKG_REPOSITORY")).as_ptr()));
        }
        _ => {}
    }
    windows::core::HRESULT(0)
}

fn on_about(hwnd: HWND) {
    use windows::Win32::UI::Controls::{
        TASKDIALOGCONFIG, TDCBF_OK_BUTTON, TDF_ENABLE_HYPERLINKS, TDF_POSITION_RELATIVE_TO_WINDOW,
        TaskDialogIndirect,
    };

    let title = wide(&t!("dialog.about_title"));
    let main_instr = wide(&about_heading());
    let content = wide(ABOUT_CONTENT);

    let cfg = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        hwndParent: hwnd,
        dwFlags: TDF_POSITION_RELATIVE_TO_WINDOW | TDF_ENABLE_HYPERLINKS,
        pfCallback: Some(about_callback),
        lpCallbackData: hwnd.0,
        dwCommonButtons: TDCBF_OK_BUTTON,
        pszWindowTitle: PCWSTR(title.as_ptr()),
        pszMainInstruction: PCWSTR(main_instr.as_ptr()),
        pszContent: PCWSTR(content.as_ptr()),
        ..Default::default()
    };

    unsafe {
        let _ = TaskDialogIndirect(&cfg, None, None, None);
    }
}

/// Open the configured AskWall release feed, if this build has one.
fn open_releases_page(hwnd: HWND) {
    if let Some(url) = super::update_check::releases_page() {
        shell_open_url(hwnd, PCWSTR(wide(&url).as_ptr()));
    } else if let Some(state) = unsafe { state_ref(hwnd) } {
        set_status_text(state.status.get(), 0, &t!("status.local_build"));
    }
}

/// Pop the user's default browser at `url`. ShellExecuteW returns
/// a HINSTANCE > 32 on success and an error code <= 32 on
/// failure. We don't surface failure beyond a stderr line since
/// the user-visible failure mode (browser doesn't open) is
/// already self-explanatory.
fn shell_open_url(hwnd: HWND, url: PCWSTR) {
    let result = unsafe {
        ShellExecuteW(
            hwnd,
            w!("open"),
            url,
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if result.0 as usize <= 32 {
        eprintln!("amwall: ShellExecuteW failed: code {}", result.0);
    }
}

// ---- tab control ----

fn create_tab_control(parent: HWND) -> Result<HWND, String> {
    unsafe {
        let hinstance = GetModuleHandleW(PCWSTR::null())
            .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            WC_TABCONTROLW,
            PCWSTR::null(),
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | windows::Win32::UI::WindowsAndMessaging::WS_TABSTOP,
            0,
            0,
            0,
            0,
            parent,
            HMENU(IDC_TAB as isize),
            hinstance,
            None,
        );
        if hwnd.0 == 0 {
            return Err("CreateWindowExW(WC_TABCONTROL) failed".into());
        }
        set_tab_padding(hwnd, GetDpiForWindow(parent).max(REFERENCE_DPI));
        Ok(hwnd)
    }
}

fn set_tab_padding(tab: HWND, dpi: u32) {
    if tab.0 == 0 {
        return;
    }
    let x = scale_dpi(12, dpi);
    let y = scale_dpi(7, dpi);
    unsafe {
        SendMessageW(
            tab,
            windows::Win32::UI::Controls::TCM_SETPADDING,
            WPARAM(0),
            LPARAM((x | (y << 16)) as isize),
        );
    }
}

fn insert_tabs(tab: HWND) -> Result<(), String> {
    let labels: [(i32, String); 8] = [
        (IDC_APPS_PROFILE, t!("tab.apps").into()),
        (IDC_APPS_SERVICE, t!("tab.services").into()),
        (IDC_APPS_UWP, t!("tab.uwp").into()),
        (IDC_RULES_BLOCKLIST, t!("tab.blocklist").into()),
        (IDC_RULES_SYSTEM, t!("tab.system_rules").into()),
        (IDC_RULES_CUSTOM, t!("tab.user_rules").into()),
        (IDC_NETWORK, t!("tab.connections").into()),
        (IDC_LOG, t!("tab.packets_log").into()),
    ];
    for (idx, (_id, label)) in labels.iter().enumerate() {
        let mut buf = wide(label);
        let item = TCITEMW {
            mask: TCIF_TEXT,
            pszText: PWSTR(buf.as_mut_ptr()),
            ..Default::default()
        };
        let res = unsafe {
            SendMessageW(
                tab,
                TCM_INSERTITEMW,
                WPARAM(idx),
                LPARAM(&item as *const _ as isize),
            )
        };
        if res.0 == -1 {
            return Err(format!("TCM_INSERTITEM failed at index {idx}"));
        }
    }
    Ok(())
}

// ---- listviews ----

fn uses_shell_images(id: i32) -> bool {
    matches!(id, IDC_APPS_PROFILE | IDC_APPS_SERVICE | IDC_APPS_UWP | IDC_NETWORK)
}

fn create_tab_listview(parent: HWND, id: i32) -> Result<HWND, String> {
    unsafe {
        let hinstance = GetModuleHandleW(PCWSTR::null())
            .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
        // Created hidden — `on_tab_change` reveals the right one.
        // LVS_SHAREIMAGELISTS so the listview doesn't ImageList_Destroy
        // the shell's global system imagelist when it goes away —
        // we attach that imagelist for per-row exe icons and we
        // don't own it.
        let shares_icons = uses_shell_images(id);
        let style = WS_CHILD
            | WS_CLIPSIBLINGS
            | windows::Win32::UI::WindowsAndMessaging::WS_TABSTOP
            | WINDOW_STYLE(LVS_REPORT | LVS_SHOWSELALWAYS)
            | WINDOW_STYLE(if shares_icons { LVS_SHAREIMAGELISTS } else { 0 });
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            WC_LISTVIEWW,
            PCWSTR::null(),
            style,
            0,
            0,
            0,
            0,
            parent,
            HMENU(id as isize),
            hinstance,
            None,
        );
        if hwnd.0 == 0 {
            return Err(format!("CreateWindowExW(WC_LISTVIEW id={id}) failed"));
        }
        Ok(hwnd)
    }
}

/// Per-tab listview configuration: extended style flags + columns.
/// Mirrors upstream's `_app_tabs_init` switch in main.c:1968-2024.
fn configure_listview(lv: HWND, id: i32, dpi: u32) -> Result<(), String> {
    // Extended styles: double-buffer + full-row select for all,
    // checkboxes only for the apps + rules tabs.
    let mut ext = LVS_EX_DOUBLEBUFFER
        | LVS_EX_FULLROWSELECT
        | windows::Win32::UI::Controls::LVS_EX_HEADERDRAGDROP;
    let is_apps_or_rules = (IDC_APPS_PROFILE..=IDC_RULES_CUSTOM).contains(&id);
    if is_apps_or_rules {
        ext |= LVS_EX_CHECKBOXES;
    }
    unsafe {
        let _ = SendMessageW(
            lv,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            WPARAM(0),
            LPARAM(ext as isize),
        );
    }

    // Columns. Per upstream messages.c:385-465. The definitions live
    // in `column_sizing` so the creator and the diagnostics report
    // measure the same headers.
    let Some(defs) = super::column_sizing::columns_for(id) else {
        return Err(format!("unknown listview id {id}"));
    };
    for (i, def) in defs.iter().enumerate() {
        // Creation-time width only — auto-sizing re-fits these to the
        // localized header on first paint (issue #11).
        add_column(
            lv,
            i as i32,
            &def.label(),
            scale_dpi(def.legacy_width, dpi),
            def.right,
        )?;
    }

    if id == IDC_APPS_PROFILE {
        let order = super::column_layout::APPS_ORDER;
        let applied = unsafe {
            SendMessageW(
                lv,
                windows::Win32::UI::Controls::LVM_SETCOLUMNORDERARRAY,
                WPARAM(order.len()),
                LPARAM(order.as_ptr() as isize),
            )
        };
        if applied.0 == 0 {
            return Err("Failed to initialize application column order".into());
        }
    }

    if uses_shell_images(id) {
        // Attach the system small-icon imagelist so per-row
        // LVITEMW.iImage indices resolve to whatever icon the
        // shell would draw for that exe in Explorer. Free —
        // we never own the imagelist, so no destroy needed.
        let il = super::app_icons::system_small_imagelist();
        if il != HIMAGELIST::default() {
            unsafe {
                SendMessageW(
                    lv,
                    LVM_SETIMAGELIST,
                    WPARAM(LVSIL_SMALL as usize),
                    LPARAM(il.0),
                );
            }
        } else {
            eprintln!(
                "amwall: system small-icon imagelist unavailable; \
                 listview id {id} won't show per-row icons"
            );
        }
    }

    // Apps distinguish pending, muted and service-policy entries
    // from explicit decisions. Rules
    // tabs get a 2-bucket Enabled/Disabled split. Group titles are
    // placeholders here ("Allowed", "Blocked", ...) — the populators
    // re-render them with `(group_count/total_count)` suffixes after
    // each populate. Network and Log don't use groups; they're
    // chronological transient lists.
    match id {
        IDC_APPS_PROFILE | IDC_APPS_SERVICE | IDC_APPS_UWP => {
            super::listview_groups::enable(lv);
            insert_apps_groups(lv, id);
        }
        IDC_RULES_BLOCKLIST | IDC_RULES_SYSTEM | IDC_RULES_CUSTOM => {
            super::listview_groups::enable(lv);
            insert_rules_groups(lv);
        }
        _ => {}
    }
    set_list_spacing(lv, id, dpi);
    Ok(())
}

/// Preserve the shell's image lists on app and connection rows.
/// The other lists have no file icons. An empty small image list gives
/// report rows a native minimum height while retaining native selection,
/// checkbox rendering, hit testing, accessibility and keyboard handling.
fn set_list_spacing(lv: HWND, id: i32, dpi: u32) {
    use windows::Win32::UI::Controls::{
        ILC_COLOR32, ImageList_Create, ImageList_SetIconSize, LVGMF_BORDERSIZE, LVGROUPMETRICS,
        LVM_GETIMAGELIST, LVM_SETGROUPMETRICS,
    };
    if (IDC_APPS_PROFILE..=IDC_RULES_CUSTOM).contains(&id) {
        let group = LVGROUPMETRICS {
            cbSize: std::mem::size_of::<LVGROUPMETRICS>() as u32,
            mask: LVGMF_BORDERSIZE,
            Top: scale_dpi(6, dpi) as u32,
            Bottom: scale_dpi(4, dpi) as u32,
            ..Default::default()
        };
        unsafe {
            SendMessageW(lv, LVM_SETGROUPMETRICS, WPARAM(0), LPARAM(&group as *const _ as isize));
        }
    }
    if uses_shell_images(id) {
        return;
    }
    let slot = WPARAM(LVSIL_SMALL as usize);
    let height = scale_dpi(24, dpi).max(1);
    unsafe {
        // These controls do not use LVS_SHAREIMAGELISTS. They own and
        // release the spacer on destruction, including hidden previews.
        let mut images = HIMAGELIST(SendMessageW(lv, LVM_GETIMAGELIST, slot, LPARAM(0)).0);
        if images.is_invalid() {
            images = ImageList_Create(1, height, ILC_COLOR32, 1, 1);
        } else {
            let _ = ImageList_SetIconSize(images, 1, height);
        }
        if !images.is_invalid() {
            SendMessageW(lv, LVM_SETIMAGELIST, slot, LPARAM(images.0));
        }
    }
}

fn insert_apps_groups(lv: HWND, id: i32) {
    use super::listview_groups::*;
    let mut headers = APP_HEADERS;
    if id == IDC_APPS_PROFILE {
        // Win32 keeps the group order across refills and column sorts.
        // The two undecided groups keep their relative order at the top.
        headers.sort_by_key(|&(gid, _)| match gid {
            GROUP_APP_ALLOWED => 1,
            GROUP_APP_MIXED => 2,
            GROUP_APP_TIMER => 3,
            GROUP_APP_SPECIAL => 4,
            GROUP_APP_BLOCKED_SILENT => 5,
            GROUP_APP_SERVICE_POLICY => 6,
            GROUP_APP_MISSING => 7,
            _ => 0,
        });
    }
    for (gid, key) in headers {
        if id != IDC_APPS_PROFILE && gid >= GROUP_APP_MIXED { continue; }
        let mut wtitle = wide(&t!(key));
        insert(lv, gid, &mut wtitle);
    }
}

fn insert_rules_groups(lv: HWND) {
    use super::listview_groups::{GROUP_RULE_DISABLED, GROUP_RULE_ENABLED, insert};
    for (gid, key) in [
        (GROUP_RULE_ENABLED, "group.enabled"),
        (GROUP_RULE_DISABLED, "group.disabled"),
    ] {
        let mut wtitle = wide(&t!(key));
        insert(lv, gid, &mut wtitle);
    }
}

/// Re-render the apps-tab group headers with `(count/total)`
/// suffixes after a populate. Walks `iGroupId` per item — cheap
/// since the listview is in-memory and small (≤500 rows even on
/// large machines after refresh).
fn refresh_apps_group_headers(lv: HWND, active: bool) -> i32 {
    use super::listview_groups::{APP_HEADERS, GROUP_APP_SERVICE_POLICY, set_header};
    let apps_page = unsafe { windows::Win32::UI::WindowsAndMessaging::GetDlgCtrlID(lv) } == IDC_APPS_PROFILE;
    let total = unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0 as i32;
    let mut counts = [0i32; APP_HEADERS.len()];
    for row in 0..total {
        if let Some(gid) = listview_item_group(lv, row) {
            if let Some(count) = counts.get_mut(gid as usize) {
                *count += 1;
            }
        }
    }
    let total: i32 = counts.iter().sum();
    for (gid, key) in APP_HEADERS {
        if !apps_page && gid >= super::listview_groups::GROUP_APP_MIXED { continue; }
        let title = if apps_page && gid == GROUP_APP_SERVICE_POLICY {
            if active { "group.host_policy" } else { "group.saved_host_policy" }
        } else {
            app_group_key(gid, key, active)
        };
        let base = t!(title);
        let n = counts[gid as usize];
        let mut wtitle = wide(&format!("{base} ({n}/{total})"));
        set_header(lv, gid, &mut wtitle);
    }
    total
}

fn app_group_key(gid: i32, key: &'static str, active: bool) -> &'static str {
    use super::listview_groups::*;
    if active { return key; }
    match gid {
        GROUP_APP_BLOCKED => "group.pending",
        GROUP_APP_BLOCKED_SILENT => "group.saved_block",
        GROUP_APP_ALLOWED => "group.saved_allow",
        GROUP_APP_SERVICE_POLICY => "group.saved_services",
        GROUP_APP_TIMER => "group.saved_timer",
        GROUP_APP_SPECIAL => "group.saved_special",
        _ => key,
    }
}

/// Same idea as `refresh_apps_group_headers` for rules tabs.
fn refresh_rules_group_headers(lv: HWND) {
    use super::listview_groups::{GROUP_RULE_DISABLED, GROUP_RULE_ENABLED, set_header};
    let total = unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0 as i32;
    let mut enabled = 0i32;
    let mut disabled = 0i32;
    for row in 0..total {
        match listview_item_group(lv, row) {
            Some(g) if g == GROUP_RULE_ENABLED => enabled += 1,
            Some(g) if g == GROUP_RULE_DISABLED => disabled += 1,
            _ => {}
        }
    }
    let mut w_enabled = wide(&format!("{} ({enabled}/{total})", t!("group.enabled")));
    let mut w_disabled = wide(&format!("{} ({disabled}/{total})", t!("group.disabled")));
    set_header(lv, GROUP_RULE_ENABLED, &mut w_enabled);
    set_header(lv, GROUP_RULE_DISABLED, &mut w_disabled);
}

/// Read the `iGroupId` of the row at `idx`. Wraps the LVM_GETITEM
/// dance — LVITEMW.iGroupId is only filled when LVIF_GROUPID is in
/// the request mask.
fn listview_item_group(lv: HWND, idx: i32) -> Option<i32> {
    let mut item = LVITEMW {
        mask: LVIF_GROUPID | windows::Win32::UI::Controls::LVIF_INDENT,
        iItem: idx,
        ..Default::default()
    };
    let res = unsafe {
        SendMessageW(
            lv,
            LVM_GETITEM,
            WPARAM(0),
            LPARAM(&mut item as *mut _ as isize),
        )
    };
    if res.0 == 0 || item.iIndent != 0 {
        None
    } else {
        Some(item.iGroupId)
    }
}

/// Read the `lParam` (source-vec index) the populator stamped on
/// the row at `idx`. Returns `None` if the LVM_GETITEM call fails
/// (out-of-range row, or a row that wasn't populated by us).
/// Used by NM_RCLICK to round-trip from a clicked listview row to
/// the underlying `profile.apps` / `state.services` /
/// `state.uwp_packages` slot.
fn listview_item_param(lv: HWND, idx: i32) -> Option<isize> {
    let mut item = LVITEMW {
        mask: LVIF_PARAM,
        iItem: idx,
        ..Default::default()
    };
    let res = unsafe {
        SendMessageW(
            lv,
            LVM_GETITEM,
            WPARAM(0),
            LPARAM(&mut item as *mut _ as isize),
        )
    };
    if res.0 == 0 {
        None
    } else {
        Some(item.lParam.0)
    }
}

/// Read the text of a listview cell `(row, subitem)` via LVM_GETITEMTEXTW.
/// Used by the context-menu Copy / Copy-value commands (Fable #28).
fn listview_item_text(lv: HWND, row: i32, subitem: i32) -> Option<String> {
    if lv.0 == 0 || row < 0 {
        return None;
    }
    let mut buf = [0u16; 512];
    let mut item = LVITEMW {
        iSubItem: subitem,
        pszText: windows::core::PWSTR(buf.as_mut_ptr()),
        cchTextMax: buf.len() as i32,
        ..Default::default()
    };
    let len = unsafe {
        SendMessageW(
            lv,
            LVM_GETITEMTEXTW,
            WPARAM(row as usize),
            LPARAM(&mut item as *mut _ as isize),
        )
    }
    .0;
    if len <= 0 {
        return Some(String::new());
    }
    Some(String::from_utf16_lossy(
        &buf[..(len as usize).min(buf.len())],
    ))
}

/// Number of columns in a report-view listview (via its header control).
fn listview_column_count(lv: HWND) -> i32 {
    if lv.0 == 0 {
        return 0;
    }
    let hdr = unsafe { SendMessageW(lv, LVM_GETHEADER, WPARAM(0), LPARAM(0)) }.0;
    if hdr == 0 {
        return 0;
    }
    unsafe { SendMessageW(HWND(hdr), HDM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0 as i32
}

/// Selected row indices in `lv`; falls back to `[fallback_row]` when
/// nothing is selected so a bare right-click still acts on that row.
fn selected_rows(lv: HWND, fallback_row: i32) -> Vec<i32> {
    if lv.0 == 0 {
        return Vec::new();
    }
    let mut rows = Vec::new();
    let mut next: i32 = -1;
    loop {
        next = unsafe {
            SendMessageW(
                lv,
                LVM_GETNEXTITEM,
                WPARAM(next as isize as usize),
                LPARAM(LVNI_SELECTED as isize),
            )
        }
        .0 as i32;
        if next < 0 {
            break;
        }
        rows.push(next);
    }
    if rows.is_empty() && fallback_row >= 0 {
        rows.push(fallback_row);
    }
    rows
}

fn add_column(
    lv: HWND,
    idx: i32,
    label: &str,
    width: i32,
    right_align: bool,
) -> Result<(), String> {
    let mut buf = wide(label);
    let col = LVCOLUMNW {
        mask: LVCF_TEXT | LVCF_WIDTH,
        fmt: if right_align {
            LVCFMT_RIGHT
        } else {
            LVCFMT_LEFT
        },
        cx: width,
        pszText: PWSTR(buf.as_mut_ptr()),
        ..Default::default()
    };
    let res = unsafe {
        SendMessageW(
            lv,
            LVM_INSERTCOLUMNW,
            WPARAM(idx as usize),
            LPARAM(&col as *const _ as isize),
        )
    };
    if res.0 == -1 {
        return Err(format!("LVM_INSERTCOLUMN failed at index {idx}"));
    }
    Ok(())
}

/// Preserve UI state by row identity, not by its transient position. Traffic,
/// resolved hostnames and connection state deliberately aren't part of identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RowIdentity {
    cells: Vec<String>,
    occurrence: usize,
}

fn row_identities(lv: HWND) -> Vec<RowIdentity> {
    use windows::Win32::UI::WindowsAndMessaging::GetDlgCtrlID;
    let id = unsafe { GetDlgCtrlID(lv) };
    let columns: &[i32] = match id {
        IDC_APPS_PROFILE => &[2],
        IDC_APPS_SERVICE | IDC_APPS_UWP => &[0, 1],
        IDC_NETWORK => &[0, 1, 3, 4, 6, 7],
        IDC_LOG => {
            let count = unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0;
            return (0..count as i32)
                .map(|row| RowIdentity {
                    cells: Vec::new(),
                    occurrence: listview_item_param(lv, row).unwrap_or(row as isize) as usize,
                })
                .collect();
        }
        _ => &[0, 1, 2],
    };
    let count = unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0 as i32;
    let mut occurrences = std::collections::HashMap::new();
    (0..count)
        .map(|row| {
            let cells: Vec<_> = columns
                .iter()
                .map(|&col| listview_item_text(lv, row, col).unwrap_or_default())
                .collect();
            let occurrence = occurrences.entry(cells.clone()).or_insert(0);
            let key = RowIdentity {
                cells,
                occurrence: *occurrence,
            };
            *occurrence += 1;
            key
        })
        .collect()
}

struct SavedScroll {
    top: i32,
    count_per_page: i32,
    horizontal: i32,
    top_key: Option<RowIdentity>,
    selected: std::collections::HashSet<RowIdentity>,
    focused: Option<RowIdentity>,
    redraw_suspended: bool,
}

fn begin_listview_refill(lv: HWND) -> SavedScroll {
    use windows::Win32::UI::Controls::LVIS_FOCUSED;
    use windows::Win32::UI::WindowsAndMessaging::{
        GWL_STYLE, GetScrollPos, GetWindowLongW, SB_HORZ,
    };
    let top = unsafe { SendMessageW(lv, LVM_GETTOPINDEX, WPARAM(0), LPARAM(0)) }.0 as i32;
    let count_per_page =
        unsafe { SendMessageW(lv, LVM_GETCOUNTPERPAGE, WPARAM(0), LPARAM(0)) }.0 as i32;
    let horizontal = unsafe { GetScrollPos(lv, SB_HORZ) };
    let keys = row_identities(lv);
    let mut selected = std::collections::HashSet::new();
    let mut focused = None;
    for (row, key) in keys.iter().enumerate() {
        let flags = unsafe {
            SendMessageW(
                lv,
                LVM_GETITEMSTATE,
                WPARAM(row),
                LPARAM((LVIS_SELECTED.0 | LVIS_FOCUSED.0) as isize),
            )
        }
        .0 as u32;
        if flags & LVIS_SELECTED.0 != 0 {
            selected.insert(key.clone());
        }
        if flags & LVIS_FOCUSED.0 != 0 {
            focused = Some(key.clone());
        }
    }
    // WM_SETREDRAW(TRUE) adds WS_VISIBLE. Never send the pair to a hidden
    // tab: doing so exposed overlapping siblings and made painting unreliable.
    // Read the control's own style, since its parent may still be hidden.
    let redraw_suspended = unsafe { GetWindowLongW(lv, GWL_STYLE) } as u32 & WS_VISIBLE.0 != 0;
    unsafe {
        if redraw_suspended {
            SendMessageW(lv, WM_SETREDRAW, WPARAM(0), LPARAM(0));
        }
        SendMessageW(lv, LVM_DELETEALLITEMS, WPARAM(0), LPARAM(0));
    }
    SavedScroll {
        top,
        count_per_page,
        horizontal,
        top_key: keys.get(top.max(0) as usize).cloned(),
        selected,
        focused,
        redraw_suspended,
    }
}

fn end_listview_refill(lv: HWND, saved: SavedScroll, new_count: i32) {
    use windows::Win32::UI::Controls::{LVIS_FOCUSED, LVM_SCROLL};
    use windows::Win32::UI::WindowsAndMessaging::{GetScrollPos, SB_HORZ};
    let keys = row_identities(lv);
    for (row, key) in keys.iter().enumerate() {
        let mut flags = LIST_VIEW_ITEM_STATE_FLAGS(0);
        if saved.selected.contains(key) {
            flags.0 |= LVIS_SELECTED.0;
        }
        if saved.focused.as_ref() == Some(key) {
            flags.0 |= LVIS_FOCUSED.0;
        }
        if flags.0 != 0 {
            let item = LVITEMW {
                stateMask: LIST_VIEW_ITEM_STATE_FLAGS(LVIS_SELECTED.0 | LVIS_FOCUSED.0),
                state: flags,
                ..Default::default()
            };
            unsafe {
                SendMessageW(
                    lv,
                    LVM_SETITEMSTATE,
                    WPARAM(row),
                    LPARAM(&item as *const _ as isize),
                );
            }
        }
    }
    let top = saved
        .top_key
        .as_ref()
        .and_then(|key| keys.iter().position(|k| k == key))
        .map(|i| i as i32)
        .unwrap_or(saved.top)
        .clamp(0, (new_count - 1).max(0));
    // Enabling redraw recalculates the scroll ranges. Restore the viewport
    // afterwards, before queued paints run, or that recalculation resets it.
    if saved.redraw_suspended {
        unsafe {
            SendMessageW(lv, WM_SETREDRAW, WPARAM(1), LPARAM(0));
        }
    }
    if top > 0 && new_count > 0 {
        let bottom = (top + saved.count_per_page.max(1) - 1).min(new_count - 1);
        unsafe {
            SendMessageW(lv, LVM_ENSUREVISIBLE, WPARAM(bottom as usize), LPARAM(1));
            SendMessageW(lv, LVM_ENSUREVISIBLE, WPARAM(top as usize), LPARAM(1));
        }
    }
    unsafe {
        let dx = saved.horizontal - GetScrollPos(lv, SB_HORZ);
        if dx != 0 {
            SendMessageW(lv, LVM_SCROLL, WPARAM(dx as isize as usize), LPARAM(0));
        }
    }
    redraw_listview(lv);
}

/// Wipe the User rules ListView and re-fill from the current
/// profile's custom rules. The Apps / Services / UWP / Blocklist /
/// System rules / Connections / Log tabs follow their own
/// populators (Apps from `profile.apps`; the rest are M6+).
/// The two kinds of row the User Rules listview renders. Preset rows
/// come from the bundled `internal_profile.custom_rules` and are
/// toggle-only (not editable / deletable); user-added rows come from
/// `profile.custom_rules` and carry their source index. Which one a
/// row is gets stamped into `LVITEMW.lParam` by `populate_user_rules`,
/// so the double-click (edit) and Del (delete) handlers round-trip a
/// selected row back to the correct backing slot instead of trusting
/// the visual row index (which the preset rows above and the search
/// filter both shift). Security audit finding C. Mirrors upstream
/// simplewall reading the item's context code from lParam, never iItem
/// (simplewall-master/src/main.c:2836).
#[derive(Debug, PartialEq, Eq)]
enum UserRuleRow {
    /// A bundled preset row — toggle-only, no edit / delete.
    Preset,
    /// A user-added row at this index into `profile.custom_rules`.
    User(usize),
}

/// Presets carry the bitwise complement of their source index (-1, -2, ...).
/// Every negative value stays non-editable for the user-rule action handlers.
fn preset_rule_param(source: usize) -> isize {
    !(source as isize)
}

/// Decode the `lParam` stamped on a User Rules row into its kind. Pure
/// so a regression test can lock the preset/user split without a live
/// listview.
fn classify_user_rule_row(lparam: isize) -> UserRuleRow {
    if lparam < 0 {
        UserRuleRow::Preset
    } else {
        UserRuleRow::User(lparam as usize)
    }
}

fn host_row_path(state: &WndState, row: i32) -> Option<std::path::PathBuf> {
    let lv = state.listviews[0].get();
    if row < 0 || listview_item_group(lv, row)? != super::listview_groups::GROUP_APP_SERVICE_POLICY {
        return None;
    }
    let index = listview_item_param(lv, row)?;
    let profile = state.app.profile.borrow();
    let app = profile.apps.get(index as usize)?;
    (!app.is_enabled && super::apps_context_menu::is_system_host(app)).then(|| app.path.clone())
}

/// LVS_EX_CHECKBOXES initializes every inserted row as unchecked, even if
/// the caller supplied a state image. Apply checked state after insertion
/// using the actual native index. Never send -1 (all rows) on insert failure.
fn insert_checkbox_row(state: &WndState, lv: HWND, item: &LVITEMW, checked: bool) {
    let previous = state.applying_checkbox.replace(true);
    let row = unsafe {
        SendMessageW(
            lv,
            LVM_INSERTITEMW,
            WPARAM(0),
            LPARAM(item as *const _ as isize),
        )
    };
    if checked {
        set_checkbox_image(&state.applying_checkbox, lv, row.0 as i32, 2);
    }
    state.applying_checkbox.set(previous);
}

fn set_checkbox_image(applying: &Cell<bool>, lv: HWND, row: i32, index: u32) {
    if row < 0 { return; }
    let previous = applying.replace(true);
    let image = LVITEMW {
        stateMask: LVIS_STATEIMAGEMASK,
        state: LIST_VIEW_ITEM_STATE_FLAGS(index << 12),
        ..Default::default()
    };
    unsafe {
        SendMessageW(lv, LVM_SETITEMSTATE, WPARAM(row as usize), LPARAM(&image as *const _ as isize));
    }
    applying.set(previous);
}

fn populate_user_rules(state: &WndState) {
    use crate::profile::Action;

    // Index 5 in TAB_LISTVIEW_IDS is IDC_RULES_CUSTOM.
    let lv = state.listviews[5].get();
    if lv.0 == 0 {
        return;
    }

    let saved = begin_listview_refill(lv);

    let profile = state.app.profile.borrow();
    let filter = state.search_text.borrow().clone();
    let mut row = 0i32;

    // First pass: bundled preset user rules (the simplewall-style
    // protocol presets — DNS protocol, FTP, HTTP, ICMPv4/6,
    // IMAP/POP3/SMTP, QUIC, SSH, Telnet). Their bundled is_enabled
    // is the default; the user can flip each through the checkbox,
    // and the override persists in the same profile as user rules.
    // Preset source indices are independent of filtering and visual position.
    for (source, rule) in state.app.internal_profile.custom_rules.iter().enumerate() {
        if !search_match(&rule.name, &filter) {
            continue;
        }
        let idx = row as usize;
        row += 1;
        let mut name_buf = wide(&rule.name);
        let effective_enabled =
            crate::internal_rules_state::imported_enabled(&profile, &rule.name, rule.is_enabled);
        let item = LVITEMW {
            mask: LVIF_TEXT | LVIF_GROUPID | LVIF_PARAM,
            iItem: idx as i32,
            iSubItem: 0,
            pszText: PWSTR(name_buf.as_mut_ptr()),
            iGroupId: super::listview_groups::rule_group_id_with(rule, effective_enabled),
            lParam: LPARAM(preset_rule_param(source)),
            ..Default::default()
        };
        insert_checkbox_row(state, lv, &item, effective_enabled);
        write_rule_subitems(lv, idx as i32, rule);
    }

    // Second pass: the user's own profile.custom_rules — fully
    // editable (Properties, Remove, etc. via the context menu),
    // toggled via the existing profile.custom_rules[i].is_enabled.
    for (orig_idx, rule) in profile.custom_rules.iter().enumerate() {
        if !search_match(&rule.name, &filter) {
            continue;
        }
        let idx = row as usize;
        row += 1;
        let mut name_buf = wide(&rule.name);
        let item = LVITEMW {
            mask: LVIF_TEXT | LVIF_GROUPID | LVIF_PARAM,
            iItem: idx as i32,
            iSubItem: 0,
            pszText: PWSTR(name_buf.as_mut_ptr()),
            iGroupId: super::listview_groups::rule_group_id(rule),
            // Stamp the source index into profile.custom_rules (always
            // >= 0, so it classifies as User) so edit/delete act on the
            // clicked rule, not the visual row shifted by the preset
            // rows above and the search filter. Finding C.
            lParam: LPARAM(orig_idx as isize),
            ..Default::default()
        };
        insert_checkbox_row(state, lv, &item, rule.is_enabled);
        write_rule_subitems(lv, idx as i32, rule);
        // Action column is intentionally not surfaced — same shape
        // as upstream's 3-column User Rules layout. Reference the
        // values so the i18n keys stay rooted; a future tooltip /
        // detail pane can use them.
        let _ = match rule.action {
            Action::Permit => t!("action.permit"),
            Action::Block => t!("action.block"),
        };
    }

    drop(profile);
    refresh_rules_group_headers(lv);
    end_listview_refill(lv, saved, row);
    rows_populated(state, 5);
}

/// Write the protocol + direction subitem columns for a rule row.
/// Shared between the presets and user-added passes in
/// `populate_user_rules`, and between the System / Blocklist
/// populator path.
fn write_rule_subitems(lv: HWND, idx: i32, rule: &crate::profile::Rule) {
    use crate::profile::Direction;
    let protocol = match rule.protocol {
        Some(1) => t!("protocol.icmp").into_owned(),
        Some(6) => t!("protocol.tcp").into_owned(),
        Some(17) => t!("protocol.udp").into_owned(),
        Some(58) => t!("protocol.icmpv6").into_owned(),
        Some(other) => other.to_string(),
        None => t!("protocol.any").into_owned(),
    };
    let direction = match rule.direction {
        Direction::Outbound => t!("direction.outbound"),
        Direction::Inbound => t!("direction.inbound"),
        Direction::Any => t!("direction.both"),
        Direction::Other(_) => t!("direction.other"),
    };
    set_subitem(lv, idx, 1, &protocol);
    set_subitem(lv, idx, 2, &direction);
}

fn app_traffic_by_path(
    snapshot: &super::network_snapshot::NetworkSnapshot,
    proxies: Option<&crate::install::proxy::Endpoints>,
) -> std::collections::HashMap<String, AppTraffic> {
    use super::connections::{FlowDirection, Protocol};
    let mut rollup: std::collections::HashMap<String, AppTraffic> =
        std::collections::HashMap::new();

    if let Some(sample) = &snapshot.app_sample {
        for (&pid, &bytes) in &sample.bytes {
            if let Some(path) = snapshot.process_paths.get(&pid) {
                rollup.entry(path.clone()).or_default().rate.merge(bytes);
            }
        }
        for entry in rollup.values_mut() {
            entry.rate = entry.rate.per_second(sample.elapsed_ms);
        }
    }

    // A live but idle socket can supply an adapter name, never proof of bytes.
    // Keep loopback adapter names out of both mixed and local-only rows.
    for c in &snapshot.connections {
        let Some(path) = snapshot.process_paths.get(&c.pid) else {
            continue;
        };
        let entry = rollup.entry(path.clone()).or_default();
        let local = c.local.ip.to_canonical();
        let peer = c.remote.ip.to_canonical();
        if peer.is_loopback() {
            // Count only the client side. The proxy owns the external traffic.
            entry.has_local_proxy |= c.protocol == Protocol::Tcp && c.state == "ESTABLISHED"
                && c.direction == FlowDirection::Outbound && !snapshot.uncertain_paths.contains(path)
                && proxies.is_some_and(|set| set.contains(&std::net::SocketAddr::new(peer, c.remote.port)));
            continue;
        }
        if local.is_loopback() || snapshot.interfaces.contains_key(&peer) {
            continue;
        }
        let Some(name) = snapshot.interfaces.get(&local) else { continue };
        if !name.is_empty() && !entry.interfaces.contains(name) {
            entry.interfaces.push(name.clone());
        }
    }
    for (path, entry) in &mut rollup {
        if snapshot.app_sample.is_none() || snapshot.uncertain_paths.contains(path) {
            entry.rate.scope = Scope::Incomplete;
        }
        if entry.rate.scope == Scope::OnDevice && !entry.has_local_proxy {
            entry.interfaces.clear();
        }
    }
    rollup
}

fn refresh_app_traffic(state: &WndState) {
    let rollup = app_traffic_by_path(
        &state.network_snapshot.borrow(), state.local_proxies.borrow().as_ref(),
    );
    let mut current = state.app_traffic.borrow_mut();
    if *current != rollup {
        *current = rollup;
        state.app_traffic_dirty.set(true);
    }
}

/// Fill the Apps-tab Speed / Interface subitems (cols 3-5) for one row
/// from `state.app_traffic`. An app with no live connection renders
/// blank; a connected-but-idle app shows "0 B/s" plus its interface.
fn set_app_traffic_subitems(state: &WndState, lv: HWND, row: i32, path: &std::path::Path) {
    let key = path_match_key(path);
    let at = state.app_traffic.borrow();
    display_traffic(lv, row, at.get(&key));
}

fn display_traffic(lv: HWND, row: i32, sample: Option<&AppTraffic>) {
    if let Some(t) = sample {
        for (column, speed) in [(3, t.rate.download), (4, t.rate.upload)] {
            let text = t.measured(speed).map(super::connections::format_speed).unwrap_or_default();
            set_subitem(lv, row, column, &text);
        }
        set_subitem(lv, row, 5, &t.interface_label());
    } else {
        set_subitem(lv, row, 3, "");
        set_subitem(lv, row, 4, "");
        set_subitem(lv, row, 5, "");
    }
}

/// Live-refresh the Apps-tab Speed / Interface columns in place, without
/// a full repopulate (which would drop the user's selection/scroll and
/// re-enqueue signature verification every tick). The snapshot consumer
/// already aggregates traffic before notifying the active page.
fn refresh_apps_traffic_columns(state: &WndState) {
    let lv = state.listviews[0].get();
    if lv.0 == 0 {
        return;
    }
    if !state.app_traffic_dirty.replace(false) {
        return;
    }
    let count = unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0 as i32;
    // A changed rate rarely changes the sort order. Keep selection and scroll
    // intact when the same source rows are still in the same order.
    if matches!(state.apps_sort.get().column, 3..=5) {
        let reordered = {
            let profile = state.app.profile.borrow();
            let (rows, _) = families::layout(state, &profile, &state.search_text.borrow(),
                state.app.settings.borrow().show_filenames_only);
            rows.len() != count as usize || rows.iter().enumerate().any(|(index, row)| {
                listview_item_param(lv, index as i32).map(|p| p as usize) != Some(row.source)
            })
        };
        if reordered {
            populate_apps_tab(state);
            return;
        }
    }
    for row in 0..count {
        let Some(stamp) = listview_item_param(lv, row) else { continue };
        if stamp < 0 {
            let total = state.families.borrow().get(!stamp as usize).and_then(|g| g.traffic(state));
            display_traffic(lv, row, total.as_ref());
        } else {
            let profile = state.app.profile.borrow();
            if let Some(app) = profile.apps.get(stamp as usize) {
                set_app_traffic_subitems(state, lv, row, &app.path);
            }
        }
    }
    autosize_slot_if_visible(state, 0);
}

/// Values in this snapshot affect presentation only. Permissions and row
/// actions always refer back to the source index in the original profile.
#[derive(Clone)]
struct AppListRow<'a> {
    source: usize,
    app: &'a crate::profile::App,
    path: String,
    executable: String,
    metadata: super::app_metadata::LocalMetadata,
    group: i32,
    child: bool,
    total: Option<AppTraffic>,
}

impl AppListRow<'_> {
    fn label(&self, short: bool) -> &str {
        if short { self.metadata.display_name(&self.executable) } else { &self.path }
    }

    fn matches(&self, filter: &str) -> bool {
        filter.is_empty()
            || self.metadata.family.as_ref().is_some_and(|family| search_match(&family.name, filter))
            || [
                &self.metadata.name, &self.executable, &self.metadata.publisher, &self.path,
                &self.metadata.version, &self.metadata.kind,
            ].iter().any(|text| search_match(text, filter))
    }
}

fn app_list_rows<'a>(
    state: &WndState,
    profile: &'a crate::profile::Profile,
    filter: &str,
) -> Vec<AppListRow<'a>> {
    // Resolve collisions across the entire profile before filtering so typing
    // a search never changes which binary a familiar caption describes.
    let mut names = std::collections::HashMap::<String, Vec<usize>>::new();
    let mut rows: Vec<AppListRow<'a>> = Vec::new();
    for (source, app) in profile.apps.iter().enumerate() {
        if app.kind() != crate::profile::AppKind::File {
            continue;
        }
        let resolved = app.resolved_path();
        let mut metadata = app_metadata(state, &resolved).unwrap_or_default();
        if metadata.publisher.trim().is_empty() {
            metadata.publisher = t!("rc_prompt.unknown").to_string();
        }
        let row = AppListRow {
            source,
            app,
            path: app.path.to_string_lossy().into_owned(),
            executable: resolved.file_name().unwrap_or_else(|| resolved.as_os_str())
                .to_string_lossy().into_owned(),
            metadata,
            group: 0,
            child: false,
            total: None,
        };
        names.entry(row.label(true).to_lowercase()).or_default().push(rows.len());
        rows.push(row);
    }
    for group in names.values().filter(|group| group.len() > 1) {
        families::distinguish_names(&mut rows, group);
    }
    if !filter.is_empty() {
        rows.retain(|row| row.matches(filter) || {
            let resolved = row.app.resolved_path();
            resolved.as_os_str() != row.app.path.as_os_str()
                && search_match(&resolved.to_string_lossy(), filter)
        });
    }
    rows
}

fn sort_app_rows(state: &WndState, rows: &mut [AppListRow<'_>], filenames_only: bool) {
    let sort = state.apps_sort.get();
    // A cached key avoids repeating normalization and traffic lookups
    // on every comparison while live speed sorting is active.
    fn order<K: Ord>(
        rows: &mut [AppListRow<'_>], ascending: bool, key: impl Fn(&AppListRow<'_>) -> K,
    ) {
        if ascending {
            rows.sort_by_cached_key(key);
        } else {
            rows.sort_by_cached_key(|row| std::cmp::Reverse(key(row)));
        }
    }
    let asc = sort.ascending;
    match sort.column {
        0 => order(rows, asc, |r| r.label(filenames_only).to_lowercase()),
        2 => order(rows, asc, |r| r.path.to_lowercase()),
        3..=5 => {
            let traffic = state.app_traffic.borrow();
            order(rows, asc, |r| {
                let sample = if (r.source as isize) < 0 {
                    r.total.as_ref()
                } else {
                    traffic.get(&path_match_key(&r.app.path))
                };
                match (sort.column, sample) {
                    (3, Some(t)) => (t.measured(t.rate.download), String::new()),
                    (4, Some(t)) => (t.measured(t.rate.upload), String::new()),
                    (5, Some(t)) => (None, t.interface_label().to_lowercase()),
                    _ => (None, String::new()),
                }
            });
        }
        6 => order(rows, asc, |r| r.metadata.publisher.to_lowercase()),
        7 => order(rows, asc, |r| {
            let value = &r.metadata.version;
            let parts = value.split('.').map(str::parse::<u32>).collect::<Result<Vec<_>, _>>();
            (parts.ok(), value.to_lowercase())
        }),
        8 => order(rows, asc, |r| r.metadata.kind.to_lowercase()),
        _ => rows.sort_by(|a, b| {
            let cmp = a.app.timestamp.cmp(&b.app.timestamp);
            if asc { cmp } else { cmp.reverse() }
        }),
    }
}

fn populate_apps_tab(state: &WndState) {
    // Index 0 in TAB_LISTVIEW_IDS is IDC_APPS_PROFILE.
    let lv = state.listviews[0].get();
    if lv.0 == 0 {
        return;
    }

    // Enqueue every File-kind app path for background
    // WinVerifyTrust verification. The worker dedups against
    // the shared cache, so re-enqueueing is cheap. Paths land
    // green-if-signed on the next repaint after the worker
    // posts WM_USER_SIGNED_REFRESH.
    if let Some(tx) = state.signed_tx.borrow().as_ref() {
        let profile = state.app.profile.borrow();
        for app in profile.apps.iter() {
            if app.kind() == crate::profile::AppKind::File {
                let _ = tx.send(app.path.clone());
            }
        }
    }

    let saved = begin_listview_refill(lv);

    let profile = state.app.profile.borrow();
    let filenames_only = state.app.settings.borrow().show_filenames_only;
    let filter = state.search_text.borrow().clone();

    let (rows, families) = families::layout(state, &profile, &filter, filenames_only);
    let row_count = rows.len() as i32;
    for (idx, row) in rows.into_iter().enumerate() {
        let app = row.app;
        let family = families.get(!row.source);
        let expanded = family.is_some_and(|g| state.expanded_families.borrow().contains(&g.root));
        let mut name_buf = wide(&families::caption(&row, filenames_only, family, expanded));

        // Per-row iImage index into the system small-icon
        // imagelist that configure_listview attached. `-1` =
        // shell couldn't resolve the path; we drop LVIF_IMAGE
        // from the mask in that case so comctl32 doesn't fire
        // LVN_GETDISPINFO callbacks asking us to fill it in.
        let icon_idx = state.app_icon_cache.index_for(&app.path, super::app_icons::program_icon);
        let mut item_mask = LVIF_TEXT | LVIF_GROUPID | LVIF_PARAM;
        if icon_idx >= 0 {
            item_mask |= LVIF_IMAGE;
        }
        // Child stamps resolve to real profile slots. Parents use the separate
        // negative stamp space, so per-file commands cannot target a directory.
        item_mask |= windows::Win32::UI::Controls::LVIF_INDENT;
        let item = LVITEMW {
            mask: item_mask,
            iItem: idx as i32,
            iSubItem: 0,
            pszText: PWSTR(name_buf.as_mut_ptr()),
            iGroupId: row.group,
            iIndent: i32::from(row.child),
            iImage: icon_idx.max(0),
            lParam: LPARAM(row.source as isize),
            ..Default::default()
        };
        let checked = family.map_or_else(|| startup::checked(state, app), |g| g.allowed == g.paths.len());
        insert_checkbox_row(state, lv, &item, checked);

        let added = if app.timestamp > 0 {
            format_timestamp_local(app.timestamp)
        } else {
            String::new()
        };
        set_new_subitem(lv, idx as i32, 1, &added);
        set_new_subitem(lv, idx as i32, 2, &row.path);
        for (column, value) in [
            (6, &row.metadata.publisher),
            (7, &row.metadata.version),
            (8, &row.metadata.kind),
        ] {
            set_new_subitem(lv, idx as i32, column, value);
        }
        if family.is_some() {
            display_traffic(lv, idx as i32, row.total.as_ref());
        } else {
            set_app_traffic_subitems(state, lv, idx as i32, &app.path);
        }
    }
    *state.families.borrow_mut() = families;
    drop(profile);
    state.apps_top_level.set(refresh_apps_group_headers(lv, state.filters_active()));
    end_listview_refill(lv, saved, row_count);
    state.app_traffic_dirty.set(false);
    rows_populated(state, 0);
    inventory::schedule(state);
}

/// Populate the Apps → Services tab from the cached SCM enumeration
/// (`state.services`). Walks every Win32 service the SCM knows
/// about, regardless of running state — the user may want to author
/// a rule for a service that's currently stopped. Display name
/// and the binary path are the two visible columns.
fn populate_services_tab(state: &WndState) {
    let lv = state.listviews[1].get();
    if lv.0 == 0 {
        return;
    }
    let saved = begin_listview_refill(lv);

    let services = state.services.borrow();
    let profile = state.app.profile.borrow();
    let apps = app_identifiers(&profile);
    let filter = state.search_text.borrow().clone();
    let host = host_path_filter(state, 1);
    let mut row = 0i32;
    for (orig_idx, svc) in services.iter().enumerate() {
        // Match the search filter against display name first, then
        // service name as a fallback — users may know either.
        let name_for_display = if svc.display_name.is_empty() {
            svc.service_name.as_str()
        } else {
            svc.display_name.as_str()
        };
        if let Some(key) = &host {
            if path_match_key(&svc.image_path) != *key {
                continue;
            }
        } else if !search_match(name_for_display, &filter) && !search_match(&svc.service_name, &filter) {
            continue;
        }
        let i = row;
        row += 1;
        let mut name_buf = wide(name_for_display);

        // The action target is a service short name. Several services may
        // share the same host executable and have different decisions.
        let matched = apps.get(std::path::Path::new(&svc.service_name)).copied();
        let group_id = matched
            .map(super::listview_groups::app_group_id)
            .unwrap_or(super::listview_groups::GROUP_APP_BLOCKED);

        let icon_idx = if service_uses_host(&svc.image_path) {
            super::app_icons::service_icon()
        } else {
            state.app_icon_cache.index_for(&svc.image_path, super::app_icons::service_icon)
        };
        let mut item_mask = LVIF_TEXT | LVIF_GROUPID | LVIF_PARAM;
        if icon_idx >= 0 {
            item_mask |= LVIF_IMAGE;
        }
        let item = LVITEMW {
            mask: item_mask,
            iItem: i,
            iSubItem: 0,
            pszText: PWSTR(name_buf.as_mut_ptr()),
            iGroupId: group_id,
            iImage: icon_idx.max(0),
            // Original index in `state.services` — see the
            // populate_apps_tab comment for why the listview row
            // can't be used as a direct index when the search
            // filter skips entries.
            lParam: LPARAM(orig_idx as isize),
            ..Default::default()
        };
        insert_checkbox_row(state, lv, &item, matched.is_some_and(|app| app.is_enabled));
        // Path column shows the resolved binary path (svchost.exe
        // host or the standalone exe), or empty when QueryServiceConfig
        // couldn't resolve one (e.g. driver-only services).
        let path_str = svc.image_path.display().to_string();
        if !path_str.is_empty() {
            set_subitem(lv, i, 1, &path_str);
        }
    }
    drop(profile);
    drop(services);
    refresh_apps_group_headers(lv, state.filters_active());
    end_listview_refill(lv, saved, row);
    rows_populated(state, 1);
    inventory::schedule(state);
}

/// Populate the Apps → UWP tab from the cached registry walk
/// (`state.uwp_packages`). One row per installed packaged app.
fn populate_uwp_tab(state: &WndState) {
    let lv = state.listviews[2].get();
    if lv.0 == 0 {
        return;
    }
    let saved = begin_listview_refill(lv);

    let packages = state.uwp_packages.borrow();
    let profile = state.app.profile.borrow();
    let apps = app_identifiers(&profile);
    let filter = state.search_text.borrow().clone();
    let mut row = 0i32;
    for (orig_idx, pkg) in packages.iter().enumerate() {
        // Search matches display name OR package full name (the
        // latter is what advanced users key off of).
        if !search_match(&pkg.display_name, &filter)
            && !search_match(&pkg.package_full_name, &filter)
        {
            continue;
        }
        let i = row;
        row += 1;
        let mut name_buf = wide(&pkg.display_name);
        // Match the SID used by the checkbox and context menu, independent
        // of the package version and install directory.
        let matched = pkg
            .package_sid
            .as_deref()
            .filter(|sid| !sid.is_empty())
            .and_then(|sid| apps.get(std::path::Path::new(sid)).copied());
        let icon_idx = state.package_icons.borrow().get(&pkg.package_full_name)
            .copied().unwrap_or_else(super::app_icons::store_icon);
        let mut item_mask = LVIF_TEXT | LVIF_GROUPID | LVIF_PARAM;
        if icon_idx >= 0 {
            item_mask |= LVIF_IMAGE;
        }
        let item = LVITEMW {
            mask: item_mask,
            iItem: i,
            iSubItem: 0,
            pszText: PWSTR(name_buf.as_mut_ptr()),
            iGroupId: matched
                .map(super::listview_groups::app_group_id)
                .unwrap_or(super::listview_groups::GROUP_APP_BLOCKED),
            iImage: icon_idx.max(0),
            // Original index in `state.uwp_packages` — same
            // rationale as the apps / services populators.
            lParam: LPARAM(orig_idx as isize),
            ..Default::default()
        };
        insert_checkbox_row(state, lv, &item, matched.is_some_and(|app| app.is_enabled));
        // Path column for UWP shows the package install location
        // (`C:\Program Files\WindowsApps\<package>...`).
        let path_str = pkg.install_path.display().to_string();
        if !path_str.is_empty() {
            set_subitem(lv, i, 1, &path_str);
        }
    }
    drop(profile);
    drop(packages);
    refresh_apps_group_headers(lv, state.filters_active());
    end_listview_refill(lv, saved, row);
    rows_populated(state, 2);
}

/// Patch just the image field. Search and sorting can change row numbers
/// while icons are being looked up, so follow each row's source index.
fn apply_package_icons(state: &WndState, icons: std::collections::HashMap<String, i32>) {
    let packages = state.uwp_packages.borrow();
    update_row_icons(state.listviews[2].get(), |source| {
        icons.get(&packages.get(source)?.package_full_name).copied()
            .filter(|&index| index != super::app_icons::store_icon())
    });
    state.package_icons.borrow_mut().extend(icons);
}

fn service_uses_host(path: &std::path::Path) -> bool {
    path.file_name().is_some_and(|name| name.eq_ignore_ascii_case("svchost.exe"))
}

fn connection_path<'a>(
    paths: &'a std::collections::HashMap<u32, String>,
    conn: &super::connections::Connection,
) -> Option<&'a std::path::Path> {
    let path = std::path::Path::new(paths.get(&conn.pid)?);
    path.file_name()?.to_str()?.eq_ignore_ascii_case(&conn.process).then_some(path)
}

fn apply_file_icons(state: &WndState, icons: std::collections::HashMap<std::path::PathBuf, i32>) {
    let profile = state.app.profile.borrow();
    let services = state.services.borrow();
    let snapshot = state.network_snapshot.borrow();
    let connections = state.connections.borrow();
    update_row_icons(state.listviews[0].get(), |source| {
        icons.get(&profile.apps.get(source)?.path).copied()
    });
    update_row_icons(state.listviews[1].get(), |source| {
        let path = &services.get(source)?.image_path;
        icons.get(path).copied().filter(|_| !service_uses_host(path))
    });
    update_row_icons(state.listviews[6].get(), |source| {
        let path = connection_path(&snapshot.process_paths, connections.get(source)?)?;
        icons.get(path).copied()
    });
    state.app_icon_cache.complete(icons);
}

fn update_row_icons(lv: HWND, index_for: impl Fn(usize) -> Option<i32>) {
    use windows::Win32::UI::Controls::LVM_SETITEMW;
    if lv.0 == 0 {
        return;
    }
    let count = unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0 as i32;
    for row in 0..count {
        let Some(index) = listview_item_param(lv, row).and_then(|i| index_for(i as usize)) else {
            continue;
        };
        if index <= 0 {
            continue;
        }
        let item = LVITEMW {
            mask: LVIF_IMAGE,
            iItem: row,
            iImage: index,
            ..Default::default()
        };
        unsafe { SendMessageW(lv, LVM_SETITEMW, WPARAM(0), LPARAM(&item as *const _ as isize)) };
    }
}

/// Keep the first profile entry for each identifier, as the action handlers do.
/// Borrow keys directly so a service/package refresh needs one profile pass.
fn app_identifiers(
    profile: &crate::profile::Profile,
) -> std::collections::HashMap<&std::path::Path, &crate::profile::App> {
    let mut apps = std::collections::HashMap::new();
    for app in &profile.apps {
        apps.entry(app.path.as_path()).or_insert(app);
    }
    apps
}

/// Re-walk SCM and the UWP repository, replacing the cached
/// enumerations on `WndState`. Called once from `WM_CREATE` after
/// the listviews exist, and again on explicit profile reload.
/// F5 enumerates only the selected page in the inventory worker.
fn refresh_system_app_caches(state: &WndState) {
    *state.services.borrow_mut() = super::services_enum::enumerate();
    *state.uwp_packages.borrow_mut() = super::uwp_enum::enumerate();
}

/// Convert a Unix timestamp (seconds since 1970-01-01 UTC) into a
/// local-time string formatted as "yyyy-MM-dd HH:mm:ss". Returns
/// an empty string if any of the three Win32 conversions fail —
/// callers treat empty as "no timestamp" for display purposes, so
/// silent failure is acceptable here.
fn format_timestamp_local(unix_ts: i64) -> String {
    // FILETIME counts 100-nanosecond intervals since 1601-01-01 UTC.
    // Unix epoch is 1970-01-01 UTC = 11_644_473_600 seconds later =
    // 116_444_736_000_000_000 hundred-nanosecond ticks.
    if unix_ts < 0 {
        return String::new();
    }
    let ticks = (unix_ts as u64).saturating_mul(10_000_000) + 116_444_736_000_000_000u64;
    let ft = FILETIME {
        dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    if unsafe { FileTimeToSystemTime(&ft, &mut utc) }.is_err() {
        return String::new();
    }
    let mut local = SYSTEMTIME::default();
    if unsafe { SystemTimeToTzSpecificLocalTime(None, &utc, &mut local) }.is_err() {
        return String::new();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond,
    )
}

/// Populate the Connections tab (`IDC_NETWORK`) from the latest
/// complete background snapshot. Each row covers the 13 columns set up
/// in `configure_listview` for IDC_NETWORK:
///   Name | Address(Source) | Host(Source) | Port(Source) |
///   Address(Destination) | Host(Destination) | Port(Destination) |
///   Protocol | Direction | State | ↓ Speed | ↑ Speed | Total
/// Cached DNS results and the latest ESTATS/ETW sample fill dynamic
/// columns. Repainting never walks IP Helper tables.
fn populate_connections_tab(state: &WndState) {
    let lv = state.listviews[6].get();
    if lv.0 == 0 {
        return;
    }
    let resolve = state.app.settings.borrow().use_network_resolution;
    let refresh_hosts = (state.connection_hosts_dirty.replace(false) && resolve)
        || state.connection_resolution.get() != resolve;
    let stale = state.rows_dirty[6].get();
    if !state.connections_dirty.replace(false) && !stale && !refresh_hosts {
        return;
    }

    let mut conns = state.network_snapshot.borrow().connections.clone();
    sort_connections(&mut conns, state.network_sort.get());
    let filter = state.search_text.borrow().clone();
    let host = host_path_filter(state, 6);
    let previous = state.connections.borrow();
    // The sorted source vector determines both visible order and lParams.
    // Compare typed fields before formatting anything or reading the HWND.
    let same_rows = !stale
        && previous.len() == conns.len()
        && previous.iter().zip(&conns).all(|(a, b)| {
            a.process == b.process
                && a.pid == b.pid
                && a.local.ip == b.local.ip
                && a.local.port == b.local.port
                && a.remote.ip == b.remote.ip
                && a.remote.port == b.remote.port
                && a.protocol == b.protocol
        });
    let saved = (!same_rows).then(|| begin_listview_refill(lv));
    let mut changed = !same_rows;
    let mut repaint = None;
    let mut row = 0i32;
    for (src_idx, c) in conns.iter().enumerate() {
        if let Some(key) = &host {
            let snapshot = state.network_snapshot.borrow();
            let Some(path) = connection_path(&snapshot.process_paths, c) else { continue };
            if path_match_key(path) != *key {
                continue;
            }
        } else if !search_match(&c.process, &filter) {
            continue;
        }
        if !same_rows {
            let mut name = wide(&c.process);
            let index = connection_path(&state.network_snapshot.borrow().process_paths, c)
                .map(|path| state.app_icon_cache.index_for(path, super::app_icons::program_icon))
                .unwrap_or_else(super::app_icons::program_icon);
            let item = LVITEMW {
                mask: LVIF_TEXT | LVIF_PARAM | LVIF_IMAGE,
                iImage: index.max(0),
                iItem: row,
                pszText: PWSTR(name.as_mut_ptr()),
                lParam: LPARAM(src_idx as isize),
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
            set_new_subitem(lv, row, 1, &c.local.ip.to_string());
            set_new_subitem(lv, row, 3, &c.local.port.to_string());
            if !c.remote.ip.is_unspecified() {
                set_new_subitem(lv, row, 4, &c.remote.ip.to_string());
            }
            if c.remote.port != 0 {
                set_new_subitem(lv, row, 6, &c.remote.port.to_string());
            }
            set_new_subitem(lv, row, 7, c.protocol.label());
        }
        if refresh_hosts || !same_rows {
            for (col, ip) in [(2, c.local.ip), (5, c.remote.ip)] {
                let host = lookup_or_enqueue(state, ip, resolve);
                if same_rows {
                    changed |= update_subitem(lv, row, col, &host);
                } else {
                    set_new_subitem(lv, row, col, &host);
                }
            }
        }
        let old = same_rows.then(|| &previous[src_idx]);
        if old.map(|p| p.direction) != Some(c.direction) {
            use super::connections::FlowDirection;
            let text = match c.direction {
                FlowDirection::Unknown => std::borrow::Cow::Borrowed("—"),
                FlowDirection::Outbound => t!("direction.outbound"),
                FlowDirection::Inbound => t!("direction.inbound"),
                FlowDirection::Sent => t!("column.sent"),
                FlowDirection::Received => t!("column.received"),
                FlowDirection::Both => t!("column.both"),
            };
            write_subitem(lv, row, 8, &text);
            changed = true;
        }
        if old.map(|p| p.state) != Some(c.state) {
            if c.state == "RECENT" {
                write_subitem(lv, row, 9, &t!("column.recent"));
            } else {
                write_subitem(lv, row, 9, c.state);
            }
            // A status cell update alone may leave other cells tinted.
            if same_rows {
                repaint.get_or_insert((row, row)).1 = row;
            }
            changed = true;
        }
        let rates = |conn: &super::connections::Connection| {
            conn.has_stats.then_some((conn.download_speed, conn.upload_speed, conn.total_bytes))
        };
        if old.and_then(rates) != rates(c) {
            let values = if c.has_stats {
                [
                    super::connections::format_speed(c.download_speed),
                    super::connections::format_speed(c.upload_speed),
                    super::connections::format_bytesize(c.total_bytes),
                ]
            } else {
                Default::default()
            };
            for (index, text) in values.iter().enumerate() {
                if same_rows {
                    changed |= update_subitem(lv, row, 10 + index as i32, text);
                } else {
                    set_new_subitem(lv, row, 10 + index as i32, text);
                }
            }
        }
        row += 1;
    }
    drop(previous);
    // Publish the same snapshot used for the lParam stamps before restoring
    // redraw. Synchronous notifications must not paint against the old order.
    *state.connections.borrow_mut() = conns;
    if let Some(saved) = saved {
        end_listview_refill(lv, saved, row);
    } else if let Some((first, last)) = repaint {
        use windows::Win32::UI::Controls::LVM_REDRAWITEMS;
        unsafe {
            SendMessageW(lv, LVM_REDRAWITEMS, WPARAM(first as usize), LPARAM(last as isize));
        }
    }
    state.connection_resolution.set(resolve);
    if !same_rows {
        inventory::schedule(state);
    }
    if changed {
        rows_populated(state, 6);
    }
}

/// Hostname-or-empty for one IP. When `resolve` is false we don't
/// even consult the cache (so the Host columns stay blank just
/// like they did pre-Phase-G). On hit, returns the cached
/// hostname or empty for "queried, no PTR record". On miss,
/// enqueues the IP for the worker and returns empty so the row
/// renders immediately; a WM_USER_DNS_REFRESH will repopulate
/// once resolution lands.
///
/// Skips loopback / unspecified / multicast IPs — looking those
/// up just wastes worker cycles since they have no meaningful
/// PTR record to surface.
fn lookup_or_enqueue(state: &WndState, ip: std::net::IpAddr, resolve: bool) -> String {
    if !resolve {
        return String::new();
    }
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return String::new();
    }
    state
        .dns_cache
        .lock()
        .map(|mut cache| cache.lookup_or_enqueue(ip, state.dns_tx.borrow().as_ref()))
        .unwrap_or_default()
}

fn append_ui_event(
    head: &Cell<usize>,
    log: &mut std::collections::VecDeque<crate::wfp::events::NetEvent>,
    event: crate::wfp::events::NetEvent,
) {
    if log.len() >= EVENT_LOG_CAP {
        log.pop_front();
        head.set(head.get().wrapping_add(1));
    }
    log.push_back(event);
}

fn log_event_index(state: &WndState, lv: HWND, row: i32) -> Option<usize> {
    listview_item_param(lv, row).map(|id| (id as usize).wrapping_sub(state.log_head.get()))
}

/// Remove only the expired prefix. The visible '#' always denotes the
/// current ring position, including gaps from filtering and Other events.
fn update_retained_log_rows(
    state: &WndState,
    lv: HWND,
    retained: usize,
    renumber: bool,
    refresh_hosts: bool,
    resolve: bool,
) -> Option<i32> {
    use crate::wfp::events::NetEvent;
    use windows::Win32::UI::Controls::{LVM_DELETEITEM, LVM_SCROLL};
    use windows::Win32::UI::WindowsAndMessaging::{GetScrollPos, SB_HORZ};

    let mut count = unsafe { SendMessageW(lv, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0 as i32;
    if !renumber && !refresh_hosts {
        return Some(count);
    }
    let log = state.event_log.borrow();
    let old_top = unsafe { SendMessageW(lv, LVM_GETTOPINDEX, WPARAM(0), LPARAM(0)) }.0;
    let horizontal = unsafe { GetScrollPos(lv, SB_HORZ) };
    let mut removed = 0;
    while count > 0 && log_event_index(state, lv, 0)? >= retained {
        if unsafe { SendMessageW(lv, LVM_DELETEITEM, WPARAM(0), LPARAM(0)) }.0 == 0 {
            return None;
        }
        removed += 1;
        count -= 1;
    }
    // Native deletion can leave the viewport at the old numeric index.
    // Keep the same event at the top when the user is reading history.
    if removed > 0 && count > 0 {
        let top = (old_top - removed as isize).clamp(0, count as isize - 1);
        unsafe {
            let current = SendMessageW(lv, LVM_GETTOPINDEX, WPARAM(0), LPARAM(0)).0;
            if current < top {
                let page = SendMessageW(lv, LVM_GETCOUNTPERPAGE, WPARAM(0), LPARAM(0)).0;
                let bottom = (top + page.max(1) - 1).min(count as isize - 1);
                SendMessageW(lv, LVM_ENSUREVISIBLE, WPARAM(bottom as usize), LPARAM(0));
            }
            if current != top {
                SendMessageW(lv, LVM_ENSUREVISIBLE, WPARAM(top as usize), LPARAM(0));
            }
            let dx = horizontal - GetScrollPos(lv, SB_HORZ);
            if dx != 0 {
                SendMessageW(lv, LVM_SCROLL, WPARAM(dx as isize as usize), LPARAM(0));
            }
        }
    }
    for row in 0..count {
        let index = log_event_index(state, lv, row)?;
        if index >= retained {
            return None;
        }
        if renumber {
            write_subitem(lv, row, 0, &(index + 1).to_string());
        }
        if refresh_hosts {
            let (NetEvent::Drop(details) | NetEvent::Allow(details)) = log.get(index)? else {
                return None;
            };
            for (col, addr) in [(4, details.local_addr), (7, details.remote_addr)] {
                let host = addr
                    .map(|ip| lookup_or_enqueue(state, ip, resolve))
                    .unwrap_or_default();
                set_subitem(lv, row, col, &host);
            }
        }
    }
    state
        .log_widths
        .borrow_mut()
        .retain_rows(removed, renumber, refresh_hosts);
    Some(count)
}

/// Explicitly separate UI logging from writing the independent file log.
fn empty_log_message(state: &WndState) -> &'static str {
    if !state.search_text.borrow().is_empty() && !state.event_log.borrow().is_empty() {
        "status.log_no_matches"
    } else if !state.app.settings.borrow().enable_ui_log {
        "status.log_disabled"
    } else if state.event_rx.borrow().is_none() {
        "status.log_unavailable"
    } else {
        "status.log_waiting"
    }
}

/// Populate the firewall events tab (`IDC_LOG`, slot 7) from the
/// in-memory event ring. Called when the user switches to the tab
/// and on every drain-timer tick that accepted new arrivals while
/// the tab was visible. Search text filters by app basename.
///
/// Columns set up in `configure_listview` for IDC_LOG:
///   # | Name | Date | Address(Source) | Host(Source) | Port(Source) |
///   Address(Destination) | Host(Destination) | Port(Destination) |
///   Protocol | Direction | Filter
fn populate_log_tab(state: &WndState) {
    // Slot 7 in TAB_LISTVIEW_IDS is IDC_LOG.
    let lv = state.listviews[7].get();
    if lv.0 == 0 {
        return;
    }
    let log = state.event_log.borrow();
    let head = state.log_head.get();
    let end = head.wrapping_add(log.len());
    let (old_head, old_end) = state.rendered_log.get();
    let resolve = state.app.settings.borrow().use_network_resolution;
    let refresh_hosts = (state.log_hosts_dirty.replace(false) && resolve)
        || state.log_resolution.get() != resolve;
    let stale = state.rows_dirty[7].get();
    if !stale && (old_head, old_end) == (head, end) && !refresh_hosts {
        return;
    }

    let retained = old_end.wrapping_sub(head);
    let remaining = if !stale && retained > 0 && retained <= log.len() {
        update_retained_log_rows(state, lv, retained, head != old_head, refresh_hosts, resolve)
    } else {
        None
    };
    // A changed search or a fully replaced ring needs a fresh list. For
    // an overlapping range, preserve the retained native items in place.
    let saved = remaining.is_none().then(|| {
        state.log_widths.borrow_mut().clear();
        begin_listview_refill(lv)
    });
    let mut row = remaining.unwrap_or(0);
    let start = if remaining.is_some() { retained } else { 0 };
    let filter = state.search_text.borrow().clone();
    for (event_idx, event) in log.iter().enumerate().skip(start) {
        let details = match event {
            crate::wfp::events::NetEvent::Drop(d) | crate::wfp::events::NetEvent::Allow(d) => d,
            // Other event types (IKE / IPsec / capability) don't
            // carry the per-packet info the Log tab columns expect
            // — skip rather than render rows full of blanks.
            crate::wfp::events::NetEvent::Other(_) => continue,
        };
        let app_path = details.app_path.as_deref().unwrap_or("");
        let app_name = log_basename(app_path);
        if !search_match(app_name, &filter) {
            continue;
        }
        let i = row;
        row += 1;
        let mut idx_buf = wide(&format!("{}", event_idx + 1));
        // Unlike the displayed ring position, the sequence stays stable.
        let item = LVITEMW {
            mask: LVIF_TEXT | LVIF_PARAM,
            iItem: i,
            iSubItem: 0,
            pszText: PWSTR(idx_buf.as_mut_ptr()),
            lParam: LPARAM(head.wrapping_add(event_idx) as isize),
            ..Default::default()
        };
        let _ = unsafe {
            SendMessageW(
                lv,
                LVM_INSERTITEMW,
                WPARAM(0),
                LPARAM(&item as *const _ as isize),
            )
        };
        set_new_subitem(lv, i, 1, app_name);
        set_new_subitem(lv, i, 2, &format_event_time(details.timestamp));
        set_new_subitem(
            lv,
            i,
            3,
            &details
                .local_addr
                .map(|a| a.to_string())
                .unwrap_or_default(),
        );
        // Host source: DNS cache hit → render hostname; miss
        // enqueues an async lookup and a later WM_USER_DNS_REFRESH
        // re-runs this populator.
        let local_host = details
            .local_addr
            .map(|a| lookup_or_enqueue(state, a, resolve))
            .unwrap_or_default();
        set_new_subitem(lv, i, 4, &local_host);
        set_new_subitem(
            lv,
            i,
            5,
            &details
                .local_port
                .map(|p| p.to_string())
                .unwrap_or_default(),
        );
        set_new_subitem(
            lv,
            i,
            6,
            &details
                .remote_addr
                .map(|a| a.to_string())
                .unwrap_or_default(),
        );
        let remote_host = details
            .remote_addr
            .map(|a| lookup_or_enqueue(state, a, resolve))
            .unwrap_or_default();
        set_new_subitem(lv, i, 7, &remote_host);
        set_new_subitem(
            lv,
            i,
            8,
            &details
                .remote_port
                .map(|p| p.to_string())
                .unwrap_or_default(),
        );
        set_new_subitem(lv, i, 9, &log_protocol_label(details.protocol));
        set_new_subitem(lv, i, 10, &log_direction_label(details.direction));
        set_new_subitem(
            lv,
            i,
            11,
            &details.filter_id.map(|f| f.to_string()).unwrap_or_default(),
        );
    }
    drop(log);
    if let Some(saved) = saved {
        end_listview_refill(lv, saved, row);
    }
    state.rendered_log.set((head, end));
    state.log_resolution.set(resolve);
    rows_populated(state, 7);
}

/// Last component of an NT-form path
/// (`\device\harddiskvolume3\…\chrome.exe` → `chrome.exe`). Returns
/// the full input if there's no `\`.
fn log_basename(path: &str) -> &str {
    path.rsplit_once('\\').map(|(_, tail)| tail).unwrap_or(path)
}

/// IP-protocol number → display label. Numbers we don't recognise
/// render as their decimal form (`"47"` for GRE etc.).
fn log_protocol_label(p: Option<u8>) -> String {
    match p {
        Some(1) => t!("protocol.icmpv4").into_owned(),
        Some(6) => t!("protocol.tcp").into_owned(),
        Some(17) => t!("protocol.udp").into_owned(),
        Some(58) => t!("protocol.icmpv6").into_owned(),
        Some(n) => n.to_string(),
        None => String::new(),
    }
}

fn log_direction_label(d: Option<crate::wfp::events::NetDirection>) -> String {
    match d {
        Some(crate::wfp::events::NetDirection::Inbound) => t!("direction.inbound").into_owned(),
        Some(crate::wfp::events::NetDirection::Outbound) => t!("direction.outbound").into_owned(),
        None => String::new(),
    }
}

/// SystemTime → "HH:MM:SS" in the user's local timezone. Round-trip
/// via FILETIME → SYSTEMTIME (UTC) → SystemTimeToTzSpecificLocalTime
/// is the standard Win32 idiom; falling back to UTC if the local
/// conversion fails (which it shouldn't for any sane time).
fn format_event_time(t: std::time::SystemTime) -> String {
    use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

    let dur = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    // FILETIME = 100-ns intervals since 1601-01-01. Add the
    // 1601→1970 offset (11_644_473_600 s) to get from a UNIX-epoch
    // duration to a FILETIME value.
    let intervals: u64 =
        (dur.as_secs() + 11_644_473_600) * 10_000_000 + (dur.subsec_nanos() as u64) / 100;
    let ft = FILETIME {
        dwLowDateTime: (intervals & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (intervals >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    if unsafe { FileTimeToSystemTime(&ft, &mut utc) }.is_err() {
        return String::new();
    }
    let mut local = SYSTEMTIME::default();
    if unsafe { SystemTimeToTzSpecificLocalTime(None, &utc, &mut local) }.is_err() {
        return format!("{:02}:{:02}:{:02}", utc.wHour, utc.wMinute, utc.wSecond);
    }
    format!(
        "{:02}:{:02}:{:02}",
        local.wHour, local.wMinute, local.wSecond
    )
}

fn host_path_filter(state: &WndState, slot: usize) -> Option<String> {
    state.host_view.borrow().as_ref().filter(|v| v.slot == slot).map(|v| v.path_key.clone())
}

// Navigation hints must never replace a protection or event-source warning.
fn can_show_host_hint(state: &WndState) -> bool {
    state.protection.get().is_some() && !state.policy_pending.get()
        && state.event_subscription.borrow().is_some()
}

fn search_edit_text(edit: HWND) -> String {
    use windows::Win32::UI::WindowsAndMessaging::{GetWindowTextLengthW, GetWindowTextW};
    let mut buf = vec![0u16; unsafe { GetWindowTextLengthW(edit) } as usize + 1];
    let n = unsafe { GetWindowTextW(edit, &mut buf) } as usize;
    String::from_utf16_lossy(&buf[..n])
}

fn show_host_view(hwnd: HWND, state: &WndState, path: &std::path::Path, page: i32) {
    use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
    use windows::Win32::UI::WindowsAndMessaging::SetWindowTextW;
    let (slot, hint) = match page {
        IDC_NETWORK => (6, "status.host_connections"),
        IDC_APPS_SERVICE => (1, "status.host_services"),
        _ => return,
    };
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else { return };
    let edit = state.search.get();
    let tab = state.tab.get();
    if edit.0 == 0 || tab.0 == 0 || state.listviews[slot].get().0 == 0 { return; }
    let view = HostView {
        slot,
        path_key: path_match_key(path),
        name: name.to_owned(),
        previous_query: search_edit_text(edit),
    };
    // SetWindowTextW sends EN_CHANGE synchronously. Publish the scope first,
    // without holding a borrow over the callback or overwriting the global filter.
    *state.host_view.borrow_mut() = Some(view);
    state.rows_dirty[slot].set(true);
    unsafe {
        let _ = SetWindowTextW(edit, PCWSTR(wide(name).as_ptr()));
        SendMessageW(tab, TCM_SETCURSEL, WPARAM(slot), LPARAM(0));
    }
    if !state.app.settings.borrow().show_search_bar {
        apply_search_bar_visibility(hwnd, true);
    }
    on_tab_change(hwnd);
    if can_show_host_hint(state) {
        set_status_text(state.status.get(), 0, &t!(hint, name = name));
    }
    unsafe { let _ = SetFocus(state.listviews[slot].get()); }
}

fn leave_host_view(hwnd: HWND, state: &WndState, restore_query: bool) {
    let Some(view) = state.host_view.take() else { return };
    state.rows_dirty[view.slot].set(true);
    if restore_query {
        let text = wide(&view.previous_query);
        unsafe {
            let _ = windows::Win32::UI::WindowsAndMessaging::SetWindowTextW(
                state.search.get(), PCWSTR(text.as_ptr()),
            );
        }
        if !state.app.settings.borrow().show_search_bar {
            apply_search_bar_visibility(hwnd, false);
        }
    }
    if can_show_host_hint(state) {
        set_status_text(state.status.get(), 0, &t!(super::protection_status_key(state.protection.get())));
    }
}

/// EN_CHANGE on the rebar's search edit. Reads the new text,
/// stores it on the WndState, repopulates whichever tab is
/// currently visible — that's the cheapest option that handles
/// every tab uniformly without a separate "filter visible rows"
/// codepath per listview.
fn on_search_changed(hwnd: HWND) {
    let state = match unsafe { state_ref(hwnd) } {
        Some(s) => s,
        None => return,
    };
    let edit = state.search.get();
    if edit.0 == 0 {
        return;
    }
    let text = search_edit_text(edit);
    if state.host_view.borrow().as_ref().is_some_and(|view| view.name == text) {
        return;
    }
    let scoped = state.host_view.borrow().is_some();
    if scoped {
        leave_host_view(hwnd, state, false);
    }
    let new_text = text.to_lowercase();
    if !scoped && *state.search_text.borrow() == new_text {
        return;
    }
    *state.search_text.borrow_mut() = new_text;
    if !state.app.settings.borrow().show_search_bar && text.is_empty() {
        apply_search_bar_visibility(hwnd, false);
    }
    for dirty in &state.rows_dirty {
        dirty.set(true);
    }

    // Populate just the active page now. Hidden pages use this same query
    // on their next visit, including the static service and rule lists.
    let tab = state.tab.get();
    if tab.0 == 0 {
        return;
    }
    let sel = unsafe { SendMessageW(tab, TCM_GETCURSEL, WPARAM(0), LPARAM(0)) }.0 as isize;
    let slot = if sel < 0 { 0 } else { sel as usize };
    repopulate_tab(state, slot);
    update_item_count(state, slot);
}

/// Re-run whichever populator covers the given tab slot.
fn repopulate_tab(state: &WndState, slot: usize) {
    match slot {
        0 => populate_apps_tab(state),
        1 => populate_services_tab(state),
        2 => populate_uwp_tab(state),
        3 => populate_internal_rules(state, IDC_RULES_BLOCKLIST),
        4 => populate_internal_rules(state, IDC_RULES_SYSTEM),
        5 => populate_user_rules(state),
        6 => populate_connections_tab(state),
        7 => populate_log_tab(state),
        _ => (),
    }
}

/// Case-insensitive substring match used by every populator.
/// Empty filter = pass-through.
fn search_match(haystack: &str, filter: &str) -> bool {
    if filter.is_empty() {
        return true;
    }
    // on_search_changed lowercases the shared query once per edit.
    haystack.to_lowercase().contains(filter)
}

/// Populate one of the two internal-profile listviews
/// (`IDC_RULES_SYSTEM` or `IDC_RULES_BLOCKLIST`) from the bundled
/// `internal_profile`. Same column shape as the user rules tab —
/// Name / Protocol / Direction — and same rule struct, just a
/// different source slice.
///
/// Each row's checkbox is initially set from `Rule.is_enabled` so
/// users can see at a glance which built-in rules are active. The
/// `rule_configs` overrides aren't applied yet — that's M5.5 (the
/// rules editor's "edit override" path).
fn populate_internal_rules(state: &WndState, id: i32) {
    use crate::profile::{Direction, Rule};

    let slot = match id {
        IDC_RULES_BLOCKLIST => 3, // index in TAB_LISTVIEW_IDS
        IDC_RULES_SYSTEM => 4,
        _ => return,
    };
    let lv = state.listviews[slot].get();
    if lv.0 == 0 {
        return;
    }

    let saved = begin_listview_refill(lv);

    let rules: &[Rule] = match id {
        IDC_RULES_BLOCKLIST => &state.app.internal_profile.blocklist_rules,
        IDC_RULES_SYSTEM => &state.app.internal_profile.system_rules,
        _ => {
            end_listview_refill(lv, saved, 0);
            return;
        }
    };

    let filter = state.search_text.borrow().clone();
    let profile = state.app.profile.borrow();
    let groups = state.app.settings.borrow().policy().0;
    let mut row = 0i32;
    for (source, rule) in rules.iter().enumerate() {
        if !search_match(&rule.name, &filter) {
            continue;
        }
        let idx = row as usize;
        row += 1;
        let mut name_buf = wide(&rule.name);
        let effective_enabled = if id == IDC_RULES_BLOCKLIST {
            groups.effective_action(&rule.name, &profile) != crate::install::BlocklistAction::Disable
        } else {
            crate::internal_rules_state::imported_enabled(&profile, &rule.name, rule.is_enabled)
        };
        let group_id = super::listview_groups::rule_group_id_with(rule, effective_enabled);
        let item = LVITEMW {
            mask: LVIF_TEXT | LVIF_GROUPID | LVIF_PARAM,
            lParam: LPARAM(source as isize),
            iItem: idx as i32,
            iSubItem: 0,
            pszText: PWSTR(name_buf.as_mut_ptr()),
            iGroupId: group_id,
            ..Default::default()
        };
        insert_checkbox_row(state, lv, &item, effective_enabled);

        let protocol = match rule.protocol {
            Some(1) => t!("protocol.icmp").into_owned(),
            Some(6) => t!("protocol.tcp").into_owned(),
            Some(17) => t!("protocol.udp").into_owned(),
            Some(58) => t!("protocol.icmpv6").into_owned(),
            Some(other) => other.to_string(),
            None => t!("protocol.any").into_owned(),
        };
        let direction = match rule.direction {
            Direction::Outbound => t!("direction.outbound"),
            Direction::Inbound => t!("direction.inbound"),
            Direction::Any => t!("direction.both"),
            Direction::Other(_) => t!("direction.other"),
        };
        set_subitem(lv, idx as i32, 1, &protocol);
        set_subitem(lv, idx as i32, 2, &direction);
    }
    drop(profile);
    refresh_rules_group_headers(lv);
    end_listview_refill(lv, saved, row);
    rows_populated(state, if id == IDC_RULES_BLOCKLIST { 3 } else { 4 });
}

fn set_subitem(lv: HWND, row: i32, sub: i32, text: &str) {
    update_subitem(lv, row, sub, text);
}

fn update_subitem(lv: HWND, row: i32, sub: i32, text: &str) -> bool {
    if listview_item_text(lv, row, sub).as_deref() == Some(text) {
        return false;
    }
    write_subitem(lv, row, sub, text);
    true
}

/// Newly inserted rows have blank subitems. Avoid querying the native
/// control before writing them and leave any empty cells alone.
fn set_new_subitem(lv: HWND, row: i32, sub: i32, text: &str) {
    if !text.is_empty() {
        write_subitem(lv, row, sub, text);
    }
}

fn write_subitem(lv: HWND, row: i32, sub: i32, text: &str) {
    let mut buf = wide(text);
    let item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row,
        iSubItem: sub,
        pszText: PWSTR(buf.as_mut_ptr()),
        ..Default::default()
    };
    unsafe {
        let _ = SendMessageW(
            lv,
            LVM_SETITEMTEXTW,
            WPARAM(row as usize),
            LPARAM(&item as *const _ as isize),
        );
    }
}

// ---- status bar ----

fn create_status_bar(parent: HWND) -> Result<HWND, String> {
    unsafe {
        let hinstance = GetModuleHandleW(PCWSTR::null())
            .map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            STATUSCLASSNAMEW,
            PCWSTR::null(),
            WS_CHILD | WS_VISIBLE | WINDOW_STYLE(SBARS_TOOLTIPS),
            0,
            0,
            0,
            0,
            parent,
            HMENU(IDC_STATUSBAR as isize),
            hinstance,
            None,
        );
        if hwnd.0 == 0 {
            return Err("CreateWindowExW(STATUSCLASSNAME) failed".into());
        }
        Ok(hwnd)
    }
}

/// Display a single uppercase V without changing the release tag.
fn display_version(tag: &str) -> String {
    format!("V{}", tag.trim_start_matches(['v', 'V']))
}

/// Two-segment status bar: filter state on the left (60% of width),
/// item count on the right.
fn update_status_parts(status: HWND, total_w: i32) {
    if total_w <= 0 {
        return;
    }
    let dpi = unsafe { GetDpiForWindow(status) }.max(REFERENCE_DPI);
    let count_width = scale_dpi(305, dpi).min(total_w * 2 / 5);
    let split = total_w - count_width;
    // SB_SETPARTS takes a `*const i32` of right-edge X coordinates.
    // The last entry is -1 = "stretch to end".
    let parts: [i32; 2] = [split, -1];
    unsafe {
        let _ = SendMessageW(
            status,
            SB_SETPARTS,
            WPARAM(parts.len()),
            LPARAM(parts.as_ptr() as isize),
        );
    }
}

fn set_status_text(status: HWND, part: u16, text: &str) {
    let buf = wide(text);
    unsafe {
        let _ = SendMessageW(
            status,
            SB_SETTEXTW,
            WPARAM(part as usize),
            LPARAM(buf.as_ptr() as isize),
        );
    }
}

// ---- helpers ----

unsafe fn state_ref<'a>(hwnd: HWND) -> Option<&'a WndState> {
    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const WndState;
    if raw.is_null() {
        None
    } else {
        Some(unsafe { &*raw })
    }
}

/// Logical → device pixels: `logical * (dpi / 96)`. Use `i64`
/// intermediates so `logical * dpi` can't overflow at extreme zooms.
fn scale_dpi(logical: i32, dpi: u32) -> i32 {
    let n = logical as i64 * dpi as i64;
    let d = REFERENCE_DPI as i64;
    (n / d) as i32
}

/// LVM_GETITEMCOUNT isn't re-exported under a stable name in
/// `windows-rs` 0.54's Controls module; the underlying message id is
/// 0x1004 (LVM_FIRST + 4). Inlined here to avoid a feature flag
/// chase. If a future `windows-rs` upgrade exposes the constant
/// directly, this can be replaced.
#[inline]
const fn windows_lvm_getitemcount() -> u32 {
    0x1004
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_uses_only_the_switch_for_the_current_grant_state() {
        let mut profile = crate::profile::parse_str(
            r#"<root type="3" version="5"><apps>
                <item path="C:\permanent.exe" is_enabled="true"/>
                <item path="C:\expired.exe" is_enabled="true" timer="50"/>
                <item path="C:\disabled.exe" timer="100"/>
            </apps></root>"#,
        ).unwrap();
        for ordinary in [false, true] {
            for temporary in [false, true] {
                let settings = super::super::settings::Settings {
                    confirm_exit: ordinary, confirm_exit_timer: temporary, ..Default::default()
                };
                for protected in [Some(false), Some(true), None] {
                    profile.apps[2].is_enabled = false;
                    let normal = exit_confirmation(&settings, &profile.apps, protected, true, 50);
                    assert_eq!(normal.is_some(), ordinary);
                    if let Some(p) = normal {
                        assert_eq!(p.offer_tray, protected != Some(false));
                        assert_eq!(p.body.contains(t!("message.exit_alerts").as_ref()), p.offer_tray);
                        assert_eq!(p.body.contains(t!("message.exit_unknown").as_ref()), protected.is_none());
                        assert!(!p.body.contains(t!("message.exit_timer_body").as_ref()));
                    }
                    profile.apps[2].is_enabled = true;
                    let timed = exit_confirmation(&settings, &profile.apps, protected, true, 50);
                    assert_eq!(timed.is_some(), temporary);
                    if let Some(p) = timed {
                        let key = if protected == Some(false) { "message.exit_timer_saved" } else { "message.exit_timer_body" };
                        assert!(p.body.contains(t!(key).as_ref()));
                    }
                    assert_eq!(exit_confirmation(&settings, &profile.apps, protected, true, 100).is_some(), ordinary);
                }
            }
        }
        let settings = super::super::settings::Settings { enable_notifications: false, ..Default::default() };
        let p = exit_confirmation(&settings, &[], Some(true), false, 50).unwrap();
        assert!(!p.offer_tray);
        assert_eq!(p.body, t!("message.exit_body"));
    }

    #[test]
    fn access_selection_counts_unique_targets_and_confirms_only_batches_and_hosts() {
        let profile = std::cell::RefCell::new(crate::profile::parse_str(
            r#"<root type="3" version="5"><apps>
                <item path="C:\Windows\System32\svchost.exe"/>
                <item path="ServiceA" explicit_block="true"/>
                <item path="ServiceB" is_silent="true"/>
                <item path="S-1-15-2-1001" explicit_block="true"/>
                <item path="C:\pending.exe" prompt_shown="true"/>
                <item path="C:\allowed.exe" is_enabled="true"/>
                <item path="C:\blocked.exe" explicit_block="true"/>
            </apps></root>"#,
        ).unwrap());
        let original = profile.borrow().clone();
        let paths: Vec<_> = original.apps.iter().map(|a| a.path.clone()).collect();
        for path in &paths[1..] {
            let item = AccessSelection::new(&original, [path.clone()]);
            assert!(item.approve(&profile, true, |_| panic!("single item")));
        }
        let missing = AccessSelection::new(&original, [Default::default()]);
        assert!(!missing.approve(&profile, true, |_| panic!("empty identifier")));
        let host = AccessSelection::new(&original, [paths[0].clone()]);
        assert!(!host.approve(&profile, true, |items| {
            assert_eq!(items.hosts, 1);
            assert!(access_question(items).contains("svchost.exe"));
            false
        }));
        assert!(host.approve(&profile, true, |_| true));
        let batch = AccessSelection::new(&original, paths[4..].iter().cloned());
        assert!(!batch.approve(&profile, true, |items| {
            assert_eq!(items.hosts, 0);
            assert_eq!(access_question(items), t!("message.allow_selection", count = 3));
            false
        }));
        let mixed = AccessSelection::new(&original, [
            paths[0].clone(), paths[0].clone(), paths[4].clone(), Default::default(),
        ]);
        assert!(mixed.approve(&profile, false, |_| panic!("block")));
        assert!(!mixed.approve(&profile, true, |items| {
            assert_eq!((items.paths.len(), items.hosts), (2, 1));
            let body = access_question(items);
            assert!(body.contains(t!("message.allow_selection", count = 2).as_ref()));
            assert!(body.contains(t!("message.includes_hosts", count = 1).as_ref()));
            false
        }));
        assert_eq!(*profile.borrow(), original);
        // The menu and message box both pump messages. Unrelated edits are fine.
        assert!(mixed.approve(&profile, true, |_| {
            profile.borrow_mut().apps[1].is_enabled = true;
            true
        }));
        assert!(!mixed.approve(&profile, true, |_| {
            profile.borrow_mut().apps[4].path = "ReplacementService".into();
            true
        }));
        assert!(!mixed.approve(&profile, true, |_| panic!("stale menu")));
        let new_service = AccessSelection::new(&original, ["NewService".into()]);
        profile.borrow_mut().apps[1].path = "NewService".into();
        assert!(!new_service.approve(&profile, true, |_| panic!("new record")));
    }

    #[test]
    fn batch_updates_only_selected_identities_and_replaces_temporary_grants() {
        let mut profile = crate::profile::parse_str(
            r#"<root type="3" version="5"><apps>
                <item path="%SystemRoot%\System32\svchost.exe"/>
                <item path="ServiceA" explicit_block="true"/>
                <item path="C:\one.exe" is_enabled="true"/>
            </apps></root>"#,
        ).unwrap();
        let host = profile.apps[0].path.clone();
        let service = profile.apps[1].clone();
        let file = profile.apps[2].path.clone();
        let single = AccessSelection::new(&profile, [file.clone()]);
        single.apply(&mut profile, true, 5, 900);
        assert_eq!(profile.apps[2].timer, 900);
        let batch = AccessSelection::new(&profile, [file, host]);
        batch.apply(&mut profile, true, 10, 0);
        assert_eq!(profile.apps.len(), 3);
        assert_eq!(profile.apps[1], service);
        assert!(profile.apps[0].is_enabled && profile.apps[2].is_enabled);
        assert_eq!(profile.apps[2].timer, 0);
        let batch = AccessSelection::new(&profile, ["ServiceA".into(), "NewService".into()]);
        batch.apply(&mut profile, false, 20, 0);
        assert_eq!(profile.apps.len(), 4);
        assert!(profile.apps[1].explicit_block && profile.apps[3].explicit_block);
        assert!(profile.apps[0].is_enabled && profile.apps[2].is_enabled);
    }

    #[test]
    fn clearing_a_host_checkbox_reverts_to_service_management() {
        use super::super::app_properties::set_app_checkbox;
        let mut profile = crate::profile::parse_str(
            r#"<root type="3" version="5"><apps>
                <item path="%SystemRoot%\System32\svchost.exe" explicit_block="true"/>
                <item path="ServiceA" is_enabled="true"/>
                <item path="C:\Sample\svchost.exe" is_enabled="true"/>
            </apps></root>"#,
        ).unwrap();
        let saved_service = profile.apps[1].clone();
        let host = &mut profile.apps[0];
        assert!(set_app_checkbox(host, true));
        assert!(host.is_enabled && !host.explicit_block);
        host.timer = 123;
        assert!(set_app_checkbox(host, false));
        assert!(!host.is_enabled && !host.explicit_block);
        assert_eq!(host.timer, 0);
        assert_eq!(profile.apps[1], saved_service);
        assert!(set_app_checkbox(&mut profile.apps[2], false));
        assert!(profile.apps[2].explicit_block);
    }

    #[test]
    fn checkbox_restore_suppresses_the_native_recursive_change_notification() {
        use windows::Win32::UI::Controls::{ICC_LISTVIEW_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx};
        use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
        unsafe extern "system" fn observe(
            hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM, _: usize, data: usize,
        ) -> LRESULT {
            if msg == WM_NOTIFY && lp.0 != 0 && unsafe { (*(lp.0 as *const NMHDR)).code } == LVN_ITEMCHANGED {
                let (applying, observed) = unsafe { &*(data as *const (Cell<bool>, Cell<Option<bool>>)) };
                observed.set(Some(applying.get()));
            }
            unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
        }
        let guard = (Cell::new(false), Cell::new(None::<bool>));
        unsafe {
            InitCommonControlsEx(&INITCOMMONCONTROLSEX {
                dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_LISTVIEW_CLASSES,
            }).unwrap();
            let host = CreateWindowExW(
                WINDOW_EX_STYLE(0), w!("STATIC"), w!(""), WS_OVERLAPPEDWINDOW,
                0, 0, 400, 250, None, None, None, None,
            );
            assert_ne!(host.0, 0);
            let lv = create_tab_listview(host, IDC_APPS_PROFILE).unwrap();
            configure_listview(lv, IDC_APPS_PROFILE, 96).unwrap();
            let item = LVITEMW { mask: LVIF_PARAM, ..Default::default() };
            assert_eq!(SendMessageW(lv, LVM_INSERTITEMW, WPARAM(0), LPARAM(&item as *const _ as isize)).0, 0);
            set_checkbox_image(&guard.0, lv, 0, 2);
            assert!(SetWindowSubclass(host, Some(observe), 1, &guard as *const _ as usize).as_bool());
            set_checkbox_image(&guard.0, lv, 0, 1);
            let _ = RemoveWindowSubclass(host, Some(observe), 1);
            let state = SendMessageW(lv, LVM_GETITEMSTATE, WPARAM(0), LPARAM(LVIS_STATEIMAGEMASK.0 as isize));
            DestroyWindow(host).unwrap();
            assert_eq!(state.0, 1 << 12);
            assert_eq!(guard.1.get(), Some(true));
            assert!(!guard.0.get());
        }
    }

    #[test]
    fn visible_versions_use_one_uppercase_prefix() {
        let version = env!("CARGO_PKG_VERSION");
        for prefix in ["", "v", "V"] {
            assert_eq!(display_version(&format!("{prefix}{version}")), format!("V{version}"));
        }
    }

    #[test]
    fn about_shows_version_project_link_and_credits() {
        assert_eq!(about_heading(), concat!("AskWall V", env!("CARGO_PKG_VERSION")));
        assert!(!ABOUT_CONTENT.contains(env!("CARGO_PKG_VERSION")));
        let repo = "https://github.com/JackCoreLab/AskWall";
        assert_eq!(env!("CARGO_PKG_REPOSITORY"), repo);
        assert!(ABOUT_CONTENT.starts_with(&format!(r#"<a href="{repo}">GitHub</a>"#)));
        assert_eq!(ABOUT_CONTENT.matches(repo).count(), 1);
        assert_eq!(ABOUT_CONTENT.matches("href=").count(), 1);
        assert!(ABOUT_CONTENT.contains("amwall contributors"));
        assert!(ABOUT_CONTENT.contains("GNU General Public License v3.0 or later"));
        assert!(ABOUT_CONTENT.contains("Henry++"));
    }

    #[test]
    fn log_commands_require_a_mapped_target_and_reuse_the_profile_identity() {
        let map = |s: &str| map_device_root(s, r"\Device\Volume1", "D:");
        let raw = r"\DEVICE\Volume1\Work\client.exe";
        let mapped = log_app_path(Some(raw), map).unwrap();
        assert_eq!(mapped, r"D:\Work\client.exe");
        assert_eq!(log_app_path(Some(&mapped), map).as_deref(), Some(mapped.as_str()));
        let profile = crate::profile::parse_str(
            r#"<root type="3" version="6"><apps><item path="D:\Other\client.exe"/><item path="D:\Work\client.exe" explicit_block="1"/></apps></root>"#,
        ).unwrap();
        assert_eq!(app_index(&profile.apps, std::path::Path::new(&mapped)), Some(1));
        for raw in [
            None, Some(""), Some(r"\Device\Volume10\Work\client.exe"),
            Some("client.exe"), Some(r"D:\Work\..\client.exe"), Some(r"D:\a.exe|b.exe"),
        ] {
            assert_eq!(log_app_path(raw, map), None);
        }
    }

    fn conn(
        process: &str,
        port: u16,
        down: u64,
        up: u64,
        total: u64,
    ) -> super::super::connections::Connection {
        use super::super::connections::{Connection, Endpoint, Protocol};
        use std::net::{IpAddr, Ipv4Addr};
        Connection {
            process: process.to_string(),
            pid: 0,
            local: Endpoint {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port,
            },
            remote: Endpoint {
                ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                port: 443,
            },
            protocol: Protocol::Tcp,
            direction: Default::default(),
            state: "ESTABLISHED",
            download_speed: down,
            upload_speed: up,
            total_bytes: total,
            has_stats: true,
        }
    }

    #[test]
    fn network_sort_orders_speed_and_toggles_direction() {
        let base = vec![
            conn("a", 10, 100, 5, 1000),
            conn("b", 20, 300, 1, 50),
            conn("c", 30, 200, 9, 700),
        ];

        // Column -1 (default) leaves enumeration order untouched.
        let mut v = base.clone();
        sort_connections(
            &mut v,
            NetworkSortState {
                column: -1,
                ascending: false,
            },
        );
        assert_eq!(
            v.iter().map(|c| c.process.as_str()).collect::<Vec<_>>(),
            ["a", "b", "c"]
        );

        // Download speed (col 10), first click = descending -> b(300) c(200) a(100).
        let mut v = base.clone();
        sort_connections(
            &mut v,
            NetworkSortState {
                column: 10,
                ascending: false,
            },
        );
        assert_eq!(
            v.iter().map(|c| c.download_speed).collect::<Vec<_>>(),
            [300, 200, 100]
        );

        // Same column ascending -> a(100) c(200) b(300).
        let mut v = base.clone();
        sort_connections(
            &mut v,
            NetworkSortState {
                column: 10,
                ascending: true,
            },
        );
        assert_eq!(
            v.iter().map(|c| c.download_speed).collect::<Vec<_>>(),
            [100, 200, 300]
        );

        // Total (col 12) descending is numeric, not lexicographic (1000 > 700 > 50).
        let mut v = base.clone();
        sort_connections(
            &mut v,
            NetworkSortState {
                column: 12,
                ascending: false,
            },
        );
        assert_eq!(
            v.iter().map(|c| c.total_bytes).collect::<Vec<_>>(),
            [1000, 700, 50]
        );

        // Local port (col 3) ascending.
        let mut v = base.clone();
        sort_connections(
            &mut v,
            NetworkSortState {
                column: 3,
                ascending: true,
            },
        );
        assert_eq!(
            v.iter().map(|c| c.local.port).collect::<Vec<_>>(),
            [10, 20, 30]
        );
    }

    #[test]
    fn changed_system_host_without_prior_identity_requires_review_in_place() {
        let mut profile = crate::profile::parse_str(
            r#"<root type="3" version="5"><apps><item path="host.exe" is_enabled="true"/></apps></root>"#,
        ).unwrap();
        let host = crate::paths::system_windows_dir().unwrap().join(r"System32\svchost.exe");
        profile.apps[0].path = host.clone();
        profile.apps[0].hash = Some(crate::hash::sha256_file(&host).unwrap());
        assert_eq!(review_baselines(&mut profile, true), (false, Vec::new()));
        assert!(profile.apps[0].update_identity.is_none());

        profile.apps[0].hash = Some("0".repeat(64));
        let (changed, disabled) = review_baselines(&mut profile, false);
        assert!(changed);
        assert_eq!(disabled, ["svchost.exe"]);
        assert_eq!(profile.apps.len(), 1);
        assert_eq!(profile.apps[0].path, host);
        assert!(!profile.apps[0].is_enabled && profile.apps[0].review_change);
        assert_eq!(review_baselines(&mut profile, false), (false, Vec::new()));
        assert_eq!(app_index(&profile.apps, &host), Some(0));
        assert_eq!(app_index(&profile.apps, &std::path::PathBuf::from(r"C:\Other\svchost.exe")), None);
    }

    #[test]
    fn hash_drift_verdict_classifies_store_match_drift() {
        // Security audit finding F.1: no stored hash -> Store (adopt
        // baseline); hex-case-only difference -> Match (never disables
        // an app); a genuine change -> Drift (drives disable + rebuild).
        assert_eq!(hash_drift_verdict(None, "abc123"), HashVerdict::Store);
        assert_eq!(
            hash_drift_verdict(Some("ABC123"), "abc123"),
            HashVerdict::Match
        );
        assert_eq!(
            hash_drift_verdict(Some("deadbeef"), "abc123"),
            HashVerdict::Drift
        );
    }

    #[test]
    fn classify_user_rule_row_splits_preset_from_user() {
        // Security audit finding C: edit/delete must tell a toggle-only
        // preset row (negative lParam sentinel) from a user-added row,
        // and recover the user row's source index from lParam rather
        // than trusting the visual row (shifted by presets + search).
        assert_eq!(
            classify_user_rule_row(preset_rule_param(0)),
            UserRuleRow::Preset
        );
        assert_eq!(classify_user_rule_row(-1), UserRuleRow::Preset);
        assert_eq!(classify_user_rule_row(-42), UserRuleRow::Preset);
        assert_eq!(classify_user_rule_row(0), UserRuleRow::User(0));
        assert_eq!(classify_user_rule_row(7), UserRuleRow::User(7));
    }

    #[test]
    fn scale_dpi_identity_at_96() {
        assert_eq!(scale_dpi(100, 96), 100);
        assert_eq!(scale_dpi(900, 96), 900);
    }

    #[test]
    fn scale_dpi_225_percent() {
        // Common 4K-at-225% case: 100 logical → 225 device.
        assert_eq!(scale_dpi(100, 216), 225);
    }

    #[test]
    fn scale_dpi_handles_zero_logical() {
        assert_eq!(scale_dpi(0, 192), 0);
    }

    // ---- purge safety (issue #12) ---------------------------------
    //
    // `Edit → Purge unused` is the only irreversible action in the
    // program, so its predicate is pinned here rather than trusted to
    // review. The regression these guard against: a profile imported
    // from simplewall stores `%ProgramFiles%\…` paths, the old code
    // tested that literal string for existence, every entry read as
    // missing, and one menu click deleted the lot.

    use crate::profile::AppKind;

    #[test]
    fn purge_keeps_an_enabled_app_that_exists() {
        assert!(!is_app_unused(
            false,
            AppKind::File,
            true,
            false,
            true,
            false
        ));
    }

    #[test]
    fn purge_removes_a_disabled_app_whose_file_is_gone() {
        // The genuine "uninstalled app" case purge exists for.
        assert!(is_app_unused(
            false,
            AppKind::File,
            false,
            false,
            false,
            false
        ));
    }

    #[test]
    fn purge_removes_an_existing_but_wholly_unreferenced_app() {
        assert!(is_app_unused(
            false,
            AppKind::File,
            false,
            false,
            true,
            false
        ));
    }

    #[test]
    fn purge_never_touches_an_undeletable_app() {
        // Undeletable wins over every other signal, including missing.
        assert!(!is_app_unused(
            true,
            AppKind::File,
            false,
            false,
            false,
            false
        ));
    }

    #[test]
    fn purge_never_calls_a_service_or_uwp_entry_missing() {
        // Their "path" is a service short name / package SID, so there
        // is no file to find. Only the used/unused test may apply.
        assert!(!is_app_unused(
            false,
            AppKind::Service,
            true,
            false,
            false,
            false
        ));
        assert!(!is_app_unused(
            false,
            AppKind::Uwp,
            true,
            false,
            false,
            false
        ));
    }

    #[test]
    fn purge_keeps_an_app_only_a_rule_references() {
        assert!(!is_app_unused(
            false,
            AppKind::File,
            false,
            false,
            true,
            true
        ));
    }

    #[test]
    fn purge_keeps_a_silent_app() {
        assert!(!is_app_unused(
            false,
            AppKind::File,
            false,
            true,
            true,
            false
        ));
    }

    #[test]
    fn purge_spares_an_enabled_env_var_app_whose_resolved_file_exists() {
        // THE issue-#12 regression. `resolved_exists = true` is what
        // the caller now passes for `%ProgramFiles%\App\app.exe` when
        // the real file is present; before the fix it passed `false`
        // and this returned "purge me".
        assert!(
            !is_app_unused(false, AppKind::File, true, false, true, false),
            "an enabled app whose resolved file exists must never be purged"
        );
    }

    // ---- path matching (issue #12) --------------------------------

    #[test]
    fn path_match_key_lowercases() {
        assert_eq!(
            path_match_key(std::path::Path::new(r"C:\Program Files\App\App.EXE")),
            r"c:\program files\app\app.exe"
        );
    }

    #[test]
    fn path_match_key_expands_before_lowercasing() {
        // A stored variable path and the OS's real path must collapse
        // to the same key, or the "talking now" highlight and the
        // Speed columns stay dark for every imported entry.
        let stored = path_match_key(std::path::Path::new(r"%SystemRoot%\System32\svchost.exe"));
        assert!(!stored.contains('%'), "expected expansion, got {stored}");
        assert!(stored.ends_with(r"\system32\svchost.exe"));
    }

    #[test]
    fn path_match_key_leaves_service_names_alone() {
        // No separators → Service kind → not a filesystem path.
        assert_eq!(path_match_key(std::path::Path::new("Dnscache")), "dnscache");
    }

    #[test]
    fn path_match_key_leaves_uwp_sids_alone() {
        let sid = "S-1-15-2-1234567890-1234567890";
        assert_eq!(
            path_match_key(std::path::Path::new(sid)),
            sid.to_ascii_lowercase()
        );
    }
}
