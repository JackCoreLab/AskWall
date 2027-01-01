//! Opt-in, native window previews. Run this test alone because locale is
//! process-wide. No app initialization, menu commands, workers or message pump.
use super::*;
use crate::gui::settings::ThemeMode;
use crate::gui::{connect_dialog, font, settings_dialog, theme};
use crate::profile::Direction;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};
use windows::Win32::Foundation::POINT;
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS,
    ClientToScreen, DeleteDC, DeleteObject, GdiFlush, HDC, IntersectClipRect, RestoreDC, SaveDC, ScreenToClient,
    SelectObject, SetViewportOrgEx,
};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, GetDriveTypeW};
use windows::Win32::UI::WindowsAndMessaging::{
    GW_CHILD, GW_HWNDNEXT, GetWindow, GetWindowRect, GetWindowTextW, IsChild, IsWindowVisible,
    MSG, PM_REMOVE, PRF_CHILDREN, PRF_CLIENT, PRF_ERASEBKGND, PRF_NONCLIENT, PeekMessageW,
    SW_SHOWNA, SetWindowTextW, WM_PRINT,
};

// In the same order as TAB_LISTVIEW_IDS.
const MAIN_PAGES: [&str; 8] = [
    "apps", "services", "store", "blocklist", "system", "rules", "connections", "activity",
];

fn output_directory() -> PathBuf {
    let dir = PathBuf::from(
        std::env::var_os("ASKWALL_PREVIEW_DIR")
            .expect("Set ASKWALL_PREVIEW_DIR to an existing, private local directory"),
    );
    let Some(Component::Prefix(prefix)) = dir.components().next() else {
        panic!("An absolute local preview directory is required");
    };
    let Prefix::Disk(letter) = prefix.kind() else {
        panic!("Network and device paths are not supported");
    };
    assert!(dir.is_absolute() && dir.parent().is_some());
    assert!(!dir.components().any(|c| c == Component::ParentDir));
    let drive = wide(&format!("{}:\\", letter as char));
    assert_eq!(unsafe { GetDriveTypeW(PCWSTR(drive.as_ptr())) }, 3);
    for parent in dir.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let metadata = fs::symlink_metadata(parent).expect("Preview directory must exist");
        assert!(metadata.is_dir());
        assert_eq!(metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0, 0);
    }
    dir
}

fn sample_state(locale: &str, mode: ThemeMode) -> WndState {
    use crate::gui::connections::{Connection, Endpoint, Protocol};
    use crate::gui::services_enum::ServiceEntry;
    use crate::gui::uwp_enum::PackageEntry;
    // Event values only. Never create an engine, subscription or worker.
    use crate::wfp::events::{NetDirection, NetEvent, NetEventDetails};

    let (mut state, template) = prompt_test_state();
    {
        let mut settings = state.app.settings.borrow_mut();
        settings.show_search_bar = true;
        settings.use_network_resolution = false;
        settings.use_certificates = false;
        settings.enable_notifications = true;
        settings.theme = mode;
    }
    let mut profile = state.app.profile.borrow_mut();
    profile.apps.clear();
    for (i, name) in [
        "AtlasBrowser", "Notebook", "CloudDrive", "TeamChat", "PhotoEditor",
        "Calendar", "Mail", "Downloads", "Archive", "Weather", "GameHub",
        "Updater", "RemoteSupport", "Diagnostics", "Music", "SyncAgent",
    ]
    .iter()
    .enumerate()
    {
        let path = Path::new(r"C:\AskWall-Preview").join(name).join(format!("{name}.exe"));
        let mut metadata = crate::gui::app_metadata::LocalMetadata::default();
        if i != 12 {
            let publisher = ["Northview", "Arc Studio", "Lake Systems"][i % 3];
            metadata.name = match *name {
                "AtlasBrowser" => "Atlas Browser".into(),
                "CloudDrive" => "Cloud Drive".into(),
                "TeamChat" => "Team Chat".into(),
                "PhotoEditor" => "Photo Editor".into(),
                _ => name.to_string(),
            };
            metadata.publisher = publisher.into();
            metadata.version = format!("{}.{}.0", 1 + i % 6, i + 1);
            metadata.kind = if i % 4 == 0 { "x86" } else { "x64" }.into();
        }
        state.app_inventory.borrow_mut().insert(path.clone(), metadata);
        if i <= 5 || i == 13 {
            let local = matches!(i, 5 | 13);
            state.app_traffic.borrow_mut().insert(
                path_match_key(&path),
                AppTraffic {
                    rate: if local {
                        Traffic { scope: Scope::OnDevice, ..Default::default() }
                    } else {
                        Traffic {
                            download: 1824000 / (i as u64 + 1),
                            upload: 64000 / (i as u64 + 1),
                            scope: Scope::Network,
                        }
                    },
                    interfaces: if local { Vec::new() } else { vec!["Wi-Fi".into()] },
                    has_local_proxy: false,
                },
            );
        }
        let service = format!("{name}Service");
        let sid = format!("S-1-15-2-12-34-56-78-90-12-{}", i + 1);
        let package = format!("Example.{name}_1.0.0.0_x64__example123456");
        state.services.borrow_mut().push(ServiceEntry {
            service_name: service.clone(),
            display_name: format!("{name} Service"),
            image_path: path.clone(),
        });
        state.uwp_packages.borrow_mut().push(PackageEntry {
            display_name: name.to_string(),
            install_path: Path::new(r"C:\AskWall-Preview\WindowsApps").join(&package),
            package_full_name: package,
            package_sid: Some(sid.clone()),
        });
        let timestamp = 1_735_732_800 + i as i64 * 613;
        let process = format!("{name}.exe");
        let address = [192, 0, 2, 18].into();
        let remote = [203, 0, 113, 12 + i as u8].into();
        let local_port = 51_200 + i as u16;
        let remote_port = if i % 4 == 1 { 8443 } else { 443 };
        if i < 8 {
            use crate::gui::connections::FlowDirection;
            let mut connection = Connection {
                process: process.clone(),
                pid: 2400 + i as u32,
                local: Endpoint { ip: address, port: local_port },
                remote: Endpoint { ip: remote, port: remote_port },
                protocol: Protocol::Tcp,
                direction: FlowDirection::Outbound,
                state: "ESTABLISHED",
                download_speed: 1_824_000 / (i as u64 + 1),
                upload_speed: 64_000 / (i as u64 + 1),
                total_bytes: 256_000_000 / (i as u64 + 1),
                has_stats: true,
            };
            // Show both unmetered and metered established peers alongside
            // listeners, closing sockets and local-only traffic.
            match i {
                1 => {
                    connection.remote = Endpoint { ip: [0, 0, 0, 0].into(), port: 0 };
                    connection.state = "LISTEN";
                    connection.direction = FlowDirection::Unknown;
                }
                2 => connection.direction = FlowDirection::Inbound,
                3 => {
                    connection.protocol = Protocol::Udp;
                    connection.state = "RECENT";
                    connection.direction = FlowDirection::Both;
                }
                4 => {
                    connection.state = "TIME_WAIT";
                    connection.direction = FlowDirection::Unknown;
                }
                5 => {
                    connection.local.ip = [127, 0, 0, 1].into();
                    connection.remote.ip = connection.local.ip;
                }
                6 => {
                    connection.local.ip = "2001:db8::2".parse().unwrap();
                    connection.remote.ip = "2001:db8::8".parse().unwrap();
                }
                _ => {}
            }
            if matches!(i, 1 | 2 | 4) {
                connection.has_stats = false;
                connection.download_speed = 0;
                connection.upload_speed = 0;
                connection.total_bytes = 0;
            }
            state.network_snapshot.borrow_mut().connections.push(connection);
        }
        let event = NetEventDetails {
            timestamp: std::time::UNIX_EPOCH + std::time::Duration::from_secs(timestamp as u64),
            local_addr: Some(address),
            local_port: Some(local_port),
            remote_addr: Some(remote),
            remote_port: Some(remote_port),
            protocol: Some(6),
            app_path: Some(path.to_string_lossy().into_owned()),
            direction: Some(NetDirection::Outbound),
            filter_id: Some(900 + i as u64),
        };
        state.event_log.borrow_mut().push_back(if i < 8 {
            NetEvent::Allow(event)
        } else {
            NetEvent::Drop(event)
        });
        let item = crate::profile::App {
            path,
            timestamp,
            is_enabled: i < 8,
            is_silent: i >= 12,
            explicit_block: i >= 13,
            prompt_shown: false,
            ..template.clone()
        };
        profile.apps.push(crate::profile::App { path: service.into(), ..item.clone() });
        profile.apps.push(crate::profile::App { path: sid.into(), ..item.clone() });
        profile.apps.push(item);
    }
    // Exercise the host-only row without reading a live service or connection.
    let host = crate::paths::system_windows_dir().unwrap().join(r"System32\svchost.exe");
    let mut info = crate::gui::app_metadata::LocalMetadata::default();
    info.name = if locale == "zh-CN" { "Windows 服务主进程" } else { "Windows Service Host" }.into();
    info.publisher = "Microsoft Corporation".into();
    state.app_inventory.borrow_mut().insert(host.clone(), info);
    profile.apps.push(crate::profile::App { path: host, ..template.clone() });

    use Direction::{Any, Inbound, Outbound};
    for (i, (en, zh, protocol, direction)) in [
        ("Web traffic", "网页访问", 6, Outbound),
        ("DNS queries", "DNS 查询", 17, Outbound),
        ("Network time", "网络时间同步", 17, Outbound),
        ("File sharing", "共享文件", 6, Inbound),
        ("Printer discovery", "打印机发现", 17, Any),
        ("Remote desktop", "远程桌面", 6, Inbound),
        ("Cloud backups", "云端备份", 6, Outbound),
        ("Device discovery", "设备发现", 17, Any),
        ("Mail delivery", "邮件传输", 6, Outbound),
        ("Secure shell", "安全终端", 6, Inbound),
        ("Test environment", "测试环境", 6, Any),
        ("Development server", "开发服务器", 6, Inbound),
    ]
    .into_iter()
    .enumerate()
    {
        let mut rule = build_endpoint_rule(
            if locale == "zh-CN" { zh } else { en }, None, None, Some(protocol), direction, None,
        );
        rule.is_enabled = i < 7;
        profile.custom_rules.push(rule);
    }
    drop(profile);
    for (index, (name, port)) in [
        ("DNS", 53), ("DHCP", 67), ("NTP", 123), ("mDNS", 5353),
        ("LLMNR", 5355), ("SSDP", 1900), ("SNMP", 161), ("QUIC", 443),
    ]
    .into_iter()
    .enumerate()
    {
        let mut rule = build_endpoint_rule(name, None, None, Some(17), Any, None);
        rule.remote = Some(port.to_string());
        rule.is_enabled = index < 5;
        state.app.internal_profile.system_rules.push(rule);
        let category = ["spy", "update", "extra"][index % 3];
        let label = format!("{category}_node_{}.example", index + 1);
        let mut rule = build_endpoint_rule(&label, None, None, Some(6), Outbound, None);
        rule.remote = Some(format!("198.51.100.{}:443", index + 1));
        state.app.internal_profile.blocklist_rules.push(rule);
    }
    state
}

/// Ask only owned HWNDs to paint into a memory DIB. In particular no source
/// DC, desktop capture, or pixels from an unrelated window are involved.
fn render_dib(w: i32, h: i32, paint: impl FnOnce(HDC)) -> image::RgbImage {
    unsafe {
        assert!((1..=4096).contains(&w) && (1..=4096).contains(&h));
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let dc = CreateCompatibleDC(None);
        assert_ne!(dc.0, 0);
        let mut pixels = std::ptr::null_mut();
        let bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut pixels, None, 0).unwrap();
        assert!(!pixels.is_null());
        let byte_count = (w * h * 4) as usize;
        pixels.cast::<u8>().write_bytes(0, byte_count);
        let previous = SelectObject(dc, bitmap);
        assert!(previous.0 != 0 && previous.0 != -1);
        paint(dc);
        assert!(GdiFlush().as_bool());
        let bytes = std::slice::from_raw_parts(pixels.cast::<u8>(), byte_count);
        let rgb: Vec<u8> = bytes.chunks_exact(4).flat_map(|p| [p[2], p[1], p[0]]).collect();
        SelectObject(dc, previous);
        let _ = DeleteObject(bitmap);
        let _ = DeleteDC(dc);
        image::RgbImage::from_raw(w as u32, h as u32, rgb).unwrap()
    }
}

fn render(root: &TestWindow, controls: &[HWND]) -> image::RgbImage {
    let mut client = RECT::default();
    unsafe {
        assert!(!IsWindowVisible(root.0).as_bool());
        GetClientRect(root.0, &mut client).unwrap();
    }
    let (w, h) = (client.right, client.bottom);
    assert!(w >= 240 && h >= 160);
    render_dib(w, h, |dc| unsafe {
        let target = WPARAM(dc.0 as usize);
        let flags = PRF_CLIENT | PRF_ERASEBKGND;
        // The test owner is a STATIC window. WM_PRINT would repaint it with
        // the system static background after our real theme erased the client.
        SendMessageW(root.0, windows::Win32::UI::WindowsAndMessaging::WM_ERASEBKGND, target, LPARAM(0));
        // Explicit sibling order keeps the tab's opaque content area behind
        // the list. Geometry comes exclusively from the production layout.
        for &child in controls {
            assert!(IsChild(root.0, child).as_bool());
            let mut rect = RECT::default();
            GetWindowRect(child, &mut rect).unwrap();
            let mut origin = POINT { x: rect.left, y: rect.top };
            assert!(ScreenToClient(root.0, &mut origin).as_bool());
            let saved = SaveDC(dc);
            assert_ne!(saved, 0);
            assert!(SetViewportOrgEx(dc, origin.x, origin.y, None).as_bool());
            IntersectClipRect(dc, 0, 0, rect.right - rect.left, rect.bottom - rect.top);
            SendMessageW(
                child, WM_PRINT, target,
                LPARAM((flags | PRF_NONCLIENT | PRF_CHILDREN) as isize),
            );
            assert!(RestoreDC(dc, saved).as_bool());
        }
    })
}

/// Print the native, non-client menu at its actual scale. Clip off the title
/// and frame, leaving the separator between the menu and client intact.
fn with_main_menu(
    hwnd: HWND, toolbar: &toolbar::Toolbar, mode: ThemeMode, client: image::RgbImage,
) -> image::RgbImage {
    use windows::Win32::UI::WindowsAndMessaging::{GetMenu, GetMenuItemCount, GetMenuItemRect};
    let mut window = RECT::default();
    let mut origin = POINT::default();
    let mut items = [RECT::default(); 4];
    unsafe {
        assert!(!IsWindowVisible(hwnd).as_bool());
        GetWindowRect(hwnd, &mut window).unwrap();
        assert!(ClientToScreen(hwnd, &mut origin).as_bool());
        let menu = GetMenu(hwnd);
        assert_eq!(GetMenuItemCount(menu), items.len() as i32);
        for (index, rect) in items.iter_mut().enumerate() {
            GetMenuItemRect(hwnd, menu, index as u32, rect).unwrap();
        }
        for child in [toolbar.toolbar, toolbar.search] {
            let mut rect = RECT::default();
            GetWindowRect(child, &mut rect).unwrap();
            assert!(rect.top >= origin.y && rect.top > items[0].bottom, "Menu overlaps controls");
        }
    }
    let (width, height) = client.dimensions();
    let top = items[0].top;
    assert!(top >= window.top && items[0].bottom <= origin.y);
    let mut previous = origin.x;
    for rect in &items {
        assert_eq!((rect.top, rect.bottom), (top, items[0].bottom), "Menu wrapped");
        assert!(rect.left >= previous && rect.right <= origin.x + width as i32);
        assert!(rect.right - rect.left > 4 && rect.bottom - rect.top > 4);
        previous = rect.right;
    }
    let bar = render_dib(width as i32, origin.y - top, |dc| unsafe {
        assert!(SetViewportOrgEx(dc, window.left - origin.x, window.top - top, None).as_bool());
        SendMessageW(hwnd, WM_PRINT, WPARAM(dc.0 as usize), LPARAM(PRF_NONCLIENT as isize));
    });
    check_theme_surface(&bar, mode);
    // Geometry alone also succeeds for an empty or unpainted menu.
    for (index, rect) in items.iter().enumerate() {
        let left = (rect.left - origin.x + 2) as u32;
        let right = (rect.right - origin.x - 2) as u32;
        let base = bar.get_pixel(left, 2).0;
        let mut contrast = 0;
        for y in 2..(rect.bottom - top - 2) as u32 {
            for x in left..right {
                let rgb = bar.get_pixel(x, y).0;
                if rgb.iter().zip(base).any(|(&a, b)| a.abs_diff(b) >= 32) {
                    contrast += 1;
                }
            }
        }
        assert!(contrast >= 6, "Missing native menu text for item {index}");
    }
    let height = height + bar.height();
    let mut pixels = bar.into_raw();
    pixels.extend(client.into_raw());
    image::RgbImage::from_raw(width, height, pixels).unwrap()
}

fn apply_preview_theme(hwnd: HWND, mode: ThemeMode) {
    match mode {
        ThemeMode::Light => theme::apply_mode(hwnd, ThemeMode::Light),
        ThemeMode::Dark => theme::apply_mode(hwnd, ThemeMode::Dark),
        ThemeMode::System => unreachable!("Previews must request an explicit mode"),
    }
    assert_eq!(
        theme::is_dark(hwnd), mode == ThemeMode::Dark,
        "Windows accessibility settings may override the requested theme"
    );
}

fn verify_main_layout(toolbar: &toolbar::Toolbar, tab: HWND, list: HWND, slot: usize) {
    use windows::Win32::UI::Controls::{
        TB_BUTTONCOUNT, TB_GETITEMRECT, TCM_GETITEMCOUNT, TCM_GETITEMRECT,
    };
    unsafe {
        let count = |hwnd, msg| SendMessageW(hwnd, msg, WPARAM(0), LPARAM(0)).0;
        assert_eq!(count(tab, TCM_GETITEMCOUNT), 8);
        assert_eq!(count(tab, TCM_GETCURSEL), slot as isize);
        assert!(count(list, LVM_GETITEMCOUNT) > 0);
        let mut bar = RECT::default();
        let mut search = RECT::default();
        let mut tabs = RECT::default();
        let mut body = RECT::default();
        GetWindowRect(toolbar.toolbar, &mut bar).unwrap();
        GetWindowRect(toolbar.search, &mut search).unwrap();
        GetWindowRect(tab, &mut tabs).unwrap();
        GetWindowRect(list, &mut body).unwrap();
        assert!(search.right > search.left && search.bottom > search.top);
        assert!(bar.right <= search.left || bar.bottom <= search.top, "Search overlaps commands");
        assert!(bar.bottom <= tabs.top && search.bottom <= tabs.top, "Header overlaps tabs");
        assert!(body.top > tabs.top && body.bottom <= tabs.bottom + 1);
        let commands = count(toolbar.toolbar, TB_BUTTONCOUNT);
        assert!(commands >= 6);
        for (control, message, items) in [
            (toolbar.toolbar, TB_GETITEMRECT, commands),
            (tab, TCM_GETITEMRECT, 8),
        ] {
            let mut client = RECT::default();
            GetClientRect(control, &mut client).unwrap();
            for i in 0..items {
                let mut rect = RECT::default();
                let result = SendMessageW(
                    control, message, WPARAM(i as usize), LPARAM(&mut rect as *mut _ as isize),
                );
                assert_ne!(result.0, 0);
                assert!(
                    rect.left >= -2 && rect.top >= -2 && rect.right <= client.right + 2
                        && rect.bottom <= client.bottom + 2,
                    "Clipped item {i} in {control:?}: {rect:?} vs {client:?}"
                );
            }
        }
    }
}

/// In these examples the two switches are always in opposite states.
/// Their localized captions may change both width and position when toggled.
fn switch_bounds(root: HWND, bar: HWND, active: bool) -> [RECT; 2] {
    use crate::gui::ids::{IDC_TOOLBAR, IDM_TRAY_ENABLENOTIFICATIONS_CHK, IDM_TRAY_START};
    use windows::Win32::UI::Controls::{
        HIMAGELIST, ImageList_GetIconSize, TB_GETBITMAP, TB_GETBUTTONTEXTW, TB_GETIMAGELIST,
        TB_GETRECT,
    };
    let (_, origin) = child_bounds(root, IDC_TOOLBAR);
    let buttons = [
        (IDM_TRAY_START, active, if active { "toolbar.protection_on" } else { "toolbar.protection_off" }),
        (IDM_TRAY_ENABLENOTIFICATIONS_CHK, !active,
            if active { "toolbar.notifications_off" } else { "toolbar.notifications_on" }),
    ];
    buttons.map(|(id, checked, key)| unsafe {
        assert_eq!(toolbar::is_checked(bar, id), checked, "Wrong state for {key}");
        let command = WPARAM(id as usize);
        let mut rect = RECT::default();
        let ok = SendMessageW(bar, TB_GETRECT, command, LPARAM(&mut rect as *mut _ as isize));
        assert_ne!(ok.0, 0, "Missing switch {key}");
        // The test owns this control and does not pump commands between calls.
        let len = SendMessageW(bar, TB_GETBUTTONTEXTW, command, LPARAM(0)).0;
        assert!((1..4096).contains(&len), "Missing caption for {key}");
        let mut text = vec![0u16; len as usize + 1];
        assert_eq!(
            SendMessageW(bar, TB_GETBUTTONTEXTW, command, LPARAM(text.as_mut_ptr() as isize)).0,
            len,
        );
        text.truncate(len as usize);
        assert_eq!(String::from_utf16_lossy(&text), rust_i18n::t!(key).to_string());
        let mut icon_width = 0;
        if SendMessageW(bar, TB_GETBITMAP, command, LPARAM(0)).0 >= 0 {
            let images = HIMAGELIST(SendMessageW(bar, TB_GETIMAGELIST, WPARAM(0), LPARAM(0)).0);
            let mut icon_height = 0;
            assert!(ImageList_GetIconSize(images, Some(&mut icon_width), Some(&mut icon_height)).as_bool());
            assert!(icon_width > 0 && icon_height <= rect.bottom - rect.top);
        }
        check_caption(bar, &rect, i32::from(id), &text, icon_width);
        rect.left += origin.left;
        rect.right += origin.left;
        rect.top += origin.top;
        rect.bottom += origin.top;
        rect
    })
}

/// Compare the dominant interior fill, so a changed caption, icon or thin
/// border alone cannot pass as a change of the switch background.
fn switch_fill(image: &image::RgbImage, rect: RECT) -> [u8; 3] {
    let dx = (rect.right - rect.left) / 12;
    let dy = (rect.bottom - rect.top) / 6;
    assert!(dx > 0 && dy > 0 && rect.left >= 0 && rect.top >= 0);
    assert!(rect.right <= image.width() as i32 && rect.bottom <= image.height() as i32);
    let mut fills = std::collections::HashMap::new();
    let mut area = 0;
    for y in rect.top + dy..rect.bottom - dy {
        for x in rect.left + dx..rect.right - dx {
            let rgb = image.get_pixel(x as u32, y as u32).0;
            *fills.entry(rgb).or_insert(0) += 1;
            area += 1;
        }
    }
    let (fill, pixels) = fills.into_iter().max_by_key(|(_, n)| *n).unwrap();
    assert!(pixels * 4 >= area, "No substantial switch fill: {pixels}/{area} at {rect:?}");
    fill
}

// Relay only the display notifications the STATIC test parent cannot
// implement. Never run the production creation, timer or command handlers.
unsafe extern "system" fn preview_list_proc(
    hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM, _: usize, _: usize,
) -> LRESULT {
    if msg == WM_NOTIFY && lparam.0 != 0 {
        let header = unsafe { &*(lparam.0 as *const NMHDR) };
        if header.code == NM_CUSTOMDRAW
            && matches!(header.idFrom as i32, IDC_APPS_PROFILE | IDC_NETWORK | IDC_LOG)
        {
            return unsafe { wnd_proc(hwnd, msg, wparam, lparam) };
        }
    }
    unsafe { windows::Win32::UI::Shell::DefSubclassProc(hwnd, msg, wparam, lparam) }
}

const NORMAL_WINDOW: (i32, i32) = (1320, 710);

enum PagePreview {
    Normal,
    Families,
    Compact,
    Empty,
    Wide,
}

fn preview(slot: usize, locale: &str, mode: ThemeMode) -> image::RgbImage {
    preview_page(slot, locale, mode, PagePreview::Normal)
}

/// Start with real content fitted at the normal size. Resize through the
/// production layout path, without repopulating the list or saving settings.
fn check_wide_apps(hwnd: HWND, state: &WndState, list: HWND) {
    const WIDE_WINDOW: (i32, i32) = (2536, 900);
    const PATH_COLUMN: usize = 2;
    let count = listview_column_count(list) as usize;
    let resize = |(width, height)| {
        unsafe {
            SetWindowPos(
                hwnd, HWND::default(), 0, 0, width, height,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            ).unwrap();
        }
        on_size(hwnd);
        let mut bounds = RECT::default();
        unsafe { GetWindowRect(hwnd, &mut bounds).unwrap() };
        assert_eq!((bounds.right - bounds.left, bounds.bottom - bounds.top), (width, height));
    };
    select_only_row(list, 1);
    let selected_path = listview_item_text(list, 1, PATH_COLUMN as i32).unwrap();
    let inspect = |stage: &str, order: &[i32], wide: bool| {
        // At 96 DPI capture returns native pixels. GetClientRect excludes
        // the list's border and any vertical scrollbar, unlike the tab rect.
        let layout = ColumnLayout::capture(list, count, 96).unwrap();
        assert_eq!(layout.order, order, "{stage}: column order changed");
        assert_eq!(selected_rows(list, -1), [1], "{stage}: selection changed");
        assert_eq!(
            listview_item_text(list, 1, PATH_COLUMN as i32).as_deref(),
            Some(selected_path.as_str()), "{stage}: selected application changed"
        );
        if wide {
            let mut client = RECT::default();
            unsafe { GetClientRect(list, &mut client).unwrap() };
            let width = client.right - client.left;
            let total = layout.widths.iter().sum::<i32>();
            assert!(width > 2300, "{stage}: list did not grow with the window");
            assert!(
                (total - width).abs() <= 1,
                "{stage}: columns {:?} occupy {total}px of {width}px", layout.widths
            );
        }
        layout
    };

    let normal = inspect("initial", &crate::gui::column_layout::APPS_ORDER, false);
    resize(WIDE_WINDOW);
    let expanded = inspect("first resize", &normal.order, true);
    autosize_listview_slot(state, 0);
    let measured = inspect("content fit", &normal.order, true);
    assert_eq!(expanded, measured, "cached resize differs from fresh measurement");
    resize(NORMAL_WINDOW);
    assert_eq!(inspect("shrink", &normal.order, false), normal);

    // Simulate an in-memory saved layout with a reordered publisher and
    // a manual path width. The other columns must absorb the spare space.
    let mut custom = normal.clone();
    custom.order.swap(1, 2);
    custom.widths[PATH_COLUMN] += 53;
    custom.apply(list, count, 96);
    let mut manual = vec![false; count];
    manual[PATH_COLUMN] = true;
    state.app.settings.borrow_mut().manual_columns[0] = manual;
    autosize_listview_slot(state, 0);
    resize(WIDE_WINDOW);
    let pinned = inspect("manual resize", &custom.order, true);
    assert_eq!(pinned.widths[PATH_COLUMN], custom.widths[PATH_COLUMN]);
    resize(NORMAL_WINDOW);
    let shrunk = inspect("manual shrink", &custom.order, false);
    assert_eq!(shrunk.widths[PATH_COLUMN], custom.widths[PATH_COLUMN]);

    // Render the ordinary automatic layout, not the temporary custom order.
    state.app.settings.borrow_mut().manual_columns[0].clear();
    normal.apply(list, count, 96);
    autosize_listview_slot(state, 0);
    resize(WIDE_WINDOW);
    assert_eq!(inspect("replay", &normal.order, true), measured);
}

/// A valid shell image index can still be transparent. Inspect only the
/// native icon rectangle, excluding the checkbox, row label and group header.
fn check_row_icons(root: HWND, id: i32, image: &image::RgbImage) {
    use windows::Win32::UI::Controls::{LVIR_ICON, LVM_GETITEMRECT};
    let (list, bounds) = child_bounds(root, id);
    let rows = unsafe { SendMessageW(list, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0;
    let mut inspected = 0;
    for row in 0..rows {
        let mut rect = RECT { left: LVIR_ICON as i32, ..Default::default() };
        let ok = unsafe {
            SendMessageW(list, LVM_GETITEMRECT, WPARAM(row as usize), LPARAM(&mut rect as *mut _ as isize))
        };
        assert_ne!(ok.0, 0, "Missing icon bounds for list {id}, row {row}");
        if rect.top < 0 || bounds.top + rect.bottom > bounds.bottom {
            continue;
        }
        let width = rect.right - rect.left;
        let height = rect.bottom - rect.top;
        assert!(width > 4 && height > 4, "Empty icon slot {id}, row {row}: {rect:?}");
        let mut colors = std::collections::HashMap::new();
        for y in rect.top..rect.bottom {
            for x in rect.left..rect.right {
                let rgb = image.get_pixel((bounds.left + x) as u32, (bounds.top + y) as u32).0;
                *colors.entry(rgb).or_insert(0) += 1;
            }
        }
        let (&base, _) = colors.iter().max_by_key(|(_, count)| **count).unwrap();
        let contrast: i32 = colors.into_iter()
            .filter(|(rgb, _)| rgb.iter().zip(base).any(|(&a, b)| a.abs_diff(b) >= 24))
            .map(|(_, count)| count).sum();
        assert!(contrast * 12 >= width * height,
            "Invisible icon in list {id}, row {row}: {contrast} contrasting pixels in {rect:?}");
        inspected += 1;
    }
    assert!(inspected > 0, "No visible icon slots in list {id}");
}

/// The mixed parent must contain a dash inside the native checkbox.
fn check_partial_checkbox(root: HWND, image: &image::RgbImage) {
    use crate::gui::listview_groups::GROUP_APP_MIXED;
    use windows::Win32::Graphics::Gdi::{COLOR_HIGHLIGHT, GetSysColor};
    use windows::Win32::UI::Controls::{LVIR_ICON, LVM_GETITEMRECT};
    let (list, bounds) = child_bounds(root, IDC_APPS_PROFILE);
    let count = unsafe { SendMessageW(list, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0 as i32;
    let row = (0..count).find(|&i| listview_item_group(list, i) == Some(GROUP_APP_MIXED)).unwrap();
    let mut icon = RECT { left: LVIR_ICON as i32, ..Default::default() };
    let ok = unsafe {
        SendMessageW(list, LVM_GETITEMRECT, WPARAM(row as usize), LPARAM(&mut icon as *mut _ as isize))
    };
    assert_ne!(ok.0, 0);
    let [r, g, b, _] = unsafe { GetSysColor(COLOR_HIGHLIGHT) }.to_le_bytes();
    let right = bounds.left + icon.left - scale_dpi(4, unsafe { GetDpiForWindow(list) });
    let center = bounds.top + (icon.top + icon.bottom) / 2;
    let pixels = (center - 2..=center + 2).flat_map(|y| (right - 13..right - 2).map(move |x| (x, y)))
        .filter(|&(x, y)| image.get_pixel(x as u32, y as u32).0 == [r, g, b])
        .count();
    assert!(pixels >= 8, "Mixed checkbox not painted: {pixels} pixels at {icon:?}");
}

/// Check actual native pixels, independently of the custom-draw return value.
/// Each third of the visible row must have the fill, including empty cells.
fn check_connection_rows(root: HWND, image: &image::RgbImage, mode: ThemeMode) {
    use windows::Win32::UI::Controls::{LVIR_BOUNDS, LVM_GETITEMRECT};
    let (list, bounds) = child_bounds(root, IDC_NETWORK);
    let tint = if mode == ThemeMode::Dark { [24, 60, 97] } else { [224, 239, 255] };
    assert_eq!(unsafe { SendMessageW(list, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0, 8);
    for row in 0..8 {
        let mut rect = RECT { left: LVIR_BOUNDS as i32, ..Default::default() };
        let ok = unsafe {
            SendMessageW(list, LVM_GETITEMRECT, WPARAM(row), LPARAM(&mut rect as *mut _ as isize))
        };
        assert_ne!(ok.0, 0);
        let left = (bounds.left + rect.left).max(bounds.left);
        let right = (bounds.left + rect.right).min(bounds.right);
        let top = bounds.top + rect.top + 1;
        let bottom = bounds.top + rect.bottom - 1;
        assert!(right > left && bottom > top);
        // Includes an unmetered peer on row 2 and a metered loopback on row 5.
        let highlighted = matches!(row, 0 | 2 | 6 | 7);
        for part in 0..3 {
            let x0 = left + (right - left) * part / 3;
            let x1 = left + (right - left) * (part + 1) / 3;
            let mut hits = 0;
            for y in top..bottom {
                for x in x0..x1 {
                    hits += i32::from(image.get_pixel(x as u32, y as u32).0 == tint);
                }
            }
            let area = (x1 - x0) * (bottom - top);
            assert!(
                if highlighted { hits * 2 > area } else { hits * 100 < area },
                "{mode:?} connection row {row}, third {part}: {hits}/{area} pixels tinted"
            );
        }
    }
}

// Sample the native child controls at their actual positions, including reordered columns.
fn check_page_hover(root: &TestWindow, controls: &[HWND], tab: HWND, list: HWND, slot: usize) {
    use windows::Win32::UI::Controls::{HDM_GETITEMRECT, LVM_GETHEADER, TCM_GETITEMRECT, WM_MOUSELEAVE};
    use windows::Win32::UI::WindowsAndMessaging::WM_MOUSEMOVE;
    let header = HWND(unsafe { SendMessageW(list, LVM_GETHEADER, WPARAM(0), LPARAM(0)) }.0);
    let sample = |control, message, index| unsafe {
        let mut rect = RECT::default();
        let ptr = LPARAM(&mut rect as *mut _ as isize);
        assert_ne!(SendMessageW(control, message, WPARAM(index), ptr).0, 0);
        let mut pixel = POINT { x: rect.left + 4, y: rect.top + 4 };
        assert!(ClientToScreen(control, &mut pixel).as_bool());
        assert!(ScreenToClient(root.0, &mut pixel).as_bool());
        let color = |image: &image::RgbImage| image.get_pixel(pixel.x as u32, pixel.y as u32).0;
        let x = (rect.left + rect.right) / 2;
        let y = (rect.top + rect.bottom) / 2;
        SendMessageW(control, WM_MOUSEMOVE, WPARAM(0), LPARAM((x | (y << 16)) as isize));
        let hot = color(&render(root, controls));
        SendMessageW(control, WM_MOUSELEAVE, WPARAM(0), LPARAM(0));
        let idle = color(&render(root, controls));
        assert_ne!(hot, idle, "No hover feedback on {}: {control:?}", MAIN_PAGES[slot]);
        (hot, idle)
    };
    let tab_colors = sample(tab, TCM_GETITEMRECT, (slot + 5) % MAIN_PAGES.len());
    let column = if slot == 0 { crate::gui::column_layout::APPS_ORDER[2] as usize } else { 0 };
    let header_colors = sample(header, HDM_GETITEMRECT, column);
    assert_eq!(header_colors, tab_colors, "{}", MAIN_PAGES[slot]);
}

fn preview_page(slot: usize, locale: &str, mode: ThemeMode, page: PagePreview) -> image::RgbImage {
    let empty = matches!(page, PagePreview::Empty);
    let state = sample_state(locale, mode);
    let grouped = matches!(page, PagePreview::Families);
    if grouped {
        sample_families(&state, locale == "zh-CN");
        state.expanded_families.borrow_mut().insert(r"C:\AskWall-Preview\Desktop".into());
        state.app.settings.borrow_mut().highlight_invalid = false;
    }
    let compact = matches!(page, PagePreview::Compact);
    if compact { state.app.settings.borrow_mut().autosize_columns = false; }
    let (width, height) = if compact { (1010, 796) } else { NORMAL_WINDOW };
    let window = TestWindow::new();
    let hwnd = window.0;
    unsafe {
        SetWindowTextW(hwnd, w!("")).unwrap();
        MoveWindow(hwnd, 0, 0, width, height, false).unwrap();
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, &state as *const _ as isize);
    }
    attach_main_menu(hwnd).unwrap();
    let toolbar = toolbar::create(hwnd, 96).unwrap();
    let tab = create_tab_control(hwnd).unwrap();
    insert_tabs(tab).unwrap();
    let list = window.listview(TAB_LISTVIEW_IDS[slot]);
    let status = create_status_bar(hwnd).unwrap();
    state.toolbar.set(toolbar.toolbar);
    state.search.set(toolbar.search);
    state.tab.set(tab);
    state.listviews[slot].set(list);
    state.status.set(status);
    let font = font::load_message_font();
    state.font.set(font);
    font::apply_recursive(hwnd, font);
    if grouped || matches!(slot, 6 | 7) {
        assert!(unsafe {
            windows::Win32::UI::Shell::SetWindowSubclass(hwnd, Some(preview_list_proc), 1, 0)
        }.as_bool());
    }
    apply_preview_theme(hwnd, mode);
    unsafe {
        SendMessageW(tab, TCM_SETCURSEL, WPARAM(slot), LPARAM(0));
        let _ = ShowWindow(list, SW_SHOWNA);
    }
    state.protection.set(Some(false));
    toolbar::set_switches(toolbar.toolbar, Some(false), true, false);
    on_size(hwnd);
    state.initializing.set(false);
    // Do not call on_create or on_tab_change. No system inventory, network
    // snapshot, notification timers or real settings are needed for painting.
    match slot {
        0 => populate_apps_tab(&state),
        1 => populate_services_tab(&state),
        2 => populate_uwp_tab(&state),
        3 | 4 => populate_internal_rules(&state, TAB_LISTVIEW_IDS[slot]),
        5 => populate_user_rules(&state),
        6 => populate_connections_tab(&state),
        7 => populate_log_tab(&state),
        _ => unreachable!(),
    }
    update_item_count(&state, slot);
    let sample = match locale {
        "zh-CN" => "示例数据",
        "zh-TW" => "範例資料",
        "ja" => "サンプルデータ",
        "ko" => "예시 데이터",
        "de" => "Beispieldaten",
        "fr" => "Données de démonstration",
        "es" => "Datos de ejemplo",
        "ru" => "Пример данных",
        _ => "Sample data",
    };
    let status_label = |key: &str| format!(
        "AskWall V{} · {sample} · {}", env!("CARGO_PKG_VERSION"), rust_i18n::t!(key)
    );
    let status_text = status_label("status.filters_disabled");
    set_status_text(status, 0, &status_text);
    verify_main_layout(&toolbar, tab, list, slot);
    if locale == "zh-CN" {
        use windows::Win32::UI::Controls::TB_GETROWS;
        assert_eq!(unsafe { SendMessageW(toolbar.toolbar, TB_GETROWS, WPARAM(0), LPARAM(0)) }.0, 1);
        let (_, bar) = child_bounds(hwnd, crate::gui::ids::IDC_TOOLBAR);
        let (_, search) = child_bounds(hwnd, IDC_SEARCH);
        assert!(bar.right <= search.left && search.top < bar.bottom, "Search moved below the toolbar");
    }
    if empty {
        assert_eq!(slot, 7);
        state.event_log.borrow_mut().clear();
        state.rows_dirty[7].set(true);
        populate_log_tab(&state);
        update_item_count(&state, 7);
        assert_eq!(unsafe { SendMessageW(list, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0, 0);
    }
    if slot == 0 && !grouped {
        let layout = ColumnLayout::capture(list, listview_column_count(list) as usize, 96).unwrap();
        assert_eq!(layout.order, crate::gui::column_layout::APPS_ORDER);
        assert!(listview_item_text(list, 0, 6).is_some_and(|value| !value.is_empty()));
        let count = unsafe { SendMessageW(list, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0 as i32;
        for row in 0..count {
            let name = listview_item_text(list, row, 0).unwrap();
            let path = listview_item_text(list, row, 2).unwrap();
            let path = Path::new(&path);
            let file = path.file_name().unwrap().to_str().unwrap();
            assert_eq!(name, state.app_inventory.borrow()[path].display_name(file));
            if file == "AtlasBrowser.exe" { assert_eq!(name, "Atlas Browser"); }
            if file == "RemoteSupport.exe" { assert_eq!(name, file); }
        }
    }
    if matches!(page, PagePreview::Wide) {
        assert_eq!(slot, 0);
        check_wide_apps(hwnd, &state, list);
        verify_main_layout(&toolbar, tab, list, slot);
    }
    let controls = [toolbar.toolbar, toolbar.search, tab, list, status];
    if matches!(page, PagePreview::Normal) && locale == "zh-CN" {
        check_page_hover(&window, &controls, tab, list, slot);
    }
    let initial = switch_bounds(hwnd, toolbar.toolbar, false);
    let original = render(&window, &controls);
    if grouped { check_partial_checkbox(hwnd, &original); }
    if matches!(slot, 1 | 2 | 6) {
        check_row_icons(hwnd, TAB_LISTVIEW_IDS[slot], &original);
    }
    if slot == 6 {
        check_connection_rows(hwnd, &original, mode);
    }
    if slot == 0 && matches!(locale, "zh-CN" | "en") {
        // Display-only state: no WM_COMMAND, filtering or settings changes.
        toolbar::set_switches(toolbar.toolbar, Some(true), false, false);
        set_status_text(status, 0, &status_label("status.filters_enabled"));
        on_size(hwnd);
        verify_main_layout(&toolbar, tab, list, slot);
        let toggled = switch_bounds(hwnd, toolbar.toolbar, true);
        let changed = render(&window, &controls);
        toolbar::set_switches(toolbar.toolbar, Some(false), true, false);
        set_status_text(status, 0, &status_text);
        on_size(hwnd);
        let restored = switch_bounds(hwnd, toolbar.toolbar, false);
        assert_eq!(restored, initial, "Switch layout did not return to its initial size");
        for (before, after) in initial.into_iter().zip(toggled) {
            let a = switch_fill(&original, before);
            let b = switch_fill(&changed, after);
            assert!(
                a.into_iter().zip(b).any(|(x, y)| x.abs_diff(y) >= 12),
                "{locale} {mode:?} switch background changed too little: {a:?} vs {b:?}"
            );
        }
    }
    // Activity has a sequence number in column zero, then the executable.
    let name_column = if slot == 7 { 1 } else { 0 };
    if empty {
        state.app.settings.borrow_mut().enable_ui_log = true;
        redraw_listview(list);
    } else {
        let first = listview_item_text(list, 0, name_column).unwrap();
        assert!(!first.is_empty());
        set_subitem(list, 0, name_column, "");
    }
    let cleared = render(&window, &controls);
    check_text_rendered(&original, &cleared);
    let original = with_main_menu(hwnd, &toolbar, mode, original);
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
    }
    drop(window);
    unsafe {
        let _ = DeleteObject(font);
    }
    original
}

fn check_text_rendered(original: &image::RgbImage, cleared: &image::RgbImage) {
    assert_eq!(original.dimensions(), cleared.dimensions());
    let changed = original
        .pixels()
        .zip(cleared.pixels())
        .filter(|(a, b)| a != b)
        .count();
    assert!(changed > 25, "The native control did not print its text offscreen");
}

fn child_bounds(dialog: HWND, id: i32) -> (HWND, RECT) {
    use windows::Win32::UI::WindowsAndMessaging::GetDlgItem;
    let child = unsafe { GetDlgItem(dialog, id) };
    assert_ne!(child.0, 0, "missing dialog control {id}");
    let mut rect = RECT::default();
    unsafe { GetWindowRect(child, &mut rect) }.unwrap();
    let mut origin = POINT { x: rect.left, y: rect.top };
    assert!(unsafe { ScreenToClient(dialog, &mut origin) }.as_bool());
    rect.right += origin.x - rect.left;
    rect.bottom += origin.y - rect.top;
    rect.left = origin.x;
    rect.top = origin.y;
    (child, rect)
}

fn check_single_line(control: HWND, bounds: &RECT, id: i32) {
    check_label_lines(control, bounds, id, 1);
}

fn check_label_lines(control: HWND, bounds: &RECT, id: i32, expected_lines: usize) {
    use windows::Win32::UI::WindowsAndMessaging::GetWindowTextLengthW;

    let locale = rust_i18n::locale().to_string();
    let len = unsafe { GetWindowTextLengthW(control) };
    assert!(len > 0, "{locale} control {id} has no caption");
    let mut text = vec![0u16; len as usize + 1];
    assert_eq!(unsafe { GetWindowTextW(control, &mut text) }, len);
    text.truncate(len as usize);
    let caption = String::from_utf16_lossy(&text);
    assert_eq!(caption.lines().count(), expected_lines, "{locale} [{id}] {caption:?}");
    let mut row = *bounds;
    row.bottom = row.top + (bounds.bottom - bounds.top) / expected_lines as i32;
    for line in caption.lines() {
        let chars = line.encode_utf16().collect::<Vec<_>>();
        check_caption(control, &row, id, &chars, 0);
    }
}

fn check_caption(control: HWND, bounds: &RECT, id: i32, text: &[u16], icon_width: i32) {
    use windows::Win32::Foundation::SIZE;
    use windows::Win32::Graphics::Gdi::{GetDC, GetTextExtentPoint32W, HGDIOBJ, ReleaseDC};
    use windows::Win32::UI::WindowsAndMessaging::WM_GETFONT;
    let locale = rust_i18n::locale().to_string();
    let mut size = SIZE::default();
    unsafe {
        let font = SendMessageW(control, WM_GETFONT, WPARAM(0), LPARAM(0)).0;
        assert_ne!(font, 0, "missing font for {locale} control {id}");
        let dc = GetDC(control);
        assert!(!dc.is_invalid());
        let old = SelectObject(dc, HGDIOBJ(font));
        if !old.is_invalid() {
            let _ = GetTextExtentPoint32W(dc, text, &mut size);
            SelectObject(dc, old);
        }
        ReleaseDC(control, dc);
    }
    let caption = String::from_utf16_lossy(text);
    assert!(!caption.contains(['\r', '\n']), "{locale} [{id}] multiline label");
    let (w, h) = (bounds.right - bounds.left, bounds.bottom - bounds.top);
    eprintln!("{locale} [{id}] {caption:?} text={}x{} control={w}x{h}", size.cx, size.cy);
    assert!(
        size.cx > 0 && size.cy > 0 && size.cx + icon_width + 8 <= w && size.cy <= h,
        "{locale} [{id}] {caption:?} needs {}x{} px with horizontal padding, got {w}x{h}",
        size.cx + icon_width + 8, size.cy,
    );
}

fn check_dialog_frame(dialog: HWND, prompt: bool) {
    use windows::Win32::UI::WindowsAndMessaging::{GetDlgItem, MapDialogRect};
    let locale = rust_i18n::locale().to_string();
    let mut client = RECT::default();
    let mut expected = RECT { left: 12, top: 12, right: 50, bottom: 15 };
    let grouped = prompt && unsafe { GetDlgItem(dialog, 1220) }.0 != 0;
    let (right, bottom) = if grouped { (360, 232) } else if prompt { (280, 141) } else { (458, 270) };
    let mut size = RECT { right, bottom, ..Default::default() };
    let mut gap = RECT { right: 5, ..Default::default() };
    unsafe {
        GetClientRect(dialog, &mut client).unwrap();
        MapDialogRect(dialog, &mut expected).unwrap();
        MapDialogRect(dialog, &mut size).unwrap();
        MapDialogRect(dialog, &mut gap).unwrap();
    }
    assert!((client.right - size.right).abs() <= 2, "{locale} dialog width {client:?}");
    assert!((client.bottom - size.bottom).abs() <= 2, "{locale} dialog height {client:?}");
    // The IDs mirror the two production templates in assets/amwall.rc.
    let ids = if prompt { [2, 1] } else { [1, 2] };
    let actions = ids.map(|id| {
        let (button, rect) = child_bounds(dialog, id);
        check_single_line(button, &rect, id);
        assert!(
            (rect.right - rect.left - expected.right).abs() <= 2
                && (rect.bottom - rect.top - expected.bottom).abs() <= 2,
            "{locale} button {id} must be 50×15 DLU: {rect:?}"
        );
        rect
    });
    // The template order is deliberate. Do not silently accept a reversal
    // of the primary and secondary commands by sorting their rectangles.
    assert!((actions[1].top - actions[0].top).abs() <= 2, "{locale} button alignment: {actions:?}");
    let spacing = actions[1].left - actions[0].right;
    assert!((spacing - gap.right).abs() <= 1, "{locale} action gap {spacing}px");
    eprintln!("{locale} prompt={prompt} actions={actions:?} gap={spacing}px");
    let (_, first) = child_bounds(dialog, if prompt { 1203 } else { 1541 });
    assert!((first.left - expected.left).abs() <= 2, "{locale} left margin");
    assert!((client.right - actions[1].right - expected.left).abs() <= 2, "{locale} right margin");
    assert!((client.bottom - actions[1].bottom - expected.top).abs() <= 2, "{locale} bottom margin");
    assert!(actions[0].left >= first.left - 2);
    if !prompt {
        assert!((first.top - expected.top).abs() <= 2);
        assert!(actions[0].top >= first.bottom + 4, "{locale} actions overlap navigation");
        return;
    }
    let (_, timer) = child_bounds(dialog, 1202);
    assert!((timer.left - first.left).abs() <= 2);
    assert!((timer.top - actions[0].top).abs() <= 2);
    assert!(timer.right + gap.right <= actions[0].left, "{locale} countdown overlaps actions");
    let content = &[1203, 1210, 1205, 1200, 1201, 1204];
    let mut previous_bottom = 0;
    for &id in content {
        let (control, rect) = child_bounds(dialog, id);
        if matches!(id, 1203 | 1204) {
            check_single_line(control, &rect, id);
        }
        assert!(rect.top >= previous_bottom + 2, "{locale} overlapping control {id}");
        assert!(rect.left >= 0 && rect.right <= client.right, "{locale} control {id}");
        // Endpoint and path values follow a separate label in the same row.
        let label = match id {
            1210 => {
                let (_, icon) = child_bounds(dialog, 1211);
                let (_, caption) = child_bounds(dialog, 1209);
                assert!(icon.left > caption.right && icon.right < rect.left);
                assert!((icon.top - rect.top).abs() <= 2);
                Some(1209)
            }
            1200 => Some(1206),
            1205 => Some(1208),
            1201 => Some(1207),
            _ => None,
        };
        let left = if let Some(label) = label {
            let (name, field) = child_bounds(dialog, label);
            check_single_line(name, &field, label);
            assert!(field.right < rect.left, "{locale} field {id} overlaps label");
            assert!((field.top - rect.top).abs() <= 2, "{locale} field {id} baseline");
            field.left
        } else {
            rect.left
        };
        assert!((left - expected.left).abs() <= 2, "{locale} left inset {id}: {rect:?}");
        previous_bottom = rect.bottom;
    }
    assert!(actions[0].top >= previous_bottom + 4, "{locale} text overlaps actions");
    if grouped {
        let (_, hint) = child_bounds(dialog, 1204);
        let (_, header) = child_bounds(dialog, 1201);
        let mut bottom = header.bottom;
        for index in 0..5 {
            let (_, check) = child_bounds(dialog, 1220 + index);
            let (name, path) = child_bounds(dialog, 1230 + index);
            let (address, remote) = child_bounds(dialog, 1240 + index);
            assert!(check.top > bottom && check.right < path.left && path.right < remote.left);
            assert!(path.top == check.top && path.top == remote.top && remote.bottom < hint.top);
            check_single_line(name, &path, 1230 + index);
            check_single_line(address, &remote, 1240 + index);
            bottom = remote.bottom;
        }
    }
}

fn check_picker(page: HWND, index: usize, mode: ThemeMode) {
    use windows::Win32::UI::WindowsAndMessaging::{CB_GETCOUNT, CB_GETCURSEL};
    let locale = rust_i18n::locale().to_string();
    let (label_id, id) = if index == 0 { (728, 725) } else { (916, 915) };
    let (_, label) = child_bounds(page, label_id);
    let (combo, mut bounds) = child_bounds(page, id);
    assert!((bounds.top - label.top).abs() <= 2 && bounds.left >= label.right + 2);
    bounds.right -= bounds.bottom - bounds.top; // native drop-down arrow
    check_single_line(combo, &bounds, id);
    let count = unsafe { SendMessageW(combo, CB_GETCOUNT, WPARAM(0), LPARAM(0)) }.0;
    let selected = unsafe { SendMessageW(combo, CB_GETCURSEL, WPARAM(0), LPARAM(0)) }.0;
    if index == 1 {
        assert_eq!(count, 3, "{locale} theme selection must expose all modes");
        assert_eq!(selected, if mode == ThemeMode::Dark { 2 } else { 1 });
    } else {
        assert_eq!(count as usize, crate::languages::SUPPORTED.len() + 1);
        assert_eq!(selected, 0, "{locale} new settings must follow Windows");
        let system = rust_i18n::t!("rc_general.system_language");
        for (index, expected_name) in std::iter::once(system.as_ref())
            .chain(crate::languages::SUPPORTED.iter().map(|&(_, name)| name))
            .enumerate()
        {
            use windows::Win32::UI::WindowsAndMessaging::{CB_GETLBTEXT, CB_GETLBTEXTLEN};
            let len = unsafe { SendMessageW(combo, CB_GETLBTEXTLEN, WPARAM(index), LPARAM(0)) }.0;
            assert!((1..256).contains(&len), "{locale} language option {index}");
            let mut text = vec![0u16; len as usize + 1];
            let n = unsafe {
                SendMessageW(combo, CB_GETLBTEXT, WPARAM(index), LPARAM(text.as_mut_ptr() as isize))
            }.0;
            assert!((1..=len).contains(&n));
            text.truncate(n as usize);
            assert_eq!(String::from_utf16_lossy(&text), expected_name);
            check_caption(combo, &bounds, 725, &text, 0);
        }
    }
}

fn visible_controls(parent: HWND) -> Vec<HWND> {
    use windows::Win32::UI::WindowsAndMessaging::{GetWindowLongW, GWL_STYLE, WS_VISIBLE};
    let mut controls = Vec::new();
    unsafe {
        let mut child = GetWindow(parent, GW_CHILD);
        while child.0 != 0 {
            // The owner stays hidden. Examine the control's own style.
            if GetWindowLongW(child, GWL_STYLE) as u32 & WS_VISIBLE.0 != 0 {
                controls.push(child);
            }
            child = GetWindow(child, GW_HWNDNEXT);
        }
    }
    assert!(!controls.is_empty());
    controls
}

fn settings_preview(index: usize, mode: ThemeMode) -> image::RgbImage {
    use windows::Win32::UI::WindowsAndMessaging::{
        GetDlgCtrlID, LB_GETCOUNT, LB_GETCURSEL, LB_GETITEMRECT, LB_GETTEXT, LB_GETTEXTLEN,
    };
    let owner = TestWindow::new();
    let (hwnd, page) = settings_dialog::hidden_settings_preview_for(owner.0, mode, index);
    let dialog = TestWindow(hwnd);
    check_dialog_frame(hwnd, false);
    let (nav, sidebar) = child_bounds(hwnd, 1541);
    let (placeholder, area) = child_bounds(hwnd, 1542);
    let (active, bounds) = child_bounds(hwnd, [201, 203, 204, 205, 206, 207][index]);
    assert_eq!(active, page);
    assert_eq!(bounds, area);
    assert!(sidebar.right < area.left && sidebar.top == area.top && sidebar.bottom == area.bottom);
    let (_, cancel) = child_bounds(hwnd, 2);
    assert!((area.right - cancel.right).abs() <= 2);
    for control in [hwnd, nav, page] {
        assert_eq!(theme::is_dark(control), mode == ThemeMode::Dark);
    }
    let mut controls = visible_controls(hwnd);
    assert!(controls.contains(&nav) && controls.contains(&page) && !controls.contains(&placeholder));
    assert_eq!(controls.len(), 4, "Only the active page, navigation and actions should be visible");
    // Measure all native list entries with the real owner-drawn insets.
    let mut nav_rows = Vec::new();
    unsafe {
        assert_eq!(SendMessageW(nav, LB_GETCOUNT, WPARAM(0), LPARAM(0)).0, 6);
        assert_eq!(SendMessageW(nav, LB_GETCURSEL, WPARAM(0), LPARAM(0)).0, index as isize);
        for row in 0..6 {
            let mut rect = RECT::default();
            let ptr = LPARAM(&mut rect as *mut _ as isize);
            assert_ne!(SendMessageW(nav, LB_GETITEMRECT, WPARAM(row), ptr).0, -1);
            assert!(rect.top >= 0 && rect.bottom <= sidebar.bottom - sidebar.top);
            let len = SendMessageW(nav, LB_GETTEXTLEN, WPARAM(row), LPARAM(0)).0;
            assert!((1..256).contains(&len));
            let mut text = vec![0u16; len as usize + 1];
            let n = SendMessageW(nav, LB_GETTEXT, WPARAM(row), LPARAM(text.as_mut_ptr() as isize)).0;
            assert!((1..=len).contains(&n));
            let inset = ((rect.bottom - rect.top) / 4).max(2);
            check_caption(nav, &rect, 1541, &text[..n as usize], inset);
            nav_rows.push(rect);
        }
    }
    if index < 2 {
        check_picker(page, index, mode);
    }
    // Render the page's actual controls in host coordinates, just as for
    // the standalone dialogs. Never print a cached inactive sibling.
    controls.retain(|&control| control != page);
    let mut fields = Vec::<RECT>::new();
    for control in visible_controls(page) {
        let id = unsafe { GetDlgCtrlID(control) };
        let (_, rect) = child_bounds(page, id);
        assert!(rect.left >= 0 && rect.top >= 0 && rect.right <= area.right - area.left + 1
            && rect.bottom <= area.bottom - area.top + 1, "Page {index} field {id}: {rect:?}");
        let group = matches!(id, 726 | 727 | 735 | 736 | 741 | 900..=906 | 908 | 910..=913);
        if !group {
            assert!(fields.iter().all(|r| r.right <= rect.left || r.left >= rect.right
                || r.bottom <= rect.top || r.top >= rect.bottom), "Overlapping field {id}: {rect:?}");
            fields.push(rect);
        }
        // Pickers, the color list and editable values have their own layout.
        if !matches!(id, 725 | 915 | 740 | 801 | 803 | 804) {
            let mut caption = rect;
            if !group && !matches!(id, 728 | 742 | 802 | 805 | 907 | 909 | 916) {
                caption.left += rect.bottom - rect.top; // checkbox or radio glyph
            }
            check_label_lines(control, &caption, id, if id == 907 { 2 } else { 1 });
        }
        controls.push(control);
    }
    let image = render(&dialog, &controls);
    let row_color = |r: RECT| {
        let y = sidebar.top + (r.top + r.bottom) / 2;
        image.get_pixel((sidebar.right - 4) as u32, y as u32).0
    };
    assert_ne!(row_color(nav_rows[index]), row_color(nav_rows[(index + 1) % 6]),
               "The selected category did not print");
    let label = child_bounds(page, [728, 916, 750, 760, 790, 800][index]).0;
    unsafe { SetWindowTextW(label, w!("")).unwrap() };
    check_text_rendered(&image, &render(&dialog, &controls));
    image
}

fn prompt_preview(mode: ThemeMode, grouped: bool) -> image::RgbImage {
    use windows::Win32::UI::Input::KeyboardAndMouse::GetFocus;
    let owner = TestWindow::new();
    let before = unsafe { GetFocus() };
    let (hwnd, label) = connect_dialog::hidden_prompt_preview(owner.0, grouped);
    let dialog = TestWindow(hwnd);
    apply_preview_theme(hwnd, mode);
    assert_eq!(unsafe { GetFocus() }, before, "Prompt stole keyboard focus");
    let controls = visible_controls(hwnd);
    assert!(controls.contains(&label));
    unsafe {
        let mut text = [0u16; 256];
        let len = GetWindowTextW(label, &mut text);
        assert_eq!(String::from_utf16_lossy(&text[..len as usize]), "203.0.113.42:443");
        let (path, _) = child_bounds(hwnd, 1200);
        let (mut start, mut end) = (0u32, u32::MAX);
        SendMessageW(
            path, windows::Win32::UI::Controls::EM_GETSEL,
            WPARAM(&mut start as *mut _ as usize), LPARAM(&mut end as *mut _ as isize),
        );
        assert_eq!(start, end, "The path should not be preselected");
    }
    check_dialog_frame(hwnd, true);
    let original = render(&dialog, &controls);
    unsafe { SetWindowTextW(label, w!("")).unwrap() };
    let cleared = render(&dialog, &controls);
    drop(dialog);
    // Reclaim the production close notification without ever dispatching
    // a command to the main window or starting a message loop.
    let mut msg = MSG::default();
    let closed = connect_dialog::WM_USER_CONNECT_PROMPT_CLOSED;
    for id in 1..=if grouped { 5 } else { 1 } {
        assert!(unsafe { PeekMessageW(&mut msg, owner.0, closed, closed, PM_REMOVE) }.as_bool());
        let event = crate::gui::msg_slab::take::<connect_dialog::PromptEvent>(msg.wParam.0).unwrap();
        assert_eq!(event.id, id);
    }
    check_text_rendered(&original, &cleared);
    original
}

#[test]
#[ignore = "Render owned dialogs offscreen with sample data in a new preview directory"]
fn render_auxiliary_preview() {
    use crate::gui::{app_properties, rule_editor};

    let pages = ["properties", "rule-general", "rule-addresses", "rule-apps", "rule-entry"];
    write_previews(&pages, |index, _, mode| {
        let owner = TestWindow::new();
        apply_preview_theme(owner.0, mode);
        let capture = |hwnd| {
            let root = TestWindow(hwnd);
            assert!(!unsafe { IsWindowVisible(hwnd) }.as_bool());
            assert_eq!(theme::is_dark(hwnd), mode == ThemeMode::Dark);
            let image = render(&root, &visible_controls(hwnd));
            if index == 0 {
                // Neither group interiors nor checkbox labels may expose a
                // different solid fill from the surrounding window.
                let background = image.get_pixel(2, 2);
                for id in [1104, 1105, 1106] {
                    let (_, r) = child_bounds(hwnd, id);
                    assert_eq!(image.get_pixel((r.left + 4) as u32, ((r.top + r.bottom) / 2) as u32),
                        background, "group {id} in {mode:?}");
                }
                for id in [1102, 1103] {
                    let (ctrl, mut r) = child_bounds(hwnd, id);
                    r.left += 22;
                    check_single_line(ctrl, &r, id);
                    let y = ((r.top + r.bottom) / 2) as u32;
                    assert_eq!(image.get_pixel((r.right - 4) as u32, y), background);
                    assert_eq!(image.get_pixel((r.right + 3) as u32, y), background);
                }
            }
            image
        };
        match index {
            0 => {
                let (_, mut app) = prompt_test_state();
                app.path = r"C:\AskWall-Preview\Example.exe".into();
                app_properties::preview(owner.0, app, capture)
            }
            _ => {
                let rule = build_endpoint_rule(
                    "Example", None, None, Some(6), Direction::Outbound, None,
                );
                rule_editor::preview(owner.0, rule, index - 1, capture)
            }
        }
    });
}

fn write_previews(
    pages: &[&str],
    mut capture: impl FnMut(usize, &str, ThemeMode) -> image::RgbImage,
) {
    static LOCALE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCALE_LOCK.lock().unwrap();
    let dir = output_directory();
    struct RestoreLocale(String);
    impl Drop for RestoreLocale {
        fn drop(&mut self) {
            rust_i18n::set_locale(&self.0);
        }
    }
    let _restore = RestoreLocale(rust_i18n::locale().to_string());
    assert_eq!(crate::languages::SUPPORTED.len(), 9);
    for &(locale, _) in crate::languages::SUPPORTED {
        rust_i18n::set_locale(locale);
        for (mode, suffix) in [(ThemeMode::Light, "light"), (ThemeMode::Dark, "dark")] {
            if mode == ThemeMode::Dark && !matches!(locale, "en" | "zh-CN") {
                continue;
            }
            // Keep one locale in memory, not a complete set of native bitmaps.
            let mut previews = Vec::with_capacity(pages.len());
            for (index, page) in pages.iter().enumerate() {
                let path = dir.join(format!("AskWall-{page}-{locale}-{suffix}.png"));
                assert!(!path.try_exists().unwrap(), "Use a fresh preview directory");
                eprintln!("Rendering {page}, {locale}, {suffix}");
                let image = capture(index, locale, mode);
                check_theme_surface(&image, mode);
                previews.push((path, image));
            }
            for (path, image) in previews {
                let mut file = fs::File::create_new(path).unwrap();
                image.write_to(&mut file, image::ImageFormat::Png).unwrap();
            }
        }
    }
}

fn check_theme_surface(image: &image::RgbImage, mode: ThemeMode) {
    // Sample independently of specific colors, fonts and DPI. Both a blank
    // bitmap and a light page accidentally labelled dark must fail.
    let (mut dark, mut light) = (0, 0);
    for pixel in image.pixels().step_by(19) {
        let [r, g, b] = pixel.0.map(u32::from);
        let brightness = (r + 2 * g + b) / 4;
        dark += usize::from(brightness < 118);
        light += usize::from(brightness > 145);
    }
    assert!(dark > 8 && light > 8, "Blank or unreadable preview");
    assert_eq!(dark > light, mode == ThemeMode::Dark, "Wrong background for {mode:?}");
}

fn check_main_preview_environment() {
    assert!(std::env::var_os("ASKWALL_PREVIEW_DIR").is_some());
    // The production icon cache probes file paths. Never probe a real
    // application's directory or let a redirect supply a real executable.
    assert_eq!(unsafe { GetDriveTypeW(w!("C:\\")) }, 3);
    assert_eq!(
        fs::symlink_metadata(r"C:\AskWall-Preview").unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

#[test]
#[ignore = "Requires an explicit ASKWALL_PREVIEW_DIR and an isolated GUI test process"]
fn render_apps_only_preview() {
    check_main_preview_environment();
    write_previews(&["apps", "compact"], |index, locale, mode| {
        let page = if index == 0 { PagePreview::Normal } else { PagePreview::Compact };
        preview_page(0, locale, mode, page)
    });
}

#[test]
#[ignore = "Requires an explicit ASKWALL_PREVIEW_DIR and an isolated GUI test process"]
fn render_families_preview() {
    check_main_preview_environment();
    write_previews(&["families"], |_, locale, mode| preview_page(0, locale, mode, PagePreview::Families));
}

#[test]
#[ignore = "Requires an explicit ASKWALL_PREVIEW_DIR and an isolated GUI test process"]
fn render_wide_preview() {
    check_main_preview_environment();
    write_previews(&["wide"], |_, locale, mode| preview_page(0, locale, mode, PagePreview::Wide));
}

#[test]
#[ignore = "Set ASKWALL_SAMPLE_PROFILE to a trusted local profile for read-only startup timing"]
fn measure_startup() {
    use std::time::Instant;
    let path = PathBuf::from(std::env::var_os("ASKWALL_SAMPLE_PROFILE").unwrap());
    let fixed = |path: &Path| {
        let Some(Component::Prefix(p)) = path.components().next() else { return false };
        let Prefix::Disk(drive) = p.kind() else { return false };
        let root = wide(&format!("{}:\\", drive as char));
        path.is_absolute() && unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } == 3
    };
    assert!(fixed(&path));
    let profile = crate::profile::load_user(&path).unwrap();
    let files = profile.apps.iter().filter(|a| a.kind() == crate::profile::AppKind::File);
    let count = files.clone().count();
    assert!(count > 0 && files.into_iter().all(|a| fixed(&a.resolved_path())));
    let (state, _) = prompt_test_state();
    let permits = profile.apps.iter().filter(|a| a.is_enabled && a.kind() == crate::profile::AppKind::File).count();
    state.app.profile.replace(profile);
    let start = Instant::now();
    let window = TestWindow::new();
    let hwnd = window.0;
    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, &state as *const _ as isize); }
    create_controls(hwnd, &state).unwrap();
    let list = state.listviews[0].get();
    let controls = [state.toolbar.get(), state.search.get(), state.tab.get(), list, state.status.get()];
    let image = render(&window, &controls);
    let first = start.elapsed();
    // Use a simulated off state and cancel before any timer can apply the
    // result. No session, tray, engine, event feed or writer is started.
    state.protection.set(Some(false));
    startup::begin(hwnd, &state, false);
    if permits > 0 {
        let click = Instant::now();
        assert!(startup::toggle_enable(hwnd, &state));
        assert!(startup::enabling(&state));
        let requested = click.elapsed();
        assert!(startup::toggle_enable(hwnd, &state));
        assert!(!startup::enabling(&state));
        eprintln!("Request: {requested:?}, request + cancel: {:?}, from start: {:?}", click.elapsed(), start.elapsed());
        startup::join_for_timing(&state);
    }
    eprintln!("Local files: {count}, native offscreen frame: {first:?}, frame + permit checks ({permits}): {:?}", start.elapsed());
    // Profile order does not imply visibility in a grouped list. The first
    // record can belong to a collapsed group or be outside the viewport.
    let rows = unsafe { SendMessageW(list, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) }.0;
    assert!(rows > 0);
    for row in 0..rows {
        set_subitem(list, row as i32, 0, "");
    }
    check_text_rendered(&image, &render(&window, &controls));
    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0); }
    drop(window);
    unsafe { let _ = DeleteObject(state.font.get()); }
}

#[test]
#[ignore = "Native tab and viewport changes on a hidden window with synthetic rows"]
fn render_tab_switches() {
    check_main_preview_environment();
    for (mode, auto) in [
        (ThemeMode::Light, false), (ThemeMode::Dark, false),
        (ThemeMode::Light, true), (ThemeMode::Dark, true),
    ] {
        let state = sample_state("zh-CN", mode);
        state.app.settings.borrow_mut().autosize_columns = auto;
        let window = TestWindow::new();
        let hwnd = window.0;
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, &state as *const _ as isize) };
        attach_main_menu(hwnd).unwrap();
        let toolbar = toolbar::create(hwnd, 96).unwrap();
        let tab = create_tab_control(hwnd).unwrap();
        insert_tabs(tab).unwrap();
        state.tab.set(tab);
        state.toolbar.set(toolbar.toolbar);
        state.search.set(toolbar.search);
        state.status.set(create_status_bar(hwnd).unwrap());
        for (slot, &id) in TAB_LISTVIEW_IDS.iter().enumerate() {
            state.listviews[slot].set(window.listview(id));
        }
        let original: Vec<_> = (0..8).map(|slot| base_column_layout(&state, slot).unwrap()).collect();
        apply_preview_theme(hwnd, mode);
        state.initializing.set(false);
        // Native selection changes, but no worker, engine or message pump.
        // Timers are tied to this hidden test window and never dispatched.
        for width in [1010, 2536, 1280, 2536] {
            unsafe { MoveWindow(hwnd, 0, 0, width, 900, false).unwrap() };
            on_size(hwnd);
            for slot in [0, 1, 2, 3, 4, 5, 6, 7, 2, 0] {
                unsafe { SendMessageW(tab, TCM_SETCURSEL, WPARAM(slot), LPARAM(0)) };
                on_tab_change(hwnd);
                let list = state.listviews[slot].get();
                let count = listview_column_count(list) as usize;
                if matches!(slot, 1 | 2) {
                    assert_eq!(count, 2);
                    assert!(listview_item_text(list, 0, 1).unwrap().contains("AskWall-Preview"));
                }
                let mut client = RECT::default();
                unsafe { GetClientRect(list, &mut client).unwrap() };
                let available = client.right - client.left;
                let intrinsic = state.measured_widths[slot].borrow().iter().sum::<i32>();
                let layout = ColumnLayout::capture(list, count, 96).unwrap();
                let used = layout.widths.iter().sum::<i32>();
                if !auto {
                    assert_eq!(base_column_layout(&state, slot).as_ref(), Some(&original[slot]),
                        "slot {slot} would save stretched widths at {width}");
                }
                assert!(intrinsic > 0);
                assert_eq!(used, available.max(intrinsic), "{mode:?} slot {slot} at {width}");
                if width == 2536 {
                    assert_eq!(used, available);
                    eprintln!("{mode:?} auto={auto} {} at {width}: {used}/{available} px", MAIN_PAGES[slot]);
                }
            }
            state.event_log.borrow_mut().clear();
            state.rows_dirty[7].set(true);
        }
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) };
    }
}

#[test]
#[ignore = "Requires an explicit ASKWALL_PREVIEW_DIR and an isolated GUI test process"]
fn render_empty_event_preview() {
    write_previews(&["empty"], |_, locale, mode| preview_page(7, locale, mode, PagePreview::Empty));
}

#[test]
#[ignore = "Requires an explicit ASKWALL_PREVIEW_DIR and an isolated GUI test process"]
fn render_connections_preview() {
    check_main_preview_environment();
    // The full preview suite owns the PNG names. This focused regression
    // only checks the native rendering and never writes a second set.
    let locale = rust_i18n::locale().to_string();
    for mode in [ThemeMode::Light, ThemeMode::Dark] {
        let image = preview(6, &locale, mode);
        check_theme_surface(&image, mode);
    }
}

#[test]
#[ignore = "Requires an explicit ASKWALL_PREVIEW_DIR and an isolated GUI test process"]
fn render_other_tabs_preview() {
    check_main_preview_environment();
    write_previews(&MAIN_PAGES[1..], |index, locale, mode| preview(index + 1, locale, mode));
}

#[test]
#[ignore = "Requires an explicit ASKWALL_PREVIEW_DIR and an isolated GUI test process"]
fn render_settings_and_prompt_preview() {
    let pages = [
        "settings-general", "settings-appearance", "settings-rules", "settings-blocklist",
        "settings-notifications", "settings-logging", "prompt",
    ];
    write_previews(&pages, |index, _, mode| {
        if index == 6 { prompt_preview(mode, false) } else { settings_preview(index, mode) }
    });
}

#[test]
#[ignore = "Requires an explicit ASKWALL_PREVIEW_DIR and an isolated GUI test process"]
fn render_group_prompt_preview() {
    write_previews(&["group-prompt"], |_, _, mode| prompt_preview(mode, true));
}
