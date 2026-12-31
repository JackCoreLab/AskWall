// amwall — per-app icon lookup for the Apps / Services / UWP
// listviews. Mirrors upstream simplewall's icons.c — for each
// row, ask the shell what icon to render and feed it to the
// listview through the system small-icon imagelist.
//
// We don't manage our own imagelist. `SHGetFileInfoW` with
// `SHGFI_SYSICONINDEX` returns a handle to the global system
// imagelist (the same one Explorer uses) and an index inside it.
// The listview just needs that imagelist attached as its
// LVSIL_SMALL once at create time, then per-row LVITEMW.iImage
// is the index. No HICON ownership, no DestroyIcon, no leaks.
//
// On a cold cache show the program, service or Store symbol. Resolve
// local files and package identities on the inventory worker.

#![cfg(windows)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows::Win32::Storage::Packaging::Appx::{
    APPLICATION_USER_MODEL_ID_MAX_LENGTH, ClosePackageInfo, GetPackageApplicationIds,
    OpenPackageInfoByFullName,
};
use windows::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::Win32::UI::Controls::HIMAGELIST;
use windows::Win32::UI::Shell::{
    ExtractIconExW, SHFILEINFOW, SHGFI_LARGEICON, SHGFI_PIDL, SHGFI_SMALLICON, SHGFI_SYSICONINDEX,
    SHGFI_USEFILEATTRIBUTES, SHGetFileInfoW, SHGetImageList, SHIL_EXTRALARGE, SHParseDisplayName,
};
use windows::core::PCWSTR;

use super::wide;

/// Look up the small-icon index for `path` in the system
/// imagelist. Returns `(imagelist_handle, icon_index)`. The
/// imagelist handle is the same global one for every call —
/// callers can grab it once at listview-create time and
/// discard it afterwards. `icon_index` is `-1` on failure
/// (path the shell can't resolve), which the listview renders
/// as no icon.
///
/// Hits the disk to extract per-exe icons. For paths that
/// don't exist, the shell falls back to the generic
/// extension icon (.exe → blank exe). For paths the shell
/// can't classify at all, returns `-1`.
pub fn lookup(path: &Path) -> (HIMAGELIST, i32) {
    let s = path.display().to_string();
    let wpath = wide(&s);
    let mut sfi = SHFILEINFOW::default();
    let il = unsafe {
        SHGetFileInfoW(
            PCWSTR(wpath.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut sfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_SYSICONINDEX | SHGFI_SMALLICON,
        )
    };
    if il == 0 {
        return (HIMAGELIST::default(), -1);
    }
    (HIMAGELIST(il as isize), sfi.iIcon)
}

/// Use the Windows Store bag for packages without a unique application.
/// Read only the system image index, never execute the resource owner.
pub(super) fn store_icon() -> i32 {
    static INDEX: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *INDEX.get_or_init(|| {
        crate::paths::system_windows_dir()
            .map(|dir| lookup(&dir.join(r"System32\WSReset.exe")).1)
            .unwrap_or(-1)
    })
}

/// GetPackageApplicationIds returns an array of pointers followed by UTF-16.
/// One list row represents a whole package, so never pick one of several apps.
fn single_app_id(package: &str) -> Option<String> {
    #[repr(C)]
    struct SingleId {
        first: *const u16,
        text: [u16; APPLICATION_USER_MODEL_ID_MAX_LENGTH as usize + 1],
    }
    let full = wide(package);
    let mut info = std::ptr::null_mut();
    let mut data = SingleId {
        first: std::ptr::null(),
        text: [0; APPLICATION_USER_MODEL_ID_MAX_LENGTH as usize + 1],
    };
    let mut size = std::mem::size_of::<SingleId>() as u32;
    let mut count = 0;
    unsafe {
        if OpenPackageInfoByFullName(PCWSTR(full.as_ptr()), 0, &mut info).is_err() {
            return None;
        }
        let result = GetPackageApplicationIds(
            info,
            &mut size,
            Some(std::ptr::addr_of_mut!(data).cast()),
            Some(&mut count),
        );
        let _ = ClosePackageInfo(info);
        if result.is_err() {
            return None;
        }
    }
    // Never dereference an unchecked pointer returned in a variable-length buffer.
    if count != 1 || data.first != data.text.as_ptr() {
        return None;
    }
    let end = data.text.iter().position(|&c| c == 0)?;
    let id = String::from_utf16(&data.text[..end]).ok()?;
    let (family, app) = id.split_once('!')?;
    if family.is_empty() || app.is_empty() || id.contains(['/', '\\', ':']) {
        return None;
    }
    Some(id)
}

fn package_icon(package: &str) -> Option<i32> {
    let id = single_app_id(package)?;
    let name = wide(&format!(r"shell:AppsFolder\{id}"));
    let mut pidl = std::ptr::null_mut();
    let mut info = SHFILEINFOW::default();
    unsafe {
        SHParseDisplayName(PCWSTR(name.as_ptr()), None, &mut pidl, 0, None).ok()?;
        let list = SHGetFileInfoW(
            PCWSTR(pidl.cast()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut info),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_PIDL | SHGFI_SYSICONINDEX | SHGFI_SMALLICON,
        );
        CoTaskMemFree(Some(pidl.cast()));
        // Index zero is the blank document, not an application logo.
        (list != 0 && info.iIcon > 0).then_some(info.iIcon)
    }
}

/// Called only by the inventory worker. Keep COM pointers on this thread.
pub(super) fn package_icons(packages: Vec<String>) -> HashMap<String, i32> {
    let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_ok();
    let mut icons = HashMap::with_capacity(packages.len());
    for name in packages {
        let index = if com { package_icon(&name) } else { None };
        icons.insert(name, index.unwrap_or_else(store_icon));
    }
    if com {
        unsafe { CoUninitialize() };
    }
    icons
}

/// Return the system small-icon imagelist handle without
/// hitting the disk. We only need the handle, so we pass
/// SHGFI_USEFILEATTRIBUTES + FILE_ATTRIBUTE_NORMAL to make
/// SHGetFileInfo skip the file lookup and just hand back the
/// global imagelist + the generic .exe icon index (we
/// throw both pieces away — only the imagelist matters here).
/// Without USEFILEATTRIBUTES the call would stat "amwall.exe"
/// against the cwd and frequently come back empty when the
/// elevated process landed in System32.
pub fn system_small_imagelist() -> HIMAGELIST {
    let wpath = wide("dummy.exe");
    let mut sfi = SHFILEINFOW::default();
    let il = unsafe {
        SHGetFileInfoW(
            PCWSTR(wpath.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut sfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES,
        )
    };
    if il == 0 {
        eprintln!("amwall: SHGetFileInfo(SHGFI_SYSICONINDEX) returned 0");
        return HIMAGELIST::default();
    }
    HIMAGELIST(il as isize)
}

/// Same as `system_small_imagelist` but for the 32×32 system
/// imagelist (LV_VIEW_ICON / LV_VIEW_TILE default size). Returns
/// the global system large-icon imagelist; cache the handle the
/// caller's listview attaches as LVSIL_NORMAL.
pub fn system_large_imagelist() -> HIMAGELIST {
    let wpath = wide("dummy.exe");
    let mut sfi = SHFILEINFOW::default();
    let il = unsafe {
        SHGetFileInfoW(
            PCWSTR(wpath.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut sfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_SYSICONINDEX | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES,
        )
    };
    if il == 0 {
        eprintln!("amwall: SHGetFileInfo(LARGE SYSICONINDEX) returned 0");
        return HIMAGELIST::default();
    }
    HIMAGELIST(il as isize)
}

/// Use a type-specific icon without opening a file or resolving a name.
fn stock_icon(id: windows::Win32::UI::Shell::SHSTOCKICONID) -> i32 {
    use windows::Win32::UI::Shell::{SHGetStockIconInfo, SHGSI_SYSICONINDEX, SHSTOCKICONINFO};
    let mut info = SHSTOCKICONINFO {
        cbSize: std::mem::size_of::<SHSTOCKICONINFO>() as u32,
        ..Default::default()
    };
    if unsafe { SHGetStockIconInfo(id, SHGSI_SYSICONINDEX, &mut info) }.is_ok() {
        info.iSysImageIndex
    } else {
        -1
    }
}

pub(super) fn program_icon() -> i32 {
    static INDEX: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *INDEX.get_or_init(|| stock_icon(windows::Win32::UI::Shell::SIID_APPLICATION))
}

pub(super) fn service_icon() -> i32 {
    static INDEX: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    // The Settings stock index can resolve to a fully transparent image.
    // Borrow the Services console's shell icon without starting the console.
    *INDEX.get_or_init(|| {
        crate::paths::system_windows_dir()
            .map(|dir| dir.join(r"System32\services.msc"))
            .filter(|path| path.is_file())
            .map(|path| lookup(&path).1)
            .filter(|&index| index > 0)
            .unwrap_or_else(program_icon)
    })
}

/// Only the window owns the cache. A missing value means a queued lookup.
/// Results, including missing icons, are discarded on an explicit refresh.
#[derive(Default)]
pub struct IconCache {
    inner: RefCell<HashMap<PathBuf, Option<i32>>>,
    large: std::cell::OnceCell<windows::Win32::UI::Controls::IImageList>,
}

impl IconCache {
    /// The three listviews borrow this handle. Release the COM reference
    /// when the owning window is destroyed, after its child controls.
    pub fn extralarge(&self) -> HIMAGELIST {
        use windows::core::Interface;
        if self.large.get().is_none() {
            let Ok(list) = (unsafe { SHGetImageList(SHIL_EXTRALARGE as i32) }) else {
                return HIMAGELIST::default();
            };
            let _ = self.large.set(list);
        }
        HIMAGELIST(self.large.get().unwrap().as_raw() as isize)
    }

    pub fn index_for(&self, path: &Path, default: fn() -> i32) -> i32 {
        if path.as_os_str().is_empty() {
            return default();
        }
        let mut cache = self.inner.borrow_mut();
        let index = match cache.get(path) {
            Some(index) => *index,
            None => {
                cache.insert(path.to_path_buf(), None);
                None
            }
        };
        drop(cache);
        index.filter(|&i| i > 0).unwrap_or_else(default)
    }

    pub fn pending(&self) -> Vec<PathBuf> {
        self.inner.borrow().iter()
            .filter(|(_, image)| image.is_none())
            .take(32)
            .map(|(path, _)| path.clone())
            .collect()
    }

    pub fn complete(&self, results: HashMap<PathBuf, i32>) {
        self.inner.borrow_mut().extend(results.into_iter().map(|(path, i)| (path, Some(i))));
    }

    pub fn clear(&self) {
        self.inner.borrow_mut().clear();
    }
}

/// Query the number of icon groups without creating any HICONs or running
/// the executable. Call only on files accepted by local_executable.
fn embedded_icons(path: &Path) -> u32 {
    let file = wide(&path.to_string_lossy());
    unsafe { ExtractIconExW(PCWSTR(file.as_ptr()), -1, None, None, 0) }
}

fn file_icon(path: &Path, registrations: &mut Option<super::app_metadata::Inventory>) -> Option<i32> {
    let _file = super::app_metadata::local_executable(path)?;
    let original = lookup(path).1;
    if (original > 0 && original != program_icon()) || embedded_icons(path) != 0 {
        return Some(original);
    }
    let inventory = registrations.get_or_insert_with(super::app_metadata::Inventory::load);
    let Some(icon) = inventory.install_icon(path) else { return Some(original) };
    let Some(_resource) = super::app_metadata::local_executable(icon) else { return Some(original) };
    if matches!(embedded_icons(icon), 0 | u32::MAX) { return Some(original); }
    let index = lookup(icon).1;
    Some(if index > 0 { index } else { original })
}

pub(super) fn file_icons(paths: Vec<PathBuf>) -> HashMap<PathBuf, i32> {
    let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_ok();
    let mut results = HashMap::with_capacity(paths.len());
    let mut registrations = None;
    for path in paths {
        let resolved = crate::profile::App::resolve(&path);
        let index = if com {
            file_icon(&resolved, &mut registrations).unwrap_or(-1)
        } else {
            -1
        };
        results.insert(path, index);
    }
    if com {
        unsafe { CoUninitialize() };
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonlocal_icon_paths_do_not_trigger_installation_lookup() {
        let mut registrations = None;
        for path in [r"\\host\share\helper.exe", r"C:\Tools\..\helper.exe", r"helper.exe"] {
            assert_eq!(file_icon(Path::new(path), &mut registrations), None);
        }
        assert!(registrations.is_none());
    }

    #[test]
    #[ignore = "Supply an installed iconless helper and its registered launcher in ASKWALL_ICON_PAIR"]
    fn supplied_install_icon() {
        let sample = std::env::var_os("ASKWALL_ICON_PAIR").unwrap();
        let files: Vec<_> = std::env::split_paths(&sample).collect();
        let [helper, launcher] = files.as_slice() else { panic!("Expected two executable paths") };
        let icons = file_icons(files.clone());
        for path in &files {
            assert!(super::super::app_metadata::local_executable(path).is_some());
        }
        assert_eq!(embedded_icons(helper), 0);
        assert!(!matches!(embedded_icons(launcher), 0 | u32::MAX));
        assert!(icons[launcher] > 0 && icons[launcher] != program_icon());
        assert_eq!(icons[helper], icons[launcher]);
    }

    #[test]
    #[ignore = "Requires a Windows user with registered Store applications"]
    fn registered_store_icon_indices() {
        let packages = super::super::uwp_enum::enumerate();
        let bag = store_icon();
        let folder = lookup(&crate::paths::system_windows_dir().unwrap()).1;
        assert!(bag > 0 && bag != folder);
        let icons = package_icons(packages.iter().map(|p| p.package_full_name.clone()).collect());
        assert_eq!(icons.len(), packages.len());
        let distinct = icons.values().filter(|&&id| id != bag).count();
        eprintln!("Store packages: {}, application icons: {distinct}, generic: {}", icons.len(), icons.len() - distinct);
        assert!(distinct > 0);
        assert!(icons.values().all(|&id| id > 0 && id != folder));
    }
}
