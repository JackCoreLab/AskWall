//! Display-only metadata. Neither registry strings nor version resources
//! establish executable identity, trust, or permission to connect.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use windows::core::{PCWSTR, PWSTR, w};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_VER_GET_LOCALISED, FILE_VER_GET_NEUTRAL, GetDriveTypeW, GetFileVersionInfoExW, GetFileVersionInfoSizeExW,
    VS_FFI_SIGNATURE, VS_FIXEDFILEINFO, VerQueryValueW,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_ENUMERATE_SUB_KEYS,
    KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_SAM_FLAGS, RRF_NOEXPAND,
    RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
};

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct LocalMetadata {
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub kind: String,
}

impl LocalMetadata {
    /// For display only. Keep the original executable (including extension)
    /// available for search and disambiguation even when a title is present.
    pub fn display_name<'a>(&'a self, executable: &'a str) -> &'a str {
        if self.name.is_empty() { executable } else { &self.name }
    }
}

#[derive(Default)]
struct VersionInfo {
    description: String,
    product: String,
    publisher: String,
    version: String,
}

// The same uninstall record can be visible through both registry views.
// A conflicting record poisons this key rather than letting enumeration
// order choose a product. Keep the original spelling for identity checks.
type Index = HashMap<String, Option<(PathBuf, LocalMetadata)>>;

#[derive(Default)]
pub struct Inventory {
    executables: Index,
    folders: Index,
}

fn index_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

fn insert(index: &mut Index, path: PathBuf, metadata: &LocalMetadata) {
    index.entry(index_key(&path)).and_modify(|item| {
        if item.as_ref().is_some_and(|(_, old)| old != metadata) {
            *item = None;
        }
    }).or_insert_with(|| Some((path, metadata.clone())));
}

impl Inventory {
    /// Snapshot the standard Add/Remove Programs views once per refresh.
    /// Registry paths are index keys only. Never invoke uninstall commands.
    pub fn load() -> Self {
        let mut inventory = Self::default();
        let windows = crate::paths::system_windows_dir();
        // Redirected user and program directories need not have the usual
        // English names. Use their spellings only to exclude broad matches.
        let shared: Vec<_> = [
            "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData",
            "CommonProgramFiles", "CommonProgramFiles(x86)", "PUBLIC", "USERPROFILE",
            "LOCALAPPDATA", "APPDATA", "TEMP", "TMP",
        ].into_iter().filter_map(std::env::var_os)
            .map(|p| index_key(Path::new(&p))).collect();
        for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
                inventory.read_view(hive, view, windows.as_deref(), &shared);
            }
        }
        inventory
    }

    fn read_view(&mut self, hive: HKEY, view: REG_SAM_FLAGS, windows: Option<&Path>, shared: &[String]) {
        let Some(root) = Key::open(hive, w!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            KEY_ENUMERATE_SUB_KEYS | view) else { return };
        // Bound the snapshot even if an installer is continuously adding keys.
        for n in 0..16_384 {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            let status = unsafe {
                RegEnumKeyExW(root.0, n, PWSTR(name.as_mut_ptr()), &mut len,
                    None, PWSTR::null(), None, None)
            };
            if status != ERROR_SUCCESS || len as usize >= name.len() { break; }
            let Some(key) = Key::open(root.0, PCWSTR(name.as_ptr()), KEY_QUERY_VALUE | view)
                else { continue };
            let display = key.text(w!("DisplayName"));
            if display.is_empty() { continue; }
            let icon = registry_path(&key.text(w!("DisplayIcon")), true);
            let folder = registry_path(&key.text(w!("InstallLocation")), false);
            if icon.is_none() && folder.is_none() { continue; }
            let metadata = LocalMetadata {
                name: display,
                publisher: key.text(w!("Publisher")),
                version: key.text(w!("DisplayVersion")),
                ..Default::default()
            };
            if let Some(path) = icon.filter(|p| !system_path(p, windows)) {
                insert(&mut self.executables, path, &metadata);
            }
            if let Some(path) = folder.filter(|p| !system_path(p, windows) && specific_folder(p, shared)) {
                insert(&mut self.folders, path, &metadata);
            }
        }
    }

    /// The bool distinguishes an exact executable entry from a shared install directory.
    fn matched(&self, path: &Path) -> Option<(&LocalMetadata, bool)> {
        // An ambiguous exact match or innermost directory must never fall
        // through to a less specific enclosing product.
        for (anchor, index) in std::iter::once((path, &self.executables))
            .chain(path.ancestors().skip(1).map(|dir| (dir, &self.folders)))
        {
            let Some(hit) = index.get(&index_key(anchor)) else { continue };
            let (stored, metadata) = hit.as_ref()?;
            if stored != anchor {
                let candidate = if anchor == path {
                    stored.clone()
                } else {
                    stored.join(path.strip_prefix(anchor).ok()?)
                };
                if !crate::package_identity::same_application(path, &candidate) { return None; }
            }
            return Some((metadata, anchor == path));
        }
        None
    }

    /// Caller supplies a resolved executable path. Missing data is left blank.
    pub fn lookup(&self, path: &Path) -> LocalMetadata {
        let Some(mut file) = local_executable(path) else { return LocalMetadata::default() };
        let (mut result, exact) = self.matched(path)
            .map(|(record, exact)| (record.clone(), exact))
            .unwrap_or_default();
        result.kind = pe_kind(&mut file).to_owned();
        // Even a complete uninstall record may describe a suite. Read the
        // executable's own description before assigning a name to a helper.
        let mut image = VersionInfo::default();
        fill_version(path, &mut image);
        for (field, from_file) in [
            (&mut result.publisher, image.publisher),
            (&mut result.version, image.version),
        ] {
            if (!exact || field.is_empty()) && !from_file.is_empty() {
                *field = from_file;
            }
        }
        result.name = friendly_name(
            &image.description, exact.then_some(result.name.as_str()), &image.product, &result.version,
        );
        result
    }
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { let _ = RegCloseKey(self.0); }
    }
}

impl Key {
    fn open(parent: HKEY, name: PCWSTR, rights: REG_SAM_FLAGS) -> Option<Self> {
        let mut key = HKEY::default();
        let result = unsafe { RegOpenKeyExW(parent, name, 0, rights, &mut key) };
        (result == ERROR_SUCCESS).then(|| Self(key))
    }

    fn text(&self, name: PCWSTR) -> String {
        let mut buf = [0u16; 2048];
        let mut count = std::mem::size_of_val(&buf) as u32;
        let status = unsafe {
            RegGetValueW(self.0, PCWSTR::null(), name,
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                None, Some(buf.as_mut_ptr().cast()), Some(&mut count))
        };
        if status != ERROR_SUCCESS || count % 2 != 0 || count as usize > std::mem::size_of_val(&buf) {
            return String::new();
        }
        clean_text(&buf[..count as usize / 2])
    }
}

fn clean_text(words: &[u16]) -> String {
    // Some resources report a length extending into the next string.
    let end = words.iter().position(|&unit| unit == 0).unwrap_or(words.len());
    let Ok(s) = String::from_utf16(&words[..end]) else { return String::new() };
    if s.chars().any(|c| c.is_control() || matches!(c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )) {
        return String::new();
    }
    s.trim().to_owned()
}

/// Strip only a trailing, separated version. Numbers in product names
/// (including years, editions and "3D") are not reliable version markers.
fn without_version<'a>(name: &'a str, version: &str) -> &'a str {
    let end = name.trim_end_matches([')', '）', ']']).trim_end();
    let before = end.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let number = &end[before.len()..];
    if !number.contains('.') || number.split('.').any(str::is_empty) {
        return name;
    }
    let prefix = before.trim_end();
    let base = ["Version", "version", "版本", "v", "V"].into_iter()
        .find_map(|marker| prefix.strip_suffix(marker));
    if base.is_none() && number != version && number.matches('.').count() < 2 {
        return name;
    }
    let base = base.unwrap_or(before);
    if !base.ends_with([' ', '(', '（', '[', '-', '_']) {
        return name;
    }
    base.trim_end_matches([' ', '(', '（', '[', '-', '_'])
}

fn clean_name(raw: &str, version: &str) -> String {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || matches!(c,
        '\u{00ad}' | '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{fffd}'
    )) {
        return String::new();
    }
    let title = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let name = without_version(&title, version);
    if name.chars().count() > 96 || !name.chars().any(char::is_alphabetic)
        || name.contains('\\') || name.contains("://")
    {
        return String::new();
    }
    let key = name.replace(['®', '™'], "").to_ascii_lowercase();
    if key.ends_with(".exe") || key.ends_with(".dll") || matches!(key.as_str(),
        "application" | "program" | "executable" | "product name" | "file description"
        | "unknown" | "应用程序" | "应用" | "未知" | "windows" | "microsoft windows"
        | "microsoft windows operating system" | "microsoft windows 操作系统"
        | "microsoft windows 操作系統" | "windows operating system"
    ) {
        return String::new();
    }
    name.to_owned()
}

fn friendly_name(description: &str, exact_install: Option<&str>, product: &str, version: &str) -> String {
    [description, exact_install.unwrap_or_default(), product].into_iter()
        .map(|candidate| clean_name(candidate, version))
        .find(|candidate| !candidate.is_empty())
        .unwrap_or_default()
}

fn registry_path(raw: &str, icon: bool) -> Option<PathBuf> {
    let raw = if icon {
        raw.rsplit_once(',').filter(|(_, index)| index.trim().parse::<i32>().is_ok())
            .map_or(raw, |(file, _)| file.trim_end())
    } else { raw };
    let raw = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(raw);
    let expanded = crate::paths::expand_env(raw);
    let path = PathBuf::from(expanded.trim_end_matches('\\'));
    if !drive_path(&path) || (icon && !is_exe(&path)) { return None; }
    Some(path)
}

// Accept only absolute drive paths, without device prefixes, streams,
// alternate separators, relative components or Win32 trailing-dot aliases.
fn drive_path(path: &Path) -> bool {
    let Some(s) = path.to_str() else { return false };
    let Some(drive) = s.get(..3) else { return false };
    if !drive.as_bytes()[0].is_ascii_alphabetic() || !drive.ends_with(":\\") || s.len() > 4096 {
        return false;
    }
    let mut count = 0;
    s[3..].split('\\').all(|part| {
        count += 1;
        count <= 48 && !part.is_empty() && !part.ends_with([' ', '.'])
            && !part.contains(['/', ':', '"', '<', '>', '|', '*', '?', '\0'])
    })
}

fn is_exe(path: &Path) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe"))
}

fn system_path(path: &Path, windows: Option<&Path>) -> bool {
    let key = index_key(path);
    let path = Path::new(&key);
    path.components().nth(2).is_some_and(|c| c.as_os_str() == "windows")
        || windows.is_some_and(|root| path.starts_with(index_key(root)))
}

fn specific_folder(path: &Path, shared: &[String]) -> bool {
    if !drive_path(path) { return false; }
    let key = index_key(path);
    if shared.iter().any(|root| Path::new(root) == Path::new(&key)) { return false; }
    let mut parts = key[3..].split('\\');
    let first = parts.next().unwrap_or_default();
    if first == "users" && parts.clone().count() < 2 { return false; }
    let last = key.rsplit('\\').next().unwrap_or_default();
    !matches!(last, "users" | "program files" | "program files (x86)" | "programdata"
        | "common files" | "windowsapps" | "programs" | "public" | "appdata" | "roaming"
        | "local" | "locallow" | "desktop" | "downloads" | "documents" | "temp")
}

pub(super) fn local_executable(path: &Path) -> Option<File> {
    if !drive_path(path) || !is_exe(path) { return None; }
    let drive = &path.to_str()?[..3];
    let wide = super::wide(drive);
    // DRIVE_REMOVABLE or DRIVE_FIXED. Exclude mapped shares and unknown devices.
    if !matches!(unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) }, 2 | 3) { return None; }
    let mut current = PathBuf::from(drive);
    for part in path.strip_prefix(drive).ok()?.components() {
        current.push(part);
        let attr = fs::symlink_metadata(&current).ok()?.file_attributes();
        if attr & (FILE_ATTRIBUTE_REPARSE_POINT.0 | FILE_ATTRIBUTE_OFFLINE.0
            | FILE_ATTRIBUTE_RECALL_ON_OPEN.0 | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0) != 0 {
            return None;
        }
    }
    let file = File::options().read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_OPEN_NO_RECALL.0)
        .open(path).ok()?;
    let meta = file.metadata().ok()?;
    (meta.is_file() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0).then_some(file)
}

fn pe_kind(input: &mut (impl Read + Seek)) -> &'static str {
    let mut dos = [0u8; 64];
    if input.read_exact(&mut dos).is_err() || &dos[..2] != b"MZ" { return ""; }
    let offset = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]);
    if !(64..=1_048_576).contains(&offset)
        || input.seek(SeekFrom::Start(u64::from(offset))).is_err() { return ""; }
    let mut pe = [0u8; 26];
    if input.read_exact(&mut pe).is_err() || &pe[..4] != b"PE\0\0" { return ""; }
    let machine = u16::from_le_bytes([pe[4], pe[5]]);
    let magic = u16::from_le_bytes([pe[24], pe[25]]);
    match (machine, magic) {
        (0x014c, 0x10b) => "x86",
        (0x8664, 0x20b) => "x64",
        (0xaa64, 0x20b) => "ARM64",
        (0xa641, 0x20b) => "ARM64EC",
        (0x01c4, 0x10b) => "ARM",
        _ => "",
    }
}

// VerQueryValueW returns a pointer into the supplied version-information block.
// Binary values report bytes, strings report UTF-16 code units.
fn version_value<'a>(block: &'a [u32], key: &str, unit: usize) -> Option<&'a [u16]> {
    let query = super::wide(key);
    let mut value = std::ptr::null_mut();
    let mut len = 0;
    let ok = unsafe {
        VerQueryValueW(block.as_ptr().cast(), PCWSTR(query.as_ptr()), &mut value, &mut len)
    };
    if !ok.as_bool() || value.is_null() { return None; }
    let offset = (value as usize).checked_sub(block.as_ptr() as usize)?;
    let bytes = (len as usize).checked_mul(unit)?;
    if bytes == 0 || bytes % 2 != 0 || offset % 2 != 0
        || offset.checked_add(bytes)? > std::mem::size_of_val(block) { return None; }
    // The checked range is aligned, initialized and borrowed from block.
    Some(unsafe { std::slice::from_raw_parts(value.cast::<u16>(), bytes / 2) })
}

fn fixed_version(words: &[u16]) -> String {
    // DWORDs in the binary root are little-endian. Read the checked WORD
    // slice directly so no stronger alignment than VerQueryValueW is needed.
    if std::mem::size_of_val(words) < std::mem::size_of::<VS_FIXEDFILEINFO>()
        || (u32::from(words[0]) | (u32::from(words[1]) << 16)) != VS_FFI_SIGNATURE as u32
    {
        return String::new();
    }
    for offset in [
        std::mem::offset_of!(VS_FIXEDFILEINFO, dwProductVersionMS),
        std::mem::offset_of!(VS_FIXEDFILEINFO, dwFileVersionMS),
    ] {
        let i = offset / 2;
        let (major, minor, build, revision) = (words[i + 1], words[i], words[i + 3], words[i + 2]);
        if (major, minor, build, revision) != (0, 0, 0, 0) {
            return format!("{major}.{minor}.{build}.{revision}");
        }
    }
    String::new()
}

fn fill_version(path: &Path, result: &mut VersionInfo) {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let name = PCWSTR(wide.as_ptr());
    let mut handle = 0;
    // Ask Windows for localized system component descriptions, but retain
    // the neutral executable's version rather than the language pack build.
    let system = system_path(path, crate::paths::system_windows_dir().as_deref());
    let flags = if system { FILE_VER_GET_NEUTRAL | FILE_VER_GET_LOCALISED } else { FILE_VER_GET_NEUTRAL };
    let size = unsafe { GetFileVersionInfoSizeExW(flags, name, &mut handle) };
    if size == 0 || size > 2 * 1024 * 1024 { return; }
    let mut block = vec![0u32; (size as usize).div_ceil(4)];
    if unsafe {
        GetFileVersionInfoExW(flags, name, 0, size, block.as_mut_ptr().cast())
    }.is_err() { return; }

    if system {
        result.version = version_value(&block, r"\", 1).map(fixed_version).unwrap_or_default();
    }
    let translations = version_value(&block, r"\VarFileInfo\Translation", 1).unwrap_or_default();
    let tables = translations.chunks_exact(2).take(16).map(|pair| (pair[0], pair[1]))
        .chain([(0x0409, 0x04b0), (0x0409, 0x04e4)]);
    let mut file_version = String::new();
    for (lang, page) in tables {
        let field = |key: &str| {
            let query = format!(r"\StringFileInfo\{lang:04x}{page:04x}\{key}");
            version_value(&block, &query, 2).filter(|s| s.len() <= 2048)
                .map(clean_text).unwrap_or_default()
        };
        if result.description.is_empty() { result.description = field("FileDescription"); }
        if result.product.is_empty() { result.product = field("ProductName"); }
        if result.publisher.is_empty() { result.publisher = field("CompanyName"); }
        if result.version.is_empty() { result.version = field("ProductVersion"); }
        if result.version.is_empty() && file_version.is_empty() {
            file_version = field("FileVersion");
        }
        if !result.description.is_empty() && !result.product.is_empty()
            && !result.publisher.is_empty() && !result.version.is_empty()
        {
            break;
        }
    }
    if result.version.is_empty() { result.version = file_version; }
    if !system && result.version.is_empty() {
        result.version = version_value(&block, r"\", 1).map(fixed_version).unwrap_or_default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn record(name: &str) -> LocalMetadata {
        LocalMetadata { name: name.to_owned(), ..Default::default() }
    }

    #[test]
    #[ignore = "Reads version resources only for local paths explicitly supplied in ASKWALL_SAMPLE_EXE"]
    fn inspect_supplied_executable_names() {
        let paths = std::env::var_os("ASKWALL_SAMPLE_EXE").expect("Supply local executable paths");
        // Do not enumerate other installed programs. Exercise the production
        // lookup with an empty install index to isolate the file's own labels.
        let inventory = Inventory::default();
        for (index, path) in std::env::split_paths(&paths).enumerate() {
            assert!(local_executable(&path).is_some(), "Unreadable local sample {}", index + 1);
            let file = path.file_name().unwrap().to_string_lossy();
            let metadata = inventory.lookup(&path);
            let mut image = VersionInfo::default();
            fill_version(&path, &mut image);
            eprintln!(
                "{}. {:?} -> {:?}, {} (FileDescription={:?}, ProductName={:?})",
                index + 1, file, metadata.display_name(&file), metadata.version, image.description, image.product
            );
        }
    }

    #[test]
    fn file_descriptions_distinguish_components_and_keep_original_file_fallback() {
        let title = |description, install| friendly_name(description, install, "远程工具", "1.2.3");
        assert_eq!(title("远程工具", Some("工具套件")), "远程工具");
        assert_eq!(title("远程工具服务", Some("工具套件")), "远程工具服务");
        assert_eq!(title("Application", Some("独立客户端 1.2.3")), "独立客户端");
        assert_eq!(title("helper.exe", None), "远程工具");
        let mut inventory = Inventory::default();
        insert(&mut inventory.folders, r"C:\Tools\Suite".into(), &record("Shared suite"));
        for file in ["host.exe", "worker.exe"] {
            let path = Path::new(r"C:\Tools\Suite").join(file);
            let (suite, exact) = inventory.matched(&path).unwrap();
            let name = friendly_name("", exact.then_some(suite.name.as_str()), "", "");
            assert_eq!(record(&name).display_name(file), file);
        }
        assert_eq!(record("远程工具服务").display_name("worker.exe"), "远程工具服务");
    }

    #[test]
    fn names_drop_only_trailing_versions_and_reject_unsafe_or_generic_labels() {
        for raw in [
            "  Editor   Pro  1.2.3.4  ", "Editor Pro (v1.2.3)", "Editor Pro - Version 1.2.3",
            "Editor Pro 1.2", "Editor Pro（版本 1.2.3）",
        ] {
            assert_eq!(clean_name(raw, "1.2"), "Editor Pro", "{raw}");
        }
        for raw in ["Editor 2026", "Studio 365", "Player 3D", "Photo 2.0", "Client 3.1 (Beta)"] {
            assert_eq!(clean_name(raw, "1.2.3"), raw);
        }
        for raw in [
            "Microsoft® Windows® Operating System", "Microsoft Windows 操作系统",
            "Application", "host.EXE", "abc\u{202e}exe", "a\u{2066}b", "a\u{200b}b",
            "title\nlabel", "https://example.test", r"C:\Tools\client.exe", "123.456",
        ] {
            assert!(clean_name(raw, "").is_empty(), "{raw:?}");
        }
        assert_eq!(friendly_name(&"x".repeat(120), None, "Editor", ""), "Editor");
    }

    #[test]
    fn current_image_reads_real_version_and_machine_without_registry_inventory() {
        // Cargo may launch the test image through a verbatim local path.
        let exe = std::env::current_exe().unwrap();
        let path = exe.to_str().unwrap();
        let exe = Path::new(path.strip_prefix(r"\\?\").unwrap_or(path));
        let mut inventory = Inventory::default();
        let image = inventory.lookup(exe);
        assert_eq!(image.name, "AskWall");
        assert_eq!(image.version, env!("CARGO_PKG_VERSION"));
        let machine = match std::env::consts::ARCH {
            "x86_64" => "x64",
            "x86" => "x86",
            "aarch64" => "ARM64",
            "arm" => "ARM",
            _ => panic!("unsupported PE architecture"),
        };
        assert_eq!(image.kind, machine);

        let suite = LocalMetadata {
            name: "Suite".into(),
            version: "0.1-test".into(),
            publisher: "Suite publisher".into(),
            ..Default::default()
        };
        insert(&mut inventory.folders, exe.parent().unwrap().to_owned(), &suite);
        let helper = inventory.lookup(exe);
        assert_eq!(helper.name, image.name);
        assert_eq!(helper.version, image.version);
        insert(&mut inventory.executables, exe.to_owned(), &suite);
        let exact = inventory.lookup(exe);
        assert_eq!(exact.name, image.name); // FileDescription remains executable-specific.
        assert_eq!(exact.version, suite.version);
        assert_eq!(exact.publisher, suite.publisher);
        assert_eq!(exact.kind, machine);
    }

    #[test]
    fn fixed_version_requires_valid_root_and_prefers_product_then_file() {
        let mut words = [0u16; std::mem::size_of::<VS_FIXEDFILEINFO>() / 2];
        words[4..8].copy_from_slice(&[2, 1, 4, 3]);
        assert!(fixed_version(&words).is_empty());
        words[0] = VS_FFI_SIGNATURE as u16;
        words[1] = (VS_FFI_SIGNATURE as u32 >> 16) as u16;
        assert!(fixed_version(&words[..12]).is_empty());
        assert_eq!(fixed_version(&words), "1.2.3.4");
        words[8..12].copy_from_slice(&[6, 5, 8, 7]);
        assert_eq!(fixed_version(&words), "5.6.7.8");
        words[4..12].fill(0);
        assert!(fixed_version(&words).is_empty());
    }

    #[test]
    fn display_text_stops_at_first_nul_and_rejects_control_and_bidi_overrides() {
        let clean = |s: &str| clean_text(&s.encode_utf16().collect::<Vec<_>>());
        assert_eq!(clean("  示例 🌐  \0other field"), "示例 🌐");
        assert_eq!(clean("  Contoso  "), "Contoso");
        assert_eq!(clean_text(&[65, 0, 0xd800]), "A");
        assert!(clean_text(&[0xd800]).is_empty());
        for unsafe_text in ["\0spoof", "a\nb", "\tname", "\u{202e}exe", "a\u{2066}b", "a\u{200f}"] {
            assert!(clean(unsafe_text).is_empty());
        }
    }

    #[test]
    fn exact_image_beats_unique_deepest_directory_and_collisions_are_not_guessed() {
        let mut inventory = Inventory::default();
        let suite = PathBuf::from(r"C:\Tools\Suite");
        let sub = suite.join("Editor");
        let exe = sub.join("client.exe");
        insert(&mut inventory.folders, suite, &record("Suite"));
        insert(&mut inventory.folders, sub.clone(), &record("Editor"));
        let (metadata, exact) = inventory.matched(&exe).unwrap();
        assert_eq!(metadata.name, "Editor");
        assert!(!exact);
        assert!(inventory.matched(Path::new(r"C:\Tools\SuiteTwo\client.exe")).is_none());
        insert(&mut inventory.folders, sub, &record("Another product"));
        assert!(inventory.matched(&exe).is_none());
        for _ in 0..2 {
            insert(&mut inventory.executables, exe.clone(), &record("Client"));
        }
        let (metadata, exact) = inventory.matched(&exe).unwrap();
        assert_eq!(metadata.name, "Client");
        assert!(exact);
        insert(&mut inventory.executables, exe.clone(), &record("Conflict"));
        assert!(inventory.matched(&exe).is_none());
    }

    #[test]
    fn public_roots_commands_and_remote_paths_are_never_directory_matches() {
        let inventory = Inventory::default();
        for path in [r"\\server\share\a.exe", r"\\?\UNC\server\share\a.exe",
                     r"\\.\C:\temp\a.exe", r"X:relative.exe", r"C:\dir\..\x.exe"] {
            assert!(!drive_path(Path::new(path)));
            assert_eq!(inventory.lookup(Path::new(path)), LocalMetadata::default());
        }
        for raw in [r"C:\", r"\\host\apps", r"\\?\C:\Tools", r"C:\x\..\y", r"C:\x:a", r"foo"] {
            assert!(registry_path(raw, false).is_none(), "{raw}");
        }
        for folder in [r"C:\Program Files", r"D:\Users\Pat", r"C:\Users\Pat\AppData\Local",
                       r"C:\Program Files (x86)\Common Files", r"C:\ProgramData"] {
            assert!(!specific_folder(Path::new(folder), &[]), "{folder}");
        }
        let shared = [String::from(r"d:\software")];
        assert!(!specific_folder(Path::new(r"D:\Software"), &shared));
        assert!(specific_folder(Path::new(r"D:\Software\Suite"), &shared));
        assert!(system_path(Path::new(r"D:\OS\System32"), Some(Path::new(r"D:\OS"))));
        assert!(system_path(Path::new(r"C:\Windows\System32"), None));
        assert!(registry_path(r#""C:\App\a.exe" --uninstall"#, true).is_none());
        assert_eq!(registry_path(r#""C:\My App\a,b.exe",-2"#, true).unwrap(),
            PathBuf::from(r"C:\My App\a,b.exe"));
        assert!(registry_path(r"C:\App\logo.ico,0", true).is_none());
    }

    #[test]
    fn synthetic_pe_headers_require_signature_and_matching_machine() {
        for (machine, magic, expected) in [
            (0x14cu16, 0x10bu16, "x86"), (0x8664, 0x20b, "x64"),
            (0xaa64, 0x20b, "ARM64"), (0x8664, 0x10b, ""),
        ] {
            let mut data = [0u8; 90];
            data[..2].copy_from_slice(b"MZ");
            data[60] = 64;
            data[64..68].copy_from_slice(b"PE\0\0");
            data[68..70].copy_from_slice(&machine.to_le_bytes());
            data[88..90].copy_from_slice(&magic.to_le_bytes());
            assert_eq!(pe_kind(&mut Cursor::new(data)), expected);
            data[64] = 0;
            assert_eq!(pe_kind(&mut Cursor::new(data)), "");
        }
        assert_eq!(pe_kind(&mut Cursor::new([0u8; 32])), "");
    }
}
