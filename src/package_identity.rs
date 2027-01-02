//! Read-only identity checks. A match is a candidate, never a grant.
//! The caller must still check prior decisions, pending prompts and hash policy.

use crate::profile::App;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE};
use windows::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_ID_INFO, FILE_READ_ATTRIBUTES, FileIdInfo, GetDriveTypeW, GetFileInformationByHandleEx,
};
use windows::Win32::Storage::Packaging::Appx::{
    GetPackagePathByFullName, GetPackagesByPackageFamily, GetStagedPackageOrigin,
    PACKAGE_FAMILY_NAME_MAX_LENGTH, PACKAGE_FULL_NAME_MAX_LENGTH, PackageFamilyNameFromFullName,
    PackageOrigin, PackageOrigin_Inbox, PackageOrigin_Store, PackageOrigin_Unknown,
};
use windows::Win32::UI::Shell::FOLDERID_ProgramFiles;
use windows::core::{PCWSTR, PWSTR};

pub(crate) fn folded_eq(a: &Path, b: &Path) -> bool {
    if a.as_os_str().is_ascii() && b.as_os_str().is_ascii() {
        return a.as_os_str().eq_ignore_ascii_case(b.as_os_str());
    }
    let a: Vec<_> = a.as_os_str().encode_wide().collect();
    let b: Vec<_> = b.as_os_str().encode_wide().collect();
    unsafe { CompareStringOrdinal(&a, &b, true) == CSTR_EQUAL }
}

// Reject UNC/device names, streams, alternate separators, relative components
// and Win32 aliases before touching the filesystem. Do not normalize them.
pub(crate) fn drive_path(path: &Path) -> Option<&str> {
    let s = path.to_str()?;
    let drive = s.get(..3)?;
    if !drive.as_bytes()[0].is_ascii_alphabetic() || !drive.ends_with(":\\") {
        return None;
    }
    for part in s[3..].split('\\') {
        if part.is_empty() || part.ends_with([' ', '.'])
            || part.contains(['/', ':', '"', '<', '>', '|', '*', '?', '\0'])
        {
            return None;
        }
    }
    Some(drive)
}

#[derive(PartialEq, Eq, Debug)]
enum State {
    Missing(PathBuf),
    File,
}

// Walk from the volume root, never through a junction, symlink, placeholder
// or other reparse point. Access denied is NOT evidence of removal.
fn local_file(path: &Path) -> Option<State> {
    const DRIVE_FIXED: u32 = 3;
    let drive = drive_path(path)?;
    let root: Vec<u16> = drive.encode_utf16().chain([0]).collect();
    if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } != DRIVE_FIXED {
        return None;
    }
    let mut current = PathBuf::from(drive);
    for component in path.strip_prefix(drive).ok()?.components() {
        current.push(component);
        let meta = match fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                current.pop();
                return Some(State::Missing(current));
            }
            Err(_) => return None,
        };
        if meta.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT.0 | FILE_ATTRIBUTE_OFFLINE.0
            | FILE_ATTRIBUTE_RECALL_ON_OPEN.0 | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0) != 0 {
            return None;
        }
        if meta.is_file() {
            return (current == path).then_some(State::File);
        }
        if !meta.is_dir() {
            return None;
        }
    }
    None
}

/// The last existing directory before a missing executable or version folder.
/// A denied parent, offline drive, junction or cloud placeholder is inconclusive.
pub(crate) fn missing_exe_parent(path: &Path) -> Option<PathBuf> {
    if !path.extension()?.eq_ignore_ascii_case("exe") { return None; }
    let State::Missing(parent) = local_file(path)? else { return None };
    Path::new(drive_path(path)?).is_dir().then_some(parent)
}

pub(crate) fn definitely_missing(path: &Path) -> bool {
    missing_exe_parent(path).is_some()
}

pub(crate) fn present_file(path: &Path) -> bool {
    local_file(path) == Some(State::File)
}

pub(crate) fn replaced_file(old: &Path, new: &Path) -> bool {
    present_file(new) && matches!(local_file(old), Some(State::Missing(_)))
}

pub(crate) fn file_id(file: &File) -> Option<FILE_ID_INFO> {
    let mut info = FILE_ID_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle() as isize),
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
        .ok()?;
    }
    Some(info)
}

fn same_object(a: &Path, b: &Path, directory: bool) -> bool {
    // Keep both handles open so a deleted file ID cannot be recycled between probes.
    let mut options = File::options();
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT.0;
    if directory {
        flags |= FILE_FLAG_BACKUP_SEMANTICS.0;
    }
    options.access_mode(FILE_READ_ATTRIBUTES.0).custom_flags(flags);
    let (Ok(a), Ok(b)) = (options.open(a), options.open(b)) else {
        return false;
    };
    matches!((file_id(&a), file_id(&b)), (Some(a), Some(b)) if a == b)
}

/// A differently cased path must refer to the same volume and file ID.
/// A string comparison alone would conflate distinct files on case-sensitive NTFS.
pub fn same_application(a: &Path, b: &Path) -> bool {
    if a.as_os_str() == b.as_os_str() {
        return true;
    }
    if !folded_eq(a, b) || !present_file(a) || !present_file(b) {
        return false;
    }
    let (Some(parent_a), Some(parent_b)) = (a.parent(), b.parent()) else {
        return false;
    };
    // A hard link in a distinct case-sensitive directory is a different path.
    (parent_a.as_os_str() == parent_b.as_os_str() || same_object(parent_a, parent_b, true))
        && same_object(a, b, false)
}

#[derive(Debug)]
struct Package<'a> {
    root: &'a str,
    full: &'a str,
    name: &'a str,
    version: [u16; 4],
    arch: &'a str,
    resource: &'a str,
    publisher: &'a str,
    exe: &'a Path,
}

fn package<'a>(root: &Path, path: &'a Path) -> Option<Package<'a>> {
    drive_path(path)?;
    // WFP may report lowercase paths. Check the object against the OS path
    // later, including the parent ID for a differently cased directory.
    let root = root.to_str()?;
    let (prefix, tail) = path.to_str()?.split_at_checked(root.len())?;
    if !prefix.eq_ignore_ascii_case(root) {
        return None;
    }
    let tail = tail.strip_prefix('\\')?;
    let (full, exe) = tail.split_once('\\')?;
    let exe = Path::new(exe);
    if !exe.extension()?.eq_ignore_ascii_case("exe")
        || full.len() > PACKAGE_FULL_NAME_MAX_LENGTH as usize
        || !full.is_ascii()
    {
        return None;
    }
    let mut parts = full.split('_');
    let (name, ver, arch, resource, publisher) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    if parts.next().is_some() || name.is_empty() || arch.is_empty() || publisher.len() != 13 {
        return None;
    }
    let mut nums = ver.split('.');
    let mut version = [0u16; 4];
    for n in &mut version {
        let s = nums.next()?;
        if s.starts_with('+') || (s.len() > 1 && s.starts_with('0')) {
            return None;
        }
        *n = s.parse().ok()?;
    }
    if nums.next().is_some() {
        return None;
    }
    Some(Package {
        root: prefix,
        full,
        name,
        version,
        arch,
        resource,
        publisher,
        exe,
    })
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn family(full: &[u16]) -> Option<Vec<u16>> {
    let mut buf = vec![0u16; PACKAGE_FAMILY_NAME_MAX_LENGTH as usize + 1];
    let mut len = buf.len() as u32;
    let result = unsafe {
        PackageFamilyNameFromFullName(PCWSTR(full.as_ptr()), &mut len, PWSTR(buf.as_mut_ptr()))
    };
    if result != ERROR_SUCCESS || !(2..=buf.len() as u32).contains(&len) {
        return None;
    }
    buf.truncate(len as usize);
    (buf.last() == Some(&0)).then_some(buf)
}

// A staged package may belong to a different user. Require the current user
// to have exactly this version registered, with no side-by-side executable
// package of the same architecture/resource.
fn registered(family: &[u16], new: &Package<'_>) -> Option<String> {
    let family = PCWSTR(family.as_ptr());
    let (mut count, mut chars) = (0, 0);
    let rc = unsafe {
        GetPackagesByPackageFamily(family, &mut count, None, &mut chars, PWSTR::null())
    };
    if rc != ERROR_INSUFFICIENT_BUFFER
        || !(1..=1024).contains(&count)
        || !(1..=count * (PACKAGE_FULL_NAME_MAX_LENGTH + 1)).contains(&chars)
    {
        return None;
    }
    let mut names = vec![PWSTR::null(); count as usize];
    let mut buf = vec![0u16; chars as usize];
    let rc = unsafe {
        GetPackagesByPackageFamily(
            family,
            &mut count,
            Some(names.as_mut_ptr()),
            &mut chars,
            PWSTR(buf.as_mut_ptr()),
        )
    };
    if rc != ERROR_SUCCESS || count as usize != names.len() {
        return None;
    }
    let mut found = None;
    for name in names {
        if name.is_null() {
            return None;
        }
        // Each string is backed by 'buf' for the duration of this loop.
        let name = unsafe { name.to_string() }.ok()?;
        if name.eq_ignore_ascii_case(new.full) && found.is_none() {
            found = Some(name);
        } else {
            let mut parts = name.split('_').skip(2);
            if parts.next()?.eq_ignore_ascii_case(new.arch)
                && parts.next()?.eq_ignore_ascii_case(new.resource)
            {
                return None;
            }
        }
    }
    found
}

fn trusted_origin(origin: PackageOrigin) -> bool {
    origin == PackageOrigin_Store || origin == PackageOrigin_Inbox
}

fn verified_install(root: &Path, old: &Package<'_>, new: &Package<'_>) -> Option<()> {
    let family_name = family(&wide(new.full))?;
    if family(&wide(old.full))? != family_name {
        return None;
    }
    let registered_name = registered(&family_name, new)?;
    let full = wide(&registered_name);
    let name = PCWSTR(full.as_ptr());
    let mut origin = PackageOrigin_Unknown;
    if unsafe { GetStagedPackageOrigin(name, &mut origin) } != ERROR_SUCCESS
        || !trusted_origin(origin)
    {
        return None;
    }
    let installation = root.join(registered_name);
    let expected: Vec<_> = installation.as_os_str().encode_wide().chain([0]).collect();
    let mut path = vec![0u16; expected.len()];
    let mut len = path.len() as u32;
    let rc = unsafe { GetPackagePathByFullName(name, &mut len, PWSTR(path.as_mut_ptr())) };
    if rc != ERROR_SUCCESS || len as usize != expected.len() || path != expected {
        return None;
    }
    let observed = Path::new(new.root).join(new.full).join(new.exe);
    same_application(&installation.join(new.exe), &observed).then_some(())
}

fn same_component(a: &Package<'_>, b: &Package<'_>) -> bool {
    a.name.eq_ignore_ascii_case(b.name)
        && a.publisher.eq_ignore_ascii_case(b.publisher)
        && folded_eq(a.exe, b.exe)
}

fn candidate(apps: &[App], root: &Path, new: &Package<'_>) -> Option<usize> {
    let mut found = None;
    for (index, app) in apps.iter().enumerate() {
        let path = app.resolved_path();
        let Some(old) = package(root, &path) else {
            continue;
        };
        if !same_component(&old, new) {
            continue;
        }
        // Treat case-only changes, profile aliases and multiple candidates
        // as ambiguous. The old file is gone so we cannot compare its ID.
        if found.is_some()
            || app.path.as_os_str() != path.as_os_str()
            || old.root != new.root
            || old.name != new.name
            || old.publisher != new.publisher
            || old.arch != new.arch
            || old.resource != new.resource
            || old.exe.as_os_str() != new.exe.as_os_str()
            || old.version >= new.version
        {
            return None;
        }
        found = Some(index);
    }
    found
}

fn package_root(paths: &[&Path]) -> Option<PathBuf> {
    for path in paths {
        if !path.components().any(|c| c.as_os_str().eq_ignore_ascii_case("WindowsApps")) {
            return None;
        }
        drive_path(path)?;
    }
    Some(crate::paths::known_folder(&FOLDERID_ProgramFiles)?.join("WindowsApps"))
}

/// Path prefilter only. The old file may still exist and registration is unchecked.
pub(crate) fn package_candidate(apps: &[App], new_path: &Path) -> Option<usize> {
    let root = package_root(&[new_path])?;
    candidate(apps, &root, &package(&root, new_path)?)
}

/// Detect competing paths in either version order. Never use this to grant access.
pub(crate) fn same_package_component(a: &Path, b: &Path) -> bool {
    let Some(root) = package_root(&[a, b]) else { return false };
    let (Some(a), Some(b)) = (package(&root, a), package(&root, b)) else { return false };
    same_component(&a, &b)
}

/// Find an unambiguous, removed predecessor under the OS Program Files root.
/// Never infer identity from a filename, publisher display name or versioned
/// folder alone. Other installation layouts need explicit user review.
pub fn previous_version(apps: &[App], new_path: &Path) -> Option<usize> {
    let root = package_root(&[new_path])?;
    let new = package(&root, new_path)?;
    let index = candidate(apps, &root, &new)?;
    let old_path = &apps[index].path;
    let old = package(&root, old_path)?;
    verified_install(&root, &old, &new)?;
    replaced_file(old_path, new_path).then_some(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Storage::Packaging::Appx::{
        PackageOrigin_DeveloperSigned, PackageOrigin_DeveloperUnsigned,
        PackageOrigin_LineOfBusiness, PackageOrigin_Unsigned,
    };

    const ROOT: &str = r"C:\Program Files\WindowsApps";
    const OLD: &str = r"AskWall.Test_1.9.0.0_x64__8wekyb3d8bbwe\bin\client.exe";
    const NEW: &str = r"AskWall.Test_1.10.0.0_x64__8wekyb3d8bbwe\bin\client.exe";

    fn app(path: &str) -> App {
        App {
            path: Path::new(ROOT).join(path),
            is_enabled: true,
            explicit_block: false,
            is_silent: false,
            prompt_shown: false,
            is_undeletable: false,
            timestamp: 0,
            timer: 0,
            hash: None,
            update_identity: None,
            review_change: false,
            comment: None,
        }
    }

    fn find(apps: &[App]) -> Option<usize> {
        let path = app(NEW).path;
        let root = Path::new(ROOT);
        candidate(apps, root, &package(root, &path).unwrap())
    }

    #[test]
    fn package_prefilters_reject_non_store_and_non_local_paths() {
        let old = app(OLD);
        for path in [
            Path::new(r"C:\Apps").join(NEW),
            Path::new(r"C:\Program Files\WindowsAppsFake").join(NEW),
            Path::new(r"\\host\share\WindowsApps").join(NEW),
            Path::new(r"WindowsApps").join(NEW),
        ] {
            assert_eq!(package_candidate(std::slice::from_ref(&old), &path), None);
            assert!(!same_package_component(&old.path, &path));
            assert!(!same_package_component(&path, &old.path));
        }
        assert!(!present_file(Path::new(r"\\host\share\client.exe")));
        assert!(!present_file(Path::new(r"relative\client.exe")));
    }

    #[test]
    fn package_conflicts_include_aliases_in_either_order_without_authorizing_them() {
        let root = Path::new(ROOT);
        let previous = app(OLD);
        let old = package(root, &previous.path).unwrap();
        for name in [NEW.to_owned(), NEW.to_ascii_lowercase(), NEW.replace("x64__", "arm64_en_")] {
            let path = root.join(name);
            let other = package(root, &path).unwrap();
            assert!(same_component(&old, &other) && same_component(&other, &old));
            assert_eq!(candidate(std::slice::from_ref(&previous), root, &other),
                (path == root.join(NEW)).then_some(0));
        }
        for name in [
            NEW.replace("AskWall.Test", "AskWall.Other"),
            NEW.replace("8wekyb3d8bbwe", "8wekyb3d8bbwf"),
            NEW.replace("bin", "other"),
            NEW.replace("client", "helper"),
        ] {
            let path = root.join(name);
            assert!(!same_component(&old, &package(root, &path).unwrap()));
        }
    }

    #[test]
    fn only_one_strict_numeric_predecessor_can_be_considered() {
        let helper = app(&OLD.replace("client.exe", "helper.exe"));
        assert_eq!(find(&[helper, app(OLD)]), Some(1));
        assert_eq!(find(&[app(NEW)]), None);
        assert_eq!(find(&[app(OLD), app(NEW)]), None);
        assert_eq!(find(&[app(OLD), app(OLD)]), None);
        for version in ["1.8.0.0", "1.10.0.1", "2.0.0.0"] {
            let other = app(&OLD.replace("1.9.0.0", version));
            assert_eq!(find(&[app(OLD), other]), None);
        }
    }

    #[test]
    fn consistently_lowercase_wfp_paths_remain_candidates_only() {
        let root = Path::new(ROOT);
        let mut old = app(OLD);
        old.path = PathBuf::from(old.path.to_str().unwrap().to_ascii_lowercase());
        let new_path = PathBuf::from(app(NEW).path.to_str().unwrap().to_ascii_lowercase());
        let new = package(root, &new_path).unwrap();
        let apps = [old];
        assert_eq!(candidate(&apps, root, &new), Some(0));
        assert_eq!(previous_version(&apps, &new_path), None);
    }

    #[test]
    fn changes_in_identity_or_executable_do_not_inherit() {
        for changed in [
            OLD.replace("AskWall.Test", "AskWall.Other"),
            OLD.replace("8wekyb3d8bbwe", "8wekyb3d8bbwf"),
            OLD.replace("x64", "arm64"),
            OLD.replace("x64__", "x64_en_"),
            OLD.replace("client", "Client"),
            OLD.replace("bin", "other"),
            OLD.replace("client", "helper"),
        ] {
            assert_eq!(find(&[app(&changed)]), None, "{changed}");
        }
        let case_alias = app(&OLD.replace("client", "Client"));
        assert_eq!(find(&[app(OLD), case_alias]), None);
        let mut root_alias = app(OLD);
        root_alias.path = Path::new(r"C:\Program Files\windowsapps").join(OLD);
        assert_eq!(find(&[app(OLD), root_alias]), None);
    }

    #[test]
    fn malformed_and_redirectable_paths_fail_closed() {
        let root = Path::new(ROOT);
        for bad in [
            Path::new(r"C:\Users\me\WindowsApps").join(NEW),
            Path::new(r"C:\Program Files\WindowsAppsFake").join(NEW),
            Path::new(r"\\host\share\WindowsApps").join(NEW),
            Path::new(r"\\?\C:\Program Files\WindowsApps").join(NEW),
            root.join(NEW.replace("bin", r"..\other")),
            root.join(NEW.replace("bin", r"bin\.")),
            root.join(NEW.replace("bin", "bin ")),
            root.join(NEW.replace("client.exe", "client.exe:other.exe")),
            root.join(NEW.replace("client.exe", "client.dll")),
            root.join(NEW.replace("1.10.0.0", "1.10.0")),
            root.join(NEW.replace("1.10.0.0", "1.010.0.0")),
            root.join(NEW.replace("1.10.0.0", "1.65536.0.0")),
        ] {
            assert!(package(root, &bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn staged_or_developer_package_is_not_sufficient() {
        assert!(trusted_origin(PackageOrigin_Store));
        assert!(trusted_origin(PackageOrigin_Inbox));
        for origin in [
            PackageOrigin_Unknown,
            PackageOrigin_DeveloperSigned,
            PackageOrigin_DeveloperUnsigned,
            PackageOrigin_Unsigned,
            PackageOrigin_LineOfBusiness,
        ] {
            assert!(!trusted_origin(origin));
        }
        // Invented package name under a real-looking root, without an OS registration.
        assert_eq!(previous_version(&[app(OLD)], &app(NEW).path), None);
    }

    #[test]
    fn cleanup_needs_a_missing_executable_on_an_available_fixed_disk() {
        for invalid in [
            r"\\host\share\client.exe", r"\\?\C:\missing.exe", r"C:\temp\*.exe",
            r"C:\temp\..\client.exe", r"relative.exe", r"C:\tmp\service.dll",
        ] {
            assert!(!definitely_missing(Path::new(invalid)), "{invalid}");
        }
        let this = std::env::current_exe().unwrap();
        let path = this.to_str().unwrap();
        let path = Path::new(path.strip_prefix(r"\\?\").unwrap_or(path));
        assert!(!definitely_missing(path));
        assert!(!replaced_file(path, path));
        if local_file(path) == Some(State::File) {
            let absent = path.with_extension("askwall-missing-sample.exe");
            assert!(definitely_missing(&absent));
            assert!(replaced_file(&absent, path));
            assert!(!replaced_file(path, &absent));
            assert!(!definitely_missing(&path.join("client.exe")));
        }
    }

    #[test]
    fn folded_paths_alone_or_same_basename_are_not_identity() {
        let a = Path::new(r"A\client.exe");
        assert!(same_application(a, a));
        assert!(!same_application(a, Path::new(r"B\client.exe")));
        assert!(!same_application(a, Path::new(r"a\CLIENT.EXE")));
        assert!(!same_application(
            Path::new(r"\\host\share\client.exe"),
            Path::new(r"\\HOST\share\client.exe"),
        ));
    }
}
