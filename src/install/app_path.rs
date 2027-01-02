//! Resolve one exact ALE application ID. A missing file may still need a
//! block at its original location. Never synthesize a permit or a wildcard.

use super::{FilterAction, FilterCondition, InstallError, WfpError};
use crate::package_identity::{drive_path, folded_eq, missing_exe_parent};
use std::collections::HashMap;
use std::fs::File;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, HANDLE, LPARAM, WIN32_ERROR,
};
use windows::Win32::Globalization::{LCMAP_LOWERCASE, LCMapStringEx, LOCALE_NAME_INVARIANT};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, GetFinalPathNameByHandleW, VOLUME_NAME_NT,
};

/// An incremental replacement must find the old identity before removing
/// anything. The same drive letter could now refer to a different volume.
#[derive(Default)]
pub(super) struct MissingBlocks(HashMap<Vec<u8>, InstallError>);

impl MissingBlocks {
    pub(super) fn observe(&mut self, (field, bytes): (windows::core::GUID, &[u8])) {
        if field == windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_CONDITION_ALE_APP_ID {
            self.0.remove(bytes);
        }
    }

    pub(super) fn check(self) -> Result<(), InstallError> {
        match self.0.into_values().next() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

pub(super) fn resolve(
    path: &Path, action: FilterAction, rule: Option<&str>, pending: Option<&mut MissingBlocks>,
) -> Result<FilterCondition, InstallError> {
    from_lookup(path, action, rule, pending, crate::wfp::condition::resolved_app_id(path))
}

fn from_lookup(
    path: &Path, action: FilterAction, rule: Option<&str>, pending: Option<&mut MissingBlocks>,
    result: Result<Vec<u8>, WfpError>,
) -> Result<FilterCondition, InstallError> {
    match result {
        Ok(id) => Ok(FilterCondition::AppId(id)),
        Err(WfpError::AppIdFromFileName(status)) => {
            let error = InstallError::AppPath {
                path: path.to_owned(), rule_name: rule.map(str::to_owned), status,
            };
            if matches!(action, FilterAction::Block)
                && matches!(WIN32_ERROR(status), ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
            {
                if let Some(id) = missing_block_id(path) {
                    if let Some(pending) = pending { pending.0.insert(id.clone(), error); }
                    return Ok(FilterCondition::AppId(id));
                }
            }
            Err(error)
        }
        Err(e) => Err(e.into()),
    }
}

fn missing_block_id(path: &Path) -> Option<Vec<u8>> {
    let parent = missing_exe_parent(path)?;
    if super::matches_system_host(path, crate::paths::system_windows_dir, folded_eq) {
        return None;
    }
    let dir = File::options().access_mode(FILE_READ_ATTRIBUTES.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(&parent).ok()?;
    let meta = dir.metadata().ok()?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return None;
    }
    let handle = HANDLE(dir.as_raw_handle() as isize);
    let size = unsafe { GetFinalPathNameByHandleW(handle, &mut [], VOLUME_NAME_NT) } as usize;
    if size == 0 { return None; }
    let mut buf = vec![0; size];
    let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, VOLUME_NAME_NT) } as usize;
    if len == 0 || len >= size { return None; }
    let nt = String::from_utf16(&buf[..len]).ok()?;
    let id = exact_id(path, &parent, &nt)?;
    // Don't retain a guessed identity if an update restored the target or
    // changed which of its ancestors exists while the handle was open.
    (missing_exe_parent(path)? == parent).then_some(id)
}

// Neither a DOS device name nor an 8.3 alias identifies a unique missing file.
fn ambiguous_component(part: &str) -> bool {
    let (stem, ext) = part.split_once('.').unwrap_or((part, ""));
    let stem = stem.trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "NUL" | "AUX" | "PRN" | "CONIN$" | "CONOUT$") {
        return true;
    }
    if let Some(port) = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT")) {
        if matches!(port, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³") {
            return true;
        }
    }
    stem.chars().count() <= 8 && ext.chars().count() <= 3 && !ext.contains('.')
        && stem.rsplit_once('~').is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn exact_id(path: &Path, parent: &Path, nt_parent: &str) -> Option<Vec<u8>> {
    // Require a direct volume mapping. Reject redirected drives and aliases
    // rather than attaching the missing tail to a different directory.
    let drive = drive_path(path)?;
    let nt = nt_parent.strip_prefix(r"\Device\")?;
    let (volume, relative) = nt.split_once('\\').unwrap_or((nt, ""));
    if volume.is_empty() || !folded_eq(Path::new(relative), parent.strip_prefix(drive).ok()?) {
        return None;
    }
    let tail = path.strip_prefix(parent).ok()?.to_str()?;
    if tail.is_empty() || tail.split('\\').any(ambiguous_component) {
        return None;
    }
    // FWPM_CONDITION_ALE_APP_ID is the lower-case, NUL-terminated NT
    // device path in UTF-16. Keep matching independent of the UI locale.
    let full = format!(r"{}\{}", nt_parent.trim_end_matches('\\'), tail);
    let wide: Vec<_> = full.encode_utf16().collect();
    let mut lower = vec![0; wide.len() + 1];
    let count = unsafe {
        LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, &wide,
            Some(&mut lower[..wide.len()]), None, None, LPARAM(0))
    };
    if count as usize != wide.len() { return None; }
    Some(lower.into_iter().flat_map(u16::to_le_bytes).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::{InstallReport, app_keys};
    use std::path::PathBuf;

    fn missing_scope(
        path: &Path, action: FilterAction, rule: Option<&str>, status: u32,
    ) -> Result<FilterCondition, InstallError> {
        from_lookup(path, action, rule, None, Err(WfpError::AppIdFromFileName(status)))
    }

    fn decode(condition: &FilterCondition) -> String {
        let FilterCondition::AppId(bytes) = condition else { panic!("expected exact app ID") };
        let buf: Vec<_> = bytes.chunks_exact(2).map(|w| u16::from_le_bytes([w[0], w[1]])).collect();
        assert_eq!(buf.last(), Some(&0));
        String::from_utf16(&buf[..buf.len() - 1]).unwrap()
    }

    #[test]
    fn missing_block_matches_the_whole_device_path_including_the_version_folder() {
        let parent = Path::new(r"X:\My Apps");
        let file = Path::new(r"X:\My Apps\V1.5\工具\Éditor.EXE");
        let root = r"\Device\HarddiskVolume42";
        let dir = r"\Device\HarddiskVolume42\My Apps";
        let expected = r"\device\harddiskvolume42\my apps\v1.5\工具\éditor.exe";
        for (existing, nt) in [(parent, dir), (Path::new(r"X:\"), root)] {
            let bytes = exact_id(file, existing, nt).unwrap();
            assert_eq!(decode(&FilterCondition::AppId(bytes)), expected);
        }
        assert!(exact_id(file, parent, r"\Device\HarddiskVolume42\Redirected\My Apps").is_none());
        assert!(exact_id(file, parent, r"\\server\My Apps").is_none());
        for name in [r"OLDAPP~1\Client.exe", "NUL.exe", r"COM1\Client.exe", r"Lpt².Txt\Client.exe"] {
            assert!(exact_id(&parent.join(name), parent, dir).is_none());
        }
        assert!(exact_id(&parent.join(r"Program~2026.12\Client.exe"), parent, dir).is_some());
    }

    #[test]
    fn deleted_file_and_removed_parent_keep_the_same_block_and_never_grant() {
        let root = std::env::temp_dir().join(format!("AskWall-scope-{}", std::process::id()));
        let dir = root.join("Version 1");
        let file = dir.join("Client.EXE");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&file, b"temporary sample").unwrap();
        assert!(missing_scope(&file, FilterAction::Block, None, 3).is_err());
        std::fs::remove_file(&file).unwrap();
        let before = missing_scope(&file, FilterAction::Block, None, 2).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        let after = missing_scope(&file, FilterAction::Block, Some("old client"), 3).unwrap();
        assert_eq!(decode(&before), decode(&after));
        assert!(decode(&after).ends_with(r"\version 1\client.exe"));
        let other = root.join(r"Version 2\Client.EXE");
        let other = missing_scope(&other, FilterAction::Block, None, 3).unwrap();
        assert_ne!(decode(&before), decode(&other));
        assert_eq!(app_keys(&[before.clone(), other]).unwrap().len(), 2);
        assert!(app_keys(&[before, after]).is_err());
        for code in [2, 3, 5] {
            assert!(missing_scope(&file, FilterAction::Permit, None, code).is_err());
        }
        assert!(missing_scope(&file, FilterAction::Block, None, 5).is_err());
        std::fs::remove_dir(&root).unwrap();
    }

    #[test]
    fn incremental_missing_block_needs_the_previous_file_identity_before_commit() {
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_PACKAGE_ID,
        };
        let path = std::env::temp_dir().join(format!("AskWall-absent-{}.exe", std::process::id()));
        for matches in [false, true] {
            let mut pending = MissingBlocks::default();
            let FilterCondition::AppId(id) = from_lookup(
                &path, FilterAction::Block, None, Some(&mut pending), Err(WfpError::AppIdFromFileName(2)),
            ).unwrap() else { panic!("expected file scope") };
            pending.observe((FWPM_CONDITION_ALE_PACKAGE_ID, &id));
            pending.observe((FWPM_CONDITION_ALE_APP_ID, b"unrelated volume"));
            if matches { pending.observe((FWPM_CONDITION_ALE_APP_ID, &id)); }
            assert_eq!(pending.check().is_ok(), matches);
        }
    }

    #[test]
    fn unresolved_scope_reports_the_rule_path_and_code_and_aborts_the_batch() {
        let good = Path::new("visible.exe");
        let bad = PathBuf::from(r"\\offline\share\app.exe");
        let mut committed = false;
        let mut submit = || -> Result<(), InstallError> {
            let scopes = [
                from_lookup(good, FilterAction::Block, None, None, Ok(vec![1, 2]))?,
                missing_scope(&bad, FilterAction::Block, Some("Test rule"), 3)?,
            ];
            app_keys(&scopes)?;
            InstallReport::default().finish(true, || { committed = true; Ok(()) })?;
            Ok(())
        };
        let detail = submit().unwrap_err().to_string();
        assert!(!committed);
        assert!(detail.contains("Test rule") && detail.contains(bad.to_str().unwrap()));
        assert!(detail.contains("0x00000003"));
        assert!(!detail.contains("%{"));
        let plain = missing_scope(&bad, FilterAction::Block, None, 5).unwrap_err().to_string();
        assert!(plain.contains(bad.to_str().unwrap()) && plain.contains("0x00000005"));
    }
}
