// AskWall — per-user startup at sign-in.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.

#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows::core::{PCWSTR, w};

pub const LOGIN_ARG: &str = "--autostart";

const RUN_SUBKEY: PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
const RUN_VALUE_NAME: PCWSTR = w!("AskWall");

fn reg_sz(value: &OsStr) -> Vec<u8> {
    value.encode_wide().chain([0]).flat_map(u16::to_le_bytes).collect()
}

fn quoted_path(exe: &Path) -> OsString {
    let mut value = OsString::from("\"");
    value.push(exe);
    value.push("\"");
    value
}

fn login_command(exe: &Path) -> Vec<u8> {
    let mut command = quoted_path(exe);
    command.push(" ");
    command.push(LOGIN_ARG);
    reg_sz(&command)
}

fn edit_run_value(
    access: REG_SAM_FLAGS,
    missing_ok: bool,
    edit: impl FnOnce(HKEY) -> WIN32_ERROR,
) -> io::Result<()> {
    let mut key = HKEY::default();
    let mut status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, RUN_SUBKEY, 0, access, &mut key) };
    if status == ERROR_SUCCESS {
        status = edit(key);
        unsafe { let _ = RegCloseKey(key); }
    }
    if status == ERROR_SUCCESS || (missing_ok && status == ERROR_FILE_NOT_FOUND) {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status.0 as i32))
    }
}

fn write_command(key: HKEY, data: &[u8]) -> WIN32_ERROR {
    unsafe { RegSetValueExW(key, RUN_VALUE_NAME, 0, REG_SZ, Some(data)) }
}

pub fn set_load_on_startup(enabled: bool) -> io::Result<()> {
    if enabled {
        let command = login_command(&std::env::current_exe()?);
        edit_run_value(KEY_SET_VALUE, false, |key| write_command(key, &command))
    } else {
        edit_run_value(KEY_SET_VALUE, true, |key| unsafe { RegDeleteValueW(key, RUN_VALUE_NAME) })
    }
}

/// Only replace this executable's original path-only value. Compare all UTF-16
/// bytes, including the terminator, so arguments and malformed values survive.
fn upgrade_legacy(
    exe: &Path,
    status: WIN32_ERROR,
    kind: REG_VALUE_TYPE,
    data: &[u8],
    write: impl FnOnce(&[u8]) -> WIN32_ERROR,
) -> WIN32_ERROR {
    if status == ERROR_FILE_NOT_FOUND || status == ERROR_MORE_DATA {
        return ERROR_SUCCESS;
    }
    if status != ERROR_SUCCESS { return status; }
    if kind == REG_SZ && (data == reg_sz(exe.as_os_str()) || data == reg_sz(&quoted_path(exe))) {
        return write(&login_command(exe));
    }
    ERROR_SUCCESS
}

pub fn upgrade_login_entry() -> io::Result<()> {
    let exe = std::env::current_exe()?;
    // Two quotes and one NUL are the longest possible addition to a legacy path.
    let mut data = vec![0u8; (exe.as_os_str().encode_wide().count() + 3) * size_of::<u16>()];
    let mut size = data.len() as u32;
    let mut kind = REG_VALUE_TYPE::default();
    edit_run_value(KEY_QUERY_VALUE | KEY_SET_VALUE, true, |key| {
        let status = unsafe {
            RegQueryValueExW(key, RUN_VALUE_NAME, None, Some(&mut kind), Some(data.as_mut_ptr()), Some(&mut size))
        };
        data.truncate(size as usize);
        upgrade_legacy(&exe, status, kind, &data, |bytes| write_command(key, bytes))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::ERROR_ACCESS_DENIED;
    use windows::Win32::System::Registry::REG_EXPAND_SZ;

    const EXE: &str = r"C:\用户\My Apps\AskWall.exe";

    #[test]
    fn login_command_quotes_the_whole_path_and_adds_one_argument() {
        let expected = reg_sz(OsStr::new(r#""C:\用户\My Apps\AskWall.exe" --autostart"#));
        assert_eq!(login_command(Path::new(EXE)), expected);
        for old in [EXE, r#""C:\用户\My Apps\AskWall.exe""#] {
            let mut written = None;
            let status = upgrade_legacy(Path::new(EXE), ERROR_SUCCESS, REG_SZ, &reg_sz(OsStr::new(old)), |bytes| {
                written = Some(bytes.to_vec());
                ERROR_SUCCESS
            });
            assert_eq!(status, ERROR_SUCCESS);
            assert_eq!(written.as_ref(), Some(&expected));
        }
    }

    #[test]
    fn login_upgrade_leaves_other_commands_and_malformed_values_alone() {
        let exe = Path::new(EXE);
        let untouched = |_: &[u8]| -> WIN32_ERROR { panic!("unexpected write") };
        for value in [
            "", r"C:\Other\AskWall.exe", r"C:\用户\My Apps\askwall.exe",
            r"C:\用户\My Apps\AskWall.exe ", r"C:\用户\My Apps\AskWall.exe --autostart",
            r#""C:\用户\My Apps\AskWall.exe" --autostart"#, r#""C:\用户\My Apps\AskWall.exe" --other"#,
        ] {
            let data = reg_sz(OsStr::new(value));
            assert_eq!(upgrade_legacy(exe, ERROR_SUCCESS, REG_SZ, &data, untouched), ERROR_SUCCESS);
        }
        let mut data = reg_sz(exe.as_os_str());
        assert_eq!(upgrade_legacy(exe, ERROR_SUCCESS, REG_EXPAND_SZ, &data, untouched), ERROR_SUCCESS);
        for len in [data.len() - 2, data.len() - 1] {
            assert_eq!(upgrade_legacy(exe, ERROR_SUCCESS, REG_SZ, &data[..len], untouched), ERROR_SUCCESS);
        }
        data.extend_from_slice(&[0, 0]);
        assert_eq!(upgrade_legacy(exe, ERROR_SUCCESS, REG_SZ, &data, untouched), ERROR_SUCCESS);
    }

    #[test]
    fn login_upgrade_skips_missing_or_long_values_and_reports_failures() {
        let exe = Path::new(EXE);
        let data = reg_sz(exe.as_os_str());
        let untouched = |_: &[u8]| -> WIN32_ERROR { panic!("unexpected write") };
        for status in [ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA] {
            assert_eq!(upgrade_legacy(exe, status, REG_SZ, &data, untouched), ERROR_SUCCESS);
        }
        assert_eq!(upgrade_legacy(exe, ERROR_ACCESS_DENIED, REG_SZ, &data, untouched), ERROR_ACCESS_DENIED);
        assert_eq!(upgrade_legacy(exe, ERROR_SUCCESS, REG_SZ, &data, |_| ERROR_ACCESS_DENIED), ERROR_ACCESS_DENIED);
    }
}
