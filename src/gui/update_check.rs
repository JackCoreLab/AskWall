// AskWall — user-initiated release check.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.
//
// Help → Check for updates queries the publisher's GitHub release feed.
// The main window reports the result and can open the release page.

#![cfg(windows)]

use std::ffi::c_void;

use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WinHttpCloseHandle, WinHttpConnect,
    WinHttpOpen, WinHttpOpenRequest, WinHttpReadData, WinHttpReceiveResponse,
    WinHttpSendRequest,
};
use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_USER};
use windows::core::PCWSTR;

use super::wide;

/// Both successful results carry a single-use UpdateInfo token in wparam.
pub const WM_USER_UPDATE_AVAILABLE: u32 = WM_USER + 0x150;
pub const WM_USER_UPDATE_UPTODATE: u32 = WM_USER + 0x151;

/// The release tag could not be fetched or parsed. No payload.
pub const WM_USER_UPDATE_ERROR: u32 = WM_USER + 0x152;

/// Payload heap-allocated by the worker, reclaimed by the wndproc.
/// Carries both the latest tag (for the dialog text) and the URL
/// to open if the user accepts.
pub struct UpdateInfo {
    pub latest_tag: String,
    pub releases_url: String,
}

// A local build has no release feed. Only the actual publisher can
// designate a GitHub owner at build time, never from a user profile.
const REPO_NAME: &str = "AskWall";
fn owner() -> Option<&'static str> {
    option_env!("ASKWALL_GITHUB_OWNER").filter(|s| {
        !s.is_empty() && s.len() <= 39 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    })
}

pub fn configured() -> bool {
    owner().is_some()
}

pub fn releases_page() -> Option<String> {
    Some(format!("https://github.com/{}/{REPO_NAME}/releases", owner()?))
}

/// Check on request and report the result to the main window.
pub fn check_async_manual(main_hwnd: HWND, current_version: &str) {
    let Some(owner) = owner() else { return };
    let current = current_version.to_owned();
    let hwnd_raw = main_hwnd.0;
    std::thread::spawn(move || {
        let hwnd = HWND(hwnd_raw);
        let Some(latest) = fetch_latest_tag(owner, REPO_NAME) else {
            unsafe {
                let _ = PostMessageW(hwnd, WM_USER_UPDATE_ERROR, WPARAM(0), LPARAM(0));
            }
            return;
        };
        let msg = if is_strictly_newer(&latest, &current) {
            WM_USER_UPDATE_AVAILABLE
        } else {
            WM_USER_UPDATE_UPTODATE
        };
        let token = super::msg_slab::stash(UpdateInfo {
            latest_tag: latest,
            releases_url: format!("https://github.com/{owner}/{REPO_NAME}/releases/latest"),
        });
        // The main window may have been destroyed while fetching the tag.
        if unsafe { PostMessageW(hwnd, msg, WPARAM(token), LPARAM(0)) }.is_err() {
            let _ = super::msg_slab::take::<UpdateInfo>(token);
        }
    });
}

/// Hit `https://api.github.com/repos/<owner>/<name>/releases/latest`
/// and pull the `"tag_name"` value out of the JSON. Returns the
/// raw tag (e.g. "v1.2.3") so the caller's comparison can decide
/// whether to strip the leading `v`.
fn fetch_latest_tag(owner: &str, name: &str) -> Option<String> {
    let path = format!("/repos/{owner}/{name}/releases/latest");
    let body = http_get_https("api.github.com", 443, &path)?;
    parse_tag_name(&body)
}

/// Pull `"tag_name":"value"` out of a JSON blob using a literal
/// string search. Cheap and dependency-free; sufficient for the
/// well-known shape GitHub returns. A missing tag is a check failure.
///
/// Doesn't try to handle escape sequences in the value because
/// GitHub release tags are restricted to safe characters in
/// practice (no quotes, no backslashes).
fn parse_tag_name(json: &str) -> Option<String> {
    let key = "\"tag_name\"";
    let key_idx = json.find(key)?;
    let after_key = &json[key_idx + key.len()..];
    // Skip whitespace and the colon.
    let colon_idx = after_key.find(':')?;
    let after_colon = &after_key[colon_idx + 1..];
    let quote_idx = after_colon.find('"')?;
    let after_open_quote = &after_colon[quote_idx + 1..];
    let close_idx = after_open_quote.find('"')?;
    let value = &after_open_quote[..close_idx];
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Compare two version strings. `latest` and `current` may carry
/// a leading `v` (we strip both); each is then split on `.`,
/// numeric components compared lexicographically, non-numeric
/// segments treated as 0 (so a `1.0.0-rc1` tag compares as
/// `1.0.0`). Returns true iff `latest` is strictly greater.
///
/// Pre-release identifiers and build metadata are ignored —
/// keeps the comparison simple, and amwall releases don't use
/// either right now.
fn is_strictly_newer(latest: &str, current: &str) -> bool {
    let a = strip_v(latest);
    let b = strip_v(current);
    let parse = |s: &str| -> Vec<u32> {
        s.split('.')
            .map(|seg| seg.split(|c: char| !c.is_ascii_digit()).next().unwrap_or(""))
            .map(|seg| seg.parse::<u32>().unwrap_or(0))
            .collect()
    };
    let av = parse(a);
    let bv = parse(b);
    let max_len = av.len().max(bv.len());
    for i in 0..max_len {
        let ai = *av.get(i).unwrap_or(&0);
        let bi = *bv.get(i).unwrap_or(&0);
        if ai != bi {
            return ai > bi;
        }
    }
    false
}

fn strip_v(s: &str) -> &str {
    s.strip_prefix('v').or_else(|| s.strip_prefix('V')).unwrap_or(s)
}

/// One-shot HTTPS GET. Returns the response body as a UTF-8
/// String, or `None` on any failure (no resolution, TLS reject,
/// non-2xx response, body too large, etc.). All HINTERNET
/// handles are closed regardless of which step failed.
fn http_get_https(host: &str, port: u16, path: &str) -> Option<String> {
    let user_agent = wide(&format!(
        "AskWall/{}",
        env!("CARGO_PKG_VERSION")
    ));
    let whost = wide(host);
    let wpath = wide(path);
    let wmethod = wide("GET");

    unsafe {
        let session = WinHttpOpen(
            PCWSTR(user_agent.as_ptr()),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if session.is_null() {
            return None;
        }

        // RAII-style cleanup: close every handle we open as we
        // exit, regardless of which step failed. nested helper
        // closures keep the unwind chain explicit.
        let connect = WinHttpConnect(session, PCWSTR(whost.as_ptr()), port, 0);
        if connect.is_null() {
            let _ = WinHttpCloseHandle(session);
            return None;
        }

        let request = WinHttpOpenRequest(
            connect,
            PCWSTR(wmethod.as_ptr()),
            PCWSTR(wpath.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if request.is_null() {
            let _ = WinHttpCloseHandle(connect);
            let _ = WinHttpCloseHandle(session);
            return None;
        }

        let send_result = WinHttpSendRequest(request, None, None, 0, 0, 0);
        if send_result.is_err() {
            let _ = WinHttpCloseHandle(request);
            let _ = WinHttpCloseHandle(connect);
            let _ = WinHttpCloseHandle(session);
            return None;
        }

        let recv_result = WinHttpReceiveResponse(request, std::ptr::null_mut());
        if recv_result.is_err() {
            let _ = WinHttpCloseHandle(request);
            let _ = WinHttpCloseHandle(connect);
            let _ = WinHttpCloseHandle(session);
            return None;
        }

        // Read the body. Cap at 256 KB — GitHub's `releases/latest`
        // response is ~3 KB; anything dramatically larger means
        // we hit the wrong endpoint or a poisoned proxy. Bail.
        const MAX_BYTES: usize = 256 * 1024;
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; 8192];
        loop {
            let mut bytes_read: u32 = 0;
            let read_result = WinHttpReadData(
                request,
                chunk.as_mut_ptr() as *mut c_void,
                chunk.len() as u32,
                &mut bytes_read,
            );
            if read_result.is_err() {
                let _ = WinHttpCloseHandle(request);
                let _ = WinHttpCloseHandle(connect);
                let _ = WinHttpCloseHandle(session);
                return None;
            }
            if bytes_read == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..bytes_read as usize]);
            if buf.len() > MAX_BYTES {
                let _ = WinHttpCloseHandle(request);
                let _ = WinHttpCloseHandle(connect);
                let _ = WinHttpCloseHandle(session);
                return None;
            }
        }
        let _ = WinHttpCloseHandle(request);
        let _ = WinHttpCloseHandle(connect);
        let _ = WinHttpCloseHandle(session);

        String::from_utf8(buf).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tag_name_extracts_value() {
        let json = r#"{"url":"...","tag_name":"v1.2.3","name":"Release 1.2.3"}"#;
        assert_eq!(parse_tag_name(json), Some("v1.2.3".to_string()));
    }

    #[test]
    fn parse_tag_name_handles_whitespace_around_colon() {
        let json = r#"{ "tag_name" : "v0.0.1" }"#;
        assert_eq!(parse_tag_name(json), Some("v0.0.1".to_string()));
    }

    #[test]
    fn parse_tag_name_returns_none_when_missing() {
        let json = r#"{"name":"Release"}"#;
        assert_eq!(parse_tag_name(json), None);
    }

    #[test]
    fn parse_tag_name_returns_none_for_empty_value() {
        let json = r#"{"tag_name":""}"#;
        assert_eq!(parse_tag_name(json), None);
    }

    #[test]
    fn newer_when_higher_major() {
        assert!(is_strictly_newer("v2.0.0", "1.9.9"));
    }

    #[test]
    fn newer_when_higher_minor() {
        assert!(is_strictly_newer("v1.2.0", "v1.1.5"));
    }

    #[test]
    fn newer_when_higher_patch() {
        assert!(is_strictly_newer("v1.0.1", "1.0.0"));
    }

    #[test]
    fn not_newer_when_equal() {
        assert!(!is_strictly_newer("v1.0.0", "1.0.0"));
        assert!(!is_strictly_newer("v1.0.0", "v1.0.0"));
    }

    #[test]
    fn not_newer_when_lower() {
        assert!(!is_strictly_newer("v0.9.0", "1.0.0"));
        assert!(!is_strictly_newer("v1.0.0", "1.0.1"));
    }

    #[test]
    fn missing_components_treated_as_zero() {
        // "1.0" vs "1.0.0" — neither is newer.
        assert!(!is_strictly_newer("1.0", "1.0.0"));
        assert!(!is_strictly_newer("1.0.0", "1.0"));
        // "1.0.1" beats "1.0".
        assert!(is_strictly_newer("1.0.1", "1.0"));
    }

    #[test]
    fn pre_release_suffix_ignored() {
        // "1.0.0-rc1" parses as 1.0.0; same as plain 1.0.0.
        assert!(!is_strictly_newer("v1.0.0-rc1", "v1.0.0"));
    }

    #[test]
    fn strip_v_handles_both_cases() {
        assert_eq!(strip_v("v1.0.0"), "1.0.0");
        assert_eq!(strip_v("V1.0.0"), "1.0.0");
        assert_eq!(strip_v("1.0.0"), "1.0.0");
    }
}
