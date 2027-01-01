//! Recognize a signed upgrade of a previously decided executable.
//! The display name, registry inventory and signature cache are never inputs.

use std::fs::File;
use std::io::{Read, Seek};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
    WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows::core::{GUID, PCWSTR};

use super::app_metadata::{fixed_versions, open_local_executable, version_block, version_value};
use crate::hash::{sha256_bytes, sha256_reader};
use crate::package_identity::{drive_path, file_id, folded_eq, replaced_file};
use crate::profile::{App, UpdateIdentity};

pub(super) fn is_upgrade(previous: Option<&UpdateIdentity>, current: Option<&UpdateIdentity>) -> bool {
    matches!((previous, current), (Some(old), Some(new))
        if old.version != 0 && new.version > old.version && old.key == new.key)
}

struct VersionedPath {
    component: String,
    version: [u32; 5],
}

/// Numeric builds may append a revision to a four-part release (1.2.3.4-0).
/// Keep this layout distinct from plain dotted releases and prerelease labels.
pub(super) fn directory_version(number: &str) -> Option<[u32; 5]> {
    let parse = |s: &str| {
        if (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let mut version = [0; 5];
    let base = if let Some((base, revision)) = number.split_once('-') {
        if base.split('.').count() != 4 { return None; }
        version[4] = parse(revision)?;
        base
    } else {
        number
    };
    if !base.contains('.') { return None; }
    for (i, digit) in base.split('.').enumerate() {
        *version[..4].get_mut(i)? = parse(digit)?;
    }
    (version[..4] != [0; 4]).then_some(version)
}

/// Only one entire directory may change. Keep the drive, installation
/// root, optional "app-" prefix, relative folders and filename verbatim.
/// '*' cannot be part of a real Win32 component.
fn versioned_path(path: &Path) -> Option<VersionedPath> {
    let drive = drive_path(path)?;
    let raw = path.to_str()?;
    if !path.extension()?.eq_ignore_ascii_case("exe")
        || raw.len() > 4096 || raw.contains(['%', '~']) || raw.chars().any(char::is_control)
    {
        return None;
    }
    let (dirs, _) = raw[drive.len()..].rsplit_once('\\')?;
    if !dirs.contains('.') { return None; }
    let mut found = None;
    let mut previous = String::new();
    let mut offset = drive.len();
    for (index, part) in dirs.split('\\').enumerate() {
        let lower = part.to_ascii_lowercase();
        if index >= 47 || matches!(lower.as_str(),
            "windows" | "windowsapps" | "system32" | "syswow64" | "$recycle.bin"
            | "temp" | "tmp" | "bak" | "backup" | "staging" | "cache" | "downloads" | "public")
        {
            return None;
        }
        let number = lower.strip_prefix("app-").unwrap_or(&lower);
        if number.contains('.') && number.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-')) {
            if found.is_some() || index == 0 || (index == 2 && dirs.to_ascii_lowercase().starts_with("users\\"))
                || matches!(previous.as_str(), "program files" | "program files (x86)"
                    | "common files" | "programdata" | "users" | "appdata" | "local" | "roaming")
            {
                return None;
            }
            let version = directory_version(number)?;
            let end = offset + part.len();
            let mut component = raw.to_owned();
            component.replace_range(end - number.len()..end, if number.contains('-') { "*-*" } else { "*" });
            found = Some(VersionedPath { component, version });
        }
        previous = lower;
        offset += part.len() + 1;
    }
    found
}

/// Cheap syntactic prefilter only. Never use this as a trust decision.
pub(super) fn is_versioned(path: &Path) -> bool {
    versioned_path(path).is_some()
}

/// Include case-only aliases and either version order when identifying
/// potential conflicts. Actual migration requires an exact spelling.
pub(super) fn same_component_path(old: &Path, new: &Path) -> bool {
    let Some(a) = versioned_path(old) else { return false };
    let Some(b) = versioned_path(new) else { return false };
    folded_eq(Path::new(&a.component), Path::new(&b.component))
}

// Only narrow the search here. A path, even a unique one, cannot authorize an update.
pub(super) fn predecessor(apps: &[App], path: &Path, pin: bool, now: i64) -> Option<usize> {
    let Some(new) = versioned_path(path) else {
        let i = crate::package_identity::package_candidate(apps, path)?;
        let old = &apps[i];
        return (!old.is_undeletable && !old.review_change
            && !(old.is_enabled && old.explicit_block)
            && (old.is_enabled || old.explicit_block || old.is_silent || old.prompt_shown)
            && valid_deadline(old, now)).then_some(i);
    };
    if !pin { return None; }
    let mut found = None;
    for (index, app) in apps.iter().enumerate() {
        let path = app.resolved_path();
        let Some(old) = versioned_path(&path) else { continue };
        if !folded_eq(Path::new(&old.component), Path::new(&new.component)) { continue; }
        // An alias, another version (even undecided), or a case-only
        // difference is ambiguous once the old file ID is unavailable.
        if found.is_some() || app.path.as_os_str() != path.as_os_str()
            || old.component != new.component || old.version >= new.version
            || app.is_enabled == app.explicit_block || !valid_deadline(app, now)
            || app.review_change || app.is_undeletable
            || !app.hash.as_deref().is_some_and(valid_digest)
            || !app.update_identity.as_ref().is_some_and(|id| id.version != 0 && valid_digest(&id.key))
        {
            return None;
        }
        found = Some(index);
    }
    found
}

fn valid_deadline(app: &App, now: i64) -> bool {
    app.timer == 0 || (app.is_enabled && app.timer > app.timestamp && app.timer > now)
}

fn signed_upgrade(old: &App, hash: &str, component: &UpdateIdentity) -> bool {
    valid_digest(hash) && valid_digest(&component.key)
        && old.hash.as_deref().is_some_and(|h| valid_digest(h) && !h.eq_ignore_ascii_case(hash))
        && is_upgrade(old.update_identity.as_ref(), Some(component))
}

/// Keep the sampled file locked through the profile write and rule transaction.
pub(super) struct Replacement {
    pub next: App,
    file: File,
}

impl Replacement {
    /// Called on the UI thread with the current, unique predecessor.
    pub fn matches(&self, old: &App, observed: &File) -> bool {
        let path = &self.next.path;
        if !valid_deadline(old, crate::decisions::now()) || !replaced_file(&old.path, path) {
            return false;
        }
        if !is_versioned(path)
            && crate::package_identity::previous_version(std::slice::from_ref(old), path).is_none()
        {
            return false;
        }
        let Some(current) = open_local_executable(path, FILE_SHARE_READ) else { return false };
        file_id(&self.file).is_some_and(|id| Some(id) == file_id(&current) && Some(id) == file_id(observed))
    }
}

/// This result is provisional until matches() confirms the current installation.
pub(super) fn replacement(old: &App, path: &Path, pin: bool) -> Option<Replacement> {
    if predecessor(std::slice::from_ref(old), path, pin, crate::decisions::now()).is_none()
        || !replaced_file(&old.path, path)
    {
        return None;
    }
    let ordinary = is_versioned(path);
    if ordinary {
        for excluded in [std::env::temp_dir(), crate::paths::system_windows_dir()?] {
            if crate::paths::path_is_contained(&excluded, path)
                || crate::paths::path_is_contained(&excluded, &old.path)
            {
                return None;
            }
        }
    }
    let mut file = open_local_executable(path, FILE_SHARE_READ)?;
    let mut next = old.clone();
    if !pin {
        crate::decisions::follow_update(&mut next, path.to_owned(), None, false);
    } else {
        let len = file.metadata().ok()?.len();
        let hash = sample_digest(&mut file, len)?;
        let component = verified_component(path, &file);
        next = updated_component(old, path, hash, component.as_ref(), ordinary)?;
    }
    Some(Replacement { next, file })
}

fn updated_component(
    old: &App, path: &Path, hash: String, component: Option<&Component>, ordinary: bool,
) -> Option<App> {
    let mut next = old.clone();
    // Store installation paths contain the package version. Reconstruct the
    // saved key at the *old* path using only the newly verified image fields.
    // The current key must be bound to the new path for the next upgrade.
    let identity = component.and_then(|c| c.at(path));
    let verified = identity.is_some() && component.and_then(|c| c.at(&old.path))
        .is_some_and(|id| signed_upgrade(old, &hash, &id));
    if verified {
        next.path = path.to_owned();
        next.hash = Some(hash);
    } else if ordinary {
        return None;
    } else {
        // A registered package alone cannot override a changed file pin.
        crate::decisions::follow_update(&mut next, path.to_owned(), Some(hash), true);
    }
    next.update_identity = identity;
    Some(next)
}

fn fingerprint(cert: &CERT_CONTEXT) -> Option<String> {
    let len = cert.cbCertEncoded as usize;
    if cert.pbCertEncoded.is_null() || !(1..=1024 * 1024).contains(&len) {
        return None;
    }
    // WinTrust owns this DER buffer until STATEACTION_CLOSE.
    sha256_bytes(unsafe { std::slice::from_raw_parts(cert.pbCertEncoded, len) })
}

/// Display grouping only. Verify the same local file that supplied the row,
/// without reading the whole executable into a second digest buffer.
pub(super) fn family_certificate(path: &Path, source: &File) -> Option<String> {
    let file = open_local_executable(path, FILE_SHARE_READ)?;
    if file_id(source)? != file_id(&file)? { return None; }
    verified_signature(path, Some(&file), |cert| cert.and_then(fingerprint))?
}

/// The caller hashed this same non-writable handle and keeps it open until
/// commit. Confirm that the local path used for version data still names it.
pub(super) fn locked_identity(path: &Path, source: &File) -> Option<UpdateIdentity> {
    let file = open_local_executable(path, FILE_SHARE_READ)?;
    if file_id(source)? != file_id(&file)? { return None; }
    let identity = verified_identity(path, &file)?;
    let current = open_local_executable(path, FILE_SHARE_READ)?;
    (file_id(&file)? == file_id(&current)?).then_some(identity)
}

pub(super) struct PromptSample {
    pub hash: String,
    pub signer: Option<(String, String)>,
}

/// Unsigned executables still have a digest for rejecting stale clicks.
pub(super) fn prompt_sample(path: &Path, verify: bool) -> Option<PromptSample> {
    let mut file = open_local_executable(path, FILE_SHARE_READ)?;
    let signer = if verify {
        verified_signature(path, Some(&file), |cert| {
            let cert = cert?;
            let name = display_name(cert)?;
            if name.trim().is_empty() || name.chars().any(char::is_control) { return None; }
            Some((fingerprint(cert)?, name))
        }).flatten()
    } else {
        None
    };
    let len = file.metadata().ok()?.len();
    let hash = sample_digest(&mut file, len)?;
    let current = open_local_executable(path, FILE_SHARE_READ)?;
    (file_id(&file)? == file_id(&current)?).then_some(PromptSample { hash, signer })
}

/// Keep the reviewed image locked until its decision has been committed.
pub(super) fn lock_sample(path: &Path, expected: &str) -> Option<File> {
    let mut file = open_local_executable(path, FILE_SHARE_READ)?;
    let len = file.metadata().ok()?.len();
    check_sample(&mut file, len, expected)?;
    Some(file)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Only used when recording a baseline or handling a change. Keep a
/// non-writable, non-deletable handle open across the trust and version
/// queries, and recheck both the sampled bytes and the path's file ID.
pub(super) fn inspect(path: &Path, expected_hash: &str) -> Option<UpdateIdentity> {
    if !valid_digest(expected_hash) {
        return None;
    }
    let mut file = open_local_executable(path, FILE_SHARE_READ)?;
    // Most missing identities belong to unsigned files. Check the signature
    // before repeating a full read, keeping the same handle locked throughout.
    let identity = verified_identity(path, &file)?;
    let len = file.metadata().ok()?.len();
    check_sample(&mut file, len, expected_hash)?;
    let current = open_local_executable(path, FILE_SHARE_READ)?;
    (file_id(&file)? == file_id(&current)?).then_some(identity)
}

struct Component {
    certificate: String,
    product: String,
    original: String,
    version: u64,
}

impl Component {
    fn at(&self, path: &Path) -> Option<UpdateIdentity> {
        identity(path, &self.certificate, &self.product, &self.original, self.version)
    }
}

fn verified_identity(path: &Path, file: &File) -> Option<UpdateIdentity> {
    verified_component(path, file)?.at(path)
}

fn verified_component(path: &Path, file: &File) -> Option<Component> {
    let cert = verified_signature(path, Some(file), |cert| cert.and_then(fingerprint))??;

    // Do not use localized descriptions, a registry product name, a string
    // version or a product version in place of the actual fixed file version.
    let block = version_block(path, false)?;
    let (_, version) = fixed_versions(version_value(&block, r"\", 1)?)?;
    let (product, original) = component_fields(&block)?;
    Some(Component { certificate: cert, product, original, version })
}

fn check_sample(file: &mut (impl Read + Seek), len: u64, expected_hash: &str) -> Option<()> {
    sample_digest(file, len)?.eq_ignore_ascii_case(expected_hash).then_some(())
}

fn sample_digest(file: &mut (impl Read + Seek), len: u64) -> Option<String> {
    file.rewind().ok()?;
    let len = u32::try_from(len).ok()?;
    let (digest, read) = sha256_reader(file)?;
    (read == len).then_some(digest)
}

fn identity(
    path: &Path,
    certificate: &str,
    product: &str,
    original: &str,
    version: u64,
) -> Option<UpdateIdentity> {
    if version == 0 || original.contains(['\\', '/', ':']) {
        return None;
    }
    let mut key = Vec::new();
    let versioned = versioned_path(path);
    let component = versioned.as_ref().map_or(path.to_str()?, |v| v.component.as_str());
    for field in [component, certificate, product, original] {
        if field.trim().is_empty() || field.chars().any(char::is_control) {
            return None;
        }
        // NUL is excluded above. Preserve spelling in case-sensitive directories.
        key.extend_from_slice(field.as_bytes());
        key.push(0);
    }
    Some(UpdateIdentity { key: sha256_bytes(&key)?, version })
}

fn component_fields(block: &[u32]) -> Option<(String, String)> {
    let translations = version_value(block, r"\VarFileInfo\Translation", 1)?;
    if translations.len() > 32 || translations.len() % 2 != 0 {
        return None;
    }
    let mut fields = None;
    for pair in translations.chunks_exact(2) {
        let field = |name: &str| {
            let query = format!(r"\StringFileInfo\{:04x}{:04x}\{name}", pair[0], pair[1]);
            let words = version_value(block, &query, 2)?.strip_suffix(&[0])?;
            if words.len() > 2048 { return None; }
            String::from_utf16(words).ok()
        };
        let current = (field("ProductName")?, field("OriginalFilename")?);
        if fields.as_ref().is_some_and(|previous| previous != &current) {
            return None;
        }
        fields = Some(current);
    }
    fields
}

/// Only display code consumes this result. It cannot be used as an update key.
#[derive(Debug, Clone, Default)]
pub struct SignedInfo {
    pub signed: bool,
    pub signer: Option<String>,
}

pub(super) fn verify_signature(path: &Path, extract_signer: bool) -> SignedInfo {
    verified_signature(&App::resolve(path), None, |cert| SignedInfo {
        signed: true,
        signer: if extract_signer { cert.and_then(display_name) } else { None },
    }).unwrap_or_default()
}

fn display_name(cert: &CERT_CONTEXT) -> Option<String> {
    let read = |buf| unsafe {
        CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, buf) as usize
    };
    let needed = read(None);
    if needed <= 1 { return None; }
    let mut buf = vec![0u16; needed];
    let written = read(Some(&mut buf));
    if written <= 1 || written > needed { return None; }
    Some(String::from_utf16_lossy(&buf[..written - 1]))
}

/// Use only the local trust store and cache. Keep the certificate borrow
/// strictly inside the successful VERIFY / CLOSE pair.
fn verified_signature<T>(
    path: &Path,
    file: Option<&File>,
    read: impl FnOnce(Option<&CERT_CONTEXT>) -> T,
) -> Option<T> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: file.map_or_else(HANDLE::default, |f| HANDLE(f.as_raw_handle() as isize)),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        ..Default::default()
    };
    if file.is_some() {
        data.dwProvFlags |= WTD_DISABLE_MD2_MD4;
    }

    // WINTRUST_ACTION_GENERIC_VERIFY_V2 for the subject file.
    let mut action = GUID::from_u128(0x00aac56b_cd44_11d0_8cc2_00c04fc295ee);
    let mut verify = |data: &mut WINTRUST_DATA| unsafe {
        WinVerifyTrust(HWND::default(), &mut action, (data as *mut WINTRUST_DATA).cast())
    };
    let output = (verify(&mut data) == 0).then(|| {
        // The borrowed leaf never outlives the provider's state.
        read(unsafe { signing_certificate(&data, file.is_some()) })
    });
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    verify(&mut data);
    output
}

// SAFETY: data must refer to a successful VERIFY state that remains
// open for as long as the returned certificate is borrowed.
unsafe fn signing_certificate(data: &WINTRUST_DATA, strict: bool) -> Option<&CERT_CONTEXT> {
    unsafe {
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        let chain = provider.as_ref()?;
        if strict && (chain.csSigners != 1 || chain.dwError != 0) {
            return None;
        }
        // The primary publisher, never the timestamp countersigner.
        let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        let primary = signer.as_ref()?;
        if strict && (primary.dwError != 0 || primary.csCertChain == 0) {
            return None;
        }
        let leaf = WTHelperGetProvCertFromChain(signer, 0).as_ref()?;
        if strict && (leaf.dwError != 0 || leaf.fTestCert.as_bool()) {
            return None;
        }
        leaf.pCert.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: &str = r"C:\Programs\Suite\client.exe";
    const OLD: &str = r"C:\Programs\Suite\app-1.9.0\bin\client.exe";
    const NEW: &str = r"C:\Programs\Suite\app-1.10.0\bin\client.exe";

    fn release(path: &str, version: u64) -> UpdateIdentity {
        identity(Path::new(path), "leaf", "Suite", "client.exe", version).unwrap()
    }

    #[test]
    #[ignore = "Requires local, signed components of one installation in ASKWALL_SAMPLE_EXE"]
    fn verify_local_component_samples() {
        let samples = std::env::var_os("ASKWALL_SAMPLE_EXE").unwrap();
        let mut certificate = None;
        let mut keys = std::collections::HashSet::new();
        for (index, path) in std::env::split_paths(&samples).enumerate() {
            let PromptSample { hash, signer } = prompt_sample(&path, true).unwrap();
            let (leaf, _) = signer.unwrap_or_else(|| panic!("sample {index} has no locally verified signature"));
            assert_eq!(certificate.get_or_insert(leaf.clone()), &leaf);
            let key = inspect(&path, &hash)
                .unwrap_or_else(|| panic!("sample {index} has incomplete identity"));
            assert!(keys.insert(key.key), "different components need distinct identities");
        }
        assert!(keys.len() > 1);
    }

    fn previous() -> App {
        App {
            path: OLD.into(),
            is_enabled: true,
            explicit_block: false,
            is_silent: false,
            prompt_shown: false,
            is_undeletable: false,
            timestamp: 1,
            timer: 0,
            hash: Some("a".repeat(64)),
            update_identity: Some(release(OLD, 1)),
            review_change: false,
            comment: None,
        }
    }

    fn find(apps: &[App], path: &str, version: u64) -> Option<usize> {
        let index = predecessor(apps, Path::new(path), true, 100)?;
        signed_upgrade(&apps[index], &"b".repeat(64), &release(path, version)).then_some(index)
    }

    #[test]
    fn store_component_rebinds_each_verified_upgrade_to_its_new_path() {
        // Simulate the component check separately from Windows package registration.
        let path = |n| std::path::PathBuf::from(format!(
            r"C:\Program Files\WindowsApps\Example.App_{n}.0.0.0_x64__abcdefghijklm\bin\client.exe"
        ));
        let mut image = Component {
            certificate: "leaf".into(), product: "Suite".into(), original: "client.exe".into(), version: 1,
        };
        let mut old = App {
            path: path(1), update_identity: image.at(&path(1)),
            timer: crate::decisions::now() + 3600, ..previous()
        };
        for n in [2, 3] {
            image.version = n;
            let digest = n.to_string().repeat(64);
            let next = updated_component(&old, &path(n), digest.clone(), Some(&image), false).unwrap();
            assert!(next.is_enabled && !next.review_change);
            assert_eq!(next.timer, old.timer);
            assert_eq!(next.hash, Some(digest));
            assert_eq!(next.update_identity, image.at(&path(n)));
            assert_ne!(next.update_identity.as_ref().unwrap().key, old.update_identity.unwrap().key);
            old = next;
        }
    }

    #[test]
    fn package_registration_does_not_override_a_changed_pin_or_grant_a_helper_access() {
        let new = Path::new(r"C:\Program Files\WindowsApps\Example.App_2.0.0.0_x64__abcdefghijklm\bin\client.exe");
        let old = App {
            path: new.to_str().unwrap().replace("_2.0.", "_1.0.").into(),
            timer: crate::decisions::now() + 3600, ..previous()
        };
        let old = App { update_identity: Some(release(old.path.to_str().unwrap(), 1)), ..old };
        let update = |app: &App, component: Option<&Component>| {
            updated_component(app, new, "b".repeat(64), component, false).unwrap()
        };
        let image = |cert: &str, product: &str, name: &str, version| Component {
            certificate: cert.into(), product: product.into(), original: name.into(), version,
        };
        for item in [
            None, Some(image("other", "Suite", "client.exe", 2)),
            Some(image("leaf", "Other", "client.exe", 2)),
            Some(image("leaf", "Suite", "helper.exe", 2)),
            Some(image("leaf", "Suite", "client.exe", 1)),
        ] {
            let review = update(&old, item.as_ref());
            assert!(!review.is_enabled && review.review_change && review.timer == 0);
        }
        let valid = image("leaf", "Suite", "client.exe", 2);
        let blocked = App { is_enabled: false, explicit_block: true, timer: 0, ..old.clone() };
        for next in [update(&blocked, Some(&valid)), update(&blocked, None)] {
            assert!(next.explicit_block && !next.is_enabled);
        }
        let unchanged = updated_component(&old, new, old.hash.clone().unwrap(), None, false).unwrap();
        assert!(unchanged.is_enabled && unchanged.timer == old.timer);
        for missing in [App { hash: None, ..old.clone() }, App { update_identity: None, ..old }] {
            assert!(!update(&missing, Some(&valid)).is_enabled);
        }
    }

    #[test]
    fn version_directory_must_be_unique_and_preserve_the_exact_component() {
        assert!(same_component_path(Path::new(OLD), Path::new(NEW)));
        assert!(same_component_path(Path::new(NEW), Path::new(OLD)));
        assert!(same_component_path(Path::new(NEW), Path::new(&OLD.to_lowercase())));
        assert!(!same_component_path(Path::new(OLD), Path::new(&NEW.replace("client", "helper"))));
        for path in [
            NEW, r"C:\Program Files\Suite\1.2.3.4\bin\client.exe",
            r"C:\Users\Me\AppData\Local\软件\app-3.4\客户端.exe",
        ] {
            assert!(is_versioned(Path::new(path)), "{path}");
        }
        for path in [
            CLIENT, r"C:\1.2.3\client.exe", r"C:\Program Files\1.2.3\client.exe",
            r"C:\Suite\1.2.3\app-2.0\client.exe", r"C:\Suite\app-1.02\client.exe",
            r"C:\Suite\1.0.0.2.3\client.exe", r"C:\Suite\1.0-rc1\client.exe",
            r"C:\Suite\1.2.3\client.dll", r"C:\Suite\1.0\..\client.exe",
            r"C:\WindowsApps\Suite\1.0\client.exe", r"C:\Temp\Suite\1.0\client.exe",
            r"C:\Suite\1.0\BAK\client.exe", r"C:\Suite\1.0\client.exe:other.exe",
            r"\\server\share\Suite\1.0\client.exe", r"\\?\C:\Suite\1.0\client.exe",
        ] {
            assert!(!is_versioned(Path::new(path)), "{path}");
        }
        for path in [
            NEW.replace(r"\Suite\", r"\other\"),
            NEW.replace("app-", ""),
            NEW.replace("client.exe", "helper.exe"),
            NEW.replace("client.exe", "Client.exe"),
            NEW.replace(r"\bin\", r"\lib\"),
        ] {
            assert_eq!(find(&[previous()], &path, 2), None, "{path}");
            assert_ne!(release(OLD, 1).key, release(&path, 2).key);
        }
    }

    #[test]
    fn numeric_build_directories_still_require_a_verified_component_upgrade() {
        let old = r"C:\Programs\Suite\Platform\4.18.100.10-0\client.exe";
        let new = r"C:\Programs\Suite\Platform\4.18.101.10-0\client.exe";
        let mut app = App { path: old.into(), update_identity: Some(release(old, 1)), ..previous() };
        assert_eq!(find(std::slice::from_ref(&app), new, 2), Some(0));
        assert_eq!(find(std::slice::from_ref(&app), new, 1), None);
        assert_eq!(find(std::slice::from_ref(&app), &new.replace("-0", ""), 2), None);
        assert_eq!(find(std::slice::from_ref(&app), &new.replace("client", "agent"), 2), None);
        assert_eq!(find(std::slice::from_ref(&app), &new.replace("101", "99"), 2), None);
        app.update_identity = None;
        assert_eq!(find(&[app], new, 2), None);
        for invalid in ["4.18.101.10-beta", "4.18.101.10--1", "4.18.101.10-01", "1.2-3", "1.2.3.4-"] {
            assert!(!is_versioned(Path::new(&new.replace("4.18.101.10-0", invalid))));
        }
    }

    #[test]
    fn migration_requires_one_valid_decision_and_two_increasing_versions() {
        let allowed = previous();
        let blocked = App { is_enabled: false, explicit_block: true, ..allowed.clone() };
        let temporary = App { timer: 101, ..previous() };
        assert_eq!(find(std::slice::from_ref(&temporary), NEW, 2), Some(0));
        assert_eq!(temporary.timer, 101);
        assert_eq!(find(&[allowed.clone()], NEW, 2), Some(0));
        assert_eq!(find(&[blocked.clone()], NEW, 2), Some(0));
        assert_eq!(find(&[allowed.clone(), blocked], NEW, 2), None);
        assert_eq!(find(&[allowed.clone(), allowed.clone()], NEW, 2), None);
        assert_eq!(find(&[allowed.clone()], NEW, 1), None);
        assert_eq!(find(&[allowed.clone()], OLD, 2), None);
        assert_eq!(find(&[allowed], &NEW.replace("1.10.0", "1.8.0"), 2), None);
        for app in [
            App { is_enabled: false, ..previous() },
            App { timer: 100, ..previous() },
            App { timer: -1, ..previous() },
            App { timer: 101, is_enabled: false, explicit_block: true, ..previous() },
            App { timer: 101, timestamp: 102, ..previous() },
            App { is_undeletable: true, ..previous() },
            App { hash: None, ..previous() },
            App { hash: Some("b".repeat(64)), ..previous() },
            App { update_identity: None, ..previous() },
            App { update_identity: identity(Path::new(OLD), "other", "Suite", "client.exe", 1), ..previous() },
        ] {
            assert_eq!(find(&[app], NEW, 2), None);
        }
    }

    #[test]
    fn grouping_fingerprint_uses_the_entire_leaf_and_requires_data() {
        // Synthetic bytes exercise only the digest extraction. Trust still
        // has to come from the OS before accessing the certificate.
        let mut bytes = [1, 2, 3, 4];
        let mut cert = CERT_CONTEXT {
            pbCertEncoded: bytes.as_mut_ptr(),
            cbCertEncoded: bytes.len() as u32,
            ..Default::default()
        };
        assert_eq!(fingerprint(&cert), sha256_bytes(&bytes));
        let old = fingerprint(&cert).unwrap();
        bytes[3] = 5;
        assert_eq!(fingerprint(&cert), sha256_bytes(&bytes));
        assert_ne!(fingerprint(&cert).unwrap(), old);
        cert.cbCertEncoded = 0;
        assert!(fingerprint(&cert).is_none());
        assert!(fingerprint(&CERT_CONTEXT::default()).is_none());
    }

    #[test]
    fn replacement_between_sampling_and_signature_check_is_rejected() {
        use std::io::Cursor;
        let hash = sha256_bytes(b"old image").unwrap();
        let mut unchanged = Cursor::new(b"old image");
        unchanged.set_position(3);
        assert_eq!(check_sample(&mut unchanged, 9, &hash), Some(()));
        assert_eq!(check_sample(&mut Cursor::new(b"new image"), 9, &hash), None);
        assert_eq!(check_sample(&mut unchanged, 8, &hash), None);
        assert_eq!(check_sample(&mut unchanged, 10, &hash), None);
        assert_eq!(check_sample(&mut unchanged, u64::MAX, &hash), None);
    }

    #[test]
    fn only_a_strictly_newer_release_of_the_same_component_qualifies() {
        let release = |v| identity(Path::new(CLIENT), "leaf", "Suite", "client.exe", v);
        let old = release(0x0001_0009_ffff_ffff);
        let new = release(0x0001_000a_0000_0000);
        assert!(is_upgrade(old.as_ref(), new.as_ref()));
        assert!(!is_upgrade(new.as_ref(), old.as_ref()));
        assert!(!is_upgrade(old.as_ref(), old.as_ref()));
        assert!(!is_upgrade(None, new.as_ref()));
        assert!(!is_upgrade(old.as_ref(), None));
        assert!(release(0).is_none());
    }

    #[test]
    fn a_shared_display_name_never_authorizes_another_file_or_certificate() {
        let old = identity(Path::new(CLIENT), "leaf", "Suite", "client.exe", 1).unwrap();
        for (path, cert, product, original) in [
            (r"C:\Programs\Suite\bak\client.exe", "leaf", "Suite", "client.exe"),
            (r"C:\Programs\Suite\Client.exe", "leaf", "Suite", "client.exe"),
            (CLIENT, "new leaf", "Suite", "client.exe"),
            (CLIENT, "leaf", "Other", "client.exe"),
            (CLIENT, "leaf", "Suite", "updater.exe"),
            (CLIENT, "leaf", "Suitec", "lient.exe"),
        ] {
            let new = identity(Path::new(path), cert, product, original, 2).unwrap();
            assert!(!is_upgrade(Some(&old), Some(&new)));
        }
    }

    #[test]
    fn incomplete_or_ambiguous_resource_fields_do_not_establish_identity() {
        for (cert, product, original) in [
            ("", "Suite", "client.exe"),
            ("leaf", " ", "client.exe"),
            ("leaf", "Suite", ""),
            ("leaf", "Suite\0extra", "client.exe"),
            ("leaf", "Suite", r"bin\client.exe"),
        ] {
            assert!(identity(Path::new(CLIENT), cert, product, original, 2).is_none());
        }
    }
}
