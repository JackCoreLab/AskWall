// AskWall — profile.xml deserialization.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.
//
// Event-based parser using `quick_xml::Reader`. Tracks the section
// nesting (`<root>` → `<apps>` / `<rules_*>` / etc.) and dispatches
// each `<item>` to the right collector based on the parent.
//
// Designed for round-trip fidelity:
//   - Unknown attributes on known elements are silently dropped (we
//     don't preserve them; documented limit). Future M2.x can add a
//     pass-through map if needed.
//   - Unknown sections are ignored (forward-compatible with future
//     upstream profile-format additions).
//   - Numeric attribute encoding (Direction / AddressFamily / type)
//     uses `Other(raw)` variants so unfamiliar values round-trip.

use std::path::{Path, PathBuf};
use std::str::FromStr;

use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;

use super::{
    Action, AddressFamily, App, AppKind, Direction, Profile, ProfileKind, Rule, RuleConfig, UpdateIdentity,
};

/// Errors surfaced by `parse_str`.
#[derive(Debug)]
pub enum ParseError {
    /// Underlying `quick_xml::Reader` error (malformed XML, EOF in the
    /// middle of an element, etc.).
    Xml(quick_xml::Error),
    /// `<root>` element was not found at the top level. Either the
    /// document is truncated or it's something other than a simplewall
    /// profile.
    MissingRoot,
    /// A required attribute was missing on an element.
    MissingAttribute {
        element: &'static str,
        attribute: &'static str,
    },
    /// An attribute value couldn't be parsed as the expected type
    /// (e.g. `protocol="abc"` instead of an integer).
    BadAttribute {
        element: &'static str,
        attribute: &'static str,
        value: String,
    },
    /// The decoded profile bytes weren't valid UTF-8. (Fable #25.)
    NotUtf8,
    /// The profile is a simplewall AES-encrypted "profile2" container
    /// (type 0x32). AskWall can't decrypt it without the passphrase; the
    /// user must export it unencrypted from simplewall first. (Fable #25.)
    Encrypted,
    /// A compressed "profile2" container whose body neither LZNT1 nor
    /// XPRESS could decompress. (Fable #25.)
    DecompressFailed,
    /// Unknown "profile2" container type byte. (Fable #25.)
    UnknownContainer(u8),
    DuplicateApplication {
        first: usize,
        second: usize,
        conflicting: bool,
    },
    Invalid(&'static str),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(reason) => write!(f, "{reason}"),
            Self::DuplicateApplication { first, second, conflicting } => {
                let reason = if *conflicting { "conflicting permissions" } else { "duplicate application" };
                write!(f, "{reason} in <apps> entries {first} and {second}. Keep one entry per application.")
            }
            Self::Xml(e) => write!(f, "xml read error: {e}"),
            Self::MissingRoot => write!(f, "no <root> element found"),
            Self::MissingAttribute { element, attribute } => {
                write!(f, "<{element}> missing required attribute `{attribute}`")
            }
            Self::BadAttribute { element, attribute, value } => write!(
                f,
                "<{element}> attribute `{attribute}` has invalid value `{value}`"
            ),
            Self::NotUtf8 => write!(f, "profile is not valid UTF-8"),
            Self::Encrypted => write!(
                f,
                "profile is AES-encrypted (simplewall profile2) -- export it unencrypted first"
            ),
            Self::DecompressFailed => write!(f, "could not decompress the profile body"),
            Self::UnknownContainer(t) => {
                write!(f, "unknown profile2 container type byte 0x{t:02x}")
            }
        }
    }
}

impl std::error::Error for ParseError {}

impl From<quick_xml::Error> for ParseError {
    fn from(e: quick_xml::Error) -> Self {
        Self::Xml(e)
    }
}

// simplewall's "profile2" container header (upstream db.h / db.c): a
// 3-byte fourcc ("SWC" or legacy "swc"), a 1-byte type, and a 32-byte
// SHA-256 of the body. A plain profile.xml has no header. Fable #25.
const P2_FOURCC: &[u8; 3] = b"SWC";
const P2_FOURCC_OLD: &[u8; 3] = b"swc";
const P2_HEADER_LEN: usize = 3 + 1 + 32;
const P2_TYPE_PLAIN: u8 = 0x30;
const P2_TYPE_COMPRESSED: u8 = 0x31;
const P2_TYPE_ENCRYPTED: u8 = 0x32;

/// Decode raw profile bytes into XML text, transparently handling
/// simplewall's compressed "profile2" container so a migrated compressed
/// `profile.xml` still loads. Plain profiles (no fourcc header — the
/// common case, including AskWall's own saves) are returned as UTF-8 as-is.
/// Mirrors upstream `_app_db_decodebody` (db.c:558-620). Fable sweep #25.
pub fn decode_profile_bytes(raw: &[u8]) -> Result<String, ParseError> {
    if raw.len() > crate::storage::MAX_BYTES {
        return Err(ParseError::Invalid("profile exceeds 64 MiB"));
    }
    let has_header = raw.len() >= P2_HEADER_LEN
        && (raw.starts_with(P2_FOURCC) || raw.starts_with(P2_FOURCC_OLD));
    if !has_header {
        return String::from_utf8(raw.to_vec()).map_err(|_| ParseError::NotUtf8);
    }
    let container_type = raw[3];
    let body = &raw[P2_HEADER_LEN..];
    let decoded = match container_type {
        P2_TYPE_PLAIN => body.to_vec(),
        P2_TYPE_COMPRESSED => decompress_profile(body)?,
        P2_TYPE_ENCRYPTED => return Err(ParseError::Encrypted),
        other => return Err(ParseError::UnknownContainer(other)),
    };
    #[cfg(windows)]
    {
        use windows::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};
        let mut digest = [0u8; 32];
        let status = unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, &decoded, &mut digest) };
        if status.0 != 0 || digest != raw[4..P2_HEADER_LEN] {
            return Err(ParseError::Invalid("profile checksum mismatch"));
        }
    }
    String::from_utf8(decoded).map_err(|_| ParseError::NotUtf8)
}

/// Decompress a "profile2" compressed body via ntdll `RtlDecompressBuffer`,
/// trying LZNT1 then XPRESS like upstream (db.c:561). The uncompressed
/// size isn't stored in the header, so grow the output buffer until it
/// fits (STATUS_BAD_COMPRESSION_BUFFER) up to a 64 MiB safety cap.
#[cfg(windows)]
fn decompress_profile(compressed: &[u8]) -> Result<Vec<u8>, ParseError> {
    const COMPRESSION_FORMAT_LZNT1: u16 = 2;
    const COMPRESSION_FORMAT_XPRESS: u16 = 3;
    const STATUS_BAD_COMPRESSION_BUFFER: i32 = 0xC000_0242u32 as i32;
    const CAP: usize = crate::storage::MAX_BYTES;

    for &fmt in &[COMPRESSION_FORMAT_LZNT1, COMPRESSION_FORMAT_XPRESS] {
        // Clamp the FIRST allocation to CAP too — for a compressed body
        // over ~16 MiB, len*4 would blow past the 64 MiB safety bound the
        // growth loop enforces and could drive a multi-GiB allocation while
        // loading an untrusted / corrupt profile.
        let mut size = compressed.len().max(4096).saturating_mul(4).min(CAP);
        loop {
            let mut out = vec![0u8; size];
            let mut final_size: u32 = 0;
            let status = unsafe {
                RtlDecompressBuffer(
                    fmt,
                    out.as_mut_ptr(),
                    out.len() as u32,
                    compressed.as_ptr(),
                    compressed.len() as u32,
                    &mut final_size,
                )
            };
            if status == 0 && (final_size as usize != size || size == CAP) {
                out.truncate(final_size as usize);
                return Ok(out);
            }
            if (status == STATUS_BAD_COMPRESSION_BUFFER || status == 0) && size < CAP {
                size = size.saturating_mul(2).min(CAP);
                continue;
            }
            break; // this format failed — try the next
        }
    }
    Err(ParseError::DecompressFailed)
}

#[cfg(not(windows))]
fn decompress_profile(_compressed: &[u8]) -> Result<Vec<u8>, ParseError> {
    Err(ParseError::DecompressFailed)
}

#[cfg(windows)]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlDecompressBuffer(
        format: u16,
        uncompressed: *mut u8,
        uncompressed_size: u32,
        compressed: *const u8,
        compressed_size: u32,
        final_uncompressed_size: *mut u32,
    ) -> i32;
}

/// Parse an in-memory profile XML document into a `Profile` struct.
pub fn parse_str(input: &str) -> Result<Profile, ParseError> {
    parse_document(input, false)
}

pub(super) fn parse_user(input: &str) -> Result<Profile, ParseError> {
    let mut p = parse_document(input, true)?;
    match p.kind {
        ProfileKind::User => {}
        // Older amwall releases wrote user-shaped v5 files with type 4.
        // parse_document rejects internal sections even if they are empty.
        ProfileKind::Internal if p.version == 5 => p.kind = ProfileKind::User,
        _ => return Err(ParseError::Invalid("not a user profile")),
    }
    if !(3..=6).contains(&p.version) {
        return Err(ParseError::Invalid("unsupported user profile version"));
    }
    validate_user_entries(&p)?;
    Ok(p)
}

pub(super) fn validate_user_entries(p: &Profile) -> Result<(), ParseError> {
    let digest = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if p.apps.iter().any(|a| {
        a.path.as_os_str().is_empty()
            || (a.explicit_block && (a.is_enabled || a.timer != 0))
            || (a.review_change && (a.kind() != AppKind::File || a.is_enabled || a.explicit_block || a.timer != 0))
            || a.update_identity.as_ref().is_some_and(|id| {
                a.kind() != AppKind::File || !a.hash.as_deref().is_some_and(digest)
                    || !digest(&id.key) || id.version == 0
            })
    })
        || p.rule_configs.iter().any(|r| r.name.trim().is_empty())
        || p.custom_rules.iter().any(|r| {
            r.name.trim().is_empty() || matches!(r.direction, Direction::Other(_))
                || matches!(r.address_family, Some(AddressFamily::Other(v)) if v != 0)
        })
    {
        return Err(ParseError::Invalid("invalid application or rule"));
    }
    #[cfg(windows)]
    validate_unique_apps(&p.apps, crate::package_identity::same_application)?;
    #[cfg(not(windows))]
    validate_unique_apps(&p.apps, |_, _| false)?;
    Ok(())
}

/// Use the same resolved identities as the installer. A folded path is
/// only a lookup key: case-sensitive directories can contain both files.
/// Common profiles need no filesystem probes, even on a full reload.
fn validate_unique_apps(
    apps: &[App],
    mut same_file: impl FnMut(&Path, &Path) -> bool,
) -> Result<(), ParseError> {
    let mut by_name = std::collections::HashMap::<PathBuf, usize>::with_capacity(apps.len());
    // Store one link per row instead of allocating a vector per unique path.
    let mut previous_match = Vec::with_capacity(apps.len());
    for (i, app) in apps.iter().enumerate() {
        let path = app.resolved_path();
        let key = PathBuf::from(path.to_string_lossy().to_uppercase());
        let mut candidate = by_name.insert(key, i);
        previous_match.push(candidate);
        while let Some(j) = candidate {
            candidate = previous_match[j];
            let other = &apps[j];
            let kind = app.kind();
            if other.kind() != kind {
                continue;
            }
            let previous = other.resolved_path();
            let same = previous == path || match kind {
                AppKind::File => same_file(&previous, &path),
                AppKind::Service => previous.as_os_str().eq_ignore_ascii_case(path.as_os_str()),
                AppKind::Uwp => false, // Package SIDs use their exact spelling.
            };
            if same {
                return Err(ParseError::DuplicateApplication {
                    first: j + 1,
                    second: i + 1,
                    conflicting: (app.is_enabled, app.explicit_block, app.timer, &app.hash, &app.update_identity)
                        != (other.is_enabled, other.explicit_block, other.timer, &other.hash, &other.update_identity),
                });
            }
        }
    }
    Ok(())
}

fn check_attributes(e: &BytesStart, supported: &[&str]) -> Result<(), ParseError> {
    // The checked iterator also rejects duplicate attributes.
    for a in e.attributes() {
        let a = a.map_err(quick_xml::Error::from)?;
        if !supported.iter().any(|k| k.as_bytes() == a.key.as_ref()) {
            return Err(ParseError::Invalid("unsupported profile attribute"));
        }
        if a.value.contains(&b'<') || a.unescape_value()?.contains('\0') {
            return Err(ParseError::Invalid("invalid XML attribute"));
        }
    }
    Ok(())
}

fn parse_document(input: &str, user: bool) -> Result<Profile, ParseError> {
    let mut reader = Reader::from_str(input.trim_start_matches('\u{feff}'));
    reader.config_mut().trim_text(true);
    reader.config_mut().expand_empty_elements = true;

    let mut profile: Option<Profile> = None;
    let mut section: Option<Section> = None;
    let mut sections = 0u8;
    let mut depth = 0usize;
    loop {
        match reader.read_event()? {
            Event::Start(e) => {
                match (depth, e.name().as_ref()) {
                    (0, b"root") if profile.is_none() => {
                        if user {
                            check_attributes(&e, &["timestamp", "type", "version"])?;
                        }
                        profile = Some(parse_root(&e)?);
                    }
                    (0, _) if profile.is_none() => return Err(ParseError::MissingRoot),
                    (0, _) => return Err(ParseError::Invalid("multiple profile roots")),
                    (1, name) => {
                        section = match name {
                            b"apps" => Some(Section::Apps),
                            b"rules_config" => Some(Section::RulesConfig),
                            b"rules_custom" => Some(Section::RulesCustom),
                            b"rules_system" if !user => Some(Section::RulesSystem),
                            b"rules_blocklist" if !user => Some(Section::RulesBlocklist),
                            _ if user => return Err(ParseError::Invalid("unsupported profile section")),
                            _ => None,
                        };
                        if let (true, Some(s)) = (user, section) {
                            check_attributes(&e, &[])?;
                            let bit = 1u8 << s as u8;
                            if sections & bit != 0 {
                                return Err(ParseError::Invalid("duplicate profile section"));
                            }
                            sections |= bit;
                        }
                    }
                    (2, b"item") => {
                        if let (Some(p), Some(s)) = (profile.as_mut(), section) {
                            if user {
                                check_attributes(&e, s.attributes())?;
                            }
                            if let Err(error) = collect_item(&e, p, s) {
                                if user {
                                    return Err(error);
                                }
                                eprintln!("AskWall: skipping malformed profile item: {error}");
                            }
                        }
                    }
                    _ if user => return Err(ParseError::Invalid("unexpected profile element")),
                    _ => {}
                }
                depth += 1;
            }
            Event::End(_) => {
                depth = depth.checked_sub(1).ok_or(ParseError::MissingRoot)?;
                if depth == 1 {
                    section = None;
                }
            }
            Event::Eof if depth != 0 => return Err(ParseError::Invalid("incomplete profile")),
            Event::Eof => break,
            Event::Comment(_) | Event::Decl(_) => {}
            _ if user => return Err(ParseError::Invalid("unexpected profile content")),
            _ => {}
        }
    }
    profile.ok_or(ParseError::MissingRoot)
}

#[derive(Clone, Copy)]
enum Section {
    Apps,
    RulesConfig,
    RulesSystem,
    RulesCustom,
    RulesBlocklist,
}

impl Section {
    fn attributes(self) -> &'static [&'static str] {
        match self {
            Self::Apps => &["path", "is_enabled", "is_silent", "prompt_shown", "explicit_block",
                "is_undeletable", "timestamp", "timer", "hash", "update_key", "update_version",
                "review_change", "comment"],
            Self::RulesConfig => &["name", "is_enabled", "apps"],
            _ => &["name", "rule", "rule_local", "dir", "is_block", "protocol", "version", "apps",
                "is_services", "is_enabled", "os_version", "comment"],
        }
    }
}

fn collect_item(e: &BytesStart, p: &mut Profile, section: Section) -> Result<(), ParseError> {
    match section {
        Section::Apps => p.apps.push(parse_app(e)?),
        Section::RulesConfig => p.rule_configs.push(parse_rule_config(e)?),
        Section::RulesSystem => p.system_rules.push(parse_rule(e)?),
        Section::RulesCustom => p.custom_rules.push(parse_rule(e)?),
        Section::RulesBlocklist => p.blocklist_rules.push(parse_rule(e)?),
    }
    Ok(())
}

fn parse_root(e: &BytesStart) -> Result<Profile, ParseError> {
    let timestamp = attr_int_opt::<i64>(e, "root", "timestamp")?.unwrap_or(0);
    let raw_type = attr_int::<u32>(e, "root", "type")?;
    let version = attr_int::<u32>(e, "root", "version")?;

    let kind = match raw_type {
        3 => ProfileKind::User,
        4 => ProfileKind::Internal,
        other => ProfileKind::Other(other),
    };

    Ok(Profile {
        timestamp,
        kind,
        version,
        apps: Vec::new(),
        rule_configs: Vec::new(),
        system_rules: Vec::new(),
        custom_rules: Vec::new(),
        blocklist_rules: Vec::new(),
    })
}

fn parse_app(e: &BytesStart) -> Result<App, ParseError> {
    let path_str = attr_string(e, "item", "path")?
        .ok_or(ParseError::MissingAttribute { element: "item", attribute: "path" })?;
    let update_identity = match (
        attr_string(e, "item", "update_key")?,
        attr_int_opt::<u64>(e, "item", "update_version")?,
    ) {
        (None, None) => None,
        (Some(key), Some(version)) => Some(UpdateIdentity { key, version }),
        _ => return Err(ParseError::Invalid("incomplete application update identity")),
    };
    Ok(App {
        path: PathBuf::from(path_str),
        is_enabled: attr_bool(e, "is_enabled")?.unwrap_or(false),
        is_silent: attr_bool(e, "is_silent")?.unwrap_or(false),
        prompt_shown: attr_bool(e, "prompt_shown")?.unwrap_or(false),
        explicit_block: attr_bool(e, "explicit_block")?.unwrap_or(false),
        is_undeletable: attr_bool(e, "is_undeletable")?.unwrap_or(false),
        timestamp: attr_int_opt::<i64>(e, "item", "timestamp")?.unwrap_or(0),
        timer: attr_int_opt::<i64>(e, "item", "timer")?.unwrap_or(0),
        hash: attr_string(e, "item", "hash")?,
        update_identity,
        review_change: attr_bool(e, "review_change")?.unwrap_or(false),
        comment: attr_string(e, "item", "comment")?,
    })
}

fn parse_rule_config(e: &BytesStart) -> Result<RuleConfig, ParseError> {
    let name = attr_string(e, "item", "name")?
        .ok_or(ParseError::MissingAttribute { element: "item", attribute: "name" })?;
    Ok(RuleConfig {
        name,
        is_enabled: attr_bool(e, "is_enabled")?.unwrap_or(false),
        apps: attr_string(e, "item", "apps")?,
    })
}

fn parse_rule(e: &BytesStart) -> Result<Rule, ParseError> {
    let name = attr_string(e, "item", "name")?
        .ok_or(ParseError::MissingAttribute { element: "item", attribute: "name" })?;

    let direction = match attr_int_opt::<i32>(e, "item", "dir")? {
        Some(n) => Direction::from_raw(n),
        None => Direction::Outbound, // upstream treats absent dir as outbound
    };
    let action = match attr_bool(e, "is_block")? {
        Some(true) => Action::Block,
        _ => Action::Permit,
    };
    let address_family = attr_int_opt::<u32>(e, "item", "version")?
        .map(AddressFamily::from_raw);

    Ok(Rule {
        name,
        remote: attr_string(e, "item", "rule")?,
        local: attr_string(e, "item", "rule_local")?,
        direction,
        action,
        protocol: attr_int_opt::<u8>(e, "item", "protocol")?,
        address_family,
        apps: attr_string(e, "item", "apps")?,
        is_services: attr_bool(e, "is_services")?.unwrap_or(false),
        is_enabled: attr_bool(e, "is_enabled")?.unwrap_or(false),
        os_version: attr_string(e, "item", "os_version")?,
        comment: attr_string(e, "item", "comment")?,
    })
}

// ---- attribute helpers ----

fn attr_string(
    e: &BytesStart,
    _element: &'static str,
    attr: &'static str,
) -> Result<Option<String>, ParseError> {
    for a in e.attributes().with_checks(false) {
        let a = a.map_err(quick_xml::Error::from)?;
        if a.key.as_ref() == attr.as_bytes() {
            let v = a.unescape_value()?.into_owned();
            return Ok(Some(v));
        }
    }
    Ok(None)
}

fn attr_int<T: FromStr>(
    e: &BytesStart,
    element: &'static str,
    attr: &'static str,
) -> Result<T, ParseError>
where
    T::Err: std::fmt::Debug,
{
    let s = attr_string(e, element, attr)?
        .ok_or(ParseError::MissingAttribute { element, attribute: attr })?;
    s.parse::<T>().map_err(|_| ParseError::BadAttribute {
        element,
        attribute: attr,
        value: s,
    })
}

fn attr_int_opt<T: FromStr>(
    e: &BytesStart,
    element: &'static str,
    attr: &'static str,
) -> Result<Option<T>, ParseError>
where
    T::Err: std::fmt::Debug,
{
    let Some(s) = attr_string(e, element, attr)? else { return Ok(None) };
    s.parse::<T>().map(Some).map_err(|_| ParseError::BadAttribute {
        element,
        attribute: attr,
        value: s,
    })
}

fn attr_bool(e: &BytesStart, attr: &'static str) -> Result<Option<bool>, ParseError> {
    let Some(s) = attr_string(e, "item", attr)? else { return Ok(None) };
    match s.as_str() {
        "true" | "1" => Ok(Some(true)),
        "false" | "0" => Ok(Some(false)),
        _ => Err(ParseError::BadAttribute {
            element: "item",
            attribute: attr,
            value: s,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_malformed_item_does_not_drop_the_rest() {
        // A rule item missing `name` and an app item with an unparseable
        // attribute must be SKIPPED, not abort the whole load — the valid
        // app and valid rule still land (upstream db.c per-item leniency).
        let xml = r#"<root timestamp="0" type="4" version="5">
            <apps>
                <item path="C:\good.exe" is_enabled="true"/>
                <item is_enabled="not_a_bool" path="C:\bad.exe"/>
            </apps>
            <rules_custom>
                <item name="ok" rule="80" dir="0" is_enabled="true"/>
                <item rule="443" dir="0"/>
            </rules_custom>
        </root>"#;
        let p = parse_str(xml).expect("document itself is well-formed");
        assert_eq!(p.apps.len(), 1, "valid app kept, bad-attr app skipped");
        assert_eq!(p.apps[0].path.to_string_lossy(), "C:\\good.exe");
        assert_eq!(p.custom_rules.len(), 1, "valid rule kept, nameless rule skipped");
        assert_eq!(p.custom_rules[0].name, "ok");
    }

    #[test]
    fn malformed_document_still_errors() {
        // Per-item leniency must NOT swallow document-level failures.
        assert!(parse_str("<root><apps><item path=\"x\"").is_err());
        assert!(matches!(parse_str("<notroot/>"), Err(ParseError::MissingRoot)));
    }

    #[test]
    fn decode_plain_xml_passthrough() {
        // No fourcc header -> returned as-is (the common case).
        let xml = "<root></root>";
        assert_eq!(decode_profile_bytes(xml.as_bytes()).unwrap(), xml);
    }

    #[test]
    fn decode_profile2_plain_container_strips_header() {
        // "SWC" + type 0x30 (plain) + 32-byte SHA-256 + body.
        let mut raw = Vec::new();
        raw.extend_from_slice(b"SWC");
        raw.push(P2_TYPE_PLAIN);
        raw.extend_from_slice(&[
            0x62, 0x38, 0x46, 0x2c, 0x48, 0x73, 0xdf, 0x4c, 0x50, 0xbc, 0x1a, 0x90,
            0x1e, 0xce, 0x57, 0x6b, 0x2d, 0x16, 0x6b, 0x01, 0x56, 0x80, 0x2c, 0x88,
            0xa0, 0x5a, 0x85, 0xb1, 0xf5, 0xd5, 0x11, 0xc7,
        ]);
        raw.extend_from_slice(b"<root/>");
        assert_eq!(decode_profile_bytes(&raw).unwrap(), "<root/>");
        #[cfg(windows)]
        {
            raw[4] ^= 1;
            assert!(decode_profile_bytes(&raw).is_err());
        }
    }

    #[test]
    fn decode_encrypted_container_is_rejected() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"SWC");
        raw.push(P2_TYPE_ENCRYPTED);
        raw.extend_from_slice(&[0u8; 32]);
        raw.extend_from_slice(b"ciphertext");
        assert!(matches!(
            decode_profile_bytes(&raw),
            Err(ParseError::Encrypted)
        ));
    }

    #[test]
    fn decode_short_swc_prefix_is_treated_as_plain() {
        // Too short to be a real container -> treated as plain bytes
        // (avoids misreading a tiny file that happens to start with SWC).
        let raw = b"SWC";
        assert!(decode_profile_bytes(raw).is_ok());
    }

    const MINIMAL_USER: &str = r#"<?xml version="1.0" ?>
<root timestamp="1700000000" type="3" version="5">
  <apps>
    <item path="C:\Windows\System32\cmd.exe" is_enabled="true" />
  </apps>
  <rules_config>
    <item name="DNS" is_enabled="true" />
  </rules_config>
  <rules_custom>
    <item name="HTTP" rule="80;443" protocol="6" is_enabled="true" />
  </rules_custom>
</root>"#;

    #[test]
    fn parses_minimal_user_profile() {
        let profile = parse_str(MINIMAL_USER).expect("parse failed");
        assert_eq!(profile.timestamp, 1700000000);
        assert_eq!(profile.version, 5);
        assert_eq!(profile.kind, ProfileKind::User);

        assert_eq!(profile.apps.len(), 1);
        let app = &profile.apps[0];
        assert_eq!(app.path, PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        assert!(app.is_enabled);
        assert!(!app.is_silent);

        assert_eq!(profile.rule_configs.len(), 1);
        assert_eq!(profile.rule_configs[0].name, "DNS");
        assert!(profile.rule_configs[0].is_enabled);

        assert_eq!(profile.custom_rules.len(), 1);
        let rule = &profile.custom_rules[0];
        assert_eq!(rule.name, "HTTP");
        assert_eq!(rule.remote.as_deref(), Some("80;443"));
        assert_eq!(rule.protocol, Some(6));
        assert!(rule.is_enabled);
        assert_eq!(rule.direction, Direction::Outbound); // dir absent → default
        assert_eq!(rule.action, Action::Permit); // is_block absent → default
    }

    #[test]
    fn prompt_history_round_trips_without_changing_a_pending_decision() {
        let xml = r#"<root type="3" version="5"><apps>
            <item path="C:\Tools\pending.exe"/>
        </apps></root>"#;
        let mut profile = parse_user(xml).unwrap();
        assert!(!profile.apps[0].prompt_shown);
        assert!(!crate::profile::to_string(&profile).contains("prompt_shown"));
        profile.apps[0].prompt_shown = true;
        let saved = crate::profile::to_string(&profile);
        assert!(saved.contains(r#"prompt_shown="true""#));
        let restored = parse_user(&saved).unwrap();
        assert_eq!(restored.apps, profile.apps);
        let app = &restored.apps[0];
        assert!(!app.is_enabled && !app.explicit_block && !app.is_silent);
    }

    #[test]
    fn update_baseline_and_review_state_survive_a_restart() {
        let xml = r#"<root type="3" version="5"><apps>
            <item path="C:\Tools\client.exe" is_enabled="true"/>
            <item path="C:\Tools\other.exe"/>
        </apps></root>"#;
        let mut profile = parse_user(xml).unwrap();
        assert!(profile.apps.iter().all(|a| a.update_identity.is_none() && !a.review_change));
        profile.apps[0].hash = Some("a".repeat(64));
        profile.apps[0].update_identity = Some(UpdateIdentity { key: "b".repeat(64), version: u64::MAX });
        profile.apps[1].review_change = true;
        let saved = crate::profile::to_string(&profile);
        assert_eq!(saved.matches("update_key=").count(), 1);
        assert_eq!(saved.matches("review_change=").count(), 1);
        assert_eq!(parse_user(&saved).unwrap(), profile);
    }

    #[test]
    fn malformed_upgrade_state_cannot_be_loaded_as_an_allowance() {
        let sha = "a".repeat(64);
        for attrs in [
            format!(r#"hash="{sha}" update_key="{sha}""#),
            format!(r#"hash="{sha}" update_version="1""#),
            format!(r#"update_key="{sha}" update_version="1""#),
            format!(r#"hash="x" update_key="{sha}" update_version="1""#),
            format!(r#"hash="{sha}" update_key="{}" update_version="1""#, "g".repeat(64)),
            format!(r#"hash="{sha}" update_key="{sha}" update_version="0""#),
            r#"review_change="true" is_enabled="true""#.into(),
            r#"review_change="true" explicit_block="true""#.into(),
            r#"review_change="true" timer="1""#.into(),
        ] {
            let xml = format!(r#"<root type="3" version="5"><apps>
                <item path="C:\Tools\app.exe" {attrs}/>
            </apps></root>"#);
            assert!(parse_user(&xml).is_err(), "accepted {attrs}");
        }
        let xml = format!(r#"<root type="3" version="5"><apps>
            <item path="Dnscache" hash="{sha}" update_key="{sha}" update_version="1"/>
        </apps></root>"#);
        assert!(parse_user(&xml).is_err());
    }

    #[test]
    fn operational_load_rejects_duplicate_apps_without_selecting_a_winner() {
        for (first, second, conflicting) in [
            ("is_enabled=\"true\"", "is_enabled=\"true\"", false),
            ("is_enabled=\"true\"", "explicit_block=\"true\"", true),
            ("explicit_block=\"true\"", "is_enabled=\"true\"", true),
            ("is_enabled=\"true\"", "is_enabled=\"true\" timer=\"123\"", true),
        ] {
            let xml = format!(r#"<root type="3" version="5"><apps>
                <item path="C:\Tools\client.exe" {first}/>
                <item path="D:\Tools\client.exe"/>
                <item path="C:\Tools\client.exe" {second}/>
            </apps></root>"#);
            assert!(matches!(
                parse_user(&xml),
                Err(ParseError::DuplicateApplication {
                    first: 1, second: 3, conflicting: actual,
                }) if actual == conflicting
            ));
        }
        for (first, second) in [("Dnscache", "DNSCACHE"), ("S-1-15-2-42", "S-1-15-2-42")] {
            let xml = format!(r#"<root type="3" version="5"><apps>
                <item path="{first}" is_enabled="true"/><item path="{second}"/>
            </apps></root>"#);
            assert!(matches!(parse_user(&xml), Err(ParseError::DuplicateApplication { .. })));
        }
    }

    #[test]
    fn folded_file_paths_require_verified_identity_and_check_all_candidates() {
        let profile = parse_str(r#"<root type="3" version="5"><apps>
            <item path="C:\Tools\client.exe"/>
            <item path="C:\Tools\Client.exe" is_enabled="true"/>
            <item path="C:\Tools\CLIENT.EXE" explicit_block="true"/>
        </apps></root>"#).unwrap();
        let apps = &profile.apps;
        // Three separate files on a case-sensitive volume.
        validate_unique_apps(apps, |_, _| false).unwrap();
        // The middle spelling belongs to another file. The first and
        // last paths are verified aliases, so both candidates matter.
        let result = validate_unique_apps(apps, |a, b| {
            a == apps[0].path.as_path() && b == apps[2].path.as_path()
        });
        assert!(matches!(result, Err(ParseError::DuplicateApplication {
            first: 1, second: 3, conflicting: true,
        })));
    }

    #[cfg(windows)]
    #[test]
    fn expanded_path_and_literal_path_share_one_decision() {
        let mut profile = parse_user(MINIMAL_USER).unwrap();
        profile.apps[0].path = PathBuf::from(r"%SystemRoot%\System32\cmd.exe");
        let mut literal = profile.apps[0].clone();
        literal.path = literal.resolved_path().into_owned();
        assert_ne!(literal.path, profile.apps[0].path);
        profile.apps.push(literal);
        let xml = crate::profile::to_string(&profile);
        assert!(matches!(parse_user(&xml), Err(ParseError::DuplicateApplication { .. })));
    }

    #[test]
    fn distinct_full_paths_need_no_filesystem_probes() {
        let mut apps = Vec::new();
        let template = parse_user(MINIMAL_USER).unwrap().apps[0].clone();
        for i in 0..4096 {
            let mut app = template.clone();
            app.path = PathBuf::from(format!(r"C:\Programs\{i}\client.exe"));
            apps.push(app);
        }
        validate_unique_apps(&apps, |_, _| panic!("unrelated full paths")).unwrap();
    }

    #[test]
    fn operational_load_rejects_partial_or_unrepresentable_policy() {
        for xml in [
            r#"<root type="3" version="6"><apps>"#,
            r#"<root type="3" version="5"/><root type="3" version="5"/>"#,
            r#"<root type="3" version="6"><apps/><apps/></root>"#,
            r#"<root type="3" version="6"><apps><item path="one"/><item/></apps></root>"#,
            r#"<root type="3" version="6"><apps><item path="x" path="y"/></apps></root>"#,
            r#"<root type="3" version="6"><apps><item path="x" is_enabled="typo"/></apps></root>"#,
            r#"<root type="3" version="6"><rules_custom><item name="x" dir="77"/></rules_custom></root>"#,
            r#"<root type="3" version="6"><autorules><item path="x"/></autorules></root>"#,
            r#"<root type="3" version="6"><rules_custom><item name="x" is_kernel="true"/></rules_custom></root>"#,
            r#"<root type="4" version="5"><rules_system/></root>"#,
            r#"<root type="3" version="2"/>"#,
            r#"<root type="3" version="7"/>"#,
            r#"<root type="5" version="6"/>"#,
        ] {
            assert!(parse_user(xml).is_err(), "accepted {xml}");
        }
    }

    #[test]
    fn legacy_amwall_users_migrate_but_internal_catalogs_do_not() {
        let old = MINIMAL_USER.replace("type=\"3\"", "type=\"4\"");
        let user = parse_user(&old).unwrap();
        assert_eq!(user.kind, ProfileKind::User);
        assert!(crate::profile::to_string(&user).contains("type=\"3\""));
        assert!(parse_user(include_str!("../../assets/profile_internal.xml")).is_err());
        assert_eq!(parse_user(MINIMAL_USER).unwrap(), user);
    }

    #[test]
    fn missing_root_returns_error() {
        let err = parse_str("<?xml version=\"1.0\"?>").unwrap_err();
        assert!(matches!(err, ParseError::MissingRoot));
    }

    #[test]
    fn rule_with_dir_2_parses_as_any() {
        let xml = r#"<?xml version="1.0"?>
<root timestamp="0" type="4" version="5">
  <rules_custom>
    <item name="ICMPv4" dir="2" protocol="1" />
  </rules_custom>
</root>"#;
        let profile = parse_str(xml).expect("parse failed");
        assert_eq!(profile.custom_rules[0].direction, Direction::Any);
    }

    #[test]
    fn rule_with_is_block_true_parses_as_block() {
        let xml = r#"<?xml version="1.0"?>
<root timestamp="0" type="4" version="5">
  <rules_custom>
    <item name="block-it" is_block="true" />
  </rules_custom>
</root>"#;
        let profile = parse_str(xml).expect("parse failed");
        assert_eq!(profile.custom_rules[0].action, Action::Block);
    }

    #[test]
    fn unknown_dir_value_round_trips_via_other() {
        let xml = r#"<?xml version="1.0"?>
<root timestamp="0" type="4" version="5">
  <rules_custom>
    <item name="weird" dir="42" />
  </rules_custom>
</root>"#;
        let profile = parse_str(xml).expect("parse failed");
        assert_eq!(profile.custom_rules[0].direction, Direction::Other(42));
    }

    #[test]
    fn bad_protocol_item_is_skipped_not_fatal() {
        // Per-item leniency: an unparseable attribute value skips ONLY
        // that item (it can't be represented), it does not abort the load.
        // The document is still well-formed, so parse_str succeeds and the
        // one bad rule is simply absent.
        let xml = r#"<?xml version="1.0"?>
<root timestamp="0" type="4" version="5">
  <rules_custom>
    <item name="oops" protocol="not-a-number" />
  </rules_custom>
</root>"#;
        let p = parse_str(xml).expect("bad item is skipped, not fatal");
        assert!(p.custom_rules.is_empty(), "unparseable-protocol item was skipped");
    }
}
