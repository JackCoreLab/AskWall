// amwall — high-level install / uninstall.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.
//
// Bridges the parsed `Profile` (M2) and the rules engine (M3) to
// the kernel-side filter installation (M1). Used by the CLI binary
// (`-install` / `-uninstall`) and exposed publicly so embedders can
// call into the same flow.
//
// Stable provider + sublayer GUIDs let `-install` and `-uninstall`
// cooperate across process invocations: install creates persistent
// records under the well-known keys; uninstall finds them via
// `cleanup_provider(PROVIDER_KEY)` and removes everything tagged
// with that provider — filters, the sublayer, the provider itself.
//
// Windows-only because it sits on top of `wfp`.


use std::path::PathBuf;

use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK, FWP_CONDITION_FLAG_IS_INBOUND_PASS_THRU,
    FWP_CONDITION_FLAG_IS_IPSEC_SECURED, FWP_CONDITION_FLAG_IS_LOOPBACK,
    FWP_CONDITION_FLAG_IS_OUTBOUND_PASS_THRU, FWPM_CALLOUT_TCP_TEMPLATES_CONNECT_LAYER_V4,
    FWPM_CALLOUT_TCP_TEMPLATES_CONNECT_LAYER_V6, FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP,
    FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
    FWPM_LAYER_INBOUND_ICMP_ERROR_V6, FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
    FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD, FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6,
    FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4, FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
};
use windows::core::GUID;

use crate::internal_rules_state::imported_enabled;
use crate::profile::{Action, AddressFamily, Direction, Profile, Rule};
use crate::rules::{self, AddrSpec, RuleClause};
use crate::wfp::condition::{FilterCondition, IpProto};
use crate::wfp::filter::{self, FilterAction};
use crate::wfp::{CleanupReport, WfpEngine, WfpError, provider, sublayer};

/// Stable provider GUID — randomly generated, hardcoded so that
/// `-install` (which creates the provider) and `-uninstall` (which
/// finds it via enumeration) reach the same kernel object across
/// process invocations.
///
/// AskWall owns a separate namespace. Never delete or mutate the
/// providers installed by amwall or upstream simplewall.
pub const PROVIDER_KEY: GUID =
    GUID::from_u128(0x9ae5_2228_99e3_4e1a_a570_3993_f88d_d10c);

/// Stable sublayer GUID — same rationale as `PROVIDER_KEY`.
pub const SUBLAYER_KEY: GUID =
    GUID::from_u128(0xe93b_7fdd_c8a1_4f13_9538_c8b9_a693_5c64);

const PROVIDER_NAME: &str = "AskWall";
const PROVIDER_DESCRIPTION: &str = "AskWall Windows Filtering Platform firewall";
const SUBLAYER_NAME: &str = "AskWall sublayer";

/// Build the self-relative security descriptor that upstream
/// simplewall installs on per-service filters. The SD has a
/// single ACE granting `FWP_ACTRL_MATCH_FILTER` (= 1) to the
/// service-specific SID derived from the service name.
///
/// Service-SID derivation goes through `LookupAccountNameW` with
/// the `"NT SERVICE\\<name>"` form — the public Win32 spelling
/// of `RtlCreateServiceSid`'s output. The resulting SID is what
/// the kernel sees as the principal of svchost.exe processes
/// running that service, so a `FWPM_CONDITION_ALE_USER_ID` filter
/// keyed on this SD distinguishes (e.g.) Dnscache from BITS even
/// though both share `svchost.exe`.
///
/// Returns `None` if the service name doesn't resolve to a SID
/// (typo / missing service / Win32 error). Errors are not bubbled
/// because per-service install failures should be local to the
/// row, not aborting the whole `-install`.
///
/// Mirrors upstream `simplewall-master/src/packages.c:610-657`
/// (the `_app_package_getserviceslist` SD-build sequence).
fn service_security_descriptor(service_name: &str) -> Option<Vec<u8>> {
    use std::mem::MaybeUninit;

    use windows::Win32::Foundation::{HLOCAL, LocalFree, PSID};
    use windows::Win32::Security::Authorization::{
        BuildSecurityDescriptorW, EXPLICIT_ACCESS_W, GRANT_ACCESS, TRUSTEE_IS_SID,
        TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows::Win32::Security::{
        LookupAccountNameW, NO_INHERITANCE, PSECURITY_DESCRIPTOR, SID_NAME_USE,
    };
    use windows::core::{PCWSTR, PWSTR};

    // Account name format the LSA accepts for service SIDs.
    // Anything that doesn't resolve via this path won't be a real
    // service.
    let account_name = format!("NT SERVICE\\{service_name}");
    let wname: Vec<u16> =
        account_name.encode_utf16().chain(std::iter::once(0)).collect();

    // Probe call: gets sizes for the SID + referenced-domain
    // buffers without writing anything.
    let mut sid_len: u32 = 0;
    let mut domain_len: u32 = 0;
    let mut name_use = SID_NAME_USE::default();
    let probe = unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(wname.as_ptr()),
            PSID::default(),
            &mut sid_len,
            PWSTR::null(),
            &mut domain_len,
            &mut name_use,
        )
    };
    // Probe always fails (insufficient buffer); we just need the
    // sizes. If the function reports a real failure (account
    // doesn't exist), sid_len stays 0 and we bail.
    let _ = probe;
    if sid_len == 0 {
        return None;
    }

    let mut sid_buf = vec![0u8; sid_len as usize];
    let mut domain_buf: Vec<u16> = vec![0u16; domain_len.max(1) as usize];
    if unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(wname.as_ptr()),
            PSID(sid_buf.as_mut_ptr() as *mut _),
            &mut sid_len,
            PWSTR(domain_buf.as_mut_ptr()),
            &mut domain_len,
            &mut name_use,
        )
    }
    .is_err()
    {
        return None;
    }

    // EXPLICIT_ACCESS_W granting FWP_ACTRL_MATCH_FILTER to the
    // service SID. TRUSTEE_W carries the SID by raw pointer; the
    // sid_buf must outlive the BuildSecurityDescriptorW call.
    let trustee = TRUSTEE_W {
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_UNKNOWN,
        ptstrName: PWSTR(sid_buf.as_mut_ptr() as *mut u16),
        ..TRUSTEE_W::default()
    };

    let access = EXPLICIT_ACCESS_W {
        grfAccessPermissions:
            windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_ACTRL_MATCH_FILTER,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: trustee,
    };

    let mut sd_size: u32 = 0;
    let mut sd: PSECURITY_DESCRIPTOR =
        unsafe { MaybeUninit::zeroed().assume_init() };
    let result = unsafe {
        BuildSecurityDescriptorW(
            None,
            None,
            Some(std::slice::from_ref(&access)),
            None,
            PSECURITY_DESCRIPTOR(std::ptr::null_mut()),
            &mut sd_size,
            &mut sd,
        )
    };
    // BuildSecurityDescriptorW returns a WIN32_ERROR; 0 == ERROR_SUCCESS.
    if result.0 != 0 || sd.0.is_null() || sd_size == 0 {
        return None;
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(sd.0 as *const u8, sd_size as usize) }
            .to_vec();
    unsafe {
        let _ = LocalFree(HLOCAL(sd.0));
    }
    Some(bytes)
}

/// Convert a textual SID like `"S-1-15-2-…"` into the raw byte
/// sequence WFP wants for `FWP_SID`. Wraps `ConvertStringSidToSidW`
/// (advapi32) and copies the kernel-allocated SID into our own
/// `Vec<u8>` so the caller gets stable ownership and we can free
/// the Win32 buffer immediately.
///
/// Returns `None` for malformed inputs — the underlying Win32
/// call validates the structure (correct prefix, well-formed
/// subAuthority list).
fn parse_sid_string(s: &str) -> Option<Vec<u8>> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree, PSID};
    use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows::Win32::Security::GetLengthSid;
    use windows::core::PCWSTR;

    let wide: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    let mut psid = PSID::default();
    if unsafe { ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut psid) }.is_err() {
        return None;
    }
    if psid.0.is_null() {
        return None;
    }
    let len = unsafe { GetLengthSid(psid) } as usize;
    let bytes = unsafe { std::slice::from_raw_parts(psid.0 as *const u8, len) }.to_vec();
    // ConvertStringSidToSidW allocates with LocalAlloc; release
    // via LocalFree per the MSDN contract. windows-rs 0.54 spells
    // this as `LocalFree(HLOCAL(ptr))` and returns the freed
    // handle (always 0 on success).
    unsafe {
        let _ = LocalFree(HLOCAL(psid.0));
    }
    Some(bytes)
}

/// Sublayer weight. Matches the upstream `FW_SUBLAYER_WEIGHT`
/// (simplewall-master/src/wfp.h:19) — the maximum — so amwall's
/// sublayer wins cross-sublayer arbitration rather than being vetoed by
/// a higher-weight sublayer from another security product. Was 0x4000,
/// which left amwall's blocks overridable by any sublayer in
/// 0x4001..=0xFFFF. Security audit finding A.
const SUBLAYER_WEIGHT: u16 = 0xFFFF;

/// Errors surfaced by `install_profile`.
#[derive(Debug)]
pub enum InstallError {
    /// A WFP-layer call (provider/sublayer/filter add) failed.
    Wfp(WfpError),
    /// A rule-string attribute (`rule` / `rule_local`) didn't parse.
    /// Rule name is preserved so the operator can identify which
    /// rule in the profile was malformed.
    RuleParse {
        rule_name: String,
        source: rules::ParseError,
    },
    RuleScope {
        rule_name: String,
        reason: String,
    },
    TimerExpired,
    /// A previous policy was kept, or a first install retained protection
    /// while omitting invalid permits. Neither outcome is a full success.
    Incomplete {
        failed: u32,
        detail: String,
        applied: Option<Box<InstallReport>>,
    },
    /// A single-app update could not install its complete four-layer permit.
    AppPermitIncomplete {
        app_path: PathBuf,
        filters_added: u32,
    },
}

impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wfp(e) => write!(f, "wfp: {e}"),
            Self::RuleParse { rule_name, source } => {
                write!(f, "rule `{rule_name}`: {source}")
            }
            Self::RuleScope { rule_name, reason } => {
                write!(f, "rule `{rule_name}`: {reason}")
            }
            Self::TimerExpired => write!(f, "a temporary permission expired during installation"),
            Self::Incomplete { failed, detail, applied } => {
                let outcome = if applied.is_some() {
                    "partial protection installed"
                } else {
                    "update not committed"
                };
                write!(f, "{outcome}, {failed} item(s) failed. {detail}")
            }
            Self::AppPermitIncomplete {
                app_path,
                filters_added,
            } => {
                write!(
                    f,
                    "app `{}`: installed {filters_added} of 4 permit filters; update rolled back",
                    app_path.display()
                )
            }
        }
    }
}

impl std::error::Error for InstallError {}

impl From<WfpError> for InstallError {
    fn from(e: WfpError) -> Self {
        Self::Wfp(e)
    }
}

/// Counts returned by `install_profile`.
#[derive(Debug, Clone, Default)]
pub struct InstallReport {
    /// Number of filters successfully installed.
    pub filters_added: u32,
    /// Rules disabled by the effective profile or group selection.
    pub rules_skipped: u32,
    /// Enabled permits which could not be compiled. Never reported as
    /// disabled or as a fully successful install.
    pub rules_failed: u32,
    pub first_failure: Option<String>,
    /// Runtime filter ids grouped by category. Consumed by the
    /// GUI's drain_events to gate the connect-prompt dialog
    /// against the user's `exclude_*` flags — drops sourced from
    /// blocklist filters can be silenced when `exclude_blocklist`
    /// is on, etc.
    pub filter_ids: CategorizedFilterIds,
}

impl InstallReport {
    fn record_failure(&mut self, detail: String) {
        eprintln!("AskWall: {detail}");
        self.rules_failed += 1;
        self.first_failure.get_or_insert(detail);
    }

    /// Never displace a working policy with an incomplete candidate. On a
    /// first install, retaining all blocks and the configured default rules
    /// is preferable to omitting them because a permission is unavailable.
    fn finish(
        self,
        replacing: bool,
        commit: impl FnOnce() -> Result<(), WfpError>,
    ) -> Result<Self, InstallError> {
        if self.rules_failed == 0 {
            commit()?;
            return Ok(self);
        }
        let failed = self.rules_failed;
        let detail = self.first_failure.clone().unwrap_or_default();
        let applied = if replacing {
            None
        } else {
            commit()?;
            Some(Box::new(self))
        };
        Err(InstallError::Incomplete { failed, detail, applied })
    }
}

/// Sets of runtime filter ids, partitioned by which install
/// path created them. Empty `Default::default()` so non-GUI
/// callers (CLI -install) and pre-install state are usable as-is.
#[derive(Debug, Clone, Default)]
pub struct CategorizedFilterIds {
    /// Filters from `internal_profile.blocklist_rules`.
    pub blocklist: Vec<u64>,
    /// Filters from `user_profile.custom_rules`.
    pub user_rules: Vec<u64>,
    /// Filters from `internal_profile.system_rules`.
    pub system_rules: Vec<u64>,
    /// Per-app permits and explicit refusals in default-allow directions.
    pub per_app: Vec<u64>,
    /// The four catch-all default-deny block filters at
    /// FW_WEIGHT_LOWEST.
    pub default_deny: Vec<u64>,
    /// Settings → Rules global filters (block_outbound,
    /// allow_loopback, allow_windows_update, etc.).
    pub global_rules: Vec<u64>,
    /// Stealth-mode ICMP-error blocks.
    pub stealth: Vec<u64>,
}

impl CategorizedFilterIds {
    /// IDs returned by this successful transaction, without another system-wide
    /// enumeration or a second copy of every category vector.
    pub(crate) fn all(&self) -> impl Iterator<Item = u64> + '_ {
        [
            &self.blocklist, &self.user_rules, &self.system_rules, &self.per_app,
            &self.default_deny, &self.global_rules, &self.stealth,
        ].into_iter().flatten().copied()
    }
}

/// Per-category mode for the bundled blocklist (M7). Matches the
/// upstream simplewall Settings → Blocklist tri-state radio groups
/// (Spy / Update / Extra each get one). `Disable` skips loading
/// that category entirely; `Allow` installs the category as
/// permit filters (a whitelist for those endpoints); `Block`
/// installs them as block filters (a blacklist).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlocklistAction {
    #[default]
    Disable,
    Allow,
    Block,
}

/// Per-category blocklist configuration. Three categories are
/// derived from the rule name's prefix in `profile_internal.xml`
/// (`spy_*`, `update_*`, `extra_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlocklistConfig {
    pub spy: BlocklistAction,
    pub update: BlocklistAction,
    pub extra: BlocklistAction,
}

/// Global rules from Settings → Rules tab. Each toggle contributes to
/// the install set when on. `Default` matches upstream simplewall's
/// out-of-the-box posture (block outbound + inbound, allow loopback,
/// allow IPv6/6to4, stealth on — all `TRUE` in upstream; see
/// `messages.c:74-77`, `wfp.c:1806/1965/2066/2390`). The CLI `-install`
/// path uses this default; the GUI builds its config from saved
/// Settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalRulesConfig {
    /// When on, the outbound catch-all (FW_WEIGHT_LOWEST) is a Block;
    /// when off, it's a Permit. Selects the default-deny *action* for
    /// outbound rather than installing a high-weight block-all — so
    /// per-app permits still win. See `install_default_deny`.
    pub block_outbound: bool,
    /// When on (or when `use_stealth_mode` is on), the inbound
    /// catch-all is a Block; otherwise a Permit. See
    /// `install_default_deny` / upstream `wfp.c:2458`.
    pub block_inbound: bool,
    /// Permit traffic to/from 127.0.0.0/8 (v4) and ::1/128 (v6).
    /// Above per-app permits in weight so loopback always works
    /// even when the app's outbound rule is Block.
    pub allow_loopback: bool,
    /// Permit IPv6 essentials: protocol-41 (6to4) plus ICMPv6
    /// router/neighbor discovery (types 133-136) at the RECV_ACCEPT
    /// layers, so SLAAC/NDP works under the inbound default-deny.
    /// Installed by `install_global_rules`.
    pub allow_6to4: bool,
    /// Permit `%systemroot%\System32\svchost.exe` traffic — the
    /// service host that wuauserv (Windows Update) runs in.
    /// Coarse but effective: lets Windows Update's network
    /// activity through without the user authoring a per-app
    /// rule. Same approach upstream takes.
    pub allow_windows_update: bool,
    /// "Prevent port scanning (stealth mode)". Blocks outbound
    /// ICMP destination-unreachable (type 3) so UDP port scanners
    /// can't tell open ports from closed ones. Loopback exempt.
    /// The TCP-RST silent-drop part of upstream's stealth mode
    /// needs a kernel callout driver we don't ship — only the
    /// filter-engine-only ICMP block lands here.
    pub use_stealth_mode: bool,
    /// Install the boot-time filter set (FWPM_FILTER_FLAG_BOOTTIME) —
    /// loopback permits enforced during early boot, before BFE loads the
    /// persistent runtime set, closing the fail-open window. Only takes
    /// effect for permanent (persistent) installs. Distinct from
    /// `persistent`: whether filters survive a reboot at all is the
    /// persistence decision (always on for a permanent install); this is
    /// the additional EARLY-BOOT enforcement. The two used to be
    /// conflated (install_boottime_filters was passed as `persistent`).
    pub install_boottime: bool,
}

impl Default for GlobalRulesConfig {
    /// Upstream simplewall's out-of-the-box posture: block outbound &
    /// inbound (the catch-all is deny), allow loopback, allow IPv6/6to4,
    /// stealth on. `allow_windows_update` is an amwall-specific
    /// convenience toggle with no upstream default, so it stays off.
    /// Every value here is verified `TRUE` in upstream (`messages.c:74-77`,
    /// `wfp.c:1806/1965/2066/2390`).
    fn default() -> Self {
        Self {
            block_outbound: true,
            block_inbound: true,
            allow_loopback: true,
            allow_6to4: true,
            allow_windows_update: false,
            use_stealth_mode: true,
            install_boottime: true,
        }
    }
}

impl BlocklistConfig {
    /// Resolve which action to apply to a single blocklist rule
    /// based on its name prefix. Returns `Disable` for unknown
    /// prefixes — better to no-op than misclassify.
    pub fn action_for(&self, name: &str) -> BlocklistAction {
        match name.split_once('_').map(|(p, _)| p) {
            Some("spy") => self.spy,
            Some("update") => self.update,
            Some("extra") => self.extra,
            _ => BlocklistAction::Disable,
        }
    }

    /// A per-entry decision in the profile overrides the group default.
    /// A selected entry in an otherwise disabled group is
    /// a block, never an implicit exception.
    pub fn effective_action(&self, name: &str, profile: &Profile) -> BlocklistAction {
        let group = self.action_for(name);
        if !imported_enabled(profile, name, group != BlocklistAction::Disable) {
            BlocklistAction::Disable
        } else if group == BlocklistAction::Allow {
            BlocklistAction::Allow
        } else {
            BlocklistAction::Block
        }
    }
}

/// Mirror simplewall's internal-rule scope: extra user identities extend
/// the bundled list. Only materialize a new rule when there is an override.
fn scoped_internal_rule<'a>(rule: &'a Rule, profile: &Profile) -> std::borrow::Cow<'a, Rule> {
    let extra = profile.rule_configs.iter()
        .find(|cfg| cfg.name.eq_ignore_ascii_case(&rule.name))
        .and_then(|cfg| cfg.apps.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(extra) = extra else {
        return std::borrow::Cow::Borrowed(rule);
    };
    let mut scoped = rule.clone();
    scoped.apps = Some(match rule.apps.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(base) => format!("{base}|{extra}"),
        None => extra.to_owned(),
    });
    std::borrow::Cow::Owned(scoped)
}

/// Install all enabled rules in `profile` into the kernel.
///
/// Replaces the provider's previous objects in the same transaction
/// that installs the new set, including when the lifetime changes.
///
/// `persistent = true` writes records that survive reboots
/// (upstream's default `-install` mode); `persistent = false`
/// writes static records that last until BFE stops or the computer
/// restarts (upstream's `-install -temp` mode).
///
/// Layer selection: each rule fans out to one filter per
/// `(direction × address-family)` pair, with the kernel layer chosen
/// from `FWPM_LAYER_ALE_AUTH_{CONNECT,RECV_ACCEPT}_{V4,V6}`. A rule
/// with `direction = Any` and no address-family hint installs four
/// filters per clause (out-v4, out-v6, in-v4, in-v6). A rule whose
/// clause has a v4 address only installs at v4 layers; same for v6.
/// Mismatched-family clause-pairs (a v4 remote with a v6 local) are
/// silently skipped — they can't match anything anyway.
///
/// Requires admin.
pub fn install_profile(
    engine: &WfpEngine,
    profile: &Profile,
    persistent: bool,
) -> Result<InstallReport, InstallError> {
    install_with_internal(
        engine,
        profile,
        None,
        &BlocklistConfig::default(),
        &GlobalRulesConfig::default(),
        persistent,
    )
}

/// Like `install_profile`, but also installs the bundled internal
/// profile (system rules + categorized blocklist) per the user's
/// `BlocklistConfig`. The internal profile is amwall's
/// `profile_internal.xml` — embedded at build time and loaded into
/// `App.internal_profile` on startup.
///
/// System and preset rules use their bundled defaults, overridden by
/// each matching entry in the user's `rules_config`.
///
/// Blocklist rules follow the group action and per-entry overrides
/// resolved by `BlocklistConfig::effective_action`:
///   - `Disable` → skip the rule (counted in `rules_skipped`).
///   - `Allow`   → install with `FilterAction::Permit`.
///   - `Block`   → install with `FilterAction::Block`.
///
/// `internal_profile` may be `None` for the bare `install_profile` API.
pub fn install_with_internal(
    engine: &WfpEngine,
    user_profile: &Profile,
    internal_profile: Option<&Profile>,
    blocklist: &BlocklistConfig,
    global_rules: &GlobalRulesConfig,
    persistent: bool,
) -> Result<InstallReport, InstallError> {
    // Wrap the entire install in one WFP transaction. Each
    // FwpmFilterAdd0 / FwpmSubLayerAdd0 / FwpmProviderAdd0 is
    // synchronous-kernel-commit when called outside a transaction —
    // amwall's bundled profile holds ~1500 rules, each fanning out
    // to multiple filters via the cross-product walk in
    // install_one_rule, so the non-transactional path is many
    // seconds of frozen UI. Inside a transaction the kernel buffers
    // every modification and applies them all at commit time, which
    // is the difference between "feels frozen" and "<1 s click".
    // Mirrors upstream simplewall's `wfp.c:631-660`.
    //
    // The transaction is opened FIRST so even the
    // provider+sublayer Add calls below benefit. Any `?`-style
    // early return drops the guard, which aborts; only the
    // explicit `commit()` at the end persists.
    let tx = engine.transaction_begin()?;
    // Enumeration and removal share the write transaction with installation.
    // Any early return leaves the previous objects intact.
    let previous = tx.remove_provider(&PROVIDER_KEY)?;

    provider::add_with_key(
        engine,
        PROVIDER_NAME,
        PROVIDER_DESCRIPTION,
        persistent,
        &PROVIDER_KEY,
    )?;
    sublayer::add_with_key(
        engine,
        SUBLAYER_NAME,
        "",
        SUBLAYER_WEIGHT,
        Some(&PROVIDER_KEY),
        persistent,
        &SUBLAYER_KEY,
    )?;

    let mut report = InstallReport::default();

    // 1. User custom rules.
    for rule in &user_profile.custom_rules {
        if !rule.is_enabled {
            report.rules_skipped += 1;
            continue;
        }
        let action = filter_action_from_rule(rule);
        // User custom rules: Block sits at RULE_USER_BLOCK (0x0C),
        // Permit at RULE_USER (0x0B) — above per-app permits and the
        // catch-all, so a user block overrides an app's permit
        // (upstream db.c:405-407). Security audit finding A.
        let band = filter::rule_weight_band(
            filter::RuleCategory::User,
            matches!(action, FilterAction::Block),
        );
        match install_one_rule_nonfatal(
            engine,
            persistent,
            rule,
            action,
            band,
            &mut report.filter_ids.user_rules,
        )? {
            RuleInstall::Added(n) => report.filters_added += n,
            RuleInstall::Failed(detail) => report.record_failure(detail),
        }
    }

    // 2. System rules (DHCP, DNS, NetBIOS, etc.) — always Permit.
    // The user can flip each rule's effective enabled state through
    // the System Rules tab checkbox, saved in the profile's rules_config.
    if let Some(internal) = internal_profile {
        for rule in &internal.system_rules {
            let enabled = imported_enabled(user_profile, &rule.name, rule.is_enabled);
            if !enabled {
                report.rules_skipped += 1;
                continue;
            }
            match install_one_rule_nonfatal(
                engine,
                persistent,
                &scoped_internal_rule(rule, user_profile),
                FilterAction::Permit,
                filter::weight::RULE_SYSTEM, // 0x0A, finding A
                &mut report.filter_ids.system_rules,
            )? {
                RuleInstall::Added(n) => report.filters_added += n,
                RuleInstall::Failed(detail) => report.record_failure(detail),
            }
        }

        // 2b. Preset user rules (the 9 simplewall-style protocol
        // presets in `<rules_custom>` of profile_internal.xml — DNS
        // protocol, FTP, HTTP, ICMPv4/6, IMAP/POP3/SMTP, QUIC, SSH,
        // Telnet). All ship disabled-by-default and are exposed in
        // the User Rules tab alongside the user-added rules. Same
        // override path as system rules.
        for rule in &internal.custom_rules {
            let enabled = imported_enabled(user_profile, &rule.name, rule.is_enabled);
            if !enabled {
                report.rules_skipped += 1;
                continue;
            }
            let action = filter_action_from_rule(rule);
            let band = filter::rule_weight_band(
                filter::RuleCategory::User,
                matches!(action, FilterAction::Block),
            );
            match install_one_rule_nonfatal(
                engine,
                persistent,
                &scoped_internal_rule(rule, user_profile),
                action,
                band,
                &mut report.filter_ids.user_rules,
            )? {
                RuleInstall::Added(n) => report.filters_added += n,
                RuleInstall::Failed(detail) => report.record_failure(detail),
            }
        }

        // 3. Blocklist defaults and per-entry decisions use the same
        // resolver as the checkboxes.
        for rule in &internal.blocklist_rules {
            let action = match blocklist.effective_action(&rule.name, user_profile) {
                BlocklistAction::Disable => {
                    report.rules_skipped += 1;
                    continue;
                }
                BlocklistAction::Allow => FilterAction::Permit,
                BlocklistAction::Block => FilterAction::Block,
            };
            // Blocklist rules always take the RULE_BLOCKLIST band
            // (0x0D) regardless of Allow/Block, so they outrank per-app
            // permits and user/system rules (upstream db.c:399).
            // Security audit finding A.
            let band = filter::rule_weight_band(
                filter::RuleCategory::Blocklist,
                matches!(action, FilterAction::Block),
            );
            match install_one_rule_nonfatal(
                engine,
                persistent,
                &scoped_internal_rule(rule, user_profile),
                action,
                band,
                &mut report.filter_ids.blocklist,
            )? {
                RuleInstall::Added(n) => report.filters_added += n,
                RuleInstall::Failed(detail) => report.record_failure(detail),
            }
        }
    }

    // 4. Per-app decisions, including explicit blocks in both policy modes.
    let mut app_filters = install_per_app_filters_at(
        engine,
        &user_profile.apps,
        persistent,
        &mut report.filter_ids.per_app,
        APP_PERMIT_TARGET,
        Some(global_rules),
    )?;
    report.filters_added += app_filters.added;
    if let Some(detail) = app_filters.first_failure.take() {
        report.first_failure.get_or_insert(detail);
    }
    report.rules_failed += app_filters.skipped;

    // 5. Default catch-all at FW_WEIGHT_LOWEST. Its action per
    //    direction follows the Settings -> Rules Block toggles;
    //    inbound also blocks whenever stealth mode is on, matching
    //    upstream wfp.c:2458 (`UseStealthMode || BlockInboundConnections`).
    report.filters_added += install_default_deny(
        engine,
        persistent,
        global_rules.block_outbound,
        global_rules.use_stealth_mode || global_rules.block_inbound,
        &mut report.filter_ids.default_deny,
    )?;

    // 6. Settings → Rules global toggles.
    report.filters_added += install_global_rules(
        engine,
        persistent,
        global_rules,
        &mut report.filter_ids.global_rules,
    )?;

    // 7. Stealth-mode filters (split out so they categorize
    //    separately for `exclude_stealth`).
    report.filters_added += install_stealth_filters(
        engine,
        persistent,
        global_rules,
        &mut report.filter_ids.stealth,
    )?;

    // 8. Boot-time filter set — only for permanent installs (upstream
    //    gates on `InstallBoottimeFilters && !is_filterstemporary`,
    //    wfp.c:2145). Distinct from persistence: a permanent install
    //    always persists; this adds early-boot enforcement on top.
    if global_rules.install_boottime && persistent {
        report.filters_added +=
            install_boottime_permits(engine, &mut report.filter_ids.default_deny)?;
    }

    app_filters.check_deadline(crate::decisions::now())?;
    report.finish(previous.filters_deleted > 0, || tx.commit())
}

/// Install the optional Settings → Rules filters per the
/// per-toggle config. Each enabled flag emits 2-4 filters at
/// higher weight than per-app permits. See `GlobalRulesConfig`
/// for the per-flag semantics. Stealth lives in its own helper
/// because it needs distinct categorization for the
/// `exclude_stealth` flag.
fn install_global_rules(
    engine: &WfpEngine,
    persistent: bool,
    cfg: &GlobalRulesConfig,
    ids: &mut Vec<u64>,
) -> Result<u32, InstallError> {
    use crate::wfp::condition::FilterCondition;
    use std::net::{Ipv4Addr, Ipv6Addr};

    let mut count = 0u32;

    // NOTE: the "Block outbound/inbound for all" toggles are NOT
    // installed here. They select the ACTION of the FW_WEIGHT_LOWEST
    // catch-all in `install_default_deny` (see call site + upstream
    // wfp.c:2390-2493). A separate high-weight block-all here would
    // outrank per-app permits and block whitelisted apps.

    // Allow loopback — mirrors upstream simplewall wfp.c:1806-1960.
    // Two parts, both at FW_WEIGHT_HIGHEST_IMPORTANT:
    //   1. A flag permit for traffic the kernel tags as loopback or
    //      appcontainer-loopback (own-IP localhost, UWP loopback), at
    //      all four ALE layers (wfp.c:1811-1877).
    //   2. A CIDR allow-list of local/private/reserved/link-local/
    //      multicast ranges (wfp.c:1730-1761), keyed on the REMOTE
    //      address at the CONNECT layer and the LOCAL address at the
    //      RECV_ACCEPT layer -- so inbound is matched on OUR address,
    //      not the peer's. CRITICAL: each CIDR permit ALSO carries the
    //      loopback-flag condition (fwfc[0], count=2 in upstream
    //      wfp.c:1884-1958). Without it the permit is address-only and
    //      unconditionally allows ALL traffic to/from those ranges at
    //      HIGHEST_IMPORTANT, defeating default-deny and overriding
    //      user/blocklist blocks for the entire RFC1918/link-local/
    //      multicast space. The flag AND address only fires for
    //      kernel-tagged loopback traffic (as upstream intends).
    // The old code installed only 127/8 + ::1 and keyed BOTH layers on
    // the remote address (wrong for RECV_ACCEPT). Upstream's `[::]/0`
    // entry is deliberately OMITTED: parsed with prefix 0 it is a /0
    // match-all, so as a permit at HIGHEST_IMPORTANT it would allow ALL
    // IPv6 and nullify the IPv6 blocklist / user blocks -- a
    // firewall-correctness bug (Fable sweep finding #5).
    if cfg.allow_loopback {
        // 1. (appcontainer-)loopback flag permit.
        let loop_flags = FilterCondition::FlagsAnySet(
            FWP_CONDITION_FLAG_IS_LOOPBACK | FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK,
        );
        for layer in &[
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            let f = filter::add(
                engine,
                "AskWall allow-loopback-flags",
                "AskWall: Allow loopback (kernel loopback flag)",
                layer,
                &SUBLAYER_KEY,
                Some(&PROVIDER_KEY),
                std::slice::from_ref(&loop_flags),
                FilterAction::Permit,
                persistent,
                filter::weight::HIGHEST_IMPORTANT,
            )?;
            ids.push(f.runtime_id());
            count += 1;
        }

        // 2a. IPv4 loopback/local CIDR list.
        const LOOPBACK_V4: &[(Ipv4Addr, u8)] = &[
            (Ipv4Addr::new(0, 0, 0, 0), 8),
            (Ipv4Addr::new(10, 0, 0, 0), 8),
            (Ipv4Addr::new(100, 64, 0, 0), 10),
            (Ipv4Addr::new(127, 0, 0, 0), 8),
            (Ipv4Addr::new(169, 254, 0, 0), 16),
            (Ipv4Addr::new(172, 16, 0, 0), 12),
            (Ipv4Addr::new(192, 0, 0, 0), 24),
            (Ipv4Addr::new(192, 0, 2, 0), 24),
            (Ipv4Addr::new(192, 88, 99, 0), 24),
            (Ipv4Addr::new(192, 168, 0, 0), 16),
            (Ipv4Addr::new(198, 18, 0, 0), 15),
            (Ipv4Addr::new(198, 51, 100, 0), 24),
            (Ipv4Addr::new(203, 0, 113, 0), 24),
            (Ipv4Addr::new(224, 0, 0, 0), 4),
            (Ipv4Addr::new(240, 0, 0, 0), 4),
            (Ipv4Addr::new(255, 255, 255, 255), 32),
        ];
        for &(addr, prefix) in LOOPBACK_V4 {
            let remote = FilterCondition::RemoteAddrV4 {
                addr,
                prefix: Some(prefix),
            };
            let f = filter::add(
                engine,
                "AskWall allow-loopback-v4",
                "AskWall: Allow loopback (v4 remote)",
                &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                &SUBLAYER_KEY,
                Some(&PROVIDER_KEY),
                &[loop_flags.clone(), remote],
                FilterAction::Permit,
                persistent,
                filter::weight::HIGHEST_IMPORTANT,
            )?;
            ids.push(f.runtime_id());
            count += 1;

            let local = FilterCondition::LocalAddrV4 {
                addr,
                prefix: Some(prefix),
            };
            let f = filter::add(
                engine,
                "AskWall allow-loopback-v4",
                "AskWall: Allow loopback (v4 local)",
                &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                &SUBLAYER_KEY,
                Some(&PROVIDER_KEY),
                &[loop_flags.clone(), local],
                FilterAction::Permit,
                persistent,
                filter::weight::HIGHEST_IMPORTANT,
            )?;
            ids.push(f.runtime_id());
            count += 1;
        }

        // 2b. IPv6 loopback/local CIDR list ([::]/0 omitted, see above).
        const LOOPBACK_V6: &[(Ipv6Addr, u8)] = &[
            (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 128),
            (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1), 128),
            (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
            (Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0), 96),
            (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
            (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
            (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
            (Ipv6Addr::new(0x2001, 0x20, 0, 0, 0, 0, 0, 0), 28),
            (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
            (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
            (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
            (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
            (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
        ];
        for &(addr, prefix) in LOOPBACK_V6 {
            let remote = FilterCondition::RemoteAddrV6 {
                addr,
                prefix: Some(prefix),
            };
            let f = filter::add(
                engine,
                "AskWall allow-loopback-v6",
                "AskWall: Allow loopback (v6 remote)",
                &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                &SUBLAYER_KEY,
                Some(&PROVIDER_KEY),
                &[loop_flags.clone(), remote],
                FilterAction::Permit,
                persistent,
                filter::weight::HIGHEST_IMPORTANT,
            )?;
            ids.push(f.runtime_id());
            count += 1;

            let local = FilterCondition::LocalAddrV6 {
                addr,
                prefix: Some(prefix),
            };
            let f = filter::add(
                engine,
                "AskWall allow-loopback-v6",
                "AskWall: Allow loopback (v6 local)",
                &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                &SUBLAYER_KEY,
                Some(&PROVIDER_KEY),
                &[loop_flags.clone(), local],
                FilterAction::Permit,
                persistent,
                filter::weight::HIGHEST_IMPORTANT,
            )?;
            ids.push(f.runtime_id());
            count += 1;
        }
    }

    // Allow Windows Update — Permit on the svchost.exe AppPath at all
    // four ALE layers, at weight::APP so blocklist and user Block rules
    // (higher bands: RULE_BLOCKLIST 0x0D, RULE_USER_BLOCK 0x0C) still
    // override it. This is an amwall convenience toggle; upstream does
    // NOT permit svchost wholesale -- it relocates the update services
    // into a distinct wusvc.exe image added at FW_WEIGHT_APP
    // (helper.c:2206). Permitting all of svchost is coarse, so keeping
    // it at APP (not HIGHEST_IMPORTANT) is what stops it from defeating
    // the bundled telemetry blocklist.
    if cfg.allow_windows_update {
        let svchost = std::path::PathBuf::from(r"C:\Windows\System32\svchost.exe");
        if svchost.is_file() {
            let cond = FilterCondition::AppPath(svchost);
            for layer in &[
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ] {
                let f = filter::add(
                    engine,
                    "AskWall allow-windows-update",
                    "AskWall: Settings -> Rules -> Allow Windows Update (svchost.exe)",
                    layer,
                    &SUBLAYER_KEY,
                    Some(&PROVIDER_KEY),
                    std::slice::from_ref(&cond),
                    FilterAction::Permit,
                    persistent,
                    filter::weight::APP,
                )?;
                ids.push(f.runtime_id());
                count += 1;
            }
        }
    }

    // Allow IPv6 redirections (6to4) — five-filter bundle that
    // keeps the IPv6 stack functional under default-deny. Mirrors
    // upstream simplewall wfp.c:1965-2062 exactly. All filters at
    // weight 15 (same as the other Settings -> Rules allows).
    //
    //   1. Permit protocol 41 (IPPROTO_IPV6 — "IPv6 header") at
    //      ALE_AUTH_RECV_ACCEPT_V4. This is the actual 6to4
    //      tunnel: an IPv6 packet wrapped in an IPv4 outer header.
    //
    //   2-5. Permit ICMPv6 types 133/134/135/136 at
    //      ALE_AUTH_RECV_ACCEPT_V6 — the four neighbor- and
    //      router-discovery messages the IPv6 stack needs to
    //      function. Without these the v6 stack can't resolve
    //      link-local neighbors or learn about routers, which
    //      breaks IPv6 connectivity even when the rest of the
    //      profile would allow it.
    //
    // ICMPv6 condition uses FWPM_CONDITION_ICMP_TYPE (which is
    // an alias for FWPM_CONDITION_IP_LOCAL_PORT at the ICMP
    // layers — see wfp::condition).
    // These permits retain precedence over ordinary rules. They must not
    // override an explicit application block on the same inbound ALE layer.
    if cfg.allow_6to4 {
        // 1. IPv6-in-IPv4 encapsulation. Protocol 41 is the
        //    "IPv6 header" IANA assignment; in WinSDK this is
        //    IPPROTO_IPV6. Carried by IpProto::Other(41) since
        //    our IpProto::IcmpV6 (58) is the v6 control plane,
        //    not the encapsulating outer protocol.
        let ipv6_in_ipv4 = FilterCondition::Protocol(crate::wfp::condition::IpProto::Other(41));
        let f = filter::add(
            engine,
            "AskWall allow-6to4-ipv6-encap",
            "AskWall: Settings -> Rules -> Allow IPv6 redirections (6to4 protocol 41)",
            &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            &SUBLAYER_KEY,
            Some(&PROVIDER_KEY),
            std::slice::from_ref(&ipv6_in_ipv4),
            FilterAction::Permit,
            persistent,
            filter::weight::NETWORK_CONTROL,
        )?;
        ids.push(f.runtime_id());
        count += 1;

        // 2-5. ICMPv6 neighbor / router discovery permits.
        //   133 — Router Solicitation
        //   134 — Router Advertisement
        //   135 — Neighbor Solicitation
        //   136 — Neighbor Advertisement
        for (icmp_type, name) in &[
            (133u16, "router-sol"),
            (134u16, "router-adv"),
            (135u16, "neighbor-sol"),
            (136u16, "neighbor-adv"),
        ] {
            let cond = FilterCondition::IcmpType(*icmp_type);
            let display_name = format!("AskWall allow-6to4-icmpv6-{name}");
            let description = format!(
                "AskWall: Settings -> Rules -> Allow IPv6 redirections (ICMPv6 type {icmp_type})"
            );
            let f = filter::add(
                engine,
                &display_name,
                &description,
                &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                &SUBLAYER_KEY,
                Some(&PROVIDER_KEY),
                std::slice::from_ref(&cond),
                FilterAction::Permit,
                persistent,
                filter::weight::NETWORK_CONTROL,
            )?;
            ids.push(f.runtime_id());
            count += 1;
        }
    }

    Ok(count)
}

/// Stealth-mode filters — full parity with upstream simplewall
/// `wfp.c:2064-2141`. Two parts:
///
///   1. UDP-port-scan defence: block outbound ICMP type 3
///      (Destination Unreachable). Without these the kernel's
///      "no listener" reply tells a scanner which UDP ports are
///      closed; suppressing the ICMP keeps closed ports
///      indistinguishable from filtered ports.
///
///   2. TCP-port-scan defence: route inbound TCP discards
///      through the built-in `FWPM_CALLOUT_WFP_TRANSPORT_LAYER_*_SILENT_DROP`
///      callout. The callout swallows the packet without
///      emitting a TCP RST — without this filter the kernel's
///      default "RST on no listener" tells a scanner which TCP
///      ports are closed.
///
/// Both parts exempt loopback and (Win8+) appcontainer-loopback
/// via `FWP_CONDITION_FLAG_IS_LOOPBACK | …_APPCONTAINER_LOOPBACK`.
/// The TCP-RST half also exempts IPsec-secured packets so VPN /
/// IPSec tunnels stay functional — matching upstream's
/// `FWP_CONDITION_FLAG_IS_IPSEC_SECURED` OR-in.
///
/// The callout half is built-in to Windows (no driver shipped
/// with amwall), so user-mode is enough — no kernel-mode code
/// needed.
///
/// Separate from `install_global_rules` so the resulting filter
/// ids land in `CategorizedFilterIds.stealth` for the
/// `exclude_stealth` flag to act on.
fn install_stealth_filters(
    engine: &WfpEngine,
    persistent: bool,
    cfg: &GlobalRulesConfig,
    ids: &mut Vec<u64>,
) -> Result<u32, InstallError> {
    use crate::wfp::condition::FilterCondition;
    if !cfg.use_stealth_mode {
        return Ok(0);
    }
    let loopback_mask =
        FWP_CONDITION_FLAG_IS_LOOPBACK | FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK;
    let icmp_stealth_conds = [
        FilterCondition::FlagsNoneSet(loopback_mask),
        FilterCondition::IcmpType(3),
    ];
    let mut count = 0u32;
    for layer in &[
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
    ] {
        let f = filter::add(
            engine,
            "AskWall stealth-block-icmp-error",
            "AskWall: Settings -> Rules -> Use stealth mode (block ICMP type 3)",
            layer,
            &SUBLAYER_KEY,
            Some(&PROVIDER_KEY),
            &icmp_stealth_conds,
            FilterAction::Block,
            persistent,
            // 0x0E (FW_WEIGHT_HIGHEST): stealth blocks sit above rules
            // and permits (upstream wfp.c:2091). Was raw Some(15).
            filter::weight::HIGHEST,
        )?;
        ids.push(f.runtime_id());
        count += 1;
    }

    // TCP-RST silent-drop (the kernel's default behaviour on a
    // closed port is to RST; this filter routes the would-be RST
    // through the SILENT_DROP callout instead so the port reads
    // as filtered, not closed). Exempt loopback AND IPsec —
    // upstream wfp.c:2112 OR's IPSEC_SECURED into the same
    // FlagsNoneSet mask so encrypted traffic is never silenced.
    let tcp_rst_mask = loopback_mask | FWP_CONDITION_FLAG_IS_IPSEC_SECURED;
    let tcp_rst_conds = [FilterCondition::FlagsNoneSet(tcp_rst_mask)];
    for (layer, callout_key) in &[
        (
            FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
            FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP,
        ),
        (
            FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
            FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP,
        ),
    ] {
        let f = filter::add(
            engine,
            "AskWall stealth-tcp-rst-silent-drop",
            "AskWall: Settings -> Rules -> Use stealth mode (TCP-RST silent drop)",
            layer,
            &SUBLAYER_KEY,
            Some(&PROVIDER_KEY),
            &tcp_rst_conds,
            FilterAction::CalloutTerminating {
                callout_key: *callout_key,
            },
            persistent,
            filter::weight::HIGHEST,
        )?;
        ids.push(f.runtime_id());
        count += 1;
    }
    Ok(count)
}

const APP_PERMIT_LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

#[derive(Clone, Copy)]
struct AppPermitTarget<'a> {
    provider: &'a GUID,
    sublayer: &'a GUID,
    layers: &'a [GUID],
}

const APP_PERMIT_TARGET: AppPermitTarget<'static> = AppPermitTarget {
    provider: &PROVIDER_KEY,
    sublayer: &SUBLAYER_KEY,
    layers: &APP_PERMIT_LAYERS,
};

/// Atomically permit one newly enabled app without rebuilding the firewall.
///
/// The provider and sublayer must already be installed. The app must be enabled
/// and must not already have per-app permits. The returned four runtime IDs can
/// be appended directly to the caller's filter-ID caches. Errors leave all
/// existing filters untouched, including default-deny and higher-priority rules.
///
/// Mirrors simplewall's per-app transaction in `src/wfp.c:1603-1712`; this path
/// only adds permits because its caller handles a disabled-to-enabled decision.
pub fn install_app_permit(
    engine: &WfpEngine,
    app: &crate::profile::App,
    persistent: bool,
) -> Result<Vec<u64>, InstallError> {
    install_app_permit_at(engine, app, persistent, APP_PERMIT_TARGET)
}

fn install_app_permit_at(
    engine: &WfpEngine,
    app: &crate::profile::App,
    persistent: bool,
    target: AppPermitTarget<'_>,
) -> Result<Vec<u64>, InstallError> {
    let tx = engine.transaction_begin()?;
    let mut ids = Vec::with_capacity(APP_PERMIT_LAYERS.len());
    let counts = install_per_app_filters_at(
        engine,
        std::slice::from_ref(app),
        persistent,
        &mut ids,
        target,
        None,
    )?;
    counts.check_deadline(crate::decisions::now())?;
    if counts.added != APP_PERMIT_LAYERS.len() as u32 || counts.skipped != 0 {
        return Err(InstallError::AppPermitIncomplete {
            app_path: app.path.clone(),
            filters_added: counts.added,
        });
    }
    tx.commit()?;
    Ok(ids)
}

/// Services and shared Windows hosts must keep SID-scoped system exceptions.
/// Never infer this from the file name or a caller-supplied Windows directory.
pub(crate) fn uses_service_policy(app: &crate::profile::App) -> bool {
    use crate::profile::AppKind;
    match app.kind() {
        AppKind::Service => true,
        AppKind::Uwp => false,
        AppKind::File => is_system_host(&app.resolved_path(), crate::paths::system_windows_dir),
    }
}

fn is_system_host(path: &std::path::Path, windows_dir: impl FnOnce() -> Option<PathBuf>) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else { return false };
    let canonical = name.to_ascii_lowercase();
    let relative = match canonical.as_str() {
        "svchost.exe" | "services.exe" | "lsass.exe" | "ntoskrnl.exe"
        | "csrss.exe" | "smss.exe" | "wininit.exe" | "winlogon.exe"
        | "dllhost.exe" | "taskhost.exe" | "taskhostw.exe" | "wudfhost.exe"
        | "spoolsv.exe" | "sppextcomobj.exe" => PathBuf::from(&canonical),
        "wmiprvse.exe" => PathBuf::from("wbem").join(&canonical),
        _ => return false,
    };
    let Some(root) = windows_dir() else { return false };
    ["System32", "SysWOW64"].iter().any(|dir| {
        crate::package_identity::same_application(path, &root.join(dir).join(&relative))
    })
}

/// An incremental notification can only add a permit. Full updates give
/// ordinary apps an explicit four-layer block, above rule-based permits.
fn app_filter_plan<'a>(
    app: &crate::profile::App,
    now: i64,
    layers: &'a [GUID],
    defaults: Option<&GlobalRulesConfig>,
) -> Option<(FilterAction, &'a [GUID], u8)> {
    let expired = crate::decisions::is_expired(app, now);
    if app.is_enabled && !expired {
        return Some((FilterAction::Permit, layers, filter::weight::APP));
    }
    if !expired && !app.explicit_block {
        return None; // no decision yet
    }
    let defaults = defaults?;
    if !uses_service_policy(app) {
        return Some((FilterAction::Block, layers, filter::weight::APP_BLOCK));
    }
    // Service-level rules retain the previous precedence and coverage.
    let denied = match (defaults.block_outbound, defaults.block_inbound || defaults.use_stealth_mode) {
        (true, true) => return None,
        (false, true) => &APP_PERMIT_LAYERS[..2],
        (true, false) => &APP_PERMIT_LAYERS[2..],
        (false, false) => &APP_PERMIT_LAYERS[..],
    };
    Some((FilterAction::Block, denied, filter::weight::APP))
}

fn app_loopback_exception(weight: u8, defaults: Option<&GlobalRulesConfig>) -> Option<FilterCondition> {
    // Never depend on WFP's tie-breaker between a block and a loopback
    // permit. Only kernel-tagged loopback is local, not arbitrary LAN traffic.
    (weight == filter::weight::APP_BLOCK && defaults.is_some_and(|cfg| cfg.allow_loopback))
        .then_some(FilterCondition::FlagsNoneSet(
            FWP_CONDITION_FLAG_IS_LOOPBACK | FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK,
        ))
}

fn install_per_app_filters_at(
    engine: &WfpEngine,
    apps: &[crate::profile::App],
    persistent: bool,
    ids: &mut Vec<u64>,
    target: AppPermitTarget<'_>,
    defaults: Option<&GlobalRulesConfig>,
) -> Result<PerAppCounts, InstallError> {
    use crate::profile::AppKind;

    let mut counts = PerAppCounts::default();
    let now = crate::decisions::now();
    for app in apps {
        let Some((action, layers, weight)) = app_filter_plan(app, now, target.layers, defaults) else {
            continue;
        };
        let blocking = matches!(action, FilterAction::Block);

        let mut conds = match app.kind() {
            // `resolved_path`, never `path`: a profile imported from
            // simplewall stores entries like `%ProgramFiles%\App\app.exe`,
            // and `FwpmGetAppIdFromFileName0` cannot resolve a literal
            // `%VAR%`. Passing the raw string made the add fail, which
            // the skip path below then swallowed — so the permit was
            // never installed and the app was silently blocked by the
            // default-deny catch-all (issue #12).
            AppKind::File => vec![crate::wfp::condition::FilterCondition::AppPath(
                app.resolved_path().into_owned(),
            )],
            AppKind::Uwp => {
                // app.path holds the SID string ("S-1-15-2-…").
                // Convert to raw bytes via ConvertStringSidToSidW
                // so the WFP `FWP_SID` condition has something to
                // point at. Mirrors upstream simplewall
                // packages.c:_app_package_getpackagebysid which
                // stores the SID-as-string and parses to bytes
                // at filter-add time.
                let sid_string = app.path.to_string_lossy().into_owned();
                match parse_sid_string(&sid_string) {
                    Some(bytes) => vec![crate::wfp::condition::FilterCondition::PackageSid(bytes)],
                    None if blocking => return Err(InstallError::RuleScope {
                        rule_name: sid_string, reason: "invalid package SID".into(),
                    }),
                    None => {
                        counts.failed(format!("Invalid UWP SID `{sid_string}`"));
                        continue;
                    }
                }
            }
            AppKind::Service => {
                // app.path holds the service short name
                // (e.g. "Dnscache"). Build the security descriptor
                // upstream uses for FWPM_CONDITION_ALE_USER_ID,
                // which keys on the service-specific SID — that's
                // how we distinguish svchost-hosted services from
                // each other even though they share the same exe.
                let svc_name = app.path.to_string_lossy();
                match service_security_descriptor(&svc_name) {
                    Some(bytes) => {
                        vec![
                            crate::wfp::condition::FilterCondition::ServiceSecurityDescriptor(
                                bytes,
                            ),
                        ]
                    }
                    None if blocking => return Err(InstallError::RuleScope {
                        rule_name: svc_name.into_owned(), reason: "unresolved service SID".into(),
                    }),
                    None => {
                        counts.failed(format!("Could not resolve service SID for `{svc_name}`"));
                        continue;
                    }
                }
            }
        };

        // A missing binary may make a permit unavailable before any
        // layer has been staged. Report that separately from a missing
        // block or a partial write, both of which require rollback.
        let display = app
            .path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| app.path.display().to_string());
        if let Some(exception) = app_loopback_exception(weight, defaults) {
            conds.push(exception);
        }
        let verb = if blocking { "Block" } else { "Allow" };
        let name = format!("{verb} {display}");
        let persistent = counts.filter_lifetime(app, action, persistent);
        for (idx, layer) in layers.iter().enumerate() {
            let result = filter::add(
                engine,
                &name,
                if blocking { "AskWall: per-app block" } else { "AskWall: per-app permit" },
                layer,
                target.sublayer,
                Some(target.provider),
                &conds,
                action,
                persistent,
                weight,
            );
            match result {
                Ok(f) => {
                    ids.push(f.runtime_id());
                    counts.added += 1;
                }
                Err(e @ WfpError::AppIdFromFileName(_))
                    if idx == 0 && defaults.is_some() && !blocking => {
                    // Only a path-resolution error before any layer was
                    // staged is local to this app. Engine errors are fatal.
                    let resolved = app.resolved_path();
                    counts.failed(format!("{}: {e}", resolved.display()));
                    break;
                }
                Err(e) => {
                    // A strict update propagates even the first failure.
                    // Dropping the caller's transaction rolls back every
                    // previously added layer instead of leaving a partial permit.
                    return Err(e.into());
                }
            }
        }
    }
    Ok(counts)
}

#[derive(Default)]
struct PerAppCounts {
    added: u32,
    skipped: u32,
    first_failure: Option<String>,
    first_deadline: Option<i64>,
}

impl PerAppCounts {
    /// Timed permissions are static WFP objects: they end on BFE restart
    /// even with a persistent provider. Expired blocks keep the policy's
    /// normal lifetime. Recheck the earliest grant just before commit.
    fn filter_lifetime(
        &mut self,
        app: &crate::profile::App,
        action: FilterAction,
        persistent: bool,
    ) -> bool {
        if app.timer > 0 && matches!(action, FilterAction::Permit) {
            self.first_deadline = Some(self.first_deadline.map_or(app.timer, |t| t.min(app.timer)));
            return false;
        }
        persistent
    }

    fn check_deadline(&self, now: i64) -> Result<(), InstallError> {
        if self.first_deadline.is_some_and(|t| t <= now) {
            return Err(InstallError::TimerExpired);
        }
        Ok(())
    }

    fn failed(&mut self, detail: String) {
        eprintln!("AskWall: {detail}");
        self.skipped += 1;
        self.first_failure.get_or_insert(detail);
    }
}

/// Install the catch-all at the lowest weight for all four ALE
/// layers. Its **action** per direction is chosen by the caller:
/// Block when the direction's "Block ... for all" toggle is on
/// (default), Permit when off. Anything not decided by a higher-weight
/// per-app / system / blocklist filter falls through here.
///
/// This mirrors upstream simplewall (`wfp.c:2390-2493`), where
/// `BlockOutboundConnections` (outbound) and `UseStealthMode ||
/// BlockInboundConnections` (inbound) select the ACTION of the single
/// `FW_WEIGHT_LOWEST` catch-all — rather than installing a separate
/// block-all *above* the per-app permits. A HIGHEST block-all (which
/// amwall previously installed for these toggles) outranks per-app
/// permits and blocks whitelisted apps; folding the decision into the
/// catch-all action is what lets a per-app Permit still connect while
/// the default is deny.
/// One planned filter in the default-deny set, captured as data
/// BEFORE it is committed to the kernel. Making the plan explicit
/// lets the ordering / weight / action invariants that WFP's
/// same-weight arbitration depends on be asserted in a fast unit test
/// with no live Base Filtering Engine — the class of regression that
/// shipped in v1.1.17/1.1.18 (block catch-all emitted before the
/// TCP-templates callout, so the callout won the FW_WEIGHT_LOWEST tie
/// and outbound was silently permitted) is now caught by the
/// `default_deny_plan` unit tests, not only by an elevated smoke run.
#[derive(Clone, Copy)]
struct DefaultDenyStep {
    name: &'static str,
    description: &'static str,
    layer: GUID,
    action: FilterAction,
    weight: u8,
}

/// The ALE authorization layer for a concrete (direction, family) pair,
/// via the shared [`layer_guid`] mapping. The default-deny plan only
/// ever passes concrete Outbound/Inbound × Ipv4/Ipv6 pairs, which
/// `layer_guid` always resolves, so `None` is unreachable here.
fn default_deny_layer(direction: Direction, family: AddressFamily) -> GUID {
    *layer_guid(direction, family)
        .expect("default-deny uses only concrete direction/family pairs")
}

/// Build the ordered default-deny filter plan. Pure — no engine, no
/// kernel — so it is unit-testable. The Vec order IS the exact commit
/// order, and because every entry sits at FW_WEIGHT_LOWEST in the one
/// amwall sublayer, that order is precisely what breaks the
/// same-weight arbitration tie.
///
/// ORDER IS LOAD-BEARING. The TCP-templates terminating callouts go
/// FIRST (upstream #689 workaround). When outbound is blocked, a plain
/// block filter at the CONNECT layer can still let a TCP connection
/// slip through via connection-template reuse; upstream adds a
/// built-in terminating callout at both CONNECT layers to swallow
/// those too (wfp.c:2393-2425, Win8+). The callout and the fallback
/// block are both match-all at FW_WEIGHT_LOWEST in the same sublayer,
/// so their relative install order breaks the same-weight tie.
/// Upstream installs the callout BEFORE the block (wfp.c:2398 then
/// 2429) so the block wins the tie for ordinary connections while the
/// callout only catches template reuse. amwall used to install the
/// block first, which let the callout win and PERMIT ordinary outbound
/// connections — the default-deny silently never enforced. The callout
/// GUIDs are OS built-ins present on every amwall-supported Windows
/// (10+), so no version gate is needed here.
fn default_deny_plan(block_outbound: bool, block_inbound: bool) -> Vec<DefaultDenyStep> {
    let mut plan: Vec<DefaultDenyStep> = Vec::new();

    // 1. TCP-templates terminating callouts FIRST.
    if block_outbound {
        for (family, callout) in [
            (
                AddressFamily::Ipv4,
                FWPM_CALLOUT_TCP_TEMPLATES_CONNECT_LAYER_V4,
            ),
            (
                AddressFamily::Ipv6,
                FWPM_CALLOUT_TCP_TEMPLATES_CONNECT_LAYER_V6,
            ),
        ] {
            plan.push(DefaultDenyStep {
                name: "AskWall block-connection-tcp-templates",
                description: "AskWall: TCP-templates terminating callout (outbound block, #689)",
                layer: default_deny_layer(Direction::Outbound, family),
                action: FilterAction::CalloutTerminating {
                    callout_key: callout,
                },
                weight: filter::weight::LOWEST,
            });
        }
    }

    // 2. Fallback catch-all at every ALE layer, added LAST (after the callout
    // above) so it wins the FW_WEIGHT_LOWEST same-weight arbitration for
    // ordinary connections — mirrors upstream wfp.c:2428-2450. Its action is
    // Block or Permit per the Block-outbound / Block-inbound toggles.
    for (direction, family, block) in [
        (Direction::Outbound, AddressFamily::Ipv4, block_outbound),
        (Direction::Outbound, AddressFamily::Ipv6, block_outbound),
        (Direction::Inbound, AddressFamily::Ipv4, block_inbound),
        (Direction::Inbound, AddressFamily::Ipv6, block_inbound),
    ] {
        plan.push(DefaultDenyStep {
            name: "AskWall default-catch-all",
            description: "AskWall: catch-all at lowest weight (action per Block toggles)",
            layer: default_deny_layer(direction, family),
            action: if block {
                FilterAction::Block
            } else {
                FilterAction::Permit
            },
            weight: filter::weight::LOWEST, // FW_WEIGHT_LOWEST: every higher band wins
        });
    }

    plan
}

fn install_default_deny(
    engine: &WfpEngine,
    persistent: bool,
    block_outbound: bool,
    block_inbound: bool,
    ids: &mut Vec<u64>,
) -> Result<u32, InstallError> {
    let mut count = 0u32;
    // Commit the plan in order — the Vec order is load-bearing for
    // WFP's same-weight arbitration (see `default_deny_plan`).
    for step in default_deny_plan(block_outbound, block_inbound) {
        let f = filter::add(
            engine,
            step.name,
            step.description,
            &step.layer,
            &SUBLAYER_KEY,
            Some(&PROVIDER_KEY),
            &[], // match-all; the callout / catch-all needs no conditions
            step.action,
            persistent,
            step.weight,
        )?;
        ids.push(f.runtime_id());
        count += 1;
    }
    Ok(count)
}

/// Install the dedicated boot-time filter set (FWPM_FILTER_FLAG_BOOTTIME),
/// enforced during EARLY BOOT — before the Base Filtering Engine service
/// starts and re-applies the persistent runtime filters. Three parts,
/// mirroring upstream simplewall wfp.c:2143-2388:
///   A. loopback / appcontainer-loopback PERMITs at HIGHEST_IMPORTANT on
///      the IPFORWARD, RECV_ACCEPT, and in/out ICMP-error layers.
///   B. match-all BLOCK catch-alls at LOWEST on the RECV_ACCEPT + ICMP-
///      error layers — the DENY that actually closes the fail-open window
///      (WFP is default-permit; the permits alone can't close it).
///   C. IPFORWARD BLOCKs at FW_WEIGHT_APP for non-pass-thru routed traffic.
/// Only meaningful for permanent (persistent) installs, never `-temp`.
///
/// NOTE: the early-boot ENFORCEMENT can only be observed by rebooting;
/// this installs the filters upstream uses, but the boot-window behavior
/// isn't exercised by the gate triad or a live `netsh` snapshot.
fn install_boottime_permits(engine: &WfpEngine, ids: &mut Vec<u64>) -> Result<u32, InstallError> {
    let loop_flags = FilterCondition::FlagsAnySet(
        FWP_CONDITION_FLAG_IS_LOOPBACK | FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK,
    );
    let layers = [
        FWPM_LAYER_IPFORWARD_V4,
        FWPM_LAYER_IPFORWARD_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
        FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
    ];
    let mut count = 0u32;
    for layer in &layers {
        let f = filter::add_boottime(
            engine,
            "AskWall boot-time loopback",
            "AskWall: boot-time loopback permit (early-boot enforcement)",
            layer,
            &SUBLAYER_KEY,
            Some(&PROVIDER_KEY),
            std::slice::from_ref(&loop_flags),
            FilterAction::Permit,
            filter::weight::HIGHEST_IMPORTANT,
        )?;
        ids.push(f.runtime_id());
        count += 1;
    }

    // Part B: match-all BLOCK catch-alls at FW_WEIGHT_LOWEST on the
    // inbound / ICMP-error layers (upstream wfp.c:2271-2353). WFP is
    // fundamentally default-PERMIT, so the loopback permits above cannot
    // by themselves close the early-boot fail-open window — the DENY
    // does. Without these, every non-loopback inbound / ICMP-error packet
    // is permitted between the network stack coming up and BFE loading
    // the runtime default-deny. No conditions, BOOTTIME flag.
    let block_layers = [
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
        FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
    ];
    for layer in &block_layers {
        let f = filter::add_boottime(
            engine,
            "AskWall boot-time block",
            "AskWall: boot-time default-deny catch-all",
            layer,
            &SUBLAYER_KEY,
            Some(&PROVIDER_KEY),
            &[],
            FilterAction::Block,
            filter::weight::LOWEST,
        )?;
        ids.push(f.runtime_id());
        count += 1;
    }

    // Part C: block forwarded (routed) traffic that is NOT pass-thru at
    // the IPFORWARD layers, at FW_WEIGHT_APP (upstream wfp.c:2361-2387).
    let not_passthru = FilterCondition::FlagsNoneSet(
        FWP_CONDITION_FLAG_IS_OUTBOUND_PASS_THRU | FWP_CONDITION_FLAG_IS_INBOUND_PASS_THRU,
    );
    for layer in &[FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6] {
        let f = filter::add_boottime(
            engine,
            "AskWall boot-time forward-block",
            "AskWall: boot-time IP-forward block (non-pass-thru)",
            layer,
            &SUBLAYER_KEY,
            Some(&PROVIDER_KEY),
            std::slice::from_ref(&not_passthru),
            FilterAction::Block,
            filter::weight::APP,
        )?;
        ids.push(f.runtime_id());
        count += 1;
    }
    Ok(count)
}

fn filter_action_from_rule(rule: &Rule) -> FilterAction {
    match rule.action {
        Action::Permit => FilterAction::Permit,
        Action::Block => FilterAction::Block,
    }
}

/// Remove every filter, sublayer, and the provider itself
/// associated with `PROVIDER_KEY`. Idempotent — running twice
/// reports `provider_deleted = false` on the second call.
///
/// Requires admin.
pub fn uninstall(engine: &WfpEngine) -> Result<CleanupReport, WfpError> {
    engine.cleanup_provider(&PROVIDER_KEY)
}

/// Local input problems can be reported separately from engine failures.
fn is_single_rule_error(err: &InstallError) -> bool {
    matches!(
        err,
        InstallError::RuleParse { .. }
            | InstallError::RuleScope { .. }
            | InstallError::Wfp(WfpError::AppIdFromFileName(_))
    )
}

enum RuleInstall {
    Added(u32),
    Failed(String),
}

/// Missing blocks and partly staged rules always abort the transaction.
/// Only an unavailable permit with no staged filters can be omitted on a
/// first install. A replacement still rejects the entire incomplete set.
fn install_one_rule_nonfatal(
    engine: &WfpEngine,
    persistent: bool,
    rule: &Rule,
    action: FilterAction,
    band: u8,
    ids: &mut Vec<u64>,
) -> Result<RuleInstall, InstallError> {
    let start = ids.len();
    let result = install_one_rule(engine, persistent, rule, action, band, ids);
    rule_outcome(&rule.name, action, ids.len() != start, result)
}

fn rule_outcome(
    name: &str,
    action: FilterAction,
    staged: bool,
    result: Result<u32, InstallError>,
) -> Result<RuleInstall, InstallError> {
    let result = match result {
        Ok(0) => Err(InstallError::RuleScope {
            rule_name: name.to_owned(),
            reason: "no valid filter conditions or layer".into(),
        }),
        other => other,
    };
    match result {
        Ok(n) => Ok(RuleInstall::Added(n)),
        Err(e) if !staged && matches!(action, FilterAction::Permit) && is_single_rule_error(&e) => {
            Ok(RuleInstall::Failed(format!("{name}: {e}")))
        }
        Err(e) => Err(e),
    }
}

fn install_one_rule(
    engine: &WfpEngine,
    persistent: bool,
    rule: &Rule,
    action: FilterAction,
    band: u8,
    ids: &mut Vec<u64>,
) -> Result<u32, InstallError> {
    let remotes = parse_rule_string(&rule.name, rule.remote.as_deref())?;
    let locals = parse_rule_string(&rule.name, rule.local.as_deref())?;
    // Build one app-condition per `apps=` token. Each token — an
    // executable path or a Windows service name — becomes its own
    // condition (and its own filter in the cross product below),
    // matching upstream's per-app filter semantics. `None` means the
    // rule carries no app constraint. Service tokens are keyed on the
    // service-SID descriptor exactly as per-app `AppKind::Service`
    // entries are. Resolve the entire scope before staging any filter.
    if rule.apps.as_deref().is_some_and(|s| {
        !s.is_empty() && s.split('|').any(|t| t.trim().is_empty())
    }) {
        return Err(InstallError::RuleScope {
            rule_name: rule.name.clone(),
            reason: "empty application identity".into(),
        });
    }
    let apps: Vec<Option<FilterCondition>> = match parse_apps(rule.apps.as_deref()) {
        AppSet::None => vec![None],
        AppSet::Apps(tokens) => {
            let mut resolved: Vec<Option<FilterCondition>> = Vec::new();
            for tok in tokens {
                match tok {
                    AppToken::Path(p) => {
                        resolved.push(Some(FilterCondition::AppPath(p)));
                    }
                    AppToken::Package(sid) => {
                        let bytes = parse_sid_string(&sid).ok_or_else(|| InstallError::RuleScope {
                            rule_name: rule.name.clone(),
                            reason: format!("invalid package SID `{sid}`"),
                        })?;
                        resolved.push(Some(FilterCondition::PackageSid(bytes)));
                    }
                    AppToken::Service(name) => match service_security_descriptor(&name) {
                        Some(sd) => {
                            resolved.push(Some(FilterCondition::ServiceSecurityDescriptor(sd)))
                        }
                        None => return Err(InstallError::RuleScope {
                            rule_name: rule.name.clone(),
                            reason: format!("could not resolve service SID for `{name}`"),
                        }),
                    },
                }
            }
            resolved
        }
    };

    // Pre-flight every app path so a rule referencing an uninstalled
    // binary fails BEFORE any of its filters are buffered into the
    // transaction - keeping each rule all-or-nothing. A partially
    // installed BLOCK rule (some conditions dropped) could fail open,
    // so atomicity matters here. Mirrors how install_per_app_filters
    // validates the SID / service descriptor up front. Finding B.
    for app in apps.iter().flatten() {
        if let FilterCondition::AppPath(p) = app {
            crate::wfp::condition::app_id_resolves(p)?;
        }
    }

    let mut count = 0u32;
    // Pair remote and local clauses POSITIONALLY (a zip), holding the
    // last element of the shorter list -- upstream advances both lists
    // in lockstep in a single loop (wfp.c:1479, 1562-1569), NOT as a
    // cross product. A cross product invents clause pairs the user never
    // wrote (e.g. the bundled DHCP rule `rule="67-68;546-547"
    // rule_local="67-68;546-547"` would yield 4 filters, including the
    // never-intended 67-68/546-547 and 546-547/67-68 pairs, vs 2).
    // Both lists are guaranteed non-empty by parse_rule_string.
    let pair_count = remotes.len().max(locals.len());
    for i in 0..pair_count {
        let remote = &remotes[i.min(remotes.len() - 1)];
        let local = &locals[i.min(locals.len() - 1)];
        let layer_pairs = pick_layer_pairs(
            rule.direction,
            rule.address_family,
            remote.as_ref(),
            local.as_ref(),
        );
        for &(direction, family) in &layer_pairs {
            let Some(layer) = layer_guid(direction, family) else {
                continue; // unsupported layer combination
            };

            for app in &apps {
                let mut conds: Vec<FilterCondition> = Vec::new();
                if let Some(p) = rule.protocol {
                    conds.push(FilterCondition::Protocol(IpProto::Other(p)));
                }
                if let Some(r) = remote {
                    conds.extend(rules::compile(rules::Side::Remote, std::slice::from_ref(r)));
                }
                if let Some(l) = local {
                    conds.extend(rules::compile(rules::Side::Local, std::slice::from_ref(l)));
                }
                if let Some(app_cond) = app {
                    conds.push(app_cond.clone());
                }
                // A rule that compiles to zero conditions is match-all.
                // Upstream installs it (wfp.c has no count==0 guard), so a
                // migrated "block everything" USER_BLOCK rule must land as
                // a real filter -- skipping it fails OPEN. We still skip a
                // match-all PERMIT: that would permit all traffic at the
                // rule's band (fail open the other way), the one genuinely
                // dangerous case the sweep flagged.
                if conds.is_empty() && !matches!(action, FilterAction::Block) {
                    continue;
                }

                let f = filter::add(
                    engine,
                    &rule.name,
                    rule.comment.as_deref().unwrap_or(""),
                    layer,
                    &SUBLAYER_KEY,
                    Some(&PROVIDER_KEY),
                    &conds,
                    action,
                    persistent,
                    band, // per-rule category band (see caller)
                )?;
                ids.push(f.runtime_id());
                count += 1;
            }
        }
    }
    Ok(count)
}

/// A single `apps="..."` token, classified by how it becomes a WFP
/// condition.
#[derive(Debug, PartialEq)]
enum AppToken {
    /// Executable path → `AppPath` (app-id) condition.
    Path(PathBuf),
    Package(String),
    /// Windows service short name (e.g. `Dnscache`) → resolved to a
    /// service-SID security descriptor and matched via
    /// `ServiceSecurityDescriptor` (`FWPM_CONDITION_ALE_USER_ID`) — the
    /// same keying per-app `AppKind::Service` entries use in
    /// `install_per_app_filters`. Mirrors upstream simplewall
    /// `wfp.c:1029-1048`.
    Service(String),
}

/// Outcome of parsing a rule's `apps="..."` attribute.
enum AppSet {
    /// Attribute absent or empty/whitespace — no app constraint.
    None,
    /// One or more app tokens (executable paths and/or service names).
    /// Each becomes its own condition — and its own filter in the
    /// cross-product — matching upstream's per-app filter semantics.
    Apps(Vec<AppToken>),
}

/// Parse a `rule.apps` attribute. Tokens are `|`-separated. A token
/// starting with `S-1-15-2-` identifies an app package. Path tokens
/// contain `\`, `/`, or `:`. Other tokens must resolve to Windows service
/// identities. An unresolved identity invalidates the rule's entire scope.
///
/// Path tokens go through `expand_env` first to handle entries like
/// `%systemroot%\system32\lsass.exe` from `profile_internal.xml`.
fn parse_apps(s: Option<&str>) -> AppSet {
    let Some(s) = s else { return AppSet::None };

    let mut tokens: Vec<AppToken> = Vec::new();
    for tok in s.split('|') {
        let tok = tok.trim();
        if tok.is_empty() {
            continue;
        }
        if tok.starts_with("S-1-15-2-") {
            tokens.push(AppToken::Package(tok.to_owned()));
        } else if looks_like_path(tok) {
            tokens.push(AppToken::Path(PathBuf::from(crate::paths::expand_env(tok))));
        } else {
            tokens.push(AppToken::Service(tok.to_string()));
        }
    }

    if tokens.is_empty() {
        AppSet::None
    } else {
        AppSet::Apps(tokens)
    }
}

/// Heuristic: a token is a path iff it contains a path-separator
/// character (`\`, `/`) or a drive-letter colon (`:`). Anything
/// else is assumed to be a service name.
///
/// Edge cases:
///   - `firefox.exe` (no separator) → treated as a service name; the
///     install-time SID lookup may fail. Real
///     bare-exe-name app profiles still need a full path. Genuine
///     service names (`Dnscache`, `Dhcp`) now resolve to a service-SID
///     descriptor rather than being dropped.
///   - `\\server\share\app.exe` (UNC) → path (contains `\`).
fn looks_like_path(s: &str) -> bool {
    s.contains('\\') || s.contains('/') || s.contains(':')
}

/// Decide which `(direction, address-family)` layer pairs a rule's
/// clause-pair should install at. Returns the empty vec when the
/// remote and local clauses disagree on address family — no kernel
/// layer can match such a filter, so we skip cleanly rather than
/// erroring.
///
/// Direction fan-out:
///   `Outbound`           → only `Outbound`
///   `Inbound`            → only `Inbound`
///   `Any`                → both `Outbound` and `Inbound`
///   `Other(_)` (unknown) → fall back to `Outbound`
///
/// Family fan-out:
///   - If any clause has a v4 address → only `Ipv4`
///   - If any clause has a v6 address → only `Ipv6`
///   - If neither side has an address (port-only or empty) →
///     use `rule.address_family` as a hint, else fall through to
///     installing at BOTH `Ipv4` and `Ipv6` so a "block remote
///     port 80" rule covers both v4 and v6 traffic.
///   - If remote and local disagree on family → return empty (skip).
fn pick_layer_pairs(
    rule_direction: Direction,
    rule_address_family: Option<AddressFamily>,
    remote: Option<&RuleClause>,
    local: Option<&RuleClause>,
) -> Vec<(Direction, AddressFamily)> {
    let directions: &[Direction] = match rule_direction {
        Direction::Outbound | Direction::Other(_) => &[Direction::Outbound],
        Direction::Inbound => &[Direction::Inbound],
        Direction::Any => &[Direction::Outbound, Direction::Inbound],
    };

    let from_remote = remote.and_then(clause_address_family);
    let from_local = local.and_then(clause_address_family);
    let families: Vec<AddressFamily> = match (from_remote, from_local) {
        (Some(a), Some(b)) if a != b => return Vec::new(), // mismatch
        (Some(a), _) | (_, Some(a)) => vec![a],
        (None, None) => match rule_address_family {
            Some(AddressFamily::Ipv4) => vec![AddressFamily::Ipv4],
            Some(AddressFamily::Ipv6) => vec![AddressFamily::Ipv6],
            // Unset or `Other(_)` → install at both v4 and v6.
            _ => vec![AddressFamily::Ipv4, AddressFamily::Ipv6],
        },
    };

    let mut pairs = Vec::with_capacity(directions.len() * families.len());
    for &d in directions {
        for &f in &families {
            pairs.push((d, f));
        }
    }
    pairs
}

/// Map a `(direction, family)` pair to the corresponding ALE layer
/// GUID. `None` for combinations we don't model (currently only
/// `AddressFamily::Other`).
fn layer_guid(direction: Direction, family: AddressFamily) -> Option<&'static GUID> {
    match (direction, family) {
        (Direction::Outbound, AddressFamily::Ipv4) => Some(&FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        (Direction::Outbound, AddressFamily::Ipv6) => Some(&FWPM_LAYER_ALE_AUTH_CONNECT_V6),
        (Direction::Inbound, AddressFamily::Ipv4) => Some(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
        (Direction::Inbound, AddressFamily::Ipv6) => Some(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
        // pick_layer_pairs already collapses `Any` to {Outbound,
        // Inbound} and `Other(_)` to `Outbound`; family `Other(_)`
        // just falls through to None and the caller skips the layer.
        _ => None,
    }
}

/// Address family from a clause's address spec, or `None` if the
/// clause has no address (port-only).
fn clause_address_family(c: &RuleClause) -> Option<AddressFamily> {
    match c.addr.as_ref()? {
        AddrSpec::Ipv4(_) | AddrSpec::Ipv4Range(..) | AddrSpec::Ipv4Cidr(..) => {
            Some(AddressFamily::Ipv4)
        }
        AddrSpec::Ipv6(_) | AddrSpec::Ipv6Cidr(..) | AddrSpec::Ipv6Range(..) => {
            Some(AddressFamily::Ipv6)
        }
    }
}

/// Parse a `rule` / `rule_local` string into a list of clauses,
/// each wrapped in `Some` so the cross-product loop can iterate
/// uniformly. An absent attribute yields a single `None` so the
/// other side still produces filters.
fn parse_rule_string(
    rule_name: &str,
    s: Option<&str>,
) -> Result<Vec<Option<rules::RuleClause>>, InstallError> {
    match s {
        None => Ok(vec![None]),
        Some(s) => {
            let clauses = rules::parse_str(s).map_err(|source| InstallError::RuleParse {
                rule_name: rule_name.to_string(),
                source,
            })?;
            // An empty/whitespace attribute yields no clauses; treat it
            // as "no constraint" (one None) so callers always get a
            // non-empty list to pair against.
            if clauses.is_empty() {
                Ok(vec![None])
            } else {
                Ok(clauses.into_iter().map(Some).collect())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use crate::rules::{AddrSpec, PortSpec};

    #[test]
    fn incomplete_replacement_never_commits_or_publishes_candidate_ids() {
        let mut report = InstallReport::default();
        report.record_failure("unresolved permit".into());
        report.filter_ids.per_app.push(12);
        let result = report.finish(true, || panic!("incomplete update committed"));
        assert!(matches!(
            result,
            Err(InstallError::Incomplete { failed: 1, applied: None, .. })
        ));
    }

    #[test]
    fn first_install_can_retain_blocks_without_reporting_success() {
        let mut staged = InstallReport::default();
        staged.record_failure("missing path".into());
        staged.filter_ids.default_deny.push(25);
        let mut committed = false;
        let result = staged.finish(false, || {
            committed = true;
            Ok(())
        });
        assert!(committed);
        let Err(InstallError::Incomplete { applied: Some(report), failed, detail }) = result else {
            panic!("partial install must remain visible as a failure");
        };
        assert_eq!(failed, 1);
        assert_eq!(detail, "missing path");
        assert_eq!(report.filter_ids.all().collect::<Vec<_>>(), vec![25]);
    }

    #[test]
    fn commit_failure_does_not_publish_even_a_complete_report() {
        let result = InstallReport::default().finish(true, || Err(WfpError::TransactionCommit(5)));
        assert!(matches!(result, Err(InstallError::Wfp(WfpError::TransactionCommit(5)))));
        let mut success = InstallReport::default();
        success.filter_ids.system_rules.push(7);
        success.filter_ids.stealth.push(8);
        let report = success.finish(true, || Ok(())).unwrap();
        assert_eq!(report.filter_ids.all().collect::<Vec<_>>(), vec![7, 8]);
    }

    #[test]
    fn missing_blocks_engine_failures_and_partly_staged_rules_are_fatal() {
        let unavailable = || Err(InstallError::Wfp(WfpError::AppIdFromFileName(2)));
        assert!(matches!(
            rule_outcome("allow", FilterAction::Permit, false, unavailable()),
            Ok(RuleInstall::Failed(_))
        ));
        assert!(rule_outcome("block", FilterAction::Block, false, unavailable()).is_err());
        assert!(rule_outcome("block", FilterAction::Block, false, Ok(0)).is_err());
        assert!(rule_outcome("allow", FilterAction::Permit, true, unavailable()).is_err());
        assert!(rule_outcome(
            "allow", FilterAction::Permit, false, Err(InstallError::Wfp(WfpError::FilterAdd(5)))
        ).is_err());
    }

    #[test]
    fn explicit_refusal_blocks_both_directions_and_only_exempts_enabled_loopback() {
        let mut app = test_app();
        let mut defaults = GlobalRulesConfig::default();
        for path in [r"C:\Apps\gameviewerserver.exe", "S-1-15-2-42"] {
            app.path = PathBuf::from(path);
            app.is_enabled = false;
            app.explicit_block = false;
            assert!(app_filter_plan(&app, 100, &APP_PERMIT_LAYERS, Some(&defaults)).is_none());
            app.explicit_block = true;
            assert!(app_filter_plan(&app, 100, &APP_PERMIT_LAYERS, None).is_none());
            for (outbound, inbound, stealth) in [
                (true, true, true), (false, true, false),
                (true, false, false), (false, false, false),
            ] {
                defaults.block_outbound = outbound;
                defaults.block_inbound = inbound;
                defaults.use_stealth_mode = stealth;
                let (action, layers, weight) =
                    app_filter_plan(&app, 100, &APP_PERMIT_LAYERS, Some(&defaults)).unwrap();
                assert!(matches!(action, FilterAction::Block));
                assert_eq!(weight, filter::weight::APP_BLOCK);
                assert_eq!(layers, &APP_PERMIT_LAYERS[..]);
                defaults.allow_loopback = true;
                assert!(matches!(
                    app_loopback_exception(weight, Some(&defaults)),
                    Some(FilterCondition::FlagsNoneSet(mask))
                        if mask == (FWP_CONDITION_FLAG_IS_LOOPBACK | FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK)
                ));
                defaults.allow_loopback = false;
                assert!(app_loopback_exception(weight, Some(&defaults)).is_none());
            }
            crate::decisions::choose(&mut app, true);
            assert!(matches!(
                app_filter_plan(&app, 100, &APP_PERMIT_LAYERS, Some(&defaults)),
                Some((FilterAction::Permit, _, filter::weight::APP))
            ));
        }
    }

    #[test]
    fn only_verified_windows_host_paths_keep_service_exceptions() {
        use std::path::Path;
        let root = || Some(PathBuf::from(r"Z:\OS"));
        for path in [
            r"Z:\OS\System32\svchost.exe", r"Z:\OS\SysWOW64\dllhost.exe",
            r"Z:\OS\System32\lsass.exe", r"Z:\OS\System32\wbem\wmiprvse.exe",
            r"Z:\OS\System32\ntoskrnl.exe",
        ] {
            assert!(is_system_host(Path::new(path), root), "{path}");
        }
        for path in [
            r"Z:\Users\svchost.exe", r"Z:\OS\System32\client.exe", r"D:\Apps\svchost.exe",
            r"X:\OS\System32\svchost.exe", r"Z:\OS\System32\Temp\lsass.exe",
            r"Z:\OS\System32\wbem\svchost.exe",
        ] {
            assert!(!is_system_host(Path::new(path), root), "{path}");
        }
    }

    #[test]
    fn service_refusal_only_adds_blocks_in_default_allow_directions() {
        let mut app = test_app();
        app.path = PathBuf::from("Dnscache");
        app.is_enabled = false;
        let mut defaults = GlobalRulesConfig {
            block_outbound: false, block_inbound: false, use_stealth_mode: false,
            ..GlobalRulesConfig::default()
        };
        assert!(app_filter_plan(&app, 100, &APP_PERMIT_LAYERS, Some(&defaults)).is_none());
        app.is_silent = true;
        assert!(app_filter_plan(&app, 100, &APP_PERMIT_LAYERS, Some(&defaults)).is_none());
        app.is_silent = false;
        app.explicit_block = true;
        assert!(app_filter_plan(&app, 100, &APP_PERMIT_LAYERS, None).is_none());
        for (outbound, inbound, stealth, expected) in [
            (false, false, false, &APP_PERMIT_LAYERS[..]),
            (false, true, false, &APP_PERMIT_LAYERS[..2]),
            (false, false, true, &APP_PERMIT_LAYERS[..2]),
            (true, false, false, &APP_PERMIT_LAYERS[2..]),
        ] {
            defaults.block_outbound = outbound;
            defaults.block_inbound = inbound;
            defaults.use_stealth_mode = stealth;
            let (action, layers, weight) =
                app_filter_plan(&app, 100, &APP_PERMIT_LAYERS, Some(&defaults)).unwrap();
            assert!(matches!(action, FilterAction::Block));
            assert_eq!(weight, filter::weight::APP);
            assert_eq!(layers, expected);
        }
        defaults.use_stealth_mode = true;
        assert!(app_filter_plan(&app, 100, &APP_PERMIT_LAYERS, Some(&defaults)).is_none());
    }

    #[test]
    fn temporary_permits_do_not_persist_or_commit_after_expiry() {
        let mut app = test_app();
        let mut counts = PerAppCounts::default();
        assert!(counts.filter_lifetime(&app, FilterAction::Permit, true));
        assert!(!counts.filter_lifetime(&app, FilterAction::Permit, false));
        app.timer = 200;
        assert!(!counts.filter_lifetime(&app, FilterAction::Permit, true));
        app.timer = 100;
        assert!(!counts.filter_lifetime(&app, FilterAction::Permit, true));
        assert!(counts.filter_lifetime(&app, FilterAction::Block, true));
        assert!(counts.check_deadline(99).is_ok());
        assert!(matches!(counts.check_deadline(100), Err(InstallError::TimerExpired)));
    }

    #[test]
    fn expired_grants_do_not_create_fresh_permits_on_either_path() {
        let mut app = test_app();
        app.timer = 100;
        let config = GlobalRulesConfig { block_outbound: false, ..GlobalRulesConfig::default() };
        for defaults in [None, Some(&config)] {
            assert!(matches!(
                app_filter_plan(&app, 99, &APP_PERMIT_LAYERS, defaults),
                Some((FilterAction::Permit, layers, filter::weight::APP)) if layers.len() == 4
            ));
            for now in [100, 101] {
                assert!(!matches!(
                    app_filter_plan(&app, now, &APP_PERMIT_LAYERS, defaults),
                    Some((FilterAction::Permit, _, _))
                ));
            }
        }
    }

    #[test]
    fn per_entry_decisions_override_groups_and_preserve_app_scope() {
        let user = crate::profile::parse_str(r#"<root type="3" version="5">
          <rules_config>
            <item name="SPY_1" is_enabled="false" />
            <item name="extra_2" is_enabled="true" />
            <item name="update_3" is_enabled="true" />
            <item name="dns" is_enabled="true" apps="Dnscache|S-1-15-2-42" />
          </rules_config>
        </root>"#).unwrap();
        let cfg = BlocklistConfig {
            spy: BlocklistAction::Block, extra: BlocklistAction::Disable,
            update: BlocklistAction::Allow,
        };
        assert_eq!(cfg.effective_action("spy_1", &user), BlocklistAction::Disable);
        assert_eq!(cfg.effective_action("spy_2", &user), BlocklistAction::Block);
        assert_eq!(cfg.effective_action("extra_2", &user), BlocklistAction::Block);
        assert_eq!(cfg.effective_action("extra_3", &user), BlocklistAction::Disable);
        assert_eq!(cfg.effective_action("update_3", &user), BlocklistAction::Allow);
        let internal = crate::profile::parse_str(r#"<root type="4" version="5">
          <rules_system><item name="DNS" apps="Original"/></rules_system>
        </root>"#).unwrap();
        let rule = &internal.system_rules[0];
        let scoped = scoped_internal_rule(rule, &user);
        assert_eq!(rule.apps.as_deref(), Some("Original"));
        assert_eq!(scoped.apps.as_deref(), Some("Original|Dnscache|S-1-15-2-42"));
        assert!(matches!(
            parse_apps(scoped.apps.as_deref()),
            AppSet::Apps(tokens) if matches!(tokens.last(), Some(AppToken::Package(_)))
        ));
    }

    #[test]
    fn single_rule_errors_are_recoverable_engine_errors_are_fatal() {
        // Only local input errors may qualify for a first-install
        // permit omission. An engine or transaction failure is fatal.
        let parse_err = crate::rules::parse_str("1.2.3.4/33").unwrap_err();
        assert!(is_single_rule_error(&InstallError::RuleParse {
            rule_name: "bad".into(),
            source: parse_err,
        }));
        assert!(is_single_rule_error(&InstallError::Wfp(
            WfpError::AppIdFromFileName(2), // ERROR_FILE_NOT_FOUND
        )));

        for fatal in [
            WfpError::FilterAdd(5),
            WfpError::ProviderAdd(5),
            WfpError::SubLayerAdd(5),
            WfpError::TransactionBegin(0x8032_0002),
            WfpError::TransactionCommit(1),
        ] {
            assert!(
                !is_single_rule_error(&InstallError::Wfp(fatal)),
                "engine/transaction errors must stay fatal, not be skipped",
            );
        }
        assert!(!is_single_rule_error(&InstallError::AppPermitIncomplete {
            app_path: PathBuf::from("disabled.exe"),
            filters_added: 0,
        }));
    }

    fn test_app() -> crate::profile::App {
        crate::profile::App {
            path: std::env::current_exe().expect("test executable path"),
            is_enabled: true,
            is_silent: false,
            prompt_shown: false,
            explicit_block: false,
            is_undeletable: false,
            timestamp: 0,
            timer: 0,
            hash: None,
            comment: None,
        }
    }

    fn installed_amwall_ids(engine: &WfpEngine) -> Vec<u64> {
        let mut ids = engine
            .enumerate_filter_ids_for_provider(&PROVIDER_KEY)
            .expect("read installed Amwall filter IDs");
        ids.sort_unstable();
        ids
    }

    /// Only this fixture's freshly generated provider is ever cleaned up.
    struct IsolatedAppPermit<'a> {
        engine: &'a WfpEngine,
        provider: GUID,
        sublayer: GUID,
    }

    impl<'a> IsolatedAppPermit<'a> {
        fn new(engine: &'a WfpEngine) -> Self {
            let provider = provider::add(engine, "amwall isolated permit test", "test", false)
                .expect("isolated provider add; requires Administrator")
                .key();
            // Establish the cleanup guard before the next fallible operation.
            let mut fixture = Self {
                engine,
                provider,
                sublayer: GUID::zeroed(),
            };
            fixture.sublayer = sublayer::add(
                engine,
                "amwall isolated permit test",
                "test",
                SUBLAYER_WEIGHT,
                Some(&provider),
                false,
            )
            .expect("isolated sublayer add")
            .key();
            fixture
        }

        fn target(&self) -> AppPermitTarget<'_> {
            AppPermitTarget {
                provider: &self.provider,
                sublayer: &self.sublayer,
                layers: &APP_PERMIT_LAYERS,
            }
        }

        fn ids(&self) -> Vec<u64> {
            let mut ids = self
                .engine
                .enumerate_filter_ids_for_provider(&self.provider)
                .expect("enumerate isolated provider");
            ids.sort_unstable();
            ids
        }
    }

    impl Drop for IsolatedAppPermit<'_> {
        fn drop(&mut self) {
            if let Err(error) = self.engine.cleanup_provider(&self.provider) {
                eprintln!("isolated app-permit fixture cleanup failed: {error}");
            }
        }
    }

    #[test]
    #[ignore = "requires elevated shell; uses only a fresh isolated WFP provider"]
    fn incremental_app_permit_is_atomic_and_preserves_existing_filters() {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FWP_ACTION_PERMIT, FWP_BYTE_BLOB_TYPE, FWP_UINT8, FWPM_CONDITION_ALE_APP_ID,
            FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FwpmFilterGetById0, FwpmFreeMemory0,
            FwpmGetAppIdFromFileName0,
        };

        struct NativeAllocation<T>(*mut T);
        impl<T> Drop for NativeAllocation<T> {
            fn drop(&mut self) {
                unsafe {
                    FwpmFreeMemory0(&mut self.0 as *mut _ as *mut *mut std::ffi::c_void);
                }
            }
        }

        let engine = WfpEngine::open().expect("engine open");
        let installed_before = installed_amwall_ids(&engine);
        let fixture = IsolatedAppPermit::new(&engine);
        let app = test_app();
        // An unrelated block remains present through every successful/failed update.
        let sentinel = filter::add(
            &engine,
            "isolated sentinel",
            "test",
            &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            &fixture.sublayer,
            Some(&fixture.provider),
            &[
                FilterCondition::AppPath(app.path.clone()),
                FilterCondition::RemotePort(0),
            ],
            FilterAction::Block,
            false,
            filter::weight::LOWEST,
        )
        .expect("sentinel add");
        let before = vec![sentinel.runtime_id()];

        let bad_layers = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, GUID::zeroed()];
        let failed = install_app_permit_at(
            &engine,
            &app,
            false,
            AppPermitTarget {
                layers: &bad_layers,
                ..fixture.target()
            },
        );
        assert!(matches!(
            failed,
            Err(InstallError::Wfp(WfpError::FilterAdd(_)))
        ));
        assert_eq!(
            fixture.ids(),
            before,
            "failed second layer must roll back the first"
        );

        let incomplete = install_app_permit_at(
            &engine,
            &app,
            false,
            AppPermitTarget {
                layers: &APP_PERMIT_LAYERS[..1],
                ..fixture.target()
            },
        );
        assert!(matches!(
            incomplete,
            Err(InstallError::AppPermitIncomplete {
                filters_added: 1,
                ..
            })
        ));
        assert_eq!(
            fixture.ids(),
            before,
            "incomplete successful adds must roll back"
        );

        let mut disabled = app.clone();
        disabled.is_enabled = false;
        assert!(matches!(
            install_app_permit_at(&engine, &disabled, false, fixture.target()),
            Err(InstallError::AppPermitIncomplete {
                filters_added: 0,
                ..
            })
        ));
        let mut invalid_sid = app.clone();
        invalid_sid.path = PathBuf::from("S-1-15-2-not-a-sid");
        assert!(matches!(
            install_app_permit_at(&engine, &invalid_sid, false, fixture.target()),
            Err(InstallError::AppPermitIncomplete {
                filters_added: 0,
                ..
            })
        ));
        assert_eq!(fixture.ids(), before);

        let started = std::time::Instant::now();
        let added = install_app_permit_at(&engine, &app, false, fixture.target())
            .expect("atomic four-layer permit");
        eprintln!(
            "isolated incremental permit committed in {:?}",
            started.elapsed()
        );
        assert_eq!(added.len(), 4);
        let app_path: Vec<u16> = app.path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut expected = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                FwpmGetAppIdFromFileName0(windows::core::PCWSTR(app_path.as_ptr()), &mut expected)
            },
            0
        );
        let expected = NativeAllocation(expected);
        assert!(!expected.0.is_null());
        for (&id, &layer) in added.iter().zip(&APP_PERMIT_LAYERS) {
            let mut native = std::ptr::null_mut();
            assert_eq!(
                unsafe { FwpmFilterGetById0(engine.raw(), id, &mut native) },
                0
            );
            let allocation = NativeAllocation(native);
            assert!(!allocation.0.is_null());
            let native = unsafe { &*allocation.0 };
            assert_eq!(native.layerKey, layer);
            assert_eq!(native.subLayerKey, fixture.sublayer);
            assert!(!native.providerKey.is_null());
            assert_eq!(unsafe { *native.providerKey }, fixture.provider);
            assert_eq!(native.action.r#type, FWP_ACTION_PERMIT);
            assert_eq!(native.weight.r#type, FWP_UINT8);
            assert_eq!(
                unsafe { native.weight.Anonymous.uint8 },
                filter::weight::APP
            );
            assert_eq!((native.flags & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT).0, 0);
            assert_eq!(native.numFilterConditions, 1);
            assert!(!native.filterCondition.is_null());
            let condition = unsafe { &*native.filterCondition };
            assert_eq!(condition.fieldKey, FWPM_CONDITION_ALE_APP_ID);
            assert_eq!(condition.conditionValue.r#type, FWP_BYTE_BLOB_TYPE);
            unsafe {
                let blob = &*condition.conditionValue.Anonymous.byteBlob;
                let expected_blob = &*expected.0;
                assert_eq!(
                    std::slice::from_raw_parts(blob.data, blob.size as usize),
                    std::slice::from_raw_parts(expected_blob.data, expected_blob.size as usize),
                    "kernel app identity must match the requested executable",
                );
            }
        }
        let mut after = added;
        after.extend_from_slice(&before);
        after.sort_unstable();
        assert_eq!(
            fixture.ids(),
            after,
            "adding permits must retain unrelated filters"
        );
        engine
            .cleanup_provider(&fixture.provider)
            .expect("explicit fixture cleanup");
        assert!(
            fixture.ids().is_empty(),
            "fixture must leave no filters behind"
        );
        assert_eq!(
            installed_amwall_ids(&engine), installed_before,
            "isolated verification must not change installed Amwall filters"
        );
    }

    #[test]
    #[ignore = "requires elevated shell, installed Amwall sublayer, and TCP access to 1.1.1.1:443; only isolated-provider filters are changed"]
    fn incremental_app_permit_restores_only_its_blocked_test_connection() {
        use std::net::{SocketAddr, TcpStream};
        use std::time::Duration;

        // Loopback is deliberately hard-permitted by Amwall, above APP weight.
        // Use a public TCP endpoint without sending any application data. Every
        // fixture block and baseline permit matches only this test executable,
        // this IPv4 address and this port. Ownership stays with a fresh provider;
        // sharing the installed sublayer merely exercises real rule arbitration.
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let address = SocketAddr::from((remote, 443));
        let connect = || TcpStream::connect_timeout(&address, Duration::from_secs(2));
        let engine = WfpEngine::open().expect("engine open");
        let installed_before = installed_amwall_ids(&engine);
        let fixture = IsolatedAppPermit::new(&engine);
        let target = AppPermitTarget { sublayer: &SUBLAYER_KEY, ..fixture.target() };
        let app = test_app();
        let conditions = [
            FilterCondition::AppPath(app.path.clone()),
            FilterCondition::Protocol(IpProto::Tcp),
            FilterCondition::RemoteAddrV4 {
                addr: remote,
                prefix: None,
            },
            FilterCondition::RemotePort(address.port()),
        ];
        let baseline = filter::add(
            &engine, "isolated endpoint baseline permit", "test", &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            target.sublayer, Some(&fixture.provider), &conditions,
            FilterAction::Permit, false, filter::weight::HIGHEST_IMPORTANT,
        ).expect("scoped baseline permit; installed Amwall sublayer is required");
        assert!(connect().is_ok(), "1.1.1.1:443 must be reachable with the scoped baseline permit");
        baseline.delete(&engine).expect("remove scoped baseline permit");
        let deny = filter::add(
            &engine,
            "isolated test-connection deny",
            "test",
            &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            target.sublayer,
            Some(&fixture.provider),
            &conditions,
            FilterAction::Block,
            false,
            filter::weight::LOWEST,
        )
        .expect("scoped deny");
        assert!(
            connect().is_err(),
            "scoped external deny must block before the app is permitted"
        );
        let started = std::time::Instant::now();
        install_app_permit_at(&engine, &app, false, target).expect("incremental permit");
        eprintln!("external-test incremental permit committed in {:?}", started.elapsed());
        assert!(
            connect().is_ok(),
            "new app permit must override existing lower-weight deny"
        );
        assert!(
            fixture.ids().contains(&deny.runtime_id()),
            "deny must remain installed"
        );
        filter::add(
            &engine,
            "isolated higher-priority rule",
            "test",
            &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            target.sublayer,
            Some(&fixture.provider),
            &conditions,
            FilterAction::Block,
            false,
            filter::weight::HIGHEST,
        )
        .expect("higher-priority deny");
        assert!(
            connect().is_err(),
            "app permit must not bypass a higher-priority block"
        );
        engine
            .cleanup_provider(&fixture.provider)
            .expect("explicit fixture cleanup");
        assert!(fixture.ids().is_empty());
        assert_eq!(
            installed_amwall_ids(&engine), installed_before,
            "isolated traffic verification must not change installed Amwall filters"
        );
        eprintln!("1.1.1.1:443: baseline reachable -> scoped deny blocked -> app permit reachable -> higher-priority deny blocked; fixture removed");
    }

    fn port_only_clause(port: u16) -> RuleClause {
        RuleClause {
            addr: None,
            port: Some(PortSpec::Single(port)),
        }
    }

    fn v4_clause(a: u8, b: u8, c: u8, d: u8) -> RuleClause {
        RuleClause {
            addr: Some(AddrSpec::Ipv4(Ipv4Addr::new(a, b, c, d))),
            port: None,
        }
    }

    fn v6_clause(s: &str) -> RuleClause {
        RuleClause {
            addr: Some(AddrSpec::Ipv6(s.parse().unwrap())),
            port: None,
        }
    }

    /// `parse_sid_string` round-trips a real well-known SID into
    /// a non-empty byte buffer of the expected length.
    /// `S-1-5-32-544` (BUILTIN\\Administrators) is a stable
    /// well-known SID with two subAuthority entries:
    ///
    /// - 1 byte revision
    /// - 1 byte subAuthorityCount = 2
    /// - 6 bytes IdentifierAuthority (NT_AUTHORITY = {0,0,0,0,0,5})
    /// - 2 × 4 bytes subAuthority (32, 544)
    ///
    /// 16 bytes total. The exact byte count locks in that we
    /// copied the whole structure, not just the header.
    #[test]
    fn parse_sid_string_round_trips_well_known_sid() {
        let bytes = parse_sid_string("S-1-5-32-544").expect("valid SID");
        assert_eq!(bytes.len(), 16);
        // Revision byte is always 1; subAuthorityCount byte is 2.
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes[1], 2);
    }

    /// `service_security_descriptor` returns a non-empty buffer
    /// for a well-known always-present service. `EventLog` ships
    /// with every Windows install since NT and is registered
    /// under `NT SERVICE\EventLog`. A successful round-trip means
    /// LookupAccountNameW resolved the service SID and
    /// BuildSecurityDescriptorW produced a valid self-relative
    /// SD — that's everything install_per_app_filters needs.
    #[test]
    fn service_security_descriptor_well_known_service() {
        let sd = service_security_descriptor("EventLog")
            .expect("EventLog service should resolve");
        // Self-relative SD has at least a 20-byte header
        // (SECURITY_DESCRIPTOR_RELATIVE) plus the DACL with one
        // ACE — total well over 32 bytes for any non-trivial SID.
        assert!(sd.len() >= 32, "SD too small: {}", sd.len());
        // Revision byte is always 1.
        assert_eq!(sd[0], 1);
    }

    // --- Default-deny install-plan invariants (Tier-1 release gate) ---
    //
    // These assert the ordering / action / weight properties WFP's
    // same-weight arbitration relies on, with NO live BFE — so a
    // re-regression of the v1.1.17/1.1.18 "firewall permits everything"
    // bug is caught by `cargo test` (and therefore CI) before a tag is
    // ever pushed, not only by an elevated smoke run. This is the
    // install pipeline expressed as inspectable data with invariants
    // asserted over it.

    fn is_callout(a: &FilterAction) -> bool {
        matches!(a, FilterAction::CalloutTerminating { .. })
    }
    fn is_block(a: &FilterAction) -> bool {
        matches!(a, FilterAction::Block)
    }
    fn is_permit(a: &FilterAction) -> bool {
        matches!(a, FilterAction::Permit)
    }

    /// THE regression guard. When outbound is blocked, the
    /// TCP-templates callout at each CONNECT layer MUST be committed
    /// before the block catch-all at the SAME layer and SAME weight —
    /// otherwise the callout wins the FW_WEIGHT_LOWEST tie and outbound
    /// is silently permitted (the shipped-twice v1.1.17/1.1.18 bug).
    #[test]
    fn callout_precedes_block_catchall_at_connect_layers() {
        let plan = default_deny_plan(true, true);
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            let callout_idx = plan
                .iter()
                .position(|s| s.layer == layer && is_callout(&s.action))
                .expect("TCP-templates callout missing at a CONNECT layer");
            let block_idx = plan
                .iter()
                .position(|s| s.layer == layer && is_block(&s.action))
                .expect("block catch-all missing at a CONNECT layer");
            assert!(
                callout_idx < block_idx,
                "callout must install BEFORE the block catch-all so the \
                 block wins the same-weight tie (regression would permit \
                 all outbound)",
            );
            // The tie only exists because both sit at the same weight;
            // if these ever diverge the ordering stops mattering.
            assert_eq!(plan[callout_idx].weight, plan[block_idx].weight);
            assert_eq!(plan[block_idx].weight, crate::wfp::filter::weight::LOWEST);
        }
    }

    /// Default-deny must actually DENY: with block_outbound set, both
    /// CONNECT catch-alls carry the Block action (not Permit).
    #[test]
    fn outbound_catchall_blocks_when_configured() {
        let plan = default_deny_plan(true, false);
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            let catchall = plan
                .iter()
                .find(|s| s.layer == layer && !is_callout(&s.action))
                .expect("CONNECT catch-all missing");
            assert!(
                is_block(&catchall.action),
                "outbound catch-all must Block when block_outbound is set",
            );
        }
        // Inbound left open => the RECV-ACCEPT catch-alls Permit.
        for layer in [
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            let catchall = plan
                .iter()
                .find(|s| s.layer == layer)
                .expect("RECV-ACCEPT catch-all missing");
            assert!(is_permit(&catchall.action));
        }
    }

    /// The callout only exists to backstop an outbound block; without
    /// block_outbound there is no callout, just the four catch-alls.
    #[test]
    fn no_callout_without_outbound_block() {
        let plan = default_deny_plan(false, true);
        assert!(
            !plan.iter().any(|s| is_callout(&s.action)),
            "no TCP-templates callout should be planned without an outbound block",
        );
        assert_eq!(plan.len(), 4, "four ALE catch-alls regardless of action");
    }

    /// Exact plan shape: 2 callouts + 4 catch-alls under full
    /// default-deny; 4 permit catch-alls with everything open. Every
    /// planned filter sits at the lowest weight band.
    #[test]
    fn default_deny_plan_shape() {
        assert_eq!(default_deny_plan(true, true).len(), 6);
        assert_eq!(default_deny_plan(false, false).len(), 4);
        for step in default_deny_plan(true, true) {
            assert_eq!(step.weight, crate::wfp::filter::weight::LOWEST);
        }
    }

    /// Layer selection (logic-atlas stage 06): every (direction, family)
    /// maps to the ALE layer that authorizes that exact half of traffic.
    /// A wrong layer applies a filter to the wrong traffic and nothing in
    /// the gate triad catches it, so pin the whole table.
    #[test]
    fn layer_guid_maps_direction_and_family() {
        // Outbound → ALE_AUTH_CONNECT; inbound → ALE_AUTH_RECV_ACCEPT.
        assert_eq!(
            layer_guid(Direction::Outbound, AddressFamily::Ipv4),
            Some(&FWPM_LAYER_ALE_AUTH_CONNECT_V4)
        );
        assert_eq!(
            layer_guid(Direction::Outbound, AddressFamily::Ipv6),
            Some(&FWPM_LAYER_ALE_AUTH_CONNECT_V6)
        );
        assert_eq!(
            layer_guid(Direction::Inbound, AddressFamily::Ipv4),
            Some(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4)
        );
        assert_eq!(
            layer_guid(Direction::Inbound, AddressFamily::Ipv6),
            Some(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6)
        );
        // Outbound must never land on an inbound (recv-accept) layer.
        for f in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            assert_ne!(layer_guid(Direction::Outbound, f), layer_guid(Direction::Inbound, f));
        }
        // Non-concrete direction/family have no single layer (fanned out
        // or unsupported), so they resolve to None rather than a guess.
        assert_eq!(layer_guid(Direction::Any, AddressFamily::Ipv4), None);
        assert_eq!(layer_guid(Direction::Outbound, AddressFamily::Other(99)), None);
    }

    #[test]
    fn service_security_descriptor_rejects_unknown_service() {
        // Service names can't contain spaces or special chars, so
        // this won't collide with any real service.
        assert!(
            service_security_descriptor("amwall_definitely_not_a_real_service_xyz").is_none()
        );
    }

    #[test]
    fn parse_sid_string_rejects_garbage() {
        assert!(parse_sid_string("not-a-sid").is_none());
        assert!(parse_sid_string("").is_none());
        // A real-looking SID with a malformed subAuthority — Win32
        // rejects this even though the prefix is right.
        assert!(parse_sid_string("S-1-15-2-").is_none());
    }

    #[test]
    fn pick_layers_outbound_port_only_fans_out_to_v4_and_v6() {
        let pairs = pick_layer_pairs(Direction::Outbound, None, Some(&port_only_clause(80)), None);
        assert_eq!(
            pairs,
            vec![
                (Direction::Outbound, AddressFamily::Ipv4),
                (Direction::Outbound, AddressFamily::Ipv6),
            ]
        );
    }

    #[test]
    fn pick_layers_inbound_v4_clause_yields_only_v4() {
        let pairs = pick_layer_pairs(
            Direction::Inbound,
            None,
            Some(&v4_clause(192, 168, 0, 1)),
            None,
        );
        assert_eq!(pairs, vec![(Direction::Inbound, AddressFamily::Ipv4)]);
    }

    #[test]
    fn pick_layers_any_with_v6_clause_yields_outbound_and_inbound_v6() {
        let pairs = pick_layer_pairs(Direction::Any, None, Some(&v6_clause("fc00::")), None);
        assert_eq!(
            pairs,
            vec![
                (Direction::Outbound, AddressFamily::Ipv6),
                (Direction::Inbound, AddressFamily::Ipv6),
            ]
        );
    }

    #[test]
    fn pick_layers_mismatched_remote_local_families_returns_empty() {
        let pairs = pick_layer_pairs(
            Direction::Outbound,
            None,
            Some(&v4_clause(10, 0, 0, 1)),
            Some(&v6_clause("fc00::")),
        );
        assert!(pairs.is_empty());
    }

    #[test]
    fn pick_layers_rule_address_family_overrides_when_clauses_have_no_addr() {
        let pairs = pick_layer_pairs(
            Direction::Outbound,
            Some(AddressFamily::Ipv4),
            Some(&port_only_clause(80)),
            None,
        );
        assert_eq!(pairs, vec![(Direction::Outbound, AddressFamily::Ipv4)]);
    }

    // ---- parse_apps / expand_env / looks_like_path ----

    fn paths(set: AppSet) -> Vec<PathBuf> {
        app_tokens(set)
            .into_iter()
            .filter_map(|t| match t {
                AppToken::Path(p) => Some(p),
                AppToken::Service(_) | AppToken::Package(_) => None,
            })
            .collect()
    }

    fn app_tokens(set: AppSet) -> Vec<AppToken> {
        match set {
            AppSet::Apps(v) => v,
            AppSet::None => panic!("expected Apps, got None"),
        }
    }

    #[test]
    fn parse_apps_none_for_missing_attribute() {
        assert!(matches!(parse_apps(None), AppSet::None));
    }

    #[test]
    fn parse_apps_none_for_whitespace_only() {
        assert!(matches!(parse_apps(Some("   ")), AppSet::None));
        assert!(matches!(parse_apps(Some("|||")), AppSet::None));
    }

    #[test]
    fn parse_apps_single_path() {
        let p = paths(parse_apps(Some(r"C:\Windows\System32\cmd.exe")));
        assert_eq!(p, vec![PathBuf::from(r"C:\Windows\System32\cmd.exe")]);
    }

    #[test]
    fn parse_apps_multiple_paths() {
        let p = paths(parse_apps(Some(r"C:\a.exe|D:\b.exe")));
        assert_eq!(
            p,
            vec![PathBuf::from(r"C:\a.exe"), PathBuf::from(r"D:\b.exe")]
        );
    }

    #[test]
    fn parse_apps_service_names_preserved_as_service_tokens() {
        assert_eq!(
            app_tokens(parse_apps(Some("Dnscache"))),
            vec![AppToken::Service("Dnscache".into())]
        );
        assert_eq!(
            app_tokens(parse_apps(Some("Dnscache|Dhcp|Spooler"))),
            vec![
                AppToken::Service("Dnscache".into()),
                AppToken::Service("Dhcp".into()),
                AppToken::Service("Spooler".into()),
            ]
        );
    }

    #[test]
    fn parse_apps_mixed_keeps_paths_and_services_in_order() {
        assert_eq!(
            app_tokens(parse_apps(Some(r"C:\a.exe|Dnscache|D:\b.exe"))),
            vec![
                AppToken::Path(PathBuf::from(r"C:\a.exe")),
                AppToken::Service("Dnscache".into()),
                AppToken::Path(PathBuf::from(r"D:\b.exe")),
            ]
        );
    }

    #[test]
    fn parse_apps_unc_path_recognized() {
        let p = paths(parse_apps(Some(r"\\server\share\app.exe")));
        assert_eq!(p, vec![PathBuf::from(r"\\server\share\app.exe")]);
    }

    // `expand_env` moved to `crate::paths` (issue #12) so the GUI and
    // the enforcement path resolve identically; its tests moved with it.

    #[test]
    fn blocklist_action_for_routes_by_name_prefix() {
        let cfg = BlocklistConfig {
            spy: BlocklistAction::Block,
            update: BlocklistAction::Allow,
            extra: BlocklistAction::Disable,
        };
        assert_eq!(cfg.action_for("spy_8.8.8.8"), BlocklistAction::Block);
        assert_eq!(cfg.action_for("update_207.46.114.58"), BlocklistAction::Allow);
        assert_eq!(cfg.action_for("extra_13.64.186.225"), BlocklistAction::Disable);
        // Unknown prefix or no underscore: defaults to Disable so an
        // unexpectedly-named entry doesn't get silently misclassified.
        assert_eq!(cfg.action_for("unknown_1.2.3.4"), BlocklistAction::Disable);
        assert_eq!(cfg.action_for("noprefix"), BlocklistAction::Disable);
    }

    #[test]
    fn looks_like_path_known_cases() {
        assert!(looks_like_path(r"C:\foo.exe"));
        assert!(looks_like_path(r"D:\some\path"));
        assert!(looks_like_path(r"\\unc\share"));
        assert!(looks_like_path("/usr/bin/foo")); // forward-slash form
        assert!(!looks_like_path("Dnscache"));
        assert!(!looks_like_path("firefox.exe")); // bare exe is ambiguous; treated as service
        assert!(!looks_like_path(""));
    }

    // ---- pick_layer_pairs (continued) ----

    #[test]
    fn pick_layers_other_direction_falls_back_to_outbound() {
        let pairs = pick_layer_pairs(
            Direction::Other(99),
            None,
            Some(&v4_clause(10, 0, 0, 1)),
            None,
        );
        assert_eq!(pairs, vec![(Direction::Outbound, AddressFamily::Ipv4)]);
    }

    /// Live admin-only smoke test for the install module's public
    /// API. Installs a tiny profile (one rule, two port-only
    /// clauses) and asserts the post-M4.4 layer fan-out: each
    /// port-only clause produces filters at both v4 and v6 layers,
    /// so 2 clauses × 2 families = 4 filters. Volatile
    /// (`persistent = false`) to avoid leaking persistent kernel
    /// state on test failure.
    #[test]
    #[ignore = "requires elevated shell"]
    fn install_profile_then_uninstall_admin_smoke() {
        let xml = r#"<?xml version="1.0" ?>
<root timestamp="0" type="4" version="5">
  <rules_custom>
    <item name="install-test" rule="65530;65531" protocol="6" is_enabled="true" />
  </rules_custom>
</root>"#;
        let profile = crate::profile::parse_str(xml).expect("profile parse failed");
        let engine = WfpEngine::open().expect("engine open failed");

        let report = install_profile(&engine, &profile, false).expect("install failed");
        // 2 clauses × 2 address families (v4 + v6, since neither
        // clause specifies an address and rule.address_family is
        // unset) × 1 direction (Outbound, the default) = 4 filters.
        assert_eq!(report.filters_added, 4);
        assert_eq!(report.rules_skipped, 0);

        let cleanup = uninstall(&engine).expect("uninstall failed");
        assert_eq!(cleanup.filters_deleted, 4);
        assert_eq!(cleanup.sublayers_deleted, 1);
        assert!(cleanup.provider_deleted);
    }
}
