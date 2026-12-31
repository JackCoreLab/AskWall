// amwall — listview group helpers (M5.4d).
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.
//
// Wraps the LVM_ENABLEGROUPVIEW / LVM_INSERTGROUP / LVM_SETGROUPINFO
// surface so the populators can attach grouped headers to apps and
// rules listviews without touching the comctl `LVGROUP` struct
// directly. Group IDs are stable u32-friendly integers — when
// inserting items, populators set `LVITEMW.iGroupId` to one of the
// constants below to file the row under the right header.
//
// What the user sees: each header reads "<Title> (group_count/total)"
// with a collapsible chevron, matching upstream simplewall's
// presentation. Refreshing the per-header counts after a populate
// uses LVM_SETGROUPINFO with LVGF_HEADER so existing rows don't
// have to be re-inserted.

#![cfg(windows)]

use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::Controls::{
    LIST_VIEW_GROUP_STATE_FLAGS, LVGF_GROUPID, LVGF_HEADER, LVGF_STATE, LVGROUP,
    LVGS_COLLAPSIBLE, LVM_ENABLEGROUPVIEW, LVM_INSERTGROUP, LVM_SETGROUPINFO,
};
use windows::Win32::UI::WindowsAndMessaging::SendMessageW;
use windows::core::PWSTR;

use crate::profile::{App, Rule};

// ---- Group IDs ----
//
// Apps tabs (slots 0..=2) — modelled after upstream's
// IDS_GROUP_ALLOWED / TIMER / SPECIAL / BLOCKED / BLOCKED (silent).
// `Special` = "Apps with user rules": an app referenced by a custom
// rule. Assigned via `app_group_id_with(app, has_user_rule)` (Fable
// sweep finding #32 — it used to be an unreachable placeholder).
//
// Keep the existing numeric IDs. The original BLOCKED bucket now
// represents pending entries subject to the configured default rules.
pub const GROUP_APP_BLOCKED: i32 = 0;
pub const GROUP_APP_BLOCKED_SILENT: i32 = 1;
pub const GROUP_APP_TIMER: i32 = 2;
pub const GROUP_APP_SPECIAL: i32 = 3;
pub const GROUP_APP_ALLOWED: i32 = 4;
pub const GROUP_APP_MUTED: i32 = 5;
pub const GROUP_APP_SERVICE_POLICY: i32 = 6;
pub const GROUP_APP_MIXED: i32 = 7;
pub const GROUP_APP_MISSING: i32 = 8;

/// The same header set is used for insertion and count refreshes.
pub(super) const APP_HEADERS: [(i32, &str); 9] = [
    (GROUP_APP_BLOCKED, "group.blocked"),
    (GROUP_APP_MUTED, "group.muted"),
    (GROUP_APP_BLOCKED_SILENT, "group.blocked_silent"),
    (GROUP_APP_SERVICE_POLICY, "group.service_policy"),
    (GROUP_APP_TIMER, "group.timer"),
    (GROUP_APP_SPECIAL, "group.special"),
    (GROUP_APP_ALLOWED, "group.allowed"),
    (GROUP_APP_MIXED, "group.mixed"),
    (GROUP_APP_MISSING, "group.missing"),
];

// Rules tabs (slots 3..=5).
pub const GROUP_RULE_ENABLED: i32 = 0;
pub const GROUP_RULE_DISABLED: i32 = 1;

/// Group an application without any additional custom-rule context.
pub fn app_group_id(app: &App) -> i32 {
    app_group_id_with(app, false)
}

/// Muting notifications is independent of explicit denial. The service
/// policy also retains its own exceptions for shared system hosts.
pub fn app_group_id_with(app: &App, has_user_rule: bool) -> i32 {
    if app.is_enabled && app.timer > 0 {
        return GROUP_APP_TIMER;
    }
    if !app.is_enabled {
        if crate::install::uses_service_policy(app) {
            return GROUP_APP_SERVICE_POLICY;
        }
        if app.explicit_block {
            return GROUP_APP_BLOCKED_SILENT;
        }
        if app.is_silent {
            return GROUP_APP_MUTED;
        }
    }
    if has_user_rule {
        return GROUP_APP_SPECIAL;
    }
    if app.is_enabled {
        return GROUP_APP_ALLOWED;
    }
    GROUP_APP_BLOCKED
}

/// Where a `Rule` belongs in the rules-tab group layout.
pub fn rule_group_id(rule: &Rule) -> i32 {
    rule_group_id_with(rule, rule.is_enabled)
}

/// Same, but using a caller-supplied effective enabled state. Used
/// by the System Rules / preset User Rules paths, which read the
/// effective state from `InternalRulesState` overrides rather than
/// the bundled `rule.is_enabled` — so the rule moves between the
/// Enabled and Disabled group when the user toggles it.
pub fn rule_group_id_with(_rule: &Rule, effective_is_enabled: bool) -> i32 {
    if effective_is_enabled {
        GROUP_RULE_ENABLED
    } else {
        GROUP_RULE_DISABLED
    }
}

/// Turn group view on for the given listview. Idempotent — safe to
/// call multiple times.
pub fn enable(lv: HWND) {
    unsafe {
        SendMessageW(lv, LVM_ENABLEGROUPVIEW, WPARAM(1), LPARAM(0));
    }
}

/// Insert a single group header. `wide_header` must outlive the
/// call; comctl copies the string out before returning. Returns
/// the inserted group's index, or `-1` on failure.
pub fn insert(lv: HWND, group_id: i32, wide_header: &mut [u16]) -> i32 {
    let initial = if group_id == GROUP_APP_MISSING {
        LVGS_COLLAPSIBLE | windows::Win32::UI::Controls::LVGS_COLLAPSED
    } else {
        LVGS_COLLAPSIBLE
    };
    let mut group = LVGROUP {
        cbSize: std::mem::size_of::<LVGROUP>() as u32,
        // LVGF_STATE is required for `state` to be applied — without
        // it, the LVGS_COLLAPSIBLE bit is ignored and the chevron
        // never appears (caught on first M5.4d test run).
        mask: LVGF_HEADER | LVGF_GROUPID | LVGF_STATE,
        pszHeader: PWSTR(wide_header.as_mut_ptr()),
        iGroupId: group_id,
        // Upstream marks every group LVGS_COLLAPSIBLE so the user
        // can hide buckets they don't care about (e.g. collapsing
        // Blocked when reviewing only Allowed).
        state: initial,
        stateMask: initial,
        ..Default::default()
    };
    let res = unsafe {
        SendMessageW(
            lv,
            LVM_INSERTGROUP,
            WPARAM(usize::MAX),
            LPARAM(&mut group as *mut LVGROUP as isize),
        )
    };
    res.0 as i32
}

/// Replace a group header's text without disturbing its items.
/// Used to re-render counts after a populate without re-inserting.
pub fn set_header(lv: HWND, group_id: i32, wide_header: &mut [u16]) {
    let mut group = LVGROUP {
        cbSize: std::mem::size_of::<LVGROUP>() as u32,
        mask: LVGF_HEADER,
        pszHeader: PWSTR(wide_header.as_mut_ptr()),
        // SETGROUPINFO addresses the group by its id (passed in
        // wparam), not by header lookup.
        iGroupId: group_id,
        state: LIST_VIEW_GROUP_STATE_FLAGS::default(),
        stateMask: LIST_VIEW_GROUP_STATE_FLAGS::default(),
        ..Default::default()
    };
    unsafe {
        SendMessageW(
            lv,
            LVM_SETGROUPINFO,
            WPARAM(group_id as usize),
            LPARAM(&mut group as *mut LVGROUP as isize),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{Action, Direction};
    use std::path::PathBuf;

    fn sample_app(is_enabled: bool, is_silent: bool, timer: i64) -> App {
        App {
            path: PathBuf::from(r"C:\foo.exe"),
            is_enabled,
            is_silent,
            prompt_shown: false,
            explicit_block: false,
            is_undeletable: false,
            timestamp: 0,
            timer,
            hash: None,
            update_identity: None,
            review_change: false,
            comment: None,
        }
    }

    fn sample_rule(is_enabled: bool) -> Rule {
        Rule {
            name: "test".into(),
            remote: None,
            local: None,
            direction: Direction::Outbound,
            action: Action::Block,
            protocol: None,
            address_family: None,
            apps: None,
            is_services: false,
            is_enabled,
            os_version: None,
            comment: None,
        }
    }

    #[test]
    fn seeing_a_prompt_keeps_the_application_in_the_pending_group() {
        let mut app = sample_app(false, false, 0);
        app.prompt_shown = true;
        assert_eq!(app_group_id(&app), GROUP_APP_BLOCKED);
    }

    #[test]
    fn timer_takes_priority_over_enabled() {
        let app = sample_app(true, false, 1700000000);
        assert_eq!(app_group_id(&app), GROUP_APP_TIMER);
    }

    #[test]
    fn enabled_no_timer_is_allowed() {
        let app = sample_app(true, false, 0);
        assert_eq!(app_group_id(&app), GROUP_APP_ALLOWED);
    }

    #[test]
    fn muted_entries_and_service_policy_are_not_explicit_file_denials() {
        let mut app = sample_app(false, true, 0);
        assert_eq!(app_group_id(&app), GROUP_APP_MUTED);
        app.explicit_block = true;
        assert_eq!(app_group_id(&app), GROUP_APP_BLOCKED_SILENT);
        app.is_silent = false;
        assert_eq!(app_group_id(&app), GROUP_APP_BLOCKED_SILENT);
        app.path = "ExampleService".into();
        assert_eq!(app_group_id(&app), GROUP_APP_SERVICE_POLICY);
        app.path = r"C:\AskWall-Preview\svchost.exe".into();
        assert_eq!(app_group_id(&app), GROUP_APP_BLOCKED_SILENT);
        if let Some(windows) = crate::paths::system_windows_dir() {
            app.path = windows.join(r"System32\svchost.exe");
            assert_eq!(app_group_id(&app), GROUP_APP_SERVICE_POLICY);
        }
    }

    #[test]
    fn disabled_loud_is_blocked() {
        let app = sample_app(false, false, 0);
        assert_eq!(app_group_id(&app), GROUP_APP_BLOCKED);
    }

    #[test]
    fn has_user_rule_is_special_but_timer_wins() {
        // An app referenced by a user rule lands in SPECIAL...
        assert_eq!(
            app_group_id_with(&sample_app(true, false, 0), true),
            GROUP_APP_SPECIAL
        );
        // ...unless it also has a timer, which is time-sensitive and wins.
        assert_eq!(
            app_group_id_with(&sample_app(true, false, 1_700_000_000), true),
            GROUP_APP_TIMER
        );
        // No rule -> unchanged from app_group_id.
        assert_eq!(
            app_group_id_with(&sample_app(false, false, 0), false),
            GROUP_APP_BLOCKED
        );
    }

    #[test]
    fn rule_enabled_disabled_split() {
        assert_eq!(rule_group_id(&sample_rule(true)), GROUP_RULE_ENABLED);
        assert_eq!(rule_group_id(&sample_rule(false)), GROUP_RULE_DISABLED);
    }
}
