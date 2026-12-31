//! Bind explicit decisions to the executable that was reviewed.
use std::path::Path;

use crate::profile::{App, AppKind, UpdateIdentity};
use super::trusted_update;

/// A signature alone never creates a permission. Only a verified upgrade
/// can retain an existing one, and it cannot extend a temporary grant.
pub(super) fn record(
    app: &mut App,
    hash: String,
    identity: Option<UpdateIdentity>,
    drift: bool,
) -> bool {
    let revoke = drift && app.is_enabled
        && !trusted_update::is_upgrade(app.update_identity.as_ref(), identity.as_ref());
    if revoke {
        app.is_enabled = false;
        app.timer = 0;
        app.prompt_shown = false;
        app.review_change = true;
    }
    app.hash = Some(hash);
    app.update_identity = identity;
    revoke
}

/// Called only after a hash match. The verifier checks the stored digest
/// again against the locked image before returning a signed identity.
pub(super) fn verify_missing_identity(
    app: &mut App,
    inspect: impl FnOnce(&Path, &str) -> Option<UpdateIdentity>,
) -> bool {
    if app.update_identity.is_some() || app.is_enabled == app.explicit_block
        || app.is_undeletable || app.review_change || app.kind() != AppKind::File
        || crate::install::uses_service_policy(app)
    {
        return false;
    }
    let Some(expected) = app.hash.as_deref() else { return false };
    let Some(identity) = inspect(&app.resolved_path(), expected) else { return false };
    app.update_identity = Some(identity);
    true
}

/// Existing baselines belong to the drift checker and are never refreshed
/// here. Undecided executables require no file reads during ordinary saves.
/// Returns whether any missing baseline was captured and must be persisted.
pub(super) fn capture_missing(
    apps: &mut [App],
    mut hash: impl FnMut(&Path) -> Option<String>,
) -> bool {
    let mut changed = false;
    for app in apps {
        if !(app.is_enabled || app.explicit_block) || app.hash.is_some() || app.kind() != AppKind::File {
            continue;
        }
        if let Some(baseline) = hash(&app.resolved_path()) {
            let identity = trusted_update::inspect(&app.resolved_path(), &baseline);
            record(app, baseline, identity, false);
            changed = true;
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(path: impl AsRef<Path>, enabled: bool, baseline: Option<&str>) -> App {
        App {
            path: path.as_ref().to_owned(),
            is_enabled: enabled,
            is_silent: false,
            prompt_shown: false,
            explicit_block: false,
            is_undeletable: false,
            timestamp: 1,
            timer: 0,
            hash: baseline.map(str::to_owned),
            update_identity: None,
            review_change: false,
            comment: None,
        }
    }

    #[test]
    fn matching_baseline_can_gain_only_a_verified_identity_once() {
        let digest = "A".repeat(64);
        let identity = UpdateIdentity { key: "b".repeat(64), version: 42 };
        for allow in [true, false] {
            let mut entry = app(r"C:\Apps\client.exe", allow, Some(&digest));
            entry.explicit_block = !allow;
            entry.timer = if allow { i64::MAX } else { 0 };
            let mut expected = entry.clone();
            assert!(!verify_missing_identity(&mut entry, |_, _| None));
            assert_eq!(entry, expected);
            assert!(verify_missing_identity(&mut entry, |path, baseline| {
                assert_eq!(path, expected.path.as_path());
                assert_eq!(baseline, digest.as_str());
                Some(identity.clone())
            }));
            expected.update_identity = Some(identity.clone());
            assert_eq!(entry, expected);
            assert!(!verify_missing_identity(&mut entry, |_, _| panic!("already verified")));
        }
    }

    #[test]
    fn identity_backfill_excludes_unbound_and_special_entries() {
        let digest = "a".repeat(64);
        let ordinary = app(r"C:\Apps\client.exe", true, Some(&digest));
        let host = crate::paths::system_windows_dir().unwrap().join(r"System32\svchost.exe");
        for mut entry in [
            App { hash: None, ..ordinary.clone() },
            App { is_enabled: false, ..ordinary.clone() },
            App { is_undeletable: true, ..ordinary.clone() },
            App { review_change: true, ..ordinary.clone() },
            App { path: "Dnscache".into(), ..ordinary.clone() },
            App { path: "S-1-15-2-42".into(), ..ordinary.clone() },
            App { path: host, ..ordinary },
        ] {
            let previous = entry.clone();
            assert!(!verify_missing_identity(&mut entry, |_, _| panic!("unexpected inspection")));
            assert_eq!(entry, previous);
        }
    }

    #[test]
    fn unverified_change_revokes_the_grant_once_and_never_reopens_denials() {
        let mut permit = app(r"C:\test.exe", true, Some("original"));
        permit.timer = i64::MAX;
        permit.prompt_shown = true;
        assert!(record(&mut permit, "replacement".into(), None, true));
        assert!(permit.review_change && !permit.prompt_shown && !permit.is_enabled);
        assert_eq!(permit.timer, 0);
        crate::decisions::choose(&mut permit, false);
        assert!(!record(&mut permit, "another".into(), None, true));
        assert!(permit.explicit_block && !permit.is_enabled && !permit.review_change);
    }

    #[test]
    fn trusted_upgrade_preserves_the_deadline_and_cannot_grant_a_blocked_app() {
        let identity = |version| Some(UpdateIdentity { key: "a".repeat(64), version });
        let mut permit = app(r"C:\editor.exe", true, Some("old"));
        permit.update_identity = identity(1);
        permit.timer = 123456789;
        assert!(!record(&mut permit, "new".into(), identity(2), true));
        assert!(permit.is_enabled && !permit.review_change);
        assert_eq!(permit.timer, 123456789);
        crate::decisions::choose(&mut permit, false);
        assert!(!record(&mut permit, "next".into(), identity(3), true));
        assert!(!permit.is_enabled && permit.explicit_block);
    }

    #[test]
    fn denying_a_new_app_also_records_one_baseline() {
        let mut denied = app(r"C:\test.exe", false, Some("stale"));
        crate::decisions::choose(&mut denied, false);
        let apps = std::slice::from_mut(&mut denied);
        assert!(capture_missing(apps, |_| Some("current".into())));
        assert!(!capture_missing(apps, |_| panic!("duplicate baseline")));
        assert_eq!(denied.hash.as_deref(), Some("current"));
        assert!(denied.explicit_block && !denied.is_enabled);
    }

    #[test]
    fn existing_permissions_and_undecided_apps_need_no_file_reads() {
        let mut apps = Vec::new();
        for index in 0..100 {
            apps.push(app(
                format!(r"C:\allowed-{index}.exe"),
                true,
                Some("original"),
            ));
            apps.push(app(format!(r"C:\blocked-{index}.exe"), false, None));
        }
        apps.push(app("Dnscache", true, None));
        apps.push(app("S-1-15-2-12345", true, None));
        assert!(!capture_missing(&mut apps, |_| panic!(
            "unexpected file read"
        )));
        assert!(
            apps.iter()
                .take(200)
                .step_by(2)
                .all(|app| app.hash.as_deref() == Some("original"))
        );
    }

    #[test]
    fn one_new_permission_reads_one_file_and_keeps_existing_baselines() {
        let mut apps = vec![
            app(r"C:\existing.exe", true, Some("old trusted baseline")),
            app(r"C:\new.exe", true, None),
            app(r"C:\blocked.exe", false, None),
        ];
        let mut reads = 0;
        assert!(capture_missing(&mut apps, |path| {
            reads += 1;
            assert_eq!(path, Path::new(r"C:\new.exe"));
            Some("new baseline".into())
        }));
        assert_eq!(reads, 1);
        assert_eq!(apps[0].hash.as_deref(), Some("old trusted baseline"));
        assert_eq!(apps[1].hash.as_deref(), Some("new baseline"));
        assert!(apps[2].hash.is_none());
        assert!(!capture_missing(&mut apps, |_| panic!(
            "baseline was already captured"
        )));
    }

    #[test]
    fn unreadable_executable_retains_its_missing_baseline_and_permission() {
        let mut apps = vec![app(r"C:\unreadable.exe", true, None)];
        let mut reads = 0;
        assert!(!capture_missing(&mut apps, |_| {
            reads += 1;
            None
        }));
        assert_eq!(reads, 1);
        assert!(apps[0].hash.is_none());
        assert!(apps[0].is_enabled);
    }
}
