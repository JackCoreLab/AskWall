// AskWall — durable application choices, shared by GUI, timers and CLI.
use crate::profile::App;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |t| t.as_secs() as i64)
}

/// An undecided application is off and may be prompted. Explicitly
/// switching it off, including from a bulk action, completes the decision.
pub fn choose(app: &mut App, allow: bool) -> bool {
    let changed = app.is_enabled != allow || app.explicit_block == allow || app.timer != 0;
    if !app.is_enabled && (allow || !app.explicit_block) {
        // Bind the first decision and any new grant to the current file.
        // Repeating an existing choice must not refresh its baseline.
        app.hash = None;
        app.update_identity = None;
    }
    app.is_enabled = allow;
    app.explicit_block = !allow;
    app.prompt_shown = false;
    app.review_change = false;
    app.timer = 0;
    changed
}

pub fn is_expired(app: &App, at: i64) -> bool {
    app.timer != 0 && app.timer <= at
}

/// Called only after Windows confirms a unique Store / inbox successor.
/// The file hash is a stricter identity setting, independent of the publisher.
pub fn follow_update(app: &mut App, path: std::path::PathBuf, hash: Option<String>, pin: bool) {
    app.path = path;
    app.update_identity = None;
    if is_expired(app, now()) {
        choose(app, false);
    }
    if app.is_enabled && pin && !matches!((&app.hash, &hash),
        (Some(saved), Some(current)) if saved.eq_ignore_ascii_case(current))
    {
        app.is_enabled = false;
        app.prompt_shown = false;
        app.review_change = true;
        app.timer = 0;
    }
    app.hash = hash;
}

pub fn revoke_timers(apps: &mut [App], at: i64) -> usize {
    let mut count = 0;
    for app in apps {
        if is_expired(app, at) {
            choose(app, false);
            count += 1;
        }
    }
    count
}

/// Avoid periodic scans when there are no temporary grants. WM_TIMECHANGE
/// and resume are reconciled separately from the scheduled deadline.
pub fn next_deadline(apps: &[App], at: i64) -> Option<u32> {
    let end = apps.iter().filter_map(|a| (a.timer != 0).then_some(a.timer)).min()?;
    Some(end.saturating_sub(at).saturating_mul(1000).clamp(1, 60_000) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile;

    fn pending() -> App {
        App {
            path: r"C:\Programs\Example.exe".into(),
            is_enabled: false,
            is_silent: false,
            prompt_shown: false,
            explicit_block: false,
            is_undeletable: false,
            timestamp: 123,
            timer: 0,
            hash: None,
            update_identity: None,
            review_change: false,
            comment: None,
        }
    }

    #[test]
    fn deciding_a_prompt_clears_its_display_history() {
        for allow in [true, false] {
            let mut app = pending();
            app.prompt_shown = true;
            app.review_change = true;
            assert!(choose(&mut app, allow));
            assert!(!app.prompt_shown && !app.review_change);
            assert_eq!((app.is_enabled, app.explicit_block), (allow, !allow));
        }
    }

    #[test]
    fn both_choices_persist_and_do_not_reprompt_after_two_restarts() {
        let mut p = profile::parse_str(r#"<root type="3" timestamp="1" version="5"><apps></apps></root>"#).unwrap();
        p.apps.push(pending());
        for allowed in [false, true, false] {
            assert!(choose(&mut p.apps[0], allowed));
            for _ in 0..2 {
                p = profile::parse_str(&profile::to_string(&p)).unwrap();
                let a = &p.apps[0];
                assert_eq!((a.is_enabled, a.explicit_block), (allowed, !allowed));
                assert!(!choose(&mut p.apps[0], allowed));
            }
        }
    }

    #[test]
    fn only_a_fresh_grant_discards_the_previous_baseline() {
        let mut app = pending();
        choose(&mut app, true);
        app.hash = Some("a".repeat(64));
        app.update_identity = Some(profile::UpdateIdentity { key: "b".repeat(64), version: 7 });
        let allowed = app.clone();
        assert!(!choose(&mut app, true));
        assert_eq!(app, allowed);
        assert!(choose(&mut app, false));
        assert!(choose(&mut app, true));
        assert!(app.hash.is_none() && app.update_identity.is_none());
    }

    #[test]
    fn updates_keep_denials_and_never_bypass_a_file_pin() {
        let mut app = pending();
        choose(&mut app, false);
        follow_update(&mut app, "new.exe".into(), None, true);
        assert!(app.explicit_block && !app.is_enabled);
        choose(&mut app, true);
        app.hash = Some("A".repeat(64));
        app.update_identity = Some(profile::UpdateIdentity { key: "b".repeat(64), version: 7 });
        follow_update(&mut app, "v2.exe".into(), Some("a".repeat(64)), true);
        assert!(app.is_enabled && app.update_identity.is_none() && !app.review_change);
        follow_update(&mut app, "v3.exe".into(), Some("two".into()), true);
        assert!(!app.is_enabled && !app.explicit_block && app.review_change);
        choose(&mut app, true);
        follow_update(&mut app, "v4.exe".into(), None, false);
        assert!(app.is_enabled && !app.review_change);
    }

    #[test]
    fn ending_a_temporary_grant_never_makes_it_permanent() {
        let mut apps = [pending(), pending(), pending()];
        for a in &mut apps { choose(a, true); }
        apps[0].timer = 100;
        apps[1].timer = 200;
        assert_eq!(next_deadline(&apps, 99), Some(1000));
        assert_eq!(revoke_timers(&mut apps, 100), 1);
        assert_eq!(revoke_timers(&mut apps, 100), 0);
        assert!(!apps[0].is_enabled && apps[0].explicit_block);
        assert_eq!(revoke_timers(&mut apps, i64::MAX), 1);
        assert!(!apps[1].is_enabled && apps[1].explicit_block);
        assert!(apps[2].is_enabled);
        assert_eq!(next_deadline(&apps, 200), None);
    }
}
