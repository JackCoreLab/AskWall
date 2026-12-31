// AskWall — built-in rule choices share the user's atomic profile.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.

use crate::profile::{self, Profile, RuleConfig};
use std::{collections::HashSet, io};

/// The bundled catalog has one exact duplicate, extra_52.239.156.2.
/// Identical rows denote the same decision. Distinct rules must never
/// share a config key, even if they differ only in ASCII casing.
pub fn validate_import(profile: &Profile) -> io::Result<()> {
    if profile.rule_configs.is_empty() {
        return Ok(());
    }
    let invalid = |reason: &str| io::Error::new(io::ErrorKind::InvalidData, reason.to_owned());
    let catalog = profile::parse_str(include_str!("../assets/profile_internal.xml"))
        .map_err(|_| invalid("invalid built-in catalog"))?;
    let mut known = std::collections::HashMap::new();
    let groups = [catalog.system_rules, catalog.custom_rules, catalog.blocklist_rules];
    for (kind, rules) in groups.iter().enumerate()
    {
        for rule in rules {
            let key = rule.name.to_ascii_lowercase();
            if let Some(previous) = known.insert(key, (kind, rule)) {
                if previous != (kind, rule) {
                    return Err(invalid("ambiguous built-in rule name"));
                }
            }
        }
    }
    let mut seen = HashSet::new();
    for entry in &profile.rule_configs {
        let key = entry.name.to_ascii_lowercase();
        let Some((kind, _)) = known.get(&key) else {
            return Err(invalid(&format!("unknown built-in rule: {}", entry.name)));
        };
        if !seen.insert(key) {
            return Err(invalid(&format!("duplicate rule choice: {}", entry.name)));
        }
        if let Some(apps) = entry.apps.as_deref().filter(|s| !s.is_empty()) {
            if *kind == 2 || apps.split('|').any(|app| app.trim().is_empty()) {
                return Err(invalid("unsupported or empty rule application scope"));
            }
        }
    }
    Ok(())
}

pub fn imported_enabled(profile: &Profile, name: &str, default: bool) -> bool {
    profile.rule_configs.iter().find(|c| c.name.eq_ignore_ascii_case(name))
        .map_or(default, |config| config.is_enabled)
}

/// Return whether the decision changed. Resetting a checkbox to its
/// default must not erase an application scope imported with the rule.
pub fn set_enabled(profile: &mut Profile, name: &str, enabled: bool, default: bool) -> bool {
    let choices = &mut profile.rule_configs;
    if let Some(index) = choices.iter().position(|c| c.name.eq_ignore_ascii_case(name)) {
        if choices[index].is_enabled == enabled {
            return false;
        }
        if enabled == default && choices[index].apps.is_none() {
            choices.remove(index);
        } else {
            choices[index].is_enabled = enabled;
        }
    } else if enabled != default {
        choices.push(RuleConfig { name: name.into(), is_enabled: enabled, apps: None });
    } else {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    fn user() -> Profile {
        profile::parse_str(r#"<root type="3" version="5"><apps></apps></root>"#).unwrap()
    }

    #[test]
    fn choices_survive_export_and_reopen_without_a_sidecar() {
        let mut p = user();
        assert!(set_enabled(&mut p, "DNS", false, true));
        assert!(!set_enabled(&mut p, "dns", false, true));
        assert!(set_enabled(&mut p, "extra_52.239.156.2", true, false));
        let mut restored = profile::parse_str(&profile::to_string(&p)).unwrap();
        validate_import(&restored).unwrap();
        assert!(!imported_enabled(&restored, "DNS", true));
        assert!(imported_enabled(&restored, "extra_52.239.156.2", false));
        assert!(set_enabled(&mut restored, "DNS", true, true));
        assert_eq!(restored.rule_configs.len(), 1);
    }

    #[test]
    fn toggling_an_imported_scope_never_loses_it() {
        let mut p = user();
        p.rule_configs.push(RuleConfig {
            name: "DNS".into(), apps: Some("Dnscache".into()), is_enabled: false
        });
        assert!(set_enabled(&mut p, "dns", true, true));
        assert_eq!(p.rule_configs[0].apps.as_deref(), Some("Dnscache"));
        validate_import(&p).unwrap();
        p.rule_configs.push(p.rule_configs[0].clone());
        assert!(validate_import(&p).is_err());
        p.rule_configs[1].name = "not a bundled rule".into();
        assert!(validate_import(&p).is_err());
    }
}
