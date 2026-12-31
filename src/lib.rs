// amwall — library crate.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.

mod catalog;
#[cfg(any(windows, test))]
mod languages;
// The built-in source is intentionally empty. build.rs already read all
// languages with rust-i18n's loader. Retain its fallback and formatting.
rust_i18n::i18n!("locales/builtin", backend = catalog::Catalog, fallback = "en");

pub mod internal_rules_state;
pub mod decisions;
#[cfg(windows)]
pub mod package_identity;
pub mod paths;
pub mod profile;
pub mod rules;
pub mod storage;

#[cfg(windows)]
pub mod hash;
#[cfg(windows)]
pub mod logging;

#[cfg(windows)]
pub mod diagnostics;
#[cfg(windows)]
pub mod gui;
#[cfg(windows)]
pub mod install;
#[cfg(windows)]
pub mod skipuac;
#[cfg(windows)]
pub mod wfp;
