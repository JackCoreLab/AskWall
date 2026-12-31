// Immutable translation tables for the rust-i18n Backend interface.
use rust_i18n::Backend;

pub(crate) struct Catalog;
type Language = (&'static str, &'static [(&'static str, &'static str)]);
static LANGUAGES: &[Language] = include!(concat!(env!("OUT_DIR"), "/catalog.rs"));

impl Backend for Catalog {
    fn available_locales(&self) -> Vec<&str> {
        LANGUAGES.iter().map(|entry| entry.0).collect()
    }

    fn translate(&self, locale: &str, key: &str) -> Option<&str> {
        let language = LANGUAGES.binary_search_by(|entry| entry.0.cmp(locale)).ok()?;
        let table = LANGUAGES[language].1;
        let index = table.binary_search_by(|entry| entry.0.cmp(key)).ok()?;
        Some(table[index].1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashMap, hint::black_box, time::Instant};

    // Reproduce rust-i18n-macro 3.1.5 initialization with exactly the same
    // translations, but without expanding one code block per key.
    fn reference() -> rust_i18n::SimpleBackend {
        let mut backend = rust_i18n::SimpleBackend::new();
        for &(language, pairs) in LANGUAGES {
            for &pair in pairs {
                backend.add_translations(language, &HashMap::from([pair]));
            }
        }
        backend
    }

    #[test]
    fn every_translation_and_fallback_agrees() {
        let baseline = reference();
        let mut expected = crate::languages::SUPPORTED.iter().map(|p| p.0).collect::<Vec<_>>();
        expected.sort_unstable();
        assert_eq!(expected.len(), 9);
        assert_eq!(Catalog.available_locales(), expected);
        assert_eq!(Catalog.available_locales(), baseline.available_locales());
        for &(language, pairs) in LANGUAGES {
            for &(key, value) in pairs {
                assert_eq!(Catalog.translate(language, key), Some(value));
                assert_eq!(baseline.translate(language, key), Some(value));
                assert_eq!(crate::_rust_i18n_translate(language, key), value);
            }
        }
        assert_eq!(crate::_rust_i18n_translate("xx", "toolbar.add_app"), "Add app");
        assert_eq!(crate::_rust_i18n_translate("zh-CN", "toolbar.add_app"), "添加应用");
    }

    #[test]
    #[ignore = "run the isolated language initialization benchmark explicitly"]
    fn benchmark_language_initialization() {
        fn measure<T: Backend>(name: &str, build: impl Fn() -> T) {
            let mut samples = Vec::new();
            for n in 0..34 {
                let start = Instant::now();
                let backend = black_box(build());
                let locales = backend.available_locales();
                for key in ["tab.apps", "toolbar.add_app", "toolbar.settings", "status.filters_disabled"] {
                    assert!(black_box(backend.translate("zh-CN", key)).is_some());
                }
                black_box(&locales);
                if n >= 3 { samples.push(start.elapsed().as_nanos()); }
            }
            samples.sort_unstable();
            eprintln!("{name} languages={} keys={} p50_ns={} p95_ns={}",
                LANGUAGES.len(), LANGUAGES.iter().map(|x| x.1.len()).sum::<usize>(),
                samples[15], samples[29]);
        }
        measure("map", reference);
        measure("static", || Catalog);
    }
}
