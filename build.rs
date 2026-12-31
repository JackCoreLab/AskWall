// amwall — build script.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.
//
// On Windows: compile `assets/amwall.rc` → `.res` and link
// it into the binary. The .rc references the application manifest
// (which opts us into ComCtl32 v6 for visual styles + themed
// controls) plus the app icon. On non-Windows hosts the script is
// a no-op so `cargo doc` / cross-target builds keep working.

#[path = "src/languages.rs"]
mod languages;

fn main() {
    println!("cargo:rerun-if-changed=src/languages.rs");
    for (code, _) in languages::SUPPORTED {
        println!("cargo:rerun-if-changed=locales/{code}.toml");
    }
    write_catalog();

    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=Cargo.toml");
        println!("cargo:rerun-if-changed=assets/amwall.rc");
        println!("cargo:rerun-if-changed=assets/manifest.xml");
        println!("cargo:rerun-if-changed=assets/icons/askwall/app.ico");
        println!("cargo:rerun-if-changed=assets/icons/askwall/paused.ico");
        let major = env!("CARGO_PKG_VERSION_MAJOR");
        let minor = env!("CARGO_PKG_VERSION_MINOR");
        let patch = env!("CARGO_PKG_VERSION_PATCH");
        let version = env!("CARGO_PKG_VERSION");
        let identity = include_str!("assets/manifest.xml")
            .split_once("<assemblyIdentity").unwrap().1.split_once("/>").unwrap().0;
        assert!(
            identity.contains(&format!("version=\"{major}.{minor}.{patch}.0\"")),
            "AskWall manifest and Cargo package versions differ"
        );
        // Native UI tests must load the same ComCtl32 v6 assembly as the app.
        // The bin-only form leaves unit tests on the legacy common controls.
        embed_resource::compile_for_everything("assets/amwall.rc", [
            format!("ASK_MAJOR={major}"),
            format!("ASK_MINOR={minor}"),
            format!("ASK_PATCH={patch}"),
            format!("ASK_VERSION={version}"),
        ]);
    }
}

fn write_catalog() {
    use std::io::{BufWriter, Write};

    let translations = rust_i18n_support::load_locales("locales", |path| {
        let file = std::path::Path::new(path).file_name().and_then(|s| s.to_str());
        !languages::SUPPORTED.iter().any(|(code, _)| file == Some(&format!("{code}.toml")))
    });
    assert_eq!(translations.len(), languages::SUPPORTED.len());
    for (code, _) in languages::SUPPORTED {
        let strings = &translations[*code];
        assert!(strings.keys().eq(translations["en"].keys()), "incomplete locale {code}");
    }
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let mut data = BufWriter::new(std::fs::File::create(out.join("catalog.rs")).unwrap());
    writeln!(data, "&[").unwrap();
    // The loader returns BTreeMaps, so both levels support binary_search.
    for (language, strings) in translations {
        writeln!(data, "({language:?}, &[").unwrap();
        for (key, text) in strings {
            writeln!(data, "({key:?}, {text:?}),").unwrap();
        }
        writeln!(data, "]),").unwrap();
    }
    writeln!(data, "]").unwrap();
    data.flush().unwrap();
}
