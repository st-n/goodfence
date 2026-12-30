//! The compiler has to give right answers in the form in which the program is released. A check that loses a finding
//! says that all is well, and nobody sees that.

#[path = "support/git_place.rs"]
mod support;

use std::{collections::BTreeSet, path::Path};

/// Every `opt-level` of the release, also one for a single package.
fn levels(profile: &toml::Table) -> BTreeSet<String> {
    let inner = profile.values().filter_map(toml::Value::as_table).flat_map(levels);
    let own = profile.get("opt-level").map(|level| match level {
        toml::Value::String(name) => name.clone(),
        number => number.as_integer().unwrap().to_string(),
    });
    own.into_iter().chain(inner).collect()
}

#[test]
fn the_compiler_keeps_a_state_from_line_to_line_at_each_level_of_the_release() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest: toml::Table = std::fs::read_to_string(root.join("Cargo.toml")).unwrap().parse().unwrap();
    let release = manifest["profile"]["release"].as_table().unwrap();
    let levels = levels(release);
    assert!(release.contains_key("opt-level"), "without a level it is 3");
    let rustc = Path::new(env!("CARGO")).with_file_name("rustc").to_str().unwrap().to_owned();
    let example = root.join("tests/support/kept_state.rs").to_str().unwrap().to_owned();
    let place = support::place();
    for level in levels {
        // The number of units decides what the compiler sees at once, and a package may be built with many.
        for units in ["1", "16"] {
            let program = place.at(&format!("{level}-{units}{}", std::env::consts::EXE_SUFFIX));
            let (level, units) = (format!("opt-level={level}"), format!("codegen-units={units}"));
            let form = ["-C", &level, "-C", &units, "-C", "lto=fat", "-C", "panic=abort"];
            let args = [&["--edition", "2024", &example, "-o", &program], &form[..]].concat();
            let built = place.command(&rustc, "repo", &args).output().unwrap();
            assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
            let said = place.command(&program, "repo", &[]).output().unwrap().stdout;
            assert_eq!(String::from_utf8_lossy(&said), "Some(true) Some(true) Some(true) ", "{level}, {units}");
        }
    }
}
