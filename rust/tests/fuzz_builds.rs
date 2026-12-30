//! Every program for random input has its entry in `fuzz/src/lib.rs`, and `seeds.py` gives `migrate` version-1 policies.
//! Whether the entries compile, clippy says with `--features fuzzing`.
#![allow(clippy::disallowed_methods)] // Runs seeds.py to verify its corpus output.
use std::{fs, path::Path, process::Command};

#[test]
fn every_program_for_random_input_has_an_entry() {
    let fuzz = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
    let table: toml::Table = fs::read_to_string(fuzz.join("Cargo.toml")).unwrap().parse().unwrap();
    let entries = fs::read_to_string(fuzz.join("src/lib.rs")).unwrap();
    let names = table["bin"].as_array().unwrap().iter().map(|bin| bin["name"].as_str().unwrap());
    let missing: Vec<&str> = names.filter(|name| !name.starts_with("layers_") && !entries.contains(&format!("\"{name}\" =>"))).collect();
    assert!(missing.is_empty(), "{missing:?}");
}

#[cfg(unix)]
#[test]
fn seeds_for_migrate_include_version_1_and_bytes_cases() {
    struct Clean(std::path::PathBuf);
    impl Drop for Clean {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let out = Clean(std::env::temp_dir().join(format!("gf-seeds-check-{}", std::process::id())));
    let _ = fs::remove_dir_all(&out.0);
    let seeds_py = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds.py");
    let ran = Command::new("python3")
        .args(["-I", "-B", seeds_py.to_str().unwrap(), out.0.to_str().unwrap()])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", out.0.join("none"))
        .output()
        .unwrap();
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));
    let seeds = fs::read_dir(out.0.join("corpus/migrate")).unwrap().map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap_or_default());
    let old: Vec<String> = seeds.filter(|text| text.contains("schema = 1") || text.contains("\"schema\" = 1")).collect();
    assert!(old.len() >= 215, "{} seeds of version 1", old.len());
    // One stands only in `bytes-cases.txt`, one only in `seeds.py`.
    for text in ["schema = 1\nmode = \"team\"\ntarget = \"main\"\n[size]\ncompression = \"warn\"\n", "tests = { integrity = {"] {
        assert!(old.iter().any(|seed| if text.starts_with("schema") { seed == text } else { seed.contains(text) }), "{text}");
    }
}
