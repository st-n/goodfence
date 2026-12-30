#![forbid(unsafe_code)]
#![cfg(unix)]

//! N8: `hook stop-config` names Homebrew's stable `opt/goodfence/bin/<name>` instead of the version-pinned
//! `Cellar/goodfence/<version>/bin/<name>` that an upgrade deletes, but only when both are the same file.

use super::TempDirGuard;
use crate::stop::adapter::stop_config_for_exe;
use serde_json::Value;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

fn dir(path: &Path) -> PathBuf {
    std::fs::create_dir_all(path).unwrap();
    let temp = std::env::temp_dir().canonicalize().unwrap();
    let mut p = Some(path);
    while let Some(d) = p.filter(|d| d.starts_with(&temp) && *d != temp) {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
        p = d.parent();
    }
    path.to_path_buf()
}

fn exe(path: &Path) -> PathBuf {
    dir(path.parent().unwrap());
    std::fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path.to_path_buf()
}

fn prefix(tag: &str) -> (TempDirGuard, PathBuf) {
    let tmp = TempDirGuard::new(tag);
    let root = std::fs::canonicalize(&tmp.path).unwrap().join("brew");
    (tmp, dir(&root))
}

fn cellar(prefix: &Path, formula: &str, version: &str) -> PathBuf { prefix.join("Cellar").join(formula).join(version) }

fn link_opt(prefix: &Path, formula: &str, version: &str) {
    dir(&prefix.join("opt"));
    let link = prefix.join("opt").join(formula);
    let _ = std::fs::remove_file(&link);
    symlink(format!("../Cellar/{formula}/{version}"), link).unwrap();
}

fn command(host_exe: &Path) -> String {
    let doc: Value = serde_json::from_str(&stop_config_for_exe("claude-code", host_exe).unwrap()).unwrap();
    doc["hooks"]["Stop"][0]["hooks"][0]["command"].as_str().unwrap().to_owned()
}

fn expect(path: &Path) -> String { format!("{} hook stop --host claude-code", path.display()) }

#[test]
fn a_cellar_binary_is_replaced_by_the_stable_opt_path() {
    let (_tmp, p) = prefix("stable_pos");
    let real = exe(&cellar(&p, "goodfence", "0.14.0").join("bin/goodfence"));
    link_opt(&p, "goodfence", "0.14.0");
    let stable = p.join("opt/goodfence/bin/goodfence");
    assert_eq!(command(&real), expect(&stable));
    assert_eq!(command(&stable), expect(&stable), "naming the opt path directly gives the same line, not the Cellar target");
}

#[test]
fn the_stable_path_survives_an_upgrade_and_cleanup() {
    let (_tmp, p) = prefix("stable_upgrade");
    let old = exe(&cellar(&p, "goodfence", "0.14.0").join("bin/goodfence"));
    link_opt(&p, "goodfence", "0.14.0");
    let written = command(&old);
    exe(&cellar(&p, "goodfence", "0.15.0").join("bin/goodfence"));
    link_opt(&p, "goodfence", "0.15.0");
    std::fs::remove_dir_all(cellar(&p, "goodfence", "0.14.0")).unwrap(); // brew cleanup
    let stable = p.join("opt/goodfence/bin/goodfence");
    assert_eq!(written, expect(&stable));
    assert_eq!(command(&stable), written, "the line written before the upgrade still resolves and verifies afterwards");
    assert!(stop_config_for_exe("codex", &old).is_err(), "the pinned Cellar path really is gone");
}

#[test]
fn an_opt_link_to_another_version_keeps_the_cellar_path() {
    let (_tmp, p) = prefix("stable_other_version");
    let old = exe(&cellar(&p, "goodfence", "0.14.0").join("bin/goodfence"));
    exe(&cellar(&p, "goodfence", "0.15.0").join("bin/goodfence"));
    link_opt(&p, "goodfence", "0.15.0");
    assert_eq!(command(&old), expect(&old));
}

#[test]
fn a_missing_opt_link_keeps_the_cellar_path() {
    let (_tmp, p) = prefix("stable_missing");
    let real = exe(&cellar(&p, "goodfence", "0.14.0").join("bin/goodfence"));
    assert_eq!(command(&real), expect(&real));
    dir(&p.join("opt"));
    symlink("../Cellar/goodfence/9.9.9", p.join("opt/goodfence")).unwrap(); // dangling
    assert_eq!(command(&real), expect(&real));
}

#[test]
fn a_binary_outside_the_goodfence_cellar_layout_is_untouched() {
    let (_tmp, p) = prefix("stable_layout");
    let other = exe(&cellar(&p, "someformula", "1.0").join("bin/goodfence"));
    exe(&p.join("opt/someformula/bin/goodfence"));
    link_opt(&p, "goodfence", "1.0"); // dangling or unrelated: the formula name does not match
    assert_eq!(command(&other), expect(&other));
    let plain = exe(&p.join("elsewhere/goodfence"));
    assert_eq!(command(&plain), expect(&plain));
    let deep = exe(&cellar(&p, "goodfence", "0.14.0").join("libexec/bin/goodfence"));
    link_opt(&p, "goodfence", "0.14.0");
    assert_eq!(command(&deep), expect(&deep), "only <version>/bin/<name> qualifies");
    let sbin = exe(&cellar(&p, "goodfence", "0.14.0").join("sbin/goodfence"));
    assert_eq!(command(&sbin), expect(&sbin));
}

#[test]
fn a_copy_or_alias_with_a_different_identity_is_not_trusted() {
    let (_tmp, p) = prefix("stable_copy");
    let real = exe(&cellar(&p, "goodfence", "0.14.0").join("bin/goodfence"));
    // `opt/goodfence` is a real directory holding a copy: same bytes, different inode and canonical path.
    let copy = exe(&p.join("opt/goodfence/bin/goodfence"));
    assert_eq!(command(&real), expect(&real));
    assert_eq!(command(&copy), expect(&copy));
    // A hard link shares the inode but not the canonical path, so it is not the same install either.
    std::fs::remove_file(&copy).unwrap();
    std::fs::hard_link(&real, &copy).unwrap();
    assert_eq!(command(&real), expect(&real));
}

#[test]
fn an_unsafe_target_still_fails_closed() {
    let (_tmp, p) = prefix("stable_unsafe");
    let real = exe(&cellar(&p, "goodfence", "0.14.0").join("bin/goodfence"));
    link_opt(&p, "goodfence", "0.14.0");
    // The target itself is group/world writable: the verified-path rules still apply, so the whole request fails
    // exactly as it did before N8 (no silent fallback to something less strict).
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o757)).unwrap();
    assert!(stop_config_for_exe("claude-code", &real).is_err());
}
