#![allow(clippy::disallowed_methods)] // Drives the real binary.
//! The one stable line every command the native binary does not implement prints (N8 wording for agents and CI).

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_goodfence");
const TAIL: &str = "; Linux/macOS: uv tool install goodfence; Windows: run goodfence inside WSL\n";

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(BIN).args(args).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

#[test]
fn unported_commands_print_one_stable_line_and_exit_2() {
    for cmd in ["init", "doctor", "attach", "waivers"] {
        let (code, out, err) = run(&[cmd, "--anything"]);
        assert_eq!((code, out.as_str(), err.as_str()), (2, "", format!("goodfence-unsupported-native: {cmd}{TAIL}").as_str()));
    }
}

#[test]
fn the_command_name_is_neutralized_before_display() {
    let (code, out, err) = run(&["x\u{1b}[31my\nnext"]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(!err.contains('\u{1b}') && err.matches('\n').count() == 1, "{err:?}");
    assert!(err.starts_with("goodfence-unsupported-native: ") && err.ends_with(TAIL), "{err:?}");
}

#[cfg(not(windows))]
#[test]
fn skills_is_only_native_on_windows() {
    let (code, _, err) = run(&["skills", "install"]);
    assert_eq!((code, err.as_str()), (2, format!("goodfence-unsupported-native: skills{TAIL}").as_str()));
}
