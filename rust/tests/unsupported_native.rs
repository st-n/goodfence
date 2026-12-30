#![allow(clippy::disallowed_methods)] // Drives the real binary.
//! The one stable line that a command gets which there is not.

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_goodfence");
const TAIL: &str = ": there is no such command, `goodfence --help` names all of them\n";

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(BIN).args(args).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

#[test]
fn unported_commands_print_one_stable_line_and_exit_2() {
    for cmd in ["baseline", "waivers"] {
        let (code, out, err) = run(&[cmd, "--anything"]);
        assert_eq!((code, out.as_str(), err.as_str()), (2, "", format!("goodfence-unsupported-native: {cmd}{TAIL}").as_str()));
    }
}

#[test]
fn a_removed_command_says_what_to_do_instead() {
    for cmd in ["policy", "rekey", "variant", "waive"] {
        let (code, out, err) = run(&[cmd, "--anything"]);
        assert_eq!((code, out.as_str()), (2, ""), "{cmd}");
        let instead = err.strip_prefix(&format!("goodfence {cmd}: this command is gone. ")).unwrap_or_else(|| panic!("{err}"));
        assert!(instead.trim_end().len() > 40 && err.matches('\n').count() == 1, "{err}");
    }
}

#[test]
fn the_command_name_is_neutralized_before_display() {
    let (code, out, err) = run(&["x\u{1b}[31my\nnext"]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(!err.contains('\u{1b}') && err.matches('\n').count() == 1, "{err:?}");
    assert!(err.starts_with("goodfence-unsupported-native: ") && err.ends_with(TAIL), "{err:?}");
}

#[test]
fn only_the_known_form_of_skills_is_carried_out() {
    for args in [&["skills"][..], &["skills", "remove"], &["skills", "install", "--force"]] {
        let (code, _, err) = run(args);
        assert_eq!((code, err.as_str()), (2, "goodfence skills: there is only `goodfence skills install`; see `goodfence skills --help`\n"));
    }
    let (code, out, _) = run(&["skills", "--help"]);
    assert!(code == 0 && out.contains("goodfence skills install [--dry-run]"), "{out}");
}
