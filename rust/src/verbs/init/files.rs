#![forbid(unsafe_code)]
//! The files of a first policy. It stores no numbers: every change is compared with the target.

/// Size limits of the standard policy.
pub(super) const WARN_LINES: u32 = 1200;
pub(in crate::verbs) const FAIL_LINES: u32 = 2500;

/// The hook compares policy bytes with the commit, so Git must never convert their line ends.
pub(super) const ATTRIBUTES: (&str, &str) = (crate::authority::ATTRIBUTES, "* -text\n");

/// `target` must be free of quotes, backslashes and control characters.
pub(in crate::verbs) fn config(target: &str, fail_lines: u32, local: bool) -> String {
    let mode = if local { "mode = \"local\"\n" } else { "" };
    format!(
        r#"schema = 2
{mode}target = "{target}"
languages = "auto"
# Nothing in a folder with one of these names is checked.
exclude_dirs = [".git", "node_modules", "__pycache__", ".venv"]

[size]
warn_lines = {WARN_LINES}
fail_lines = {fail_lines}

[tests]
# A deleted test is only told. With "block" it needs the owner.
removed = "notice"
"#
    )
}
