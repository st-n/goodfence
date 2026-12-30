#![forbid(unsafe_code)]
//! Findings in words, for `check` and for the Stop hook. JSON keeps the exact fields; this is for people.

use super::types::MOVED;
use std::borrow::Cow;

/// Why a file cannot be read, for the codes that a finding carries.
pub(crate) fn cause(code: &str) -> Option<&'static str> {
    Some(match code {
        "manifest-syntax" => "its JSON or TOML is broken",
        "yaml-anchor" | "yaml-alias" | "yaml-merge-key" => "it uses YAML anchors",
        "yaml-encoding" => "it has characters or line ends that goodfence does not read",
        "yaml-duplicate-key" => "it has the same key twice",
        "yaml-multi-doc" => "it holds more than one YAML document",
        "yaml-nesting" | "shell-nesting" => "it is nested too deeply",
        "yaml-size-limit" => "it is too large",
        "yaml-tab-indent" => "it is indented with tabs",
        "yaml-tag" => "it uses YAML tags",
        "yaml-syntax" => "its YAML is broken or unusual",
        "workflow-dynamic-command" => "it puts together a command only when it runs",
        "workflow-dynamic-uses" => "it chooses an action only when it runs",
        "workflow-invalid-structure" => "it is not built like a GitHub workflow",
        "workflow-unknown-shell" => "it uses a shell that goodfence does not know",
        _ if code.starts_with("shell-unterminated") || code == "shell-unbalanced" => "a quote or bracket in a script is never closed",
        _ => return None,
    })
}

/// The measured value beside the expected one, with the place inside the file only if it says more than the file.
pub(crate) fn what(file: &str, symbol: &str, expected: &str, actual: &str) -> String {
    let (lead, code) = actual.strip_prefix("not checked: ").map_or(("", actual), |code| ("not checked: ", code));
    if let Some(cause) = cause(code) {
        format!("{lead}{cause} ({code}), expected {expected}")
    } else {
        format!("{}{actual}, expected {expected}", place(file, symbol, actual))
    }
}

/// The place inside the file, if it says more than the file and the measured value.
/// The mark of a file that the rules for imports cannot read is a list for programs. It ends with the measured value and
/// has nothing that the rest of the line does not say.
pub(crate) fn place(file: &str, symbol: &str, actual: &str) -> String {
    if symbol == file || symbol == actual || symbol.starts_with("[\"") && symbol.ends_with(&format!(",\"{actual}\"]")) { String::new() } else { format!("{symbol}: ") }
}

const COPIES: &str = "One function only if the copies must change together; if it needs a switch, do not. Never join lines, drop comments, \
    move unrelated code or add an ignore to get past this.";

/// How the detail ends of a warning that an agent hears once, when it stops. Nothing is counted against the change.
pub(crate) const ONCE: &str = "it blocks nothing";
/// How the detail of copies begins that came with a folder and stop nobody.
pub(crate) const FOREIGN: &str = "this new folder looks like the code of others";

/// The detail of an ignore that has the same words as before and covers more code.
pub(crate) const REACH: &str = "an ignore covers code that it did not cover before";

/// What came with a new file and raised no number, followed by the files.
pub(crate) const CAME: &str = "the target has as many, and these came with a new file";

/// New code where an old ignore holds, followed by its places.
pub(crate) const UNSEEN: &str = "no lint looks at this new code, because an old ignore covers it; it blocks nothing";

/// How the repair begins for a comment that relaxes a type checker in its whole file.
pub(crate) const RELAXES: &str = "this line can hide errors of the type checker in the whole file";

/// How the detail ends where the law lets an owner approve a finding whose text names the owner.
pub(crate) const APPROVABLE: &str = "; an owner can approve it";
/// What follows [`APPROVABLE`] where the answer also has the line that the owner writes into a comment.
pub(crate) const BY_LINE: &str = " with its line";

/// The way to version 2 of the policy, for a change that has more than that.
pub(crate) const ALONE: &str = "Make two pull requests and merge the one with the policy first. In this one, give .goodfence/ the content that it has on the target branch";

/// Whether the text about this rule names the owner as a way out.
pub(crate) fn names_owner(rule: &str, detail: &str) -> bool {
    matches!(rule, "goodfence-ci-gate-removed" | "goodfence-cycle-new") || rule == "goodfence-layer-forbidden" && detail.contains(MOVED) || rule == "goodfence-policy-mixed" && detail == crate::gate_configs::SETTINGS || permission(rule).is_some()
}

/// The setting that permits what a rule about `Cargo.lock` found.
fn permission(rule: &str) -> Option<&'static str> {
    let kind = rule.strip_prefix("goodfence-lockfile-")?;
    super::lockfiles::PERMISSIONS.iter().find(|known| known.suffix == kind).map(|known| known.name)
}

/// Why it matters, and what to do next.
pub(crate) fn why<'a>(rule: &str, detail: &'a str) -> Cow<'a, str> {
    let (detail, has_line) = detail.strip_suffix(BY_LINE).map_or((detail, false), |detail| (detail, true));
    let (detail, by_law) = detail.strip_suffix(APPROVABLE).map_or((detail, false), |detail| (detail, true));
    let owner = if by_law && has_line {
        "commit it. Then the owner runs `goodfence accept` at a terminal, or approves it with the line that CI prints."
    } else if by_law {
        "commit it. Then the owner runs `goodfence accept` at a terminal."
    } else {
        "put that into a pull request that changes nothing else. The owner merges that one without goodfence."
    };
    let said = |way: String| Cow::Owned(format!("{}. {way}", detail.trim_end_matches('.')));
    if let Some(setting) = permission(rule) {
        return said(if by_law {
            format!("If this update should stay, {owner}")
        } else {
            format!("If this update should stay, the owner first sets `{setting} = true` in `[lockfiles.cargo]` of .goodfence/config.toml, in a \
                     pull request that changes nothing else, and after the update sets it back to `false`.")
        });
    }
    let way = match rule.strip_prefix("goodfence-").unwrap_or(rule) {
        "parse-limit" => return "goodfence cannot read this file to the end, so nobody would see a check that was taken out of it".into(),
        "file-size-warn" if detail.starts_with("approaching") => return "It comes close to the limit from which on it blocks.".into(),
        "test-surface-dropped" => {
            return "The package has fewer tests or assertions than recorded. Bring them back. If they should go, the owner first lowers the \
                    number in .goodfence/baseline.toml, in a pull request that changes nothing else."
                .into();
        }
        "test-skip-added" if detail.starts_with(crate::facts_types::RUNS_ON_SOME) => "Make sure that a machine that checks this project runs it.",
        // With `schema = 2` no reason in the file lets a skip of a test through that ran.
        "test-skip-added" if !detail.starts_with(crate::law::tests::DOES_NOT_RUN) => {
            return "A skipped test finds nothing. Let it run again, or write a reason into the skip that begins with `reproducer:`.".into();
        }
        "suppression-grown" if detail == REACH => "Put the ignore, or the comment that ends it, back to the lines that it had, or repair what the lint finds.",
        "suppression-grown" if detail.starts_with(UNSEEN) => "An old ignore covers this new code, so no lint looks at it. Look at it yourself, or write it outside of that ignore.",
        "suppression-grown" if detail.contains(CAME) => return "This ignore came with a new file. The target has as many, so it blocks nothing.".into(),
        "suppression-grown" if detail.starts_with(RELAXES) => {
            return "This line relaxes the type checker, so it can hide errors in the whole file. Take it out again and repair what the checker finds.".into();
        }
        "suppression-grown" | "script-suppression-widened" => {
            return "This mutes more lint warnings than before. Repair what the lint found and take the new suppression out again.".into();
        }
        "clone-new" if detail == "extract shared helper instead of duplicating logic" => return COPIES.into(),
        // Nobody has to make one function of these.
        "clone-new" | "policy-mixed" if detail.starts_with(FOREIGN) || detail == ALONE => return Cow::Borrowed(detail),
        "clone-new" | "clone-grown" => COPIES,
        "file-size-limit" | "file-size-warn" if rule.ends_with("limit") || detail.ends_with(ONCE) => {
            "Move out a unit with a job of its own, not a slice of lines, not a wrapper. Never join lines, drop comments, move unrelated \
             code or add an ignore. If a tool writes this file, do not edit it; the owner can leave this file out."
        }
        "gate-bypass-added" => "Let the command fail when it finds something.",
        "ci-gate-removed" if detail == crate::gate_configs::START_LOST => {
            return said(format!("Bring the start back, or let another workflow run the check that starts by itself. If it should go, {owner}"));
        }
        "ci-gate-removed" => return said(format!("Bring the step back. If it should go, {owner}")),
        "ci-required-missing" => return "The policy requires this command, and no workflow runs it. Add a step that runs it to a workflow that starts on each pull request.".into(),
        "policy-mixed" if detail == crate::gate_configs::SETTINGS => {
            return said(format!("If the task does not need this change, undo it. If it does, {owner}"));
        }
        "layer-input-integrity" if detail.starts_with("manifest-syntax") => {
            return "The rules for imports need this file, and goodfence cannot read it. Correct the mistake in it.".into();
        }
        "policy-mixed" => "Put this file into a pull request of its own.",
        "cycle-new" if by_law => {
            return said(format!("Take out one of the imports that close the circle. A renamed file counts as new. If the circle should stay, {owner}"));
        }
        "layer-forbidden" if detail.contains(MOVED) => {
            return said(format!("A renamed file counts as new. Take the import out in this change too, or give the file its old name back. If it should stay, {owner}"));
        }
        "cycle-new" => "Take out one of the imports that close the circle.",
        "bootstrap-inconsistent" => "A new policy stores no numbers: run `goodfence migrate --write`, which takes them away, then commit it.",
        _ => return Cow::Borrowed(detail),
    };
    Cow::Owned(if detail.is_empty() { way.to_owned() } else { format!("{detail}. {way}") })
}

/// How the line about files without rules begins, for `check` that writes it and the Stop hook that passes it on.
pub(crate) const NOT_JUDGED: &str = "[NOT JUDGED] ";

/// The languages of such a line without the numbers: a new file is no news, a new language is.
pub(crate) fn languages(line: &str) -> String {
    line.split(" (").map(|part| part.rsplit([',', ':', ';', ')']).next().unwrap_or(part).trim()).collect::<Vec<_>>().join("|")
}
