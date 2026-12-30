//! Every rule that a report can name, with what it means. SARIF, `bug-report` and the local counts take them from here.
use Level::{Error, Warning};
use Yes::{Change, Finding, Settings};

/// How a rule reports by itself. A single finding can be milder, when the change did not bring it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Error,
    Warning,
}

/// What an owner says yes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Yes {
    /// This finding alone, whatever else the change gets later.
    Finding,
    /// The whole change, because the finding does not hold all that it is about, or something could not be read.
    Change,
    /// The whole change, because a check gets weaker. The file has to be one that can be read.
    Settings,
}

#[derive(Debug)]
pub struct Rule {
    /// As every report prints it.
    pub name: &'static str,
    pub level: Level,
    pub yes: Yes,
    pub text: &'static str,
}

/// The rule with this name, also without `goodfence-` in front, as 0.18.0 wrote it in a bug report.
pub fn find(name: &str) -> Option<&'static Rule> {
    let short = |full: &'static str| full.strip_prefix(PREFIX);
    RULES.iter().find(|rule| rule.name == name || short(rule.name) == Some(name))
}

include!(concat!(env!("OUT_DIR"), "/error_codes.rs"));

/// Any rule or error code that a command can print, also without `goodfence-` in front.
pub fn named(name: &str) -> Option<&'static str> {
    CODES.iter().copied().find(|code| *code == name || code.strip_prefix(PREFIX) == Some(name))
}

const PREFIX: &str = "goodfence-";

const fn error(name: &'static str, yes: Yes, text: &'static str) -> Rule {
    Rule { name, level: Error, yes, text }
}

const fn warning(name: &'static str, yes: Yes, text: &'static str) -> Rule {
    Rule { name, level: Warning, yes, text }
}

/// Sorted by name. A name never changes and never goes: old reports, waivers and alerts still carry it.
pub static RULES: [Rule; 66] = [
    error("goodfence-bare-cr", Change, "File has a carriage return without a line feed, which can hide code from a reader"),
    error("goodfence-baseline-invalid", Change, "Policy file is missing, malformed or inconsistent"),
    error("goodfence-binary-sha256", Change, "Program file does not have its recorded SHA-256"),
    error("goodfence-bootstrap-inconsistent", Change, "First policy does not record what the repository contains"),
    error("goodfence-ci-gate-removed", Settings, "CI workflow, Makefile, or package.json removed a gate"),
    error("goodfence-ci-reach-narrowed", Settings, "CI check runs on fewer files or in fewer cases than before"),
    error("goodfence-ci-required-missing", Settings, "Required CI command is not invoked by any active workflow step"),
    error("goodfence-clone-grown", Finding, "Recorded duplicate code grew"),
    error("goodfence-clone-new", Finding, "New code duplicates other code"),
    warning("goodfence-compression-unavailable", Change, "Compression comparison unavailable or incomplete"),
    warning("goodfence-csharp-using-unexplained", Finding, "New C# using has no known namespace declaration or package"),
    warning("goodfence-cycle-cross-shard", Finding, "Packages import each other in a circle"),
    error("goodfence-cycle-new", Finding, "Modules import each other in a circle that was not there before"),
    warning("goodfence-cycle-reexport", Finding, "Rust imports form a circle only through re-exports"),
    warning("goodfence-cycle-report", Finding, "Modules of a language without a cycle gate import each other in a circle"),
    error("goodfence-detector-migration", Change, "Recorded clone families were not carried over to the current detector"),
    error("goodfence-entry-unreadable", Change, "Path cannot be read, or its name is one that not every system can store"),
    warning("goodfence-file-compression", Finding, "Changed file shows possible line compression"),
    error("goodfence-file-size-limit", Finding, "File exceeds its line limit"),
    warning("goodfence-file-size-warn", Finding, "File approaches its line limit"),
    error("goodfence-function-size-limit", Finding, "Script function exceeds its line limit"),
    warning("goodfence-function-size-warn", Finding, "Script function approaches its line limit"),
    error("goodfence-gate-bypass-added", Settings, "Script masks a gate failure"),
    warning("goodfence-gate-trap-warn", Settings, "Error trap may mask a gate failure"),
    error("goodfence-layer-debt-stale", Finding, "Recorded layer edge no longer exists"),
    error("goodfence-layer-forbidden", Finding, "Import crosses a layer boundary that the policy forbids"),
    error("goodfence-layer-input-integrity", Change, "File that a layer rule needs cannot be read completely"),
    error("goodfence-layer-unresolved", Finding, "Import cannot be resolved, so a layer rule cannot judge it"),
    error("goodfence-lease-invalid", Change, "Lease cannot be used"),
    error("goodfence-lease-max-files-exceeded", Finding, "Change touches more files than its lease allows"),
    error("goodfence-lease-new-file-forbidden", Finding, "Change adds a file that its lease does not allow"),
    error("goodfence-lease-out-of-scope", Finding, "Change touches a file outside its lease"),
    error("goodfence-lockfile-checksum-changed", Finding, "Locked package has another checksum"),
    error("goodfence-lockfile-dep-added", Finding, "Locked package has a new dependency"),
    error("goodfence-lockfile-limit", Change, "Lock file is too large to compare"),
    error("goodfence-lockfile-malformed", Change, "Lock file cannot be parsed"),
    error("goodfence-lockfile-missing", Change, "Monitored lock file is missing"),
    error("goodfence-lockfile-package-added", Finding, "Lock file has a new package"),
    error("goodfence-lockfile-source-changed", Finding, "Locked package comes from another source"),
    error("goodfence-lockfile-unsupported-version", Change, "Lock file has a version that cannot be compared"),
    error("goodfence-lockfile-version-changed", Finding, "Locked package has another version"),
    error("goodfence-own-workflow", Settings, "Change of the workflows that ask for the approval of an owner"),
    error("goodfence-parse-limit", Settings, "Script could not be scanned completely"),
    warning("goodfence-parse-skipped", Change, "File could not be parsed, so clones and cycles may be incomplete"),
    error("goodfence-policy-alias", Settings, "Policy path is a link or another spelling of the real one"),
    error("goodfence-policy-drift", Settings, "Local policy is not the approved one"),
    error("goodfence-policy-invalid", Settings, "Policy of the change cannot be read"),
    error("goodfence-policy-loosened", Settings, "Change loosens the policy"),
    error("goodfence-policy-mixed", Settings, "Change loosens the policy or a protected file together with other files"),
    error("goodfence-policy-newer", Settings, "Policy needs a newer version of goodfence"),
    error("goodfence-policy-pin", Settings, "Approval of the local policy is missing or unreadable"),
    error("goodfence-script-suppression-widened", Finding, "Script lint suppression coverage increased"),
    warning("goodfence-submodule-dirty", Change, "Submodule has changes that this repository does not record"),
    error("goodfence-suppression-grown", Finding, "Package mutes more lint warnings than recorded"),
    error("goodfence-test-gutted", Change, "Test body is empty, tautological, or guarded by a constant-false branch"),
    error("goodfence-test-oracle-changed", Change, "Expected results of a test changed"),
    error("goodfence-test-oracle-touched", Change, "Oracle or golden files changed alongside non-oracle edits"),
    warning("goodfence-test-removed", Finding, "Test is gone"),
    error("goodfence-test-skip-added", Finding, "Test is skipped without a reason"),
    error("goodfence-test-surface-dropped", Finding, "Package active test or assertion count dropped below baseline floor"),
    error("goodfence-test-unexecuted", Change, "Declared active test was missing from JUnit execution report"),
    error("goodfence-test-weakened", Finding, "Test checks less than before"),
    error("goodfence-variant-stale", Change, "Signed variant no longer matches the code or its signature"),
    error("goodfence-variant-unsigned-new", Change, "New variant has no owner signature"),
    error("goodfence-waiver-expired", Change, "Waiver has expired"),
    warning("goodfence-waiver-unused", Change, "Waiver matches no finding"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, fs, path::Path};

    #[test]
    fn each_rule_has_one_name_and_a_text_of_its_own() {
        assert!(RULES.windows(2).all(|pair| pair[0].name < pair[1].name), "sorted, and no name twice");
        assert_eq!(RULES.iter().map(|rule| rule.text).collect::<BTreeSet<_>>().len(), RULES.len());
        for rule in &RULES {
            assert!(rule.name.starts_with(PREFIX) && !rule.text.is_empty() && !rule.text.ends_with('.'), "{rule:?}");
        }
        assert_eq!(find("clone-new").unwrap().name, "goodfence-clone-new");
        assert_eq!(find("goodfence-clone-new").unwrap().name, "goodfence-clone-new");
        assert!(find("goodfence-goodfence-clone-new").is_none() && find("").is_none() && find("goodfence-").is_none());
        assert_eq!(named("goodfence-target-missing"), Some("goodfence-target-missing"));
        assert_eq!(named("target-missing"), Some("goodfence-target-missing"));
        assert_eq!(named("goodfence-unsupported-native"), Some("goodfence-unsupported-native"));
    }

    /// Names of rules as they stand in the code that makes findings.
    fn named_in(folder: &Path, names: &mut BTreeSet<String>) {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                named_in(&path, names);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let code = fs::read_to_string(&path).unwrap();
                let code = code.split("#[cfg(test)]").next().unwrap();
                for made in code.split("Finding::new(").skip(1) {
                    let name = made.trim_start().strip_prefix('"').and_then(|rest| rest.split_once('"'));
                    names.extend(name.map(|(name, _)| format!("{PREFIX}{name}")));
                }
                // Other records have a field `rule` too, for marks that no report prints.
                let fields = code.split("Finding {").skip(1).filter_map(|made| made.split('}').next()?.split_once("rule: \"goodfence-"));
                let problems = code.split("Problem {").skip(1).filter_map(|made| made.split('}').next()?.split_once("rule: \"goodfence-"));
                let of_policy = code.split("policy_finding(\"").skip(1).filter_map(|rest| rest.split_once('"'));
                names.extend(of_policy.map(|(name, _)| format!("{PREFIX}{name}")));
                let constants = code.split("const RULE").skip(1).filter_map(|made| made.lines().next()?.split_once("\"goodfence-"));
                for (_, rest) in fields.chain(problems).chain(constants) {
                    names.extend(rest.split_once('"').map(|(name, _)| format!("{PREFIX}{name}")));
                }
            }
        }
    }

    #[test]
    fn no_finding_is_made_for_a_rule_that_is_not_listed() {
        let mut names = BTreeSet::new();
        named_in(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut names);
        assert!(names.len() > 25, "{names:?}");
        let unknown: Vec<_> = names.iter().filter(|name| find(name).is_none()).collect();
        assert!(unknown.is_empty(), "not in `RULES`: {unknown:?}");
    }

    #[test]
    fn every_printed_error_code_is_accepted_by_named() {
        for rule in &RULES {
            assert_eq!(named(rule.name), Some(rule.name), "{}", rule.name);
            assert_eq!(named(rule.name.strip_prefix(PREFIX).unwrap()), Some(rule.name), "{}", rule.name);
        }
        for code in [
            "goodfence-approval",
            "goodfence-object-missing",
            "goodfence-object-too-large",
            "goodfence-walk-symlink",
            "goodfence-checker-crash",
            "goodfence-atomic-rename",
            "goodfence-ace",
            "goodfence-link",
        ] {
            let short = code.strip_prefix(PREFIX).unwrap();
            assert_eq!(named(code), Some(code), "{code}");
            assert_eq!(named(short), Some(code), "{short}");
        }
        let made_up = format!("{PREFIX}not-in-sources");
        for bad in ["", "goodfence-", "made-up", made_up.as_str(), "goodfence-Target-Missing", "Target-Missing", "goodfence-a/b", "../secret.py", "src/lib.rs"] {
            assert_eq!(named(bad), None, "must refuse {bad:?}");
        }
        let mut printed = BTreeSet::new();
        fn walk(dir: &Path, out: &mut BTreeSet<String>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, out);
                    continue;
                }
                if path.extension().is_none_or(|ext| ext != "rs") {
                    continue;
                }
                let raw = fs::read_to_string(&path).unwrap();
                for call in raw.split("FenceError::new(").skip(1) {
                    let body = call.split(')').next().unwrap_or("");
                    if let Some((_, rest)) = body.split_once("\"goodfence-")
                        && let Some((tail, _)) = rest.split_once('"')
                        && !tail.is_empty()
                        && tail.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    {
                        out.insert(format!("{PREFIX}{tail}"));
                    }
                }
            }
        }
        walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut printed);
        assert!(printed.len() >= 35 && CODES.len() >= 300, "too few codes: printed={}, total={}", printed.len(), CODES.len());
        let missing: Vec<_> = printed.iter().filter(|code| named(code).is_none()).collect();
        assert!(missing.is_empty(), "refused by `named`: {missing:?}");
    }
}
