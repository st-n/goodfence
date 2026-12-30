#![forbid(unsafe_code)]
//! Shared authority result and diff data types.

pub use crate::types::non_waivable;
use super::policy::{Policy, Scan};
use crate::{facts_types::{FileFacts, FileRole, RUNS_ON_SOME}, gate_configs::GateFinding, resolvers::language, types::{Problem, Unreadable}};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: String,
    pub rule: String,
    pub file: String,
    pub line: u32,
    pub symbol: String,
    pub expected: String,
    pub actual: String,
    pub detail: String,
    #[serde(skip)]
    pub anchor: String,
    /// What an approval calls it and what must stay the same for it. Empty: what the report prints.
    #[serde(skip)]
    pub words: String,
    #[serde(skip)]
    pub subject: Vec<u8>,
    /// How many of it the change holds, never a difference.
    #[serde(skip)]
    pub amount: u32,
}

/// What makes a forbidden import old although its file is new.
pub(super) const MOVED: &str = "the target has this import already, in a file that only got a new name";

/// The same, followed by the old and the new name of each file.
pub(crate) fn renamed_files(files: &[(&str, &str)]) -> String {
    let files: Vec<_> = files.iter().map(|(from, to)| format!("{} is {} now", from.escape_debug(), to.escape_debug())).collect();
    format!("{MOVED}: {}", files.join(", "))
}

impl Finding {
    pub(super) fn new(
        rule: &str,
        file: &str,
        symbol: &str,
        expected: &str,
        actual: &str,
        detail: &str,
    ) -> Self {
        Self {
            severity: "HARD FAIL".into(),
            rule: format!("goodfence-{rule}"),
            file: file.into(),
            line: 1,
            symbol: symbol.into(),
            expected: expected.into(),
            actual: actual.into(),
            detail: detail.into(),
            anchor: symbol.into(),
            words: String::new(),
            subject: vec![],
            amount: 1,
        }
    }

    pub(super) fn at(mut self, line: u32, anchor: String) -> Self {
        self.line = line;
        self.anchor = anchor;
        self
    }

    pub(crate) fn warn(mut self) -> Self {
        self.severity = "WARN".into();
        self
    }

    /// The change did not bring it, so it stays visible but stops nothing.
    pub(crate) fn settle_as_known(&mut self) {
        if non_waivable(&self.rule) {
            self.detail = format!("{}; {KNOWN_BEFORE}", self.detail);
        }
        self.severity = "WARN".into();
    }

    pub fn hard(&self) -> bool {
        self.severity == "HARD FAIL"
    }

    /// Findings in gate files block; an unreadable gate file that did not change is only a warning.
    pub(super) fn of_gates(findings: Vec<GateFinding>, unchecked: Vec<GateFinding>) -> impl Iterator<Item = Self> {
        let convert = |f: GateFinding| Self {
            severity: "HARD FAIL".into(),
            rule: f.rule,
            file: f.file,
            line: f.line,
            symbol: f.symbol,
            expected: f.expected,
            actual: f.actual,
            detail: f.detail,
            anchor: f.anchor,
            words: String::new(),
            subject: vec![],
            amount: 1,
        };
        findings.into_iter().map(convert).chain(unchecked.into_iter().map(move |f| convert(f).warn()))
    }

    /// What a language or a measurement found by itself.
    pub(crate) fn of(problem: Problem) -> Self {
        let Problem { blocks, rule, file, line, symbol, expected, actual, detail, anchor } = problem;
        let severity = if blocks { "HARD FAIL" } else { "WARN" }.into();
        Self { severity, rule, file, line, symbol, expected, actual, detail, anchor, words: String::new(), subject: vec![], amount: 1 }
    }

    pub fn fact(&self) -> serde_json::Value {
        let mut v = serde_json::json!(self);
        v["anchor"] = self.anchor.clone().into();
        v
    }
}

/// Fixed texts, so that Stop can pass them on to an agent: nothing in them comes from the repository.
pub(crate) const NOT_COMPARED: [&str; 2] = [
    "[NOT COMPARED] nothing was compared: the target is HEAD itself",
    "[NOT COMPARED] commits on this branch are not compared, only changes since the last commit: the target is HEAD itself",
];

#[derive(Debug, Serialize)]
pub struct Outcome {
    pub ok: bool,
    pub mode: String,
    pub policy_digest: String,
    pub hard_fail: usize,
    pub warn: usize,
    pub waived: Vec<String>,
    pub notices: Vec<String>,
    pub advisory: Vec<String>,
    pub findings: Vec<Finding>,
    /// Findings that an owner approved. `waived` has a line for each. The local history must not take them for repaired.
    #[serde(skip)]
    pub approved: Vec<Finding>,
    /// Findings of a push that the check on the target will stop.
    #[serde(skip)]
    pub for_ci: Vec<Finding>,
    /// Whether the text shows only the first places of each rule, with the number of all.
    #[serde(skip)]
    pub is_short: bool,
    /// Whether both sides have settings of version 1. Only the text for a person says it, so that no report changes.
    #[serde(skip)]
    pub is_older: bool,
    pub files_by_lang: BTreeMap<String, usize>,
    pub unresolved_edges: BTreeMap<String, usize>,
    /// Stands for the content of all files. Only the Stop hook asks for it, to know whether anything changed since.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tree: String,
}

/// The cause where a dependency leads to a folder without a package. Its detail names the dependency.
pub(super) const NO_PACKAGE: &str = "cargo-path-manifest";

/// These rules say that a file cannot be read in full. An edit of such a file may hide something behind the old mistake.
pub(super) const PARTLY_READ: [&str; 2] = ["goodfence-layer-input-integrity", "goodfence-parse-limit"];

/// Whether an edit of the file may hide something behind this finding. A manifest that names a folder without a package
/// is read in full, and the finding says which one.
pub(crate) fn hides_more(finding: &Finding) -> bool {
    PARTLY_READ.contains(&finding.rule.as_str()) && finding.actual != NO_PACKAGE
}

/// How the detail ends of a strict finding that is only a warning, because the change did not bring it.
const KNOWN_BEFORE: &str = "it was there before this change";

/// Whether a check may give this strict finding as a warning: the change did not bring it, or it takes no check away.
/// Without one of these reasons it lost its severity.
pub(crate) fn is_known_before(rule: &str, detail: &str) -> bool {
    detail.ends_with(KNOWN_BEFORE)
        || match rule {
            "goodfence-parse-limit" => detail == crate::gate_configs::SAME_WORKFLOW,
            "goodfence-test-skip-added" => detail.starts_with(RUNS_ON_SOME),
            "goodfence-bare-cr" => detail.ends_with(crate::review::scope::BY_FINDER),
            _ => false,
        }
}

/// The rule for a path that nobody could read or name.
pub(crate) const UNREADABLE: &str = "goodfence-entry-unreadable";

/// The rule for a submodule with changes that this repository does not record.
pub(crate) const SUBMODULE: &str = "goodfence-submodule-dirty";

impl Finding {
    /// Where it stands in a report. What a later part of a check adds goes in by the same order.
    fn place(&self) -> impl Ord + '_ {
        (!self.hard(), &self.rule, &self.file, self.line, &self.symbol, &self.anchor)
    }

    pub(crate) fn submodule(path: &str, what: &str) -> Self {
        Self::new("submodule-dirty", path, what, "a clean submodule", "changed", what).at(1, String::new()).warn()
    }
}

impl Outcome {
    /// The policy itself is the problem, so no rule was asked.
    pub(crate) fn blocked(rule: &str, file: &str, detail: &str) -> Self {
        let finding = Finding {
            severity: "HARD FAIL".into(),
            rule: rule.into(),
            file: file.into(),
            line: 1,
            symbol: file.into(),
            expected: "valid policy".into(),
            actual: detail.into(),
            detail: detail.into(),
            anchor: file.into(),
            words: String::new(),
            subject: vec![],
            amount: 1,
        };
        Self::of("team", vec![finding])
    }

    /// Findings without a scan behind them.
    pub(crate) fn of(mode: &str, findings: Vec<Finding>) -> Self {
        let mut outcome = Self {
            ok: true,
            mode: mode.into(),
            policy_digest: String::new(),
            hard_fail: 0,
            warn: 0,
            waived: vec![],
            notices: vec![],
            advisory: vec![],
            findings: vec![],
            approved: vec![],
            for_ci: vec![],
            is_short: false,
            is_older: false,
            files_by_lang: BTreeMap::new(),
            unresolved_edges: BTreeMap::new(),
            tree: String::new(),
        };
        outcome.include(findings);
        outcome
    }

    /// Adds findings that another check made.
    pub(crate) fn include(&mut self, findings: Vec<Finding>) {
        self.findings.extend(findings);
        self.recount();
    }

    /// Counts again after a change of the findings.
    fn recount(&mut self) {
        self.findings.sort_by(|a, b| a.place().cmp(&b.place()));
        self.hard_fail = self.findings.iter().filter(|f| f.hard()).count();
        self.warn = self.findings.len() - self.hard_fail;
        self.ok = self.hard_fail == 0;
    }

    /// Nothing in a check stays unseen without a word: a path that the change brought is a finding, an old one a warning.
    pub(crate) fn name_unreadable(&mut self, rows: &[Unreadable]) {
        for row in rows {
            let finding = Finding::new(&UNREADABLE["goodfence-".len()..], &row.path, &row.reason, "a file that can be checked", "unreadable", &row.reason)
                .at(1, String::new());
            self.findings.push(if row.new { finding } else { finding.warn() });
        }
        self.recount();
    }

    /// A finding that was there before in the same place and size stays visible, but stops nothing. This does not hold
    /// for a file that is read only in part and is `changed`. A lockfile that the target has in order (`moved`) is no old
    /// problem either: this branch has to take it over.
    pub(crate) fn known_before(&mut self, known: &[Finding], changed: &BTreeSet<String>, moved: &BTreeSet<String>) {
        // `a` is the one of the target.
        let same = |a: &Finding, b: &Finding| {
            (&a.rule, &a.file, &a.symbol, &a.actual) == (&b.rule, &b.file, &b.symbol, &b.actual) && (a.actual != NO_PACKAGE || a.detail == b.detail)
                && a.amount >= b.amount
        };
        for finding in &mut self.findings {
            let fixed = finding.rule.starts_with("goodfence-lockfile-") && moved.contains(&finding.file);
            let edited = hides_more(finding) && changed.contains(&finding.file);
            if finding.hard() && !fixed && !edited && known.iter().any(|k| same(k, finding)) {
                finding.settle_as_known();
            }
        }
        self.recount();
    }

    pub(super) fn finish(
        policy: &Policy,
        scan: &Scan,
        mut findings: Vec<Finding>,
        waived: Vec<String>,
        notices: Vec<String>,
    ) -> Self {
        findings.sort_by(|a, b| a.place().cmp(&b.place()));
        findings.dedup();
        let hard_fail = findings.iter().filter(|f| f.hard()).count();
        let mut files_by_lang = BTreeMap::new();
        // A manifest is read for the crates. It is no source text.
        for f in scan.files.iter().filter(|f| f.role != FileRole::Manifest) {
            let key = match language(f.dialect) {
                "swift" | "kotlin" => "mobile",
                l => l,
            };
            *files_by_lang.entry(key.into()).or_default() += 1;
        }
        for f in &scan.scripts {
            *files_by_lang.entry(f.lang.into()).or_default() += 1;
        }
        let unresolved_edges = scan
            .resolution
            .packages
            .iter()
            .filter(|(_, g)| g.unresolved > 0)
            .map(|(p, g)| (p.clone(), g.unresolved))
            .collect();
        Self {
            ok: hard_fail == 0,
            mode: policy.config.mode.clone(),
            policy_digest: policy.digest.clone(),
            hard_fail,
            warn: findings.len() - hard_fail,
            waived,
            notices,
            advisory: vec![],
            findings,
            approved: vec![],
            for_ci: vec![],
            is_short: false,
            is_older: false,
            files_by_lang,
            unresolved_edges,
            tree: String::new(),
        }
    }
}

#[derive(Default)]
pub(crate) struct ExtraSkips {
    pub head: Vec<FileFacts>,
    pub base: Vec<FileFacts>,
    pub bare_cr: BTreeSet<String>,
    pub removed_active: BTreeSet<String>,
}

#[derive(Clone, Copy)]
pub(crate) struct DiffLines<'a> {
    pub changed: &'a BTreeSet<String>,
    pub added: &'a BTreeMap<String, BTreeSet<u32>>,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct EvalExtras<'a> {
    pub skips: Option<&'a ExtraSkips>,
    pub junit: Option<(&'a str, &'a [u8])>,
    pub enforce_junit: bool,
    /// The names that the protected branch may have, from a policy without a baseline.
    pub branches: Option<&'a [String]>,
}

pub(crate) struct CompareScans<'a> {
    pub before: &'a Scan,
    pub after: &'a Scan,
    pub under_target: &'a Scan,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_strict_finding_becomes_a_warning_only_with_its_reason() {
        let strict = || Finding::new("lockfile-stale", "Cargo.lock", "Cargo.lock", "in order", "stale", "run cargo");
        let mut outcome = Outcome::blocked("goodfence-policy-mixed", "a.py", "");
        outcome.findings = vec![strict(), Finding { file: "b/Cargo.lock".into(), ..strict() }];
        outcome.known_before(&[strict()], &BTreeSet::new(), &BTreeSet::new());
        let known = outcome.findings.iter().find(|f| !f.hard()).unwrap();
        assert_eq!((outcome.ok, outcome.hard_fail, outcome.warn, known.file.as_str()), (false, 1, 1, "Cargo.lock"));
        assert!(is_known_before(&known.rule, &known.detail));
        // The severity alone says nothing, and the reason of one rule is none for another.
        assert!(!is_known_before(&strict().rule, &strict().detail));
        assert!(is_known_before("goodfence-parse-limit", crate::gate_configs::SAME_WORKFLOW));
        assert!(!is_known_before("goodfence-policy-mixed", crate::gate_configs::SAME_WORKFLOW));
    }
}
