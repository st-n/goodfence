#![forbid(unsafe_code)]
//! Shared authority result and diff data types.

use super::policy::{Policy, Scan};
use crate::{facts_types::FileFacts, resolvers::language};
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
        }
    }

    pub(super) fn at(mut self, line: u32, anchor: String) -> Self {
        self.line = line;
        self.anchor = anchor;
        self
    }

    pub(super) fn warn(mut self) -> Self {
        self.severity = "WARN".into();
        self
    }

    pub fn hard(&self) -> bool {
        self.severity == "HARD FAIL"
    }

    pub fn fact(&self) -> serde_json::Value {
        let mut v = serde_json::json!(self);
        v["anchor"] = self.anchor.clone().into();
        v
    }
}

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
    pub files_by_lang: BTreeMap<String, usize>,
    pub unresolved_edges: BTreeMap<String, usize>,
}

impl Outcome {
    pub(super) fn finish(
        policy: &Policy,
        scan: &Scan,
        mut findings: Vec<Finding>,
        waived: Vec<String>,
        notices: Vec<String>,
    ) -> Self {
        findings.sort_by(|a, b| {
            (!a.hard(), &a.rule, &a.file, a.line, &a.symbol, &a.anchor).cmp(&(
                !b.hard(),
                &b.rule,
                &b.file,
                b.line,
                &b.symbol,
                &b.anchor,
            ))
        });
        findings.dedup();
        let hard_fail = findings.iter().filter(|f| f.hard()).count();
        let mut files_by_lang = BTreeMap::new();
        for f in &scan.files {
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
            files_by_lang,
            unresolved_edges,
        }
    }
}

pub fn non_waivable(rule: &str) -> bool {
    let key = rule.strip_prefix("goodfence-").unwrap_or(rule);
    ["policy-", "lease-", "lockfile-", "variant-"]
        .iter()
        .any(|prefix| key.starts_with(prefix))
        || matches!(
            key,
            "test-skip-added"
                | "test-gutted"
                | "test-surface-dropped"
                | "test-oracle-touched"
                | "test-unexecuted"
                | "gate-bypass-added"
                | "ci-gate-removed"
                | "ci-required-missing"
                | "script-suppression-widened"
                | "parse-limit"
                | "bare-cr"
                | "layer-integrity"
                | "layer-input-integrity"
                | "layer-debt-stale"
                | "waiver-expired"
                | "baseline-invalid"
                | "bootstrap-inconsistent"
                | "detector-migration"
        )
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
}

pub(crate) struct CompareScans<'a> {
    pub before: &'a Scan,
    pub after: &'a Scan,
    pub under_target: &'a Scan,
}
