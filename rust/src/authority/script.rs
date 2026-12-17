#![forbid(unsafe_code)]
//! Frozen v0.13.0 script scanner contract shared by Bash, PowerShell, and wiring shards.

use crate::facts_types::Statement;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScriptConfig {
    pub gate_commands: Vec<String>,
    pub source_roots: Vec<String>,
    pub allow_suppressions: Vec<String>,
    pub function_warn_lines: Option<u32>,
    pub function_fail_lines: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Match {
    None,
    One(String),
    Many,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionSpan {
    pub name: String,
    pub line: u32,
    pub end_line: u32,
    pub body_tokens: u32,
    pub statements: Vec<Statement>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SuppressionHit {
    pub line: u32,
    pub kind: String,
    pub lint: String,
    pub target: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BypassHit {
    pub line: u32,
    pub kind: String,
    pub gate: String,
    pub enclosing_function: String,
    pub statement: String,
    pub rule: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EdgeStatus {
    #[default]
    Resolved,
    External,
    Unresolved,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportEdge {
    pub line: u32,
    pub raw: String,
    pub kind: String,
    pub target: Option<String>,
    pub status: EdgeStatus,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParseLimit {
    pub cause: String,
    pub line: u32,
    pub rule: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptFacts {
    pub functions: Vec<FunctionSpan>,
    pub suppressions: Vec<SuppressionHit>,
    pub bypasses: Vec<BypassHit>,
    pub edges: Vec<ImportEdge>,
    pub limit: Option<ParseLimit>,
    pub line_count: u32,
    pub token_count: u32,
}

#[cfg(test)]
#[path = "../../../tests/ng/S/native_script.rs"]
mod native_script;

use crate::{graph::invalid, types::FenceResult};
use serde::Deserialize;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Hooks {
    pub allow_orphan_refs: Vec<String>,
}

fn valid(s: &str) -> bool {
    !s.is_empty() && s == s.trim() && !s.bytes().any(|b| b.is_ascii_control())
}

impl Hooks {
    pub(super) fn validate(&self) -> FenceResult<()> {
        for name in &self.allow_orphan_refs {
            if !valid(name)
                || !name.starts_with("refs/")
                || name.contains("..")
                || name.contains("@{")
                || name.contains([' ', '~', '^', ':', '?', '*', '[', '\\'])
                || name.ends_with('.')
                || name
                    .split('/')
                    .any(|p| p.is_empty() || p.starts_with('.') || p.ends_with(".lock"))
            {
                return Err(invalid("[hooks] allow_orphan_refs requires exact refs/* names"));
            }
        }
        Ok(())
    }
}

impl ScriptConfig {
    pub(super) fn validate(&self) -> FenceResult<()> {
        match (self.function_warn_lines, self.function_fail_lines) {
            (None, None) => {}
            (Some(a), Some(b)) if a > 0 && a <= b => {}
            _ => {
                return Err(invalid(
                    "requires both positive function limits, warn <= fail, or neither",
                ));
            }
        }
        if !self
            .gate_commands
            .iter()
            .chain(&self.allow_suppressions)
            .all(|v| valid(v))
        {
            return Err(invalid("expected nonempty script policy strings"));
        }
        for root in &self.source_roots {
            if !valid(root)
                || root.contains(['\\', ':', '*', '?', '[', ']'])
                || root != "." && root.split('/').any(|p| matches!(p, "" | "." | ".."))
            {
                return Err(invalid("source_roots must be repository-relative directories"));
            }
        }
        Ok(())
    }
}

use crate::facts_types::{BodyFact, FileRole};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const BYPASS: &str = "goodfence-gate-bypass-added";
pub(crate) const TRAP: &str = "goodfence-gate-trap-warn";
pub(crate) const PARSE: &str = "goodfence-parse-limit";

pub(crate) struct ScriptFile {
    pub path: String,
    pub lang: &'static str,
    pub role: FileRole,
    pub digest: String,
    pub bare_cr: bool,
    pub bodies: Vec<BodyFact>,
    pub facts: ScriptFacts,
}

impl ScriptFile {
    pub fn new(path: &str, raw: &[u8], lang: &'static str, role: FileRole, mut facts: ScriptFacts) -> Self {
        use crate::cfamily::lang_rules::{StmtFact, compute_body_digest};
        let mut bodies = Vec::new();
        let mut seen = BTreeMap::new();
        if let Some(limit) = &mut facts.limit {
            limit.rule = PARSE.into();
            facts.functions.clear();
            facts.suppressions.clear();
            facts.edges.clear();
            facts.bypasses.clear();
        }
        for hit in &mut facts.bypasses {
            if hit.rule != TRAP {
                hit.rule = BYPASS.into();
            }
        }
        for span in std::mem::take(&mut facts.functions) {
            let n = seen.entry(span.name.clone()).or_insert(0u32);
            *n += 1;
            let mut symbol = format!("::{}", span.name);
            if *n > 1 {
                symbol.push_str(&format!("#{n}"));
            }
            let statements = span.statements;
            let rows: Vec<_> = statements
                .iter()
                .map(|s| StmtFact {
                    key8: s.key.to_be_bytes(),
                    token_count: s.weight,
                    norm_tokens: s.tokens.clone(),
                })
                .collect();
            let (clone_weight, body_digest) = compute_body_digest(&rows);
            bodies.push(BodyFact {
                symbol,
                start_line: span.line,
                end_line: span.end_line.max(span.line),
                statement_count: statements.len() as u32,
                body_tokens: span.body_tokens,
                clone_weight,
                body_digest,
                seed_hashes: statements.iter().map(|s| s.key).collect(),
                statements,
            });
        }
        let bare_cr = !raw.contains(&0)
            && std::str::from_utf8(raw).is_ok()
            && crate::cfamily::brace_replay::has_bare_cr(raw);
        Self {
            path: path.into(),
            lang,
            role,
            digest: crate::graph::sha256(raw),
            bare_cr,
            bodies,
            facts,
        }
    }
}

pub(crate) struct Paths<'a> {
    exact: BTreeSet<&'a str>,
    folded: BTreeMap<String, Match>,
}

impl<'a> Paths<'a> {
    pub fn new(paths: impl Iterator<Item = &'a str>, powershell: bool) -> Self {
        let mut exact = BTreeSet::new();
        let mut folded = BTreeMap::new();
        for path in paths {
            exact.insert(path);
            if powershell {
                folded
                    .entry(path.to_lowercase())
                    .and_modify(|v| *v = Match::Many)
                    .or_insert_with(|| Match::One(path.into()));
            }
        }
        Self { exact, folded }
    }
    pub fn lookup(&self, name: &str, powershell: bool) -> Match {
        if self.exact.contains(name) {
            return Match::One(name.into());
        }
        if powershell && let Some(value) = self.folded.get(&name.to_lowercase()) {
            return value.clone();
        }
        Match::None
    }
}

impl ImportEdge {
    pub(crate) fn form(&self, lang: &str) -> &'static str {
        let name = self.kind.to_lowercase();
        if lang == "shell" {
            "shell-source"
        } else if name.contains("using") {
            "ps-using-module"
        } else if name.contains("import") || matches!(name.as_str(), "ipmo" | "module") {
            "ps-import-module"
        } else {
            "ps-dot-source"
        }
    }
}

impl SuppressionHit {
    pub(crate) fn wide(&self) -> bool {
        matches!(self.kind.as_str(), "shellcheck-file" | "pssa-wide")
            || self.kind == "shellcheck" && (self.lint == "all" || self.lint.contains('-'))
    }
}

/// Cancel identical files one-to-one before comparing path-local coverage.
pub(crate) fn unpaired<'a>(
    before: &'a [ScriptFile],
    after: &'a [ScriptFile],
    lang: &str,
) -> (BTreeMap<&'a str, &'a ScriptFacts>, BTreeMap<&'a str, &'a ScriptFacts>) {
    let mut old = BTreeMap::new();
    // A manifest renamed to an executable script must still undergo its first gate check.
    let executable = |f: &&ScriptFile| f.lang == lang && f.role != FileRole::Manifest;
    let mut new: BTreeMap<_, _> = after
        .iter()
        .filter(executable)
        .map(|f| (f.path.as_str(), f))
        .collect();
    let mut by_digest: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for f in before.iter().filter(executable) {
        if new.get(f.path.as_str()).is_some_and(|g| g.digest == f.digest) {
            new.remove(f.path.as_str());
            continue;
        }
        old.insert(f.path.as_str(), &f.facts);
        by_digest.entry(&f.digest).or_default().push(f.path.as_str());
    }
    let new = new
        .into_iter()
        .filter_map(|(name, f)| {
            if let Some(path) = by_digest.get_mut(&f.digest).and_then(Vec::pop) {
                old.remove(path);
                None
            } else {
                Some((name, &f.facts))
            }
        })
        .collect();
    (old, new)
}

type Rows<'a> = BTreeMap<&'a str, &'a ScriptFacts>;
fn bypasses<'a>(rows: &Rows<'a>) -> impl Iterator<Item = ((&'a str, &'a str, &'a str, &'a str), &'a BypassHit)> {
    rows.iter().flat_map(|(&p, f)| {
        f.bypasses
            .iter()
            .filter(|h| h.rule != TRAP)
            .map(move |h| ((p, h.enclosing_function.as_str(), h.kind.as_str(), h.gate.as_str()), h))
    })
}

pub(crate) fn additions<'a>(before: &Rows<'a>, after: &Rows<'a>) -> Vec<(&'a str, &'a BypassHit)> {
    let mut existing: BTreeMap<_, BTreeMap<_, usize>> = BTreeMap::new();
    for (key, hit) in bypasses(before) {
        *existing.entry(key).or_default().entry(&hit.statement).or_default() += 1;
    }
    let mut pending = Vec::new();
    for (key, hit) in bypasses(after) {
        let bucket = existing.entry(key).or_default();
        if let Some(count) = bucket.get_mut(&hit.statement) {
            *count -= 1;
            if *count == 0 {
                bucket.remove(&hit.statement);
            }
        } else {
            pending.push((key, hit));
        }
    }
    pending.retain(|(key, _)| {
        let bucket = existing.get_mut(key).expect("candidate bucket");
        if let Some(mut e) = bucket.last_entry() {
            *e.get_mut() -= 1;
            if *e.get() == 0 {
                e.remove();
            }
            false
        } else {
            true
        }
    });
    let mut moves = BTreeMap::<_, usize>::new();
    for ((_, _, kind, gate), bucket) in existing {
        for (statement, n) in bucket {
            if !statement.is_empty() {
                *moves.entry((kind, gate, statement)).or_default() += n;
            }
        }
    }
    let mut added = vec![];
    for ((path, _, kind, gate), hit) in pending {
        let n = moves.entry((kind, gate, &hit.statement)).or_default();
        if *n > 0 {
            *n -= 1;
        } else {
            added.push((path, hit));
        }
    }
    added
}
