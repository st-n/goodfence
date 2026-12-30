#![forbid(unsafe_code)]
//! Frozen v0.13.0 script scanner contract shared by Bash, PowerShell, and wiring shards.

use crate::{cfamily::reach::{Line, TO_THE_END, lines}, facts_types::Statement, git::raw::BareCr};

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
    /// The first line behind the command or the function that it silences, 0 if nobody knows.
    pub end: u32,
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

use crate::{policy_values as values, types::FenceResult};
use serde::Deserialize;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Hooks {
    pub allow_orphan_refs: Vec<String>,
}

impl Hooks {
    pub(super) fn validate(&self) -> FenceResult<()> {
        const KEY: &str = "hooks.allow_orphan_refs";
        values::list(KEY, &self.allow_orphan_refs, false, |key, name| {
            values::text(key, name)?;
            if !name.starts_with("refs/")
                || name.contains("..")
                || name.contains("@{")
                || name.contains([' ', '~', '^', ':', '?', '*', '[', '\\'])
                || name.ends_with('.')
                || name
                    .split('/')
                    .any(|p| p.is_empty() || p.starts_with('.') || p.ends_with(".lock"))
            {
                return Err(values::refuse(key, format!("{name:?} is no full name of a ref"), "write it in full, such as `refs/heads/gh-pages`"));
            }
            Ok(())
        })
    }
}

impl ScriptConfig {
    pub(super) fn validate(&self, table: &str) -> FenceResult<()> {
        match (self.function_warn_lines, self.function_fail_lines) {
            (None, None) => {}
            (Some(a), Some(b)) if a > 0 && a <= b => {}
            (None, Some(_)) => {
                return Err(values::refuse(
                    &format!("{table}.function_fail_lines"),
                    "needs `function_warn_lines` beside it",
                    "add `function_warn_lines` (above 0 and not above `function_fail_lines`), or remove `function_fail_lines`",
                ));
            }
            (Some(_), None) => {
                return Err(values::refuse(
                    &format!("{table}.function_warn_lines"),
                    "needs `function_fail_lines` beside it",
                    "add `function_fail_lines` (at least `function_warn_lines`), or remove `function_warn_lines`",
                ));
            }
            _ => {
                return Err(values::refuse(
                    &format!("{table}.function_warn_lines"),
                    "must be above 0 and not above `function_fail_lines`",
                    "set both, or neither",
                ));
            }
        }
        values::list(&format!("{table}.gate_commands"), &self.gate_commands, false, values::text)?;
        values::list(&format!("{table}.allow_suppressions"), &self.allow_suppressions, false, values::text)?;
        values::list(&format!("{table}.source_roots"), &self.source_roots, false, values::directory)
    }
}

use crate::facts_types::{BodyFact, FileRole};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const BYPASS: &str = "goodfence-gate-bypass-added";
pub(crate) const TRAP: &str = "goodfence-gate-trap-warn";
pub(crate) const PARSE: &str = "goodfence-parse-limit";

#[derive(Clone)]
pub(crate) struct ScriptFile {
    pub path: String,
    pub lang: &'static str,
    pub role: FileRole,
    pub digest: String,
    pub bare_cr: bool,
    pub bodies: Vec<BodyFact>,
    /// The lines without the comments.
    pub code: Vec<Line>,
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
                    norm_tokens: s.tokens.iter().map(str::to_owned).collect(),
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
        for hit in facts.suppressions.iter_mut().filter(|hit| hit.end == 0) {
            let inner = bodies.iter().filter(|body| (body.start_line..=body.end_line).contains(&hit.line)).max_by_key(|body| body.start_line);
            hit.end = inner.map_or(TO_THE_END, |body| body.end_line + 1);
        }
        let text = String::from_utf8_lossy(raw);
        let words = text.lines().zip(1..).filter(|(line, _)| !line.trim_start().starts_with('#'));
        let code = lines(words.flat_map(|(line, number)| line.split_whitespace().map(move |word| (number, word))));
        let bare_cr = BareCr::of(raw).is_in_text(true);
        Self {
            path: path.into(),
            lang,
            role,
            digest: crate::graph::sha256(raw),
            bare_cr,
            bodies,
            code,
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
    /// In how many ways it reaches further than one code in one place.
    pub(crate) fn reach(&self) -> u64 {
        let whole = matches!(self.kind.as_str(), "shellcheck-file" | "pssa-wide");
        u64::from(whole) + u64::from(self.is_group())
    }
    /// The code of a shell script may be a range, the name of a PowerShell rule a pattern.
    pub(crate) fn is_group(&self) -> bool {
        if self.kind.starts_with("pssa") { self.lint.contains('*') } else { self.lint == "all" || self.lint.contains('-') }
    }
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
