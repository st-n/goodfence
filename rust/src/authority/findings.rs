use super::policy::*;
use crate::graph::clones::assign;
use crate::{
    graph::{LayerKey, clones::Family, sha256},
    resolvers::language,
};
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
    fn at(mut self, line: u32, anchor: String) -> Self {
        self.line = line;
        self.anchor = anchor;
        self
    }
    fn warn(mut self) -> Self {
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

fn clone_checks(p: &Policy, scan: &Scan, out: &mut Vec<Finding>) {
    let mut signed = vec![];
    for (i, v) in p.variants.iter().enumerate() {
        let hit: Vec<_> = scan
            .families
            .iter()
            .filter(|f| f.members.iter().filter(|m| v.members.contains(m)).count() >= 2)
            .collect();
        let label = format!("variant[{i}] ({})", v.members[0].rsplit("::").next().unwrap());
        let total = hit.iter().map(|f| f.tokens).sum::<u64>();
        let issue = if v.signed.as_ref().is_none_or(|s| s.trim().is_empty()) {
            Some(Finding::new(
                "variant-stale",
                FILES[2],
                &label,
                "owner signature",
                "unsigned",
                "variant entry must be signed in protected target policy",
            ))
        } else if hit.is_empty() {
            Some(Finding::new(
                "variant-stale",
                FILES[2],
                &label,
                "detected clone family",
                "0 matches",
                "remove retired variant row",
            ))
        } else {
            signed.push(v);
            (total > v.tokens).then(|| {
                Finding::new(
                    "clone-grown",
                    FILES[2],
                    &label,
                    &format!("<= {}", v.tokens),
                    &total.to_string(),
                    "signed variant exceeded baseline token ceiling",
                )
            })
        };
        if let Some(issue) = issue {
            let mut m = v.members.clone();
            m.sort();
            out.push(issue.at(1, sha256(m.join("\0").as_bytes())));
        }
    }
    let head: Vec<_> = scan
        .families
        .iter()
        .filter(|f| {
            !signed
                .iter()
                .any(|v| f.members.iter().all(|m| v.members.contains(m)))
        })
        .cloned()
        .collect();
    let sites: BTreeMap<_, _> = scan
        .files
        .iter()
        .flat_map(|f| {
            f.bodies
                .iter()
                .map(move |b| (format!("{}{}", f.raw_path, b.symbol), (&f.raw_path, b.start_line)))
        })
        .collect();
    let site = |f: &Family| {
        sites
            .get(&f.members[0])
            .map_or((FILES[1], 1), |(p, l)| (p.as_str(), *l))
    };
    let mut groups = assign(&head, &p.baseline.clone_family);
    for f in groups.remove(&Vec::new()).unwrap_or_default() {
        let (path, line) = site(f);
        out.push(
            Finding::new(
                "clone-new",
                path,
                &f.id,
                "0",
                &format!("{} tokens ({} fns)", f.tokens, f.members.len()),
                "extract shared helper instead of duplicating logic",
            )
            .at(line, sha256(f.members.join("\0").as_bytes())),
        );
    }
    for r in &p.baseline.clone_family {
        let Some(hit) = groups.get(&r.members) else {
            continue;
        };
        let total = hit.iter().map(|f| f.tokens).sum::<u64>();
        if total <= r.tokens {
            continue;
        }
        let primary = hit.iter().max_by_key(|f| (f.tokens, &f.id)).unwrap();
        let (path, line) = site(primary);
        let label = if hit.len() == 1 {
            primary.id.clone()
        } else {
            format!("{} (+{} disjoint)", r.id, hit.len() - 1)
        };
        let members: Vec<_> = hit
            .iter()
            .flat_map(|f| f.members.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        out.push(
            Finding::new(
                "clone-grown",
                path,
                &label,
                &format!("<= {}", r.tokens),
                &total.to_string(),
                "clone family grew beyond baseline cap",
            )
            .at(line, sha256(members.join("\0").as_bytes())),
        );
    }
}

fn cycle_checks(p: &Policy, scan: &Scan, out: &mut Vec<Finding>) {
    let gates = p.config.cycles.gate.values();
    for (pkg, g) in &scan.resolution.packages {
        let cycles = g.components();
        let n = cycles.iter().map(Vec::len).sum::<usize>();
        let gated = gates.contains(pkg.split(':').next().unwrap());
        let cap = p.baseline.cycles.get(pkg);
        let blocked = |m: &String| cap.is_some_and(|c| c.acyclic.contains(m));
        let outside = |m: &String| {
            cap.and_then(|c| c.cyclic.as_ref())
                .is_some_and(|allowed| !allowed.contains(m))
        };
        let disallowed = cycles.iter().flatten().any(|m| !blocked(m) && outside(m));
        for group in cycles {
            let label = format!("{{{}}} ({} modules)", group.join(", "), group.len());
            let mut add = |m: &str, expected: &str, detail: &str, suffix: &str| {
                let (path, line) = g.witness(m, &group).unwrap_or((FILES[1].into(), 1));
                let sym = format!("{pkg}::{m}");
                let f = Finding::new(
                    if gated { "cycle-new" } else { "cycle-report" },
                    &path,
                    &sym,
                    expected,
                    &format!("in cycle ({label}){suffix}"),
                    detail,
                )
                .at(line, sym);
                out.push(if gated { f } else { f.warn() });
            };
            let Some(c) = cap else {
                add(
                    &group[0],
                    "acyclic",
                    &format!("new package introduces circular import/dependency: {label}"),
                    "",
                );
                continue;
            };
            for m in group.iter().filter(|m| blocked(m)) {
                add(
                    m,
                    "acyclic",
                    &format!("previously acyclic module entered cycle: {label}"),
                    "",
                );
            }
            let bad: Vec<_> = group
                .iter()
                .filter(|m| !blocked(m) && if disallowed { outside(m) } else { n > c.in_cycle })
                .cloned()
                .collect();
            if let Some(m) = bad.first() {
                let (expected, detail) = if disallowed {
                    (
                        "baseline cyclic set only".into(),
                        format!(
                            "new cyclic module(s) outside baseline cyclic set ({}): {label}",
                            bad.join(", ")
                        ),
                    )
                } else {
                    (
                        format!("in_cycle <= {}", c.in_cycle),
                        format!(
                            "newly cyclic modules exceed baseline in_cycle cap ({n} > {}): {label}",
                            c.in_cycle
                        ),
                    )
                };
                add(m, &expected, &detail, &format!(" [in_cycle={n}]"));
            }
        }
    }
    for (lang, g) in &scan.resolution.cross {
        for group in g.components() {
            let (path, line) = g.witness(&group[0], &group).unwrap_or((".".into(), 1));
            let sym = format!("{lang}::{}", group[0]);
            out.push(
                Finding::new(
                    "cycle-cross-shard",
                    &path,
                    &sym,
                    "acyclic across shards",
                    &format!("{{{}}} ({} modules)", group.join(", "), group.len()),
                    "circular dependency across scan shards",
                )
                .at(line, format!(".\0{sym}\0acyclic across shards"))
                .warn(),
            );
        }
    }
}

fn structural(p: &Policy, scan: &Scan, out: &mut Vec<Finding>, state: bool) {
    clone_checks(p, scan, out);
    cycle_checks(p, scan, out);
    let [warn, fail] = p.limits();
    let (warn, fail) = (
        warn.min(p.config.size.warn_lines),
        fail.min(p.config.size.fail_lines),
    );
    let mut hits = BTreeMap::<_, Vec<_>>::new();
    for file in &scan.files {
        let path = &file.raw_path;
        let pkg = scan.package(path);
        let n = file.line_count;
        if n > fail {
            out.push(
                Finding::new(
                    "file-size-limit",
                    path,
                    path,
                    &format!("<= {fail} lines"),
                    &format!("{n} lines"),
                    "split along real stage seams instead of growing monoliths",
                )
                .at(1, format!("{path}\0fail")),
            );
        } else if n > warn {
            out.push(
                Finding::new(
                    "file-size-warn",
                    path,
                    path,
                    &format!("<= {warn} lines"),
                    &format!("{n} lines"),
                    "approaching hard-fail file-size limit",
                )
                .at(1, format!("{path}\0warn"))
                .warn(),
            );
        }
        for d in &file.directives {
            if d.kind == "suppression" {
                hits.entry(pkg).or_default().push((path, d.line));
            }
        }
        for e in &file.errors {
            if e.cause == "parse-skipped" {
                out.push(
                    Finding::new(
                        "parse-skipped",
                        path,
                        pkg,
                        "parseable source",
                        "parsing skipped",
                        "clone and cycle analysis may be incomplete for this package",
                    )
                    .warn(),
                );
            }
            if e.cause == "jsts-loader-syntax" {
                continue;
            }
            if !e.rule.is_empty() || !p.config.rules().is_empty() {
                let symbol = crate::graph::ascii(
                    &serde_json::json!([e.rule, language(file.dialect), path, e.cause]).to_string(),
                );
                out.push(
                    Finding::new(
                        "layer-input-integrity",
                        path,
                        &symbol,
                        "valid layer input",
                        &e.cause,
                        &e.detail,
                    )
                    .at(e.line.max(1), symbol),
                );
            }
        }
        if let Some(layer_errs) = scan.resolution.layer_errors.get(path) {
            let lang = language(file.dialect);
            for (cause, line, rule_id, detail) in layer_errs {
                let symbol = crate::graph::ascii(
                    &serde_json::json!([rule_id, lang, path, cause]).to_string(),
                );
                let mut msg = if *line > 0 {
                    cause.clone()
                } else {
                    format!("file-level error ({cause})")
                };
                if !detail.is_empty() {
                    msg.push_str(": ");
                    msg.push_str(detail);
                }
                if let Some(rule) = p.config.rules().iter().find(|r| r.id == *rule_id) {
                    msg.push_str(". ");
                    msg.push_str(&rule.reason);
                }
                out.push(
                    Finding::new(
                        "layer-input-integrity",
                        path,
                        &symbol,
                        "valid layer input",
                        cause,
                        &msg,
                    )
                    .at((*line).max(1), symbol),
                );
            }
        }
    }
    for (pkg, mut sites) in hits {
        let cap = p.baseline.suppressions.get(pkg).copied().unwrap_or(0);
        sites.sort();
        if let Some(&(path, line)) = sites.get(cap) {
            out.push(
                Finding::new(
                    "suppression-grown",
                    path,
                    &format!("suppressions.{pkg}"),
                    &format!("<= {cap}"),
                    &sites.len().to_string(),
                    "lint suppression count increased above baseline ceiling",
                )
                .at(line, format!("{pkg}\0cap")),
            );
        }
    }
    let reason = |k: &LayerKey| {
        p.config
            .rules()
            .iter()
            .find(|r| r.id == k.rule)
            .map_or("", |r| r.reason.as_str())
    };
    let layers = &scan.resolution.layers;
    if scan.resolution.layer_errors.is_empty() {
        for (key, sites) in layers {
            if p.baseline.layer_edge.contains(key) {
                continue;
            }
            let (rule, expected, actual, repair) = if key.kind == "unresolved" {
                (
                    "layer-unresolved",
                    "resolved",
                    "unresolved",
                    "Resolve the dependency to a permitted owner.",
                )
            } else {
                (
                    "layer-forbidden",
                    "absent",
                    "present",
                    "Use a permitted dependency.",
                )
            };
            let line = sites.first().map_or(1, |s| s.0);
            out.push(
                Finding::new(
                    rule,
                    &key.source,
                    &key.symbol(),
                    expected,
                    actual,
                    &format!(
                        "{} {}. {repair}",
                        reason(key),
                        scan.resolution.evidence.get(key).unwrap_or(&key.target)
                    ),
                )
                .at(line, key.symbol()),
            );
        }
        if state {
            let mut lines = p
                .baseline_bytes
                .split(|&b| b == b'\n')
                .enumerate()
                .filter(|(_, s)| s.trim_ascii() == b"[[layer_edge]]")
                .map(|(i, _)| i as u32 + 1);
            for key in &p.baseline.layer_edge {
                let line = lines.next().unwrap_or(1);
                if !layers.contains_key(key) {
                    out.push(
                        Finding::new(
                            "layer-debt-stale",
                            FILES[1],
                            &key.symbol(),
                            "present",
                            "absent",
                            &format!("{} This layer edge is absent. Run goodfence accept.", reason(key)),
                        )
                        .at(line, key.symbol()),
                    );
                }
            }
        }
    }
}

/// Return 1-based line numbers added in `new` relative to `old` via Myers O(ND) diff.
/// Fails closed by marking the unmatched middle window as added if edit distance exceeds `MAX_D`.
pub(crate) fn added_line_numbers(old: &[u8], new: &[u8]) -> BTreeSet<u32> {
    let mut added = BTreeSet::new();
    if old == new || new.is_empty() {
        return added;
    }
    let old_lines: Vec<&[u8]> = old.split_inclusive(|&b| b == b'\n').collect();
    let new_lines: Vec<&[u8]> = new.split_inclusive(|&b| b == b'\n').collect();
    let mut prefix = 0usize;
    let min_len = old_lines.len().min(new_lines.len());
    while prefix < min_len && old_lines[prefix] == new_lines[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < min_len - prefix
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let a = &old_lines[prefix..old_lines.len() - suffix];
    let b = &new_lines[prefix..new_lines.len() - suffix];
    let (n, m) = (a.len(), b.len());
    if m == 0 {
        return added;
    }
    if n == 0 {
        added.extend((prefix + 1..=prefix + m).map(|l| l as u32));
        return added;
    }
    const MAX_D: usize = 2048;
    let max_d = (n + m).min(MAX_D);
    let off = max_d as isize;
    let mut v = vec![-1i32; 2 * max_d + 1];
    let mut trace: Vec<Vec<i32>> = Vec::new();
    let mut found = None;
    'search: for d in 0..=max_d {
        let d_i = d as isize;
        let mut snap = Vec::with_capacity(d + 1);
        for k in (-d_i..=d_i).step_by(2) {
            let x_init = if d == 0 {
                Some(0i32)
            } else {
                let down = (k < d_i)
                    .then(|| v[(k + 1 + off) as usize])
                    .filter(|&x| x >= 0 && (x as isize - k) <= m as isize);
                let right = (k > -d_i)
                    .then(|| v[(k - 1 + off) as usize])
                    .filter(|&x| x >= 0 && x < n as i32)
                    .map(|x| x + 1);
                match (down, right) {
                    (Some(dn), Some(rt)) => Some(if rt <= dn { dn } else { rt }),
                    (Some(dn), None) => Some(dn),
                    (None, Some(rt)) => Some(rt),
                    (None, None) => None,
                }
            };
            let Some(mut x) = x_init else {
                v[(k + off) as usize] = -1;
                snap.push(-1);
                continue;
            };
            let mut y = (x as isize - k) as usize;
            let mut xu = x as usize;
            while xu < n && y < m && a[xu] == b[y] {
                xu += 1;
                y += 1;
            }
            x = xu as i32;
            v[(k + off) as usize] = x;
            snap.push(x);
            if xu == n && y == m {
                found = Some(d);
                break 'search;
            }
        }
        trace.push(snap);
    }
    let Some(edit_d) = found else {
        added.extend((prefix + 1..=prefix + m).map(|l| l as u32));
        return added;
    };
    let mut x = n as i32;
    let mut y = m as i32;
    for d in (1..=edit_d).rev() {
        let prev = &trace[d - 1];
        let prev_d = (d - 1) as isize;
        let get = |k: isize| -> Option<i32> {
            if k < -prev_d || k > prev_d {
                return None;
            }
            let val = prev[((k + prev_d) / 2) as usize];
            (val >= 0).then_some(val)
        };
        let k = x as isize - y as isize;
        let dn = get(k + 1).filter(|&px| px <= x && (px as isize - k) <= y as isize);
        let rt = get(k - 1).filter(|&px| px < x && (px as isize + 1 - k) <= y as isize);
        let (prev_k, prev_x) = match (dn, rt) {
            (Some(px_d), Some(px_r)) => {
                if px_r < px_d {
                    (k + 1, px_d)
                } else {
                    (k - 1, px_r)
                }
            }
            (Some(px_d), None) => (k + 1, px_d),
            (None, Some(px_r)) => (k - 1, px_r),
            (None, None) => {
                added.extend((prefix + 1..=prefix + m).map(|l| l as u32));
                return added;
            }
        };
        let prev_y = (prev_x as isize - prev_k) as i32;
        if prev_k == k + 1 {
            added.insert((prefix + prev_y as usize + 1) as u32);
        }
        x = prev_x;
        y = prev_y;
    }
    added
}

pub(super) fn evaluate(
    p: &Policy,
    scan: &Scan,
    day: &str,
    base: Option<&Scan>,
    changed: &BTreeSet<String>,
    added_lines: &BTreeMap<String, BTreeSet<u32>>,
    state: bool,
) -> (Vec<Finding>, Vec<String>) {
    let mut out = vec![];
    let mut notes = vec![];
    structural(p, scan, &mut out, state);
    if let Some(before) = base {
        let mut before_sha = BTreeMap::new();
        let mut existing = BTreeMap::new();
        for f in &before.files {
            before_sha.insert(f.raw_path.as_str(), f.content_sha256.as_str());
            for d in &f.directives {
                if d.kind == "skip" {
                    *existing
                        .entry((&f.raw_path, &d.rule, &d.detail))
                        .or_insert(0usize) += 1;
                }
            }
        }
        let mut order = BTreeMap::new();
        for f in &scan.files {
            let path = &f.raw_path;
            let prior_sha = before_sha.get(path.as_str()).copied();
            let is_new_file = prior_sha.is_none();
            let content_changed =
                prior_sha.is_none_or(|sha| sha != f.content_sha256) || (is_new_file && changed.contains(path));
            let file_added = added_lines.get(path);
            for d in f.directives.iter().filter(|d| d.kind == "skip") {
                let (rule, symbol, actual) = crate::graph::skip(path, d);
                if rule == "goodfence-bare-cr" {
                    if !content_changed
                        && let Some(n) = existing.get_mut(&(path, &d.rule, &d.detail))
                        && *n > 0
                    {
                        *n -= 1;
                        continue;
                    }
                    let mut issue = Finding::new(
                        "bare-cr",
                        path,
                        path,
                        "LF or CRLF line endings",
                        actual,
                        "replace carriage returns that are not followed by a line feed",
                    );
                    issue.anchor.clear();
                    out.push(issue);
                    continue;
                }
                let unverified = matches!(
                    symbol,
                    "Python tokenization failed" | "Python unsupported coding cookie"
                );
                let hit_line = if unverified {
                    if content_changed {
                        file_added.and_then(|s| s.first().copied()).unwrap_or(1)
                    } else if let Some(n) = existing.get_mut(&(path, &d.rule, &d.detail))
                        && *n > 0
                    {
                        *n -= 1;
                        continue;
                    } else {
                        d.line
                    }
                } else {
                    let span_end = d.end_line.max(d.line);
                    let touched = if is_new_file {
                        Some(d.line)
                    } else {
                        file_added.and_then(|s| s.range(d.line..=span_end).next().copied())
                    };
                    if let Some(line) = touched {
                        line
                    } else if let Some(n) = existing.get_mut(&(path, &d.rule, &d.detail))
                        && *n > 0
                    {
                        *n -= 1;
                        continue;
                    } else {
                        d.line
                    }
                };
                let i = order.entry((path, symbol)).or_insert(0);
                let expected = if unverified || symbol.contains("only") || symbol.contains("DISABLED_") {
                    "active test"
                } else {
                    "active test (or explicit `reproducer:` reason in the skip directive)"
                };
                let detail = if unverified {
                    "cannot verify added lines for test skips"
                } else {
                    "diff adds test skip/weakening directive"
                };
                out.push(
                    Finding::new(
                        "test-skip-added",
                        path,
                        symbol,
                        expected,
                        actual,
                        detail,
                    )
                    .at(hit_line, format!("{path}\0{symbol}\0{i}")),
                );
                *i += 1;
            }
        }
    }
    for (idx, w) in p.waivers.iter().enumerate() {
        let anchor = format!("{idx}\0{}", w.id);
        if non_waivable(&w.rule) {
            out.push(
                Finding::new(
                    "baseline-invalid",
                    FILES[3],
                    &w.id,
                    "waivable rule",
                    &w.rule,
                    "rule is non-waivable",
                )
                .at(1, anchor),
            );
        } else if w.expires.as_str() < day {
            if state {
                out.push(
                    Finding::new(
                        "waiver-expired",
                        FILES[3],
                        &w.id,
                        &format!(">= {day}"),
                        &w.expires,
                        &format!("expired waiver for rule `{}`: re-tighten or renew", w.rule),
                    )
                    .at(1, anchor),
                );
            }
        } else {
            let count = out.len();
            out.retain(|f| {
                if f.hard() && w.rule == f.rule && (w.symbol == "*" || w.symbol == f.symbol) {
                    notes.push(format!(
                        "[WAIVED] {} ({}) by waiver `{}` (expires {})",
                        f.rule, f.symbol, w.id, w.expires
                    ));
                    false
                } else {
                    true
                }
            });
            if state && count == out.len() {
                out.push(
                    Finding::new(
                        "waiver-unused",
                        FILES[3],
                        &w.id,
                        "matching finding",
                        "0 matches",
                        &format!(
                            "unused waiver `{}` for rule `{}` (expires {})",
                            w.id, w.rule, w.expires
                        ),
                    )
                    .at(1, anchor)
                    .warn(),
                );
            }
        }
    }
    (out, notes)
}
