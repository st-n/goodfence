use super::policy::*;
use super::types::{DiffLines, EvalExtras, Finding, Outcome, non_waivable};
use crate::graph::clones::assign;
use crate::{
    graph::{LayerKey, clones::Family, sha256},
    resolvers::language,
};
use std::collections::{BTreeMap, BTreeSet};

impl Outcome {
    pub(crate) fn repair(
        proposal: &Policy,
        after: &Scan,
        day: &str,
        changed: &BTreeSet<String>,
        junit: Option<(&str, &[u8])>,
        enforce_junit: bool,
    ) -> crate::types::FenceResult<Self> {
        date(day)?;
        let empty = BTreeMap::new();
        let (checks, used) = evaluate(
            proposal,
            after,
            day,
            None,
            DiffLines { changed, added: &empty },
            EvalExtras { skips: None, junit, enforce_junit },
            true,
        );
        let notes = vec!["[OWNER REVIEW REQUIRED] policy-only repair of invalid target policy".into()];
        Ok(Self::finish(proposal, after, checks, used, notes))
    }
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
        .chain(scan.scripts.iter().flat_map(|f| {
            f.bodies
                .iter()
                .map(move |b| (format!("{}{}", f.path, b.symbol), (&f.path, b.start_line)))
        }))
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
    for (path, n) in scan
        .files
        .iter()
        .map(|f| (&f.raw_path, f.line_count))
        .chain(scan.scripts.iter().map(|f| (&f.path, f.facts.line_count)))
    {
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
    }
    for file in &scan.scripts {
        for hit in &file.facts.suppressions {
            hits.entry(scan.package(&file.path))
                .or_default()
                .push((&file.path, hit.line));
        }
    }
    for file in &scan.files {
        let path = &file.raw_path;
        let pkg = scan.package(path);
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

fn script_checks(p: &Policy, scan: &Scan, base: Option<&Scan>, out: &mut Vec<Finding>) {
    use super::script::{TRAP, additions, unpaired};
    for lang in ["shell", "powershell"] {
        let cfg = if lang == "shell" {
            &p.config.shell
        } else {
            &p.config.powershell
        };
        for file in scan.scripts.iter().filter(|f| f.lang == lang) {
            let path = &file.path;
            if let Some(limit) = &file.facts.limit {
                out.push(
                    Finding::new(
                        "parse-limit",
                        path,
                        &limit.cause,
                        "complete script scan",
                        &limit.cause,
                        "script parse limit reached",
                    )
                    .at(limit.line, path.clone()),
                );
                continue;
            }
            for (i, hit) in file.facts.bypasses.iter().enumerate().filter(|(_, h)| h.rule == TRAP) {
                let symbol = format!("{}:{}", hit.kind, hit.gate);
                out.push(
                    Finding::new(
                        "gate-trap-warn",
                        path,
                        &symbol,
                        "preserve error handling",
                        &hit.statement,
                        "check the error trap",
                    )
                    .at(hit.line, format!("{path}\0{i}"))
                    .warn(),
                );
            }
            if let (Some(warn), Some(fail)) = (cfg.function_warn_lines, cfg.function_fail_lines) {
                for b in &file.bodies {
                    let size = b.end_line - b.start_line + 1;
                    if size <= warn {
                        continue;
                    }
                    let (rule, limit) = if size > fail {
                        ("function-size-limit", fail)
                    } else {
                        ("function-size-warn", warn)
                    };
                    let symbol = format!("{path}{}", b.symbol);
                    let f = Finding::new(
                        rule,
                        path,
                        &symbol,
                        &format!("<= {limit} lines"),
                        &format!("{size} lines"),
                        "split the script function",
                    )
                    .at(b.start_line, symbol);
                    out.push(if size > fail { f } else { f.warn() });
                }
            }
        }
        let Some(before) = base else { continue };
        let prior = scan.prior_scripts.as_deref().unwrap_or(&before.scripts);
        let (old, new) = unpaired(prior, &scan.scripts, lang);
        for (&path, facts) in &new {
            let mut seen: BTreeSet<_> = old
                .get(path)
                .into_iter()
                .flat_map(|f| &f.suppressions)
                .filter(|s| s.wide())
                .map(|s| (&s.kind, &s.lint))
                .collect();
            for s in &facts.suppressions {
                if s.wide() && !cfg.allow_suppressions.contains(&s.lint) && seen.insert((&s.kind, &s.lint)) {
                    let symbol = format!("{}:{}", s.kind, s.lint);
                    out.push(
                        Finding::new(
                            "script-suppression-widened",
                            path,
                            &symbol,
                            "no wider suppression",
                            &s.lint,
                            "script suppression coverage increased",
                        )
                        .at(s.line, format!("{path}\0{}\0{}", s.kind, s.lint)),
                    );
                }
            }
        }
        for (i, (path, hit)) in additions(&old, &new).into_iter().enumerate() {
            let symbol = format!("{}:{}", hit.kind, hit.gate);
            out.push(
                Finding::new(
                    "gate-bypass-added",
                    path,
                    &symbol,
                    "preserve gate failure",
                    &hit.statement,
                    "script masks a gate failure",
                )
                .at(hit.line, format!("{path}\0{}\0{symbol}\0{i}", hit.enclosing_function)),
            );
        }
    }
}

pub(super) fn evaluate(
    p: &Policy,
    scan: &Scan,
    day: &str,
    base: Option<&Scan>,
    diff: DiffLines<'_>,
    extras: EvalExtras<'_>,
    state: bool,
) -> (Vec<Finding>, Vec<String>) {
    let mut out = vec![];
    let mut notes = vec![];
    structural(p, scan, &mut out, state);
    script_checks(p, scan, base, &mut out);
    super::test_integrity::evaluate_test_floors(p, scan, &mut out);
    if let Some(before) = base {
        super::skips::evaluate_skips(&p.config, scan, before, diff, extras.skips, &mut out);
        super::test_integrity::evaluate_diff_gutted(before, scan, extras.skips, diff.changed, &mut out);
    }
    if extras.enforce_junit {
        super::test_integrity::evaluate_junit(p, scan, extras.junit, &mut out);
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
