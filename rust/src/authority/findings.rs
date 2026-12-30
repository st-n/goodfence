use crate::borders::PyText;
use super::policy::*;
use super::types::{DiffLines, EvalExtras, Finding, Outcome, non_waivable, renamed_files};
use crate::graph::clones::assign;
use crate::{
    graph::{LayerKey, clones::Family, sha256},
    resolvers::{LayerError, language, tells_errors},
};
use std::{
    cell::LazyCell,
    collections::{BTreeMap, BTreeSet},
};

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
            EvalExtras { junit, enforce_junit, ..EvalExtras::default() },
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
        let issue = if v.signed.as_ref().is_none_or(|s| s.py_trim().is_empty()) {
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
    // Names every function of the project, and almost no check has a finding that needs one.
    let sites = LazyCell::new(|| -> BTreeMap<_, _> {
        let files = scan.files.iter().map(|f| (&f.raw_path, &f.bodies));
        let scripts = scan.scripts.iter().map(|f| (&f.path, &f.bodies));
        let functions = files.chain(scripts).flat_map(|(path, bodies)| bodies.iter().map(move |b| (path, b)));
        functions.map(|(path, b)| (format!("{path}{}", b.symbol), (path, b.start_line))).collect()
    });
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

/// Pairs deleted and newly added C# files that were edited alongside a rename, matching by
/// shared code-line hashes when at least half of the lines match.
fn csharp_edited_renames<'a>(
    before: &'a Scan,
    after: &'a Scan,
    exact: &BTreeMap<&'a str, &'a str>,
) -> BTreeMap<&'a str, &'a str> {
    use crate::cfamily::reach::NO_WORD;
    use crate::facts_types::LangDialect;
    use std::cmp::Reverse;

    let before_paths: BTreeSet<&str> = before.files.iter().map(|f| f.raw_path.as_str()).collect();
    let after_paths: BTreeSet<&str> = after.files.iter().map(|f| f.raw_path.as_str()).collect();
    let exact_old: BTreeSet<&str> = exact.values().copied().collect();

    let count_lines = |code: &[(u32, u64)]| -> (BTreeMap<u64, usize>, usize) {
        let (mut counts, mut total) = (BTreeMap::new(), 0);
        for &(_, hash) in code.iter().filter(|&&(_, h)| h != NO_WORD) {
            *counts.entry(hash).or_default() += 1;
            total += 1;
        }
        (counts, total)
    };

    let deleted: Vec<_> = before
        .files
        .iter()
        .filter(|f| {
            f.dialect == LangDialect::CSharp
                && !after_paths.contains(f.raw_path.as_str())
                && !exact_old.contains(f.raw_path.as_str())
        })
        .map(|f| (f.raw_path.as_str(), count_lines(&f.reach.code)))
        .filter(|(_, (_, total))| *total > 0)
        .collect();
    let added: Vec<_> = after
        .files
        .iter()
        .filter(|f| {
            f.dialect == LangDialect::CSharp
                && !before_paths.contains(f.raw_path.as_str())
                && !exact.contains_key(f.raw_path.as_str())
        })
        .map(|f| (f.raw_path.as_str(), count_lines(&f.reach.code)))
        .filter(|(_, (_, total))| *total > 0)
        .collect();

    if deleted.is_empty() || added.is_empty() || deleted.len().max(added.len()) > 1000 {
        return BTreeMap::new();
    }
    let mut pairs = Vec::new();
    for (new_path, (new_lines, new_total)) in &added {
        for (old_path, (old_lines, old_total)) in &deleted {
            let max_total = (*new_total).max(*old_total);
            if (*new_total).min(*old_total) * 2 < max_total {
                continue;
            }
            let shared: usize = new_lines
                .iter()
                .filter_map(|(h, &n)| old_lines.get(h).map(|&m| n.min(m)))
                .sum();
            if shared * 2 >= max_total {
                pairs.push((Reverse(shared * 10_000 / max_total), Reverse(shared), *new_path, *old_path));
            }
        }
    }
    pairs.sort_unstable();
    let (mut out, mut used_old) = (BTreeMap::new(), BTreeSet::new());
    for (_, _, new_path, old_path) in pairs {
        if !out.contains_key(new_path) && used_old.insert(old_path) {
            out.insert(new_path, old_path);
        }
    }
    out
}

pub(super) fn unexplained_csharp_usings(before: &Scan, after: &Scan, changed: &BTreeSet<String>, out: &mut Vec<Finding>) {
    if after.resolution.csharp_usings.is_empty() {
        return;
    }
    let mut renames = super::policy::exact_blob_renames(&before.files, &after.files);
    if after.resolution.csharp_usings.keys().any(|file| changed.contains(file) && !before.resolution.csharp_usings.contains_key(file) && !renames.contains_key(file.as_str())) {
        renames.extend(csharp_edited_renames(before, after, &renames));
    }
    const REMEDY: &str = "if this namespace comes from a package whose name differs, add it to [layers.csharp] external_namespaces";
    for (file, names) in after.resolution.csharp_usings.iter().filter(|(file, _)| changed.contains(*file)) {
        let old_file = renames.get(file.as_str()).copied().unwrap_or(file);
        let old = before.resolution.csharp_usings.get(old_file);
        let mut newly_unexplained: BTreeMap<&str, u32> = BTreeMap::new();
        for ((space, name), line) in names {
            if let Some(line) = line.filter(|_| old.is_none_or(|prev| !prev.contains_key(&(space.clone(), name.clone())))) {
                newly_unexplained
                    .entry(name.as_str())
                    .and_modify(|first| *first = (*first).min(line))
                    .or_insert(line);
            }
        }
        for (name, line) in newly_unexplained {
            out.push(
                Finding::new(
                    "csharp-using-unexplained",
                    file,
                    name,
                    "a namespace declaration or package reference",
                    "unexplained C# using",
                    REMEDY,
                )
                .at(line, name.to_owned())
                .warn(),
            );
        }
    }
}

pub(super) fn reexport_cycles(before: &Scan, after: &Scan, out: &mut Vec<Finding>) {
    for (pkg, paths) in &after.resolution.rust_paths {
        let circles = paths.components();
        if circles.is_empty() {
            continue;
        }
        let cyclic = |graph: Option<&crate::graph::Package>| {
            graph.into_iter().flat_map(|g| g.components()).flatten().collect::<BTreeSet<_>>()
        };
        let old = cyclic(before.resolution.rust_paths.get(pkg));
        let previously_defined = cyclic(before.resolution.packages.get(pkg));
        let defined = cyclic(after.resolution.packages.get(pkg));
        for group in circles {
            let Some(member) = group.iter().find(|m| !old.contains(*m) && !defined.contains(*m)) else { continue };
            if group.iter().any(|m| defined.contains(m) && !previously_defined.contains(m)) {
                continue;
            }
            let Some((file, line)) = paths.witness(member, &group) else { continue };
            let files: BTreeSet<_> = group.iter().filter_map(|m| paths.witness(m, &group).map(|site| site.0)).collect();
            let names = files.into_iter().collect::<Vec<_>>().join(", ");
            let why = "Only re-exports close this circle, so it does not block the change.";
            let symbol = format!("{pkg}::{member}");
            let warning = Finding::new("cycle-reexport", &file, &symbol, "acyclic", &names, why);
            out.push(warning.at(line, symbol).warn());
        }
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

/// The target branch is the record of old code: a file that was over the limit there may stay, but not grow.
fn size_checks(p: &Policy, scan: &Scan, out: &mut Vec<Finding>) {
    let [warn, fail] = p.size_limits();
    for (path, n) in scan
        .files
        .iter()
        .map(|f| (&f.raw_path, f.line_count))
        .chain(scan.scripts.iter().map(|f| (&f.path, f.facts.line_count)))
    {
        let actual = format!("{n} lines");
        if n > fail {
            let prior = scan.prior_lines.get(path).copied().filter(|&lines| lines > fail);
            let (expected, detail) = match prior {
                Some(lines) if n <= lines => {
                    out.push(
                        Finding::new(
                            "file-size-warn",
                            path,
                            path,
                            &format!("<= {fail} lines"),
                            &actual,
                            "over the limit since before this change: it may stay and shrink, but not grow",
                        )
                        .at(1, format!("{path}\0warn"))
                        .warn(),
                    );
                    continue;
                }
                Some(lines) => (
                    format!("<= {lines} lines, as on the target branch"),
                    format!("the file is over the limit of {fail} lines and may not grow; move code out of it"),
                ),
                None => (
                    format!("<= {fail} lines"),
                    "split along real stage seams instead of growing monoliths".into(),
                ),
            };
            out.push(
                Finding::new("file-size-limit", path, path, &expected, &actual, &detail)
                    .at(1, format!("{path}\0fail")),
            );
        } else if n > warn {
            out.push(
                Finding::new(
                    "file-size-warn",
                    path,
                    path,
                    &format!("<= {warn} lines"),
                    &actual,
                    "approaching hard-fail file-size limit",
                )
                .at(1, format!("{path}\0warn"))
                .warn(),
            );
        }
    }
}

/// Whether a fault that no rule asks for is none of this change: its file is untouched, and it was told before.
fn is_old(error: &LayerError, base: Option<&Scan>, changed: &BTreeSet<String>) -> bool {
    let same = |old: &LayerError| (&old.path, &old.lang, &old.rule, &old.cause) == (&error.path, &error.lang, &error.rule, &error.cause);
    let was_told = base.is_none_or(|base| base.resolution.layer_errors.iter().any(same));
    error.rule.is_empty() && was_told && !changed.contains(&error.path)
}

fn layer_error(p: &Policy, error: &LayerError, is_old: bool) -> Finding {
    let LayerError { path, lang, rule, cause, line, detail } = error;
    let symbol = crate::graph::ascii(&serde_json::json!([rule, lang, path, cause]).to_string());
    let mut msg = if line.is_some() { cause.clone() } else { format!("file-level error ({cause})") };
    if !detail.is_empty() {
        msg.push_str(": ");
        msg.push_str(detail);
    }
    if let Some(rule) = p.config.rules().iter().find(|r| r.id == *rule) {
        msg.push_str(". ");
        msg.push_str(&rule.reason);
    }
    let mut finding = Finding::new("layer-input-integrity", path, &symbol, "valid layer input", cause, &msg).at(line.unwrap_or(1), symbol);
    if is_old {
        finding.settle_as_known();
    }
    finding
}

/// Every comment that mutes a linter, by package.
pub(super) fn suppression_sites(scan: &Scan) -> BTreeMap<&str, Vec<(&String, u32)>> {
    let mut hits = BTreeMap::<_, Vec<_>>::new();
    for file in &scan.scripts {
        for hit in &file.facts.suppressions {
            hits.entry(scan.package(&file.path)).or_default().push((&file.path, hit.line));
        }
    }
    for file in &scan.files {
        for d in file.directives.iter().filter(|d| d.kind == "suppression") {
            hits.entry(scan.package(&file.raw_path)).or_default().push((&file.raw_path, d.line));
        }
    }
    hits
}

/// Each file and the digest of its content.
fn digests(scan: &Scan) -> BTreeMap<&str, &str> {
    let files = scan.files.iter().map(|file| (file.raw_path.as_str(), file.content_sha256.as_str()));
    files.chain(scan.scripts.iter().map(|file| (file.path.as_str(), file.digest.as_str()))).collect()
}

/// The one file of the target that is gone and had the content of the new file `path`.
fn renamed_from<'a>([old, new]: &[BTreeMap<&'a str, &'a str>; 2], path: &str) -> Option<&'a str> {
    let digest = new.get(path).filter(|_| !old.contains_key(path))?;
    let mut gone = old.iter().filter(|(path, known)| *known == digest && !new.contains_key(*path)).map(|(path, _)| *path);
    gone.next().filter(|_| gone.next().is_none())
}

pub(super) fn structural(p: &Policy, scan: &Scan, base: Option<&Scan>, changed: &BTreeSet<String>, out: &mut Vec<Finding>, state: bool) {
    clone_checks(p, scan, out);
    cycle_checks(p, scan, out);
    size_checks(p, scan, out);
    let mut layer_errors = BTreeMap::<&str, Vec<_>>::new();
    for error in &scan.resolution.layer_errors {
        layer_errors.entry(&error.path).or_default().push(error);
    }
    for file in &scan.files {
        let path = &file.raw_path;
        let pkg = scan.package(path);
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
                    // Each file is a finding of its own; the symbol names only the package.
                    .at(1, String::new())
                    .warn(),
                );
            }
            if e.cause == "parse-skipped" || crate::resolvers::hides_imports(&e.cause) || tells_errors(file.dialect) {
                continue;
            }
            let lang = language(file.dialect);
            let is_ruled = p.config.rules().iter().any(|rule| rule.langs.iter().any(|named| named == lang));
            if !e.rule.is_empty() || is_ruled {
                let symbol = crate::graph::ascii(
                    &serde_json::json!([e.rule, lang, path, e.cause]).to_string(),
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
        for error in layer_errors.remove(path.as_str()).unwrap_or_default() {
            out.push(layer_error(p, error, is_old(error, base, changed)));
        }
    }
    // A file that no rule scans can keep a language from answering too.
    out.extend(layer_errors.into_values().flatten().map(|error| layer_error(p, error, is_old(error, base, changed))));
    for (pkg, mut sites) in suppression_sites(scan) {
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
    let digests = LazyCell::new(|| [base.unwrap_or(scan), scan].map(digests));
    // An error can be an old one that stops nothing, so it must not hide what the change adds.
    for (key, sites) in layers {
        let is_told = base.is_some_and(|base| scan.resolution.is_told_by_link(&base.resolution, key));
        if is_told || p.baseline.layer_edge.contains(key) {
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
        let from = base.and_then(|base| renamed_from(&digests, &key.source).filter(|from| base.had_import(scan, key, from)));
        let renamed = from.map_or_else(String::new, |from| format!(" {}.", renamed_files(&[(from, &key.source)])));
        let found = Finding {
            // Every import of its own counts, so a second one beside an old one is not an old one too.
            amount: sites.len() as u32,
            ..Finding::new(
                rule,
                &key.source,
                &key.symbol(),
                expected,
                actual,
                &format!(
                    "{} {}. {repair}{renamed}",
                    reason(key),
                    scan.resolution.evidence.get(key).unwrap_or(&key.target)
                ),
            )
        };
        out.push(found.at(line, key.symbol()));
    }
    if state && scan.resolution.layer_errors.is_empty() {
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
                        &format!("{} This layer edge is absent: the owner removes its row.", reason(key)),
                    )
                    .at(line, key.symbol()),
                );
            }
        }
    }
}

pub(super) fn script_checks(p: &Policy, scan: &Scan, base: Option<&Scan>, out: &mut Vec<Finding>) {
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
    structural(p, scan, base, diff.changed, &mut out, state);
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
                if f.hard() && w.covers(&f.rule, &f.symbol) {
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
