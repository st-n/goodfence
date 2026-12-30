use super::policy::*;
use crate::facts_types::FileRole;
use crate::graph::family_id;
use crate::{
    facts_types::FileFacts,
    graph::{LayerKey, clones::verify_ids, invalid},
    resolvers::language,
    types::FenceResult,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

/// A TOML string of ASCII characters.
pub(crate) fn quote(s: &str) -> String {
    let mut out = String::new();
    for c in serde_json::Value::String(s.into()).to_string().chars() {
        if c as u32 > 65535 {
            let _ = write!(out, "\\U{:08x}", c as u32);
        } else if c >= '\u{7f}' {
            let _ = write!(out, "\\u{:04x}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}
fn list(items: &[String]) -> String {
    items.iter().map(|s| quote(s)).collect::<Vec<_>>().join(", ")
}
pub(super) fn render([warn, fail]: [u32; 2], b: &Baseline) -> Vec<u8> {
    let mut text = format!(
        "schema = 1\ndetector = \"{TAG}\"\n\n[limits]\nwarn_lines = {warn}\nhard_fail_lines = {fail}\n"
    );
    let mut rows: Vec<_> = b.clone_family.iter().collect();
    rows.sort_by_key(|r| (std::cmp::Reverse(r.tokens), &r.id));
    for r in rows {
        let _ = writeln!(
            text,
            "\n[[clone_family]]\nid = {}\ntokens = {}\nmembers = [{}]",
            quote(&r.id),
            r.tokens,
            list(&r.members)
        );
    }
    for (pkg, c) in &b.cycles {
        let _ = writeln!(
            text,
            "\n[cycles.{}]\nmodules = {}\nin_cycle = {}\nacyclic = [{}]",
            quote(pkg),
            c.modules,
            c.in_cycle,
            list(&c.acyclic)
        );
        if let Some(xs) = &c.cyclic {
            let _ = writeln!(text, "cyclic = [{}]", list(xs));
        }
    }
    text.push_str("\n[suppressions]\n");
    for (pkg, n) in &b.suppressions {
        let _ = writeln!(text, "{} = {n}", quote(pkg));
    }
    for (pkg, t) in &b.tests {
        let _ = writeln!(
            text,
            "\n[tests.{}]\nactive_tests = {}\nassert_calls = {}",
            quote(pkg),
            t.active_tests,
            t.assert_calls
        );
    }
    for edge in b.layer_edge.iter().collect::<BTreeSet<_>>() {
        text.push_str("\n[[layer_edge]]\n");
        for (key, val) in ["rule", "lang", "source", "kind", "target"]
            .into_iter()
            .zip(edge.fields())
        {
            let _ = writeln!(text, "{key} = {}", quote(val));
        }
    }
    text.into_bytes()
}

type Paths = BTreeMap<String, String>;
fn remap(paths: &Paths, v: &str) -> String {
    paths.get(v).cloned().unwrap_or_else(|| v.into())
}
fn member(paths: &Paths, v: &str) -> String {
    let (p, rest) = v.split_once("::").unwrap_or((v, ""));
    if rest.is_empty() {
        remap(paths, p)
    } else {
        format!("{}::{rest}", remap(paths, p))
    }
}
fn signature(f: &FileFacts) -> Vec<(&str, &str, u32, u32)> {
    let mut rows: Vec<_> = f
        .bodies
        .iter()
        .map(|b| {
            (
                b.symbol.as_str(),
                b.body_digest.as_str(),
                b.body_tokens,
                b.clone_weight,
            )
        })
        .collect();
    rows.sort();
    rows
}
fn counts(scan: &Scan) -> BTreeMap<(&str, &str), usize> {
    let mut result = BTreeMap::new();
    for f in &scan.files {
        for b in &f.bodies {
            *result
                .entry((language(f.dialect), b.body_digest.as_str()))
                .or_default() += 1;
        }
    }
    result
}
fn inventory(scan: &Scan) -> BTreeMap<&str, &FileFacts> {
    scan.files.iter().map(|f| (f.raw_path.as_str(), f)).collect()
}
/// The files that are in another place now, and the files without functions that stay.
pub(crate) struct Moves {
    paths: Paths,
    stable: BTreeSet<String>,
}

pub(crate) fn moves(before: &Scan, after: &Scan) -> Moves {
    let (old, new) = (inventory(before), inventory(after));
    if old.keys().all(|path| new.contains_key(path)) {
        return Moves { paths: Paths::new(), stable: BTreeSet::new() };
    }
    let (prior, current) = (counts(before), counts(after));
    let mut groups = BTreeMap::new();
    for (side, all) in [old.values(), new.values()].into_iter().enumerate() {
        for f in all {
            let p = &f.raw_path;
            let role = (
                format!("{:?}", f.role),
                p.rsplit('/').next() == Some("__init__.py"),
                format!("{:?}", f.dialect),
            );
            let key = (
                role,
                signature(f),
                if f.bodies.is_empty() {
                    &f.content_sha256[..]
                } else {
                    ""
                },
            );
            groups.entry(key).or_insert_with(|| [vec![], vec![]])[side].push(p);
        }
    }
    let mut paths = Paths::new();
    let mut stable = BTreeSet::new();
    for [mut a, mut b] in groups.into_values() {
        // An unchanged file without functions, such as an empty `__init__.py`, is no candidate for a move.
        if a.iter().all(|p| old[p.as_str()].bodies.is_empty()) {
            let both: BTreeSet<_> = a.iter().filter(|p| b.contains(p)).copied().collect();
            stable.extend(both.iter().map(|p| (*p).clone()));
            a.retain(|p| !both.contains(p));
            b.retain(|p| !both.contains(p));
        }
        let ([src], [dst]) = (a.as_slice(), b.as_slice()) else {
            continue;
        };
        let f = old[src.as_str()];
        if f.role == FileRole::Test
            || f.bodies.iter().any(|body| {
                let key = (language(f.dialect), body.body_digest.as_str());
                prior.get(&key) != current.get(&key)
            })
        {
            continue;
        }
        if src == dst {
            stable.insert((*src).clone());
        } else if !new.contains_key(src.as_str()) && !old.contains_key(dst.as_str()) {
            paths.insert((*src).clone(), (*dst).clone());
        }
    }
    Moves { paths, stable }
}

fn package_moves(before: &Scan, after: &Scan, paths: &Paths) -> Paths {
    let old = &before.resolution.suppression_packages;
    let new = &after.resolution.suppression_packages;
    let mut groups = BTreeMap::<_, BTreeSet<_>>::new();
    for (p, pkg) in old {
        groups
            .entry(pkg)
            .or_default()
            .insert(paths.get(p).and_then(|v| new.get(v)));
    }
    let remaining: BTreeSet<_> = new.values().collect();
    groups
        .into_iter()
        .filter_map(|(pkg, targets)| {
            if targets.len() != 1 || remaining.contains(pkg) {
                return None;
            }
            Some((pkg.clone(), targets.first()?.as_ref()?.to_string()))
        })
        .collect()
}

fn sccs(
    scan: &Scan,
    modules: &BTreeMap<(String, String), (String, String)>,
) -> BTreeSet<BTreeSet<(String, String)>> {
    scan.resolution
        .packages
        .iter()
        .flat_map(|(pkg, g)| {
            g.components().into_iter().map(move |group| {
                group
                    .into_iter()
                    .map(|n| {
                        let key = (pkg.clone(), n);
                        modules.get(&key).cloned().unwrap_or(key)
                    })
                    .collect()
            })
        })
        .collect()
}

fn transport(edge: &mut LayerKey, paths: &Paths) {
    edge.source = remap(paths, &edge.source);
    if edge.kind == "path" {
        edge.target = remap(paths, &edge.target);
    }
}
/// `strict` is for the preview, whose output becomes the baseline: with other cycles it writes nothing.
pub(crate) fn map(target: &Policy, before: &Scan, after: &Scan, moves: &Moves, strict: bool) -> FenceResult<Policy> {
    let mut mapped = target.clone();
    let Moves { paths, stable } = moves;
    if paths.is_empty() {
        return Ok(mapped);
    }
    let packages = package_moves(before, after, paths);
    let mut modules = BTreeMap::new();
    let mut remaining = target.baseline.suppressions.clone();
    let b = &mut mapped.baseline;
    b.suppressions.clear();
    let old = inventory(before);
    for (src, dst) in paths {
        if let (Some(a), Some(z)) = (
            before.resolution.modules.get(src),
            after.resolution.modules.get(dst),
        ) && let ([from], [to]) = (a.as_slice(), z.as_slice())
            && (from.0 == to.0 || packages.get(&from.0) == Some(&to.0))
        {
            modules.insert(from.clone(), to.clone());
        }
        let (a, z) = (before.package(src), after.package(dst));
        if a != z
            && !z.is_empty()
            && !packages.contains_key(a)
            && let Some(cap) = remaining.get_mut(a)
        {
            let delta = (*cap).min(
                old[src.as_str()]
                    .directives
                    .iter()
                    .filter(|d| d.kind == "suppression")
                    .count(),
            );
            if delta > 0 {
                *cap -= delta;
                *b.suppressions.entry(z.into()).or_default() += delta;
            }
        }
    }
    for (pkg, cap) in remaining {
        *b.suppressions.entry(remap(&packages, &pkg)).or_default() += cap;
    }
    for (pkg, mut cycle) in std::mem::take(&mut b.cycles) {
        let dest = remap(&packages, &pkg);
        for list in std::iter::once(&mut cycle.acyclic).chain(cycle.cyclic.iter_mut()) {
            for n in list.iter_mut() {
                if let Some((_, new)) = modules.get(&(pkg.clone(), n.clone())) {
                    *n = new.clone();
                } else if let (Some(a), Some(z)) = (pkg.strip_prefix("python:"), dest.strip_prefix("python:"))
                    && (n == a || n.starts_with(&format!("{a}.")))
                {
                    *n = format!("{z}{}", &n[a.len()..]);
                }
            }
            list.sort();
            if list.windows(2).any(|w| w[0] == w[1]) {
                return Err(invalid("ambiguous module move"));
            }
        }
        if b.cycles.insert(dest, cycle).is_some() {
            return Err(invalid("ambiguous package move"));
        }
    }
    let mut symbols = paths.clone();
    for ((pkg, node), (p, n)) in &modules {
        symbols.insert(format!("{pkg}::{node}"), format!("{p}::{n}"));
    }
    for (pkg, z) in &packages {
        symbols.insert(format!("suppressions.{pkg}"), format!("suppressions.{z}"));
    }
    for f in &mut b.clone_family {
        let mut members: Vec<_> = f.members.iter().map(|m| member(paths, m)).collect();
        members.sort();
        if members == f.members {
            continue;
        }
        if !before.families.iter().any(|old| old.members == f.members)
            || !after
                .families
                .iter()
                .any(|new| new.members == members && new.tokens <= f.tokens)
            || f.members.iter().any(|m| {
                let p = m.split("::").next().unwrap();
                !paths.contains_key(p) && !stable.contains(p)
            })
        {
            return Err(invalid("unproven clone move"));
        }
        f.members = members;
        let id = family_id(&f.members);
        symbols.insert(std::mem::replace(&mut f.id, id.clone()), id);
    }
    verify_ids(
        b.clone_family
            .iter()
            .chain(&before.families)
            .chain(&after.families),
    )?;
    let mut edges = BTreeSet::new();
    for e in &mut b.layer_edge {
        transport(e, paths);
        if !edges.insert(e.symbol()) {
            return Err(invalid("layer rekey collision"));
        }
    }
    for v in &mut mapped.variants {
        for m in &mut v.members {
            *m = member(paths, m);
        }
        v.parity = remap(paths, &v.parity);
    }
    for w in &mut mapped.waivers {
        if w.rule.starts_with("goodfence-layer-") {
            let [rule, lang, source, kind, target] =
                serde_json::from_str(&w.symbol).map_err(|_| invalid("invalid layer symbol"))?;
            let mut key = LayerKey {
                rule,
                lang,
                source,
                kind,
                target,
            };
            transport(&mut key, paths);
            w.symbol = key.symbol();
            if !edges.insert(w.symbol.clone()) {
                return Err(invalid("waiver rekey collision"));
            }
        } else {
            w.symbol = remap(&symbols, &w.symbol);
        }
    }
    let clones_moved = mapped.baseline.clone_family != target.baseline.clone_family || mapped.variants != target.variants;
    if (clones_moved || strict && mapped.baseline != target.baseline) && sccs(before, &modules) != sccs(after, &BTreeMap::new()) {
        return Err(invalid("SCCs changed during rekey"));
    }
    Ok(mapped)
}

/// A move alone cannot edit the cycle or suppression policy stored in the proposal.
/// Same rule as `policy_eval._comparison_base`: a moved clone family still needs the persisted preview.
pub(super) fn comparison_base(target: &Policy, mapped: &Policy, proposal: &Policy) -> Policy {
    let mut base = mapped.clone();
    if mapped.baseline.clone_family == target.baseline.clone_family {
        if proposal.baseline.cycles == target.baseline.cycles {
            base.baseline.cycles.clone_from(&target.baseline.cycles);
        }
        if proposal.baseline.suppressions == target.baseline.suppressions {
            base.baseline.suppressions.clone_from(&target.baseline.suppressions);
        }
    }
    base
}
pub(crate) fn preview(
    target: &Policy,
    mut mapped: Policy,
    after: &Scan,
    caps: &BTreeMap<String, u64>,
) -> FenceResult<Vec<u8>> {
    if target.baseline == mapped.baseline {
        return Err(invalid("no unique content-preserving move"));
    }
    let mut unused = caps.clone();
    for (old, row) in target
        .baseline
        .clone_family
        .iter()
        .zip(&mut mapped.baseline.clone_family)
    {
        if old.members == row.members {
            continue;
        }
        let cap = unused.remove(&row.id).unwrap_or(old.tokens);
        if cap > old.tokens
            || !after
                .families
                .iter()
                .any(|f| f.members == row.members && f.tokens <= cap)
        {
            return Err(invalid("invalid clone rekey cap"));
        }
        row.tokens = cap;
    }
    if !unused.is_empty() {
        return Err(invalid("unmatched rekey cap"));
    }
    Ok(render(mapped.limits(), &mapped.baseline))
}
