use super::findings::evaluate;
use super::policy::*;
use super::{
    findings::{Finding, Outcome},
    rekey,
};
use crate::{
    custody::matches_security_glob,
    graph::{clones::verify_ids, sha256},
    types::FenceResult,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct Changes {
    loose: Vec<String>,
    tight: Vec<String>,
}
impl Changes {
    fn limit(&mut self, name: &str, a: u64, b: u64) {
        if b > a {
            self.loose.push(format!("{name} raised ({a} -> {b})"));
        }
        if b < a {
            self.tight.push(format!("{name} lowered ({a} -> {b})"));
        }
    }
    fn sets(&mut self, name: &str, a: &BTreeSet<String>, b: &BTreeSet<String>, exclude: bool) {
        for v in b.difference(a) {
            let dst = if exclude { &mut self.loose } else { &mut self.tight };
            dst.push(format!("{name} added `{v}`"));
        }
        for v in a.difference(b) {
            let dst = if exclude { &mut self.tight } else { &mut self.loose };
            dst.push(format!("{name} removed `{v}`"));
        }
    }
    fn cargo(&mut self, old: &Cargo, new: &Cargo) {
        let prefix = "config.lockfiles.cargo";
        if old.enabled != new.enabled {
            let change = if new.enabled { "enabled" } else { "disabled" };
            self.loose.push(format!("{prefix}.enabled {change}"));
        }
        for (a, b, change) in [(old, new, "removed"), (new, old, "added")] {
            for path in &a.paths {
                if !b.paths.contains(path) {
                    self.loose.push(format!("{prefix}.paths {change} `{path}`"));
                }
            }
        }
        for permission in super::lockfiles::PERMISSIONS {
            let (a, b) = (permission.allowed(old), permission.allowed(new));
            if a != b {
                let key = permission.name;
                if b {
                    self.loose.push(format!("{prefix}.{key} enabled"));
                } else {
                    self.tight.push(format!("{prefix}.{key} disabled"));
                }
            }
        }
    }
    fn compare(&mut self, old: &Policy, new: &Policy, scan: &Scan) {
        let (a, b) = (&old.config, &new.config);
        if a.wgsl() != b.wgsl() {
            self.loose.push("config.layers.wgsl changed".into());
        }
        if a.mode != b.mode || a.target != b.target {
            self.loose.push("config.mode or target changed".into());
        }
        self.sets(
            "config.languages",
            &a.languages.values(),
            &b.languages.values(),
            false,
        );
        for (key, x, y) in [
            ("exclude_dirs", &a.exclude_dirs, &b.exclude_dirs),
            ("generated_globs", &a.generated_globs, &b.generated_globs),
            ("vendor_globs", &a.vendor_globs, &b.vendor_globs),
        ] {
            self.sets(
                &format!("config.{key}"),
                &x.iter().cloned().collect(),
                &y.iter().cloned().collect(),
                true,
            );
        }
        if a.protected_globs != b.protected_globs {
            self.loose.push("config.protected_globs changed".into());
        }
        self.cargo(&a.lockfiles.cargo, &b.lockfiles.cargo);
        if a.size.compression != b.size.compression && b.size.compression == "off" {
            self.loose
                .push("config.size.compression changed (warn -> off)".into());
        }
        self.limit(
            "config.size.warn_lines",
            a.size.warn_lines.into(),
            b.size.warn_lines.into(),
        );
        self.limit(
            "config.size.fail_lines",
            a.size.fail_lines.into(),
            b.size.fail_lines.into(),
        );
        self.sets(
            "config.cycles.gate",
            &a.cycles.gate.values(),
            &b.cycles.gate.values(),
            false,
        );
        for r in a.rules() {
            if !b.rules().contains(r) {
                self.loose.push(format!("layer rule {} changed or removed", r.id));
            }
        }
        for (i, key) in ["warn_lines", "hard_fail_lines"].iter().enumerate() {
            self.limit(
                &format!("baseline.limits.{key}"),
                old.limits()[i].into(),
                new.limits()[i].into(),
            );
        }
        let (x, y) = (&old.baseline, &new.baseline);
        for edge in &y.layer_edge {
            if !x.layer_edge.contains(edge) {
                self.loose.push(format!("layer_edge {} added", edge.symbol()));
            }
        }
        for edge in &x.layer_edge {
            if !y.layer_edge.contains(edge) {
                self.tight.push(format!("layer_edge {} retired", edge.symbol()));
            }
        }
        for row in &y.clone_family {
            if let Some(prev) = x.clone_family.iter().find(|f| f.members == row.members) {
                self.limit(
                    &format!("clone_family `{}` tokens", row.id),
                    prev.tokens,
                    row.tokens,
                );
            } else {
                self.loose.push(format!(
                    "clone_family `{}` added, duplicated, or changed members",
                    row.id
                ));
            }
        }
        for row in &x.clone_family {
            if !y.clone_family.iter().any(|f| f.members == row.members) {
                self.tight.push(format!("clone_family `{}` retired", row.id));
            }
        }
        for (pkg, c) in &x.cycles {
            let graph = scan.resolution.packages.get(pkg);
            let Some(d) = y.cycles.get(pkg) else {
                if graph.is_some() {
                    self.loose.push(format!("cycles.{pkg} dropped from baseline"));
                }
                continue;
            };
            self.limit(
                &format!("cycles.{pkg}.in_cycle"),
                c.in_cycle as u64,
                d.in_cycle as u64,
            );
            for m in &c.acyclic {
                if !d.acyclic.contains(m) && graph.is_some_and(|g| g.nodes.contains(m)) {
                    self.loose
                        .push(format!("cycles.{pkg} dropped protected acyclic module `{m}`"));
                }
            }
            if let Some(allowed) = &c.cyclic
                && d.in_cycle > 0
                && d.cyclic
                    .as_ref()
                    .is_none_or(|v| v.iter().any(|s| !allowed.contains(s)))
            {
                self.loose.push(format!("cycles.{pkg} expanded cyclic allowlist"));
            }
        }
        for (pkg, c) in &y.cycles {
            if !x.cycles.contains_key(pkg) && c.in_cycle > 0 {
                self.loose
                    .push(format!("cycles.{pkg} added with in_cycle={}", c.in_cycle));
            }
        }
        for key in x
            .suppressions
            .keys()
            .chain(y.suppressions.keys())
            .collect::<BTreeSet<_>>()
        {
            self.limit(
                &format!("suppressions.{key} cap"),
                *x.suppressions.get(key).unwrap_or(&0) as u64,
                *y.suppressions.get(key).unwrap_or(&0) as u64,
            );
        }
        for w in &new.waivers {
            let id = &w.id;
            if let Some(v) = old.waivers.iter().find(|v| v.id == *id) {
                if v.rule != w.rule {
                    self.loose.push(format!("waivers.toml mutated rule on `{id}`"));
                }
                if v.symbol != w.symbol {
                    self.loose.push(format!("waivers.toml mutated symbol on `{id}`"));
                }
                if v.expires < w.expires {
                    self.loose.push(format!(
                        "waivers.toml extended expires on `{id}` ({} -> {})",
                        v.expires, w.expires
                    ));
                }
                if v.expires > w.expires {
                    self.tight.push(format!(
                        "waivers.toml shortened expires on `{id}` ({} -> {})",
                        v.expires, w.expires
                    ));
                }
            } else {
                self.loose.push(format!("waivers.toml added waiver `{id}`"));
            }
        }
        for v in &old.waivers {
            if !new.waivers.iter().any(|w| w.id == v.id) {
                self.tight.push(format!("waivers.toml deleted waiver `{}`", v.id));
            }
        }
    }
}

fn protected(a: &Config, b: &Config, touched: &[&String], out: &mut Vec<Finding>, notes: &mut Vec<String>) {
    let mut globs = a.protected_globs.clone();
    for cfg in [a, b] {
        globs.extend(cfg.rules().iter().flat_map(|r| r.except_from.iter().cloned()));
        let hits: Vec<_> = touched
            .iter()
            .filter(|s| matches_security_glob(s, &globs))
            .collect();
        let other = touched.len() - hits.len();
        for p in hits {
            if other == 0 {
                let msg = format!("[OWNER REVIEW REQUIRED] protected path changed: {p}");
                if !notes.contains(&msg) {
                    notes.push(msg);
                }
            } else {
                let mut finding = Finding::new(
                    "policy-mixed",
                    p,
                    "protected-path",
                    "separate change containing only protected paths",
                    &format!("changed with {other} unprotected path(s)"),
                    "paths matching `protected_globs` cannot be combined with other changes",
                );
                finding.anchor = format!("protected\0{p}");
                out.push(finding);
            }
        }
    }
}

pub(crate) struct DiffLines<'a> {
    pub changed: &'a BTreeSet<String>,
    pub added: &'a BTreeMap<String, BTreeSet<u32>>,
}

pub fn compare(
    target: &Policy,
    proposal: &Policy,
    before: &Scan,
    after: &Scan,
    under_target: &Scan,
    changed: &BTreeSet<String>,
    day: &str,
) -> FenceResult<Outcome> {
    let added = BTreeMap::new();
    compare_with_added(
        target,
        proposal,
        before,
        after,
        under_target,
        DiffLines {
            changed,
            added: &added,
        },
        day,
    )
}

pub(crate) fn compare_with_added(
    target: &Policy,
    proposal: &Policy,
    before: &Scan,
    after: &Scan,
    under_target: &Scan,
    diff_lines: DiffLines<'_>,
    day: &str,
) -> FenceResult<Outcome> {
    let (changed, added_lines) = (diff_lines.changed, diff_lines.added);
    date(day)?;
    let touched: Vec<_> = changed.iter().filter(|s| !FILES.contains(&s.as_str())).collect();
    let mixed = !touched.is_empty();
    let mut notes = vec![];
    let mut out = vec![];
    let mut diff = Changes::default();
    protected(&target.config, &proposal.config, &touched, &mut out, &mut notes);
    out.extend(super::lockfiles::compare(
        &target.config.lockfiles.cargo,
        &proposal.config.lockfiles.cargo,
        &before.lockfiles,
        &after.lockfiles,
        mixed,
    ));
    verify_ids(
        before
            .families
            .iter()
            .chain(&after.families)
            .chain(&target.baseline.clone_family)
            .chain(&proposal.baseline.clone_family),
    )?;
    let mapped = match rekey::map(target, before, under_target) {
        Ok(v) => v,
        Err(e) => {
            diff.loose.push(e.message);
            target.clone()
        }
    };
    if mapped.baseline != target.baseline {
        let mut caps = BTreeMap::new();
        for (a, b) in target
            .baseline
            .clone_family
            .iter()
            .zip(&mapped.baseline.clone_family)
        {
            if a.members != b.members
                && let Some(r) = proposal
                    .baseline
                    .clone_family
                    .iter()
                    .find(|r| r.members == b.members)
            {
                caps.insert(b.id.clone(), r.tokens);
            }
        }
        match rekey::preview(target, mapped.clone(), under_target, &caps) {
            Ok(bytes) if bytes == proposal.baseline_bytes => {}
            Ok(_) => diff
                .loose
                .push("persisted baseline rekey differs from canonical preview".into()),
            Err(e) => diff.loose.push(e.message),
        }
    }
    diff.compare(&mapped, proposal, after);
    let mut available = mapped.variants.clone();
    for (i, v) in proposal.variants.iter().enumerate() {
        if let Some(pos) = available.iter().position(|row| row == v) {
            available.remove(pos);
        } else {
            diff.loose
                .push("variants.toml added, duplicated, or modified variant".into());
            if mixed {
                let mut f = Finding::new(
                    "variant-unsigned-new",
                    FILES[2],
                    &format!("variant[{i}] ({})", v.members[0].rsplit("::").next().unwrap()),
                    "matching signed variant in protected policy",
                    "new, modified, or duplicated signed variant in diff",
                    "diff-added, modified, or duplicated signed [[variant]] is non-waivable",
                );
                let mut names = v.members.clone();
                names.sort();
                f.anchor = sha256(names.join("\0").as_bytes());
                out.push(f);
            }
        }
    }
    // No mapping and no added lines on the independent P -> P pass.
    let empty_added = BTreeMap::new();
    let (closure, _) = evaluate(proposal, after, day, None, changed, &empty_added, true);
    out.extend(closure.into_iter().filter(Finding::hard));
    if mixed && !diff.loose.is_empty() {
        for reason in diff.loose {
            let mut f = Finding::new(
                "policy-mixed",
                FILES[0],
                "policy-diff",
                "separate policy-only PR for loosening",
                &reason,
                "policy loosening cannot be combined with non-.goodfence/ changes",
            );
            f.anchor = reason.split(" (").next().unwrap().into();
            out.push(f);
        }
        return Ok(Outcome::finish(target, after, out, vec![], notes));
    }
    let mut waived = vec![];
    if mixed {
        let (checks, used) = evaluate(
            &mapped,
            under_target,
            day,
            Some(before),
            changed,
            added_lines,
            false,
        );
        out.extend(checks);
        waived.extend(used);
    }
    let (checks, used) = evaluate(
        proposal,
        after,
        day,
        Some(before),
        changed,
        added_lines,
        true,
    );
    out.extend(checks);
    for note in used {
        if !waived.contains(&note) {
            waived.push(note);
        }
    }
    let authority = if diff.loose.is_empty() {
        if !diff.tight.is_empty() {
            notes.extend(diff.tight.iter().map(|s| format!("[TIGHTENED] {s}")));
        } else if target.digest != proposal.digest {
            let edited = changed
                .iter()
                .filter(|p| FILES.contains(&p.as_str()))
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            notes.push(format!("[POLICY EDITED] Changed policy files: {edited}"));
        }
        target
    } else {
        notes.extend(
            diff.loose
                .iter()
                .map(|s| format!("[OWNER REVIEW REQUIRED] policy-only loosening: {s}")),
        );
        proposal
    };
    Ok(Outcome::finish(authority, after, out, waived, notes))
}
