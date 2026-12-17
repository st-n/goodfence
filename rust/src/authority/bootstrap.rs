#![forbid(unsafe_code)]
//! Bootstrap evaluation when the target tip carries no `.goodfence/` policy yet (Carbon F7b).

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    graph::invalid,
    resolvers::{Sources, Wgsl},
    types::FenceResult,
};

use super::{
    findings::evaluate as evaluate_findings,
    lockfiles::{PERMISSIONS, compare as compare_lockfiles},
    policy::{Cargo, Cycle, FILES, Policy, Scan, TAG, date},
    types::{DiffLines, ExtraSkips, Finding, Outcome},
};

pub(crate) fn is_bootstrap(base_data: &Sources, base_has_goodfence: bool) -> bool {
    !base_has_goodfence && !FILES.iter().any(|path| base_data.contains_key(*path))
}

type CycleRecord = (usize, usize, Vec<String>, Option<Vec<String>>);

fn normalized_cycles(raw: &BTreeMap<String, Cycle>) -> BTreeMap<String, CycleRecord> {
    let mut out = BTreeMap::new();
    for (pkg, c) in raw {
        let mut acyclic = c.acyclic.clone();
        acyclic.sort();
        let cyclic = c
            .cyclic
            .as_ref()
            .filter(|v| !v.is_empty())
            .map(|v| {
                let mut s = v.clone();
                s.sort();
                s
            });
        out.insert(pkg.clone(), (c.modules, c.in_cycle, acyclic, cyclic));
    }
    out
}

fn expected_cycles(after: &Scan) -> BTreeMap<String, CycleRecord> {
    let mut out = BTreeMap::new();
    for (pkg, g) in &after.resolution.packages {
        let cyclic_set: BTreeSet<String> = g.components().into_iter().flatten().collect();
        let acyclic: Vec<String> = g
            .nodes
            .iter()
            .filter(|m| !cyclic_set.contains(*m))
            .cloned()
            .collect();
        let in_cycle = cyclic_set.len();
        let cyclic = (!cyclic_set.is_empty()).then(|| cyclic_set.into_iter().collect());
        out.insert(pkg.clone(), (g.nodes.len(), in_cycle, acyclic, cyclic));
    }
    out
}

fn expected_suppressions(after: &Scan) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::<String, usize>::new();
    for pkg in after.resolution.packages.keys() {
        counts.entry(pkg.clone()).or_insert(0);
    }
    for file in &after.scripts {
        let pkg = after.package(&file.path);
        if !file.facts.suppressions.is_empty() {
            *counts.entry(pkg.to_owned()).or_default() += file.facts.suppressions.len();
        }
    }
    for file in &after.files {
        let pkg = after.package(&file.raw_path);
        let n = file.directives.iter().filter(|d| d.kind == "suppression").count();
        if n > 0 {
            *counts.entry(pkg.to_owned()).or_default() += n;
        }
    }
    counts
}

fn verify_bootstrap_consistency(proposal: &Policy, after: &Scan) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !proposal.variants.is_empty() {
        let mut f = Finding::new(
            "bootstrap-inconsistent",
            FILES[2],
            FILES[2],
            "0 variants during bootstrap",
            &format!("{} variant(s)", proposal.variants.len()),
            "initial bootstrap cannot include pre-signed variants",
        );
        f.anchor = format!("bootstrap\0{}", FILES[2]);
        findings.push(f);
    }
    if !proposal.waivers.is_empty() {
        let mut f = Finding::new(
            "bootstrap-inconsistent",
            FILES[3],
            FILES[3],
            "0 waivers during bootstrap",
            &format!("{} waiver(s)", proposal.waivers.len()),
            "initial bootstrap cannot include waivers hiding live violations",
        );
        f.anchor = format!("bootstrap\0{}", FILES[3]);
        findings.push(f);
    }
    let [warn, fail] = proposal.limits();
    if (warn, fail) != (proposal.config.size.warn_lines, proposal.config.size.fail_lines) {
        let mut f = Finding::new(
            "bootstrap-inconsistent",
            FILES[1],
            "limits",
            &format!(
                "warn={}, fail={}",
                proposal.config.size.warn_lines, proposal.config.size.fail_lines
            ),
            &format!("warn={warn}, fail={fail}"),
            "bootstrap baseline [limits] must match config.toml [size]",
        );
        f.anchor = "bootstrap\0limits".into();
        findings.push(f);
    }
    let baseline_fams: Vec<_> = proposal
        .baseline
        .clone_family
        .iter()
        .map(|f| (&f.id, f.tokens, &f.members))
        .collect();
    let cur_fams: Vec<_> = after
        .families
        .iter()
        .map(|f| (&f.id, f.tokens, &f.members))
        .collect();
    if proposal.baseline.detector != TAG || baseline_fams != cur_fams {
        let mut f = Finding::new(
            "bootstrap-inconsistent",
            FILES[1],
            "clone_family",
            &format!("clone families matching fresh init in `{TAG}`"),
            &format!(
                "{} `{}` families (mismatch)",
                proposal.baseline.clone_family.len(),
                proposal.baseline.detector
            ),
            "bootstrap baseline clone_family does not match fresh `goodfence init`",
        );
        f.anchor = "bootstrap\0clone_family".into();
        findings.push(f);
    }
    if normalized_cycles(&proposal.baseline.cycles) != expected_cycles(after) {
        let mut f = Finding::new(
            "bootstrap-inconsistent",
            FILES[1],
            "cycles",
            "cycles matching fresh init",
            "mismatch",
            "bootstrap baseline [cycles] does not match fresh `goodfence init`",
        );
        f.anchor = "bootstrap\0cycles".into();
        findings.push(f);
    }
    let actual_supps: BTreeMap<String, usize> = proposal
        .baseline
        .suppressions
        .iter()
        .map(|(k, &v)| (k.clone(), v))
        .collect();
    let expected_supps = expected_suppressions(after);
    if actual_supps != expected_supps {
        let mut f = Finding::new(
            "bootstrap-inconsistent",
            FILES[1],
            "suppressions",
            &format!("{expected_supps:?}"),
            &format!("{actual_supps:?}"),
            "bootstrap baseline [suppressions] does not match fresh `goodfence init`",
        );
        f.anchor = "bootstrap\0suppressions".into();
        findings.push(f);
    }
    findings
}

fn bootstrap_cargo_loosened(proposed: &Cargo) -> Vec<String> {
    let default = Cargo::default();
    let prefix = "config.lockfiles.cargo";
    let mut loose = Vec::new();
    if default.enabled != proposed.enabled {
        loose.push(format!(
            "{prefix}.enabled {}",
            if proposed.enabled { "enabled" } else { "disabled" }
        ));
    }
    for path in &default.paths {
        if !proposed.paths.contains(path) {
            loose.push(format!("{prefix}.paths removed `{path}`"));
        }
    }
    for path in &proposed.paths {
        if !default.paths.contains(path) {
            loose.push(format!("{prefix}.paths added `{path}`"));
        }
    }
    for perm in PERMISSIONS {
        if !perm.allowed(&default) && perm.allowed(proposed) {
            loose.push(format!("{prefix}.{} enabled", perm.name));
        }
    }
    loose
}

pub(crate) fn evaluate(
    base_data: &Sources,
    proposal: &Policy,
    before: &Scan,
    after: &Scan,
    diff: DiffLines<'_>,
    extra: Option<&ExtraSkips>,
    day: &str,
) -> FenceResult<Option<Outcome>> {
    date(day)?;
    if proposal.config.mode != "team" {
        return Err(invalid("local pin verification unavailable"));
    }
    let touched: BTreeSet<&String> = diff
        .changed
        .iter()
        .filter(|p| !FILES.contains(&p.as_str()))
        .collect();
    let mixed = !touched.is_empty();

    let mut findings = verify_bootstrap_consistency(proposal, after);
    let mut protected_notices = Vec::new();

    let default_cargo = Cargo::default();
    let cargo_findings = compare_lockfiles(
        &default_cargo,
        &proposal.config.lockfiles.cargo,
        base_data,
        &after.lockfiles,
        mixed,
    );
    let cargo_loosened = bootstrap_cargo_loosened(&proposal.config.lockfiles.cargo);
    if !cargo_loosened.is_empty() {
        if mixed {
            for reason in cargo_loosened {
                let mut f = Finding::new(
                    "policy-mixed",
                    FILES[0],
                    "policy-diff",
                    "separate policy-only PR for loosening",
                    &reason,
                    "policy loosening cannot be combined with non-.goodfence/ changes",
                );
                f.anchor = reason.split(" (").next().unwrap_or(&reason).into();
                findings.push(f);
            }
        } else {
            for reason in cargo_loosened {
                protected_notices.push(format!(
                    "[OWNER REVIEW REQUIRED] policy-only loosening: {reason}"
                ));
            }
        }
    }
    findings.extend(cargo_findings);

    if !proposal.config.rules().is_empty() {
        if proposal.config.wgsl() != &Wgsl::default() {
            if mixed {
                let mut f = Finding::new(
                    "policy-mixed",
                    FILES[0],
                    "layers.wgsl",
                    "policy-only activation",
                    "bootstrap also changes non-policy files",
                    "Activate layers.wgsl in a separate policy-only change.",
                );
                f.anchor = "bootstrap\0layers.wgsl".into();
                findings.push(f);
            } else {
                protected_notices.push("[OWNER REVIEW REQUIRED] bootstrap activation of layers.wgsl".into());
            }
        }
        if !proposal.baseline.layer_edge.is_empty() && mixed {
            let mut f = Finding::new(
                "policy-mixed",
                FILES[1],
                "layer_edge",
                "policy-only bootstrap for layer debt",
                "bootstrap also changes non-policy files",
                "Adopt existing layer debt in a separate policy-only change.",
            );
            f.anchor = "bootstrap\0layer_edge".into();
            findings.push(f);
        }
    }

    let (eval_findings, waived) = evaluate_findings(
        proposal,
        after,
        day,
        Some(before),
        diff,
        extra,
        true,
    );
    findings.extend(eval_findings);

    let has_hard = findings.iter().any(Finding::hard);
    let mut notices = Vec::new();
    if !has_hard {
        notices.push(
            "[BOOTSTRAP] target has no `.goodfence/`; initial policy is consistent and requires owner review".into(),
        );
        notices.extend(protected_notices);
    }

    Ok(Some(Outcome::finish(proposal, after, findings, waived, notices)))
}
