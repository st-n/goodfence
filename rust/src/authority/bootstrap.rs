#![forbid(unsafe_code)]
//! Bootstrap evaluation when the target tip carries no `.goodfence/` policy yet (Carbon F7b).

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    types::FenceResult,
};

use super::{
    findings::evaluate as evaluate_findings,
    layers::Layers,
    lockfiles::{PERMISSIONS, compare as compare_lockfiles},
    policy::{Cargo, Cycle, FILES, Policy, Scan, TAG, date},
    types::{DiffLines, EvalExtras, Finding, Outcome},
};

/// Whether there is a policy, readable or not. Another file in `.goodfence/`, as a README, is none.
pub(crate) fn has_policy<'a>(paths: impl IntoIterator<Item = &'a str>) -> bool {
    paths.into_iter().any(|path| {
        path == ".goodfence" || FILES.iter().any(|f| path.strip_prefix(f).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')))
    })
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

pub(super) fn expected_cycles(after: &Scan) -> BTreeMap<String, CycleRecord> {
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

pub(super) fn expected_suppressions(after: &Scan) -> BTreeMap<String, usize> {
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
    let actual_tests: BTreeMap<String, (usize, usize)> = proposal
        .baseline
        .tests
        .iter()
        .map(|(k, v)| (k.clone(), (v.active_tests, v.assert_calls)))
        .collect();
    let expected_tests = super::test_integrity::measure_package_test_counts(after);
    if actual_tests != expected_tests {
        let fmt = |m: &BTreeMap<String, (usize, usize)>| {
            m.iter()
                .map(|(k, (a, b))| format!("{k}=({a}, {b})"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut f = Finding::new(
            "bootstrap-inconsistent",
            FILES[1],
            "tests",
            &fmt(&expected_tests),
            &fmt(&actual_tests),
            "bootstrap baseline [tests] does not match fresh `goodfence init`",
        );
        f.anchor = "bootstrap\0tests".into();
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
    proposal: &Policy,
    before: &Scan,
    after: &Scan,
    diff: DiffLines<'_>,
    extras: EvalExtras<'_>,
    day: &str,
) -> FenceResult<Option<Outcome>> {
    date(day)?;
    if proposal.config.mode != "team" {
        return Err(super::not_carried_out(super::OLDER_LOCAL.into()));
    }
    let touched: BTreeSet<&String> = diff
        .changed
        .iter()
        .filter(|p| !FILES.contains(&p.as_str()))
        .collect();
    let mixed = !touched.is_empty();

    let mut findings = verify_bootstrap_consistency(proposal, after);
    let mut protected_notices = Vec::new();
    let touched_vec: Vec<&String> = touched.iter().copied().collect();
    super::test_integrity::evaluate_oracle_globs(
        &super::policy::Config::default(),
        &proposal.config,
        &touched_vec,
        &mut findings,
        &mut protected_notices,
    );

    let default_cargo = Cargo::default();
    let cargo_findings = compare_lockfiles(
        &default_cargo,
        &proposal.config.lockfiles.cargo,
        before,
        after,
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
    let touched_owned: BTreeSet<String> = touched.iter().map(|s| (*s).clone()).collect();
    let eval_cfg = crate::gate_configs::GateEvalConfig {
        workflows: proposal.config.ci.workflows,
        scripts_json: proposal.config.ci.scripts_json,
        makefiles: proposal.config.ci.makefiles,
        config_slices: proposal.config.ci.config_slices,
        required_commands: &proposal.config.ci.required_commands,
        shell: &proposal.config.shell,
        powershell: &proposal.config.powershell,
        includes: &|p| proposal.config.includes(p),
        base_paths: &before.paths,
        cand_paths: &after.paths,
        branches: None,
    };
    let gates = crate::gate_configs::evaluate_gate_configs(
        &before.gate_configs,
        &after.gate_configs,
        &touched_owned,
        &eval_cfg,
    );
    findings.extend(Finding::of_gates(gates.findings, gates.unchecked));
    protected_notices.extend(gates.notices);

    if !proposal.config.rules().is_empty() {
        for table in Layers::default().changed(proposal.config.layers()) {
            let name = format!("layers.{table}");
            if mixed {
                let mut f = Finding::new(
                    "policy-mixed",
                    FILES[0],
                    &name,
                    "policy-only activation",
                    "bootstrap also changes non-policy files",
                    &format!("Activate {name} in a separate policy-only change."),
                );
                f.anchor = format!("bootstrap\0{name}");
                findings.push(f);
            } else {
                protected_notices.push(format!("[OWNER REVIEW REQUIRED] bootstrap activation of {name}"));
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
        extras,
        true,
    );
    findings.extend(eval_findings);

    let has_hard = findings.iter().any(Finding::hard);
    let mut notices = Vec::new();
    if !has_hard {
        notices.push(
            "[BOOTSTRAP] this is the first policy, and its numbers fit the code; whoever merges it should read .goodfence/config.toml".into(),
        );
        notices.extend(protected_notices);
    }

    Ok(Some(Outcome::finish(proposal, after, findings, waived, notices)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::policy::TestFloor;
    use crate::facts_types::{FileFacts, LangDialect};

    #[test]
    fn bootstrap_consistency_checks_test_floors() {
        let mut scan = Scan::empty();
        let ti = crate::authority::test_integrity::analyze_bytes(
            "tests/test_a.py",
            b"def test_ok(x):\n    assert x == 1\n",
            LangDialect::Python2,
        );
        scan.files.push(FileFacts {
            raw_path: "tests/test_a.py".into(),
            content_sha256: String::new(),
            dialect: LangDialect::Python2,
            role: crate::facts_types::FileRole::Test,
            decode_mode: "utf8".into(),
            line_count: 2,
            token_count: 0,
            bodies: Vec::new(),
            imports: Vec::new(),
            directives: Vec::new(),
            errors: Vec::new(),
            ignores: Vec::new(),
            reach: Default::default(),
            names: Default::default(),
            test_integrity: ti,
        });

        let mut sources = BTreeMap::new();
        sources.insert(
            FILES[1].to_string(),
            format!("schema = 1\ndetector = \"{TAG}\"\n[limits]\nwarn_lines = 1200\nhard_fail_lines = 2000\n").into_bytes(),
        );
        let mut proposal = Policy::load(&sources).unwrap();

        // Missing [tests] table
        let f_missing = verify_bootstrap_consistency(&proposal, &scan);
        assert!(f_missing.iter().any(|f| f.rule == "goodfence-bootstrap-inconsistent" && f.symbol == "tests"));

        // Understated (0, 0)
        proposal.baseline.tests.insert("python:tests".into(), TestFloor { active_tests: 0, assert_calls: 0 });
        let f_under = verify_bootstrap_consistency(&proposal, &scan);
        assert!(f_under.iter().any(|f| f.rule == "goodfence-bootstrap-inconsistent" && f.symbol == "tests"));

        // Overstated (2, 2)
        proposal.baseline.tests.insert("python:tests".into(), TestFloor { active_tests: 2, assert_calls: 2 });
        let f_over = verify_bootstrap_consistency(&proposal, &scan);
        assert!(f_over.iter().any(|f| f.rule == "goodfence-bootstrap-inconsistent" && f.symbol == "tests"));

        // Exact match (1, 1)
        proposal.baseline.tests.insert("python:tests".into(), TestFloor { active_tests: 1, assert_calls: 1 });
        let f_exact = verify_bootstrap_consistency(&proposal, &scan);
        assert!(!f_exact.iter().any(|f| f.symbol == "tests"));
    }
}
