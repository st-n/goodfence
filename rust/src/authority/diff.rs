use super::findings::evaluate;
use super::policy::*;
use super::{recount, rekey};
pub(crate) use super::types::{CompareScans, DiffLines, ExtraSkips};
use super::types::{EvalExtras, Finding, Outcome};
use crate::{
    custody::matches_security_glob,
    facts_types::FileFacts,
    graph::{clones::verify_ids, sha256},
    types::FenceResult,
};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn added_lines_for<'f, 'a>(
    files: impl Iterator<Item = &'f FileFacts>,
    changed: &BTreeSet<String>,
    old_contains: impl Fn(&str) -> bool,
    base_bytes: impl Fn(&str) -> Option<&'a [u8]>,
    cand_bytes: impl Fn(&str) -> Option<&'a [u8]>,
) -> BTreeMap<String, BTreeSet<u32>> {
    let mut out = BTreeMap::new();
    for f in files {
        let p = &f.raw_path;
        if out.contains_key(p)
            || !changed.contains(p)
            || !f.directives.iter().any(|d| d.kind == "skip")
        {
            continue;
        }
        let added = if old_contains(p) {
            match (base_bytes(p), cand_bytes(p)) {
                (Some(a), Some(b)) => added_line_numbers(a, b),
                _ => (1..=f.line_count.max(1)).collect(),
            }
        } else {
            (1..=f.line_count.max(1)).collect()
        };
        out.insert(p.clone(), added);
    }
    out
}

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
        for table in a.layers.changed(&b.layers) {
            self.loose.push(format!("config.layers.{table} changed"));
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
        let (before, after) = (&a.size.compression, &b.size.compression);
        let strictness = |mode: &str| ["off", "warn", "fail"].iter().position(|known| *known == mode);
        if strictness(after) < strictness(before) {
            self.loose.push(format!("config.size.compression changed ({before} -> {after})"));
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
        self.scripts(a, b);
        self.ci(&a.ci, &b.ci);
        self.layers(a, b);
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
        self.sets(
            "config.tests.integrity.oracle_globs",
            &a.tests.integrity.oracle_globs.iter().cloned().collect(),
            &b.tests.integrity.oracle_globs.iter().cloned().collect(),
            false,
        );
        if a.tests.integrity.junit_enabled != b.tests.integrity.junit_enabled {
            let dst = if b.tests.integrity.junit_enabled { &mut self.tight } else { &mut self.loose };
            dst.push(format!(
                "config.tests.integrity.junit_enabled changed ({} -> {})",
                a.tests.integrity.junit_enabled, b.tests.integrity.junit_enabled
            ));
        }
        if a.tests.integrity.per_package_floor != b.tests.integrity.per_package_floor {
            let dst = if b.tests.integrity.per_package_floor { &mut self.tight } else { &mut self.loose };
            dst.push(format!(
                "config.tests.integrity.per_package_floor changed ({} -> {})",
                a.tests.integrity.per_package_floor, b.tests.integrity.per_package_floor
            ));
        }
        for pkg in x
            .tests
            .keys()
            .chain(y.tests.keys())
            .collect::<BTreeSet<_>>()
        {
            match (x.tests.get(pkg), y.tests.get(pkg)) {
                (Some(_), None) => self.loose.push(format!("tests.{pkg} dropped from baseline")),
                (None, Some(_)) => self.tight.push(format!("tests.{pkg} added baseline floor")),
                (Some(ot), Some(nt)) => {
                    for (field, ov, nv) in [
                        ("active_tests", ot.active_tests, nt.active_tests),
                        ("assert_calls", ot.assert_calls, nt.assert_calls),
                    ] {
                        if nv < ov {
                            self.loose.push(format!("tests.{pkg}.{field} lowered ({ov} -> {nv})"));
                        } else if nv > ov {
                            self.tight.push(format!("tests.{pkg}.{field} raised ({ov} -> {nv})"));
                        }
                    }
                }
                (None, None) => {}
            }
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

// Same conservative selector proof as layer_config.selector_covers.
fn subset(left: &[String], right: &[String]) -> bool {
    left.iter().all(|item| {
        right.iter().any(|pattern| {
            item == pattern
                || pattern == "**"
                || if !item.contains(['*', '?', '[']) {
                    crate::custody::paths::matches_posix_glob(item, std::slice::from_ref(pattern))
                } else {
                    pattern.strip_suffix("/**").is_some_and(|prefix| {
                        !prefix.contains(['*', '?', '[']) && item.strip_prefix(prefix).is_some_and(|s| s.starts_with('/'))
                    })
                }
        })
    })
}

impl Changes {
    fn layers(&mut self, old: &Config, new: &Config) {
        let before: BTreeMap<_, _> = old.rules().iter().map(|r| (&r.id, r)).collect();
        let after: BTreeMap<_, _> = new.rules().iter().map(|r| (&r.id, r)).collect();
        for id in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
            let label = format!("layers.forbid `{id}`");
            let Some(a) = before.get(id) else {
                self.tight.push(format!("{label} added"));
                continue;
            };
            let Some(b) = after.get(id) else {
                self.loose.push(format!("{label} removed"));
                continue;
            };
            // A rule takes every file unless it names a role.
            for (key, left, right) in [("from_role", a.from_role, b.from_role), ("to_role", a.to_role, b.to_role)] {
                if left != right {
                    let out = if right.is_none() { &mut self.tight } else { &mut self.loose };
                    out.push(format!("{label}.{key} changed"));
                }
            }
            for (key, left, right, selectors, reverse) in [
                ("langs", &a.langs, &b.langs, false, false),
                ("from", &a.from, &b.from, true, false),
                ("except_from", &a.except_from, &b.except_from, true, true),
                ("to", &a.to, &b.to, true, false),
                ("to_external", &a.to_external, &b.to_external, false, false),
            ] {
                if left == right {
                    continue;
                }
                if key.starts_with("to") && a.to.is_empty() != b.to.is_empty() {
                    if key == "to" {
                        self.loose
                            .push(format!("{label} destination kind changed (to vs to_external)"));
                    }
                    continue;
                }
                let within = |x: &[String], y: &[String]| {
                    if selectors {
                        subset(x, y)
                    } else {
                        x.iter().all(|v| y.contains(v))
                    }
                };
                let name = format!("{label}.{key}");
                match (within(left, right), within(right, left)) {
                    (true, true) => {}
                    (true, false) => {
                        let out = if reverse { &mut self.loose } else { &mut self.tight };
                        out.push(format!("{name} widened"));
                    }
                    (false, true) => {
                        let out = if reverse { &mut self.tight } else { &mut self.loose };
                        out.push(format!("{name} narrowed"));
                    }
                    (false, false) => {
                        let cause = if selectors {
                            "changed (inclusion unproved)"
                        } else {
                            "narrowed"
                        };
                        self.loose.push(format!("{name} {cause}"));
                        let (added, prior) = if reverse { (left, right) } else { (right, left) };
                        if !selectors
                            || added
                                .iter()
                                .any(|v| !v.contains(['*', '?', '[']) && !subset(std::slice::from_ref(v), prior))
                        {
                            let change = if reverse { "narrowed" } else { "widened" };
                            self.tight.push(format!("{name} {change}"));
                        }
                    }
                }
            }
            for (key, left, right, permission) in
                [("dev", a.dev, b.dev, false), ("waivable", a.waivable, b.waivable, true)]
            {
                if left != right {
                    let out = if permission == right {
                        &mut self.loose
                    } else {
                        &mut self.tight
                    };
                    out.push(format!("{label}.{key} changed to {right}"));
                }
            }
        }
    }

    fn scripts(&mut self, a: &Config, b: &Config) {
        let set = |values: &[String]| values.iter().cloned().collect();
        self.sets(
            "config.hooks.allow_orphan_refs",
            &set(&a.hooks.allow_orphan_refs),
            &set(&b.hooks.allow_orphan_refs),
            true,
        );
        for (lang, old, new) in [
            ("shell", &a.shell, &b.shell),
            ("powershell", &a.powershell, &b.powershell),
        ] {
            self.sets(
                &format!("config.{lang}.gate_commands"),
                &set(&old.gate_commands),
                &set(&new.gate_commands),
                false,
            );
            self.sets(
                &format!("config.{lang}.allow_suppressions"),
                &set(&old.allow_suppressions),
                &set(&new.allow_suppressions),
                true,
            );
            if old.source_roots != new.source_roots {
                self.loose.push(format!("config.{lang}.source_roots changed"));
            }
            for (key, x, y) in [
                ("function_warn_lines", old.function_warn_lines, new.function_warn_lines),
                ("function_fail_lines", old.function_fail_lines, new.function_fail_lines),
            ] {
                if x != y {
                    let name = format!("config.{lang}.{key}");
                    match (x, y) {
                        (_, None) => self.loose.push(format!("{name} removed")),
                        (None, _) => self.tight.push(format!("{name} added")),
                        (Some(l), Some(r)) if r > l => self.loose.push(format!("{name} raised")),
                        _ => self.tight.push(format!("{name} lowered")),
                    }
                }
            }
        }
    }

    fn ci(&mut self, a: &CiConfig, b: &CiConfig) {
        for (key, x, y) in [
            ("workflows", a.workflows, b.workflows),
            ("scripts_json", a.scripts_json, b.scripts_json),
            ("makefiles", a.makefiles, b.makefiles),
            ("config_slices", a.config_slices, b.config_slices),
        ] {
            if x != y {
                if y {
                    self.tight.push(format!("config.ci.{key} enabled"));
                } else {
                    self.loose.push(format!("config.ci.{key} disabled"));
                }
            }
        }
        let set = |values: &[String]| values.iter().cloned().collect();
        self.sets(
            "config.ci.required_commands",
            &set(&a.required_commands),
            &set(&b.required_commands),
            false,
        );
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
                let setting = if matches_security_glob(p, &a.protected_globs) {
                    "`protected_globs`"
                } else {
                    "`[[layers.forbid]] except_from`"
                };
                let mut finding = Finding::new(
                    "policy-mixed",
                    p,
                    "protected-path",
                    "separate change containing only protected paths",
                    &format!("changed with {other} unprotected path(s)"),
                    &format!("paths matching {setting} cannot be combined with other changes"),
                );
                finding.anchor = format!("protected\0{p}");
                out.push(finding);
            }
        }
    }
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
    compare_with_skips(
        target,
        proposal,
        CompareScans { before, after, under_target },
        diff_lines,
        None,
        day,
    )
}

pub(crate) fn compare_with_skips(
    target: &Policy,
    proposal: &Policy,
    scans: CompareScans<'_>,
    diff_lines: DiffLines<'_>,
    extra: Option<&ExtraSkips>,
    day: &str,
) -> FenceResult<Outcome> {
    compare_with_skips_and_junit(
        target,
        proposal,
        scans,
        diff_lines,
        EvalExtras { skips: extra, ..EvalExtras::default() },
        day,
    )
}

pub(crate) fn compare_with_skips_and_junit(
    target: &Policy,
    proposal: &Policy,
    scans: CompareScans<'_>,
    diff_lines: DiffLines<'_>,
    extras: EvalExtras<'_>,
    day: &str,
) -> FenceResult<Outcome> {
    let CompareScans { before, after, under_target } = scans;
    let (changed, added_lines) = (diff_lines.changed, diff_lines.added);
    date(day)?;
    let touched: Vec<_> = changed.iter().filter(|s| !FILES.contains(&s.as_str())).collect();
    let mixed = !touched.is_empty();
    let mut notes = vec![];
    let mut out = vec![];
    let mut diff = Changes::default();
    let finish = |authority: &Policy, out: Vec<Finding>, waived, notes| {
        let known = if out.iter().any(Finding::hard) { recount::known(target, [before, after], changed) } else { vec![] };
        let mut outcome = Outcome::finish(authority, after, out, waived, notes);
        outcome.known_before(&known, changed, &BTreeSet::new());
        outcome
    };
    super::findings::reexport_cycles(before, after, &mut out);
    super::findings::unexplained_csharp_usings(before, after, changed, &mut out);
    protected(&target.config, &proposal.config, &touched, &mut out, &mut notes);
    super::test_integrity::evaluate_oracle_globs(&target.config, &proposal.config, &touched, &mut out, &mut notes);
    out.extend(super::lockfiles::compare(
        &target.config.lockfiles.cargo,
        &proposal.config.lockfiles.cargo,
        before,
        after,
        mixed,
    ));
    let touched_set: BTreeSet<String> = touched.iter().map(|s| (*s).clone()).collect();
    let mut ci_cfgs: Vec<&Config> = Vec::new();
    if mixed {
        ci_cfgs.push(&target.config);
    }
    if ci_cfgs.is_empty()
        || proposal.config.ci != ci_cfgs[0].ci
        || proposal.config.shell != ci_cfgs[0].shell
        || proposal.config.powershell != ci_cfgs[0].powershell
        || proposal.config.exclude_dirs != ci_cfgs[0].exclude_dirs
        || proposal.config.generated_globs != ci_cfgs[0].generated_globs
        || proposal.config.vendor_globs != ci_cfgs[0].vendor_globs
    {
        ci_cfgs.push(&proposal.config);
    }
    for cfg in ci_cfgs {
        let eval_cfg = crate::gate_configs::GateEvalConfig {
            workflows: cfg.ci.workflows,
            scripts_json: cfg.ci.scripts_json,
            makefiles: cfg.ci.makefiles,
            config_slices: cfg.ci.config_slices,
            required_commands: &cfg.ci.required_commands,
            shell: &cfg.shell,
            powershell: &cfg.powershell,
            includes: &|p| cfg.includes(p),
            base_paths: &before.paths,
            cand_paths: &after.paths,
            branches: extras.branches,
        };
        let gates = crate::gate_configs::evaluate_gate_configs(
            &before.gate_configs,
            &after.gate_configs,
            &touched_set,
            &eval_cfg,
        );
        out.extend(Finding::of_gates(gates.findings, gates.unchecked));
        for n in gates.notices {
            if !notes.contains(&n) {
                notes.push(n);
            }
        }
    }
    verify_ids(
        before
            .families
            .iter()
            .chain(&after.families)
            .chain(&target.baseline.clone_family)
            .chain(&proposal.baseline.clone_family),
    )?;
    let moves = rekey::moves(before, under_target);
    let mapped = match rekey::map(target, before, under_target, &moves, false) {
        Ok(v) => v,
        Err(e) => {
            // Without transport the target's own policy decides, so an untouched baseline loosens nothing.
            if proposal.baseline != target.baseline {
                diff.loose.push(e.message);
            }
            target.clone()
        }
    };
    let comparison = rekey::comparison_base(target, &mapped, proposal);
    if comparison.baseline != target.baseline {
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
        match rekey::preview(target, comparison.clone(), under_target, &caps) {
            Ok(bytes) if bytes == proposal.baseline_bytes => {}
            Ok(_) => diff
                .loose
                .push("persisted baseline rekey differs from canonical preview".into()),
            Err(e) => diff.loose.push(e.message),
        }
    }
    diff.compare(&comparison, proposal, after);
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
    // The files of the policy keep their numbers above, and what they are compared with here is counted by one reader.
    let today = recount::recount(target, before);
    let mapped_today = rekey::map(&today, before, under_target, &moves, false).unwrap_or_else(|_| today.clone());
    let mut current = proposal.clone();
    recount::adopt(&mut current, target, &today);
    recount::adopt(&mut current, &mapped, &mapped_today);
    let proposal_today = &current;
    // No mapping and no added lines on the independent P -> P pass.
    let empty_added = BTreeMap::new();
    let empty_diff = DiffLines { changed, added: &empty_added };
    let (closure, _) = evaluate(proposal_today, after, day, None, empty_diff, EvalExtras::default(), true);
    let layers = after.resolution.layers.keys().filter(|key| after.resolution.is_told_by_link(&before.resolution, key));
    let told: BTreeSet<_> = layers.map(|key| key.symbol()).collect();
    let is_told = |f: &Finding| f.rule == "goodfence-layer-unresolved" && told.contains(&f.symbol);
    out.extend(closure.into_iter().filter(|f| f.hard() && !is_told(f)));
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
        return Ok(finish(target, out, vec![], notes));
    }
    let mut waived = vec![];
    if mixed {
        let (checks, used) = evaluate(
            &mapped_today,
            under_target,
            day,
            Some(before),
            DiffLines { changed, added: added_lines },
            extras,
            false,
        );
        out.extend(checks);
        waived.extend(used);
    }
    let (checks, used) = evaluate(
        proposal_today,
        after,
        day,
        Some(before),
        DiffLines { changed, added: added_lines },
        extras,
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
    Ok(finish(authority, out, waived, notes))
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
    match crate::myers::diff(a, b) {
        Some(res) => added.extend(res.inserted_b.into_iter().map(|y| (prefix + y + 1) as u32)),
        None => added.extend((prefix + 1..=prefix + m).map(|l| l as u32)),
    }
    added
}
