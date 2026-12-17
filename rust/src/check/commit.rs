#![forbid(unsafe_code)]
//! Object-only pre-push evaluation. No index, disk cache, or live candidate.

use super::{
    objects::{Snapshot, snapshot},
    project, scan, today, workers,
};
use crate::{
    authority::{self, Config, FILES, Finding, Outcome, Policy},
    cache::Cache,
    custody::paths::matches_security_glob,
    git::{
        self, Tree,
        admin::Admin,
        merge::merge_tree,
        pack::Database,
        status::tree,
    },
    prepush::{
        plan::{Candidate, Evaluation, Settings, settings},
        refuse, remaining,
    },
    types::FenceResult as Result,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

fn trees(db: &Database, eval: &Evaluation) -> Result<(Tree, Tree)> {
    let mut base = tree(db, eval.base)?;
    let proposed = match &eval.candidate {
        Candidate::Commit(head) => tree(db, *head)?,
        Candidate::ProspectiveMerge { head, bases } => merge_tree(db, bases, &mut base, &tree(db, *head)?, false)?,
        Candidate::First(head) => {
            let files = tree(db, *head)?;
            let protected = crate::prepush::plan::config(db, &files)?.protected_globs;
            base.retain(|p, _| {
                p.starts_with(".goodfence/") || matches_security_glob(p, &protected)
            });
            files
        }
        Candidate::Orphan(head) => {
            let mut files = tree(db, *head)?;
            base.retain(|p, _| p.starts_with(".goodfence/"));
            files.retain(|p, _| !p.starts_with(".goodfence/"));
            files.extend(base.clone());
            files
        }
    };
    Ok((base, proposed))
}

// S0's strict schema predates [hooks]. Only project that validated table
// for an older parser. Verify that all other TOML values are identical.
fn policy_settings(view: &mut Snapshot) -> Result<Settings> {
    let Some(bytes) = view.data.get(FILES[0]) else {
        return Ok(Settings::default());
    };
    let cfg = settings(bytes)?;
    if cfg.mode.as_deref() == Some("local") {
        return Err(refuse("local pin verification unavailable"));
    }
    if Config::parse(&view.data).is_err() {
        let raw = str::from_utf8(bytes).map_err(|_| git::invalid())?;
        let parse = |s: &str| toml::from_str::<toml::Table>(s).map_err(|_| git::invalid());
        let mut original = parse(raw)?;
        if original.remove("hooks").is_some() {
            let mut skip = false;
            let projected: String = raw
                .split_inclusive('\n')
                .filter(|line| {
                    if line.trim_start().starts_with('[') {
                        skip = line.trim_start().starts_with("[hooks]");
                    }
                    !skip
                })
                .collect();
            if parse(&projected)? != original {
                return Err(refuse("invalid hooks table"));
            }
            view.data.insert(FILES[0].into(), projected.into_bytes());
        }
    }
    Ok(cfg)
}

pub(crate) fn blocked(rule: &str, file: &str, detail: &str) -> Outcome {
    let finding = Finding {
        severity: "HARD FAIL".into(),
        rule: rule.into(),
        file: file.into(),
        line: 1,
        symbol: file.into(),
        expected: "valid policy".into(),
        actual: detail.into(),
        detail: detail.into(),
        anchor: file.into(),
    };
    Outcome {
        ok: false,
        mode: "team".into(),
        policy_digest: String::new(),
        hard_fail: 1,
        warn: 0,
        waived: vec![],
        notices: vec![],
        advisory: vec![],
        findings: vec![finding],
        files_by_lang: BTreeMap::new(),
        unresolved_edges: BTreeMap::new(),
    }
}

pub(crate) fn evaluate_commit(
    admin: &Admin,
    db: &Database,
    eval: &Evaluation,
    deadline: Instant,
) -> Result<Outcome> {
    remaining(deadline)?;
    let (old, new) = trees(db, eval)?;
    let pool = workers(None)?;
    let cache = Cache::default();
    git::status::audit(admin, db, &old)?;
    git::status::audit(admin, db, &new)?;
    let mut base = snapshot(db, &old, None, &pool, &cache, false)?;
    let mut candidate = snapshot(db, &new, None, &pool, &cache, true)?;
    db.recheck(&admin.common)?;
    let base_has_goodfence = old.keys().any(|p| p.starts_with(".goodfence/"));
    if authority::bootstrap::is_bootstrap(&base.data, base_has_goodfence) {
        if !new.contains_key(FILES[1]) {
            return Ok(blocked(
                "goodfence-baseline-invalid",
                FILES[1],
                "missing baseline",
            ));
        }
        let proposed = policy_settings(&mut candidate)?;
        let proposal = Policy::load(&candidate.data)?;
        let changed: BTreeSet<_> = old
            .keys()
            .chain(new.keys())
            .filter(|path| old.get(*path) != new.get(*path))
            .cloned()
            .collect();
        if !proposed.hooks.allow_orphan_refs.is_empty()
            && changed.iter().any(|path| !FILES.contains(&path.as_str()))
        {
            return Ok(blocked(
                "goodfence-policy-mixed",
                FILES[0],
                "added orphan permission",
            ));
        }
        remaining(deadline)?;
        let [original, current] = project(
            [(&base, &proposal.config), (&candidate, &proposal.config)],
            BTreeMap::new(),
            &pool,
            cache,
        )?;
        let mut added = authority::added_lines_for(
            current.iter(),
            &changed,
            |p| old.contains_key(p),
            |p| base.raw_bytes(p),
            |p| candidate.raw_bytes(p),
        );
        let before = scan(original, &base, &proposal)?;
        let after = scan(current, &candidate, &proposal)?;
        remaining(deadline)?;
        let extra_skips = collect_extra_skips_commit(
            db,
            (&old, &new),
            (&base, &candidate),
            &changed,
            (&before, &after, None),
            &mut added,
        );
        if let Some(outcome) = authority::bootstrap::evaluate(
            &base.data,
            &proposal,
            &before,
            &after,
            authority::DiffLines {
                changed: &changed,
                added: &added,
            },
            Some(&extra_skips),
            &today()?,
        )? {
            return Ok(outcome);
        }
        return Err(crate::graph::invalid("bootstrap evaluation declined"));
    }
    let protected = policy_settings(&mut base)?;
    let target = Policy::load(&base.data)?;
    if !new.contains_key(FILES[1]) || old.contains_key(FILES[0]) && !new.contains_key(FILES[0]) {
        return Ok(blocked(
            "goodfence-baseline-invalid",
            FILES[1],
            "deleted policy",
        ));
    }
    let proposed = policy_settings(&mut candidate)?;
    let proposal = Policy::load(&candidate.data)?;
    let changed: BTreeSet<_> = old
        .keys()
        .chain(new.keys())
        .filter(|path| old.get(*path) != new.get(*path))
        .cloned()
        .collect();
    if !proposed
        .hooks
        .allow_orphan_refs
        .is_subset(&protected.hooks.allow_orphan_refs)
        && changed.iter().any(|path| !FILES.contains(&path.as_str()))
    {
        return Ok(blocked(
            "goodfence-policy-mixed",
            FILES[0],
            "added orphan permission",
        ));
    }

    remaining(deadline)?;
    // Extract each distinct file once across both policies. When they agree
    // the third projection is empty and the candidate scan serves both roles.
    let distinct = target.config != proposal.config;
    let empty = Snapshot::default();
    let views = [
        (&base, &target.config),
        (&candidate, &proposal.config),
        (if distinct { &candidate } else { &empty }, &target.config),
    ];
    let [original, current, against_target] = project(views, BTreeMap::new(), &pool, cache)?;
    let mut added = authority::added_lines_for(
        current.iter().chain(&against_target),
        &changed,
        |p| old.contains_key(p),
        |p| base.raw_bytes(p),
        |p| candidate.raw_bytes(p),
    );
    let before = scan(original, &base, &target)?;
    let mut after = scan(current, &candidate, &proposal)?;
    let extra = distinct
        .then(|| scan(against_target, &candidate, &target))
        .transpose()?;
    if distinct {
        after.prior_scripts = Some(super::snapshot_scripts(&base, &proposal.config));
    }
    remaining(deadline)?;
    let extra_skips = collect_extra_skips_commit(
        db,
        (&old, &new),
        (&base, &candidate),
        &changed,
        (&before, &after, extra.as_ref()),
        &mut added,
    );
    authority::compare_with_skips(
        &target,
        &proposal,
        authority::CompareScans {
            before: &before,
            after: &after,
            under_target: extra.as_ref().unwrap_or(&after),
        },
        authority::DiffLines {
            changed: &changed,
            added: &added,
        },
        Some(&extra_skips),
        &today()?,
    )
}

fn collect_extra_skips_commit(
    db: &Database,
    trees: (&Tree, &Tree),
    snaps: (&Snapshot, &Snapshot),
    changed: &BTreeSet<String>,
    scans: (&authority::Scan, &authority::Scan, Option<&authority::Scan>),
    added_lines: &mut BTreeMap<String, BTreeSet<u32>>,
) -> authority::ExtraSkips {
    use super::{ExtraSkipLookup, collect_extra_skips_core, is_reg_mode};
    use crate::{authority::skips, resolvers};
    if changed.is_empty() {
        return authority::ExtraSkips::default();
    }
    let (old, new) = trees;
    let (base, candidate) = snaps;
    let mut batch = db.batch();
    let mut fetched_cand: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut fetched_base: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for p in changed {
        if let Some(leaf) = new.get(p)
            && is_reg_mode(leaf.mode)
            && candidate.raw_bytes(p).is_none()
            && let Ok(id) = gix_hash::ObjectId::from_hex(leaf.oid.as_bytes())
            && let Ok(bytes) = batch.get(id, gix_object::Kind::Blob)
        {
            fetched_cand.insert(p.clone(), bytes);
        }
        if let Some(leaf) = old.get(p)
            && is_reg_mode(leaf.mode)
            && base.raw_bytes(p).is_none()
            && resolvers::classify_source(p).is_some_and(|(d, _)| skips::is_lexed_skip_file(p, d))
            && let Ok(id) = gix_hash::ObjectId::from_hex(leaf.oid.as_bytes())
            && let Ok(bytes) = batch.get(id, gix_object::Kind::Blob)
        {
            fetched_base.insert(p.clone(), bytes);
        }
    }
    let cand_bytes = |p: &str| candidate.raw_bytes(p).or_else(|| fetched_cand.get(p).map(Vec::as_slice));
    let base_bytes = |p: &str| base.raw_bytes(p).or_else(|| fetched_base.get(p).map(Vec::as_slice));
    let new_is_reg = |p: &str| new.get(p).is_some_and(|leaf| is_reg_mode(leaf.mode));
    let old_is_reg = |p: &str| old.get(p).is_some_and(|leaf| is_reg_mode(leaf.mode));
    let old_contains = |p: &str| old.contains_key(p);
    collect_extra_skips_core(
        changed,
        scans,
        added_lines,
        &ExtraSkipLookup {
            cand_bytes: &cand_bytes,
            base_bytes: &base_bytes,
            new_is_reg: &new_is_reg,
            old_is_reg: &old_is_reg,
            old_contains: &old_contains,
        },
    )
}
