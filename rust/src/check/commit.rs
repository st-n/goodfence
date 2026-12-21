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
        )?;
        if let Some(outcome) = authority::bootstrap::evaluate(
            &base.data,
            &proposal,
            &before,
            &after,
            authority::DiffLines {
                changed: &changed,
                added: &added,
            },
            authority::EvalExtras { skips: Some(&extra_skips), junit: None, enforce_junit: false },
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
    )?;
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

/// Pre-push: every blob is already in the object database; bind each read to
/// the digest the snapshot recorded.
struct TreeSource<'a> {
    old: &'a Tree,
    new: &'a Tree,
    base: &'a Snapshot,
    candidate: &'a Snapshot,
    batch: std::cell::RefCell<crate::git::pack::Batch<'a>>,
}

impl TreeSource<'_> {
    fn side<'s>(
        &'s self,
        tree: &Tree,
        snap: &'s Snapshot,
        path: &str,
    ) -> Result<Option<std::borrow::Cow<'s, [u8]>>> {
        self.side_where(tree, snap, path, super::extra_skips::is_reg_mode)
    }
    fn side_where<'s>(
        &'s self,
        tree: &Tree,
        snap: &'s Snapshot,
        path: &str,
        accept: fn(u32) -> bool,
    ) -> Result<Option<std::borrow::Cow<'s, [u8]>>> {
        // `snap` was built from `tree`, so its record carries the leaf's mode; the leaf supplies the object id.
        let Some(leaf) = tree.get(path) else { return Ok(None) };
        super::extra_skips::side(snap, path, accept, |digest| {
            let id = gix_hash::ObjectId::from_hex(leaf.oid.as_bytes()).map_err(|_| git::invalid())?;
            let bytes = self.batch.borrow_mut().get(id, gix_object::Kind::Blob)?;
            authority::skips::bind_blob(bytes, digest)
        })
    }
}

impl super::extra_skips::ExtraSource for TreeSource<'_> {
    fn cand(&self, path: &str) -> Result<Option<std::borrow::Cow<'_, [u8]>>> {
        self.side(self.new, self.candidate, path)
    }
    fn base(&self, path: &str) -> Result<Option<std::borrow::Cow<'_, [u8]>>> {
        self.side(self.old, self.base, path)
    }
    fn new_is_reg(&self, path: &str) -> bool {
        self.new.get(path).is_some_and(|l| super::extra_skips::is_reg_mode(l.mode))
    }
    fn new_is_link(&self, path: &str) -> bool {
        self.new.get(path).is_some_and(|l| super::extra_skips::is_link_mode(l.mode))
    }
    fn cand_link(&self, path: &str) -> Result<Option<std::borrow::Cow<'_, [u8]>>> {
        self.side_where(self.new, self.candidate, path, super::extra_skips::is_link_mode)
    }
    fn old_is_reg(&self, path: &str) -> bool {
        self.old.get(path).is_some_and(|l| super::extra_skips::is_reg_mode(l.mode))
    }
    fn old_contains(&self, path: &str) -> bool {
        self.old.contains_key(path)
    }
    fn bare_cr(&self, path: &str) -> crate::git::raw::BareCr {
        self.candidate.bare_cr.get(path).copied().unwrap_or(crate::git::raw::BareCr::Unknown)
    }
}

fn collect_extra_skips_commit(
    db: &Database,
    trees: (&Tree, &Tree),
    snaps: (&Snapshot, &Snapshot),
    changed: &BTreeSet<String>,
    scans: (&authority::Scan, &authority::Scan, Option<&authority::Scan>),
    added_lines: &mut BTreeMap<String, BTreeSet<u32>>,
) -> Result<authority::ExtraSkips> {
    let src = TreeSource { old: trees.0, new: trees.1, base: snaps.0, candidate: snaps.1, batch: db.batch().into() };
    super::extra_skips::collect_extra_skips_core(changed, scans, added_lines, &src)
}
