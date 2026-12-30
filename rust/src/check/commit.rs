#![forbid(unsafe_code)]
//! Object-only pre-push evaluation. No index, disk cache, or live candidate.

use super::{
    extra_skips::{ExtraSource, collect_extra_skips},
    objects::{Snapshot, both},
    prior_lines::prior_lines,
    project,
    report::Channel,
    scan,
    scripts::Scripts,
    sides::{Asked, Pair, Side},
    today,
    tree_source::TreeSource,
    workers,
};
use crate::{
    authority::{self, FILES, Outcome, Policy, local::Own},
    cache::Cache,
    custody::paths::matches_security_glob,
    git::{
        self, Tree,
        admin::Admin,
        merge::topic,
        pack::Database,
        status::tree,
    },
    law,
    prepush::{
        history::{self, Ended},
        plan::{Candidate, Evaluation, load_policy, policy_settings},
        refuse, remaining,
    },
    resolvers::TestNames,
    types::FenceResult as Result,
};
use gix_hash::ObjectId as Id;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

fn trees(admin: &Admin, db: &Database, eval: &Evaluation, deadline: Instant) -> Result<(Tree, Tree)> {
    if let Candidate::ProspectiveMerge { head, bases } = &eval.candidate {
        return topic(admin, db, bases, [eval.base, *head], deadline);
    }
    let mut base = tree(db, eval.base)?;
    let proposed = match &eval.candidate {
        Candidate::Commit(head) | Candidate::ProspectiveMerge { head, .. } => tree(db, *head)?,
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

/// The answer for a change without a policy on either side.
fn outside() -> Outcome {
    Outcome::of("team", vec![])
}

/// Judge the first policy with the rest of its change, against a target that has none.
pub(super) fn first_policy(
    db: &Database,
    trees: (&Tree, &Tree),
    (base, candidate): (&Snapshot, &Snapshot),
    proposal: &Policy,
    changed: &BTreeSet<String>,
    pool: &rayon::ThreadPool,
) -> Result<(Outcome, authority::Scan)> {
    let views = [(base, &proposal.config), (candidate, &proposal.config)];
    let [original, current] = project(views, TestNames::Schema1, BTreeMap::new(), pool, Cache::default())?;
    let mut added = super::extra_skips::added_lines(current.iter(), changed, |p| trees.0.contains_key(p), base, candidate);
    let mut sources = TreeSource::new(db, trees, (base, candidate));
    let scripts = Scripts::default();
    let before = scan(original, base, &proposal.config, Side::Base(&mut sources), &scripts)?;
    // The numbers of a first policy have nothing to fall below, so no name is judged here.
    let mut after = scan(current, candidate, &proposal.config, Side::Candidate(&mut sources), &scripts)?;
    after.prior_lines = prior_lines(proposal.size_limits()[1], changed, &before, &[&after], &sources)?;
    let extra_skips = collect_extra_skips(changed, (&before, &after, None), &mut added, &sources)?;
    let outcome = authority::bootstrap::evaluate(
        proposal,
        &before,
        &after,
        authority::DiffLines { changed, added: &added },
        authority::EvalExtras { skips: Some(&extra_skips), ..Default::default() },
        &today()?,
    )?;
    Ok((outcome.ok_or_else(|| crate::graph::invalid("bootstrap evaluation declined"))?, after))
}

/// The change, and what became worse since a policy that these commits had before and lost.
pub(crate) fn evaluate_commit(admin: &Admin, db: &Database, eval: &Evaluation, deadline: Instant) -> Result<Outcome> {
    let own = Own::read(admin)?;
    let since = match (eval.candidate.clone(), &own) {
        (Candidate::First(head), Some(own)) => Some((law::states::accepted_since(db, own, head)?, head)),
        (Candidate::First(head), None) if law::takes(&crate::prepush::search::policy_at(db, head)?) => Some(((law::states::first(db, head)?, None), head)),
        _ => None,
    };
    let whole = since.as_ref().map(|((base, _), head)| Evaluation { to_target: eval.to_target, ..step(*base, *head) });
    let judged = whole.as_ref().unwrap_or(eval);
    let mut outcome = judge(admin, db, judged, deadline)?;
    outcome.notices.extend(since.and_then(|((_, told), _)| told));
    if outcome.findings.iter().any(|f| f.detail.starts_with(authority::words::ALONE)) {
        outcome = beside_move(admin, db, judged, outcome, deadline)?;
    }
    let (Candidate::Commit(head) | Candidate::First(head) | Candidate::ProspectiveMerge { head, .. }) = eval.candidate else {
        return Ok(outcome);
    };
    let accepted = eval.since.is_some() && history::is_policy(db, eval.base)?;
    if outcome.ok && !accepted && history::is_policy(db, head)? {
        for lost in history::ended(db, head, eval.since, Some(deadline))? {
            let now = judge(admin, db, &step(lost.last, head), deadline)?;
            if !now.ok && !came_back(admin, db, &lost, deadline) {
                outcome = now;
                outcome.notices.push(lost.notice());
                break;
            }
        }
    }
    Ok(outcome)
}

/// Version 2 asks less of old code, so work beside the move to it could hide behind it. It hides nothing if the rules from
/// before pass it and the move loosens nothing. An error, as from a policy that cannot be read, is no proof.
fn beside_move(admin: &Admin, db: &Database, eval: &Evaluation, mut stopped: Outcome, deadline: Instant) -> Result<Outcome> {
    let (old, mut new) = trees(admin, db, eval, deadline)?;
    let is_policy = |path: &str| path == authority::ATTRIBUTES || FILES.contains(&path);
    new.retain(|path, _| !is_policy(path));
    new.extend(old.iter().filter(|(path, _)| is_policy(path)).map(|(path, leaf)| (path.clone(), leaf.clone())));
    let Ok(work) = judge_trees(admin, db, eval, (old, new), deadline) else { return Ok(stopped) };
    if let Some(first) = work.findings.iter().find(|f| f.hard()) {
        stopped.notices.push(format!("{BESIDE_MOVE} and the old rules stop that too: {} {}", first.rule, first.file));
        return Ok(stopped);
    }
    let moved = Evaluation { candidate: eval.candidate.clone(), to_target: true, ..step(eval.base, eval.base) };
    let Some(mut passed) = judge(admin, db, &moved, deadline).ok().filter(|moved| moved.ok) else { return Ok(stopped) };
    passed.notices.push(format!("{BESIDE_MOVE} and the push passes because the old rules pass that too; a pull request with both stops."));
    Ok(passed)
}

/// How the line about such a push begins.
pub(crate) const BESIDE_MOVE: &str = "The move to version 2 comes with other work,";

/// A part of old history, which nobody changes with this push. So it belongs to none of the pushed refs.
fn step(base: Id, head: Id) -> Evaluation {
    Evaluation { candidate: Candidate::Commit(head), base, since: Some(base), refs: vec![], to_target: false }
}

/// Whether nothing was worse when there was a policy again. Then the gap hides nothing, and what came later belongs to
/// the policy that is judged.
fn came_back(admin: &Admin, db: &Database, lost: &Ended, deadline: Instant) -> bool {
    // An error, as from a policy that cannot be read, is no proof.
    let as_good = |&again: &Id| judge(admin, db, &step(lost.last, again), deadline).is_ok_and(|outcome| outcome.ok);
    !lost.again.is_empty() && lost.again.iter().all(as_good)
}

fn judge(
    admin: &Admin,
    db: &Database,
    eval: &Evaluation,
    deadline: Instant,
) -> Result<Outcome> {
    remaining(deadline)?;
    judge_trees(admin, db, eval, trees(admin, db, eval, deadline)?, deadline)
}

fn judge_trees(admin: &Admin, db: &Database, eval: &Evaluation, (old, new): (Tree, Tree), deadline: Instant) -> Result<Outcome> {
    if let Some(path) = super::odd_policy_entry(new.iter().map(|(path, leaf)| (path, leaf.mode))) {
        return Ok(super::blocked_by_entry(path));
    }
    let pool = workers(None)?;
    let cache = Cache::default();
    git::status::audit(admin, db, &old)?;
    git::status::audit_change(admin, db, [&old, &new], crate::gate_configs::is_gate_config_path)?;
    // It is in no commit, so the push cannot bring it. What the folder has now is what this clone wants to go by.
    let own = Own::read(admin)?;
    if own.is_none() && [&old, &new].into_iter().all(|files| !authority::bootstrap::has_policy(files.keys().map(String::as_str))) {
        return Ok(outside());
    }
    let read = both(db, (&old, &new), &pool, &cache)?;
    db.recheck(&admin.common)?;
    let evaluate = |(mut base, mut candidate): (Snapshot, Snapshot)| {
        if let Some(own) = &own {
            super::local::put_own(own, &mut base, &mut candidate)?;
        }
        let mut outcome = evaluate(admin, db, eval, deadline, (&old, &new), (base, candidate), (&pool, cache))?;
        outcome.notices.extend(own.as_ref().and_then(Own::difference).map(str::to_owned));
        Ok(outcome)
    };
    read.named(evaluate, |outcome| outcome)
}

fn evaluate(
    admin: &Admin,
    db: &Database,
    eval: &Evaluation,
    deadline: Instant,
    (old, new): (&Tree, &Tree),
    (mut base, mut candidate): (Snapshot, Snapshot),
    (pool, cache): (&rayon::ThreadPool, Cache),
) -> Result<Outcome> {
    if [&base.data, &candidate.data].into_iter().any(law::takes) {
        let paths = old.keys().chain(new.keys());
        let changed = paths.filter(|path| old.get(*path) != new.get(*path)).cloned().collect();
        let grounds = law::states::grounds(admin, db, &base.data, eval.base)?;
        let channel = Channel::PrePush { to_target: eval.to_target };
        let branch = law::states::branch(admin, db, &base.data, eval.base)?;
        let day = &today()?;
        let asked = Asked { channel, changed: &changed, is_step: eval.refs.is_empty(), day, junit: None, grounds: &grounds, branch: branch.as_deref(), drop_hidden: super::drop_hidden };
        let source = || TreeSource::new(db, (old, new), (&base, &candidate));
        let mut pair = Pair { base: &base, candidate: &candidate, sources: [source(), source()] };
        let scans = super::Scans::new([&base, &candidate], BTreeMap::new(), Cache::default(), pool);
        if let Some(mut outcome) = pair.judge(asked, |side, s, cfg| scans.scan(side, s, cfg))? {
            if !outcome.ok {
                outcome.notices.extend(law::states::ahead(admin, db, eval.base, eval.candidate.commit())?);
            }
            return Ok(outcome);
        }
    }
    if !authority::bootstrap::has_policy(old.keys().map(String::as_str)) {
        if !new.contains_key(FILES[1]) {
            return Ok(Outcome::blocked(
                "goodfence-baseline-invalid",
                FILES[1],
                "missing baseline",
            ));
        }
        let proposed = policy_settings(&mut candidate.data)?;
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
            return Ok(Outcome::blocked(
                "goodfence-policy-mixed",
                FILES[0],
                "added orphan permission",
            ));
        }
        remaining(deadline)?;
        return first_policy(db, (old, new), (&base, &candidate), &proposal, &changed, pool).map(|(outcome, _)| outcome);
    }
    let target = load_policy(&mut base.data);
    if !new.contains_key(FILES[1]) || old.contains_key(FILES[0]) && !new.contains_key(FILES[0]) {
        return Ok(Outcome::blocked(
            "goodfence-baseline-invalid",
            FILES[1],
            "deleted policy",
        ));
    }
    let proposed = policy_settings(&mut candidate.data)?;
    let proposal = Policy::load(&candidate.data)?;
    let changed: BTreeSet<_> = old
        .keys()
        .chain(new.keys())
        .filter(|path| old.get(*path) != new.get(*path))
        .cloned()
        .collect();
    let (protected, target) = match target {
        Ok(found) => found,
        Err(err) if !Policy::load_target(&base.data).is_err_and(|why| Policy::is_repairable(&why, &base.data)) => return Err(err),
        Err(err) if !authority::is_policy_only(&changed) => {
            return Err(refuse(format!("{}; the target branch has this mistake: repair it in a push that changes only the policy", err.message)));
        }
        Err(_) => {
            remaining(deadline)?;
            let [files] = project([(&candidate, &proposal.config)], TestNames::Schema1, BTreeMap::new(), pool, cache)?;
            let mut sources = TreeSource::new(db, (old, new), (&base, &candidate));
            let scripts = Scripts::default();
            let mut after = scan(files, &candidate, &proposal.config, Side::Candidate(&mut sources), &scripts)?;
            // Only policy files changed, so every other file is what it was.
            after.prior_lines = super::prior_lines::unchanged(proposal.size_limits()[1], &after);
            return Outcome::repair(&proposal, &after, &today()?, &changed, None, false);
        }
    };
    if !proposed
        .hooks
        .allow_orphan_refs
        .is_subset(&protected.hooks.allow_orphan_refs)
        && changed.iter().any(|path| !FILES.contains(&path.as_str()))
    {
        return Ok(Outcome::blocked(
            "goodfence-policy-mixed",
            FILES[0],
            "added orphan permission",
        ));
    }

    remaining(deadline)?;
    let source = || TreeSource::new(db, (old, new), (&base, &candidate));
    let mut pair = Pair { base: &base, candidate: &candidate, sources: [source(), source()] };
    let (lost, engine_notices) = pair.transition(&target, &eval.base.to_string(), &changed)?;
    if !lost.is_empty() {
        let mut outcome = Outcome { notices: engine_notices, ..outside() };
        outcome.include(lost);
        return Ok(outcome);
    }
    // Extract each distinct file once across both policies. When they agree
    // the third projection is empty and the candidate scan serves both roles.
    let distinct = target.config != proposal.config;
    let empty = Snapshot::default();
    let views = [
        (&base, &target.config),
        (&candidate, &proposal.config),
        (if distinct { &candidate } else { &empty }, &target.config),
    ];
    let [original, current, against_target] = project(views, TestNames::Schema1, BTreeMap::new(), pool, cache)?;
    let mut added = super::extra_skips::added_lines(
        current.iter().chain(&against_target),
        &changed,
        |p| old.contains_key(p),
        &base,
        &candidate,
    );
    let mut sources = TreeSource::new(db, (old, new), (&base, &candidate));
    let scripts = Scripts::default();
    let before = scan(original, &base, &target.config, Side::Base(&mut sources), &scripts)?;
    let mut after = scan(current, &candidate, &proposal.config, Side::Candidate(&mut sources), &scripts)?;
    let mut extra = distinct
        .then(|| scan(against_target, &candidate, &target.config, Side::Candidate(&mut sources), &scripts))
        .transpose()?;
    super::hidden_tests::drop_hidden_tests(
        after.files.iter_mut().chain(extra.iter_mut().flat_map(|s| s.files.iter_mut())),
        &changed,
        old.keys(),
        &sources,
    )?;
    if distinct {
        after.prior_scripts = Some(scripts.of_snapshot(&base, &proposal.config));
    }
    remaining(deadline)?;
    let limit = target.size_limits()[1].min(proposal.size_limits()[1]);
    let views: Vec<&authority::Scan> = std::iter::once(&after).chain(&extra).collect();
    let lines = prior_lines(limit, &changed, &before, &views, &sources)?;
    if let Some(scan) = &mut extra {
        scan.prior_lines.clone_from(&lines);
    }
    after.prior_lines = lines;
    let extra_skips = collect_extra_skips(&changed, (&before, &after, extra.as_ref()), &mut added, &sources)?;
    let compressed = authority::compression(&proposal, &changed, [&before, &after], [&|path| sources.base(path), &|path| sources.cand(path)], false)?;
    let mut outcome = authority::compare_with_skips(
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
    )?;
    outcome.notices.extend(engine_notices);
    outcome.notices.append(&mut after.resolution.notices);
    if !compressed.is_empty() {
        outcome.include(compressed);
    }
    Ok(outcome)
}
