#![forbid(unsafe_code)]
//! What a first policy means for the commit that is checked out, and what it would find there.

use super::{drop_hidden, objects, read::Read, Scans, report::Channel, sides::{Asked, Pair, Side, listing}, tree_source::TreeSource, workers};
use crate::{
    authority::{Config, FILES, Finding, Scan},
    cache::Cache,
    git::{pack::Database, status::tree},
    graph,
    law,
    resolvers::{Sources, ctx::Ctx, language},
    types::FenceResult,
};
use gix_hash::ObjectId;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Mutex,
};

pub(crate) struct Commit {
    files: Read<objects::Snapshot>,
    /// Paths that differ from the commit, policy files included.
    pub changed: Vec<String>,
    command: &'static str,
}

pub(crate) struct Measured {
    pub files: BTreeMap<String, usize>,
    /// The line about program files that no rule reads.
    pub not_judged: Option<String>,
    pub suppressions: usize,
    pub skips: usize,
    /// Lines of the code over the hard limit.
    pub oversized: BTreeMap<String, u32>,
    /// Workflows that cannot be read, with the cause.
    pub unread_workflows: BTreeMap<String, String>,
    /// Source files that cannot be read in full, with the cause.
    pub unread_files: BTreeMap<String, String>,
    pub submodules: Vec<String>,
    pub links: Vec<Link>,
    /// What would block the pull request that brings the policy.
    pub blocks: Vec<Finding>,
}

pub(crate) struct Link {
    pub path: String,
    pub target: String,
    pub behind: Behind,
}

/// What a link leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Behind {
    Checked,
    LeftOutFile,
    LeftOut,
    Outside,
}

/// `command` is the one that says what was not read.
pub(crate) fn commit(root: &Path, includes: &dyn Fn(&str) -> bool, command: &'static str) -> FenceResult<Commit> {
    let (files, changed) = objects::committed(root, includes, &workers(None)?)?;
    Ok(Commit { files, changed, command })
}

/// Skips that a change could not add without a reason.
fn is_plain_skip(path: &str, d: &crate::facts_types::DirectiveFact) -> bool {
    d.kind == "skip"
        && d.rule != "goodfence-test-skip-exempt"
        && graph::skip(path, d).0 != "goodfence-bare-cr"
}

fn by_language(scan: &Scan) -> BTreeMap<String, usize> {
    let mut files = BTreeMap::new();
    for lang in scan.files.iter().map(|f| language(f.dialect)).chain(scan.scripts.iter().map(|f| f.lang)) {
        *files.entry(super::unjudged::plain(lang).to_owned()).or_default() += 1;
    }
    files
}

/// Links that stand for a folder, or for a file that a rule would read, in the order of their paths.
fn links(snapshot: &objects::Snapshot, config: &Config, scan: &Scan) -> Vec<Link> {
    let files = &snapshot.records;
    let checked: BTreeSet<&str> =
        scan.files.iter().map(|f| &f.raw_path).chain(scan.scripts.iter().map(|f| &f.path)).chain(scan.gate_configs.keys()).map(String::as_str).collect();
    let found = snapshot.links.iter().filter(|(path, _)| config.includes(path)).filter_map(|(path, target)| {
        let to = objects::led_to(&snapshot.links, path);
        // A link to the top folder has no name left.
        let folder = to.as_ref().map(|to| if to.is_empty() { String::new() } else { format!("{to}/") });
        let is_folder = folder.as_ref().is_some_and(|folder| files.range(folder.clone()..).next().is_some_and(|(file, _)| file.starts_with(folder)));
        let is_file = to.as_ref().is_some_and(|to| files.contains_key(to));
        // Later changes of a link in the place of a source file are findings of their own, and one to a text hides nothing.
        if is_file && !objects::is_source(path) {
            return None;
        }
        let behind = match to {
            Some(to) if is_file && checked.contains(to.as_str()) => Behind::Checked,
            Some(_) if is_file => Behind::LeftOutFile,
            Some(_) if folder.is_some_and(|folder| checked.range(folder.as_str()..).next().is_some_and(|file| file.starts_with(&folder))) => Behind::Checked,
            Some(_) if is_folder => Behind::LeftOut,
            _ => Behind::Outside,
        };
        Some(Link { path: path.clone(), target: String::from_utf8_lossy(target).into_owned(), behind })
    });
    found.collect()
}

/// Measure under `config`, then judge the branch with this policy as CI will: against `target`, a branch without one.
pub(crate) fn measure(
    commit: Commit,
    db: &Database,
    (target, head): (ObjectId, ObjectId),
    config: &str,
    other: (&str, &str),
) -> FenceResult<Measured> {
    let pool = workers(None)?;
    let policy: Sources = [(FILES[0], config), other].map(|(path, text)| (path.to_owned(), text.into())).into();
    let config = law::config(&policy)?.ok_or_else(|| graph::invalid("the first policy has another schema"))?;
    // What this policy leaves out is missing in no number.
    let snapshot = commit.files.map(|mut snapshot| {
        snapshot.refuse_large(|path| config.includes(path))?;
        for (path, bytes) in &policy {
            snapshot.records.insert(path.clone(), (0o100_644, *blake3::hash(bytes).as_bytes()));
            snapshot.data.insert(path.clone(), bytes.clone());
        }
        Ok(snapshot)
    })?;
    let (snapshot, unread) = snapshot.whole(objects::monitored)?;
    for line in unread {
        super::render::note(commit.command, &line);
    }
    let (old, new) = (tree(db, target)?, tree(db, head)?);
    let mut source = TreeSource::new(db, (&new, &new), (&snapshot, &snapshot));
    // Read as the check reads it, so that a file has the same role here: a test that code loads is code.
    let ctx = Ctx {
        files: &[],
        cfg: config.layers(),
        listing: &listing(&snapshot),
        read: &Mutex::new(Side::Candidate(&mut source)),
        includes: &|_| true,
        unity: None,
    };
    let scan = Scans::new([&snapshot, &snapshot], BTreeMap::new(), Cache::default(), &pool).scan(&ctx, &snapshot, &config)?;
    // A link and a submodule are no file of their name.
    let is_file = |mode: u32| mode & 0o170_000 == 0o100_000;
    let not_judged = super::unjudged::line(snapshot.records.iter().filter(|(_, (mode, _))| is_file(*mode)).map(|(path, _)| path), &config);
    let submodules = snapshot.records.iter().filter(|(path, (mode, _))| *mode == 0o160_000 && config.includes(path)).map(|(path, _)| path.clone()).collect();

    let base = objects::snapshot(db, &old, None, &pool, &Cache::default(), false)?;
    let mut changed: BTreeSet<String> = old.keys().chain(new.keys()).filter(|p| old.get(*p) != new.get(*p)).cloned().collect();
    changed.extend(policy.keys().cloned());
    let links = links(&snapshot, &config, &scan);
    let judge = |(base, candidate): (objects::Snapshot, objects::Snapshot)| {
        let sources = || TreeSource::new(db, (&old, &new), (&base, &candidate));
        let mut pair = Pair { base: &base, candidate: &candidate, sources: [sources(), sources()] };
        let asked = Asked { channel: Channel::Ci, changed: &changed, is_step: false, day: &super::today()?, junit: None, grounds: &Default::default(), branch: None, drop_hidden };
        let scans = Scans::new([&base, &candidate], BTreeMap::new(), Cache::default(), &pool);
        let outcome = pair.judge(asked, |side, s, cfg| scans.scan(side, s, cfg))?;
        outcome.ok_or_else(|| graph::invalid("the first policy was not judged"))
    };
    let findings = objects::compared(base, snapshot).named(judge, |outcome| outcome)?.findings;
    Ok(Measured {
        files: by_language(&scan),
        not_judged,
        suppressions: scan.files.iter().map(|f| f.directives.iter().filter(|d| d.kind == "suppression").count()).sum::<usize>()
            + scan.scripts.iter().map(|f| f.facts.suppressions.len()).sum::<usize>(),
        skips: scan.files.iter().map(|f| f.directives.iter().filter(|d| is_plain_skip(&f.raw_path, d)).count()).sum(),
        oversized: law::totals::code(&scan).filter(|file| file.2 > config.size_fail_lines()).map(|file| (file.0.to_owned(), file.2)).collect(),
        links,
        submodules,
        unread_files: findings
            .iter()
            .filter(|f| !f.hard() && f.rule == "goodfence-parse-skipped")
            .map(|f| (f.file.clone(), format!("line {}: {}", f.line, f.actual)))
            .collect(),
        unread_workflows: findings
            .iter()
            .filter(|f| !f.hard() && f.rule == crate::gate_configs::RULE_PARSE)
            .map(|f| (f.file.clone(), f.symbol.clone()))
            .collect(),
        blocks: findings.into_iter().filter(Finding::hard).collect(),
    })
}
