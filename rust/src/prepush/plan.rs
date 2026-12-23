#![forbid(unsafe_code)]
//! Determine authority and deduplicate immutable comparisons before scanning.

use super::refs::{RefUpdate, valid_ref};
use crate::{
    authority::{NEWER, refuse_newer},
    git::{
        self,
        admin::{Admin, Ancestry},
        pack::Database,
        status::tree,
    },
    types::{EntryKind, ErrorKind, FenceError, FenceResult as Result},
};
use gix_hash::ObjectId as Id;
use gix_object::Kind;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

pub(crate) fn refuse(message: &'static str) -> FenceError {
    FenceError::new(ErrorKind::UnsafeConfig, "goodfence-pre-push", message)
}

pub(crate) fn remaining(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(refuse("deadline exceeded"));
    }
    Ok(())
}

const CONFIG: &str = ".goodfence/config.toml";
const BASELINE: &str = ".goodfence/baseline.toml";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Candidate {
    Commit(Id),
    ProspectiveMerge { head: Id, bases: Vec<Id> },
    First(Id),
    Orphan(Id),
}

pub(crate) struct Evaluation {
    pub candidate: Candidate,
    pub base: Id,
    pub refs: Vec<usize>,
}

#[derive(Clone)]
pub(crate) struct TargetRef {
    remote: String,
    branch: String,
}

impl TargetRef {
    fn tracking(&self) -> String {
        format!("refs/remotes/{}/{}", self.remote, self.branch)
    }

    fn parse(admin: &Admin, text: &str) -> Result<Self> {
        let cfg = &admin.cfg;
        let resolved;
        let text = if text.ends_with("/HEAD") {
            resolved = admin.try_resolve(text)?.and_then(|rev| rev.canonical);
            resolved.as_deref().unwrap_or(text)
        } else {
            text
        };
        let short = text.strip_prefix("refs/remotes/").unwrap_or(text);
        let remote = cfg
            .remotes
            .iter()
            .map(String::as_str)
            .chain(["origin"])
            .filter(|r| {
                short
                    .strip_prefix(r)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
            .max_by_key(|r| r.len());
        let (remote, branch) = if let Some(name) = remote {
            (name, &short[name.len() + 1..])
        } else {
            if !text.starts_with("refs/") {
                admin.try_resolve(text)?;
            }
            let branch = short.strip_prefix("refs/heads/").unwrap_or(short);
            let only = cfg.remotes.first().filter(|_| cfg.remotes.len() == 1);
            (
                cfg.branches
                    .get(branch)
                    .or(only)
                    .map_or("origin", String::as_str),
                branch,
            )
        };
        let target = Self {
            remote: remote.into(),
            branch: branch.into(),
        };
        if !valid_ref(target.tracking().as_bytes()) {
            return Err(refuse("invalid target ref"));
        }
        Ok(target)
    }

    fn same_remote(&self, admin: &Admin, pair: Option<(&str, &str)>) -> bool {
        let Some((name, url)) = pair else { return true };
        if admin.cfg.remotes.contains(name) && name == self.remote {
            return true;
        }
        let cfg = &admin.cfg;
        let push_url = super::remote::rewrite_push(url, &cfg.instead_of, &cfg.push_instead_of);
        let push_key = super::remote::parse(push_url.as_ref(), &admin.path);
        let raw_key = super::remote::parse(url, &admin.path);
        super::remote::effective_remote_urls(cfg, &self.remote)
            .iter()
            .any(|u| {
                let k = super::remote::parse(u, &admin.path);
                push_key.matches(&k) || raw_key.matches(&k)
            })
    }
}

#[derive(Deserialize)]
struct Marker {
    mode: String,
    target: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Hooks {
    pub allow_orphan_refs: BTreeSet<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct Settings {
    pub mode: Option<String>,
    pub hooks: Hooks,
    pub protected_globs: Vec<String>,
}

pub(crate) fn settings(bytes: &[u8]) -> Result<Settings> {
    let raw = str::from_utf8(bytes).map_err(|_| refuse("invalid config encoding"))?;
    let cfg: Settings = toml::from_str(raw).map_err(|_| refuse("invalid committed policy"))?;
    if !cfg
        .hooks
        .allow_orphan_refs
        .iter()
        .all(|r| valid_ref(r.as_bytes()))
    {
        return Err(refuse("allow_orphan_refs requires exact refs"));
    }
    Ok(cfg)
}

pub(crate) fn config(db: &Database, files: &git::Tree) -> Result<Settings> {
    let Some(entry) = files.get(CONFIG) else {
        return Ok(Settings::default());
    };
    if !matches!(entry.mode, 0o100644 | 0o100755) {
        return Err(refuse("invalid policy file"));
    }
    let oid = Id::from_hex(entry.oid.as_bytes()).map_err(|_| git::invalid())?;
    settings(&db.batch().get(oid, Kind::Blob)?)
}

fn branches(admin: &Admin, packed: &git::Packed) -> Result<BTreeSet<String>> {
    let mut names = packed.names.keys().cloned().collect::<BTreeSet<_>>();
    let refs = admin.common.open_child_dir("refs")?;
    let mut pending = vec![];
    for name in ["heads", "remotes"] {
        if git::entry(&refs, name)?.is_some() {
            pending.push((format!("refs/{name}"), refs.open_child_dir(name)?));
        }
    }
    while let Some((prefix, dir)) = pending.pop() {
        for entry in dir.read_dir_entries()? {
            let name = str::from_utf8(&entry.raw_name).map_err(|_| git::invalid())?;
            let full = format!("{prefix}/{name}");
            if full.len() > 1024 || names.len() + pending.len() > 100_000 {
                return Err(refuse("too many branch refs"));
            }
            match entry.kind {
                EntryKind::Dir => pending.push((full, dir.open_child_dir(name)?)),
                EntryKind::File if valid_ref(full.as_bytes()) => {
                    names.insert(full);
                }
                EntryKind::File => (),
                _ => return Err(git::invalid()),
            }
        }
    }
    if names.len() > 100_000 {
        return Err(refuse("too many branch refs"));
    }
    Ok(names)
}

pub(crate) type Commits = BTreeMap<Id, Option<Id>>;

pub(crate) fn objects(db: &Database, updates: &[RefUpdate]) -> Result<Commits> {
    let mut batch = db.batch();
    let ids: BTreeSet<_> = updates
        .iter()
        .flat_map(|u| [Some(u.new), u.old])
        .flatten()
        .filter(|id| !id.is_null())
        .collect();
    ids.into_iter()
        .map(|id| {
            batch
                .commit(id)
                .map(|commit| (id, commit))
                .map_err(|_| refuse("object unavailable, fetch first"))
        })
        .collect()
}

type PolicyKey = [Option<Id>; 4];

fn policy_key(db: &Database, id: Id) -> Result<PolicyKey> {
    let files = tree(db, id)?;
    let mut key = [None; 4];
    for (slot, path) in key.iter_mut().zip(crate::authority::FILES) {
        if let Some(entry) = files.get(path)
            && matches!(entry.mode, 0o100644 | 0o100755)
        {
            *slot = Some(Id::from_hex(entry.oid.as_bytes()).map_err(|_| git::invalid())?);
        }
    }
    Ok(key)
}

fn claim(admin: &Admin, db: &Database, key: PolicyKey) -> Result<Option<TargetRef>> {
    let mut data = BTreeMap::new();
    for (path, oid) in crate::authority::FILES.into_iter().zip(key) {
        if let Some(oid) = oid {
            data.insert(path.to_owned(), db.batch().get(oid, Kind::Blob)?);
        }
    }
    if let Some(bytes) = data.get(CONFIG) {
        refuse_newer(bytes)?;
        settings(bytes)?;
    }
    let cfg = if data.contains_key(BASELINE) {
        crate::authority::Policy::load(&data)?.config
    } else {
        crate::authority::Config::parse(&data)?
    };
    cfg.target.map(|t| TargetRef::parse(admin, &t)).transpose()
}

pub(crate) fn attachment(
    admin: &Admin,
    db: &Database,
    updates: &[RefUpdate],
    commits: &Commits,
    remote: Option<&str>,
) -> Result<Option<TargetRef>> {
    let mut marker_target = None;
    for dir in [&admin.git, &admin.common] {
        if let Some(bytes) = git::optional(dir, "goodfence-attached.json", 65536)? {
            let marker: Marker =
                serde_json::from_slice(&bytes).map_err(|_| refuse("invalid attachment marker"))?;
            if marker.mode != "team" {
                return Err(refuse("local pin verification unavailable"));
            }
            marker_target = Some(TargetRef::parse(admin, &marker.target)?);
            break;
        }
    }
    let packed = git::Packed::load(&admin.common, "")?;
    let names = branches(admin, &packed)?;
    let mut tips = vec![];
    let mut required: BTreeSet<_> = updates
        .iter()
        .flat_map(|u| [Some(u.new), u.old])
        .flatten()
        .filter_map(|id| commits.get(&id).copied().flatten())
        .collect();
    if let Some(head) = admin.branch("HEAD", &packed)? {
        tips.push(("HEAD".to_owned(), head.oid));
        required.insert(head.oid);
    }
    let remote = remote.filter(|r| admin.cfg.remotes.contains(*r)).unwrap_or("origin");
    let named_default = |remote: &str| -> Result<Option<String>> {
        let head = format!("refs/remotes/{remote}/HEAD");
        Ok(git::optional(&admin.common, &head, 8192)?.and_then(|raw| {
            str::from_utf8(&raw)
                .ok()?
                .trim_end()
                .strip_prefix("ref: ")
                .map(str::to_owned)
        }))
    };
    let preferred = named_default(remote)?;
    for name in &names {
        if let Some(branch) = admin.branch(name, &packed)? {
            if Some(name) == preferred.as_ref() || marker_target.as_ref().is_some_and(|t| t.tracking() == *name) {
                required.insert(branch.oid);
            }
            tips.push((name.clone(), branch.oid));
        }
    }
    tips.extend(required.iter().map(|&id| (String::new(), id)));
    let mut attached = false;
    let mut policies = BTreeMap::new();
    let mut claims = BTreeMap::new();
    let mut owners = BTreeMap::new();
    let mut head = None;
    let mut fallback = None;
    let mut newer = BTreeMap::new();
    for (name, id) in tips {
        if let std::collections::btree_map::Entry::Vacant(slot) = policies.entry(id) {
            let key = policy_key(db, id)?;
            let target = claims.entry(key).or_insert_with(|| claim(admin, db, key));
            match target {
                Ok(target) => {
                    attached |= key[0].is_some() || key[1].is_some();
                    slot.insert(target.clone());
                }
                Err(e) if e.code == NEWER => {
                    if required.contains(&id) {
                        return Err(e.clone());
                    }
                    newer.insert(id, e.clone());
                    slot.insert(None);
                }
                Err(_) if !required.contains(&id) => {
                    slot.insert(None);
                }
                Err(_) => return Err(refuse("invalid committed policy")),
            }
        }
        if let Some(target) = &policies[&id] {
            if name == target.tracking() {
                owners.insert(name.clone(), target.clone());
            }
            if name == "HEAD" {
                head = Some(target.clone());
            }
            fallback.get_or_insert_with(|| target.clone());
        }
    }
    if marker_target.is_some() {
        return Ok(marker_target);
    }
    if let Some(target) = &head
        && owners.contains_key(&target.tracking())
    {
        return Ok(head);
    }
    let mut refusal = |name: &str| -> Result<Option<FenceError>> {
        Ok(admin.branch(name, &packed)?.and_then(|tip| newer.remove(&tip.oid)))
    };
    // Only the target and the default branch speak for this repository, not a trial of a later release elsewhere.
    let mut speakers: Vec<_> = head.iter().map(TargetRef::tracking).collect();
    for name in [remote, "origin"] {
        match named_default(name)? {
            Some(named) if admin.branch(&named, &packed)?.is_some() => speakers.push(named),
            // After a rename on the server, origin/HEAD can name a branch that a prune removed.
            _ => speakers.extend(["main", "master"].map(|b| format!("refs/remotes/{name}/{b}"))),
        }
    }
    for name in speakers {
        if let Some(e) = refusal(&name)? {
            return Err(e);
        }
    }
    if !attached {
        return Ok(None);
    }
    if owners.len() == 1 {
        return Ok(owners.pop_first().map(|(_, t)| t));
    }
    if !owners.is_empty() {
        if let Some(name) = preferred
            && let Some(target) = owners.remove(&name)
        {
            return Ok(Some(target));
        }
        return Err(refuse(
            "several branches claim the target, run goodfence attach",
        ));
    }
    match head.or(fallback) {
        Some(t) if !names.contains(&t.tracking()) => Ok(Some(t)),
        target => Err(target
            .map(|t| refusal(&t.tracking()))
            .transpose()?
            .flatten()
            .unwrap_or_else(|| refuse("no authoritative target, run goodfence attach"))),
    }
}

type Job = (Candidate, Id);

fn topic(walk: &mut Ancestry<'_>, head: Id, tip: Id) -> Result<Option<Job>> {
    let bases = walk.bases(head)?;
    if bases.is_empty() {
        return Ok(Some((Candidate::Orphan(head), tip)));
    }
    if bases == [head] {
        return Ok(None);
    }
    if bases == [tip] {
        return Ok(Some((Candidate::Commit(head), tip)));
    }
    Ok(Some((Candidate::ProspectiveMerge { head, bases }, tip)))
}

pub(crate) fn plan(
    updates: &[RefUpdate],
    commits: &Commits,
    pair: Option<(&str, &str)>,
    target: &TargetRef,
    admin: &Admin,
    db: &Database,
    deadline: Instant,
) -> Result<Vec<Evaluation>> {
    let branch = format!("refs/heads/{}", target.branch);
    let is_target =
        |u: &RefUpdate| u.remote == branch.as_bytes() && target.same_remote(admin, pair);
    if updates.iter().any(|u| u.new.is_null() && is_target(u)) {
        return Err(refuse("refusing to delete the policy target branch"));
    }
    let tracking = admin
        .try_resolve(&target.tracking())?
        .map(|rev| db.peel(rev.oid))
        .transpose()?;
    let tip = tracking.or_else(|| updates.iter().find(|u| is_target(u)).map(|u| u.new));
    let mut walk = tip.map(|id| Ancestry::new(db, id));
    let mut jobs = BTreeMap::<Job, Vec<usize>>::new();
    let mut topics = BTreeMap::new();
    for (index, u) in updates.iter().enumerate() {
        remaining(deadline)?;
        if u.new.is_null() {
            continue;
        }
        let Some(head) = commits[&u.new] else {
            if !u.remote.starts_with(b"refs/tags/") {
                return Err(refuse("branch is not a commit"));
            }
            eprintln!("goodfence pre-push: tag is not a commit");
            continue;
        };
        if head != u.new && u.remote.starts_with(b"refs/heads/") {
            return Err(refuse("branch is not a commit"));
        }
        let job = if is_target(u) {
            if let Some(old) = u.old.or(tracking) {
                db.batch()
                    .get(old, Kind::Commit)
                    .map_err(|_| refuse("target unavailable, fetch first"))?;
                (Candidate::Commit(head), old)
            } else {
                (Candidate::First(head), head)
            }
        } else {
            let tip =
                tip.ok_or_else(|| refuse("target not available, fetch it or push it first"))?;
            if let std::collections::btree_map::Entry::Vacant(slot) = topics.entry(head) {
                slot.insert(topic(walk.as_mut().ok_or_else(git::invalid)?, head, tip)?);
            }
            let Some(job) = topics[&head].clone() else { continue };
            if matches!(job.0, Candidate::Orphan(_))
                && !config(db, &tree(db, tip)?)?
                    .hooks
                    .allow_orphan_refs
                    .iter()
                    .any(|r| r.as_bytes() == u.remote)
            {
                return Err(refuse("no common ancestor with target"));
            }
            job
        };
        jobs.entry(job).or_default().push(index);
    }
    Ok(jobs
        .into_iter()
        .map(|((candidate, base), refs)| Evaluation {
            candidate,
            base,
            refs,
        })
        .collect())
}
