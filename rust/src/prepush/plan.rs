#![forbid(unsafe_code)]
//! Determine authority and deduplicate immutable comparisons before scanning.

use crate::custody::open::{Said, What};
use super::refs::{RefUpdate, valid_ref};
use super::{
    remote::{self, RemoteKey},
    search::{BASELINE, PolicyKey, PolicySearch},
};
use crate::{
    authority::{Config, FILES, NEWER, OLDER_LOCAL, Policy, local::{self, Own}},
    check::target::{self, Measure},
    git::{
        self,
        admin::{Admin, Ancestry, ORIGIN_HEAD, merge_bases},
        pack::Database,
        status::tree,
    },
    resolvers::Sources,
    stop::safe_display_text,
    types::{EntryKind, ErrorKind, FenceError, FenceResult as Result},
};
use gix_hash::ObjectId as Id;
use gix_object::Kind;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

pub(crate) fn refuse(message: impl Into<String>) -> FenceError {
    FenceError::new(ErrorKind::UnsafeConfig, "goodfence-pre-push", message)
}

pub(crate) fn remaining(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(refuse("deadline exceeded"));
    }
    Ok(())
}

const CONFIG: &str = ".goodfence/config.toml";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Candidate {
    Commit(Id),
    ProspectiveMerge { head: Id, bases: Vec<Id> },
    /// A target that is not on the server yet and had a policy from its first commit on: the policy counts as it is,
    /// and all code is new.
    First(Id),
    Orphan(Id),
}

impl Candidate {
    /// The commit that somebody pushes.
    pub(crate) fn commit(&self) -> Id {
        match self {
            Self::Commit(id) | Self::First(id) | Self::Orphan(id) | Self::ProspectiveMerge { head: id, .. } => *id,
        }
    }
}

pub(crate) struct Evaluation {
    pub candidate: Candidate,
    pub base: Id,
    /// Commits up to here are on the server. None if this is the first push of all.
    pub since: Option<Id>,
    /// Whether the push changes the target itself.
    pub to_target: bool,
    pub refs: Vec<usize>,
}

#[derive(Clone)]
pub(crate) struct TargetRef {
    remote: String,
    branch: String,
}

impl TargetRef {
    pub(crate) fn tracking(&self) -> String {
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
        let [used, raw] = addresses(admin, url);
        self.addresses(admin).iter().any(|known| used.matches(known) || raw.matches(known))
    }

    /// Whether the push goes to a repository that is certainly not the one of the target.
    fn is_elsewhere(&self, admin: &Admin, pair: Option<(&str, &str)>) -> bool {
        let Some((_, url)) = pair.filter(|_| !self.same_remote(admin, pair)) else { return false };
        let known = self.addresses(admin);
        !known.is_empty() && addresses(admin, url).iter().all(|used| known.iter().all(|known| used.is_another(known, &self.branch)))
    }

    fn addresses(&self, admin: &Admin) -> Vec<RemoteKey> {
        remote::effective_remote_urls(&admin.cfg, &self.remote).iter().map(|url| remote::parse(url, &admin.path)).collect()
    }
}

/// The address that Git gives to the hook, with the settings of `insteadOf` and without them.
fn addresses(admin: &Admin, url: &str) -> [RemoteKey; 2] {
    let rewritten = remote::rewrite_push(url, &admin.cfg.instead_of, &admin.cfg.push_instead_of);
    [&*rewritten, url].map(|url| remote::parse(url, &admin.path))
}

#[derive(Deserialize)]
struct Marker {
    mode: String,
    target: String,
}

impl Marker {
    fn from_file(bytes: &Said) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(|_| refuse("invalid attachment marker"))
    }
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
    let raw = str::from_utf8(bytes).map_err(|_| refuse(format!("{CONFIG}: is not UTF-8; save it as UTF-8 without BOM")))?;
    let cfg: Settings = toml::from_str(raw).map_err(|err| refuse(crate::authority::syntax(CONFIG, raw, &err).message))?;
    if !cfg
        .hooks
        .allow_orphan_refs
        .iter()
        .all(|r| valid_ref(r.as_bytes()))
    {
        return Err(refuse(format!(
            "{CONFIG}: `hooks.allow_orphan_refs`: has an entry that is no full name of a ref; write it in full, such as `refs/heads/gh-pages`"
        )));
    }
    Ok(cfg)
}

// S0's strict schema predates [hooks]. Only project that validated table
// for an older parser. Verify that all other TOML values are identical.
pub(crate) fn policy_settings(data: &mut Sources) -> Result<Settings> {
    let Some(bytes) = data.get(FILES[0]) else {
        return Ok(Settings::default());
    };
    let cfg = settings(bytes)?;
    if cfg.mode.as_deref() == Some("local") {
        return Err(refuse(OLDER_LOCAL));
    }
    if Config::parse(data).is_err() {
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
            data.insert(FILES[0].into(), projected.into_bytes());
        }
    }
    Ok(cfg)
}

/// The target policy with the settings that only a push uses.
pub(crate) fn load_policy(data: &mut Sources) -> Result<(Settings, Policy)> {
    let protected = match policy_settings(data) {
        Ok(protected) => protected,
        // `mode = "local"` is no mistake that a push could repair.
        Err(err) => {
            return Err(match Policy::load_target(data) {
                Ok(_) => FenceError { kind: ErrorKind::UnsupportedOnPlatform, ..err },
                Err(why) if why.code == NEWER => why,
                Err(_) => err,
            });
        }
    };
    Ok((protected, Policy::load_target(data)?))
}

/// Whether these files are a policy, and not only the remains of one.
pub(crate) fn is_readable(mut data: Sources) -> bool {
    crate::law::config(&data).is_ok_and(|law| law.is_some())
        || !load_policy(&mut data).is_err_and(|err| err.kind != ErrorKind::UnsupportedOnPlatform && err.code != NEWER)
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

/// Every branch of this clone and of its servers. A name that cannot be read is an error, never a gap.
pub(crate) fn branches(admin: &Admin, packed: &git::Packed) -> Result<BTreeSet<String>> {
    let odd = |name: &str| refuse(format!("the branch name {} is not UTF-8; rename it", safe_display_text(name)));
    let branch = |name: &&String| name.starts_with("refs/heads/") || name.starts_with("refs/remotes/");
    let stored = admin.cfg.table.as_ref().map_or(&packed.names, |table| table);
    let mut names: BTreeSet<_> = stored.keys().filter(branch).cloned().collect();
    if let Some(name) = names.iter().find(|name| git::is_odd(name)) {
        return Err(odd(name));
    }
    if admin.cfg.table.is_some() {
        return Ok(names);
    }
    let refs = admin.common.open_child_dir("refs")?;
    let mut pending = vec![];
    for name in ["heads", "remotes"] {
        if git::entry(&refs, name)?.is_some() {
            pending.push((format!("refs/{name}"), refs.open_child_dir(name)?));
        }
    }
    while let Some((prefix, dir)) = pending.pop() {
        for entry in dir.read_dir_entries()? {
            let name = str::from_utf8(&entry.raw_name).map_err(|_| odd(&format!("{prefix}/{}", git::shown(&entry.raw_name))))?;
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
                _ => return Err(refuse(format!("{} is neither a file nor a folder", safe_display_text(&full)))),
            }
        }
    }
    if names.len() > 100_000 {
        return Err(refuse("too many branch refs"));
    }
    Ok(names)
}

/// An object that Git just moves into a pack is not missing: then the push is read again.
fn unavailable(err: FenceError, message: &str) -> FenceError {
    if err.kind == ErrorKind::ConcurrentChurn { err } else { refuse(message) }
}

pub(crate) type Commits = BTreeMap<Id, Option<Id>>;

const NOT_FETCHED: &str = "object unavailable, fetch first";

/// The commits of the updates, and why the last commit of a deleted branch is not here. That one is needed only where no
/// other branch is known to have a policy.
pub(crate) fn objects(db: &Database, updates: &[RefUpdate]) -> Result<(Commits, Option<FenceError>)> {
    let mut batch = db.batch();
    let needed: BTreeSet<_> = updates.iter().filter(|u| !u.new.is_null()).flat_map(|u| [Some(u.new), u.old]).flatten().collect();
    let deleted: BTreeSet<_> = updates.iter().filter(|u| u.new.is_null()).filter_map(|u| u.old).collect();
    let (mut commits, mut gap) = (Commits::new(), None);
    for &id in needed.union(&deleted) {
        match batch.commit(id).map_err(|err| unavailable(err, NOT_FETCHED)) {
            Ok(commit) => drop(commits.insert(id, commit)),
            Err(err) if err.kind == ErrorKind::ConcurrentChurn || needed.contains(&id) => return Err(err),
            Err(err) => gap = Some(err),
        }
    }
    Ok((commits, gap))
}

fn claim(admin: &Admin, db: &Database, key: PolicyKey) -> Result<Option<TargetRef>> {
    let mut data = BTreeMap::new();
    for (path, oid) in crate::authority::FILES.into_iter().zip(key) {
        if let Some(oid) = oid {
            data.insert(path.to_owned(), db.batch().get(oid, Kind::Blob)?);
        }
    }
    // Policy reads all four files and gives the reason, so ask it before the narrower `settings`.
    let cfg = if let Some(cfg) = crate::law::config(&data)? {
        cfg
    } else if data.contains_key(BASELINE) {
        crate::authority::Policy::load(&data)?.config
    } else {
        crate::authority::Config::parse(&data)?
    };
    if let Some(bytes) = data.get(CONFIG) {
        settings(bytes)?;
    }
    cfg.target.map(|t| TargetRef::parse(admin, &t)).transpose()
}

pub(crate) struct Attached {
    pub target: TargetRef,
    /// What is wrong with the policy on it. Then only a push that repairs it may pass.
    pub mistake: Option<FenceError>,
    /// If there are any, it is the target of these commits alone. The other updates have to be asked for without them.
    pub only: BTreeSet<Id>,
}

/// Of many branches, the message has to say which one is broken. A branch is not broken if `git gc` just moved its commit,
/// or if a partial clone left it out.
fn broken_ref(name: &str, err: FenceError) -> FenceError {
    if err.kind == ErrorKind::ConcurrentChurn || err.code == git::OBJECT_MISSING || !name.starts_with("refs/") {
        return err;
    }
    let name = safe_display_text(name);
    refuse(format!("the branch {name} names no commit that can be read; if nobody needs it: git update-ref -d {name}"))
}

fn wrong(tracking: &str, reason: &str) -> FenceError {
    refuse(format!("invalid committed policy in {}: {reason}", shown(tracking)))
}

pub(crate) fn attachment(
    admin: &Admin,
    db: &Database,
    updates: &[RefUpdate],
    commits: &Commits,
    remote: Option<&str>,
) -> Result<Option<Attached>> {
    let packed = git::Packed::load(&admin.common, "")?;
    let head = admin.branch("HEAD", &packed)?.map(|head| head.oid);
    let mut proposed: BTreeSet<_> = updates.iter().filter_map(|u| commits.get(&u.new).copied().flatten()).collect();
    proposed.extend(head);
    let mut search = PolicySearch::new(db);
    let (mut measured, mut by_law) = (None, BTreeSet::new());
    for &head in &proposed {
        if let Measure::Remote { name, commit } = target::measure(admin, db, head)? {
            let target = TargetRef::parse(admin, &name)?;
            if search.has_policy(commit)? {
                // With nothing new to judge, nobody else would say that this program cannot read the policy.
                if let Some(err) = claim(admin, db, search.folder(commit)?.files).err().filter(|err| err.code == NEWER) {
                    return Err(err);
                }
                return Ok(Some(Attached { target, mistake: None, only: BTreeSet::new() }));
            }
            measured = Some(name);
            by_law.insert(head);
        }
    }
    if let Some(own) = Own::read(admin)? {
        let target = crate::law::settings(&own.accepted().map_err(refuse)?)?.target;
        let target = target.ok_or_else(|| refuse("the accepted policy of this clone names no `target`"))?;
        return Ok(Some(Attached { target: TargetRef::parse(admin, &target)?, mistake: None, only: BTreeSet::new() }));
    }
    // A check compares these with the branch that the server merges into, also before it has a policy. Another branch with
    // a policy still names the target of the other updates.
    let only: BTreeSet<_> = updates.iter().filter_map(|u| commits.get(&u.new).copied().flatten()).filter(|head| by_law.contains(head)).collect();
    if let Some(name) = measured.as_ref().filter(|_| !only.is_empty()) {
        return Ok(Some(Attached { target: TargetRef::parse(admin, name)?, mistake: None, only }));
    }
    let mut marker_target = None;
    for dir in [&admin.git, &admin.common] {
        if let Some(bytes) = admin.custody.optional(dir, git::belonging::MARKER_REL, What::Marker, 65536)? {
            let marker = Marker::from_file(&bytes)?;
            if marker.mode != "team" {
                return Err(refuse(local::without_yes(admin)?));
            }
            marker_target = Some(TargetRef::parse(admin, &marker.target)?);
            break;
        }
    }
    let names = branches(admin, &packed)?;
    let mut tips = vec![];
    let mut required: BTreeSet<_> = updates
        .iter()
        .flat_map(|u| [Some(u.new), u.old])
        .flatten()
        .filter_map(|id| commits.get(&id).copied().flatten())
        .collect();
    if let Some(head) = head {
        tips.push(("HEAD".to_owned(), head));
        required.insert(head);
    }
    let remote = remote.filter(|r| admin.cfg.remotes.contains(*r)).unwrap_or("origin");
    let named_default = |remote: &str| -> Result<Option<String>> {
        let head = format!("refs/remotes/{remote}/HEAD");
        let stored = match &admin.cfg.table {
            Some(table) => table.get(&head).map(|value| value.clone().into_bytes()),
            None => git::optional(&admin.common, &head, 8192)?,
        };
        Ok(stored.and_then(|raw| {
            str::from_utf8(&raw)
                .ok()?
                .trim_end()
                .strip_prefix("ref: ")
                .map(str::to_owned)
        }))
    };
    let preferred = named_default(remote)?.map_or_else(|| named_default("origin"), |name| Ok(Some(name)))?;
    for name in &names {
        let asked = Some(name) == preferred.as_ref() || marker_target.as_ref().is_some_and(|t| t.tracking() == *name);
        if let Some(branch) = admin.branch(name, &packed).map_err(|err| broken_ref(name, err))? {
            if asked {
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
    let (mut reasons, mut broken) = (BTreeMap::new(), BTreeMap::new());
    let mut newer = BTreeMap::new();
    for (name, id) in tips {
        if let std::collections::btree_map::Entry::Vacant(slot) = policies.entry(id) {
            let key = search.folder(id).map_err(|err| broken_ref(&name, err))?.files;
            let target = claims.entry(key).or_insert_with(|| claim(admin, db, key));
            match target {
                Ok(target) => {
                    attached |= key[0].is_some() || key[1].is_some();
                    slot.insert(target.clone());
                }
                // Only an update helps, no push.
                Err(err) if err.code == NEWER => {
                    if required.contains(&id) {
                        return Err(err.clone());
                    }
                    newer.insert(id, err.clone());
                    slot.insert(None);
                }
                // Git just moves the object into a pack. That says nothing about the policy.
                Err(err) if err.kind == ErrorKind::ConcurrentChurn => return Err(err.clone()),
                // What the remote has may be wrong: this push may be the repair. The evaluation lets only that pass.
                Err(err) if !proposed.contains(&id) => {
                    attached |= required.contains(&id);
                    reasons.insert(id, err.message.clone());
                    slot.insert(None);
                }
                Err(err) => {
                    let place = if name.is_empty() { "a pushed commit" } else { name.as_str() };
                    return Err(refuse(format!("invalid committed policy in {place}: {}", err.message)));
                }
            }
        }
        if let Some(reason) = reasons.get(&id) {
            broken.insert(name.clone(), reason.clone());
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
    let attach = |target: TargetRef| {
        let mistake = broken.get(&target.tracking()).map(|reason| wrong(&target.tracking(), reason));
        Some(Attached { target, mistake, only: BTreeSet::new() })
    };
    let refusal = |name: &str| -> Result<Option<FenceError>> {
        Ok(admin.branch(name, &packed)?.and_then(|tip| newer.get(&tip.oid).cloned()))
    };
    // Only the target and the default branch speak for this repository, not a trial of a later release elsewhere.
    if head.as_ref().is_none_or(|target| !owners.contains_key(&target.tracking())) {
        let mut speakers: Vec<_> = head.iter().map(TargetRef::tracking).collect();
        for name in [remote, "origin"] {
            match named_default(name)? {
                Some(named) if admin.branch(&named, &packed)?.is_some() => speakers.push(named),
                // After a rename on the server, origin/HEAD can name a branch that a prune removed.
                _ => speakers.extend(["main", "master"].map(|b| format!("refs/remotes/{name}/{b}"))),
            }
        }
        for name in speakers {
            if let Some(err) = refusal(&name)? {
                return Err(err);
            }
        }
    }
    if !attached {
        return Ok(marker_target.and_then(attach));
    }
    // The note in the clone is no more than a reminder. It cannot take the place of what the server has accepted.
    let confirmed = |target: TargetRef| match &marker_target {
        Some(note) if note.tracking() != target.tracking() => Err(refuse(format!(
            "the note in this clone names {} as the target, but the server names {}: delete .git/goodfence-attached.json",
            shown(&note.tracking()),
            shown(&target.tracking())
        ))),
        _ => Ok(attach(target)),
    };
    let default = match measured.or(preferred).filter(|name| name.starts_with("refs/remotes/")) {
        Some(name) => admin.branch(&name, &packed)?.map(|tip| (name, tip)),
        None => None,
    };
    // The remote names its default branch, and what is accepted there may name another one. A pushed commit, or a
    // branch that nobody merged, has no say in what it is measured against. A default branch without a policy says
    // nothing about another branch that protects itself.
    if let Some((name, tip)) = &default
        && search.has_policy(tip.oid)?
    {
        // A repair of its policy is no way to name another branch as the target.
        if let Some(reason) = broken.get(name)
            && head.as_ref().is_some_and(|claimed| claimed.tracking() != *name)
        {
            return Err(wrong(name, reason));
        }
        return policies[&tip.oid].clone().map_or_else(|| TargetRef::parse(admin, name), Ok).and_then(confirmed);
    }
    // A branch with a wrong policy cannot confirm that it is the target, but no other branch may take its place.
    if let Some((name, reason)) = head.as_ref().and_then(|t| broken.get_key_value(&t.tracking()))
        && !owners.is_empty()
    {
        return Err(wrong(name, reason));
    }
    if owners.len() == 1 {
        return owners.pop_first().map_or(Ok(None), |(_, target)| confirmed(target));
    }
    if !owners.is_empty() {
        let claims: Vec<_> = owners.keys().map(|name| shown(name)).collect();
        return Err(refuse(format!(
            "several branches claim the target ({}); say which one others merge into: git remote set-head {remote} BRANCH",
            claims.join(" and ")
        )));
    }
    // Nobody protects a branch yet, so the note and the first policy may say where it comes.
    if let Some(note) = marker_target {
        return Ok(attach(note));
    }
    if let Some((name, _)) = default {
        return TargetRef::parse(admin, &name).map(attach);
    }
    let Some(target) = head.or(fallback) else {
        return Err(refuse("the policy does not name its `target` in .goodfence/config.toml, for example target = \"origin/main\""));
    };
    if let Some(err) = refusal(&target.tracking())? {
        return Err(err);
    }
    // Nobody protects a branch without a policy yet: `evaluate_commit` judges the change that brings the first one.
    if !broken.contains_key(&target.tracking())
        && let Some(tip) = admin.branch(&target.tracking(), &packed)?
        && PolicySearch::new(db).has_policy(db.peel(tip.oid)?)?
    {
        return Err(refuse(format!(
            "the policy on {} cannot be read or names another target; its owner repairs .goodfence/config.toml there",
            shown(&target.tracking())
        )));
    }
    Ok(attach(target))
}

fn shown(tracking: &str) -> String {
    format!("`{}`", safe_display_text(tracking.trim_start_matches("refs/remotes/")))
}

/// Commits that the server of this push has, and `with_project` those on the default branch of the project. What another fork or another
/// branch of the project has taken is accepted by nobody here. The first ones answer most questions.
pub(crate) fn accepted(
    admin: &Admin,
    db: &Database,
    updates: &[RefUpdate],
    commits: &Commits,
    pair: Option<(&str, &str)>,
    with_project: bool,
) -> Result<Vec<Id>> {
    let packed = git::Packed::load(&admin.common, "")?;
    let mut tips: Vec<Id> = updates.iter().filter_map(|u| commits.get(&u.old?).copied().flatten()).collect();
    let remotes = &admin.cfg.remotes;
    // The noted HEAD alone says which branch is the default one: anybody can call a branch `main`.
    for name in [ORIGIN_HEAD, "refs/remotes/upstream/HEAD"] {
        if with_project && (name == ORIGIN_HEAD || remotes.contains("upstream"))
            && let Some(main) = admin.branch(name, &packed).map_err(|err| broken_ref(name, err))?
            && (name != ORIGIN_HEAD || main.via_origin_head)
        {
            tips.push(db.peel(main.oid)?);
        }
    }
    let here: Vec<_> = remotes
        .iter()
        .filter(|name| match pair {
            Some(_) => TargetRef { remote: (*name).clone(), branch: String::new() }.same_remote(admin, pair),
            None => *name == "origin" || remotes.len() == 1,
        })
        .map(|name| format!("refs/remotes/{name}/"))
        .collect();
    for name in branches(admin, &packed)?.iter().filter(|name| here.iter().any(|remote| name.starts_with(remote))) {
        if let Some(branch) = admin.branch(name, &packed).map_err(|err| broken_ref(name, err))?
            && !tips.contains(&branch.oid)
        {
            tips.push(branch.oid);
        }
    }
    Ok(tips)
}

fn no_target(admin: &Admin, target: &TargetRef) -> FenceError {
    let name = shown(&target.tracking());
    refuse(match git::entry(&admin.common, "shallow") {
        Ok(Some(_)) => format!("target {name} is not in this shallow clone: run `git fetch --unshallow`, and fetch that branch if it is still missing"),
        _ => format!("target {name} not available, fetch it or push it first"),
    })
}

/// The change of a branch whose rules name it as the target. They alone judge it, but for version 2 `main` of a fork is not
/// that of the project. As long as the rules that are checked out name it too, and no note names another target, nobody
/// deletes it.
pub(crate) fn by_own_rules(admin: &Admin, db: &Database, u: &RefUpdate, commits: &Commits, pair: Option<(&str, &str)>, deadline: Instant) -> Result<Option<Vec<Evaluation>>> {
    let main = std::cell::LazyCell::new(|| target::remote_branch(admin, db).ok().flatten().and_then(|(name, _)| TargetRef::parse(admin, &name).ok()));
    let named = |commit: Id| {
        let mut named = claim(admin, db, PolicySearch::new(db).folder(commit)?.files).or_else(|err| if err.kind == ErrorKind::ConcurrentChurn { Err(err) } else { Ok(None) })?;
        // Without a server in the rules, `branch.<name>.remote` says where somebody pulls from, and not which one they mean.
        let policy = super::search::policy_at(db, commit)?;
        let text = crate::law::settings(&policy).ok().and_then(|rules| rules.target).unwrap_or_default();
        if let Some(named) = named.as_mut().filter(|named| text.trim_start_matches("refs/heads/") == named.branch && admin.cfg.remotes.contains("origin")) {
            named.remote = "origin".into();
        }
        Ok::<_, FenceError>(named.filter(|named| u.remote == format!("refs/heads/{}", named.branch).as_bytes() && (!crate::law::takes(&policy) || main.as_ref().is_none_or(|main| main.branch != named.branch || main.remote == named.remote))))
    };
    let Some(target) = u.old.and_then(|old| commits.get(&old).copied().flatten()).map_or(Ok(None), named)? else { return Ok(None) };
    if u.new.is_null() && !(target.same_remote(admin, pair) && target::attached(admin).is_none() && admin.try_resolve("HEAD")?.map_or(Ok(None), |head| named(head.oid))?.is_some()) {
        return Ok(None);
    }
    // Only the project can be ahead of the server of this push. What a third one has says nothing about the old state here.
    let pair = pair.filter(|_| target.same_remote(admin, pair) || main.as_ref().is_some_and(|main| main.remote == target.remote));
    plan(std::slice::from_ref(u), commits, pair, &target, admin, db, deadline).map(Some)
}

/// The updates that bring the server commits it does not have, or that change the target.
pub(crate) fn news(updates: Vec<RefUpdate>, commits: &Commits, target: &TargetRef, db: &Database, known: &[Id]) -> Vec<RefUpdate> {
    let is_known = |head: Id| known.iter().any(|&tip| tip == head || merge_bases(db, tip, head).is_ok_and(|common| common == [head]));
    let to_target = format!("refs/heads/{}", target.branch).into_bytes();
    updates.into_iter().filter(|u| u.remote == to_target || !commits.get(&u.new).copied().flatten().is_some_and(is_known)).collect()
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
    // One server can have many addresses: `insteadOf`, a host of `ssh`, a dot after the host. Equal ones prove that it is
    // the server of the target, but different ones do not prove that it is another. Two folders do.
    let elsewhere = target.is_elsewhere(admin, pair);
    let named = |u: &RefUpdate| u.remote == branch.as_bytes() && !elsewhere;
    let same_remote = target.same_remote(admin, pair);
    let is_target = |u: &RefUpdate| named(u) && same_remote;
    if updates.iter().any(|u| u.new.is_null() && named(u)) {
        return Err(refuse(if same_remote {
            "refusing to delete the policy target branch".to_owned()
        } else {
            format!("refusing to delete `{}`: this may be the target under another address; delete it on the server", safe_display_text(&target.branch))
        }));
    }
    let tracking = admin
        .try_resolve(&target.tracking())?
        .map(|rev| db.peel(rev.oid))
        .transpose()?;
    let tip = tracking.or_else(|| updates.iter().find(|u| is_target(u)).map(|u| u.new));
    let mut walk = tip.map(|id| Ancestry::new(db, id));
    let mut jobs = BTreeMap::<Job, Vec<usize>>::new();
    let mut topics = BTreeMap::new();
    let mut created = BTreeSet::new();
    let own = Own::read(admin)?.map(|own| own.accepted().map_err(refuse)).transpose()?;
    for (index, u) in updates.iter().enumerate() {
        remaining(deadline)?;
        if u.new.is_null() {
            continue;
        }
        let Some(head) = commits[&u.new] else {
            if !u.remote.starts_with(b"refs/tags/") {
                return Err(refuse("branch is not a commit"));
            }
            crate::check::render::tell("goodfence pre-push: tag is not a commit");
            continue;
        };
        if head != u.new && u.remote.starts_with(b"refs/heads/") {
            return Err(refuse("branch is not a commit"));
        }
        // Going forward from what the target has loses nothing, and the comparison with the target sees the rest. But a
        // branch under this name can have stricter rules that nobody here has fetched.
        let holds = |newer: Id, old: Id| Ok::<_, FenceError>(Ancestry::new(db, old).bases(newer)? == [old]);
        if named(u)
            && !same_remote
            && let Some(old) = u.old.and_then(|old| commits[&old])
            && !(holds(head, old)? && tip.map_or(Ok(false), |tip| holds(tip, old))?)
        {
            jobs.entry((Candidate::Commit(head), old)).or_default().push(index);
        }
        let job = if is_target(u) {
            if let Some(old) = u.old.or(tracking) {
                db.batch()
                    .get(old, Kind::Commit)
                    .map_err(|err| unavailable(err, "target unavailable, fetch first"))?;
                (Candidate::Commit(head), old)
            } else {
                let mut search = PolicySearch::new(db);
                let job = match search.before_policy(head, || remaining(deadline))? {
                    // No commit has the policy of this clone, so none was there before it.
                    _ if own.is_some() => (Candidate::First(head), head),
                    Some(old) if old == head => continue,
                    Some(old) => (Candidate::Commit(head), old),
                    None => (Candidate::First(head), head),
                };
                created.insert(job.1);
                job
            }
        } else {
            let tip = tip.map_or_else(|| Err(no_target(admin, target)), Ok)?;
            if let std::collections::btree_map::Entry::Vacant(slot) = topics.entry(head) {
                slot.insert(topic(walk.as_mut().ok_or_else(git::invalid)?, head, tip)?);
            }
            let Some(job) = topics[&head].clone() else { continue };
            if matches!(job.0, Candidate::Orphan(_)) {
                let mut search = PolicySearch::new(db);
                if own.is_none() && !search.has_policy(tip)? && !search.has_policy(head)? {
                    continue;
                }
            }
            if matches!(job.0, Candidate::Orphan(_))
                && !match own.as_ref().and_then(|policy| policy.get(CONFIG)) {
                    Some(raw) => settings(raw)?,
                    None => config(db, &tree(db, tip)?)?,
                }
                    .hooks
                    .allow_orphan_refs
                    .iter()
                    .any(|r| r.as_bytes() == u.remote)
            {
                return Err(refuse(format!(
                    "no common ancestor with target {}; its owner can allow such a branch with [hooks] allow_orphan_refs in .goodfence/config.toml",
                    shown(&target.tracking())
                )));
            }
            job
        };
        jobs.entry(job).or_default().push(index);
    }
    Ok(jobs
        .into_iter()
        .map(|((candidate, base), refs)| Evaluation {
            since: Some(base).filter(|base| !created.contains(base)),
            // Who pushes chooses the address, so an unknown one opens nothing that the known one keeps closed.
            to_target: refs.iter().any(|&index| named(&updates[index])),
            candidate,
            base,
            refs,
        })
        .collect())
}
