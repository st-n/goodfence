#![forbid(unsafe_code)]
//! A policy that only this clone has. `attach` keeps it out of Git and writes down what it accepted. A live check judges
//! with it as long as nothing in it changed, and as long as the protected branch has no team policy. With version 2 the
//! accepted copy is the policy of the target, and what the folder has now that of the change.
use crate::custody::open::Custody;
use super::{objects::{self, Found, Inputs, Snapshot}, read::Read};
use crate::cache::Cache;
use crate::authority::{Config, FILES, Finding, local::{LocalMismatch, Own, TEAM, Worktree}};
use crate::git::admin::Admin;
use crate::graph::invalid;
use crate::law;
use crate::resolvers::Sources;
use crate::types::{EntryKind, ErrorKind, FenceResult};
use std::path::Path;

pub(super) enum Local {
    /// There is none.
    Absent,
    Accepted(Box<Worktree>),
    /// One of version 2.
    Own(Own),
    /// It is not what the owner accepted: the changes, or why they cannot be named.
    Changed(Result<Vec<Finding>, &'static str>),
}

pub(super) fn read(root: &Path, custody: Custody) -> FenceResult<Local> {
    match Admin::open(root) {
        Err(err) if err.kind == ErrorKind::ConcurrentChurn => return Err(err),
        // The check opens it once more and says what is wrong.
        Err(_) => {}
        Ok(admin) => if let Some(own) = Own::read_for(&admin, custody)? {
            return Ok(own.accepted().err().map_or_else(|| Local::Own(own), |why| Local::Changed(Err(why))));
        },
    }
    if !is_local(root)? {
        return Ok(Local::Absent);
    }
    let found = match Worktree::for_check(root, custody) {
        Err(e) if e.code == "goodfence-policy-pin" => return Ok(Local::Changed(Err("the record of the accepted policy is not trusted"))),
        result => result?,
    };
    Ok(Local::Changed(match found.verified() {
        Ok(_) => return Ok(Local::Accepted(Box::new(found))),
        Err(LocalMismatch::Io(e)) => return Err(e),
        Err(LocalMismatch::Drift(findings)) => Ok(findings),
        Err(LocalMismatch::MissingPin) => Err("no record that the owner accepted this policy"),
        Err(LocalMismatch::Malformed(_)) => Err("the record of the accepted policy is damaged"),
    }))
}

/// What the project has, for a command that compares nothing. Git does not list the policy that only this clone has, so
/// it is put there. Nobody has to have accepted it, because nothing passes by it.
pub(super) fn found(root: &Path, tree: Option<&str>, pool: &rayon::ThreadPool, cache: &mut Cache, enabled: bool) -> FenceResult<Read<Found>> {
    objects::found(root, tree, pool, cache, enabled)?.map(|mut found| {
        if tree.is_none() && let Some(policy) = shown(root)? {
            put(&mut found.snapshot, &policy);
        }
        Ok(found)
    })
}

fn shown(root: &Path) -> FenceResult<Option<Sources>> {
    let admin = match Admin::open(root) {
        Err(err) if err.kind == ErrorKind::ConcurrentChurn => return Err(err),
        // A folder without Git, where every file is listed.
        Err(_) => return Ok(None),
        Ok(admin) => admin,
    };
    if let Some(own) = Own::read(&admin)? {
        return own.proposed().map(Some).map_err(invalid);
    }
    if is_local(root)? { Worktree::open(root).map(|policy| Some(policy.sources().clone())) } else { Ok(None) }
}

fn is_local(root: &Path) -> FenceResult<bool> {
    let root = crate::git::admin::anchor(root)?;
    if !crate::git::entry(&root, ".goodfence")?.is_some_and(|folder| folder.kind == EntryKind::Dir) {
        return Ok(false);
    }
    let folder = root.open_child_dir(".goodfence");
    let bytes = folder.and_then(|folder| crate::git::optional(&folder, "config.toml", 1 << 24));
    // The error of the system does not say which file it is about.
    let bytes = bytes.map_err(|err| crate::types::FenceError { message: format!("`{}`: {}", FILES[0], err.message), ..err })?;
    let Some(bytes) = bytes else { return Ok(false) };
    // A config that cannot be read is refused with the others, further on.
    Ok(Config::parse(&Sources::from([(FILES[0].to_owned(), bytes)])).is_ok_and(|config| config.mode == "local"))
}

impl Local {
    /// The settings that say what the change is compared with.
    pub(super) fn target(&self) -> FenceResult<Option<String>> {
        let settings = match self {
            Self::Accepted(policy) => policy.sources().clone(),
            Self::Own(own) => own.accepted().map_err(invalid)?,
            Self::Absent | Self::Changed(_) => return Ok(None),
        };
        Ok(law::settings(&settings)?.target)
    }

    pub(super) fn judge_with(&self, input: &mut Inputs) -> FenceResult<()> {
        match self {
            Self::Accepted(policy) => judge_with(policy, input),
            Self::Own(own) => {
                input.warnings.extend(own.difference().map(str::to_owned));
                put_own(own, &mut input.base, &mut input.candidate)
            }
            Self::Absent | Self::Changed(_) => Ok(()),
        }
    }

    /// The policy must not change while the check reads the files.
    pub(super) fn recheck(&self, root: &Path, custody: Custody) -> FenceResult<()> {
        let same = match self {
            Self::Accepted(policy) => policy.change(&Worktree::for_check(root, custody)?).is_none(),
            Self::Own(own) => Own::read_for(&Admin::open(root)?, custody)?.as_ref() == Some(own),
            Self::Absent | Self::Changed(_) => true,
        };
        if same { Ok(()) } else { Err(crate::git::churn()) }
    }
}

pub(super) fn put(side: &mut Snapshot, policy: &Sources) {
    for path in FILES {
        side.keep_record_in_git(path);
        side.data.remove(path);
        side.records.remove(path);
        if let Some(bytes) = policy.get(path) {
            side.data.insert(path.into(), bytes.clone());
            side.records.insert(path.into(), (0o100_644, *blake3::hash(bytes).as_bytes()));
        }
    }
}

/// The copy that the owner accepted as the policy of the target, and what the folder has as that of the change.
pub(super) fn put_own(own: &Own, base: &mut Snapshot, candidate: &mut Snapshot) -> FenceResult<()> {
    if FILES.iter().any(|path| base.records.contains_key(*path)) && law::settings(&base.data).map_or(true, |config| config.mode == "team") {
        return Err(invalid(TEAM));
    }
    put(base, &own.accepted().map_err(invalid)?);
    put(candidate, &own.proposed().map_err(invalid)?);
    Ok(())
}

/// The same policy on both sides: it is not part of the change.
fn judge_with(policy: &Worktree, input: &mut Inputs) -> FenceResult<()> {
    if law::settings(&input.base.data)?.mode == "team" && FILES.iter().any(|path| input.base.records.contains_key(*path)) {
        return Err(invalid("the protected branch has a team policy, this clone a local one"));
    }
    put(&mut input.base, policy.sources());
    put(&mut input.candidate, policy.sources());
    input.local = true;
    Ok(())
}

