//! Where approvals hold: the repository, the target and the last commit that changed its owners.
use super::{
    approval::{self, Approval, Place, Store},
    policy2, settings,
    request::Request,
};
use crate::{
    authority::{FILES, local::Own},
    check::target::remote_branch,
    custody,
    git::{
        self,
        admin::{Admin, Ancestry, ORIGIN_HEAD},
        pack::{Batch, Database},
    },
    prepush::search::policy_of,
    resolvers::Sources,
    types::{ErrorKind, FenceResult},
};
use gix_hash::ObjectId as Id;
use gix_object::{CommitRef, Kind, TreeRefIter};
use std::collections::BTreeMap;

/// What was approved, and where it holds.
#[derive(Default)]
pub(crate) struct Grounds {
    pub approvals: Vec<Approval>,
    pub place: Option<Place>,
}

/// Notes that `commit`, which is compared with the target `tip`, was accepted, checked or goes to the server with the
/// approvals that `waived` names, to whatever branch: others may merge it from there. After an error it must not go. Once
/// the target has it, they have ended. `room` is that of `Store::push`.
pub(crate) fn note_use(admin: &Admin, db: &Database, tip: Id, commit: Id, waived: &[String], room: usize) -> FenceResult<()> {
    if waived.is_empty() {
        return Ok(());
    }
    let grounds = stored(admin, db, &policy_of(admin, db, tip)?, tip)?;
    let Some(place) = &grounds.place else { return Ok(()) };
    let used: Vec<_> = grounds.approvals.into_iter().filter(|approval| waived.iter().any(|line| line.ends_with(approval.line()))).collect();
    Store::open(admin, true)?.push(place, &used, &commit.to_string(), room, |old| Id::from_hex(old.as_bytes()).is_ok_and(|old| has(db, commit, old).unwrap_or(false)))
}

/// What the owners of the target let through in the comments of a request.
pub(crate) fn requested(db: &Database, policy: &Sources, tip: Id, request: &Request) -> FenceResult<Grounds> {
    // A policy that cannot be read names nobody, and the law says what is wrong with it.
    let owners = policy2::read(policy).ok().flatten().map(|rules| rules.owners).unwrap_or_default();
    let (_, mark) = first_and_mark(db, tip)?;
    let place = Place::new(&request.repository.to_string(), &request.target, &mark.to_string())?;
    Ok(Grounds { approvals: approval::parse(&request.comments, &owners, request.reopened), place: Some(place) })
}

/// The fetched branch that a check compares with, else the one that the policy names, without the name of its server, if
/// `tip` is its last commit. Only for that commit does anybody know which owners it has.
pub(crate) fn branch(admin: &Admin, db: &Database, policy: &Sources, tip: Id) -> FenceResult<Option<String>> {
    // The law says what is wrong with a policy that cannot be read.
    let named = || settings(policy).ok().and_then(|config| config.target).unwrap_or_else(|| ORIGIN_HEAD.into());
    let spec = match remote_branch(admin, db) {
        Err(err) if err.kind == ErrorKind::ConcurrentChurn => return Err(err),
        Ok(Some((name, commit))) if commit == tip => name,
        _ => named(),
    };
    let Some(rev) = admin.try_resolve(&spec)? else { return Ok(None) };
    if db.peel(rev.oid)? != tip {
        return Ok(None);
    }
    let Some(name) = rev.canonical else { return Ok(None) };
    let of_server = |rest: &str| {
        let remotes = admin.cfg.remotes.iter().filter_map(|remote| rest.strip_prefix(remote.as_str())?.strip_prefix('/'));
        // The longest name of a server leaves the shortest name of a branch.
        remotes.min_by_key(|branch| branch.len()).or_else(|| Some(rest.split_once('/')?.1)).map(str::to_owned)
    };
    Ok(match name.strip_prefix("refs/remotes/") {
        Some(rest) => of_server(rest),
        None => name.strip_prefix("refs/heads/").map(str::to_owned),
    })
}

/// The end of the line that `ahead` gives.
pub(crate) const AHEAD: &str = "they are checked too. Fix it, or the owner runs `goodfence accept`, then push.";

/// The line for findings that may come from the target branch of this clone, which `head` contains, and not from its work.
pub(crate) fn ahead(admin: &Admin, db: &Database, tip: Id, head: Id) -> FenceResult<Option<String>> {
    let Ok(Some((name, commit))) = remote_branch(admin, db) else { return Ok(None) };
    let fetched = name.strip_prefix("refs/remotes/").unwrap_or(&name);
    let Some((_, branch)) = fetched.split_once('/').filter(|_| commit == tip) else { return Ok(None) };
    let Some(local) = admin.try_resolve(&format!("refs/heads/{branch}"))? else { return Ok(None) };
    let local = db.peel(local.oid)?;
    let is_ahead = has(db, head, local)? && !has(db, tip, local)?;
    Ok(is_ahead.then(|| format!("`{branch}` has commits that `{fetched}` lacks; {AHEAD}")))
}

/// Whether the history of `tip` has `commit`.
fn has(db: &Database, tip: Id, commit: Id) -> FenceResult<bool> {
    Ok(Ancestry::new(db, tip).bases(commit)? == [commit])
}

/// The place of an approval in this clone. `None` if the change is not compared with the target itself.
pub(crate) fn place(admin: &Admin, db: &Database, policy: &Sources, tip: Id) -> FenceResult<Option<Place>> {
    let Some(target) = branch(admin, db, policy, tip)? else { return Ok(None) };
    let (first, mark) = first_and_mark(db, tip)?;
    Place::new(&first.to_string(), &target, &mark.to_string()).map(Some)
}

/// What holds for a comparison with `tip`. Where nobody can tell, nothing was accepted: every finding stays, and work that
/// needs no approval passes.
pub(crate) fn grounds(admin: &Admin, db: &Database, policy: &Sources, tip: Id) -> FenceResult<Grounds> {
    match stored(admin, db, policy, tip) {
        Err(err) if err.kind != ErrorKind::ConcurrentChurn => Ok(Grounds::default()),
        found => found,
    }
}

/// The same, or why nobody can tell. Almost no clone has accepted anything, and then nobody walks its history.
fn stored(admin: &Admin, db: &Database, policy: &Sources, tip: Id) -> FenceResult<Grounds> {
    // Where no folder can be, nobody has accepted anything. That is no reason to refuse a push that needs no approval.
    let Ok(base) = custody::state::state_base(false) else { return Ok(Grounds::default()) };
    let store = base.join("accepted");
    if store.symlink_metadata().is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) {
        return Ok(Grounds::default());
    }
    let Some(place) = place(admin, db, policy, tip)? else { return Ok(Grounds::default()) };
    // Git keeps what the target has. So a commit that it threw away, as after an amended one, never got there.
    let landed = |commit: &str| {
        let commit = Id::from_hex(commit.as_bytes()).map_err(|_| git::invalid())?;
        has(db, tip, commit).or_else(|err| if db.has_lost(commit)? { Ok(false) } else { Err(err) })
    };
    let approvals = Store::open(admin, false)?.approvals(&place, landed)?;
    Ok(Grounds { approvals, place: Some(place) })
}

/// The first commit of all, for a push where no commit is without a policy: what came with it was there before the policy
/// could say anything, and what came later is compared with it.
pub(crate) fn first(db: &Database, head: Id) -> FenceResult<Id> {
    Ok(first_and_mark(db, head)?.0)
}

pub(crate) const FIRST_PUSH: &str = "[FIRST PUSH]";

/// Where a first push of a clone with a policy of its own begins, and a line for the person if that is not where they
/// accepted the policy.
pub(crate) fn accepted_since(db: &Database, own: &Own, head: Id) -> FenceResult<(Id, Option<String>)> {
    if let Some(start) = own.start.as_ref().and_then(|start| Id::from_hex(start.as_bytes()).ok()) {
        match db.peel(start).and_then(|start| Ok((start, Ancestry::new(db, start).bases(head)?))) {
            Ok((start, common)) if common == [start] || common == [head] => return Ok((common[0], None)),
            Err(err) if err.kind == ErrorKind::ConcurrentChurn => return Err(err),
            // It is gone, or the history was written anew.
            _ => {}
        }
    }
    let why = "the commit at which the owner accepted the policy of this clone is not in this history any more. So everything after the \
        first commit is judged";
    Ok((first(db, head)?, Some(format!("{FIRST_PUSH} {why}"))))
}

/// The first commit on the way that merges are read (`git log --first-parent`), and the newest one on it that changed
/// who owns the policy. A part of the history that is missing is an error.
fn first_and_mark(db: &Database, tip: Id) -> FenceResult<(Id, Id)> {
    let mut owners = Owners { batch: db.batch(), folders: BTreeMap::new() };
    let (mut commit, mut mark) = (tip, None);
    let now = owners.of(tip)?;
    loop {
        let bytes = owners.batch.get(commit, Kind::Commit)?;
        let parsed = CommitRef::from_bytes(&bytes, commit.kind()).map_err(|_| git::invalid())?;
        let Some(parent) = parsed.parents().next() else { return Ok((commit, mark.unwrap_or(commit))) };
        if mark.is_none() && owners.of(parent)? != now {
            mark = Some(commit);
        }
        commit = parent;
    }
}

struct Owners<'a> {
    batch: Batch<'a>,
    /// By the tree of `.goodfence`. Most commits leave it alone.
    folders: BTreeMap<Id, Option<toml::Value>>,
}

impl Owners<'_> {
    /// The names as the policy of a commit spells them. A policy that nobody can read names nobody.
    fn of(&mut self, commit: Id) -> FenceResult<Option<toml::Value>> {
        let bytes = self.batch.get(commit, Kind::Commit)?;
        let root = CommitRef::from_bytes(&bytes, commit.kind()).map_err(|_| git::invalid())?.tree();
        let (folder, name) = FILES[0].split_once('/').ok_or_else(git::invalid)?;
        let Some(folder) = self.entry(root, folder)? else { return Ok(None) };
        if let Some(known) = self.folders.get(&folder) {
            return Ok(known.clone());
        }
        let found = match self.entry(folder, name)? {
            Some(file) => {
                let raw = self.batch.get(file, Kind::Blob)?;
                str::from_utf8(&raw).ok().and_then(|raw| toml::from_str::<toml::Table>(raw).ok()?.remove("owners"))
            }
            None => None,
        };
        self.folders.insert(folder, found.clone());
        Ok(found)
    }

    fn entry(&mut self, tree: Id, name: &str) -> FenceResult<Option<Id>> {
        let bytes = self.batch.get(tree, Kind::Tree)?;
        for entry in TreeRefIter::from_bytes(&bytes, tree.kind()) {
            let entry = entry.map_err(|_| git::invalid())?;
            // A file or a link in place of the folder is no policy, and a check refuses it.
            if entry.filename == name && (entry.mode.is_tree() || entry.mode.is_blob()) {
                return Ok(Some(entry.oid.to_owned()));
            }
        }
        Ok(None)
    }
}
