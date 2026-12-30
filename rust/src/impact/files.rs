//! What a file of a run holds, and where the run stands in the history of the repository.
use super::ledger::{Mark, Salt};
use crate::{
    git::{self, Dir, admin::Admin, pack::{Batch, Database}},
    types::{EntryKind, FenceResult},
};
use gix_hash::ObjectId as Id;
use gix_object::Kind;
use std::{collections::BTreeSet, time::Instant};

/// How many commits back a finding is still known to belong to this history.
const HISTORY: usize = 256;
const MAX_FILE: u64 = 64 << 20;

pub(super) enum Top<'a> {
    Folder(&'a Dir),
    /// The root tree of a commit.
    Stored(Id),
}

enum Node<'a> {
    Root(&'a Dir),
    Folder(Dir),
    Stored(Id),
}

pub(super) fn parse(id: &str) -> FenceResult<Id> {
    Id::from_hex(id.as_bytes()).map_err(|_| git::invalid())
}

/// The root tree and the first parent.
fn commit(batch: &mut Batch<'_>, id: Id) -> FenceResult<(Id, Option<Id>)> {
    let raw = batch.get(id, Kind::Commit)?;
    let commit = gix_object::CommitRef::from_bytes(&raw, id.kind()).map_err(|_| git::invalid())?;
    let parent = commit.parents().next();
    Ok((commit.tree(), parent))
}

pub(super) fn root_tree(db: &Database, id: Id) -> FenceResult<Id> {
    Ok(commit(&mut db.batch(), id)?.0)
}

/// `head` and its first parents.
pub(super) fn history(db: &Database, salt: &Salt, head: Id, deadline: Instant) -> FenceResult<BTreeSet<Mark>> {
    let mut batch = db.batch();
    let (mut found, mut next) = (BTreeSet::new(), Some(head));
    while let Some(id) = next.filter(|_| found.len() < HISTORY && Instant::now() < deadline) {
        found.insert(mark_commit(salt, &id.to_string()));
        next = commit(&mut batch, id)?.1;
    }
    Ok(found)
}

pub(super) fn mark_commit(salt: &Salt, id: &str) -> Mark {
    salt.mark("commit", &[id.as_bytes()])
}

/// Git may store other line ends than the folder has, and that is no edit.
fn mark_content(salt: &Salt, raw: &[u8]) -> Mark {
    let text: Vec<u8> = raw.iter().enumerate().filter(|&(i, &b)| b != b'\r' || raw.get(i + 1) != Some(&b'\n')).map(|(_, &b)| b).collect();
    salt.mark("content", &[&text])
}

/// The names below a node. A name that is no UTF-8 is in no finding.
fn children(batch: &mut Batch<'_>, node: &Node<'_>) -> FenceResult<Vec<(String, Option<Id>)>> {
    let listed = |dir: &Dir| {
        let entries = dir.read_dir_entries()?.into_iter().filter(|e| matches!(e.kind, EntryKind::File | EntryKind::Dir));
        Ok(entries.filter_map(|e| Some((String::from_utf8(e.raw_name).ok()?, None))).collect())
    };
    match node {
        Node::Root(dir) => listed(dir),
        Node::Folder(dir) => listed(dir),
        Node::Stored(id) => {
            let raw = batch.get(*id, Kind::Tree)?;
            let mut names = Vec::new();
            for item in gix_object::TreeRefIter::from_bytes(&raw, id.kind()) {
                let item = item.map_err(|_| git::invalid())?;
                names.extend(str::from_utf8(item.filename).ok().map(|name| (name.to_owned(), Some(item.oid.to_owned()))));
            }
            Ok(names)
        }
    }
}

/// The path of the file with this route, if it is there.
pub(super) fn find(db: &Database, salt: &Salt, top: &Top<'_>, route: &[Mark]) -> FenceResult<Option<String>> {
    let mut batch = db.batch();
    let mut node = match top {
        Top::Folder(dir) => Node::Root(dir),
        Top::Stored(id) => Node::Stored(*id),
    };
    let mut path = String::new();
    for (i, mark) in route.iter().enumerate() {
        let named = |name: &str| if path.is_empty() { name.to_owned() } else { format!("{path}/{name}") };
        let found = children(&mut batch, &node)?.into_iter().find(|(name, _)| salt.path(&named(name)) == *mark);
        let Some((name, id)) = found else { return Ok(None) };
        path = named(&name);
        if i + 1 < route.len() {
            let below = match &node {
                Node::Root(dir) => dir.open_child_dir(&name).ok().map(Node::Folder),
                Node::Folder(dir) => dir.open_child_dir(&name).ok().map(Node::Folder),
                Node::Stored(_) => id.filter(|&id| batch.get(id, Kind::Tree).is_ok()).map(Node::Stored),
            };
            let Some(below) = below else { return Ok(None) }; // A file stands where the folder was.
            node = below;
        }
    }
    Ok(Some(path))
}

/// The mark of what the file holds. `None` if it is no file that can be read.
pub(super) fn content(db: &Database, salt: &Salt, top: &Top<'_>, path: &str) -> Option<Mark> {
    let raw = match top {
        Top::Folder(dir) => git::read(dir, path, None, MAX_FILE).ok()?.0,
        Top::Stored(root) => {
            let mut batch = db.batch();
            let mut at = *root;
            for part in path.split('/') {
                let raw = batch.get(at, Kind::Tree).ok()?;
                let mut items = gix_object::TreeRefIter::from_bytes(&raw, at.kind()).filter_map(Result::ok);
                at = items.find(|item| item.filename == part.as_bytes())?.oid.to_owned();
            }
            batch.get(at, Kind::Blob).ok()?
        }
    };
    Some(mark_content(salt, &raw))
}

/// The branch that is checked out, and its commit.
pub(super) fn head(admin: &Admin) -> FenceResult<Option<(Option<String>, String)>> {
    let head = admin.try_resolve("HEAD")?;
    Ok(head.map(|head| (head.canonical.filter(|name| name.starts_with("refs/")), head.oid.to_string())))
}
