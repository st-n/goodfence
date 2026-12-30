#![forbid(unsafe_code)]
//! What a commit has in its policy folder. The check, the Stop hook and the push all read it here.
use crate::{
    authority::{FILES, bootstrap::has_policy, local::Own},
    custody::paths::fold_key,
    git::{self, admin::Admin, pack::Database},
    resolvers::Sources,
    types::FenceResult as Result,
};
use gix_hash::ObjectId as Id;
use gix_object::Kind;
use std::collections::BTreeMap;

const POLICY: &str = ".goodfence";
/// How a tree in Git writes that name.
const NAMED: &[u8] = b" .goodfence\0";
pub(super) const BASELINE: &str = ".goodfence/baseline.toml";

/// The objects of the policy files, in the order of `FILES`.
pub(super) type PolicyKey = [Option<Id>; 4];

#[derive(Clone, Copy, Default)]
pub(crate) struct Folder {
    /// One of the policy files, whatever it contains.
    pub any: bool,
    pub baseline: bool,
    /// The policy files that are regular files, in the order of `FILES`.
    pub files: PolicyKey,
}

/// What to do about another spelling of a policy path. The commit and the disk can have different ones, and either may be the
/// only real policy: so this says how it has to be in the end, and never to delete or to rename one.
pub fn alias_way(path: &str) -> String {
    let real = if path.starts_with(".goodfence/") { fold_key(path) } else { POLICY.into() };
    format!("on Windows and macOS this is the same as `{real}`. Only `{real}` may stay, and it must have the settings that should apply; then commit what changed")
}

/// What the tree of a commit has in `.goodfence/`. Nothing else in the tree is read, so an odd name elsewhere does not
/// matter here.
pub(crate) struct PolicySearch<'a> {
    batch: crate::git::pack::Batch<'a>,
    folders: BTreeMap<Id, Folder>,
}

/// The settings that hold for the target `tip`: those that the owner accepted for this clone alone, or those of the commit.
pub(crate) fn policy_of(admin: &Admin, db: &Database, tip: Id) -> Result<Sources> {
    match Own::read(admin)? {
        Some(own) => own.accepted().map_err(crate::graph::invalid),
        None => policy_at(db, tip),
    }
}

/// The settings in a commit. Only without a policy there are none: version 1 did without `config.toml`, and then the text is
/// empty.
pub(crate) fn policy_at(db: &Database, commit: Id) -> Result<Sources> {
    let folder = PolicySearch::new(db).folder(commit)?;
    let config = folder.files[0].map(|config| db.batch().get(config, Kind::Blob)).transpose()?;
    Ok(config.or(folder.any.then(Vec::new)).map(|config| (FILES[0].to_owned(), config)).into_iter().collect())
}

struct Entry {
    name: String,
    mode: u32,
    id: Id,
}

impl Entry {
    fn is_tree(&self) -> bool {
        self.mode == 0o40000
    }
}

impl<'a> PolicySearch<'a> {
    pub fn new(db: &'a Database) -> Self {
        Self { batch: db.batch(), folders: BTreeMap::new() }
    }

    fn entries(&mut self, tree: Id) -> Result<Vec<Entry>> {
        let bytes = self.batch.get(tree, Kind::Tree)?;
        let entries = gix_object::TreeRefIter::from_bytes(&bytes, tree.kind()).map(|entry| {
            let entry = entry.map_err(|_| git::invalid())?;
            let mode = if entry.mode.is_tree() { 0o40000 } else { entry.mode.value().into() };
            Ok(Entry { name: String::from_utf8_lossy(entry.filename).into_owned(), mode, id: entry.oid.to_owned() })
        });
        entries.collect()
    }

    fn root(&mut self, commit: Id) -> Result<Id> {
        let bytes = self.batch.get(commit, Kind::Commit)?;
        gix_object::CommitRefIter::from_bytes(&bytes, commit.kind()).tree_id().map_err(|_| git::invalid())
    }

    pub fn folder(&mut self, commit: Id) -> Result<Folder> {
        let root = self.root(commit)?;
        // Most commits of most projects end here, and a long history has many of them.
        if memchr::memmem::find(&self.batch.get(root, Kind::Tree)?, NAMED).is_none() {
            return Ok(Folder::default());
        }
        let Some(folder) = self.entries(root)?.into_iter().rfind(|entry| entry.name == POLICY) else { return Ok(Folder::default()) };
        if !folder.is_tree() {
            return Ok(Folder { any: true, ..Folder::default() });
        }
        if let Some(&known) = self.folders.get(&folder.id) {
            return Ok(known);
        }
        let mut found = Folder::default();
        for entry in self.entries(folder.id)? {
            let path = format!("{POLICY}/{}", entry.name);
            found.any |= has_policy([path.as_str()]);
            found.baseline |= path == BASELINE;
            if let Some(slot) = FILES.iter().position(|file| *file == path)
                && matches!(entry.mode, 0o100644 | 0o100755)
            {
                found.files[slot] = Some(entry.id);
            }
        }
        self.folders.insert(folder.id, found);
        Ok(found)
    }

    /// A file whose name is another spelling of the policy folder or of a policy file: on Windows and macOS it would
    /// take its place. With it comes the part of the path that is spelled wrong.
    pub fn alias(&mut self, commit: Id) -> Result<Option<(String, String)>> {
        let root = self.root(commit)?;
        for entry in self.entries(root)? {
            if fold_key(&entry.name) != POLICY {
                continue;
            }
            if entry.name != POLICY {
                let spelled = entry.name.clone();
                let (mut path, mut at) = (spelled.clone(), entry);
                // The path only shows where to look.
                while at.is_tree() && path.len() < 200 {
                    let Some(first) = self.entries(at.id)?.into_iter().next() else { break };
                    path = format!("{path}/{}", first.name);
                    at = first;
                }
                return Ok(Some((path, spelled)));
            }
            if !entry.is_tree() {
                continue;
            }
            for file in self.entries(entry.id)? {
                let path = format!("{POLICY}/{}", file.name);
                if !FILES.contains(&path.as_str()) && FILES.contains(&fold_key(&path).as_str()) {
                    return Ok(Some((path, file.name)));
                }
            }
        }
        Ok(None)
    }

    pub fn has_policy(&mut self, commit: Id) -> Result<bool> {
        Ok(self.folder(commit)?.any)
    }

    /// The last commit before the policy came, on the way that merges are read (`git log --first-parent`).
    pub fn before_policy(&mut self, head: Id, in_time: impl Fn() -> Result<()>) -> Result<Option<Id>> {
        self.back_to(head, |search, commit| {
            let is_it = !search.has_policy(commit)?;
            if !is_it {
                in_time()?;
            }
            Ok(is_it)
        })
    }

    /// The newest commit that `is_it`, on the way back along the first parents.
    pub fn back_to(&mut self, head: Id, mut is_it: impl FnMut(&mut Self, Id) -> Result<bool>) -> Result<Option<Id>> {
        let mut commit = head;
        while !is_it(self, commit)? {
            let bytes = self.batch.get(commit, Kind::Commit)?;
            let parsed = gix_object::CommitRef::from_bytes(&bytes, commit.kind()).map_err(|_| git::invalid())?;
            let Some(parent) = parsed.parents().next() else { return Ok(None) };
            commit = parent;
        }
        Ok(Some(commit))
    }
}
