//! Both sides of a comparison of two commits.
use super::{extra_skips, objects::Snapshot};
use crate::{
    authority::skips::bind_blob,
    git::{self, Tree, pack::{Batch, Database}, raw::BareCr},
    types::FenceResult,
};
use std::{borrow::Cow, cell::RefCell};

/// Every blob is already in the object database. Each read is bound to the digest that the snapshot recorded.
pub(super) struct TreeSource<'a> {
    old: &'a Tree,
    new: &'a Tree,
    base: &'a Snapshot,
    candidate: &'a Snapshot,
    batch: RefCell<Batch<'a>>,
}

impl<'a> TreeSource<'a> {
    pub(super) fn new(db: &'a Database, trees: (&'a Tree, &'a Tree), snaps: (&'a Snapshot, &'a Snapshot)) -> Self {
        Self { old: trees.0, new: trees.1, base: snaps.0, candidate: snaps.1, batch: db.batch().into() }
    }
    fn side<'s>(
        &'s self,
        tree: &Tree,
        snap: &'s Snapshot,
        path: &str,
    ) -> FenceResult<Option<Cow<'s, [u8]>>> {
        self.side_where(tree, snap, path, extra_skips::is_reg_mode)
    }
    fn side_where<'s>(
        &'s self,
        tree: &Tree,
        snap: &'s Snapshot,
        path: &str,
        accept: fn(u32) -> bool,
    ) -> FenceResult<Option<Cow<'s, [u8]>>> {
        // `snap` was built from `tree`, so its record carries the leaf's mode; the leaf supplies the object id.
        let Some(leaf) = tree.get(path) else { return Ok(None) };
        extra_skips::side(snap, path, accept, |digest| {
            let id = gix_hash::ObjectId::from_hex(leaf.oid.as_bytes()).map_err(|_| git::invalid())?;
            let bytes = self.batch.borrow_mut().get(id, gix_object::Kind::Blob)?;
            bind_blob(bytes, digest)
        })
    }
}

impl extra_skips::ExtraSource for TreeSource<'_> {
    fn cand(&self, path: &str) -> FenceResult<Option<Cow<'_, [u8]>>> {
        self.side(self.new, self.candidate, path)
    }
    fn base(&self, path: &str) -> FenceResult<Option<Cow<'_, [u8]>>> {
        self.side(self.old, self.base, path)
    }
    fn new_is_reg(&self, path: &str) -> bool {
        self.new.get(path).is_some_and(|l| extra_skips::is_reg_mode(l.mode))
    }
    fn new_is_link(&self, path: &str) -> bool {
        self.new.get(path).is_some_and(|l| extra_skips::is_link_mode(l.mode))
    }
    fn cand_link(&self, path: &str) -> FenceResult<Option<Cow<'_, [u8]>>> {
        self.side_where(self.new, self.candidate, path, extra_skips::is_link_mode)
    }
    fn old_is_reg(&self, path: &str) -> bool {
        self.old.get(path).is_some_and(|l| extra_skips::is_reg_mode(l.mode))
    }
    fn old_contains(&self, path: &str) -> bool {
        self.old.contains_key(path)
    }
    fn bare_cr(&self, path: &str) -> BareCr {
        self.candidate.bare_cr.get(path).copied().unwrap_or(BareCr::Unknown)
    }
}
