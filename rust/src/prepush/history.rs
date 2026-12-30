#![forbid(unsafe_code)]
//! Which policies a line of commits had before the one it has now.

use super::plan::{is_readable, remaining};
use super::search::PolicySearch;
use crate::{
    authority::{FILES, refuse_newer},
    git::{
        self,
        admin::Ancestry,
        pack::Database,
    },
    types::FenceResult as Result,
};
use gix_hash::ObjectId as Id;
use gix_object::Kind;
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    time::Instant,
};

/// How the line begins that names such a policy.
pub(crate) const EARLIER: &str = "[EARLIER POLICY]";

/// A policy that did not lead to the one of today without a gap.
#[derive(Debug)]
pub(crate) struct Ended {
    /// The last commit that had it.
    pub last: Id,
    /// The commits where a policy was there again. None if the line has no policy until its end.
    pub again: BTreeSet<Id>,
}

impl Ended {
    pub fn notice(&self) -> String {
        format!("{EARLIER} {}. What became worse since then counts", self.way_back())
    }

    pub fn way_back(&self) -> String {
        let last = &self.last.to_string()[..12];
        format!("these commits had a policy until {last}, and deleting it does not end it. Bring it back: git checkout {last} -- .goodfence")
    }
}

type Ids = Rc<BTreeSet<Id>>;

fn union<'s>(sets: impl Iterator<Item = &'s Ids>) -> Ids {
    let mut out = Ids::default();
    for set in sets {
        if out.is_empty() {
            out = set.clone();
        } else if !Rc::ptr_eq(&out, set) && !set.is_subset(&out) {
            Rc::make_mut(&mut out).extend(set.iter());
        }
    }
    out
}

/// Every policy that `head` lost on its way since `since`, or since its first commit. The latest comes first.
/// A commit without a policy that a merge puts beside a policy counts as such a gap too: nobody judged it.
pub(crate) fn ended(db: &Database, head: Id, since: Option<Id>, deadline: Option<Instant>) -> Result<Vec<Ended>> {
    ended_beside(db, head, since, false, deadline)
}

/// With `is_main`, `since` is the default branch. Where that had the policy and ended it, a merge that brings the end loses nothing.
fn ended_beside(db: &Database, head: Id, since: Option<Id>, is_main: bool, deadline: Option<Instant>) -> Result<Vec<Ended>> {
    let line = Ancestry::new(db, since.unwrap_or(head)).since(head, since.is_some())?;
    let place: BTreeMap<Id, usize> = line.iter().enumerate().map(|(at, (id, _))| (*id, at)).collect();
    let mut search = PolicySearch::new(db);
    let mut policy = Vec::with_capacity(line.len());
    // By commit: policies that are gone there, and the last commits without a policy before it.
    let mut gone: Vec<Ids> = Vec::with_capacity(line.len());
    let mut roots: Vec<Ids> = Vec::with_capacity(line.len());
    let mut out = BTreeMap::<Id, BTreeSet<Id>>::new();
    let mut had_one = false;
    for (id, parents) in &line {
        if let Some(deadline) = deadline {
            remaining(deadline)?;
        }
        let there = parents.iter().filter(|p| is_main && !place.contains_key(*p)).map(|&p| search.has_policy(p)).collect::<Result<Vec<_>>>()?;
        had_one |= there.contains(&true);
        let parents: Vec<usize> = parents.iter().filter_map(|p| place.get(p).copied()).collect();
        let lost = union(parents.iter().map(|&p| &gone[p]));
        let folder = search.folder(*id)?;
        // A policy of schema 2 needs no baseline.
        let here = folder.baseline || match folder.files[0] {
            Some(config) => refuse_newer(&db.batch().get(config, Kind::Blob)?).is_err(),
            None => false,
        };
        policy.push(here);
        if !here {
            let mut lost = lost;
            for &p in parents.iter().filter(|&&p| policy[p] && !(had_one && there.contains(&false))) {
                Rc::make_mut(&mut lost).insert(line[p].0);
            }
            gone.push(lost);
            roots.push(Rc::new([*id].into()));
            continue;
        }
        for &last in lost.iter() {
            out.entry(last).or_default().insert(*id);
        }
        for &p in parents.iter().filter(|&&p| policy[p]) {
            let beside = parents.iter().filter(|&&q| q != p && !Rc::ptr_eq(&roots[q], &roots[p])).flat_map(|&q| roots[q].iter());
            let mut unknown = beside.filter(|root| !roots[p].contains(*root));
            if unknown.any(|root| !reaches(&line, &place, p, place[root])) {
                out.entry(line[p].0).or_default().insert(*id);
            }
        }
        roots.push(union(parents.iter().map(|&p| &roots[p])));
        gone.push(Ids::default());
    }
    for &last in gone.last().into_iter().flat_map(|lost| lost.iter()) {
        out.entry(last).or_default();
    }
    // By place, so that the latest comes first in the answer.
    let mut readable = BTreeMap::<usize, BTreeSet<Id>>::new();
    for (last, again) in out {
        // A policy that was made unreadable before it was deleted is no way around the one before.
        let (mut work, mut seen) = (vec![place[&last]], BTreeSet::new());
        while let Some(at) = work.pop() {
            if !policy[at] || !seen.insert(at) {
                continue;
            }
            if is_policy(db, line[at].0)? {
                readable.entry(at).or_default().extend(&again);
            } else {
                work.extend(line[at].1.iter().filter_map(|p| place.get(p)));
            }
        }
    }
    Ok(readable.into_iter().rev().map(|(at, again)| Ended { last: line[at].0, again }).collect())
}

/// The last policy that the way to `head` had and lost. `known` are commits that the server has: what it has accepted is
/// no matter of this push.
pub(crate) fn dropped(db: &Database, head: Id, known: &[Id], main: Option<Id>, deadline: Instant) -> Result<Option<Ended>> {
    if PolicySearch::new(db).has_policy(head)? {
        return Ok(None);
    }
    if known.is_empty() {
        return Ok(ended(db, head, None, Some(deadline))?.into_iter().next());
    }
    let mut found = None;
    for &since in known {
        found = ended_beside(db, head, Some(since), main == Some(since), Some(deadline))?.into_iter().next();
        if found.is_none() {
            break;
        }
    }
    Ok(found)
}

/// Whether `old` is part of `new`. Parents come first in `line`, so nothing before `old` can lead to it.
fn reaches(line: &[(Id, Vec<Id>)], place: &BTreeMap<Id, usize>, new: usize, old: usize) -> bool {
    let (mut work, mut seen) = (vec![new], BTreeSet::new());
    while let Some(at) = work.pop() {
        if at == old {
            return true;
        }
        if at > old && seen.insert(at) {
            work.extend(line[at].1.iter().filter_map(|p| place.get(p)));
        }
    }
    false
}

/// Whether a commit has a policy that can be read, and not only the remains of one.
pub(crate) fn is_policy(db: &Database, commit: Id) -> Result<bool> {
    let files = git::status::tree(db, commit)?;
    let mut data = BTreeMap::new();
    for path in FILES {
        if let Some(leaf) = files.get(path) {
            let id = Id::from_hex(leaf.oid.as_bytes()).map_err(|_| git::invalid())?;
            data.insert(path.to_owned(), db.batch().get(id, Kind::Blob)?);
        }
    }
    Ok(is_readable(data))
}
