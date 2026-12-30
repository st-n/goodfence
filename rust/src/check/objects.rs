//! Pin status for live checks and verified object snapshots for immutable checks.
use super::{
    read::{Read, WithPolicy},
    target::{self, target_error},
};
use crate::{
    authority::{FILES, Policy, skips::Stored, test_integrity_scan::analyze_bytes},
    cache::{self, Cache, Key},
    custody,
    facts_types::{FileFacts, FileRole, source_text},
    gate_configs::takeover::is_takeover_path,
    git::pack,
    git::{
        self,
        admin::Admin,
        churn,
        convert::Transform,
        invalid,
        raw::BareCr,
        status::{Live, View, scan_with},
    },
    law,
    lease::witness::Witness,
    prepush::{history::{self, Ended}, search::PolicySearch},
    resolvers::Offsets,
    resolvers::{Sources, classify, classify_source, is_checked},
    stop::authority::NO_FOLDER,
    types::{EntryKind, ErrorKind, FenceError, FenceResult as Result, FileIdentity, Unreadable},
};
use gix_hash::ObjectId as Id;
use gix_object::Kind;
use rayon::prelude::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const MAX: usize = 64 << 20;
pub(super) const POLICY_DELETED: &str = "goodfence-policy-deleted";
fn check(valid: bool) -> Result<()> {
    valid.then_some(()).ok_or_else(invalid)
}
pub(super) fn parse(s: &str) -> Result<Id> {
    Id::from_hex(s.as_bytes()).map_err(|_| invalid())
}

type Records = BTreeMap<String, (u32, [u8; 32])>;
pub(super) fn cargo_lock(path: &str) -> bool {
    path.rsplit('/').next() == Some("Cargo.lock")
}
/// Whether `facts` and `report` would read the file.
pub(super) fn monitored(path: &str) -> bool {
    is_checked(path) || FILES.contains(&path)
}
/// Without its policy nothing can be judged, so a policy file has to be one. Any other link is named, see `unreadable`.
/// The answer are the names that some system cannot store.
fn verify_paths(tree: &git::Tree, candidate: bool) -> Result<BTreeMap<String, Option<String>>> {
    let names = custody::paths::unportable(tree.keys().map(String::as_str).filter(|path| !git::is_odd(path)))?;
    for (path, e) in tree {
        let key = custody::paths::fold_key(path);
        if !FILES.contains(&key.as_str()) && key != ".goodfence" {
            continue;
        }
        check(path == &key && key != ".goodfence")?;
        if candidate && !matches!(e.mode, 0o100644 | 0o100755) {
            return Err(crate::graph::invalid(format!(
                "monitored path is not a regular file: `{path}` is a link; put a copy of the file in its place, or remove it"
            )));
        }
    }
    Ok(names)
}
fn keep(path: &str) -> bool {
    monitored(path)
        || cargo_lock(path)
        || crate::gate_configs::is_gate_config_path(path)
        || is_takeover_path(path)
}

#[derive(Default)]
pub(super) struct Snapshot {
    pub layer_issues: Vec<crate::types::Unreadable>,
    // A hit carries only lexical resolver inputs here. Never extract from
    // those bytes: the corresponding stream lives in hits until reduction.
    pub data: Sources,
    pub diff_bytes: Sources,
    pub cached: BTreeSet<String>,
    pub records: Records,
    /// Live only: other bytes on disk than in the base, but Git would store the same file.
    pub stored_as_base: BTreeSet<String>,
    /// What Git has at a path where the judged record is another one: other bytes on disk, or the policy of somebody else.
    pub in_git: BTreeMap<String, Option<law::approval::Record>>,
    /// The target of each link.
    pub links: Sources,
    /// Live only: links for Git that stand on the disk as plain files with their target.
    pub plain_links: BTreeSet<String>,
    /// Names that some system cannot store, or takes for the one behind it.
    unportable: BTreeMap<String, Option<String>>,
    pub keys: BTreeMap<String, Key>,
    // Absent means `Unknown`; only answers taken from the scanned bytes are stored.
    pub bare_cr: BTreeMap<String, BareCr>,
    pub hits: BTreeMap<Key, FileFacts>,
    pub offsets: Offsets,
    sizes: BTreeMap<String, u32>,
    /// Files that are too large to read.
    large: BTreeSet<String>,
}
impl Snapshot {
    pub fn empty_files(&self) -> impl Iterator<Item = String> {
        self.sizes.iter().filter(|(_, size)| **size == 0).map(|(path, _)| path.clone())
    }
    pub fn raw_bytes(&self, path: &str) -> Option<&[u8]> {
        self.diff_bytes
            .get(path)
            .or_else(|| (!self.cached.contains(path)).then(|| self.data.get(path)).flatten())
            .map(Vec::as_slice)
    }
}
pub(super) struct Working<'a> {
    admin: &'a Admin,
    view: &'a View,
    files: &'a BTreeMap<String, FileIdentity>,
    retained: &'a Sources,
    base: &'a Snapshot,
}
struct Blob {
    bytes: Vec<u8>,
    raw_bytes: Option<Vec<u8>>,
    digest: Key,
    // Taken from the bytes that produced `digest`, never from placeholders.
    bare_cr: BareCr,
    size: u32,
    key: Option<Key>,
    hit: Option<(FileFacts, Vec<u32>)>,
}

impl Blob {
    fn raw(bytes: Vec<u8>, key: Option<Key>) -> Self {
        let bare_cr = BareCr::of(&bytes);
        Self::with_bare_cr(bytes, key, bare_cr)
    }
    /// `bare_cr` must come from `bytes`, or be `Unknown`: a gitlink holds an object id, not text.
    fn with_bare_cr(bytes: Vec<u8>, key: Option<Key>, bare_cr: BareCr) -> Self {
        Self {
            digest: *blake3::hash(&bytes).as_bytes(),
            bare_cr,
            size: bytes.len() as u32,
            bytes,
            raw_bytes: None,
            key,
            hit: None,
        }
    }
    /// Digest known, bytes not held. Only a recorded answer may be `Yes`/`No`.
    fn digest_only(digest: Key, bare_cr: BareCr) -> Self {
        Self { bytes: Vec::new(), raw_bytes: None, digest, bare_cr, size: 0, key: None, hit: None }
    }
    /// The object ID stands for the bytes. It is enough to tell whether the file changed.
    fn too_large(id: Id) -> Self {
        Self { size: u32::MAX, ..Self::digest_only(*blake3::hash(id.as_slice()).as_bytes(), BareCr::No) }
    }
    /// `bare_cr` is the answer for the bytes behind `entry.digest`, or `Unknown` when they were not read.
    fn cached(k: Key, entry: cache::Entry, raw_bytes: Option<Vec<u8>>, bare_cr: BareCr) -> Self {
        Self {
            bytes: entry.declarations,
            raw_bytes,
            digest: entry.digest,
            bare_cr,
            size: entry.size,
            key: Some(k),
            hit: Some((entry.facts, entry.offsets)),
        }
    }
}

fn from_disk(cache: &Cache, path: &str, bytes: Vec<u8>) -> Blob {
    let mut blob = Blob::raw(bytes, None);
    let is_gate = crate::gate_configs::is_gate_config_path(path);
    if let Some((d, r)) = classify(path) {
        let sha = crate::graph::sha256(&blob.bytes);
        let k = cache::key(sha.as_bytes(), None, d, r, path);
        if !is_gate
            && let Some(entry) = cache.get(&k, d, r)
            && entry.digest == blob.digest
            && entry.size == blob.size
            && entry.facts.content_sha256 == sha
        {
            let keep_raw = entry.facts.directives.iter().any(|d| d.kind == "skip");
            // The disk bytes are in hand and match the entry digest.
            let bare_cr = blob.bare_cr;
            return Blob::cached(k, entry, keep_raw.then_some(blob.bytes), bare_cr);
        }
        blob.key = Some(k);
    }
    blob
}

// A worker processes all paths for one OID together. Share the verified raw
// result, never a dialect-specific cache entry or a live worktree override.
#[derive(Default)]
struct BlobMemo {
    raw: Option<Blob>,
    last: bool,
}

impl BlobMemo {
    fn git_blob(&mut self, batch: &mut pack::Batch<'_>, cache: &Cache, path: &str, mode: u32, id: Id) -> Result<Blob> {
        let mut key = None;
        let is_gate = crate::gate_configs::is_gate_config_path(path);
        if let Some((d, r)) = classify(path) {
            let witness = cache.dir.as_ref().and_then(|_| batch.object_witness(id));
            let k = cache::key(id.as_slice(), witness.as_ref().map(|w| &w.0), d, r, path);
            if !is_gate
                && let Some((_, mtime, ctime)) = witness
                && cache.is_settled(mtime, ctime)
                && let Some(hit) = cache.get(&k, d, r)
            {
                return Ok(Blob::cached(k, hit, None, BareCr::Unknown));
            }
            key = Some(k);
        }
        if self.raw.is_none() {
            #[cfg(feature = "failpoints")]
            if key.is_some() {
                crate::failpoints::hit("fact_blob_read");
            }
            self.raw = Some(match batch.get(id, Kind::Blob) {
                Ok(bytes) => Blob::raw(bytes, None),
                Err(e) if e.code == git::TOO_LARGE => return Ok(Blob::too_large(id)),
                Err(e) => return Err(e),
            });
        }
        if self.last {
            let mut raw = self.raw.take().ok_or_else(invalid)?;
            raw.key = key;
            return Ok(raw);
        }
        let raw = self.raw.as_ref().ok_or_else(invalid)?;
        let bytes = if mode == 0o120000 || keep(path) {
            batch.charge_copy(raw.bytes.len())?;
            raw.bytes.clone()
        } else {
            Vec::new()
        };
        Ok(Blob {
            bytes,
            raw_bytes: None,
            digest: raw.digest,
            bare_cr: raw.bare_cr,
            size: raw.size,
            key,
            hit: None,
        })
    }
}

/// A link and a file can hold the same text, and still they are read in different ways.
fn is_same(old: &git::Leaf, new: &git::Leaf) -> bool {
    old.oid == new.oid && (old.mode == 0o120000) == (new.mode == 0o120000)
}

fn read_blob(
    memo: &mut BlobMemo,
    batch: &mut pack::Batch<'_>,
    cache: &Cache,
    path: &str,
    leaf: &git::Leaf,
    live: Option<&Working<'_>>,
) -> Result<Blob> {
    let id = parse(&leaf.oid)?;
    if leaf.mode == 0o160000 {
        return Ok(Blob::with_bare_cr(id.as_slice().to_vec(), None, BareCr::Unknown));
    }
    let expected = live.and_then(|w| w.view.raw.get(path));
    if let Some(w) = live {
        if leaf.mode != 0o120000
            && !keep(path)
            && let Some(&raw) = expected
        {
            return Ok(Blob::digest_only(raw.digest, raw.bare_cr));
        }
        if cargo_lock(path) && w.files.get(path).is_some_and(|file| file.size > MAX as u64) {
            let blob = Blob::too_large(id);
            return Ok(Blob { digest: expected.map_or(blob.digest, |raw| raw.digest), ..blob });
        }
        if let Some(bytes) = w.retained.get(path) {
            if w.view.base.get(path).is_some_and(|l| is_same(l, leaf))
                && w.base
                    .records
                    .get(path)
                    .is_some_and(|(_, digest)| Some(digest) == expected.map(|r| &r.digest))
            {
                // The retained bytes are the scanned bytes: answer from them.
                return w.base.copy_blob(batch, path).map(|b| Blob { bare_cr: BareCr::of(bytes), ..b });
            }
            return Ok(from_disk(cache, path, bytes.clone()));
        }
        // A link that a sparse checkout leaves out is in the index only.
        if leaf.mode == 0o120000 && !w.view.kept.contains(path) {
            let mut blob = Blob::digest_only(expected.ok_or_else(invalid)?.digest, BareCr::Unknown);
            blob.bytes = git::link_target(&w.admin.root, path)?;
            if blake3::hash(&blob.bytes).as_bytes() != &blob.digest {
                return Err(churn());
            }
            return Ok(blob);
        }
    }
    let mut blob = if let Some(w) = live
        && w.view.base.get(path).is_some_and(|l| is_same(l, leaf))
    {
        w.base.copy_blob(batch, path)?
    } else {
        memo.git_blob(batch, cache, path, leaf.mode, id)?
    };
    // What the walk could not read has the bytes of the index, and nobody finds them on the disk later.
    if blob.hit.is_some() && live.is_some_and(|w| w.view.kept.contains(path)) {
        blob.raw_bytes = Some(batch.get(id, Kind::Blob)?);
    }
    if let Some(w) = live
        && !w.view.kept.contains(path)
        && blob.size != u32::MAX
    {
        let observed = w.files.get(path).ok_or_else(invalid)?;
        // Git's stat data answers alone where only a filter program could tell more.
        let deferred = expected.is_none() && w.view.rules.get(path).is_some_and(Transform::by_content);
        // Git text cleaning only removes CR bytes. A differing length
        // (or a witnessed transform) requires the actual scanner view.
        if !deferred && (observed.size != u64::from(blob.size) || expected.is_some_and(|v| v.digest != blob.digest)) {
            #[cfg(feature = "failpoints")]
            crate::failpoints::hit("fact_disk_read");
            let bytes = git::read(&w.admin.root, path, Some(observed), MAX as u64)?.0;
            if expected.is_some_and(|v| blake3::hash(&bytes).as_bytes() != &v.digest) {
                return Err(churn());
            }
            return Ok(from_disk(cache, path, bytes));
        }
        // The same digest names the same bytes, so a recorded answer carries over.
        if blob.bare_cr == BareCr::Unknown
            && let Some(r) = expected
            && r.digest == blob.digest
        {
            blob.bare_cr = r.bare_cr;
        }
    }
    Ok(blob)
}

impl Snapshot {
    fn copy_blob(&self, batch: &pack::Batch<'_>, path: &str) -> Result<Blob> {
        let key = self.keys.get(path).copied();
        let data = self.data.get(path);
        batch.charge_copy(data.map_or(0, Vec::len))?;
        Ok(Blob {
            bytes: data.cloned().unwrap_or_default(),
            raw_bytes: None,
            digest: self.records[path].1,
            bare_cr: self.bare_cr.get(path).copied().unwrap_or(BareCr::Unknown),
            size: self.sizes[path],
            key,
            // One decoded stream per key is enough for both snapshots.
            hit: None,
        })
    }
}

/// The active tests of a file for tests, or of other code that holds some. With a cache the target alone has the facts of
/// a file that the change left as it was.
fn tests_in(side: &Snapshot, target: &Snapshot, path: &str) -> Option<u32> {
    let active = if side.cached.contains(path) {
        side.keys.get(path).and_then(|key| side.hits.get(key).or_else(|| target.hits.get(key))).map(|facts| facts.test_integrity.active_tests)
    } else {
        classify_source(path)
            .zip(side.data.get(path))
            .map(|((dialect, _), raw)| analyze_bytes(path, &source_text(raw, dialect), dialect).active_tests)
    };
    let named = classify(path).is_some_and(|(_, role)| role == FileRole::Test);
    active.filter(|&count| count > 0).or(named.then_some(0))
}

/// Whether a rule reads a file with this name.
pub(super) fn is_source(path: &str) -> bool {
    monitored(path) || crate::gate_configs::is_gate_config_path(path)
}

/// Where `path` ends when every link on the way is followed, as Linux does it: at most 40 of them, so a circle ends too.
/// `None` is a way out of the repository or one that is too long.
pub(super) fn led_to(links: &Sources, path: &str) -> Option<String> {
    let mut rest: Vec<&str> = path.split('/').rev().collect();
    let mut at = String::new();
    let mut left = 40_u8;
    while let Some(part) = rest.pop() {
        match part {
            "" | "." => continue,
            ".." if at.is_empty() => return None,
            ".." => at.truncate(at.rfind('/').unwrap_or(0)),
            name => {
                let parent = at.len();
                if parent > 0 {
                    at.push('/');
                }
                at.push_str(name);
                let Some(target) = links.get(&at) else { continue };
                let target = str::from_utf8(target).ok().filter(|to| (1..4096).contains(&to.len()) && !to.starts_with('/'))?;
                left = left.checked_sub(1)?;
                at.truncate(parent);
                rest.extend(target.split('/').rev());
            }
        }
    }
    Some(at)
}

/// A test below `path` that the target can read and the change cannot. It may have moved: then it is a test somewhere
/// else, or the links that stand here now lead to it.
fn lost_test<'a>(base: &'a Snapshot, candidate: &Snapshot, path: &str, judged: impl Fn(&str) -> bool) -> Option<&'a str> {
    let folder = format!("{path}/");
    let test = |side: &Snapshot, file: &str| {
        side.records.get(file).filter(|(mode, _)| matches!(mode, 0o100644 | 0o100755) && judged(file)).and_then(|_| tests_in(side, base, file))
    };
    let below = base.records.range(folder.clone()..).take_while(|(file, _)| file.starts_with(&folder));
    below.filter_map(|(file, (_, digest))| Some((file.as_str(), digest, test(base, file)?))).find_map(|(file, digest, count)| {
        let as_many = |other: &str| test(candidate, other).is_some_and(|now| now >= count);
        let moved = led_to(&candidate.links, file).is_some_and(|to| as_many(&to));
        let copied = || candidate.records.iter().any(|(other, (_, found))| found == digest && as_many(other));
        (!moved && !copied()).then_some(file)
    })
}

/// What two trees have that nobody can read or name, and whether the change brought it. In a checkout, `is_live`, a link in
/// place of settings counts only where the settings do.
fn unreadable(base: &Snapshot, candidate: &Snapshot, is_live: bool) -> Vec<Unreadable> {
    let scope = law::Scope::new(&base.data, &candidate.data);
    let judged = |path: &str| (monitored(path) || crate::gate_configs::is_gate_config_path(path)) && scope.includes(path);
    let rows = candidate.records.iter().filter_map(|(path, &(mode, _))| {
        let new = base.records.get(path) != candidate.records.get(path);
        let entry = matches!(mode, 0o120000 | 0o160000);
        let kind = match mode {
            0o120000 => EntryKind::Symlink,
            0o160000 => EntryKind::Dir,
            _ => EntryKind::File,
        };
        let reason = if git::is_odd(path) {
            git::ODD_NAME
        // A rule of its own names a lockfile that is too large, where the policy asks for one.
        } else if keep(path) && !cargo_lock(path) && candidate.large.contains(path) {
            "it is larger than 64 MiB"
        } else if mode == 0o120000 && (monitored(path) || crate::gate_configs::must_be_file(path) && (!is_live || scope.includes(path))) {
            "it is a link, and goodfence follows none: put a copy of the file in its place, or remove it"
        } else if mode == 0o160000 && judged(path) && base.records.get(path).map_or_else(|| tests_in(candidate, base, path).is_some(), |(old, _)| *old != mode) {
            "it is a submodule in the place of a file: put the file back, or give the submodule another name"
        } else if entry && new && let Some(test) = lost_test(base, candidate, path, judged) {
            let reason = format!("it takes the place of tests such as `{test}`, and goodfence does not look behind it: keep them as files");
            return Some(Unreadable { path: path.clone(), kind, reason, new });
        } else if mode == 0o120000 && !candidate.plain_links.contains(path) && let Some(rule) = scope.rule_behind(path) {
            let reason = format!("it is a link, goodfence follows none, and rule `{}` names files that could be behind it: put a copy in its place, or remove it", rule.id);
            return Some(Unreadable { path: path.clone(), kind, reason, new });
        } else {
            return None;
        };
        Some(Unreadable { path: path.clone(), kind, reason: reason.into(), new })
    });
    // The file is read all the same, so work on what is in it does not make an old name a new one.
    let was_there = |path: &str| {
        let folder = format!("{path}/");
        base.records.contains_key(path) || base.records.range(folder.clone()..).next().is_some_and(|(file, _)| file.starts_with(&folder))
    };
    let names = candidate.unportable.iter().map(|(path, neighbour)| {
        let new = !was_there(path) || neighbour.as_ref().is_some_and(|other| !was_there(other));
        // Of two names, the change answers for the one that it added.
        let (path, neighbour) = match neighbour {
            Some(other) if was_there(path) && !was_there(other) => (other, Some(path)),
            _ => (path, neighbour.as_ref()),
        };
        let kind = if candidate.records.contains_key(path) { EntryKind::File } else { EntryKind::Dir };
        Unreadable { path: path.clone(), kind, reason: custody::paths::why_unportable(neighbour.map(String::as_str)), new }
    });
    rows.chain(names).collect()
}

/// So many objects share what was unpacked for them. The number of threads changes nothing in what that costs.
const BATCH: usize = 32;

type PathEntry<'a> = (&'a String, &'a git::Leaf);

fn read_batch<'a>(
    db: &pack::Database,
    cache: &Cache,
    live: Option<&Working<'_>>,
    total: &AtomicU64,
    chunk: &[&[PathEntry<'a>]],
) -> Result<Vec<(PathEntry<'a>, Blob)>> {
    let mut batch = db.batch();
    let mut rows = Vec::new();
    for &same in chunk {
        let mut memo = BlobMemo::default();
        for (i, &(path, leaf)) in same.iter().enumerate() {
            memo.last = i + 1 == same.len();
            let mut blob = read_blob(&mut memo, &mut batch, cache, path, leaf, live)?;
            if keep(path) && matches!(leaf.mode, 0o100644 | 0o100755) && blob.size != u32::MAX {
                let n = u64::from(blob.size);
                check(total.fetch_add(n, Ordering::Relaxed) + n <= 1 << 30)?;
            } else if leaf.mode != 0o120000 {
                blob.bytes = Vec::new();
            }
            rows.push(((path, leaf), blob));
        }
    }
    Ok(rows)
}

// Grouping before partitioning keeps each OID on one worker, even when its
// paths span many batches. Only the current OID needs a temporary buffer.
pub(super) fn snapshot(
    db: &pack::Database,
    tree: &git::Tree,
    live: Option<&Working<'_>>,
    pool: &rayon::ThreadPool,
    cache: &Cache,
    candidate: bool,
) -> Result<Snapshot> {
    let mut out = Snapshot { unportable: verify_paths(tree, candidate)?, ..Snapshot::default() };
    let total = AtomicU64::new(0);
    let mut paths: Vec<_> = tree
        .iter()
        .filter(|(path, e)| candidate || !monitored(path) || matches!(e.mode, 0o100644 | 0o100755 | 0o120000 | 0o160000))
        .collect();
    paths.sort_unstable_by_key(|(path, leaf)| (&leaf.oid, *path));
    let mut groups: Vec<_> = paths.chunk_by(|a, b| a.1.oid == b.1.oid).collect();
    // In a pack, an object stands near those that it is a difference to. A worker keeps them for its next objects.
    groups.sort_by_cached_key(|same| Id::from_hex(same[0].1.oid.as_bytes()).ok().and_then(|id| db.lookup(&id)));
    let pool = crate::threads::for_files(groups.len(), pool);
    let width = pool.current_num_threads().min(16);
    for group in groups.chunks(width * BATCH) {
        let batches = pool.install(|| {
            group
                .par_chunks(BATCH)
                .map(|chunk| read_batch(db, cache, live, &total, chunk))
                .collect::<Vec<_>>()
        });
        // Of several errors, the first in the order of the objects counts, whichever thread was faster.
        for ((path, leaf), blob) in batches.into_iter().collect::<Result<Vec<_>>>()?.into_iter().flatten() {
            out.records.insert(path.clone(), (leaf.mode, blob.digest));
            out.sizes.insert(path.clone(), blob.size);
            if blob.bare_cr != BareCr::Unknown {
                out.bare_cr.insert(path.clone(), blob.bare_cr);
            }
            if blob.size == u32::MAX {
                out.large.insert(path.clone());
            } else if leaf.mode == 0o120000 {
                if live.and_then(|w| w.files.get(path)).is_some_and(|file| file.mode & 0o170000 == 0o100000) {
                    out.plain_links.insert(path.clone());
                }
                out.links.insert(path.clone(), blob.bytes);
            } else if keep(path) && matches!(leaf.mode, 0o100644 | 0o100755) {
                out.data.insert(path.clone(), blob.bytes);
                if let Some(k) = blob.key {
                    out.keys.insert(path.clone(), k);
                    if let Some((facts, offsets)) = blob.hit {
                        out.cached.insert(path.clone());
                        if let Some(raw) = blob.raw_bytes {
                            out.diff_bytes.insert(path.clone(), raw);
                        }
                        out.hits.entry(k).or_insert(facts);
                        out.offsets.insert(path.clone(), offsets);
                    } else if let Some(w) = live
                        && let Some(offsets) = w.base.offsets.get(path)
                        && w.base.keys.get(path) == Some(&k)
                    {
                        if w.base.cached.contains(path) {
                            out.cached.insert(path.clone());
                        }
                        out.offsets.insert(path.clone(), offsets.clone());
                    }
                }
            }
        }
    }
    out.data.get(FILES[0]).map_or(Ok(()), |raw| law::refuse_newer(raw))?;
    Ok(out)
}
/// Runs before any message about refs or merges: only an update helps.
fn refuse_newer_tree(db: &pack::Database, tree: &git::Tree) -> Result<()> {
    match tree.get(FILES[0]) {
        Some(leaf) if matches!(leaf.mode, 0o100644 | 0o100755) => {
            law::refuse_newer(&db.batch().get(parse(&leaf.oid)?, Kind::Blob)?)
        }
        _ => Ok(()),
    }
}
pub(super) struct Inputs {
    pub base: Snapshot,
    pub candidate: Snapshot,
    pub rules: BTreeMap<String, Transform>,
    pub target: String,
    pub head: String,
    /// The target of a live check, if it has commits that HEAD does not have. `target` is the merge base then.
    pub moved: Option<Id>,
    pub states: Option<States>,
    pub stored: Option<Stored>,
    /// The files of a live check, as Git would store them.
    pub work: Option<git::Tree>,
    /// Lines for the user about the state of the checkout. They change no verdict.
    pub warnings: Vec<String>,
    /// The policy on both sides is the accepted one of this clone.
    pub local: bool,
    /// What the workflow says about the request that CI judges.
    pub request: Option<law::request::Request>,
    /// Whether the answer needs the facts of the change too.
    pub with_facts: bool,
    /// Whether this repository is a shallow clone.
    pub shallow: bool,
}
impl Inputs {
    pub fn changed(&self) -> BTreeSet<String> {
        let (old, new) = (&self.base.records, &self.candidate.records);
        let paths = old.keys().chain(new.keys());
        paths.filter(|p| old.get(*p) != new.get(*p) && !self.candidate.stored_as_base.contains(*p)).cloned().collect()
    }

    pub fn take_hits(&mut self) -> BTreeMap<Key, FileFacts> {
        self.candidate.hits.append(&mut self.base.hits);
        std::mem::take(&mut self.candidate.hits)
    }
}

fn missing_target(admin: &Admin, spec: &str) -> FenceError {
    if let Some((remote, local)) = admin.local_namesakes(spec) {
        return target_error(&format!(
            "missing target: the remote `{remote}` has no branch `{}` here; fetch it, or write exactly `{}` for the local one",
            &spec[remote.len() + 1..], local.join("` or `"),
        ));
    }
    if git::entry(&admin.common, "shallow").is_ok_and(|e| e.is_some()) {
        return target_error(&format!(
            "missing target: this clone is shallow and has no `{spec}`: run `git fetch --unshallow`, or set `fetch-depth: 0` for actions/checkout"
        ));
    }
    target_error(&format!("missing target: no branch, tag or commit is called `{spec}`; fetch it, or name another with `--target` or `target` in {}", FILES[0]))
}

fn missing_default() -> FenceError {
    target_error("cannot determine protected target ref: pass `--target <ref>`, \
        set `target` in `.goodfence/config.toml`, or configure `refs/remotes/origin/HEAD` \
        (refusing unsafe HEAD~1/@{upstream} fallback)")
}

/// The scan reads the files on disk. Whether a file changed, and in which lines, depends on what Git would store.
fn stored_view(candidate: &mut Snapshot, base: &Snapshot, v: &View, batch: &mut pack::Batch<'_>) -> Result<()> {
    for (path, rules) in &v.rules {
        let Some(leaf) = v.work.get(path) else { continue };
        let scanned = classify(path).is_some();
        // What Git does not have yet nobody has approved, and then the bytes on the disk are enough.
        if v.base.get(path) != Some(leaf) && let Ok(raw) = parse(&leaf.oid).and_then(|id| batch.get(id, Kind::Blob)) {
            candidate.in_git.insert(path.clone(), Some((leaf.mode, *blake3::hash(&raw).as_bytes())));
        }
        if v.base.get(path) == Some(leaf) {
            candidate.stored_as_base.insert(path.clone());
            if !scanned && let Some(bytes) = base.data.get(path) {
                candidate.data.insert(path.clone(), bytes.clone());
            }
        } else if let Some(raw) = candidate.raw_bytes(path) {
            let stored = rules.clean(raw, || match v.index.get(path) {
                Some(e) => batch.get(parse(&e.oid)?, Kind::Blob),
                None => Ok(Vec::new()),
            })?;
            let view = if scanned { &mut candidate.diff_bytes } else { &mut candidate.data };
            view.insert(path.clone(), stored);
        }
    }
    Ok(())
}

/// The baselines of the compared states, if the target has changed its policy since they parted.
pub(super) struct States {
    pub base: Vec<u8>,
    pub candidate: Vec<u8>,
    /// What the target changed since then, so its tip can already satisfy its new rules there.
    pub moved: BTreeSet<String>,
}

impl Snapshot {
    fn put(&mut self, path: &str, file: Option<&(u32, Vec<u8>)>) {
        self.cached.remove(path);
        self.diff_bytes.remove(path);
        self.stored_as_base.remove(path);
        self.in_git.remove(path);
        let Some((mode, bytes)) = file else {
            self.data.remove(path);
            self.records.remove(path);
            return;
        };
        self.records.insert(path.into(), (*mode, *blake3::hash(bytes).as_bytes()));
        self.sizes.insert(path.into(), bytes.len() as u32);
        self.bare_cr.insert(path.into(), BareCr::of(bytes));
        self.data.insert(path.into(), bytes.clone());
    }

    /// A rule would read such a file and cannot, so a first policy could not describe it. A lockfile is read only where a
    /// policy asks.
    pub fn refuse_large(&self, judged: impl Fn(&str) -> bool) -> Result<()> {
        let Some(path) = self.large.iter().find(|path| keep(path) && !cargo_lock(path) && judged(path)) else { return Ok(()) };
        let foreign = if path.contains('/') {
            ". If it is not yours to change, write .goodfence/config.toml by hand instead, with `schema = 2`, the `target` and \
             the name of its folder in `exclude_dirs`, and commit that"
        } else {
            ""
        };
        Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-read-oversize", format!(
            "`{path}` is larger than 64 MiB, and goodfence cannot read it; split it into smaller files or remove it from Git, \
             then commit{foreign}"
        )))
    }

    pub fn large_lockfiles(&self) -> BTreeMap<String, Key> {
        let large = self.large.iter().filter(|path| cargo_lock(path));
        large.filter_map(|path| Some((path.clone(), self.records.get(path)?.1))).collect()
    }

    /// Equal for the same files with the same content, however often they were written.
    pub fn fingerprint(&self) -> String {
        let mut hash = blake3::Hasher::new();
        for (path, (mode, digest)) in &self.records {
            hash.update(path.as_bytes()).update(b"\0").update(&mode.to_be_bytes()).update(digest);
        }
        hash.finalize().to_hex()[..16].to_owned()
    }

    /// The submodules that have files here.
    pub fn checkouts(&self, root: &Path) -> Vec<String> {
        let links = self.records.iter().filter(|(_, (mode, _))| *mode == 0o160000).map(|(path, _)| path);
        links.filter(|path| root.join(path).join(".git").exists()).cloned().collect()
    }

    /// The mode and the digest of a path, the same for a checkout and for its commit.
    pub fn record_in_git(&self, path: &str) -> Option<law::approval::Record> {
        self.in_git.get(path).copied().unwrap_or_else(|| self.records.get(path).copied())
    }

    /// Before another record takes the place of this one for the judgement alone.
    pub fn keep_record_in_git(&mut self, path: &str) {
        self.in_git.insert(path.into(), self.record_in_git(path));
    }

    fn file(&self, path: &str) -> Option<(u32, Vec<u8>)> {
        Some((self.records.get(path)?.0, self.data.get(path)?.clone()))
    }
}

/// The tip of the target gives the rules, the merge base the state to compare with. If the target has changed its
/// policy, both snapshots get its rules, as a merge would give them. What this branch changed in the policy stays.
fn adopt_rules(
    db: &pack::Database,
    target: Id,
    v: &View,
    (base, candidate): (&mut Snapshot, &mut Snapshot),
    spec: &str,
) -> Result<Option<States>> {
    let refuse = |what: String| Err(crate::graph::invalid(format!("{what}: merge the target into your branch")));
    let tip = git::status::tree(db, target)?;
    let policy = |tree: &git::Tree| -> git::Tree {
        tree.iter().filter(|(p, _)| p.starts_with(".goodfence/")).map(|(p, l)| (p.clone(), l.clone())).collect()
    };
    let (old, new) = (policy(&v.base), policy(&tip));
    if old == new {
        return Ok(None);
    }
    verify_paths(&tip, false)?;
    let mut files = BTreeMap::new();
    for (path, leaf) in &new {
        check(matches!(leaf.mode, 0o100644 | 0o100755))?;
        files.insert(path.clone(), (leaf.mode, db.batch().get(parse(&leaf.oid)?, Kind::Blob)?));
    }
    let data: Sources = files.iter().filter(|(p, _)| keep(p)).map(|(p, f)| (p.clone(), f.1.clone())).collect();
    let law = law::takes(&data) || law::takes(&candidate.data);
    if !law && !data.contains_key(FILES[1]) {
        return refuse(format!("the target `{spec}` has moved on and removed its goodfence policy"));
    }
    if let Err(e) = Policy::load(&data)
        && !law
    {
        return refuse(format!("the target `{spec}` has moved on and its goodfence policy cannot be used ({})", e.message));
    }
    let baseline = |s: &Snapshot| s.data.get(FILES[1]).or(data.get(FILES[1])).cloned().unwrap_or_default();
    let moved = tip.iter().filter(|(path, leaf)| v.base.get(*path) != Some(*leaf)).map(|(path, _)| path.clone()).collect();
    let states = States { base: baseline(base), candidate: baseline(candidate), moved };
    let own = policy(&v.work);
    for path in old.keys().chain(new.keys()).chain(own.keys()).collect::<BTreeSet<_>>() {
        let (b, t, h) = (old.get(path), new.get(path), own.get(path));
        let theirs = files.get(path);
        if h == b || h == t {
            candidate.put(path, theirs);
        } else if t != b && keep(path) && path != FILES[1] {
            let merged = match (base.file(path), theirs, candidate.file(path)) {
                (Some(b), Some(t), Some(h)) => git::merge::merge3(&b.1, &t.1, &h.1).map(|bytes| (h.0, bytes)),
                _ => None,
            };
            let Some(merged) = merged else {
                return refuse(format!("the target `{spec}` and your branch both changed `{path}`"));
            };
            candidate.put(path, Some(&merged));
        }
        base.put(path, theirs);
    }
    // The law stores nothing that could differ between the two states.
    Ok((!law).then_some(states))
}

fn live_inputs(
    a: &Admin,
    db: &pack::Database,
    spec: Option<&str>,
    pool: &rayon::ThreadPool,
    cache: &Cache,
    enabled: bool,
) -> Result<(View, Snapshot, Snapshot, Option<States>)> {
    let mut witness = match &cache.dir {
        Some(dir) => Witness::load(dir, b"check-v1", true, false),
        None => Witness::load(&a.root, b"", false, true),
    };
    let options = Live {
        keep,
        by_size: cargo_lock,
        missing_target: &|| spec.map_or_else(missing_default, |spec| missing_target(a, spec)),
        bytes: Sources::new(),
        pack_first: enabled,
    };
    let (mut first, (base, candidate, states)) = scan_with(
        a,
        db,
        spec.unwrap_or(git::admin::ORIGIN_HEAD),
        &mut witness,
        a.root.dir_identity()?,
        Some(options),
        |v, files, options| {
            refuse_newer_tree(db, &v.base)?;
            verify_paths(&v.index, true)?;
            let mut base = snapshot(db, &v.base, None, pool, cache, false)?;
            let retained = options.ok_or_else(invalid)?.bytes;
            let work = Working {
                admin: a,
                view: v,
                files,
                retained: &retained,
                base: &base,
            };
            let mut candidate = snapshot(db, &v.work, Some(&work), pool, cache, true)?;
            let mut batch = db.batch();
            stored_view(&mut candidate, &base, v, &mut batch)?;
            for (path, &cand_record) in &candidate.records {
                if classify(path).is_none()
                    || !base
                        .records
                        .get(path)
                        .is_some_and(|&base_record| base_record != cand_record)
                {
                    continue;
                }
                let cand_cached_has_skip = candidate.cached.contains(path)
                    && candidate
                        .keys
                        .get(path)
                        .and_then(|k| candidate.hits.get(k).or_else(|| base.hits.get(k)))
                        .is_some_and(|f| f.directives.iter().any(|d| d.kind == "skip"));
                if !candidate.cached.contains(path) || cand_cached_has_skip {
                    if candidate.cached.contains(path)
                        && !candidate.diff_bytes.contains_key(path)
                        && let Some(leaf) = v.work.get(path)
                    {
                        candidate
                            .diff_bytes
                            .insert(path.clone(), batch.get(parse(&leaf.oid)?, Kind::Blob)?);
                    }
                    if base.cached.contains(path)
                        && let Some(leaf) = v.base.get(path)
                    {
                        base.diff_bytes
                            .insert(path.clone(), batch.get(parse(&leaf.oid)?, Kind::Blob)?);
                    }
                }
            }
            let states = match v.moved {
                Some(target) => adopt_rules(db, target, v, (&mut base, &mut candidate), spec.unwrap_or(git::admin::ORIGIN_HEAD))?,
                None => None,
            };
            Ok((base, candidate, states))
        },
    )?;
    if let Some(dir) = &cache.dir
        && witness.opens > 0
    {
        let _ = witness.save(dir, "");
    }
    first.unreadable.extend(unreadable(&base, &candidate, true));
    first.unreadable.sort_by(|a, b| a.path.cmp(&b.path));
    first.unreadable.dedup_by(|a, b| a.path == b.path);
    if states.is_some() {
        let spec = spec.unwrap_or(git::admin::ORIGIN_HEAD);
        first.warnings.push(format!("the target `{spec}` changed its goodfence policy after your branch began: the new rules apply"));
    }
    Ok((first, base, candidate, states))
}

fn acquire(
    root: &Path,
    spec: Option<&str>,
    budget: Arc<pack::DecodeBudget>,
    ci: bool,
    pool: &rayon::ThreadPool,
    cache: &mut Cache,
    enabled: bool,
) -> Result<Read<Inputs>> {
    let a = if ci { Admin::objects(root)? } else { Admin::open(root)? };
    let is_shallow = git::entry(&a.common, "shallow")?.is_some();
    let db = pack::Database::open(&a.common, a.cfg.hash, !ci, budget)?;
    if !ci {
        if let Ok(Some(raw)) = git::optional(&a.root, FILES[0], MAX as u64) {
            law::refuse_newer(&raw)?;
        }
        let (target, bound_head, told) = match spec {
            Some(target) => (Some(target.to_owned()), None, None),
            None => {
                let (target, head) = configured_target(&a, &db)?;
                (target, Some(head), target::told(&a, &db, head, None)?)
            }
        };
        if enabled {
            *cache = Cache::open(&a);
        }
        let (view, base, candidate, states) = live_inputs(&a, &db, target.as_deref(), pool, cache, enabled).map_err(|mut err| {
            // Merging that branch may be wrong, too.
            err.message.extend(told.iter().map(|line| format!(". {line}")));
            err
        })?;
        let unreadable = view.unreadable.clone();
        let mut input = Inputs { states, shallow: is_shallow, ..assemble(view, db, base, candidate) };
        input.warnings.extend(told);
        if let Some(head) = bound_head
            && parse(&input.head)? != head
        {
            return Err(churn());
        }
        return Ok(Read::new(input, unreadable));
    }
    let spec = spec.ok_or_else(invalid)?;
    let target = a.try_resolve(spec)?.ok_or_else(|| missing_target(&a, spec))?;
    let head = a.resolve("HEAD")?;
    let id = db.peel(target.oid)?;
    let bases = git::admin::merge_bases(&db, id, head.oid)?;
    if bases.is_empty() {
        return Err(crate::graph::invalid("the target and HEAD have no common commit; fetch the full history, or name another target"));
    }
    let original = git::status::tree(&db, head.oid)?;
    let authority = git::status::tree(&db, id)?;
    if [&original, &authority].iter().any(|files| files.contains_key(".goodfence")) {
        return Err(crate::graph::invalid(NO_FOLDER));
    }
    refuse_newer_tree(&db, &authority)?;
    git::status::audit(&a, &db, &authority)?;
    git::status::audit_change(&a, &db, [&authority, &original], crate::gate_configs::is_gate_config_path)?;
    let base = snapshot(&db, &authority, None, pool, cache, false)?;
    let (candidate, proposed) = if bases == [id] {
        (snapshot(&db, &original, None, pool, cache, true)?, original)
    } else {
        // HEAD by itself has to be readable too: what the merge leaves out is refused here.
        snapshot(&db, &original, None, pool, cache, false)?;
        let merged = git::prospective::clean_merge(&a, &db, &bases, [id, head.oid], &[])?;
        git::status::audit_change(&a, &db, [&authority, &merged], crate::gate_configs::is_gate_config_path)?;
        (snapshot(&db, &merged, None, pool, cache, true)?, merged)
    };
    db.recheck(&a.common)?;
    let fresh = Admin::objects(root)?;
    if target != fresh.resolve(spec)?
        || head != fresh.resolve("HEAD")?
        || a.info_attrs != fresh.info_attrs
        || a.config_digest != fresh.config_digest
        || a.forbidden != fresh.forbidden
    {
        return Err(churn());
    }
    if base.data.contains_key(FILES[1]) && !candidate.data.contains_key(FILES[1]) && ![&base.data, &candidate.data].into_iter().any(law::takes) {
        let target = Policy::load(&base.data)?;
        check(target.config.mode == "team")?;
        return Err(crate::types::FenceError::new(
            crate::types::ErrorKind::UnsafeConfig, POLICY_DELETED, FILES[1],
        ));
    }
    let unreadable = unreadable(&base, &candidate, false);
    Ok(Read::new(Inputs {
        base, candidate, rules: BTreeMap::new(),
        target: id.to_string(), head: head.oid.to_string(), moved: None, warnings: Vec::new(),
        states: None,
        stored: Some(Stored { db, base: authority, candidate: proposed }),
        work: None,
        local: false,
        request: None,
        with_facts: false,
        shallow: is_shallow,
    }, unreadable))
}
fn assemble(first: View, db: pack::Database, base: Snapshot, mut candidate: Snapshot) -> Inputs {
    candidate.layer_issues = first.layer_issues;
    Inputs {
        base,
        candidate,
        rules: first.rules,
        target: first.base_id,
        head: first.head_id,
        moved: first.moved,
        warnings: first.warnings,
        states: None,
        stored: Some(Stored { db, base: first.base, candidate: git::Tree::new() }),
        work: Some(first.work),
        local: false,
        request: None,
        with_facts: false,
        shallow: false,
    }
}
/// The default target comes from the committed configuration, never an
/// uncommitted edit. Bind it to the same HEAD as the eventual live scan.
fn configured_target(admin: &Admin, db: &pack::Database) -> Result<(Option<String>, Id)> {
    let head = admin.resolve("HEAD")?.oid;
    let (has_policy, settings) = target::policy_of(db, head)?;
    if git::status::keep_tree(db, head, |files| files.contains_key(".goodfence"))? {
        return Err(crate::graph::invalid(NO_FOLDER));
    }
    let mut data = Sources::new();
    if let Some(leaf) = settings {
        check(matches!(leaf.mode, 0o100644 | 0o100755))?;
        data.insert(FILES[0].into(), db.batch().get(parse(&leaf.oid)?, Kind::Blob)?);
    }
    db.recheck(&admin.common)?;
    let cfg = law::settings(&data)?;
    let target = target::choose(admin, db, &cfg, head)?;
    // A branch from before the policy has none, but that of the server may judge it.
    if target.is_none() && data.is_empty() && (has_policy || admin.try_resolve(git::admin::ORIGIN_HEAD)?.is_none()) {
        let written = git::optional(&admin.root, FILES[0], 1 << 20).ok().flatten().map(|raw| Sources::from([(FILES[0].into(), raw)]));
        // A mistake in it comes first: nobody should commit what the next check refuses, and it may be for this clone alone.
        let own = written.as_ref().map(law::settings).transpose()?;
        if own.map_or(has_policy, |own| own.mode == "local" || own.target.is_none()) {
            return Err(missing_default());
        }
        let written = written.is_some();
        if let Some(lost) = history::ended(db, head, None, None)?.first().filter(|_| !written) {
            return Err(target_error(&lost.way_back()));
        }
        let shallow = git::entry(&admin.common, "shallow")?.is_some();
        return Err(target_error(if written {
            "the policy is in no commit yet: git add .goodfence, commit it, then run `goodfence check` again"
        } else if shallow {
            "this repository is a shallow clone and has no policy yet: run `git fetch --unshallow`, then `goodfence init`"
        } else {
            "this repository has no policy yet: run `goodfence init`"
        }));
    }
    Ok((target, head))
}

/// The line for a check whose target is the commit it runs on.
pub(super) fn not_compared(input: &Inputs) -> Option<String> {
    let [nothing, only_changes] = crate::authority::NOT_COMPARED;
    (input.target == input.head)
        .then(|| if input.base.records == input.candidate.records { nothing } else { only_changes }.to_owned())
}
#[cfg(test)]
pub(super) fn inputs(root: &Path, spec: &str, ci: bool) -> Result<Inputs> {
    let read = load(root, Some(spec), ci, &super::workers(None)?, &mut Cache::default(), false)?;
    Ok(read.named_elsewhere())
}

pub(super) fn load(
    root: &Path,
    spec: Option<&str>,
    ci: bool,
    pool: &rayon::ThreadPool,
    cache: &mut Cache,
    enabled: bool,
) -> Result<Read<Inputs>> {
    let budget = Arc::<pack::DecodeBudget>::default();
    crate::prepush::once_settled(|| acquire(root, spec, budget.clone(), ci, pool, cache, enabled))
}
/// In HEAD, or only on disk: a file whose name is another spelling of the policy folder or of a policy file, and the part
/// that is spelled wrong.
pub(super) fn policy_alias(root: &Path) -> Result<Option<(String, String)>> {
    let a = Admin::objects(root)?;
    let db = pack::Database::load(&a.common, a.cfg.hash)?;
    if let Some(head) = a.try_resolve("HEAD")?
        && let Some(found) = PolicySearch::new(&db).alias(db.peel(head.oid)?)?
    {
        return Ok(Some(found));
    }
    let names = a.root.read_dir_entries()?.into_iter().map(|e| String::from_utf8_lossy(&e.raw_name).into_owned());
    let mut other = names.filter(|name| name != ".goodfence" && custody::paths::fold_key(name) == ".goodfence");
    Ok(other.next().map(|name| (name.clone(), name)))
}
/// The policies that the commits between two others had and lost.
pub(super) fn lost_policies(root: &Path, target: &str, head: &str) -> Result<Vec<Ended>> {
    let a = Admin::objects(root)?;
    let db = pack::Database::load(&a.common, a.cfg.hash)?;
    history::ended(&db, parse(head)?, Some(parse(target)?), None)
}
/// Two commits, as if the second were checked out and the first were its target.
pub(super) fn between(root: &Path, target: Id, head: Id, pool: &rayon::ThreadPool) -> Result<Read<Inputs>> {
    let a = Admin::objects(root)?;
    let db = pack::Database::load(&a.common, a.cfg.hash)?;
    let (old, new) = (git::status::tree(&db, target)?, git::status::tree(&db, head)?);
    git::status::audit(&a, &db, &old)?;
    git::status::audit_change(&a, &db, [&old, &new], crate::gate_configs::is_gate_config_path)?;
    both(&db, (&old, &new), pool, &Cache::default())?.map(|(base, candidate)| Ok(Inputs {
        base,
        candidate,
        rules: BTreeMap::new(),
        target: target.to_string(),
        head: head.to_string(),
        moved: None,
        states: None,
        stored: None,
        work: None,
        warnings: Vec::new(),
        local: false,
        request: None,
        with_facts: false,
        shallow: false,
    }))
}
/// Two trees of commits: the state before and the one that is judged.
pub(super) fn both(
    db: &pack::Database,
    (old, new): (&git::Tree, &git::Tree),
    pool: &rayon::ThreadPool,
    cache: &Cache,
) -> Result<Read<(Snapshot, Snapshot)>> {
    let base = snapshot(db, old, None, pool, cache, false)?;
    let candidate = snapshot(db, new, None, pool, cache, true)?;
    Ok(compared(base, candidate))
}
pub(super) fn compared(base: Snapshot, candidate: Snapshot) -> Read<(Snapshot, Snapshot)> {
    let gaps = unreadable(&base, &candidate, false);
    Read::new((base, candidate), gaps)
}
/// The commit that is checked out, and the paths where the index or the work tree differs from it.
/// Files that Git does not know are named only if a scan would read them.
/// Nothing of it is asked where `includes` says no: that part is measured from the commit alone, or not at all.
pub(super) fn committed(root: &Path, includes: &dyn Fn(&str) -> bool, pool: &rayon::ThreadPool) -> Result<(Read<Snapshot>, Vec<String>)> {
    // Git packs its objects in the background after a commit, so read a second time as `load` does.
    match read_committed(root, includes, pool) {
        Err(e) if e.kind == ErrorKind::ConcurrentChurn => read_committed(root, includes, pool),
        result => result,
    }
}
/// The work tree read as Git reads it: no link is followed, no merge attribute is used, and a file too large to read
/// is compared by its entry in the index. What the commit holds is measured from its objects, never from the disk.
fn head_view(a: &Admin, db: &pack::Database) -> Result<View> {
    let live = Live { keep: |_| false, by_size: |_| false, missing_target: &invalid, bytes: Sources::new(), pack_first: true };
    let mut witness = Witness::load(&a.root, b"", false, true);
    scan_with(a, db, "HEAD", &mut witness, a.root.dir_identity()?, Some(live), |_, _, _| Ok(())).map(|(v, _)| v)
}
fn read_committed(root: &Path, includes: &dyn Fn(&str) -> bool, pool: &rayon::ThreadPool) -> Result<(Read<Snapshot>, Vec<String>)> {
    let a = Admin::open(root)?;
    let db = pack::Database::load(&a.common, a.cfg.hash)?;
    let v = head_view(&a, &db)?;
    // The entry of the index stands in for what cannot be read, so it would pass for unchanged.
    if let Some(found) = v.unreadable.iter().filter(|found| includes(&found.path)).find(|found| found.new || v.index.contains_key(&found.path) && [git::status::DENIED, crate::custody::paths::HELD].contains(&found.reason.as_str())) {
        return Err(git::undecided(format!("`{}` cannot be compared with the last commit: {}", found.path, found.reason)));
    }
    let paths: BTreeSet<&String> = v.base.keys().chain(v.index.keys()).chain(v.work.keys()).collect();
    let changed = paths
        .into_iter()
        .filter(|p| includes(p))
        .filter(|&p| {
            let (base, index, work) = (v.base.get(p), v.index.get(p), v.work.get(p));
            if base.is_none() && index.is_none() { keep(p) } else { base != index || index != work }
        })
        .cloned()
        .collect();
    let snapshot = snapshot(&db, &v.base, None, pool, &Cache::default(), true)?;
    db.recheck(&a.common)?;
    let mut gaps = unreadable(&Snapshot::default(), &snapshot, false);
    // A link holds no code that a number could miss. The first policy names it, and so does every check.
    gaps.retain(|gap| !snapshot.links.contains_key(&gap.path));
    Ok((Read::new(snapshot, gaps), changed))
}
/// One state of the files, without another to compare it with.
pub(super) struct Found {
    pub snapshot: Snapshot,
    /// The commit that holds the files, if they are not those of the work tree.
    pub stored: Option<(pack::Database, git::Tree)>,
    pub warnings: Vec<String>,
}
impl WithPolicy for Found {
    fn policy(&self) -> &Sources {
        &self.snapshot.data
    }
}
impl WithPolicy for Inputs {
    fn policy(&self) -> &Sources {
        &self.candidate.data
    }
    fn target(&self) -> Option<&Sources> {
        Some(&self.base.data)
    }
}
impl WithPolicy for Snapshot {
    fn policy(&self) -> &Sources {
        &self.data
    }
}
impl WithPolicy for (Snapshot, Snapshot) {
    fn policy(&self) -> &Sources {
        &self.1.data
    }
    fn target(&self) -> Option<&Sources> {
        Some(&self.0.data)
    }
}
pub(super) fn found(
    root: &Path,
    tree: Option<&str>,
    pool: &rayon::ThreadPool,
    cache: &mut Cache,
    enabled: bool,
) -> Result<Read<Found>> {
    let dir = git::admin::anchor(&std::path::absolute(root).map_err(|_| invalid())?)?;
    if git::entry(&dir, ".git")?.is_none() {
        check(tree.is_none())?;
        let list = || custody::walk_worktree(&dir, |p| p != ".git");
        let paths = list()?;
        let mut data = Sources::new();
        for (path, id) in &paths {
            if monitored(path) {
                data.insert(path.clone(), git::read(&dir, path, Some(id), MAX as u64)?.0);
            }
        }
        if paths != list()? {
            return Err(churn());
        }
        let mut snapshot = Snapshot::default();
        for (path, bytes) in data {
            snapshot
                .records
                .insert(path.clone(), (0o100644, *blake3::hash(&bytes).as_bytes()));
            if let Some((d, r)) = classify(&path) {
                snapshot.keys.insert(
                    path.clone(),
                    cache::key(crate::graph::sha256(&bytes).as_bytes(), None, d, r, &path),
                );
            }
            snapshot.data.insert(path, bytes);
        }
        // This walk ends at the first thing that it cannot read.
        return Ok(Read::new(Found { snapshot, stored: None, warnings: vec![] }, vec![]));
    }
    if let Some(spec) = tree {
        let a = Admin::open(root)?;
        let db = pack::Database::load(&a.common, a.cfg.hash)?;
        // The index and the files of the checkout say nothing about a stored tree.
        let tree = git::status::tree(&db, db.peel(a.resolve(spec)?.oid)?)?;
        git::status::audit(&a, &db, &tree)?;
        let data = snapshot(&db, &tree, None, pool, cache, true)?;
        db.recheck(&a.common)?;
        let gaps = unreadable(&Snapshot::default(), &data, false);
        Ok(Read::new(Found { snapshot: data, stored: Some((db, tree)), warnings: vec![] }, gaps))
    } else {
        load(root, Some("HEAD"), false, pool, cache, enabled)?.map(|mut inputs| {
            inputs.candidate.hits = inputs.take_hits();
            Ok(Found { snapshot: inputs.candidate, stored: None, warnings: inputs.warnings })
        })
    }
}
