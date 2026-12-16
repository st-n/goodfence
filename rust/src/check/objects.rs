//! The P1 status view pins the index, controls, references, modes and raw digests.
use crate::{
    authority::{Config, FILES},
    cache::{self, Cache, Key},
    custody,
    facts_types::FileFacts,
    git::pack,
    git::{
        self,
        admin::Admin,
        churn, invalid,
        status::{Live, View, scan_with},
    },
    lease::witness::Witness,
    resolvers::Offsets,
    resolvers::{Sources, classify},
    types::FenceResult as Result,
    types::FileIdentity,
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
fn check(valid: bool) -> Result<()> {
    valid.then_some(()).ok_or_else(invalid)
}
fn parse(s: &str) -> Result<Id> {
    Id::from_hex(s.as_bytes()).map_err(|_| invalid())
}

type Records = BTreeMap<String, (u32, [u8; 32])>;
pub(super) fn cargo_lock(path: &str) -> bool {
    path.rsplit('/').next() == Some("Cargo.lock")
}
fn monitored(path: &str) -> bool {
    classify(path).is_some()
        || FILES.contains(&path)
        || path.ends_with(".uproject")
        || path.ends_with(".uplugin")
}
fn verify_paths(tree: &git::Tree) -> Result<()> {
    custody::validate_tree_paths(&tree.keys().cloned().collect::<Vec<_>>())?;
    for (path, e) in tree {
        let key = custody::paths::fold_key(path);
        if FILES.contains(&key.as_str()) || key == ".goodfence" {
            check(path == &key && key != ".goodfence" && matches!(e.mode, 0o100644 | 0o100755))?;
        }
        if monitored(path) {
            check(matches!(e.mode, 0o100644 | 0o100755))?;
        }
    }
    Ok(())
}
fn keep(path: &str) -> bool {
    monitored(path) || cargo_lock(path)
}

#[derive(Default)]
pub(super) struct Snapshot {
    // A hit carries only lexical resolver inputs here. Never extract from
    // those bytes: the corresponding stream lives in hits until reduction.
    pub data: Sources,
    pub diff_bytes: Sources,
    pub cached: BTreeSet<String>,
    pub records: Records,
    pub keys: BTreeMap<String, Key>,
    pub hits: BTreeMap<Key, FileFacts>,
    pub offsets: Offsets,
    sizes: BTreeMap<String, u32>,
}
impl Snapshot {
    pub fn raw_bytes(&self, path: &str) -> Option<&[u8]> {
        self.diff_bytes
            .get(path)
            .or_else(|| (!self.cached.contains(path)).then(|| self.data.get(path)).flatten())
            .map(Vec::as_slice)
    }
}
struct Working<'a> {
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
    size: u32,
    key: Option<Key>,
    hit: Option<(FileFacts, Vec<u32>)>,
}

impl Blob {
    fn raw(bytes: Vec<u8>, key: Option<Key>) -> Self {
        Self {
            digest: *blake3::hash(&bytes).as_bytes(),
            size: bytes.len() as u32,
            bytes,
            raw_bytes: None,
            key,
            hit: None,
        }
    }
    fn cached(k: Key, entry: cache::Entry, raw_bytes: Option<Vec<u8>>) -> Self {
        Self {
            bytes: entry.declarations,
            raw_bytes,
            digest: entry.digest,
            size: entry.size,
            key: Some(k),
            hit: Some((entry.facts, entry.offsets)),
        }
    }
}

fn from_disk(cache: &Cache, path: &str, bytes: Vec<u8>) -> Blob {
    let mut blob = Blob::raw(bytes, None);
    if let Some((d, r)) = classify(path) {
        let sha = crate::graph::sha256(&blob.bytes);
        let k = cache::key(sha.as_bytes(), None, d, r);
        if let Some(entry) = cache.get(&k, d, r)
            && entry.digest == blob.digest
            && entry.size == blob.size
            && entry.facts.content_sha256 == sha
        {
            let keep_raw = entry.facts.directives.iter().any(|d| d.kind == "skip");
            return Blob::cached(k, entry, keep_raw.then_some(blob.bytes));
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
    fn git_blob(&mut self, batch: &mut pack::Batch<'_>, cache: &Cache, path: &str, id: Id) -> Result<Blob> {
        let mut key = None;
        if let Some((d, r)) = classify(path) {
            let witness = cache.dir.as_ref().and_then(|_| batch.object_witness(id));
            let k = cache::key(id.as_slice(), witness.as_ref().map(|w| &w.0), d, r);
            if let Some((_, mtime, ctime)) = witness
                && cache.is_settled(mtime, ctime)
                && let Some(hit) = cache.get(&k, d, r)
            {
                return Ok(Blob::cached(k, hit, None));
            }
            key = Some(k);
        }
        if self.raw.is_none() {
            #[cfg(feature = "failpoints")]
            if key.is_some() {
                crate::failpoints::hit("fact_blob_read");
            }
            self.raw = Some(Blob::raw(batch.get(id, Kind::Blob)?, None));
        }
        if self.last {
            let mut raw = self.raw.take().ok_or_else(invalid)?;
            raw.key = key;
            return Ok(raw);
        }
        let raw = self.raw.as_ref().ok_or_else(invalid)?;
        let bytes = if keep(path) {
            batch.charge_copy(raw.bytes.len())?;
            raw.bytes.clone()
        } else {
            Vec::new()
        };
        Ok(Blob {
            bytes,
            raw_bytes: None,
            digest: raw.digest,
            size: raw.size,
            key,
            hit: None,
        })
    }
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
        return Ok(Blob::raw(id.as_slice().to_vec(), None));
    }
    let expected = live.and_then(|w| w.view.raw.get(path));
    if let Some(w) = live {
        if !keep(path)
            && let Some(&digest) = expected
        {
            return Ok(Blob {
                digest,
                ..Blob::raw(vec![], None)
            });
        }
        if let Some(bytes) = w.retained.get(path) {
            if w.view.base.get(path).is_some_and(|l| l.oid == leaf.oid)
                && w.base
                    .records
                    .get(path)
                    .is_some_and(|(_, digest)| Some(digest) == expected)
            {
                return w.base.copy_blob(batch, path);
            }
            return Ok(from_disk(cache, path, bytes.clone()));
        }
        if leaf.mode == 0o120000 {
            return Ok(Blob {
                digest: *expected.ok_or_else(invalid)?,
                ..Blob::raw(vec![], None)
            });
        }
    }
    let blob = if let Some(w) = live
        && w.view.base.get(path).is_some_and(|l| l.oid == leaf.oid)
    {
        w.base.copy_blob(batch, path)?
    } else {
        memo.git_blob(batch, cache, path, id)?
    };
    if let Some(w) = live {
        let observed = w.files.get(path).ok_or_else(invalid)?;
        // Git text cleaning only removes CR bytes. A differing length
        // (or a witnessed transform) requires the actual scanner view.
        if observed.size != u64::from(blob.size) || expected.is_some_and(|v| v != &blob.digest) {
            #[cfg(feature = "failpoints")]
            crate::failpoints::hit("fact_disk_read");
            let bytes = git::read(&w.admin.root, path, Some(observed), MAX as u64)?.0;
            if expected.is_some_and(|v| blake3::hash(&bytes).as_bytes() != v) {
                return Err(churn());
            }
            return Ok(from_disk(cache, path, bytes));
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
            size: self.sizes[path],
            key,
            // One decoded stream per key is enough for both snapshots.
            hit: None,
        })
    }
}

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
            if keep(path) && matches!(leaf.mode, 0o100644 | 0o100755) {
                let n = u64::from(blob.size);
                check(total.fetch_add(n, Ordering::Relaxed) + n <= 1 << 30)?;
            } else {
                blob.bytes = Vec::new();
            }
            rows.push(((path, leaf), blob));
        }
    }
    Ok(rows)
}

// Grouping before partitioning keeps each OID on one worker, even when its
// paths span many batches. Only the current OID needs a temporary buffer.
fn snapshot(
    db: &pack::Database,
    tree: &git::Tree,
    live: Option<&Working<'_>>,
    pool: &rayon::ThreadPool,
    cache: &Cache,
) -> Result<Snapshot> {
    verify_paths(tree)?;
    let mut out = Snapshot::default();
    let total = AtomicU64::new(0);
    let mut paths: Vec<_> = tree.iter().collect();
    paths.sort_unstable_by_key(|(path, leaf)| (&leaf.oid, *path));
    let groups: Vec<_> = paths.chunk_by(|a, b| a.1.oid == b.1.oid).collect();
    let width = pool.current_num_threads().min(16);
    for group in groups.chunks(width * 32) {
        let batches = pool.install(|| {
            group
                .par_chunks(group.len().div_ceil(width).max(8))
                .map(|chunk| read_batch(db, cache, live, &total, chunk))
                .collect::<Result<Vec<_>>>()
        })?;
        for ((path, leaf), blob) in batches.into_iter().flatten() {
            out.records.insert(path.clone(), (leaf.mode, blob.digest));
            out.sizes.insert(path.clone(), blob.size);
            if keep(path) && matches!(leaf.mode, 0o100644 | 0o100755) {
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
    Ok(out)
}
fn view(a: &Admin, db: &pack::Database, spec: &str) -> Result<View> {
    let mut witness = Witness::load(&a.root, b"", false, true);
    scan_with(
        a,
        db,
        spec,
        &mut witness,
        a.root.dir_identity()?,
        None,
        |_, _, _| Ok(()),
    )
    .map(|(v, _)| v)
}

pub(super) struct Inputs {
    pub base: Snapshot,
    pub candidate: Snapshot,
    pub head_records: Option<Records>,
    pub target: String,
    pub head: String,
    pub controls: [u8; 32],
}
impl Inputs {
    pub fn take_hits(&mut self) -> BTreeMap<Key, FileFacts> {
        self.candidate.hits.append(&mut self.base.hits);
        std::mem::take(&mut self.candidate.hits)
    }
}
// Reachability is independent of commit order and timestamps. Read each
// verified commit once, keeping the parent lists for both walks.
fn merge_base(db: &pack::Database, target: Id, head: Id, ci: bool) -> Result<Id> {
    let mut parents = BTreeMap::<Id, Vec<Id>>::new();
    let mut batch = db.batch();
    let mut walk = |tip| -> Result<BTreeSet<Id>> {
        let mut work = vec![tip];
        let mut seen = BTreeSet::new();
        while let Some(id) = work.pop() {
            if !seen.insert(id) {
                continue;
            }
            // A direct ancestor is already the unique best base. In
            // particular a fast-forward need not read all earlier history.
            if tip == head && id == target {
                break;
            }
            if let std::collections::btree_map::Entry::Vacant(entry) = parents.entry(id) {
                let bytes = batch.get(id, Kind::Commit)?;
                let commit = gix_object::CommitRef::from_bytes(&bytes, id.kind()).map_err(|_| invalid())?;
                entry.insert(commit.parents().collect());
                check(parents.len() <= 200_000)?;
            }
            work.extend(&parents[&id]);
        }
        Ok(seen)
    };
    let right = walk(head)?;
    if right.contains(&target) {
        return Ok(target);
    }
    if !ci {
        return Err(crate::graph::invalid(
            "target must be an ancestor of HEAD for live checks",
        ));
    }
    let left = walk(target)?;
    // Every parent of a common ancestor is itself common. Removing those
    // parents leaves precisely the best bases, including criss-cross ties.
    let mut bases: BTreeSet<_> = left.intersection(&right).copied().collect();
    for id in left.intersection(&right) {
        for parent in &parents[id] {
            bases.remove(parent);
        }
    }
    match bases.len() {
        1 => Ok(bases.pop_first().unwrap()),
        0 => Err(crate::graph::invalid("no common merge base")),
        _ => Err(crate::graph::invalid("ambiguous merge base")),
    }
}

fn merge_tree(base: &git::Tree, target: &git::Tree, head: &git::Tree) -> Result<git::Tree> {
    let mut merged = git::Tree::new();
    // An absent leaf represents deletion. Leaf equality includes the file
    // mode as well as the verified Git object ID.
    for path in target
        .keys()
        .chain(head.keys().filter(|p| !target.contains_key(*p)))
    {
        let (b, t, h) = (base.get(path), target.get(path), head.get(path));
        let chosen = if b == t {
            h
        } else if b == h || t == h {
            t
        } else {
            return Err(crate::graph::invalid(format!(
                "prospective merge conflict at {path}"
            )));
        };
        if let Some(leaf) = chosen {
            merged.insert(path.clone(), leaf.clone());
        }
    }
    // snapshot() validates the combined namespace, including file/directory
    // and folded-name collisions that neither input has in isolation.
    Ok(merged)
}
fn live_inputs(
    a: &Admin,
    db: &pack::Database,
    spec: &str,
    pool: &rayon::ThreadPool,
    cache: &Cache,
    enabled: bool,
) -> Result<Inputs> {
    let mut witness = match &cache.dir {
        Some(dir) => Witness::load(dir, b"check-v1", true, false),
        None => Witness::load(&a.root, b"", false, true),
    };
    let options = Live {
        keep,
        bytes: Sources::new(),
        pack_first: enabled,
    };
    let (first, (base, candidate)) = scan_with(
        a,
        db,
        spec,
        &mut witness,
        a.root.dir_identity()?,
        Some(options),
        |v, files, options| {
            merge_base(db, parse(&v.base_id)?, parse(&v.head_id)?, false)?;
            verify_paths(&v.index)?;
            let mut base = snapshot(db, &v.base, None, pool, cache)?;
            let retained = options.ok_or_else(invalid)?.bytes;
            let work = Working {
                admin: a,
                view: v,
                files,
                retained: &retained,
                base: &base,
            };
            let mut candidate = snapshot(db, &v.work, Some(&work), pool, cache)?;
            let mut batch = db.batch();
            for (path, &(_, cand_digest)) in &candidate.records {
                if classify(path).is_none()
                    || !base
                        .records
                        .get(path)
                        .is_some_and(|&(_, base_digest)| base_digest != cand_digest)
                {
                    continue;
                }
                let cand_cached_has_skip = candidate.cached.contains(path)
                    && candidate
                        .keys
                        .get(path)
                        .and_then(|k| candidate.hits.get(k))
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
            Ok((base, candidate))
        },
    )?;
    if git::entry(&Admin::open(&a.path)?.common, "shallow")?.is_some() {
        return Err(churn());
    }
    if let Some(dir) = &cache.dir
        && witness.opens > 0
    {
        let _ = witness.save(dir, "");
    }
    Ok(assemble(first, base, candidate, None))
}

fn acquire(
    root: &Path,
    spec: Option<&str>,
    budget: Arc<pack::DecodeBudget>,
    ci: bool,
    pool: &rayon::ThreadPool,
    cache: &mut Cache,
    enabled: bool,
) -> Result<Inputs> {
    let a = Admin::open(root)?;
    check(git::entry(&a.common, "shallow")?.is_none())?;
    let db = pack::Database::open(&a.common, a.cfg.hash, !ci, budget)?;
    if !ci {
        let (target, bound_head) = match spec {
            Some(target) => (target.to_owned(), None),
            None => {
                let (target, head) = configured_target(&a, &db)?;
                (target, Some(head))
            }
        };
        if enabled {
            *cache = Cache::open(&a);
        }
        let input = live_inputs(&a, &db, &target, pool, cache, enabled)?;
        if let Some(head) = bound_head
            && parse(&input.head)? != head
        {
            return Err(churn());
        }
        return Ok(input);
    }
    let spec = spec.ok_or_else(invalid)?;
    let first = view(&a, &db, spec)?;
    let id = parse(&first.base_id)?;
    let common = merge_base(&db, id, parse(&first.head_id)?, true)?;
    let mut head_records = None;
    let base = snapshot(&db, &first.base, None, pool, cache)?;
    let head = view(&a, &db, "HEAD")?;
    if head.base_id != first.head_id {
        return Err(churn());
    }
    let raw = snapshot(&db, &head.base, None, pool, cache)?;
    let candidate = if common == id {
        raw
    } else {
        head_records = Some(raw.records);
        let ancestor = view(&a, &db, &common.to_string())?;
        if ancestor.head_id != first.head_id || parse(&ancestor.base_id)? != common {
            return Err(churn());
        }
        let merged = merge_tree(&ancestor.base, &first.base, &head.base)?;
        snapshot(&db, &merged, None, pool, cache)?
    };
    db.recheck(&a.common)?;
    let fresh = Admin::open(root)?;
    let last = view(&fresh, &db, spec)?;
    if git::entry(&fresh.common, "shallow")?.is_some()
        || first.base_id != last.base_id
        || first.head_id != last.head_id
        || first.controls != last.controls
        || first.index_digest != last.index_digest
        || a.forbidden != fresh.forbidden
    {
        return Err(churn());
    }
    Ok(assemble(first, base, candidate, head_records))
}
fn assemble(first: View, base: Snapshot, candidate: Snapshot, head_records: Option<Records>) -> Inputs {
    let mut h = blake3::Hasher::new();
    git::frame(&mut h, &first.controls);
    git::frame(&mut h, &first.index_digest);
    Inputs {
        base,
        candidate,
        head_records,
        target: first.base_id,
        head: first.head_id,
        controls: *h.finalize().as_bytes(),
    }
}
/// The default target comes from the committed configuration, never an
/// uncommitted edit. Bind it to the same HEAD as the eventual live scan.
fn configured_target(admin: &Admin, db: &pack::Database) -> Result<(String, Id)> {
    let head = admin.resolve("HEAD")?.oid;
    let tree = git::status::tree(db, head)?;
    let mut data = Sources::new();
    if let Some(leaf) = tree.get(FILES[0]) {
        check(matches!(leaf.mode, 0o100644 | 0o100755))?;
        let bytes = db.batch().get(parse(&leaf.oid)?, Kind::Blob)?;
        data.insert(FILES[0].into(), bytes);
    }
    db.recheck(&admin.common)?;
    let cfg = Config::parse(&data)?;
    Ok((cfg.target.unwrap_or_else(|| git::admin::ORIGIN_HEAD.into()), head))
}
#[cfg(test)]
pub(super) fn inputs(root: &Path, spec: &str, ci: bool) -> Result<Inputs> {
    load(
        root,
        Some(spec),
        ci,
        &super::workers(None)?,
        &mut Cache::default(),
        false,
    )
}

pub(super) fn load(
    root: &Path,
    spec: Option<&str>,
    ci: bool,
    pool: &rayon::ThreadPool,
    cache: &mut Cache,
    enabled: bool,
) -> Result<Inputs> {
    let budget = Arc::<pack::DecodeBudget>::default();
    match acquire(root, spec, budget.clone(), ci, pool, cache, enabled) {
        Err(e) if e.kind == crate::types::ErrorKind::ConcurrentChurn => {
            acquire(root, spec, budget, ci, pool, cache, enabled)
        }
        result => result,
    }
}
pub(super) fn facts_sources(
    root: &Path,
    tree: Option<&str>,
    pool: &rayon::ThreadPool,
    cache: &mut Cache,
    enabled: bool,
) -> Result<Snapshot> {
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
                    cache::key(crate::graph::sha256(&bytes).as_bytes(), None, d, r),
                );
            }
            snapshot.data.insert(path, bytes);
        }
        return Ok(snapshot);
    }
    if let Some(spec) = tree {
        let a = Admin::open(root)?;
        let db = pack::Database::load(&a.common, a.cfg.hash)?;
        let v = view(&a, &db, spec)?;
        let data = snapshot(&db, &v.base, None, pool, cache)?;
        db.recheck(&a.common)?;
        Ok(data)
    } else {
        let mut inputs = load(root, Some("HEAD"), false, pool, cache, enabled)?;
        inputs.candidate.hits.append(&mut inputs.base.hits);
        Ok(inputs.candidate)
    }
}
