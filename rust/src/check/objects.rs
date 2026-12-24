//! Pin status for live checks and verified object snapshots for immutable checks.
use crate::{
    authority::{Config, FILES, refuse_newer},
    cache::{self, Cache, Key},
    custody,
    facts_types::FileFacts,
    git::pack,
    git::{
        self,
        admin::Admin,
        churn, invalid,
        raw::BareCr,
        status::{Live, View, scan_with},
    },
    lease::witness::Witness,
    resolvers::Offsets,
    resolvers::{Sources, classify},
    types::{ErrorKind, FenceError, FenceResult as Result, FileIdentity},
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
        || path.rsplit_once('.').is_some_and(|(_, ext)| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "uproject"
                    | "uplugin"
                    | "hlsl"
                    | "hlsli"
                    | "ush"
                    | "usf"
                    | "fxh"
                    | "cginc"
                    | "compute"
                    | "gdshader"
                    | "gdshaderinc"
            )
        })
}
fn verify_paths(tree: &git::Tree, candidate: bool) -> Result<()> {
    custody::validate_tree_paths(&tree.keys().cloned().collect::<Vec<_>>())?;
    for (path, e) in tree {
        let key = custody::paths::fold_key(path);
        if FILES.contains(&key.as_str()) || key == ".goodfence" {
            check(path == &key && key != ".goodfence")?;
        }
        if candidate
            && (monitored(path) || crate::gate_configs::is_gate_config_path(path))
            && !matches!(e.mode, 0o100644 | 0o100755)
        {
            return Err(crate::graph::invalid(format!(
                "monitored path is not a regular file: `{path}`"
            )));
        }
    }
    Ok(())
}
fn keep(path: &str) -> bool {
    monitored(path) || cargo_lock(path) || crate::gate_configs::is_gate_config_path(path)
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
    // Absent means `Unknown`; only answers taken from the scanned bytes are stored.
    pub bare_cr: BTreeMap<String, BareCr>,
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
        let k = cache::key(sha.as_bytes(), None, d, r);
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
    fn git_blob(&mut self, batch: &mut pack::Batch<'_>, cache: &Cache, path: &str, id: Id) -> Result<Blob> {
        let mut key = None;
        let is_gate = crate::gate_configs::is_gate_config_path(path);
        if let Some((d, r)) = classify(path) {
            let witness = cache.dir.as_ref().and_then(|_| batch.object_witness(id));
            let k = cache::key(id.as_slice(), witness.as_ref().map(|w| &w.0), d, r);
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
            bare_cr: raw.bare_cr,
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
        return Ok(Blob::with_bare_cr(id.as_slice().to_vec(), None, BareCr::Unknown));
    }
    let expected = live.and_then(|w| w.view.raw.get(path));
    if let Some(w) = live {
        if !keep(path)
            && let Some(&raw) = expected
        {
            return Ok(Blob::digest_only(raw.digest, raw.bare_cr));
        }
        if let Some(bytes) = w.retained.get(path) {
            if w.view.base.get(path).is_some_and(|l| l.oid == leaf.oid)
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
        if leaf.mode == 0o120000 {
            return Ok(Blob::digest_only(expected.ok_or_else(invalid)?.digest, BareCr::Unknown));
        }
    }
    let mut blob = if let Some(w) = live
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
        if observed.size != u64::from(blob.size) || expected.is_some_and(|v| v.digest != blob.digest) {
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
pub(super) fn snapshot(
    db: &pack::Database,
    tree: &git::Tree,
    live: Option<&Working<'_>>,
    pool: &rayon::ThreadPool,
    cache: &Cache,
    candidate: bool,
) -> Result<Snapshot> {
    verify_paths(tree, candidate)?;
    let mut out = Snapshot::default();
    let total = AtomicU64::new(0);
    let mut paths: Vec<_> = tree
        .iter()
        .filter(|(path, e)| candidate || !monitored(path) || matches!(e.mode, 0o100644 | 0o100755))
        .collect();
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
            if blob.bare_cr != BareCr::Unknown {
                out.bare_cr.insert(path.clone(), blob.bare_cr);
            }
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
    out.data.get(FILES[0]).map_or(Ok(()), |raw| refuse_newer(raw))?;
    Ok(out)
}
/// Runs before any message about refs or merges: only an update helps.
fn refuse_newer_tree(db: &pack::Database, tree: &git::Tree) -> Result<()> {
    match tree.get(FILES[0]) {
        Some(leaf) if matches!(leaf.mode, 0o100644 | 0o100755) => {
            refuse_newer(&db.batch().get(parse(&leaf.oid)?, Kind::Blob)?)
        }
        _ => Ok(()),
    }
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

pub(super) const TARGET_MISSING: &str = "goodfence-target-missing";

pub(super) fn target_error(message: &str) -> FenceError {
    FenceError::new(ErrorKind::UnsafeConfig, TARGET_MISSING, message)
}

fn missing_target() -> FenceError {
    target_error("ambiguous or missing target")
}

fn missing_default() -> FenceError {
    target_error("cannot determine protected target ref: pass `--target <ref>`, \
        set `target` in `.goodfence/config.toml`, or configure `refs/remotes/origin/HEAD` \
        (refusing unsafe HEAD~1/@{upstream} fallback)")
}

fn live_inputs(
    a: &Admin,
    db: &pack::Database,
    spec: Option<&str>,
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
        missing_target: if spec.is_some() { missing_target } else { missing_default },
        bytes: Sources::new(),
        pack_first: enabled,
    };
    let (first, (base, candidate)) = scan_with(
        a,
        db,
        spec.unwrap_or(git::admin::ORIGIN_HEAD),
        &mut witness,
        a.root.dir_identity()?,
        Some(options),
        |v, files, options| {
            refuse_newer_tree(db, &v.base)?;
            let target = parse(&v.base_id)?;
            if git::admin::Ancestry::new(db, target).bases(parse(&v.head_id)?)? != [target] {
                return Err(crate::graph::invalid(
                    "target must be an ancestor of HEAD for live checks",
                ));
            }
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
    let a = if ci { Admin::objects(root)? } else { Admin::open(root)? };
    check(git::entry(&a.common, "shallow")?.is_none())?;
    let db = pack::Database::open(&a.common, a.cfg.hash, !ci, budget)?;
    if !ci {
        if let Ok(Some(raw)) = git::optional(&a.root, FILES[0], MAX as u64) {
            refuse_newer(&raw)?;
        }
        let (target, bound_head) = match spec {
            Some(target) => (Some(target.to_owned()), None),
            None => {
                let (target, head) = configured_target(&a, &db)?;
                (target, Some(head))
            }
        };
        if enabled {
            *cache = Cache::open(&a);
        }
        let input = live_inputs(&a, &db, target.as_deref(), pool, cache, enabled)?;
        if let Some(head) = bound_head
            && parse(&input.head)? != head
        {
            return Err(churn());
        }
        return Ok(input);
    }
    let spec = spec.ok_or_else(invalid)?;
    let target = a.try_resolve(spec)?.ok_or_else(missing_target)?;
    let head = a.resolve("HEAD")?;
    let id = db.peel(target.oid)?;
    let bases = git::admin::Ancestry::new(&db, id).bases(head.oid)?;
    if bases.is_empty() {
        return Err(crate::graph::invalid("no common merge base"));
    }
    let original = git::status::tree(&db, head.oid)?;
    let mut authority = git::status::tree(&db, id)?;
    refuse_newer_tree(&db, &authority)?;
    git::status::audit(&a, &db, &authority)?;
    git::status::audit(&a, &db, &original)?;
    let base = snapshot(&db, &authority, None, pool, cache, false)?;
    let raw = snapshot(&db, &original, None, pool, cache, bases == [id])?;
    let (candidate, head_records) = if bases == [id] {
        (raw, None)
    } else {
        let merged = git::merge::merge_tree(&db, &bases, &mut authority, &original, true)?;
        git::status::audit(&a, &db, &merged)?;
        (snapshot(&db, &merged, None, pool, cache, true)?, Some(raw.records))
    };
    db.recheck(&a.common)?;
    let fresh = Admin::objects(root)?;
    if git::entry(&fresh.common, "shallow")?.is_some()
        || target != fresh.resolve(spec)?
        || head != fresh.resolve("HEAD")?
        || a.info_attrs != fresh.info_attrs
        || a.config_digest != fresh.config_digest
        || a.forbidden != fresh.forbidden
    {
        return Err(churn());
    }
    if base.data.contains_key(FILES[1]) && !candidate.data.contains_key(FILES[1]) {
        let target = crate::authority::Policy::load(&base.data)?;
        check(target.config.mode == "team")?;
        return Err(crate::types::FenceError::new(
            crate::types::ErrorKind::UnsafeConfig, "goodfence-policy-deleted", FILES[1],
        ));
    }
    Ok(Inputs {
        base, candidate, head_records,
        target: id.to_string(), head: head.oid.to_string(), controls: a.config_digest,
    })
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
fn configured_target(admin: &Admin, db: &pack::Database) -> Result<(Option<String>, Id)> {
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
    Ok((cfg.target, head))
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
        let data = snapshot(&db, &v.base, None, pool, cache, true)?;
        db.recheck(&a.common)?;
        Ok(data)
    } else {
        let mut inputs = load(root, Some("HEAD"), false, pool, cache, enabled)?;
        inputs.candidate.hits.append(&mut inputs.base.hits);
        Ok(inputs.candidate)
    }
}
