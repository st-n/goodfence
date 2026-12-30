#![forbid(unsafe_code)]
//! Positional object reads. Verified indexes and identities outlive a read batch. Pack handles do not.
use super::*;
use flate2::{Decompress, FlushDecompress, Status};
use gix_pack::data::{Entry, entry::Header};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

const DECODE_LIMIT: u64 = 8 << 30;
/// The first read of an object in a pack. Most objects are shorter, header included, and need no second one.
const FIRST_READ: u64 = 4096;
// The longest delta chain that Git writes.
const DEPTH: usize = 4095;

/// Shared by every read batch and worker in a snapshot, including retries.
/// It bounds the work for a delta chain. `MAX` bounds each object and each delta in it.
#[derive(Default)]
pub(crate) struct DecodeBudget(AtomicU64);

#[cfg(all(test, unix, feature = "failpoints"))]
thread_local! {
    /// Bytes inflated on this thread, so tests bound inflate work without a clock.
    pub(crate) static INFLATED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl DecodeBudget {
    pub(super) fn charge(&self, bytes: usize) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        #[cfg(all(test, unix, feature = "failpoints"))]
        INFLATED.set(INFLATED.get() + bytes as u64);
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes as u64).filter(|&n| n <= DECODE_LIMIT)
            })
            .map(|_| ())
            .map_err(|_| {
                FenceError::new(
                    ErrorKind::CorruptGitObject,
                    "goodfence-decode-budget",
                    "Git snapshot exceeds the 8 GiB decode limit",
                )
            })
    }
}

#[cfg(feature = "failpoints")]
impl Drop for DecodeBudget {
    fn drop(&mut self) {
        if std::env::var("GOODFENCE_FAILPOINT_SPEC").is_ok_and(|s| s.split(',').any(|v| v == "git_decode=trace")) {
            eprintln!("git_decode_bytes={}", self.0.load(Ordering::Relaxed));
        }
    }
}

type Generation = BTreeMap<String, FileIdentity>;
type Location = (usize, u64);
type ObjectWitness = ([u8; 32], i128, i128);

fn hash_identity(h: &mut blake3::Hasher, id: &FileIdentity) {
    h.update(&id.volume_id.to_le_bytes())
        .update(&id.file_id.to_le_bytes())
        .update(&id.size.to_le_bytes())
        .update(&id.mtime_ns.to_le_bytes())
        .update(&id.change_time_ns.to_le_bytes());
}

// An object can be in several packs. Bind every packed hit to the entire
// sorted generation, once per database.
fn packs_witness(ids: &Generation) -> ObjectWitness {
    let mut h = blake3::Hasher::new();
    let (mut mtime, mut ctime) = (i128::MIN, i128::MIN);
    for (name, id) in ids {
        frame(&mut h, name.as_bytes());
        hash_identity(&mut h, id);
        mtime = mtime.max(id.mtime_ns);
        ctime = ctime.max(id.change_time_ns);
    }
    (*h.finalize().as_bytes(), mtime, ctime)
}

/// The times are no proof. `git clone` in the same file system makes hard links, which changes the ctime. Git also sets
/// the mtime of a file to now if it would write an object that this file already holds. Every object is checked against
/// its name, and every index against its checksum.
fn same_file(a: &FileIdentity, b: &FileIdentity) -> bool {
    let timeless = |id: &FileIdentity| FileIdentity { change_time_ns: 0, mtime_ns: 0, ..*id };
    timeless(a) == timeless(b)
}

fn listed_file(dir: &Dir, name: &str) -> Result<(File, FileIdentity)> {
    Custody::of(Role::Read).file(dir, name, What::Kept, None).map_err(|e| gone(dir, name, e))
}

fn generation(dir: &Dir) -> Result<Generation> {
    let mut result = Generation::new();
    for e in dir.read_dir_entries()? {
        let name = utf(&e.raw_name)?;
        if name.ends_with(".idx") || name.ends_with(".pack") || name == "multi-pack-index" {
            check(e.kind == EntryKind::File)?;
            result.insert(name.to_owned(), e.identity);
        }
    }
    Ok(result)
}

/// For Git, an empty name of the file means that nothing is cut off.
pub(super) fn sees_whole_history() -> bool {
    std::env::var_os("GIT_SHALLOW_FILE").is_some_and(|file| file.is_empty())
}

fn shallow(common: &Dir, hash: Hash) -> Result<BTreeSet<Id>> {
    if sees_whole_history() {
        return Ok(BTreeSet::new());
    }
    let bytes = optional(common, "shallow", 64 << 20)?.unwrap_or_default();
    bytes.split(|&b| b == b'\n').filter(|line| !line.is_empty()).map(|line| oid(line.trim_ascii_end(), hash)).collect()
}

/// The history of a shallow clone ends before the commit that is needed.
pub(super) fn cut(id: Id) -> FenceError {
    let message = format!(
        "this clone is shallow and has no commit {id}: run `git fetch --unshallow`, or set `fetch-depth: 0` for actions/checkout"
    );
    FenceError::new(ErrorKind::CorruptGitObject, OBJECT_MISSING, message)
}

pub(super) fn missing(what: &str) -> FenceError {
    let message = format!(
        "{what} because this clone is partial: run `git fetch --refetch --no-filter`, or clone without `--filter`"
    );
    FenceError::new(ErrorKind::CorruptGitObject, OBJECT_MISSING, message)
}

fn at(file: &File, mut offset: u64, len: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    let mut rest = &mut bytes[..];
    while !rest.is_empty() {
        let n = file.read_at(offset, rest)?;
        check(n > 0 && n <= rest.len())?;
        offset += n as u64;
        rest = &mut rest[n..];
    }
    Ok(bytes)
}

/// The bytes of an index file in `objects/pack`. The caller checks the checksum at its end.
pub(super) fn table(dir: &Dir, name: &str) -> Result<Vec<u8>> {
    let (file, id) = listed_file(dir, name)?;
    check(id.size <= MAX as u64)?;
    let data = at(&file, 0, id.size as usize)?;
    if !same_file(&file.identity()?, &id) {
        return Err(churn());
    }
    Ok(data)
}

fn word(b: &[u8], p: usize) -> Result<usize> {
    Ok(u32::from_be_bytes(b.get(p..p + 4).ok_or_else(invalid)?.try_into().unwrap()) as usize)
}

fn wide(b: &[u8], p: usize) -> Result<u64> {
    Ok(u64::from_be_bytes(
        b.get(p..p + 8).ok_or_else(invalid)?.try_into().unwrap(),
    ))
}

struct Pack {
    // Share the verified header handle across positional worker reads.
    file: Option<File>,
    name: String,
    data: Vec<u8>,
    fanout: [usize; 257],
    by_offset: Vec<(u64, u32)>,
    width: usize,
}

impl Pack {
    fn oid(&self, i: usize) -> &[u8] {
        let start = 1032 + i * self.width;
        &self.data[start..start + self.width]
    }

    fn offset(&self, i: usize) -> Result<u64> {
        let n = self.fanout[256];
        let offsets = 1032 + n * (self.width + 4);
        let v = word(&self.data, offsets + i * 4)?;
        if v < 1 << 31 {
            return Ok(v as u64);
        }
        let large = offsets + 4 * n;
        let pos = large + (v ^ (1 << 31)) * 8;
        wide(&self.data[..self.data.len() - self.width], pos)
    }

    fn lookup(&self, id: &Id) -> Option<u64> {
        let key = id.as_slice();
        let byte = usize::from(key[0]);
        let (mut lo, mut hi) = (self.fanout[byte], self.fanout[byte + 1]);
        while lo < hi {
            let mid = (lo + hi) / 2;
            match self.oid(mid).cmp(key) {
                std::cmp::Ordering::Equal => return self.offset(mid).ok(),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    fn position(&self, offset: u64) -> Result<usize> {
        self.by_offset
            .binary_search_by_key(&offset, |row| row.0)
            .map_err(|_| invalid())
    }

    fn id_at(&self, offset: u64) -> Result<Id> {
        let (_, i) = self.by_offset[self.position(offset)?];
        Id::try_from(self.oid(i as usize)).map_err(|_| invalid())
    }
}

// Only verified delta bases are retained, with the number of deltas below them.
struct Base {
    kind: Kind,
    data: Vec<u8>,
    depth: usize,
}

pub(crate) struct Batch<'a> {
    db: &'a Database,
    files: BTreeMap<usize, File>,
    bases: BTreeMap<Location, Base>,
    remaining: usize,
}

pub(crate) struct Database {
    merged: std::sync::RwLock<BTreeMap<Id, Vec<u8>>>,
    decoded: Arc<DecodeBudget>,
    objects: Dir,
    dir: Dir,
    ids: Generation,
    /// The checksums that end the files of `ids`, as far as they were read.
    checksums: BTreeMap<String, Vec<u8>>,
    packs_witness: ObjectWitness,
    packs: Vec<Pack>,
    multi: Vec<(Id, Location)>,
    hash: Hash,
    /// The commits at which the history of this clone ends.
    pub(super) shallow: BTreeSet<Id>,
    /// Trees that were read in full before the check itself asks for them, by commit.
    pub(super) trees: std::sync::Mutex<BTreeMap<Id, Tree>>,
}

impl Database {
    pub(super) fn store_blob(&self, data: Vec<u8>) -> Result<Id> {
        check(data.len() <= MAX)?;
        let id = gix_object::compute_hash(self.hash, Kind::Blob, &data).map_err(|_| invalid())?;
        self.decoded.charge(data.len())?;
        self.merged.write().map_err(|_| invalid())?.insert(id, data);
        Ok(id)
    }

    pub fn load(common: &Dir, hash: Hash) -> Result<Self> {
        Self::open(common, hash, false, Arc::default())
    }

    pub fn open(common: &Dir, hash: Hash, shared_batch: bool, decoded: Arc<DecodeBudget>) -> Result<Self> {
        let objects = common.open_child_dir("objects")?;
        let dir = objects.open_child_dir("pack")?;
        let ids = generation(&dir)?;
        let mut db = Self {
            merged: Default::default(),
            decoded,
            objects,
            dir,
            packs_witness: packs_witness(&ids),
            ids,
            checksums: BTreeMap::new(),
            packs: vec![],
            multi: Vec::new(),
            hash,
            shallow: shallow(common, hash).about(|| "`.git/shallow`".into(), "run `git fetch --unshallow`")?,
            trees: Default::default(),
        };
        for name in db.ids.keys().cloned().collect::<Vec<_>>() {
            if let Some(stem) = name.strip_suffix(".idx") {
                let data = db.table(&name).about(|| format!("`.git/objects/pack/{name}`"), FSCK)?;
                db.index(stem, data, shared_batch).about(|| format!("`.git/objects/pack/{stem}.pack`"), FSCK)?;
            }
        }
        let midx = "multi-pack-index";
        if db.ids.contains_key(midx) {
            let data = db.table(midx);
            data.and_then(|data| db.multi(&data)).about(|| format!("`.git/objects/pack/{midx}`"), FSCK)?;
        }
        Ok(db)
    }

    /// The bytes of an index without its checksum.
    fn table(&mut self, name: &str) -> Result<Vec<u8>> {
        let mut data = table(&self.dir, name)?;
        if data.len() as u64 != self.ids[name].size {
            return Err(churn());
        }
        let end = checked(&data, self.hash)?.len();
        self.checksums.insert(name.to_owned(), data.split_off(end));
        Ok(data)
    }

    /// Opens a file of this generation. A repack that changes nothing puts an equal file with a new inode in the place
    /// of the old one, so the size and the checksum at the end decide.
    fn open_same(&self, dir: &Dir, name: &str) -> Result<File> {
        let expected = &self.ids[name];
        let (file, found) = listed_file(dir, name)?;
        let same = found == *expected
            || match self.checksums.get(name) {
                Some(sum) => found.size == expected.size && at(&file, found.size - sum.len() as u64, sum.len())? == *sum,
                None => same_file(&found, expected),
            };
        if same { Ok(file) } else { Err(churn()) }
    }

    /// `git clone --filter` leaves objects out, and Git marks the packs of such a clone.
    pub(super) fn partial(&self) -> bool {
        self.dir.read_dir_entries().is_ok_and(|files| files.iter().any(|f| f.raw_name.ends_with(b".promisor")))
    }

    pub fn recheck(&self, common: &Dir) -> Result<()> {
        self.unchanged(&descend(common, "objects/pack")?)
    }

    fn unchanged(&self, dir: &Dir) -> Result<()> {
        self.same_packs(dir).about(|| "`.git/objects/pack`".into(), FSCK)
    }

    fn same_packs(&self, dir: &Dir) -> Result<()> {
        let now = generation(dir)?;
        if !now.keys().eq(self.ids.keys()) {
            return Err(churn());
        }
        now.iter().filter(|&(name, id)| self.ids[name] != *id).try_for_each(|(name, _)| self.open_same(dir, name).map(drop))
    }

    fn index(&mut self, stem: &str, data: Vec<u8>, shared_batch: bool) -> Result<()> {
        let b = &data[..];
        let w = self.hash.len_in_bytes();
        check(b.starts_with(b"\xfftOc\0\0\0\x02"))?;
        let n = word(b, 1028)?;
        let large = 1032 + n * (w + 8);
        check(large + w <= b.len() && (b.len() - large - w).is_multiple_of(8))?;
        let name = format!("{stem}.pack");
        let size = self.ids.get(&name).ok_or_else(churn).about(|| "`.git/objects/pack`".into(), FSCK)?.size;
        check(size >= 12 + w as u64)?;
        self.checksums.insert(name.clone(), b[b.len() - w..].to_vec());
        let file = self.open_same(&self.dir, &name)?;
        let header = at(&file, 0, 12)?;
        let end = size - w as u64;
        check(
            header.starts_with(b"PACK")
                && matches!(word(&header, 4)?, 2 | 3)
                && word(&header, 8)? == n
                && at(&file, end, w)? == b[b.len() - w..],
        )?;
        let mut fanout = [0; 257];
        for i in 0..256 {
            fanout[i + 1] = word(b, 8 + 4 * i)?;
            check(fanout[i] <= fanout[i + 1])?;
        }
        let mut pack = Pack {
            file: (shared_batch && self.packs.len() < 64).then_some(file),
            name,
            data,
            fanout,
            by_offset: Vec::with_capacity(n),
            width: w,
        };
        for byte in 0..256 {
            for i in fanout[byte]..fanout[byte + 1] {
                check(usize::from(pack.oid(i)[0]) == byte && (i == 0 || pack.oid(i - 1) < pack.oid(i)))?;
                let off = pack.offset(i)?;
                check((12..end).contains(&off))?;
                pack.by_offset.push((off, i as u32));
            }
        }
        pack.by_offset.sort_unstable_by_key(|row| row.0);
        check(pack.by_offset.windows(2).all(|pair| pair[0].0 < pair[1].0))?;
        self.packs.push(pack);
        Ok(())
    }

    // MIDX is an accelerator only. Every selected location must agree with its pack index.
    fn multi(&mut self, b: &[u8]) -> Result<()> {
        let w = self.hash.len_in_bytes();
        check(
            b.len() >= 12
                && b.starts_with(b"MIDX")
                && matches!(b[4], 1 | 2)
                && b[5] == if w == 20 { 1 } else { 2 }
                && b[7] == 0,
        )?;
        let mut chunks = BTreeMap::new();
        for i in 0..b[6] as usize {
            let p = 12 + i * 12;
            let start = wide(b, p + 4)? as usize;
            let end = wide(b, p + 16)? as usize;
            chunks.insert(&b[p..p + 4], b.get(start..end).ok_or_else(invalid)?);
        }
        let chunk = |k: &[u8]| chunks.get(k).copied().ok_or_else(invalid);
        let mut names = Vec::new();
        for name in chunk(b"PNAM")?.split(|v| *v == 0).filter(|n| !n.is_empty()) {
            let stem = utf(name)?.strip_suffix(".idx").ok_or_else(invalid)?;
            let pack = format!("{stem}.pack");
            names.push(self.packs.iter().position(|p| p.name == pack).ok_or_else(churn)?);
        }
        let ids = chunk(b"OIDL")?;
        let offs = chunk(b"OOFF")?;
        check(names.len() == word(b, 8)? && ids.len() == word(chunk(b"OIDF")?, 1020)? * w)?;
        for (i, raw) in ids.chunks_exact(w).enumerate() {
            let id = Id::try_from(raw).map_err(|_| invalid())?;
            let pack = *names.get(word(offs, i * 8)?).ok_or_else(invalid)?;
            let v = word(offs, i * 8 + 4)?;
            let pos = if v >= 1 << 31 && chunks.contains_key(&b"LOFF"[..]) {
                wide(chunk(b"LOFF")?, (v ^ (1 << 31)) * 8)?
            } else {
                v as u64
            };
            check(self.packs[pack].id_at(pos)? == id)?;
            check(self.multi.last().is_none_or(|prev| prev.0 < id))?;
            self.multi.push((id, (pack, pos)));
        }
        Ok(())
    }

    /// Whether nothing here has this object any more. A shallow or a partial clone may never have had it, so it cannot tell.
    pub(crate) fn has_lost(&self, id: Id) -> Result<bool> {
        let name = id.to_string();
        let is_whole = self.shallow.is_empty() && !self.partial();
        let gone = is_whole && self.lookup(&id).is_none() && optional(&self.objects, &format!("{}/{}", &name[..2], &name[2..]), MAX as u64)?.is_none();
        self.unchanged(&self.dir)?;
        Ok(gone)
    }

    /// The pack that has the object, and where it begins in it.
    pub fn lookup(&self, id: &Id) -> Option<Location> {
        if let Ok(i) = self.multi.binary_search_by_key(id, |entry| entry.0) {
            return Some(self.multi[i].1);
        }
        self.packs
            .iter()
            .enumerate()
            .rev()
            .find_map(|(i, p)| p.lookup(id).map(|off| (i, off)))
    }

    pub fn batch(&self) -> Batch<'_> {
        Batch {
            db: self,
            files: BTreeMap::new(),
            bases: BTreeMap::new(),
            remaining: MAX,
        }
    }

    pub fn peel(&self, id: Id) -> Result<Id> {
        self.batch().peel(id)
    }
}

impl Batch<'_> {
    pub(super) fn ends_at(&self, commit: Id) -> bool {
        self.db.shallow.contains(&commit)
    }

    pub fn charge_copy(&self, bytes: usize) -> Result<()> {
        self.db.decoded.charge(bytes)
    }

    pub fn peel(&mut self, id: Id) -> Result<Id> {
        self.commit(id)?.ok_or_else(|| undecided(format!("{id} is the ID of a file or folder: name a commit, a branch or a tag")))
    }

    pub fn commit(&mut self, mut id: Id) -> Result<Option<Id>> {
        for _ in 0..8 {
            let (kind, data) = self.resolve(id)?;
            if kind == Kind::Commit {
                return Ok(Some(id));
            }
            if matches!(kind, Kind::Blob | Kind::Tree) {
                return Ok(None);
            }
            check(kind == Kind::Tag)?;
            id = gix_object::TagRef::from_bytes(&data, self.db.hash)
                .map_err(|_| invalid())?
                .target();
        }
        Err(invalid())
    }

    fn file(&mut self, i: usize) -> Result<&File> {
        let db = self.db;
        match &db.packs[i].file {
            Some(file) => Ok(file),
            None => match self.files.entry(i) {
                std::collections::btree_map::Entry::Occupied(e) => Ok(e.into_mut()),
                std::collections::btree_map::Entry::Vacant(e) => Ok(e.insert(db.open_same(&db.dir, &db.packs[i].name)?)),
            },
        }
    }

    pub fn object_witness(&self, id: Id) -> Option<ObjectWitness> {
        if self.db.lookup(&id).is_some() {
            return Some(self.db.packs_witness);
        }
        let name = id.to_string();
        let dir = self.db.objects.open_child_dir(&name[..2]).ok()?;
        let m = dir.stat_child(&name[2..]).ok()?;
        if m.kind != EntryKind::File {
            return None;
        }
        let mut h = blake3::Hasher::new();
        hash_identity(&mut h, &m.identity);
        Some((
            *h.finalize().as_bytes(),
            m.identity.mtime_ns,
            m.identity.change_time_ns,
        ))
    }

    pub fn get(&mut self, id: Id, kind: Kind) -> Result<Vec<u8>> {
        let (actual, data) = self.resolve(id)?;
        check(actual == kind).about(|| format!("the object {id} as a {kind}"), FSCK)?;
        Ok(data)
    }

    // Walks down to a whole object or a retained base, then applies the deltas on the way back.
    fn resolve(&mut self, id: Id) -> Result<(Kind, Vec<u8>)> {
        self.find(id).about(|| format!("the object {id}"), FSCK)
    }

    fn find(&mut self, id: Id) -> Result<(Kind, Vec<u8>)> {
        let db = self.db;
        if let Some(bytes) = db.merged.read().map_err(|_| invalid())?.get(&id) {
            self.charge_copy(bytes.len())?;
            return Ok((Kind::Blob, bytes.clone()));
        }
        let Some((i, mut pos)) = db.lookup(&id) else {
            return self.loose(id);
        };
        let pack = &db.packs[i];
        let pack_end = db.ids[&pack.name].size - db.hash.len_in_bytes() as u64;
        let mut here = id;
        let mut chain = Vec::new();
        let (kind, mut data, mut depth) = loop {
            if let Some(base) = self.bases.get(&(i, pos)) {
                self.charge_copy(base.data.len())?;
                break (base.kind, base.data.clone(), base.depth);
            }
            let end = pack.by_offset.get(pack.position(pos)? + 1).map_or(pack_end, |row| row.0);
            let file = self.file(i)?;
            let seen = file.identity()?;
            if seen.size != db.ids[&pack.name].size {
                return Err(churn());
            }
            let input = at(file, pos, (end - pos).min(FIRST_READ) as usize)?;
            let e = Entry::from_bytes(&input, pos, db.hash).map_err(|_| invalid())?;
            check(e.data_offset <= end)?;
            sized(e.decompressed_size)?;
            let stored = Stored { seen, start: e.data_offset, end, cursor: (e.data_offset - pos) as usize, input };
            let base = match e.header {
                Header::OfsDelta { base_distance } => {
                    crate::failpoints::hit("pack_ofs_delta");
                    let off = e.checked_base_pack_offset(base_distance).ok_or_else(invalid)?;
                    (pack.id_at(off)?, off)
                }
                Header::RefDelta { base_id } => {
                    crate::failpoints::hit("pack_repack_roll");
                    // As in Git, a stored pack is complete: the base is in the same pack.
                    (base_id, pack.lookup(&base_id).ok_or_else(invalid)?)
                }
                _ => {
                    let kind = e.header.as_kind().ok_or_else(invalid)?;
                    let data = entry(file, stored, &e, &db.decoded)?;
                    self.verify(here, kind, &data)?;
                    if !chain.is_empty() {
                        self.retain((i, pos), kind, &data, 0)?;
                    }
                    break (kind, data, 0);
                }
            };
            check(chain.len() < DEPTH)?;
            chain.push((here, pos, e, stored));
            (here, pos) = base;
        };
        check(depth + chain.len() <= DEPTH)?;
        while let Some((here, pos, e, stored)) = chain.pop() {
            let raw = entry(self.file(i)?, stored, &e, &db.decoded)?;
            data = delta(&data, &raw, &db.decoded)?;
            self.verify(here, kind, &data)?;
            depth += 1;
            if !chain.is_empty() {
                self.retain((i, pos), kind, &data, depth)?;
            }
        }
        Ok((kind, data))
    }

    fn verify(&self, id: Id, kind: Kind, data: &[u8]) -> Result<()> {
        check(gix_object::compute_hash(self.db.hash, kind, data).map_err(|_| invalid())? == id)
    }

    fn retain(&mut self, location: Location, kind: Kind, data: &[u8], depth: usize) -> Result<()> {
        let charge = data.len() + size_of::<(Location, Base)>();
        if charge <= self.remaining {
            self.charge_copy(data.len())?;
            self.remaining -= charge;
            self.bases.insert(location, Base { kind, data: data.to_vec(), depth });
        }
        Ok(())
    }

    fn loose(&self, id: Id) -> Result<(Kind, Vec<u8>)> {
        let hex = id.to_string();
        let file = self.db.objects.open_child_dir(&hex[..2]).and_then(|dir| Custody::of(Role::Read).file(&dir, &hex[2..], What::Kept, None));
        let (f, meta) = match file {
            Ok(found) => found,
            Err(e) => {
                // A loose object can move into a new pack while the check runs.
                self.db.unchanged(&self.db.dir)?;
                return Err(match () {
                    _ if self.db.partial() => missing(&format!("object {id} is missing")),
                    _ if !self.db.shallow.is_empty() => cut(id),
                    _ => e,
                });
            }
        };
        let stored = Stored { end: meta.size, seen: meta, start: 0, input: Vec::new(), cursor: 0 };
        let mut bytes = inflate(&f, stored, MAX, true, &self.db.decoded)?;
        let (kind, start, size) = loose_header(&bytes)?;
        check(bytes.len() == start + size)?;
        bytes.drain(..start);
        self.verify(id, kind, &bytes)?;
        Ok((kind, bytes))
    }
}

fn loose_header(data: &[u8]) -> Result<(Kind, usize, usize)> {
    let end = data.iter().take(64).position(|&v| v == 0).ok_or_else(invalid)?;
    let (kind, size) = utf(&data[..end])?.split_once(' ').ok_or_else(invalid)?;
    let n = size.parse::<usize>().map_err(|_| invalid())?;
    check(n.to_string() == size)?;
    sized(n as u64)?;
    Ok((
        Kind::from_bytes(kind.as_bytes()).map_err(|_| invalid())?,
        end + 1,
        n,
    ))
}

/// Where a compressed object stands in its file, and what is read of it already.
struct Stored {
    /// What the file was before anything of `input` was read.
    seen: FileIdentity,
    start: u64,
    end: u64,
    input: Vec<u8>,
    cursor: usize,
}

fn entry(file: &File, stored: Stored, e: &Entry, decoded: &DecodeBudget) -> Result<Vec<u8>> {
    let size = e.decompressed_size as usize;
    let raw = inflate(file, stored, size, false, decoded)?;
    check(raw.len() == size)?;
    Ok(raw)
}

fn inflate(
    file: &File,
    Stored { seen, start, end, mut input, mut cursor }: Stored,
    mut limit: usize,
    mut header: bool,
    decoded: &DecodeBudget,
) -> Result<Vec<u8>> {
    crate::failpoints::hit("object_read");
    let mut z = Decompress::new(true);
    let mut result = Vec::new();
    // One byte more than the object has, so that its end is seen at once.
    let mut buf = vec![0; limit.saturating_add(1).min(32768)];
    loop {
        let offset = start + z.total_in();
        if cursor == input.len() {
            input = at(file, offset, (end - offset).min(32768) as usize)?;
            cursor = 0;
        }
        let old = (z.total_in(), z.total_out());
        let status = z
            .decompress(&input[cursor..], &mut buf, FlushDecompress::None)
            .map_err(|_| invalid())?;
        let count = (z.total_out() - old.1) as usize;
        decoded.charge(count)?;
        cursor += (z.total_in() - old.0) as usize;
        check(result.len() + count <= limit)?;
        result.extend_from_slice(&buf[..count]);
        // The header may arrive in several pieces.
        if header && (result.len() >= 64 || result.contains(&0)) {
            let (_, head, len) = loose_header(&result)?;
            check(len <= limit && result.len() <= head + len)?;
            limit = head + len;
            header = false;
        }
        if status == Status::StreamEnd {
            break;
        }
        check(old != (z.total_in(), z.total_out()))?;
    }
    check(start + z.total_in() == end)?;
    if !same_file(&seen, &file.identity()?) {
        return Err(churn());
    }
    Ok(result)
}

fn take(data: &mut &[u8]) -> Result<u8> {
    let (&v, tail) = data.split_first().ok_or_else(invalid)?;
    *data = tail;
    Ok(v)
}

fn size(data: &mut &[u8]) -> Result<usize> {
    let mut n = 0;
    for shift in [0, 7, 14, 21] {
        let b = take(data)?;
        n |= usize::from(b & 127) << shift;
        if b < 128 {
            return Ok(n);
        }
    }
    Err(invalid())
}

fn delta(base: &[u8], mut data: &[u8], decoded: &DecodeBudget) -> Result<Vec<u8>> {
    check(size(&mut data)? == base.len())?;
    let len = size(&mut data)?;
    sized(len as u64)?;
    decoded.charge(len)?;
    let mut result = Vec::with_capacity(len);
    while !data.is_empty() {
        let cmd = take(&mut data)?;
        check(cmd != 0)?;
        let slice = if cmd < 128 {
            let (s, rest) = data.split_at_checked(cmd as usize).ok_or_else(invalid)?;
            data = rest;
            s
        } else {
            let mut fields = [0; 8];
            for (i, v) in fields.iter_mut().enumerate().take(7) {
                if cmd & (1 << i) != 0 {
                    *v = take(&mut data)?;
                }
            }
            let offset = word_le(&fields[..4]);
            let count = word_le(&fields[4..]);
            let end = offset
                .checked_add(if count == 0 { 65536 } else { count })
                .ok_or_else(invalid)?;
            base.get(offset..end).ok_or_else(invalid)?
        };
        check(result.len() + slice.len() <= len)?;
        result.extend_from_slice(slice);
    }
    check(result.len() == len)?;
    Ok(result)
}

fn word_le(bytes: &[u8]) -> usize {
    u32::from_le_bytes(bytes.try_into().unwrap()) as usize
}
