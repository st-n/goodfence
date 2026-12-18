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

/// Shared by every read batch and worker in a snapshot, including retries.
/// The independent per-object allowance still bounds each delta chain.
#[derive(Default)]
pub(crate) struct DecodeBudget(AtomicU64);

impl DecodeBudget {
    pub(super) fn charge(&self, bytes: usize) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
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

// A REF_DELTA can depend on a different pack. Bind every packed hit to
// the entire sorted generation, once per database.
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

fn table(dir: &Dir, name: &str, id: &FileIdentity) -> Result<Vec<u8>> {
    check(id.size <= MAX as u64)?;
    let (f, _) = dir.open_child_file(name, Some(id))?;
    let data = at(&f, 0, id.size as usize)?;
    if f.identity()? != *id {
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

// Only verified delta bases are retained. Charge the entire original
// dependency chain even on a hit so sharing never relaxes read limits.
struct Base {
    kind: Kind,
    data: Vec<u8>,
    cost: usize,
    ancestors: Vec<Id>,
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
    packs_witness: ObjectWitness,
    packs: Vec<Pack>,
    multi: Vec<(Id, Location)>,
    hash: Hash,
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
            packs: vec![],
            multi: Vec::new(),
            hash,
        };
        for (name, id) in db.ids.clone() {
            if let Some(stem) = name.strip_suffix(".idx") {
                let mut data = table(&db.dir, &name, &id)?;
                data.truncate(checked(&data, hash)?.len());
                db.index(stem, data, shared_batch)?;
            }
        }
        let midx = "multi-pack-index";
        if let Some(id) = db.ids.get(midx) {
            let data = table(&db.dir, midx, id)?;
            db.multi(checked(&data, hash)?)?;
        }
        Ok(db)
    }

    pub fn recheck(&self, common: &Dir) -> Result<()> {
        if generation(&descend(common, "objects/pack")?)? != self.ids {
            return Err(churn());
        }
        Ok(())
    }

    fn index(&mut self, stem: &str, data: Vec<u8>, shared_batch: bool) -> Result<()> {
        let b = &data[..];
        let w = self.hash.len_in_bytes();
        check(b.starts_with(b"\xfftOc\0\0\0\x02"))?;
        let n = word(b, 1028)?;
        let large = 1032 + n * (w + 8);
        check(large + w <= b.len() && (b.len() - large - w).is_multiple_of(8))?;
        let name = format!("{stem}.pack");
        let id = self.ids.get(&name).ok_or_else(churn)?;
        let (file, _) = self.dir.open_child_file(&name, Some(id))?;
        check(id.size >= 12 + w as u64)?;
        let header = at(&file, 0, 12)?;
        let end = id.size - w as u64;
        check(
            header.starts_with(b"PACK")
                && matches!(word(&header, 4)?, 2 | 3)
                && word(&header, 8)? == n
                && at(&file, end, w)? == b[b.len() - w..],
        )?;
        if file.identity()? != *id {
            return Err(churn());
        }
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

    fn lookup(&self, id: &Id) -> Option<Location> {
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
    pub fn charge_copy(&self, bytes: usize) -> Result<()> {
        self.db.decoded.charge(bytes)
    }

    pub fn peel(&mut self, id: Id) -> Result<Id> {
        self.commit(id)?.ok_or_else(invalid)
    }

    pub fn commit(&mut self, mut id: Id) -> Result<Option<Id>> {
        for _ in 0..8 {
            let (kind, data) = self.resolve(id, None, &mut Vec::new(), &mut { MAX })?;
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
        let name = &self.db.packs[i].name;
        let expected = self.db.ids[name];
        if let Some(file) = &self.db.packs[i].file {
            if file.identity()? != expected {
                return Err(churn());
            }
            return Ok(file);
        }
        let (file, identity) = match self.files.entry(i) {
            std::collections::btree_map::Entry::Occupied(e) => {
                let file = e.into_mut();
                (&*file, file.identity()?)
            }
            std::collections::btree_map::Entry::Vacant(e) => {
                let (file, id) = self.db.dir.open_child_file(name, Some(&expected))?;
                (&*e.insert(file), id)
            }
        };
        if identity != expected {
            return Err(churn());
        }
        Ok(file)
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
        let (actual, data) = self.resolve(id, None, &mut Vec::new(), &mut { MAX })?;
        check(actual == kind)?;
        Ok(data)
    }

    fn resolve(
        &mut self,
        id: Id,
        pinned: Option<Location>,
        seen: &mut Vec<Id>,
        budget: &mut usize,
    ) -> Result<(Kind, Vec<u8>)> {
        if pinned.is_none()
            && let Some(bytes) = self.db.merged.read().map_err(|_| invalid())?.get(&id)
        {
            *budget = budget.checked_sub(bytes.len()).ok_or_else(invalid)?;
            self.charge_copy(bytes.len())?;
            return Ok((Kind::Blob, bytes.clone()));
        }
        check(seen.len() <= 50 && !seen.contains(&id))?;
        seen.push(id);
        let depth = seen.len();
        let initial = *budget;
        let location = pinned.or_else(|| self.db.lookup(&id));
        let (kind, data) = if let Some((i, pos)) = location {
            if self.bases.contains_key(&(i, pos)) {
                self.file(i)?;
                let base = &self.bases[&(i, pos)];
                check(self.db.packs[i].id_at(pos)? == id && depth + base.ancestors.len() <= 51)?;
                check(!base.ancestors.iter().any(|oid| seen.contains(oid)))?;
                *budget = budget.checked_sub(base.cost).ok_or_else(invalid)?;
                seen.extend_from_slice(&base.ancestors);
                self.charge_copy(base.data.len())?;
                return Ok((base.kind, base.data.clone()));
            }
            let pack = &self.db.packs[i];
            let expected = self.db.ids[&pack.name];
            let end = pack
                .by_offset
                .get(pack.position(pos)? + 1)
                .map(|row| row.0)
                .unwrap_or(expected.size - self.db.hash.len_in_bytes() as u64);
            let header = at(self.file(i)?, pos, (end - pos).min(64) as usize)?;
            let e = Entry::from_bytes(&header, pos, self.db.hash).map_err(|_| invalid())?;
            check(e.data_offset <= end && e.decompressed_size <= *budget as u64)?;
            let base = match e.header {
                Header::OfsDelta { base_distance } => {
                    crate::failpoints::hit("pack_ofs_delta");
                    let off = e.checked_base_pack_offset(base_distance).ok_or_else(invalid)?;
                    Some((self.db.packs[i].id_at(off)?, Some((i, off))))
                }
                Header::RefDelta { base_id } => {
                    crate::failpoints::hit("pack_repack_roll");
                    Some((base_id, None))
                }
                _ => None,
            };
            let parent = base
                .map(|(id, loc)| self.resolve(id, loc, seen, budget))
                .transpose()?;
            let size = e.decompressed_size as usize;
            check(size <= *budget)?;
            let decoded = &self.db.decoded;
            let raw = inflate(self.file(i)?, e.data_offset, end, size, false, decoded)?;
            check(raw.len() == size)?;
            *budget -= size;
            if let Some((k, bytes)) = parent {
                (k, delta(&bytes, &raw, budget, decoded)?)
            } else {
                (e.header.as_kind().ok_or_else(invalid)?, raw)
            }
        } else {
            let hex = id.to_string();
            let (f, meta) = self
                .db
                .objects
                .open_child_dir(&hex[..2])?
                .open_child_file(&hex[2..], None)?;
            let mut bytes = inflate(&f, 0, meta.size, *budget, true, &self.db.decoded)?;
            let (k, start, size) = loose_header(&bytes)?;
            check(bytes.len() == start + size && size <= *budget)?;
            bytes.drain(..start);
            *budget -= size;
            (k, bytes)
        };
        check(gix_object::compute_hash(self.db.hash, kind, &data).map_err(|_| invalid())? == id)?;
        if depth > 1
            && let Some(loc) = location
        {
            let ancestors = &seen[depth..];
            let charge = data.len() + size_of_val(ancestors) + size_of::<(Location, Base)>();
            if charge <= self.remaining {
                self.charge_copy(data.len())?;
                self.remaining -= charge;
                self.bases.insert(
                    loc,
                    Base {
                        kind,
                        data: data.clone(),
                        cost: initial - *budget,
                        ancestors: ancestors.to_vec(),
                    },
                );
            }
        }
        Ok((kind, data))
    }
}

fn loose_header(data: &[u8]) -> Result<(Kind, usize, usize)> {
    let end = data.iter().take(64).position(|&v| v == 0).ok_or_else(invalid)?;
    let (kind, size) = utf(&data[..end])?.split_once(' ').ok_or_else(invalid)?;
    let n = size.parse::<usize>().map_err(|_| invalid())?;
    check(n <= MAX && n.to_string() == size)?;
    Ok((
        Kind::from_bytes(kind.as_bytes()).map_err(|_| invalid())?,
        end + 1,
        n,
    ))
}

fn inflate(
    file: &File,
    start: u64,
    end: u64,
    mut limit: usize,
    loose: bool,
    decoded: &DecodeBudget,
) -> Result<Vec<u8>> {
    let before = file.identity()?;
    let mut z = Decompress::new(true);
    let mut result = Vec::new();
    let mut buf = vec![0; 32768];
    let mut input = Vec::new();
    let mut cursor = 0;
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
        if loose && result.is_empty() && count != 0 {
            let (_, head, len) = loose_header(&buf[..count])?;
            check(len <= limit)?;
            limit = head + len;
        }
        check(result.len() + count <= limit)?;
        result.extend_from_slice(&buf[..count]);
        if status == Status::StreamEnd {
            break;
        }
        check(old != (z.total_in(), z.total_out()))?;
    }
    check(start + z.total_in() == end)?;
    if before != file.identity()? {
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

fn delta(base: &[u8], mut data: &[u8], budget: &mut usize, decoded: &DecodeBudget) -> Result<Vec<u8>> {
    check(size(&mut data)? == base.len())?;
    let len = size(&mut data)?;
    check(len <= *budget)?;
    decoded.charge(len)?;
    *budget -= len;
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
