#![forbid(unsafe_code)]
//! GFKC01. Only extracted facts are persistent. The index commits to a
//! complete immutable generation, including the mapping from key to record.
use crate::{
    cfamily::reach::{Range, Reach},
    custody::{
        self,
        acl::{read_private, read_private_with_identity},
        state::{reject_git_ancestors, state_base},
    },
    facts_types::*,
    packed::Tokens,
    git::{Dir, admin::Admin},
    sys,
    types::EntryKind,
};
use std::{collections::BTreeMap, sync::Arc};

pub(crate) type Key = [u8; 32];
const MAX: usize = 256 << 20;
const COUNT: usize = 200_000;
const ROW: usize = 76;
const HEADER: usize = 38;

// Only byte-identical Git views use the OID namespace. A transformed or
// untracked input uses the SHA-256 of the exact bytes seen by the scanner.
pub(crate) fn key(
    content: &[u8],
    storage: Option<&Key>,
    d: impl Into<snapshot::LangDialect>,
    role: FileRole,
    path: &str,
) -> Key {
    let dialect = d.into();
    let test_path = crate::authority::test_integrity_scan::path_is_test(path, dialect);
    let mut h = blake3::Hasher::new();
    h.update(b"goodfence-fact-cache-v5").update(content);
    if let Some(digest) = storage {
        h.update(digest);
    }
    h.update(&[storage.is_some() as u8, dialect.tag(), role as u8, test_path as u8])
        .update(b"goodfence/2\0native-extractor/2\0")
        .update(env!("CARGO_PKG_VERSION").as_bytes())
        .update(env!("GF_EXTRACTOR_REV").as_bytes());
    *h.finalize().as_bytes()
}

fn directory(admin: &Admin) -> Option<Dir> {
    let base = state_base(true).ok()?;
    let root = serde_json::to_vec(&admin.root.canonical_root_key().ok()?).ok()?;
    let name = blake3::hash(&root).to_hex();
    let dst = base.join("facts-cache").join(name.as_str());
    reject_git_ancestors(&dst).ok()?;
    // Check the nearest existing ancestor before creating any directories,
    // including when a drive alias points directly inside a linked checkout.
    let parent = dst.ancestors().find(|p| p.symlink_metadata().is_ok())?;
    let existing = crate::git::admin::anchor(parent).ok()?;
    let confined = |d: &Dir| custody::assert_confined(&d.canonical_root_key()?, &admin.forbidden);
    confined(&existing).ok()?;
    let mut dir = sys::create_private_dir(&base).ok()?;
    for part in ["facts-cache", name.as_str()] {
        confined(&dir).ok()?;
        dir = dir.create_private_child(part).ok()?;
        #[cfg(windows)]
        sys::inspect_win_acl_handle(&dir).ok()?.verify(true).ok()?;
    }
    confined(&dir).ok()?;
    reject_git_ancestors(dir.path()).ok()?;
    Some(dir)
}

#[derive(Default)]
struct Pack {
    index: Vec<u8>,
    data: Vec<u8>,
    idx_mtime_ns: i128,
    idx_change_time_ns: i128,
}

fn verified(mut bytes: Vec<u8>, magic: &[u8]) -> Option<Vec<u8>> {
    let n = bytes.len().checked_sub(32)?;
    if n < HEADER || !bytes.starts_with(magic) || blake3::hash(&bytes[..n]).as_bytes() != &bytes[n..] {
        return None;
    }
    bytes.truncate(n);
    Some(bytes)
}

fn record_hash(key: &[u8], bytes: &[u8]) -> Key {
    *blake3::Hasher::new()
        .update(key)
        .update(bytes)
        .finalize()
        .as_bytes()
}

impl Pack {
    fn generation(&self) -> Option<Key> {
        self.index.get(6..HEADER)?.try_into().ok()
    }

    fn read(dir: &Dir, previous: Option<Self>) -> Option<Self> {
        let limit = (HEADER + COUNT * ROW + 32) as u64;
        let (bytes, identity) = read_private_with_identity(dir, "facts.idx", limit).ok()?;
        let index = verified(bytes, b"GFKI01")?;
        if blake3::hash(&index[HEADER..]).as_bytes() != &index[6..HEADER]
            || !(index.len() - HEADER).is_multiple_of(ROW)
        {
            return None;
        }
        // Under the publish lock the generation identifies every verified
        // record. Only a different generation needs a fresh pack read.
        if let Some(old) = previous
            && old.generation().is_some_and(|g| g == index[6..HEADER])
        {
            return Some(old);
        }
        let budget = MAX.checked_sub(index.len() + 32)?;
        let data = verified(read_private(dir, "facts.pack", budget as u64).ok()?, b"GFKP01")?;
        if data[6..HEADER] != index[6..HEADER] {
            return None;
        }
        let mut last = None;
        let mut at = HEADER;
        for row in index[HEADER..].as_chunks::<ROW>().0 {
            let key = &row[..32];
            let off = u64::from_le_bytes(row[32..40].try_into().ok()?);
            let n = u32::from_le_bytes(row[40..44].try_into().ok()?) as usize;
            if last.replace(key).is_some_and(|k| k >= key)
                || off != (at + 4) as u64
                || data.get(at..at + 4)? != &row[40..44]
            {
                return None;
            }
            at += 4;
            let end = at.checked_add(n)?;
            if record_hash(key, data.get(at..end)?) != row[44..] {
                return None;
            }
            at = end;
        }
        if at != data.len() {
            return None;
        }
        Some(Self {
            index,
            data,
            idx_mtime_ns: identity.mtime_ns,
            idx_change_time_ns: identity.change_time_ns,
        })
    }

    fn rows(&self) -> &[[u8; ROW]] {
        self.index.get(HEADER..).unwrap_or_default().as_chunks().0
    }

    fn value(&self, row: &[u8; ROW]) -> &[u8] {
        // All ranges and framing were validated before publication to readers.
        let off = u64::from_le_bytes(row[32..40].try_into().unwrap()) as usize;
        let size = u32::from_le_bytes(row[40..44].try_into().unwrap()) as usize;
        &self.data[off..off + size]
    }

    fn get(&self, key: &Key) -> Option<&[u8]> {
        let rows = self.rows();
        let i = rows.binary_search_by(|row| row[..32].cmp(key)).ok()?;
        Some(self.value(&rows[i]))
    }
}

#[derive(Default)]
pub(crate) struct Cache {
    pub dir: Option<Dir>,
    old: Pack,
    pending: BTreeMap<Key, Vec<u8>>,
    size: usize,
}

impl Cache {
    pub fn open(admin: &Admin) -> Self {
        let dir = directory(admin);
        let old = dir
            .as_ref()
            .and_then(|dir| Pack::read(dir, None))
            .unwrap_or_default();
        Self {
            dir,
            old,
            ..Self::default()
        }
    }

    pub fn is_settled(&self, mtime_ns: i128, change_time_ns: i128) -> bool {
        mtime_ns < self.old.idx_mtime_ns && change_time_ns < self.old.idx_change_time_ns
    }

    pub fn get(&self, k: &Key, dialect: snapshot::LangDialect, r: FileRole) -> Option<Entry> {
        let snapshot::LangDialect::Source(d) = dialect else {
            return None;
        };
        decode(self.old.get(k)?, d, r)
    }

    pub fn add(&mut self, k: Key, entry: &Entry) {
        if self.dir.is_none() || self.pending.contains_key(&k) || self.pending.len() >= COUNT {
            return;
        }
        let bytes = encode(entry);
        let size = self.size + ROW + 4 + bytes.len();
        if size + 2 * (HEADER + 32) <= MAX {
            self.size = size;
            self.pending.insert(k, bytes);
        }
    }

    pub fn publish(self) -> Option<()> {
        let dir = self.dir.as_ref()?;
        if self.pending.is_empty() {
            return None;
        }
        // A cache write is optional even if opening its lock fails.
        let Ok(Some(_lock)) = dir.try_private_lock() else { return None };
        for entry in dir.read_dir_entries().unwrap_or_default() {
            if entry.kind == EntryKind::File && let Ok(name) = str::from_utf8(&entry.raw_name) && sys::is_left_behind(name) {
                let _ = dir.unlink_child(name);
            }
        }
        let previous = self.old.generation();
        let old = Pack::read(dir, Some(self.old)).unwrap_or_default();
        // Skip duplicate work by another writer. On an unchanged generation,
        // even identical facts may need a fresh index to settle a clock tie.
        if old.generation() != previous && self.pending.iter().all(|(k, v)| old.get(k) == Some(v)) {
            return None;
        }
        let mut records: BTreeMap<&[u8], &[u8]> =
            self.pending.iter().map(|(k, v)| (&k[..], &v[..])).collect();
        let mut used = 2 * (HEADER + 32) + records.values().map(|v| ROW + 4 + v.len()).sum::<usize>();
        for row in old.rows() {
            let bytes = old.value(row);
            let cost = ROW + 4 + bytes.len();
            if used + cost <= MAX && records.len() < COUNT && !records.contains_key(&row[..32]) {
                records.insert(&row[..32], bytes);
                used += cost;
            }
        }
        let mut idx = Vec::with_capacity(HEADER + records.len() * ROW + 32);
        let mut pack = Vec::with_capacity(used - HEADER - records.len() * ROW - 32);
        idx.extend(b"GFKI01");
        pack.extend(b"GFKP01");
        // A content-derived generation also makes identical publications idempotent.
        idx.resize(HEADER, 0);
        pack.resize(HEADER, 0);
        for (key, v) in records {
            let len = (v.len() as u32).to_le_bytes();
            pack.extend(len);
            idx.extend(key);
            idx.extend((pack.len() as u64).to_le_bytes());
            idx.extend(len);
            idx.extend(record_hash(key, v));
            pack.extend(v);
        }
        let generation = blake3::hash(&idx[HEADER..]);
        for file in [&mut pack, &mut idx] {
            file[6..HEADER].copy_from_slice(generation.as_bytes());
            file.extend(blake3::hash(file).as_bytes());
        }
        #[cfg(feature = "failpoints")]
        crate::failpoints::hit("facts_before_publish");
        sys::atomic_write_private(dir, "facts.pack", &pack).ok()?;
        #[cfg(feature = "failpoints")]
        crate::failpoints::hit("facts_pack_published");
        sys::atomic_write_private(dir, "facts.idx", &idx).ok()
    }
}

// Binary fields are length-delimited; never allocate from a declared count.
// The public serde representation deliberately omits statement tokens.
trait Field: Sized {
    fn put(&self, out: &mut Vec<u8>);
    fn read(input: &mut &[u8]) -> Option<Self>;
}
macro_rules! integer {
    ($t:ty) => {
        impl Field for $t {
            fn put(&self, o: &mut Vec<u8>) {
                o.extend(self.to_le_bytes());
            }
            fn read(b: &mut &[u8]) -> Option<Self> {
                Some(Self::from_le_bytes(
                    b.split_off(..size_of::<Self>())?.try_into().ok()?,
                ))
            }
        }
    };
}
integer!(u32);
integer!(u64);
impl Field for bool {
    fn put(&self, o: &mut Vec<u8>) {
        o.push(*self as u8);
    }
    fn read(b: &mut &[u8]) -> Option<Self> {
        match b.split_off_first()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}
impl Field for String {
    fn put(&self, o: &mut Vec<u8>) {
        (self.len() as u32).put(o);
        o.extend(self.as_bytes());
    }
    fn read(b: &mut &[u8]) -> Option<Self> {
        let n = u32::read(b)? as usize;
        Some(str::from_utf8(b.split_off(..n)?).ok()?.into())
    }
}
/// The bytes as they are, so that a check with a cache does not touch each token.
fn block<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = u32::read(b)? as usize;
    b.split_off(..n)
}
impl Field for Tokens {
    fn put(&self, o: &mut Vec<u8>) {
        (self.as_bytes().len() as u32).put(o);
        o.extend(self.as_bytes());
    }
    fn read(b: &mut &[u8]) -> Option<Self> {
        Self::from_bytes(block(b)?)
    }
}
impl Field for Arc<[u64]> {
    fn put(&self, o: &mut Vec<u8>) {
        ((self.len() * size_of::<u64>()) as u32).put(o);
        self.iter().for_each(|hash| hash.put(o));
    }
    fn read(b: &mut &[u8]) -> Option<Self> {
        let (hashes, []) = block(b)?.as_chunks() else { return None };
        Some(hashes.iter().map(|hash| u64::from_le_bytes(*hash)).collect())
    }
}
impl<T: Field> Field for Vec<T> {
    fn put(&self, o: &mut Vec<u8>) {
        (self.len() as u32).put(o);
        for v in self {
            v.put(o);
        }
    }
    fn read(b: &mut &[u8]) -> Option<Self> {
        let n = u32::read(b)? as usize;
        if n > b.len() / 4 {
            return None;
        }
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(T::read(b)?);
        }
        Some(out)
    }
}
macro_rules! fields {
    ($t:ty, $($name:ident),+) => {
        impl Field for $t {
            fn put(&self,o:&mut Vec<u8>){$(self.$name.put(o);)+}
            fn read(b:&mut &[u8])->Option<Self>{Some(Self{$($name:Field::read(b)?),+})}
        }
    }
}
impl Field for Option<u32> {
    fn put(&self, out: &mut Vec<u8>) {
        self.unwrap_or(u32::MAX).put(out);
    }
    fn read(input: &mut &[u8]) -> Option<Self> {
        let pos = u32::read(input)?;
        Some((pos != u32::MAX).then_some(pos))
    }
}

impl Field for ImportScope {
    fn put(&self, out: &mut Vec<u8>) {
        out.push(*self as u8);
    }
    fn read(input: &mut &[u8]) -> Option<Self> {
        use ImportScope::*;
        let tag = *input.split_off_first()?;
        [
            Module,
            Function,
            TypeChecking,
            Test,
            Dynamic,
            FromList,
            Computed,
            Include,
            UnknownFromList,
            LayerOnly,
        ]
        .into_iter()
        .find(|scope| *scope as u8 == tag)
    }
}

fields!(ModulePath, path, conditional);
fields!(Meaning, spec, is_local);
fields!(
    ImportKind, name, scope, uncertain, argument, alias, meanings, local_type, local_in_file, meanings_in_file, graph_only, position, region, paths, in_block, is_public, in_expansion
);
fields!(ImportFact, raw_spec, kind, line, is_type_only);
fields!(snapshot::DirectiveFact, reproducer, identity, lines, shared);
impl Field for DirectiveFact {
    fn put(&self, out: &mut Vec<u8>) {
        self.kind.put(out);
        self.rule.put(out);
        self.line.put(out);
        self.end_line.put(out);
        let (frame, display) = snapshot::DirectiveFact::split(self);
        display.to_owned().put(out);
        (!frame.is_empty()).put(out);
        if !frame.is_empty() {
            snapshot::DirectiveFact::read(self).put(out);
        }
    }
    fn read(input: &mut &[u8]) -> Option<Self> {
        let mut raw = Self {
            kind: Field::read(input)?,
            rule: Field::read(input)?,
            line: Field::read(input)?,
            end_line: Field::read(input)?,
            detail: Field::read(input)?,
        };
        if bool::read(input)? {
            <snapshot::DirectiveFact as Field>::read(input)?.attach(&mut raw);
        }
        Some(raw)
    }
}
fields!(ParseErrorFact, cause, line, rule, detail);
fields!(IgnoreFact, line, tool, codes, whole, group, over, end);
fields!(Range, tool, code, from, end);
fields!(Reach, ranges, code, is_made);
fields!(RustNames, items, said, is_open);
impl<A: Field, B: Field> Field for (A, B) {
    fn put(&self, out: &mut Vec<u8>) {
        self.0.put(out);
        self.1.put(out);
    }
    fn read(input: &mut &[u8]) -> Option<Self> {
        Some((Field::read(input)?, Field::read(input)?))
    }
}
fields!(GuttedHit, fn_name, kind, line, snippet, skipped);
fields!(TestFact, name, line, asserts, skipped, explained, no_reason, guarded, tokens, body);
fields!(TestIntegrityFacts, active_tests, assert_calls, gutted, active_names, tests, unread, marks, helpers);
fields!(Statement, key, weight, tokens);
fields!(
    BodyFact,
    symbol,
    start_line,
    end_line,
    statement_count,
    body_tokens,
    clone_weight,
    body_digest,
    seed_hashes,
    statements
);

pub(crate) struct Entry {
    pub digest: Key,
    pub size: u32,
    pub facts: FileFacts,
    pub offsets: Vec<u32>,
    pub declarations: Vec<u8>,
}

fn encode(e: &Entry) -> Vec<u8> {
    let f = &e.facts;
    let mut out = e.digest.to_vec();
    e.size.put(&mut out);
    out.extend([f.dialect as u8, f.role as u8]);
    f.content_sha256.put(&mut out);
    f.decode_mode.put(&mut out);
    f.line_count.put(&mut out);
    f.token_count.put(&mut out);
    f.bodies.put(&mut out);
    f.imports.put(&mut out);
    f.directives.put(&mut out);
    f.errors.put(&mut out);
    f.ignores.put(&mut out);
    f.reach.put(&mut out);
    f.names.put(&mut out);
    f.test_integrity.put(&mut out);
    e.offsets.put(&mut out);
    out.extend(&e.declarations);
    out
}

fn decode(mut b: &[u8], dialect: LangDialect, role: FileRole) -> Option<Entry> {
    let digest = b.split_off(..32)?.try_into().ok()?;
    let size = u32::read(&mut b)?;
    if size > 64 << 20 || b.split_off(..2)? != [dialect as u8, role as u8] {
        return None;
    }
    let facts = FileFacts {
        raw_path: String::new(),
        dialect,
        role,
        content_sha256: Field::read(&mut b)?,
        decode_mode: Field::read(&mut b)?,
        line_count: Field::read(&mut b)?,
        token_count: Field::read(&mut b)?,
        bodies: Field::read(&mut b)?,
        imports: Field::read(&mut b)?,
        directives: Field::read(&mut b)?,
        errors: Field::read(&mut b)?,
        ignores: Field::read(&mut b)?,
        reach: Field::read(&mut b)?,
        names: Field::read(&mut b)?,
        test_integrity: Field::read(&mut b)?,
    };
    let offsets = Vec::<u32>::read(&mut b)?;
    if offsets.len() != facts.imports.len()
        || facts.content_sha256.len() != 64
        || !facts.content_sha256.bytes().all(|c| c.is_ascii_hexdigit())
        || facts
            .bodies
            .iter()
            .any(|body| !body.valid_stream(&body.statements))
    {
        return None;
    }
    Some(Entry {
        digest,
        size,
        facts,
        offsets,
        declarations: b.to_vec(),
    })
}

#[cfg(test)]
#[path = "../../../tests/ng/K/unit.rs"]
mod tests;
