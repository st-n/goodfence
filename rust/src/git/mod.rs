#![forbid(unsafe_code)]
//! Handle-relative Git readers. No discovery via ambient Git settings.

pub(crate) mod admin;
pub(crate) mod index;
pub(crate) mod merge;
pub(crate) mod pack;
pub(crate) mod raw;
pub(crate) mod status;

use crate::{custody, sys};
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult as Result, FileIdentity};
use gix_hash::{Kind as Hash, ObjectId as Id};
use gix_object::Kind;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
pub(crate) use sys::{SafeDirHandle as Dir, SafeFileHandle as File};

const MAX: usize = 64 * 1024 * 1024;
const LINK: u32 = 0o160000;

pub(crate) fn invalid() -> FenceError {
    FenceError::new(ErrorKind::CorruptGitObject, "goodfence-lease-invalid", "invalid Git data or limit exceeded")
}

pub(crate) fn churn() -> FenceError {
    FenceError::new(ErrorKind::ConcurrentChurn, "goodfence-lease-invalid", "generation changed")
}

fn check(valid: bool) -> Result<()> {
    if valid { Ok(()) } else { Err(invalid()) }
}

fn utf(bytes: &[u8]) -> Result<&str> {
    str::from_utf8(bytes).map_err(|_| invalid())
}

fn oid(hex: &[u8], hash: Hash) -> Result<Id> {
    check(hex.len() == hash.len_in_bytes() * 2)?;
    Id::from_hex(hex).map_err(|_| invalid())
}

fn checked(data: &[u8], hash: Hash) -> Result<&[u8]> {
    let (body, tail) = data.split_at(data.len().checked_sub(hash.len_in_bytes()).ok_or_else(invalid)?);
    let mut digest = gix_hash::hasher(hash);
    digest.update(body);
    check(digest.try_finalize().map_err(|_| invalid())?.as_slice() == tail)?;
    Ok(body)
}

pub(crate) fn entry(dir: &Dir, name: &str) -> Result<Option<crate::types::DirEntryMeta>> {
    Ok(dir.read_dir_entries()?.into_iter().find(|e| e.raw_name == name.as_bytes()))
}

fn descend(dir: &Dir, path: &str) -> Result<Dir> {
    let mut parts = path.split('/');
    let mut at = dir.open_child_dir(parts.next().ok_or_else(invalid)?)?;
    for part in parts {
        at = at.open_child_dir(part)?;
    }
    Ok(at)
}

pub(crate) fn read(
    dir: &Dir,
    path: &str,
    expected: Option<&FileIdentity>,
    limit: u64,
) -> Result<(Vec<u8>, FileIdentity)> {
    let parent;
    let (dir, name) = if let Some((prefix, name)) = path.rsplit_once('/') {
        parent = descend(dir, prefix)?;
        (&parent, name)
    } else {
        (dir, path)
    };
    let (file, id) = dir.open_child_file(name, expected)?;
    let data = file.read_all_bounded(limit)?;
    if data.1 != id || expected.is_some_and(|e| e != &id) {
        return Err(churn());
    }
    Ok(data)
}

/// The target of the symlink at `path`, read with the same no-follow `readlinkat` the scanner used to record it.
pub(crate) fn read_link(dir: &Dir, path: &str) -> Result<Vec<u8>> {
    let parent;
    let (dir, name) = if let Some((prefix, name)) = path.rsplit_once('/') {
        parent = descend(dir, prefix)?;
        (&parent, name)
    } else {
        (dir, path)
    };
    Ok(dir.readlink_child(name)?.into_os_string().into_string().map_err(|_| invalid())?.into_bytes())
}

pub(crate) fn optional(dir: &Dir, path: &str, limit: u64) -> Result<Option<Vec<u8>>> {
    optional_pinned(dir, path, limit, &mut blake3::Hasher::new())
}

fn optional_pinned(dir: &Dir, path: &str, limit: u64, sig: &mut blake3::Hasher) -> Result<Option<Vec<u8>>> {
    let mut parent = None;
    let mut parts = path.split('/').peekable();
    while let Some(name) = parts.next() {
        custody::validate_repo_path_component(name)?;
        let here = parent.as_ref().unwrap_or(dir);
        let Some(meta) = entry(here, name)? else { return Ok(None) };
        if parts.peek().is_none() {
            let (bytes, id) = read(here, name, Some(&meta.identity), limit)?;
            frame(sig, &serde_json::to_vec(&id).map_err(|_| invalid())?);
            frame(sig, &bytes);
            return Ok(Some(bytes));
        }
        parent = Some(here.open_child_dir(name)?);
    }
    Err(invalid())
}

pub(crate) fn frame(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_be_bytes()).update(bytes);
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Leaf {
    pub mode: u32,
    pub oid: String,
}

impl Leaf {
    fn new(mode: u32, id: Id) -> Result<Self> {
        check(matches!(mode, 0o100644 | 0o100755 | 0o120000 | LINK) && !id.is_null())?;
        Ok(Self { mode, oid: id.to_string() })
    }
}

pub(crate) type Tree = BTreeMap<String, Leaf>;

#[cfg(all(test, unix, feature = "failpoints"))]
#[path = "../../../tests/ng/L/oracle.rs"]
mod oracle;

// Pin the complete byte stream, retaining only branch names and explicit lookups.
#[derive(Default)]
pub(crate) struct Packed {
    pub names: BTreeMap<String, String>,
    signature: [u8; 32],
}

impl Packed {
    pub fn load(common: &Dir, requested: &str) -> Result<Self> {
        let mut packed = Self::default();
        let Some(meta) = entry(common, "packed-refs")? else {
            return Ok(packed);
        };
        let (file, id) = common.open_child_file("packed-refs", Some(&meta.identity))?;
        check(id.size <= 256 << 20)?;
        let mut hash = blake3::Hasher::new();
        frame(&mut hash, &serde_json::to_vec(&id).map_err(|_| invalid())?);
        let mut offset = 0;
        let mut buf = vec![0; 65536];
        let mut line = Vec::new();
        let mut branches = 0;
        while offset < id.size {
            let n = file.read_at(offset, &mut buf)?;
            check(n != 0)?;
            offset += n as u64;
            hash.update(&buf[..n]);
            for part in buf[..n].split_inclusive(|&b| b == b'\n') {
                line.extend_from_slice(part);
                check(line.len() <= 8192)?;
                if !line.ends_with(b"\n") {
                    continue;
                }
                if !line.starts_with(b"#")
                    && !line.starts_with(b"^")
                    && let Some(split) = line.iter().position(|&b| b == b' ')
                {
                    let raw = &line[split + 1..line.len() - 1];
                    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
                    let branch = raw.starts_with(b"refs/heads/") || raw.starts_with(b"refs/remotes/");
                    if branch || raw == requested.as_bytes() {
                        branches += usize::from(branch);
                        if branches > 100_000 {
                            return Err(FenceError::new(
                                ErrorKind::UnsafeConfig,
                                "goodfence-pre-push",
                                "too many branch refs",
                            ));
                        }
                        check(
                            packed
                                .names
                                .insert(utf(raw)?.into(), utf(&line[..split])?.into())
                                .is_none(),
                        )?;
                    }
                }
                line.clear();
            }
        }
        check(line.is_empty() && offset == id.size && file.identity()? == id)?;
        packed.signature = *hash.finalize().as_bytes();
        Ok(packed)
    }
}
