#![forbid(unsafe_code)]
//! Handle-relative Git readers. No discovery via ambient Git settings. Only `prospective` and `review::source` start Git, and
//! `admin` where another account owns the repository.

pub(crate) mod admin;
pub(crate) mod belonging;
pub(crate) mod convert;
pub(crate) mod index;
pub(crate) mod merge;
pub(crate) mod pack;
pub(crate) mod prospective;
pub(crate) mod raw;
pub(crate) mod status;
pub(crate) mod user;

#[cfg(test)]
mod against_git;

use crate::{custody, custody::open::{Custody, Role, What}, sys};
use crate::custody::paths::HELD;
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult as Result, FileIdentity};
use gix_hash::{Kind as Hash, ObjectId as Id};
use gix_object::Kind;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
pub(crate) use sys::{SafeDirHandle as Dir, SafeFileHandle as File};

pub(crate) const MAX: usize = 64 * 1024 * 1024;
const LINK: u32 = 0o160000;

const INVALID: &str = "invalid Git data or limit exceeded";
pub(crate) use custody::open::{churn, entry, gone};
use custody::open::{CHANGED, identity_now};
const UNSUPPORTED: &str = "unsupported Git administration or configuration";

pub(crate) fn invalid() -> FenceError {
    FenceError::new(ErrorKind::CorruptGitObject, "goodfence-lease-invalid", INVALID)
}

/// The way out where Git's own data is damaged.
const FSCK: &str = "`git fsck --full` shows the damage; fetch or clone again";

trait About {
    /// Names the file or object that a general refusal is about, and a way out. A reason that already names it stays.
    fn about(self, what: impl FnOnce() -> String, way: &str) -> Self;
}

impl<T> About for Result<T> {
    fn about(self, what: impl FnOnce() -> String, way: &str) -> Self {
        self.map_err(|e| {
            let message = match e.message.as_str() {
                // It names the very file or folder, and no other way helps than the right to open it.
                _ if e.code == crate::types::NO_ACCESS => return e,
                CHANGED => format!("{} changed during the check: run it again", what()),
                INVALID | UNSUPPORTED => format!("cannot read {}: {way}", what()),
                old if old.starts_with(HELD) => format!("cannot read {}: {old}", what()),
                old if e.kind == ErrorKind::IoRefusal && !old.starts_with("cannot read ") => {
                    format!("cannot read {} ({old}): {way}", what())
                }
                _ => return e,
            };
            FenceError { message, ..e }
        })
    }
}

/// A repository state that native cannot decide. The message names the cause and a way out.
pub(crate) fn undecided(message: impl Into<String>) -> FenceError {
    FenceError::new(ErrorKind::CorruptGitObject, "goodfence-lease-invalid", message)
}

pub(crate) const OBJECT_MISSING: &str = "goodfence-object-missing";
pub(crate) const TOO_LARGE: &str = "goodfence-object-too-large";

fn sized(size: u64) -> Result<()> {
    if size <= MAX as u64 {
        return Ok(());
    }
    Err(FenceError::new(ErrorKind::CorruptGitObject, TOO_LARGE, "an object is larger than 64 MiB"))
}

/// How a name that is not UTF-8 appears here: each odd byte as `\xNN`, so that it can be compared and named, and so that
/// two of them never look the same. The bytes of a character that hides or turns the text around, and of a backslash,
/// appear so too. No other name has a backslash.
pub(crate) fn shown(raw: &[u8]) -> Cow<'_, str> {
    let hides = |c: char| c == '\\' || custody::paths::is_bidi(c);
    if let Ok(name) = str::from_utf8(raw) && !name.contains(hides) {
        return name.into();
    }
    let escape = |out: &mut String, bytes: &[u8]| out.extend(bytes.iter().map(|byte| format!("\\x{byte:02x}")));
    let mut out = String::with_capacity(raw.len() + 8);
    for chunk in raw.utf8_chunks() {
        for c in chunk.valid().chars() {
            if hides(c) { escape(&mut out, c.encode_utf8(&mut [0; 4]).as_bytes()) } else { out.push(c) }
        }
        escape(&mut out, chunk.invalid());
    }
    out.into()
}

/// The name of a branch or tag. No name of Git has a backslash, so one that is not UTF-8 is never taken for another, and
/// whoever has to read every branch finds it with [`is_odd`].
fn ref_name(raw: &[u8]) -> Cow<'_, str> {
    str::from_utf8(raw).map_or_else(|_| shown(raw), Cow::Borrowed)
}

/// The bytes behind `shown`, where every backslash begins a byte. The rules of Git are about these.
fn raw_name(shown: &str) -> Cow<'_, [u8]> {
    if !is_odd(shown) {
        return shown.as_bytes().into();
    }
    let mut parts = shown.split("\\x");
    let mut out = parts.next().unwrap_or_default().as_bytes().to_vec();
    for part in parts {
        let (byte, rest) = part.split_at_checked(2).unwrap_or(("", part));
        out.extend(u8::from_str_radix(byte, 16).ok());
        out.extend(rest.as_bytes());
    }
    out.into()
}

/// Where a path from `shown` lies on the disk.
fn on_disk(root: &Path, path: &str) -> PathBuf {
    #[cfg(unix)]
    return root.join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&raw_name(path)));
    #[cfg(not(unix))]
    root.join(&*String::from_utf8_lossy(&raw_name(path)))
}

/// Opens a folder by its name from `shown`. Windows opens none with a hidden character, a colon or the name of a device.
fn open_dir(dir: &Dir, name: &str) -> Result<Dir> {
    #[cfg(unix)]
    if is_odd(name) {
        return dir.listed_folder(&raw_name(name));
    }
    dir.open_child_dir(name)
}

pub(crate) const ODD_NAME: &str = "its name is not UTF-8, or has a hidden character or a backslash: rename it";

pub(crate) fn is_odd(path: &str) -> bool {
    path.contains('\\')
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

fn descend(dir: &Dir, path: &str) -> Result<Dir> {
    let mut parts = path.split('/');
    let mut at = open_dir(dir, parts.next().ok_or_else(invalid)?)?;
    for part in parts {
        at = open_dir(&at, part)?;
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
    // Only a file that was listed has an expected state.
    Custody::of(Role::Read).read(dir, name, What::Kept, expected, limit)
        .map(|(said, id)| (said.into_bytes(), id))
        .map_err(|e| if expected.is_some() { gone(dir, name, e) } else { e })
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
    Ok(dir.link_text(name)?.into_os_string().into_encoded_bytes())
}

/// The target of a link that the index names, also where Git writes it into a plain file (`core.symlinks`).
/// The caller compares the digest, so it does not matter that somebody can put one in the place of the other.
pub(crate) fn link_target(dir: &Dir, path: &str) -> Result<Vec<u8>> {
    read(dir, path, None, MAX as u64).map(|(bytes, _)| bytes).or_else(|_| read_link(dir, path))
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
            let (bytes, id) = read(here, name, Some(&meta.identity), limit).map_err(|e| gone(here, name, e))?;
            frame(sig, &serde_json::to_vec(&id).map_err(|_| invalid())?);
            frame(sig, &bytes);
            return Ok(Some(bytes));
        }
        parent = Some(here.open_child_dir(name).map_err(|e| gone(here, name, e))?);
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
        Self::read(common, requested).about(|| "`.git/packed-refs`".into(), FSCK)
    }

    fn read(common: &Dir, requested: &str) -> Result<Self> {
        let mut packed = Self::default();
        let Some(meta) = entry(common, "packed-refs")? else {
            return Ok(packed);
        };
        let (file, id) = Custody::of(Role::Read).file(common, "packed-refs", What::Kept, Some(&meta.identity))?;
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
                        check(packed.names.insert(ref_name(raw).into(), utf(&line[..split])?.into()).is_none())?;
                    }
                }
                line.clear();
            }
        }
        // `git pack-refs` puts a new file in the place of this one.
        if file.identity()? != id {
            return Err(churn());
        }
        check(line.is_empty() && offset == id.size)?;
        packed.signature = *hash.finalize().as_bytes();
        Ok(packed)
    }
}
