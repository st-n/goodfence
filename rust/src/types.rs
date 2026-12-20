#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt;

pub type OidBytes = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HashKind {
    Sha1,
    Sha256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObjectId {
    pub kind: HashKind,
    pub bytes: OidBytes,
}

impl ObjectId {
    pub fn len_bytes(&self) -> usize {
        match self.kind {
            HashKind::Sha1 => 20,
            HashKind::Sha256 => 32,
        }
    }

    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(self.len_bytes() * 2);
        for b in &self.bytes[..self.len_bytes()] {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
}

/// Cross-platform stable file identity (volume + 128-bit NTFS FileId or Unix dev/ino).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileIdentity {
    pub volume_id: u128,
    pub file_id: u128,
    pub change_time_ns: i128,
    pub mtime_ns: i128,
    pub size: u64,
    pub mode: u32,
}

/// Canonicalized volume identity for SEC-03 same-volume alias confinement.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CanonicalRootKey {
    pub volume_guid: String,
    pub components: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    ReparseCloud,
    ReparseMountPoint, // Includes directory junctions, which carry the same NT tag.
    ReparseOther,
    Special,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntryMeta {
    pub raw_name: Vec<u8>,
    pub kind: EntryKind,
    pub reparse_tag: u32,
    pub identity: FileIdentity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    CustodyEscape,
    ForbiddenAlias,
    UnsafeAcl,
    UnsafeConfig,
    UnsafePathName,
    CorruptGitObject,
    ConcurrentChurn,
    SnapshotMismatch,
    UnsupportedOnPlatform,
    IoRefusal,
}

#[derive(Clone, Debug)]
pub struct FenceError {
    pub kind: ErrorKind,
    pub code: &'static str,
    pub message: String,
}

impl FenceError {
    pub fn new(kind: ErrorKind, code: &'static str, message: impl Into<String>) -> Self {
        Self { kind, code, message: message.into() }
    }
}

impl fmt::Display for FenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for FenceError {}

pub type FenceResult<T> = Result<T, FenceError>;
