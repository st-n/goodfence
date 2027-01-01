#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt;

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

/// The folders of a project that choose no program for a command on it. `None`: the project has no files of its own or is
/// damaged, so only the usual places of the system give programs. Nobody can read the list, so that answer stays.
pub struct Closed(Option<Vec<CanonicalRootKey>>);

impl Closed {
    pub fn new(folders: Option<Vec<CanonicalRootKey>>) -> Self {
        Self(folders)
    }

    pub fn and(&self, more: &[CanonicalRootKey]) -> Self {
        Self(self.0.as_ref().map(|folders| [folders, more].concat()))
    }

    /// The folders that a program has to lie outside of. `None`: it may not start at all.
    pub fn around(&self, is_usual: bool) -> Option<&[CanonicalRootKey]> {
        self.0.as_deref().or(is_usual.then_some(&[]))
    }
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
    /// The policy files are wrong. `check` reports this as a finding (exit 1), as the Python CLI does.
    InvalidPolicy,
    UnsafePathName,
    CorruptGitObject,
    ConcurrentChurn,
    SnapshotMismatch,
    UnsupportedOnPlatform,
    IoRefusal,
}

/// The code of the refusal of something that belongs to another user.
pub(crate) const OTHER_OWNER: &str = "goodfence-root-owner";

/// The code of a refusal by the system: this user has no right to open or to look up something.
pub(crate) const NO_ACCESS: &str = "goodfence-io-access";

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

/// A path that a check could not look into, and why. `new`: the checked change added or touched it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unreadable {
    pub path: String,
    /// What the check saw there. Of a folder nobody knows what is in it.
    pub kind: EntryKind,
    pub reason: String,
    pub new: bool,
}

pub type FenceResult<T> = Result<T, FenceError>;

/// Rules that no waiver may silence.
pub fn non_waivable(rule: &str) -> bool {
    let key = rule.strip_prefix("goodfence-").unwrap_or(rule);
    ["policy-", "lease-", "lockfile-", "variant-"]
        .iter()
        .any(|prefix| key.starts_with(prefix))
        || matches!(
            key,
            "test-skip-added"
                | "test-gutted"
                | "test-surface-dropped"
                | "test-oracle-touched"
                | "test-unexecuted"
                | "gate-bypass-added"
                | "ci-gate-removed"
                | "ci-required-missing"
                | "script-suppression-widened"
                | "parse-limit"
                | "bare-cr"
                | "layer-integrity"
                | "layer-input-integrity"
                | "layer-debt-stale"
                | "waiver-expired"
                | "baseline-invalid"
                | "bootstrap-inconsistent"
                | "detector-migration"
        )
}

/// A finding of a module that does not know the policy. [`crate::authority::Finding`] is made from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// Whether it fails the check. Else it is a warning.
    pub blocks: bool,
    pub rule: String,
    pub file: String,
    pub line: u32,
    pub symbol: String,
    pub expected: String,
    pub actual: String,
    pub detail: String,
    pub anchor: String,
}
