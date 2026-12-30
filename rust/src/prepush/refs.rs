#![forbid(unsafe_code)]
//! Pure pre-push stdin ref-update parser.

use gix_hash::{Kind, ObjectId};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Create,
    Update,
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefUpdate {
    pub new: ObjectId,
    pub remote: Vec<u8>,
    pub old: Option<ObjectId>,
    pub change: Change,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefError {
    pub code: &'static str,
    pub message: String,
}

impl fmt::Display for RefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for RefError {}

pub(crate) const MAX_BYTES: usize = 16 << 20;
const MAX_PENDING: usize = 65_536;

fn error(code: &'static str) -> RefError {
    RefError {
        code,
        message: "invalid pre-push input".into(),
    }
}

pub(crate) fn valid_ref(name: &[u8]) -> bool {
    name.starts_with(b"refs/")
        && !name.ends_with(b".")
        && !name.windows(2).any(|s| s == b".." || s == b"@{")
        && !name
            .iter()
            .any(|c| c.is_ascii_control() || b" ~^:?*[\\".contains(c))
        && name
            .split(|c| *c == b'/')
            .all(|s| !s.is_empty() && !s.starts_with(b".") && !s.ends_with(b".lock"))
}

pub fn parse(input: &[u8], format: Kind) -> Result<Vec<RefUpdate>, RefError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    if input.len() > MAX_BYTES {
        return Err(error("too-large"));
    }
    let lines = input
        .strip_suffix(b"\n")
        .ok_or_else(|| error("truncated"))?;
    let id = |s: &[u8]| {
        if s.len() != format.len_in_hex() || s.iter().any(u8::is_ascii_uppercase) {
            return Err(error("oid"));
        }
        ObjectId::from_hex(s).map_err(|_| error("oid"))
    };
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut pending = 0;
    for line in lines.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > 8192 || line.iter().any(u8::is_ascii_control) {
            return Err(error("line"));
        }
        let mut fields = line.rsplitn(4, |b| *b == b' ');
        let mut field = || {
            fields
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| error("fields"))
        };
        let old = id(field()?)?;
        let remote = field()?;
        let new = id(field()?)?;
        let local = field()?;
        if local.trim_ascii().is_empty() || !valid_ref(remote) || !seen.insert(remote) {
            return Err(error("ref"));
        }
        if (local == b"(delete)") != new.is_null() {
            return Err(error("deletion"));
        }
        if !new.is_null() && new == old {
            continue;
        }
        // Notes are validated but never scheduled for evaluation.
        if !remote.starts_with(b"refs/notes/") {
            pending += 1;
            if pending > MAX_PENDING {
                return Err(error("too-many"));
            }
        }
        out.push(RefUpdate {
            new,
            remote: remote.to_vec(),
            old: (!old.is_null()).then_some(old),
            change: if new.is_null() {
                Change::Delete
            } else if old.is_null() {
                Change::Create
            } else {
                Change::Update
            },
        });
    }
    Ok(out)
}
