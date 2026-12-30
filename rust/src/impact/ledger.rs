//! The file with every episode of this machine. Everything that could name a project is a salted hash.
use super::state::{read_private, refuse};
use crate::{
    sys::{self, SafeDirHandle, StateLock, WriteBudget},
    types::FenceResult,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    hash::{BuildHasher, Hasher},
    time::Instant,
};

pub(super) const LEDGER: &str = "episodes.json";
pub(super) const SALT: &str = "salt";
/// Open episodes. Above it the one that was not seen for the longest time is evicted.
pub(super) const OPEN_MAX: usize = 512;
/// Episodes with an end. Above it the oldest are dropped.
const CLOSED_MAX: usize = 2048;
/// Findings of one repository that are remembered as left out.
pub(super) const LEFT_OUT_MAX: usize = 4096;
const LEDGER_CAP: u64 = 8 << 20;
const DAY: i64 = 86_400;
/// An episode that nobody saw for so long is expired, and one that ended longer ago does not open again.
pub(super) const FORGET: i64 = 14 * DAY;
const KEPT: i64 = 366 * DAY;

/// The first 16 characters of `sha256(salt, value)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Mark([u8; 16]);

impl Mark {
    pub(super) fn bytes(self) -> [u8; 16] {
        self.0
    }
}

impl From<Mark> for String {
    fn from(mark: Mark) -> Self {
        mark.0.iter().map(|&b| char::from(b)).collect()
    }
}

impl TryFrom<String> for Mark {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let bytes = <[u8; 16]>::try_from(text.as_bytes()).map_err(|_| "a mark has 16 characters")?;
        if bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) { Ok(Self(bytes)) } else { Err("a mark is hexadecimal") }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Salt(Vec<u8>);

impl Salt {
    pub fn read(dir: &SafeDirHandle) -> FenceResult<Option<Self>> {
        let Some(raw) = read_private(dir, SALT, 65)? else { return Ok(None) };
        if raw.len() != 65 || !raw[..64].iter().all(u8::is_ascii_hexdigit) {
            return Err(refuse("goodfence-impact-salt", "invalid salt of the local history; `goodfence impact --reset-local` removes it"));
        }
        Ok(Some(Self(raw)))
    }

    /// The salt of this machine, made if there is none.
    pub fn read_or_make(dir: &SafeDirHandle, _lock: &StateLock<'_>, deadline: Instant) -> FenceResult<Self> {
        if let Some(salt) = Self::read(dir)? {
            return Ok(salt);
        }
        // The standard library seeds each `RandomState` from the random source of the system.
        let mut random = Sha256::new();
        for _ in 0..4 {
            random.update(std::collections::hash_map::RandomState::new().build_hasher().finish().to_le_bytes());
        }
        let raw = format!("{}\n", hex(&random.finalize())).into_bytes();
        sys::atomic_write_private_with(dir, SALT, &raw, WriteBudget::Until(deadline))?;
        Ok(Self(raw))
    }

    /// `kind` keeps equal texts of different kinds apart.
    pub fn mark(&self, kind: &str, parts: &[&[u8]]) -> Mark {
        let mut hash = Sha256::new();
        for part in [self.0.as_slice(), kind.as_bytes()].iter().chain(parts) {
            hash.update((part.len() as u64).to_le_bytes());
            hash.update(part);
        }
        let mut mark = [0; 16];
        mark.copy_from_slice(&hex(&hash.finalize()[..8]).into_bytes());
        Mark(mark)
    }

    /// One mark for each folder above the file and one for the file. So a later run finds the file again without its name.
    pub fn route(&self, path: &str) -> Vec<Mark> {
        let ends = path.match_indices('/').map(|(at, _)| at).chain([path.len()]);
        ends.map(|end| self.path(&path[..end])).collect()
    }

    pub fn path(&self, path: &str) -> Mark {
        self.mark("path", &[path.as_bytes()])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum End {
    Open,
    /// The file is there, was edited, and the finding is gone.
    Repaired,
    /// Gone with the file or with the whole change, or without an edit.
    Removed,
    /// A person let it through.
    Approved,
    /// Nobody saw it for 14 days.
    Expired,
    /// Left out to stay below the limit of the store.
    Evicted,
}

/// Which kind of run saw a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Seen {
    Check,
    Stop,
    Push,
    /// A push to the target branch.
    Target,
}

/// Where a finding was seen last.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sighting {
    pub tree: Mark,
    /// `None` without a branch.
    pub branch: Option<Mark>,
    pub commit: Mark,
    /// Whether `commit` has the file as it was seen, so that the finding is in the history and not only in a folder.
    pub committed: bool,
    /// `None` if there was no such file.
    pub content: Option<Mark>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Row {
    pub repo: Mark,
    pub rule: String,
    /// File, symbol and the number among equal ones.
    pub anchor: Mark,
    pub symbol: Mark,
    pub route: Vec<Mark>,
    pub at: Sighting,
    pub first: i64,
    pub last: i64,
    pub ended: Option<i64>,
    pub runs: u32,
    pub end: End,
    pub seen: BTreeSet<Seen>,
}

impl Row {
    /// One more run that lists the finding, also as an approved one.
    pub fn see(&mut self, seen: Seen, now: i64) {
        self.last = now;
        self.runs = self.runs.saturating_add(1);
        self.seen.insert(seen);
    }

    pub fn close(&mut self, end: End, now: i64) {
        (self.end, self.ended) = (end, Some(now));
    }
}

/// The findings of one repository that got no episode, because one run would push out those of all others.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LeftOut {
    pub repo: Mark,
    pub count: u64,
    last: i64,
    /// When each was seen last. A later run must not take it for a new one.
    known: BTreeMap<Mark, i64>,
    /// When a run had more of them than `known` can hold. Until that is forgotten, nobody can tell which one is new.
    full: Option<i64>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ledger {
    schema: u32,
    pub rows: Vec<Row>,
    #[serde(default)]
    pub left_out: Vec<LeftOut>,
}

impl Ledger {
    const SCHEMA: u32 = 2;

    /// A file that cannot be read is an error, so that nobody writes over it.
    pub fn read(dir: &SafeDirHandle) -> FenceResult<Self> {
        let Some(raw) = read_private(dir, LEDGER, LEDGER_CAP)? else { return Ok(Self { schema: Self::SCHEMA, rows: vec![], left_out: vec![] }) };
        serde_json::from_slice::<Self>(&raw).ok().filter(|ledger| ledger.schema == Self::SCHEMA).ok_or_else(|| {
            refuse("goodfence-impact-ledger", "the local history cannot be read; `goodfence impact --reset-local` removes it")
        })
    }

    pub fn write(&self, dir: &SafeDirHandle, deadline: Instant) -> FenceResult<()> {
        let mut raw = serde_json::to_vec(self).map_err(|e| refuse("goodfence-impact-ledger", &e.to_string()))?;
        raw.push(b'\n');
        if raw.len() as u64 > LEDGER_CAP {
            return Err(refuse("goodfence-impact-ledger", "the local history is too large"));
        }
        sys::atomic_write_private_with(dir, LEDGER, &raw, WriteBudget::Until(deadline))
    }

    pub fn expire(&mut self, now: i64) {
        for row in self.rows.iter_mut().filter(|row| row.end == End::Open && now - row.last >= FORGET) {
            row.close(End::Expired, row.last + FORGET);
        }
        // An expired episode can open again for as long.
        let recent = |last: i64| now - last <= 2 * FORGET;
        for entry in &mut self.left_out {
            entry.known.retain(|_, last| recent(*last));
            entry.full = entry.full.filter(|last| recent(*last));
        }
        self.left_out.retain(|entry| now - entry.last <= KEPT);
    }

    /// Whether a finding without an episode was already left out, or `None` if it gets one.
    pub fn leave_out(&mut self, repo: Mark, finding: Mark, room: bool, now: i64) -> Option<bool> {
        let entry = match self.left_out.iter().position(|entry| entry.repo == repo) {
            Some(at) => &mut self.left_out[at],
            None if room => return None,
            None => self.left_out.push_mut(LeftOut { repo, count: 0, last: now, known: BTreeMap::new(), full: None }),
        };
        let known = entry.known.contains_key(&finding);
        if !known && room && entry.full.is_none() {
            return None;
        }
        entry.last = now;
        if known || entry.known.len() < LEFT_OUT_MAX {
            entry.known.insert(finding, now);
            entry.count += u64::from(!known);
        } else {
            entry.full = Some(now);
        }
        Some(known)
    }

    pub fn is_open_in(&self, repo: Mark) -> bool {
        self.rows.iter().any(|row| row.repo == repo && row.end == End::Open)
    }

    /// Keeps the file below its limits.
    pub fn trim(&mut self, now: i64) {
        self.rows.sort_by_key(|row| (row.end != End::Open, row.ended.unwrap_or(row.last), row.anchor));
        let open = self.rows.iter().filter(|row| row.end == End::Open).count();
        for row in &mut self.rows[..open.saturating_sub(OPEN_MAX)] {
            row.close(End::Evicted, now);
        }
        self.rows.sort_by_key(|row| (row.end != End::Open, row.ended.unwrap_or(row.last), row.anchor));
        let open = open.min(OPEN_MAX);
        let extra = (self.rows.len() - open).saturating_sub(CLOSED_MAX);
        self.rows.drain(open..open + extra);
        self.rows.retain(|row| row.ended.is_none_or(|ended| now - ended <= KEPT));
    }
}
