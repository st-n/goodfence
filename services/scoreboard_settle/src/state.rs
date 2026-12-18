//! Private settlement state. Rows are keyed by `HMAC(server_secret, id)`, so neither state copy holds a raw
//! repository or owner id, and a purged row leaves nothing that a lookup could still match.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::crypto::hmac_sha256;
use crate::encode::hex;
use crate::receipt::Link;

pub const PURGE_AFTER: i64 = 7 * 86_400;
/// A row nobody has scored for 12 months is erased (`docs/SCOREBOARD.md`, P4.5).
pub const ROW_LIFETIME: i64 = 365 * 86_400;
/// How long a `jti` outlives its token: the inbox backup lifetime, so a restored or re-listed object replays as such.
pub const JTI_GRACE: i64 = 86_400;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub version: u64,
    pub repos: BTreeMap<String, Row>,
    /// Daily quota counters keyed by `owner_slot_key`: one per owner per UTC day of the object's creation.
    pub owners: BTreeMap<String, OwnerDay>,
    /// `jti` -> keep until. A `jti` is kept past token expiry plus skew plus `JTI_GRACE`, and is linked to no repository.
    pub jtis: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerDay {
    pub day: i64,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub owner_key: String,
    /// The published pseudonym `anon-<hmac>`, derived under this row's own random key.
    pub anon: String,
    /// Random per-row key (hex). Erased with the row, which unlinks the pseudonym for good.
    pub row_key: String,
    pub link: Link,
    /// `repository_owner`, stored only while `link = "owner"`.
    pub owner_name: Option<String>,
    pub enrolled_at: i64,
    pub scope_digest: String,
    /// `(server time, absolute debt)` samples: the last 14 days plus the newest older one.
    pub history: Vec<(i64, u64)>,
    pub low: u64,
    pub credit: u32,
    pub last_scored: i64,
    pub shas: Vec<String>,
    pub hidden: bool,
    pub delete_at: Option<i64>,
    /// Set once a verified submission arrives from a different owner than the one that enrolled the row. A
    /// transferred row is frozen: it scores nothing more and no sibling of either owner can delete it by name.
    #[serde(default)]
    pub transferred: bool,
}

/// What a purge removed. Used to prove the rows are gone from both state copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Purged {
    pub repo_key: String,
    pub row_key: String,
    pub anon: String,
}

pub fn repo_key(secret: &[u8], repository_id: &str) -> String {
    hex(&hmac_sha256(secret, format!("repo:{repository_id}").as_bytes()))
}

pub fn owner_key(secret: &[u8], owner_id: &str) -> String {
    hex(&hmac_sha256(secret, format!("owner:{owner_id}").as_bytes()))
}

/// The quota counter for one owner on one UTC day, so a late object still finds the day it was created on.
pub fn owner_slot_key(owner_key: &str, day: i64) -> String {
    format!("{owner_key}:{day}")
}

pub fn anon_id(row_key: &[u8; 32], repository_id: &str) -> String {
    let mac = hmac_sha256(row_key, format!("anon:{repository_id}").as_bytes());
    format!("anon-{}", hex(&mac[..8]))
}

impl State {
    /// Removes rows whose 7-day window ended, returning what was removed.
    pub fn purge_due(&mut self, now: i64) -> Vec<Purged> {
        let due: Vec<String> = self.repos.iter().filter(|(_, r)| r.delete_at.is_some_and(|t| t <= now)).map(|(k, _)| k.clone()).collect();
        due.into_iter()
            .filter_map(|key| self.repos.remove(&key).map(|r| Purged { repo_key: key, row_key: r.row_key, anon: r.anon }))
            .collect()
    }

    /// Schedules every row that has gone `ROW_LIFETIME` without a score for immediate purge.
    pub fn expire(&mut self, now: i64) {
        for row in self.repos.values_mut().filter(|r| r.last_scored.max(r.enrolled_at) + ROW_LIFETIME <= now) {
            row.delete_at = Some(row.delete_at.map_or(now, |t| t.min(now)));
        }
    }

    pub fn scrubbed(&self, purged: &[Purged]) -> Self {
        let mut copy = self.clone();
        for p in purged {
            copy.repos.remove(&p.repo_key);
        }
        copy
    }

    /// Drops what can no longer matter. Run it AFTER a batch: an entry that expired before the run started must
    /// still catch a replay inside that run. Yesterday's quota counters stay, because a run that crosses
    /// midnight still settles objects created the day before.
    pub fn prune(&mut self, now: i64) {
        self.jtis.retain(|_, keep_until| *keep_until >= now);
        let today = now.div_euclid(crate::timefmt::DAY);
        self.owners.retain(|_, o| o.day >= today - 1);
    }
}
