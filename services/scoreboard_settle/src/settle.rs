//! One settlement run: verify, deduplicate, rate-limit and score a batch of inbox objects against the
//! previous state. Pure: the clock, the key ring and the randomness for new rows are all arguments.

use std::collections::{BTreeMap, BTreeSet};

use crate::claims::{self, Policy, SKEW};
use crate::crypto::sha256_hex;
use crate::jwks::Keyring;
use crate::jwt::{self, Claims};
use crate::receipt::{self, Action, Receipt};
use crate::reject::Reject;
use crate::scoring;
use crate::state::{self, JTI_GRACE, OwnerDay, PURGE_AFTER, Purged, Row, State};
use crate::timefmt::DAY;
use crate::encode::hex;

pub const MAX_FILES: usize = 2000;
pub const COOLDOWN: i64 = 30 * 60;
pub const OWNER_DAILY: u32 = 10;
pub const WINDOW: i64 = 30 * 60;

pub struct Config {
    pub policy: Policy,
    /// The server secret keying every id lookup. Never written to either state copy.
    pub secret: Vec<u8>,
    pub now: i64,
}

/// One inbox object. `created` is the storage service's own creation timestamp, never the uploader's.
/// `data` must be empty when `size` exceeds the cap: oversize objects are dropped unread.
#[derive(Debug, Clone)]
pub struct Object {
    pub name: String,
    pub size: u64,
    pub created: Option<i64>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Scored,
    /// Scored, but `link = "owner"` was published as `anon-<hmac>` because the token did not say `"public"`.
    Downgraded,
    Recorded,
    Discarded(Reject),
    Deferred,
}

pub struct Report {
    pub verdicts: BTreeMap<String, Verdict>,
    pub state: State,
    /// The old state with the rows purged this run already removed: the single "previous" copy.
    pub previous: State,
    pub purged: Vec<Purged>,
}

struct Verified<'a> {
    name: &'a str,
    created: i64,
    receipt: Receipt,
    claims: Claims,
    repo_key: String,
    owner_key: String,
}

/// `submit|delete/<owner_id>/<repository_id>/<30-minute window>.json`, recomputed from verified claims.
pub fn expected_name(action: Action, claims: &Claims) -> String {
    let kind = if action == Action::Submit { "submit" } else { "delete" };
    format!("{kind}/{}/{}/{}.json", claims.repository_owner_id, claims.repository_id, claims.iat.div_euclid(WINDOW))
}

fn verify<'a>(obj: &'a Object, cfg: &Config, ring: &Keyring) -> Result<Verified<'a>, Reject> {
    let created = obj.created.ok_or(Reject::NoTimestamp)?;
    let (receipt_bytes, token) = receipt::split_object(&obj.data)?;
    let receipt = receipt::parse(receipt_bytes)?;
    let claims = jwt::verify(token, ring)?;
    claims::check(&claims, &receipt, &sha256_hex(receipt_bytes), created, &cfg.policy)?;
    if obj.name != expected_name(receipt.action, &claims) {
        return Err(Reject::NameMismatch);
    }
    let repo_key = state::repo_key(&cfg.secret, &claims.repository_id);
    let owner_key = state::owner_key(&cfg.secret, &claims.repository_owner_id);
    Ok(Verified { name: &obj.name, created, receipt, claims, repo_key, owner_key })
}

/// Takes owners in turn up to `MAX_FILES`: round `n` holds every owner's `n`-th oldest object, oldest first, so a
/// flood of newer owners can never push an older honest submission out of the cap. The owner is read from the
/// untrusted file name, which only affects scheduling: the name is checked against the verified claims later.
fn schedule<'a>(objects: &[&'a Object]) -> (Vec<&'a Object>, Vec<&'a Object>) {
    let mut by_owner: BTreeMap<&str, Vec<&'a Object>> = BTreeMap::new();
    for obj in objects {
        by_owner.entry(obj.name.split('/').nth(1).unwrap_or("")).or_default().push(obj);
    }
    by_owner.values_mut().for_each(|queue| queue.sort_by(|a, b| (a.created, &a.name).cmp(&(b.created, &b.name))));
    let (mut taken, mut left) = (Vec::new(), Vec::new());
    for round in 0.. {
        let mut batch: Vec<&'a Object> = by_owner.values().filter_map(|queue| queue.get(round).copied()).collect();
        if batch.is_empty() {
            break;
        }
        batch.sort_by(|a, b| (a.created, &a.name).cmp(&(b.created, &b.name)));
        for obj in batch {
            (if taken.len() < MAX_FILES { &mut taken } else { &mut left }).push(obj);
        }
    }
    (taken, left)
}

/// The names `settle` will verify, decided from names, sizes and creation times alone. The inbox reader uses it
/// to read the bytes of these objects only, so memory is bounded by `MAX_FILES` objects, not by the inbox.
pub fn scheduled(objects: &[Object]) -> BTreeSet<&str> {
    let readable: Vec<&Object> = objects.iter().filter(|o| o.size <= receipt::MAX_OBJECT as u64).collect();
    schedule(&readable).0.into_iter().map(|o| o.name.as_str()).collect()
}

fn remember_jti(st: &mut State, c: &Claims) -> Result<(), Reject> {
    if st.jtis.contains_key(&c.jti) {
        return Err(Reject::Replay);
    }
    st.jtis.insert(c.jti.clone(), c.exp.max(c.iat) + SKEW + JTI_GRACE);
    Ok(())
}

fn schedule_delete(row: &mut Row, at: i64) {
    row.hidden = true;
    row.delete_at = Some(row.delete_at.map_or(at + PURGE_AFTER, |t| t.min(at + PURGE_AFTER)));
}

/// A lost repository: any verified request from the same owner may name an old repository id.
fn delete_named(st: &mut State, v: &Verified, cfg: &Config) {
    let Some(id) = &v.receipt.delete_repository_id else { return };
    let key = state::repo_key(&cfg.secret, id);
    if let Some(row) = st.repos.get_mut(&key).filter(|r| r.owner_key == v.owner_key && !r.transferred) {
        schedule_delete(row, v.created);
    }
}

fn take_owner_slot(st: &mut State, v: &Verified) -> Result<(), Reject> {
    let day = v.created.div_euclid(DAY);
    let slot = st.owners.entry(state::owner_slot_key(&v.owner_key, day)).or_insert(OwnerDay { day, count: 0 });
    if slot.count >= OWNER_DAILY {
        return Err(Reject::OwnerQuota);
    }
    slot.count += 1;
    Ok(())
}

fn new_row(v: &Verified, row_key: [u8; 32]) -> Row {
    Row {
        owner_key: v.owner_key.clone(),
        anon: state::anon_id(&row_key, &v.claims.repository_id),
        row_key: hex(&row_key),
        link: v.receipt.link,
        owner_name: None,
        enrolled_at: v.created,
        scope_digest: v.receipt.scope_digest.clone(),
        history: Vec::new(),
        low: u64::MAX,
        credit: 0,
        last_scored: v.created - COOLDOWN,
        shas: Vec::new(),
        hidden: false,
        delete_at: None,
        transferred: false,
    }
}

/// Returns the effective link mode, which is recorded on the row and is what the board publishes.
fn score(st: &mut State, v: &Verified, new_key: &mut dyn FnMut() -> [u8; 32]) -> Result<receipt::Link, Reject> {
    if let Some(row) = st.repos.get_mut(&v.repo_key) {
        if row.transferred || row.owner_key != v.owner_key {
            row.transferred = true; // Frozen for good: a new owner scores nothing here and the old one can no longer delete it.
            return Err(Reject::Transferred);
        }
        if v.created - row.last_scored < COOLDOWN {
            return Err(Reject::Cooldown);
        }
        if row.shas.contains(&v.receipt.sha) {
            return Err(Reject::DuplicateSha);
        }
    }
    take_owner_slot(st, v)?;
    let row = st.repos.entry(v.repo_key.clone()).or_insert_with(|| new_row(v, new_key()));
    let link = if v.receipt.link == receipt::Link::Owner && v.claims.is_public() { receipt::Link::Owner } else { receipt::Link::None };
    scoring::record(row, v.created, &v.receipt, link);
    row.owner_name = (link == receipt::Link::Owner).then(|| v.claims.repository_owner.clone());
    Ok(link)
}

fn apply(st: &mut State, v: &Verified, cfg: &Config, newest: bool, new_key: &mut dyn FnMut() -> [u8; 32]) -> Verdict {
    if let Err(why) = remember_jti(st, &v.claims) {
        return Verdict::Discarded(why);
    }
    delete_named(st, v, cfg);
    if v.receipt.action == Action::Delete {
        if let Some(row) = st.repos.get_mut(&v.repo_key) {
            schedule_delete(row, v.created);
        }
        return Verdict::Recorded;
    }
    if !newest {
        return Verdict::Discarded(Reject::Superseded);
    }
    match score(st, v, new_key) {
        Ok(link) => {
            // Only a submission that was actually scored cancels a pending deletion inside the 7-day window.
            if let Some(row) = st.repos.get_mut(&v.repo_key) {
                row.hidden = false;
                row.delete_at = None;
            }
            if link == v.receipt.link { Verdict::Scored } else { Verdict::Downgraded }
        }
        Err(why) => Verdict::Discarded(why),
    }
}

/// Settles `objects` against `old`. Idempotent: running the same batch again against the returned state
/// replays every `jti` and changes no score.
pub fn settle(old: &State, objects: &[Object], cfg: &Config, ring: &Keyring, new_key: &mut dyn FnMut() -> [u8; 32]) -> Report {
    let mut st = old.clone();
    let mut purged = Vec::new();
    let mut verdicts = BTreeMap::new();
    let (readable, oversize): (Vec<&Object>, Vec<&Object>) = objects.iter().partition(|o| o.size <= receipt::MAX_OBJECT as u64);
    for o in &oversize {
        verdicts.insert(o.name.clone(), Verdict::Discarded(Reject::Oversize));
    }
    let (taken, deferred) = schedule(&readable);
    for o in &deferred {
        verdicts.insert(o.name.clone(), Verdict::Deferred);
    }
    let mut verified = Vec::new();
    for obj in taken {
        match verify(obj, cfg, ring) {
            Ok(v) => verified.push(v),
            Err(why) => {
                verdicts.insert(obj.name.clone(), Verdict::Discarded(why));
            }
        }
    }
    verified.sort_by(|a, b| (a.created, a.name).cmp(&(b.created, b.name)));
    let newest = newest_submit(&verified);
    for v in &verified {
        purged.extend(st.purge_due(v.created)); // A window that ended before this event cannot be cancelled by it.
        let is_newest = newest.get(&v.repo_key) == Some(&(v.created, v.name));
        verdicts.insert(v.name.to_string(), apply(&mut st, v, cfg, is_newest, new_key));
    }
    st.expire(cfg.now);
    purged.extend(st.purge_due(cfg.now));
    st.prune(cfg.now); // After the batch: an entry that lapsed before this run must still catch a replay inside it.
    st.version = old.version + 1;
    Report { verdicts, previous: old.scrubbed(&purged), state: st, purged }
}

/// Only the newest queued submission per repository is scored; older queued receipts are superseded.
fn newest_submit<'a>(verified: &[Verified<'a>]) -> BTreeMap<String, (i64, &'a str)> {
    let mut newest = BTreeMap::new();
    for v in verified.iter().filter(|v| v.receipt.action == Action::Submit) {
        newest.insert(v.repo_key.clone(), (v.created, v.name));
    }
    newest
}
