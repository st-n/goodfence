#![forbid(unsafe_code)]
//! Opt-in local counts store: safe state directory, consent, vetoes, lock and atomic publish (`impact.py:_bump`).

use super::counts::{self, COUNTS_CAP, COUNT_MAX, EVENTS, LANGS, RULES};
use crate::custody::{self, state::{reject_git_ancestors, state_base}};
use crate::git::{self, admin::Admin, pack::Database};
use crate::stop::authority::discover_git_toplevel;
use crate::sys::{self, SafeDirHandle};
use crate::types::{ErrorKind, FenceError, FenceResult};
use gix_object::Kind as ObjKind;
use std::path::{Path, PathBuf};

pub const MARKER: &str = ".goodfence-no-local-metrics";
pub const ENABLED: &str = "enabled";
pub const COUNTS: &str = "counts.json";
pub const VETOED: &str = "local metrics are vetoed for this environment or repository";

pub(super) fn refuse(code: &'static str, msg: &str) -> FenceError { FenceError::new(ErrorKind::IoRefusal, code, msg) }

/// `CI` or `GOODFENCE_NO_LOCAL_METRICS` set to anything non-empty.
pub fn env_veto() -> bool {
    ["CI", "GOODFENCE_NO_LOCAL_METRICS"].iter().any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
}

/// One no-follow stat (`lstat`, a single syscall; std's metadata probes `statx` first). Any error counts as absent.
pub fn exists_nofollow(path: &Path) -> bool {
    #[cfg(unix)]
    return sys::lstat_posix(path).is_ok();
    #[cfg(not(unix))]
    return path.symlink_metadata().is_ok();
}

/// `<state>/impact/enabled` computed from the environment alone (no filesystem access).
pub fn consent_file() -> Option<PathBuf> { Some(state_base(false).ok()?.join("impact").join(ENABLED)) }

/// Canonicalize the longest existing prefix, then append the missing tail (`safeio._state_base`).
fn resolve_prefix(path: &Path) -> PathBuf {
    let (mut tail, mut cur) = (Vec::new(), path.to_path_buf());
    loop {
        if let Ok(real) = cur.canonicalize() { return tail.iter().rev().fold(real, |acc, n| acc.join(n)); }
        match (cur.file_name().map(ToOwned::to_owned), cur.parent().map(Path::to_path_buf)) {
            (Some(name), Some(parent)) => { tail.push(name); cur = parent; }
            _ => return path.to_path_buf(),
        }
    }
}

/// Open `<state>/impact` as an owner-private directory without following links. Creation is explicit, and a
/// checked root bounds it: Git worktrees, admin directories and a non-Git checked root are always refused.
pub(super) fn open_state(checked: Option<&Path>, create: bool) -> FenceResult<SafeDirHandle> {
    open_state_in(&state_base(false)?, checked, create)
}

pub(crate) fn open_state_in(lexical: &Path, checked: Option<&Path>, create: bool) -> FenceResult<SafeDirHandle> {
    let base = resolve_prefix(lexical);
    for path in [lexical, &base] { reject_git_ancestors(path)?; }
    let goodfence = if create { sys::create_private_dir(&base)? } else { sys::open_private_dir(&base)? };
    let dir = if create { goodfence.create_private_child("impact")? } else { goodfence.open_private_child("impact")? };
    if let Some(root) = checked {
        match discover_git_toplevel(root)? {
            Some(top) => custody::assert_confined(&dir.canonical_root_key()?, &Admin::open(&top)?.forbidden)?,
            None => {
                let inside = root.canonicalize().is_ok_and(|r| dir.path().starts_with(r));
                if inside { return Err(refuse("goodfence-impact-state", "local metrics state is inside the checked root")); }
            }
        }
    }
    Ok(dir)
}

pub(super) fn read_private(dir: &SafeDirHandle, name: &str, cap: u64) -> FenceResult<Option<Vec<u8>>> {
    if git::entry(dir, name)?.is_none() { return Ok(None); }
    let (file, _) = dir.open_child_file(name, None)?;
    sys::verify_private_leaf(&file)?;
    Ok(Some(file.read_all_bounded(cap)?.0))
}

/// Consent is exactly the two bytes `1\n` in a private leaf; anything else, including a bad leaf, is no consent.
pub(super) fn consented(dir: &SafeDirHandle) -> bool {
    matches!(read_private(dir, ENABLED, 2), Ok(Some(bytes)) if bytes == b"1\n")
}

fn worktree_marker(root: &Path) -> PathBuf {
    let top = discover_git_toplevel(root).ok().flatten();
    top.unwrap_or_else(|| root.to_path_buf()).join(MARKER)
}

/// Any entry named `MARKER` in the root tree of committed `HEAD`. An unborn or unreadable `HEAD` is a veto.
fn committed_veto(top: &Path) -> FenceResult<bool> {
    let admin = Admin::open(top)?;
    let Some(rev) = admin.try_resolve("HEAD")? else { return Ok(true) };
    let db = Database::load(&admin.common, admin.cfg.hash)?;
    let mut batch = db.batch();
    let commit_id = batch.peel(rev.oid)?;
    let commit = batch.get(commit_id, ObjKind::Commit)?;
    let tree_id = gix_object::CommitRefIter::from_bytes(&commit, commit_id.kind()).tree_id()
        .map_err(|_| refuse("goodfence-impact-head", "corrupt commit"))?;
    let tree = batch.get(tree_id, ObjKind::Tree)?;
    for item in gix_object::TreeRefIter::from_bytes(&tree, tree_id.kind()) {
        if item.map_err(|_| refuse("goodfence-impact-head", "corrupt tree"))?.filename == MARKER.as_bytes() { return Ok(true); }
    }
    Ok(false)
}

/// A marker in the worktree root or committed `HEAD` vetoes; any lookup error vetoes too.
pub fn repo_veto(root: &Path) -> bool {
    let Ok(top) = discover_git_toplevel(root) else { return true };
    let base = top.clone().unwrap_or_else(|| root.to_path_buf());
    match base.join(MARKER).symlink_metadata() {
        Ok(_) => return true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return true,
    }
    top.is_some_and(|t| committed_veto(&t).unwrap_or(true))
}

/// No `<state>/impact` directory exists, so revocation has nothing to do (Python: `FileNotFoundError`).
pub(super) fn impact_dir_missing() -> bool {
    let Ok(base) = state_base(false) else { return false };
    matches!(resolve_prefix(&base).join("impact").symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Ready to count: consent present, state safe, no veto. Used as a cheap probe by the Stop hook.
pub fn eligible(root: &Path) -> bool {
    state_base(false).is_ok_and(|base| {
        open_state_in(&base, Some(root), false).is_ok_and(|dir| consented(&dir) && !repo_veto(root))
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Recorded { Counted, Contended, Declined }

/// Add one to `(this month, lang, rule, event)`. Contention drops the count, malformed state is never overwritten.
pub fn bump(root: &Path, lang: &str, rule: &str, event: &str, now: i64) -> FenceResult<Recorded> {
    bump_in(&state_base(false)?, root, lang, rule, event, now)
}

pub(super) fn bump_until(
    root: &Path, lang: &str, rule: &str, event: &str, now: i64, deadline: std::time::Instant,
) -> FenceResult<Recorded> {
    bump_in_with(&state_base(false)?, root, lang, rule, event, now, sys::WriteBudget::Until(deadline))
}

pub fn bump_in(base: &Path, root: &Path, lang: &str, rule: &str, event: &str, now: i64) -> FenceResult<Recorded> {
    bump_in_with(base, root, lang, rule, event, now, sys::WriteBudget::Legacy)
}

fn bump_in_with(
    base: &Path, root: &Path, lang: &str, rule: &str, event: &str, now: i64, budget: sys::WriteBudget,
) -> FenceResult<Recorded> {
    if !LANGS.contains(&lang) || !RULES.contains(&rule) || !EVENTS.contains(&event) {
        return Err(refuse("goodfence-impact-key", "attribution outside the allowlists"));
    }
    let dir = open_state_in(base, Some(root), false)?;
    if repo_veto(root) || !consented(&dir) { return Ok(Recorded::Declined); }
    let marker = worktree_marker(root);
    let Some(_lock) = dir.try_state_lock()? else { return Ok(Recorded::Contended) };
    if !consented(&dir) || marker.symlink_metadata().is_ok() { return Ok(Recorded::Declined); }
    let existing = read_private(&dir, COUNTS, COUNTS_CAP)?;
    let mut table = counts::parse(existing.as_deref()).map_err(|_| refuse("goodfence-impact-counts", "invalid local counts file"))?;
    table.retain(|k, _| counts::month_index(&k.0).is_some_and(|m| now - 11 <= m && m <= now));
    let key = (counts::month_str(now), lang.to_owned(), rule.to_owned(), event.to_owned());
    let n = table.get(&key).copied().unwrap_or(0);
    if n >= COUNT_MAX { return Err(refuse("goodfence-impact-overflow", "local count overflow")); }
    table.insert(key, n + 1);
    let text = counts::dump(&table);
    if text.len() as u64 > COUNTS_CAP { return Err(refuse("goodfence-impact-counts", "updated counts exceed the size cap")); }
    sys::atomic_write_private_with(&dir, COUNTS, text.as_bytes(), budget)?;
    Ok(Recorded::Counted)
}
