#![forbid(unsafe_code)]
//! Opt-in local counts store: safe state directory, consent, vetoes, lock and atomic publish (`impact.py:_bump`).

use super::counts::{self, COUNTS_CAP, COUNT_MAX, EVENTS, LANGS, RULES};
use crate::custody::{self, home::Use, state::{named_base, reject_git_ancestors, state_base}};
use crate::git::{admin::Admin, pack::Database};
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
pub fn consent_file() -> Option<PathBuf> { Some(named_base(Use::Memory).ok()?.join("impact").join(ENABLED)) }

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
    // Asked by name: a listing fails when another writer's temporary file vanishes, and that reads as no consent.
    if dir.lookup_child(name)?.is_none() { return Ok(None); }
    let (file, _) = dir.open_child_file(name, None)?;
    sys::verify_private_leaf(&file)?;
    Ok(Some(file.read_all_bounded(cap)?.0))
}

/// What a person allowed. Whoever allowed the monthly counts was not asked about the episodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Consent {
    Counts,
    Episodes,
}

impl Consent {
    pub const EPISODES: &[u8] = b"2\n";
}

/// Consent is exactly two bytes in a private leaf; anything else, including a bad leaf, is no consent.
pub(super) fn consent(dir: &SafeDirHandle) -> Option<Consent> {
    match read_private(dir, ENABLED, 2).ok()??.as_slice() {
        b"1\n" => Some(Consent::Counts),
        Consent::EPISODES => Some(Consent::Episodes),
        _ => None,
    }
}

pub(super) fn consented(dir: &SafeDirHandle) -> bool { consent(dir) == Some(Consent::Counts) }

/// The folders of the system where programs put what they throw away.
fn temporary_folders() -> Vec<PathBuf> {
    let fixed = ["/tmp", "/var/tmp", "/private/var/folders", "/dev/shm"].map(PathBuf::from);
    let named = ["TMPDIR", "XDG_RUNTIME_DIR", "TEMP"].into_iter().filter_map(std::env::var_os).map(PathBuf::from);
    let all = fixed.into_iter().chain(named).chain([std::env::temp_dir()]);
    all.filter(|dir| dir.is_absolute() && dir.parent().is_some()).filter_map(|dir| dir.canonicalize().ok()).collect()
}

/// Whether this run tries goodfence out: the runs of its own tests would count as findings of a person. A state folder
/// that is temporary itself belongs to such a test, and then only its own numbers are concerned.
pub(super) fn is_left_out(base: &Path, root: &Path) -> bool {
    if std::env::var_os("PYTEST_CURRENT_TEST").is_some_and(|v| !v.is_empty()) || std::env::var_os("GOODFENCE_HOOK_TEST").is_some_and(|v| v == "1") {
        return true;
    }
    let temporary = temporary_folders();
    let is_temporary = |path: &Path| temporary.iter().any(|dir| path.starts_with(dir));
    if is_temporary(&resolve_prefix(base)) { return false; }
    let root = resolve_prefix(root);
    // Cargo and others mark a folder that can be built again with this file.
    is_temporary(&root) || root.ancestors().any(|dir| exists_nofollow(&dir.join("CACHEDIR.TAG")))
}

fn worktree_marker(root: &Path) -> PathBuf {
    let top = discover_git_toplevel(root).ok().flatten();
    top.unwrap_or_else(|| root.to_path_buf()).join(MARKER)
}

/// Any entry named `MARKER` in the root tree of committed `HEAD`. An unborn or unreadable `HEAD` is a veto.
fn committed_veto(admin: &Admin, db: &Database) -> FenceResult<bool> {
    let Some(rev) = admin.try_resolve("HEAD")? else { return Ok(true) };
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

/// Whether the folder has a marker. An error counts as one.
pub(super) fn folder_veto(folder: &Path) -> bool {
    !matches!(folder.join(MARKER).symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// A marker in the worktree root or committed `HEAD` vetoes; any lookup error vetoes too.
pub(super) fn is_vetoed(top: &Path, admin: &Admin, db: &Database) -> bool {
    folder_veto(top) || committed_veto(admin, db).unwrap_or(true)
}

/// The same for a folder that may be in no repository.
pub fn repo_veto(root: &Path) -> bool {
    let Ok(top) = discover_git_toplevel(root) else { return true };
    let Some(top) = top else { return folder_veto(root) };
    let open = || -> FenceResult<_> {
        let admin = Admin::open(&top)?;
        let db = Database::load(&admin.common, admin.cfg.hash)?;
        Ok((admin, db))
    };
    folder_veto(&top) || open().map_or(true, |(admin, db)| committed_veto(&admin, &db).unwrap_or(true))
}

/// No `<state>/impact` directory exists, so revocation has nothing to do (Python: `FileNotFoundError`).
pub(super) fn is_missing(base: &Path) -> bool {
    matches!(resolve_prefix(base).join("impact").symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Ready to count: consent present, state safe, no veto. Used as a cheap probe by the Stop hook.
pub fn eligible(root: &Path) -> bool {
    state_base(false).is_ok_and(|base| {
        open_state_in(&base, Some(root), false).is_ok_and(|dir| consented(&dir) && !repo_veto(root))
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Recorded { Counted, Contended, Declined }

/// Add one to `(this month, lang, rule, event)`. Without a deadline a held lock drops the count; with one the
/// writer waits for its turn until then. Malformed state is never overwritten.
pub(super) fn bump_until(
    root: &Path, lang: &str, rule: &str, event: &str, now: i64, deadline: std::time::Instant,
) -> FenceResult<Recorded> {
    bump_in_with(&state_base(false)?, root, lang, rule, event, now, sys::WriteBudget::Until(deadline))
}

pub(crate) fn bump_in_with(
    base: &Path, root: &Path, lang: &str, rule: &str, event: &str, now: i64, budget: sys::WriteBudget,
) -> FenceResult<Recorded> {
    if !LANGS.contains(&lang) || !RULES.contains(&rule) || !EVENTS.contains(&event) {
        return Err(refuse("goodfence-impact-key", "attribution outside the allowlists"));
    }
    let dir = open_state_in(base, Some(root), false)?;
    if repo_veto(root) || !consented(&dir) { return Ok(Recorded::Declined); }
    let marker = worktree_marker(root);
    let lock = match budget {
        sys::WriteBudget::Until(deadline) => Some(dir.state_lock_until(deadline)?),
        _ => dir.try_state_lock()?,
    };
    let Some(_lock) = lock else { return Ok(Recorded::Contended) };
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
