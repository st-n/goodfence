#![forbid(unsafe_code)]

//! Atomic private session state store (`0700` XDG/`LocalAppData`, cross-process locked, zero `.git/` writes).

use crate::custody::{self, state::{reject_git_ancestors, state_base, validate_state_base_path}};
use crate::git::{self, admin::Admin};
use crate::supervisor::parse_strict_json;
use crate::sys::{self, SafeDirHandle};
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::{thread, time::{Duration, Instant}};

pub const MAX_STATE_BYTES: u64 = 1024 * 1024;

fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(kind, code, msg)
}
fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) { use std::fmt::Write; let _ = write!(&mut out, "{b:02x}"); }
    out
}

fn verify_owner_private_dir(dir: &SafeDirHandle, path: &Path) -> FenceResult<()> {
    sys::verify_private_state_dir(dir)?;
    #[cfg(unix)]
    {
        let st = sys::lstat_posix(path)?;
        if (st.mode & 0o170_000) != 0o040_000 || st.uid != sys::current_euid() || (st.mode & 0o077) != 0 {
            return Err(err(ErrorKind::UnsafeAcl, "goodfence-state-mode", "state directory must be owner-private 0700"));
        }
        if let Some(parent) = path.parent() {
            crate::supervisor::verify_posix_ancestors(parent, false)?;
        }
    }
    #[cfg(windows)]
    {
        // Rebind the no-follow chain and require the same leaf. Every parent
        // ACL is inspected on the handle used for the next relative open.
        let rebound = sys::open_private_dir(path)?;
        let id = rebound.dir_identity()?;
        let held = dir.dir_identity()?;
        if (id.volume_id, id.file_id) != (held.volume_id, held.file_id) {
            return Err(err(ErrorKind::CustodyEscape, "goodfence-state-swap", "state directory changed"));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockCounts {
    pub identical_blocks: u64,
    pub total_blocks: u64,
}

#[derive(Clone, Debug, Default)]
struct SessionData {
    blocks: BTreeMap<String, u64>,
    total_blocks: u64,
    impact: Option<[String; 2]>,
}

impl SessionData {
    fn parse(raw: &[u8]) -> FenceResult<Self> {
        let Value::Object(map) = parse_strict_json(raw)? else {
            return Err(err(ErrorKind::IoRefusal, "goodfence-state-corrupt", "invalid session state"));
        };
        let (mut blocks, mut sum, mut reported_total, mut impact) = (BTreeMap::new(), 0u64, None, None);
        for (k, v) in map {
            if k == "impact" {
                let Value::Array(arr) = v else { return Err(err(ErrorKind::IoRefusal, "goodfence-state-corrupt", "invalid impact")); };
                let [Some(a), Some(b)] = [arr.first().and_then(Value::as_str), arr.get(1).and_then(Value::as_str)] else {
                    return Err(err(ErrorKind::IoRefusal, "goodfence-state-corrupt", "invalid impact"));
                };
                if arr.len() != 2 { return Err(err(ErrorKind::IoRefusal, "goodfence-state-corrupt", "invalid impact")); }
                impact = Some([a.to_owned(), b.to_owned()]);
                continue;
            }
            let Some(n) = v.as_u64().filter(|&x| x > 0) else {
                return Err(err(ErrorKind::IoRefusal, "goodfence-state-corrupt", "invalid session counter"));
            };
            if k == "total_blocks" {
                reported_total = Some(n);
            } else if k.starts_with("block:") {
                sum = sum.checked_add(n).ok_or_else(|| err(ErrorKind::IoRefusal, "goodfence-state-overflow", "counter overflow"))?;
                blocks.insert(k, n);
            } else {
                return Err(err(ErrorKind::IoRefusal, "goodfence-state-corrupt", "unknown session state key"));
            }
        }
        let total_blocks = reported_total.unwrap_or(0);
        if sum != total_blocks {
            return Err(err(ErrorKind::IoRefusal, "goodfence-state-corrupt", "inconsistent session counters"));
        }
        Ok(Self { blocks, total_blocks, impact })
    }

    fn to_json_bytes(&self) -> FenceResult<Vec<u8>> {
        let mut map = Map::new();
        for (k, &v) in &self.blocks { map.insert(k.clone(), Value::from(v)); }
        if let Some([a, b]) = &self.impact {
            map.insert("impact".into(), Value::Array(vec![Value::from(a.as_str()), Value::from(b.as_str())]));
        }
        if self.total_blocks > 0 { map.insert("total_blocks".into(), Value::from(self.total_blocks)); }
        let mut out = serde_json::to_string(&Value::Object(map))
            .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-state-encode", e.to_string()))?;
        out.push('\n');
        if out.len() as u64 > MAX_STATE_BYTES {
            return Err(err(ErrorKind::IoRefusal, "goodfence-state-limit", "session state exceeds 1 MiB"));
        }
        Ok(out.into_bytes())
    }
}

pub struct SessionStore {
    dir: SafeDirHandle,
    dir_path: PathBuf,
}

impl SessionStore {
    /// Open or create the repo-scoped private `0700` session directory outside any Git root.
    pub(crate) fn open_with_base(admin: &Admin, override_base: Option<&Path>) -> FenceResult<Self> {
        let base = match override_base {
            Some(p) => { validate_state_base_path(p)?; p.to_path_buf() }
            None => state_base(false)?,
        };
        reject_git_ancestors(&base)?;
        let base_dir = sys::create_private_dir(&base)?;
        let canon_base = base_dir.path().to_path_buf();
        reject_git_ancestors(&canon_base)?;
        custody::assert_confined(&base_dir.canonical_root_key()?, &admin.forbidden)?;
        verify_owner_private_dir(&base_dir, &canon_base)?;

        let hook_state_path = canon_base.join("hook-state");
        let hook_state_dir = base_dir.create_private_child("hook-state")?;
        verify_owner_private_dir(&hook_state_dir, &hook_state_path)?;

        #[cfg(unix)]
        let repo_hash = { use std::os::unix::ffi::OsStrExt; sha256_hex(admin.root.path().as_os_str().as_bytes()) };
        #[cfg(not(unix))]
        let repo_hash = sha256_hex(admin.root.path().to_string_lossy().as_bytes());

        let repo_dir_path = hook_state_path.join(&repo_hash);
        let repo_dir = hook_state_dir.create_private_child(&repo_hash)?;
        custody::assert_confined(&repo_dir.canonical_root_key()?, &admin.forbidden)?;
        verify_owner_private_dir(&repo_dir, &repo_dir_path)?;
        Ok(Self { dir: repo_dir, dir_path: repo_dir_path })
    }

    pub fn dir_path(&self) -> &Path { &self.dir_path }
    pub fn session_file_name(session_id: &str) -> String { format!("{}.json", sha256_hex(session_id.as_bytes())) }

    fn mutate_locked<T>(&self, session_id: &str, deadline: Instant, f: impl FnOnce(&mut SessionData) -> T) -> FenceResult<T> {
        verify_owner_private_dir(&self.dir, &self.dir_path)?;
        // Python (`safeio._locked_rmw_at`) serializes on the directory descriptor, so Unix takes that lock first.
        // A fresh descriptor keeps it distinct from other threads' locks. `<hash>.lock` below still serializes
        // against v0.13.0 binaries; it can go in v0.15.0. Dropped last, so released after `lock_file`.
        #[cfg(unix)]
        let (lock_dir, dir_lock);
        #[cfg(unix)]
        {
            lock_dir = self.dir.reopen()?;
            dir_lock = lock_dir.state_lock_until(deadline)?;
        }
        let state_name = Self::session_file_name(session_id);
        #[cfg(windows)]
        let lock_file = self.dir.open_session_lock(&format!("{}.lock", sha256_hex(session_id.as_bytes())))?;
        #[cfg(unix)]
        let lock_file = {
            let lock_path = self.dir_path.join(&state_name).with_extension("lock");
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create(true);
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            let lock_file = opts.open(&lock_path)
                .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-state-lock-open", format!("cannot open state lock: {e}")))?;
            use std::os::unix::fs::MetadataExt;
            let m = lock_file.metadata().map_err(|e| err(ErrorKind::IoRefusal, "goodfence-state-lock-stat", e.to_string()))?;
            if !m.is_file() || m.uid() != sys::current_euid() || (m.mode() & 0o077) != 0 {
                return Err(err(ErrorKind::UnsafeAcl, "goodfence-state-lock-acl", "unsafe state lock file"));
            }
            lock_file
        };
        let jitter = u64::from(std::process::id() % 5) + 1;
        loop {
            match lock_file.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(err(ErrorKind::IoRefusal, "goodfence-state-lock-timeout", "timed out acquiring state lock"));
                    }
                    thread::sleep(Duration::from_millis(jitter).min(deadline.saturating_duration_since(now)));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(err(ErrorKind::IoRefusal, "goodfence-state-lock", format!("state lock failed: {e}")));
                }
            }
        }
        let outcome = (|| -> FenceResult<T> {
            verify_owner_private_dir(&self.dir, &self.dir_path)?;
            let mut data = match git::entry(&self.dir, &state_name)? {
                None => SessionData::default(),
                Some(meta) if meta.kind == EntryKind::File => {
                    SessionData::parse(&custody::acl::read_private(&self.dir, &state_name, MAX_STATE_BYTES)?)?
                }
                Some(_) => return Err(err(ErrorKind::UnsafeAcl, "goodfence-state-nonfile", "session state is not a file")),
            };
            let res = f(&mut data);
            sys::atomic_write_private(&self.dir, &state_name, &data.to_json_bytes()?)?;
            Ok(res)
        })();
        let _ = lock_file.unlock();
        #[cfg(unix)]
        drop(dir_lock);
        outcome
    }

    /// Count one denial. `seed` is the first attribution of a cycle: stored only when none exists, and never on a
    /// terminal halt, which ends the cycle without a pairable denial.
    pub fn record_block(
        &self, session_id: &str, digest: &str, reset_cycle: bool, (max_identical, max_total): (u64, u64), deadline: Instant,
        seed: Option<[String; 2]>,
    ) -> FenceResult<BlockCounts> {
        self.mutate_locked(session_id, deadline, |sess| {
            if reset_cycle { sess.blocks.clear(); sess.total_blocks = 0; sess.impact = None; }
            let key = format!("block:{digest}");
            let identical = sess.blocks.get(&key).copied().unwrap_or(0).saturating_add(1);
            let total = sess.total_blocks.saturating_add(1);
            sess.blocks.insert(key, identical);
            sess.total_blocks = total;
            if identical > max_identical || total > max_total {
                sess.impact = None;
            } else if sess.impact.is_none() {
                sess.impact = seed;
            }
            BlockCounts { identical_blocks: identical, total_blocks: total }
        })
    }

    /// Clear the session after a clean pass. The stored seed comes back only if a denial was actually counted.
    pub fn reset_session(&self, session_id: &str, deadline: Instant) -> FenceResult<Option<[String; 2]>> {
        self.mutate_locked(session_id, deadline, |sess| {
            let taken = if sess.total_blocks > 0 { sess.impact.take() } else { None };
            sess.blocks.clear();
            sess.total_blocks = 0;
            sess.impact = None;
            taken
        })
    }
}
