#![forbid(unsafe_code)]
//! Custody-safe host configuration detection, planning (`plan-sha256`), atomic CAS splicing,
//! private backup/journal management (`<state_dir>/host-backups/`), and safe rollback.

use crate::custody::{self, paths, state::{reject_git_ancestors, state_base, validate_state_base_path}};
use crate::hosts::{self, HOSTS, HostSpec, WireProtocol};
use crate::jsonsplice::{self, MAX_JSON_BYTES};
use crate::stop::adapter::{render_host_commands_for_exe, stop_config_for_exe_with_shell};
use crate::stop::safe_display_text;
use crate::supervisor::parse_strict_json;
use crate::sys::{self, SafeDirHandle};
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult, FileIdentity};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_PROJECT_RULES_BYTES: u64 = 512 * 1024;
const RULES_BEGIN: &str = "<!-- goodfence:begin -->";
const RULES_END: &str = "<!-- goodfence:end -->";
const PROJECT_RULES_BODY: &str = "<!-- goodfence:begin -->\n\
Goodfence is installed (`goodfence doctor`). Load the `goodfence` skill before judging code quality \
or gating a branch. Never edit `.goodfence/` or add waivers to pass a check; ask the owner.\n\
<!-- goodfence:end -->";

fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(kind, code, msg)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn resolve_home_dir() -> FenceResult<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let path = std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| err(ErrorKind::UnsafeAcl, "goodfence-home", format!("{var} is not set to an absolute path")))?;
    paths::reject_hostile_os_path(&path)?;
    Ok(path)
}

fn join_rel(base: &Path, rel: &str) -> PathBuf {
    let mut path = base.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        path.push(seg);
    }
    path
}

fn env_override_dir(spec: &HostSpec, env: Option<&BTreeMap<String, String>>) -> Option<PathBuf> {
    if spec.env_home_var.is_empty() {
        return None;
    }
    let raw = match env {
        Some(map) => map.get(spec.env_home_var).cloned(),
        None => std::env::var(spec.env_home_var).ok(),
    }?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = PathBuf::from(trimmed);
    if path.is_absolute() && paths::reject_hostile_os_path(&path).is_ok() {
        Some(path)
    } else {
        None
    }
}

/// Resolve the host root directory under `home`, honoring validated absolute `spec.env_home_var` when set.
pub fn resolve_host_root_with_env(
    home: &Path,
    spec: &HostSpec,
    env: Option<&BTreeMap<String, String>>,
) -> Option<PathBuf> {
    if spec.detect_dir.is_empty() {
        return None;
    }
    if let Some(over) = env_override_dir(spec, env) {
        return Some(over);
    }
    Some(join_rel(home, spec.detect_dir))
}

pub fn resolve_host_root(home: &Path, spec: &HostSpec) -> Option<PathBuf> {
    resolve_host_root_with_env(home, spec, None)
}

/// Resolve the user-scope hook config file path for `spec`, honoring `spec.env_home_var`.
pub fn resolve_config_path_with_env(
    home: &Path,
    spec: &HostSpec,
    env: Option<&BTreeMap<String, String>>,
) -> Option<PathBuf> {
    if spec.config_rel.is_empty() {
        return None;
    }
    if let Some(root) = env_override_dir(spec, env) {
        let prefix = format!("{}/", spec.detect_dir);
        if let Some(rel) = spec.config_rel.strip_prefix(&prefix) {
            return Some(join_rel(&root, rel));
        }
    }
    Some(join_rel(home, spec.config_rel))
}

pub fn resolve_config_path(home: &Path, spec: &HostSpec) -> Option<PathBuf> {
    resolve_config_path_with_env(home, spec, None)
}

fn config_base_and_rel<'a>(
    home: &'a Path,
    spec: &'a HostSpec,
    env: Option<&BTreeMap<String, String>>,
) -> FenceResult<(PathBuf, Vec<&'a str>, &'a str)> {
    if spec.config_rel.is_empty() {
        return Err(err(
            ErrorKind::UnsafeConfig,
            "goodfence-hostcfg-noconfig",
            format!("host `{}` has no user hook config file", spec.id),
        ));
    }
    let (base, rel_str) = if let Some(root) = env_override_dir(spec, env) {
        let prefix = format!("{}/", spec.detect_dir);
        if let Some(rel) = spec.config_rel.strip_prefix(&prefix) {
            (root, rel)
        } else {
            (home.to_path_buf(), spec.config_rel)
        }
    } else {
        (home.to_path_buf(), spec.config_rel)
    };
    let parts: Vec<&str> = rel_str.split('/').filter(|s| !s.is_empty()).collect();
    let Some((&leaf, parents)) = parts.split_last() else {
        return Err(err(ErrorKind::UnsafeConfig, "goodfence-hostcfg-path", "invalid config_rel"));
    };
    Ok((base, parents.to_vec(), leaf))
}

#[cfg(unix)]
fn verify_config_mode(mode: u32, uid: u32, gid: u32, is_upg: impl FnOnce(u32, u32) -> bool) -> FenceResult<()> {
    if (mode & 0o002) != 0 || ((mode & 0o020) != 0 && (uid == 0 || !is_upg(uid, gid))) {
        return Err(err(
            ErrorKind::UnsafeAcl,
            "goodfence-config-mode",
            "refusing group- or world-writable hook config file",
        ));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn group_write_requires_a_verified_private_group_and_nonroot_owner() {
    let private = |uid, gid| uid == gid;
    assert!(verify_config_mode(0o664, 42, 42, private).is_ok());
    for (uid, gid, verified) in [(42, 7, false), (42, 42, false), (0, 0, true)] {
        let error = verify_config_mode(0o664, uid, gid, |_, _| verified).unwrap_err();
        assert_eq!(error.code, "goodfence-config-mode");
    }
}

/// Require a single link and a matching identity, with Unix owner and write-mode checks.
fn verify_host_config_custody(
    parent_dir: &SafeDirHandle,
    leaf: &str,
    expected: &FileIdentity,
) -> FenceResult<()> {
    parent_dir.verify_single_link(leaf, expected)?;
    #[cfg(unix)]
    {
        let st = sys::lstat_posix(&parent_dir.path().join(leaf))?;
        if (st.mode & 0o170_000) != 0o100_000 {
            return Err(err(
                ErrorKind::CustodyEscape,
                "goodfence-config-symlink",
                "refusing non-regular hook config",
            ));
        }
        if u128::from(st.dev) != expected.volume_id || u128::from(st.ino) != expected.file_id {
            return Err(err(
                ErrorKind::ConcurrentChurn,
                "goodfence-hostcfg-churn",
                "hook config changed during custody check",
            ));
        }
        if st.uid != sys::current_euid() {
            return Err(err(
                ErrorKind::UnsafeAcl,
                "goodfence-config-owner",
                "refusing hook config not owned by current user",
            ));
        }
        verify_config_mode(st.mode, st.uid, st.gid, sys::is_upg_group)?;
    }
    Ok(())
}

/// Strictly read a user hook config file without following symlinks/reparse points on parents or leaf (`follow_leaf=false`).
pub fn read_host_config_strict(
    home: &Path,
    spec: &HostSpec,
    env: Option<&BTreeMap<String, String>>,
) -> FenceResult<Option<(Vec<u8>, FileIdentity)>> {
    let (base, parents, leaf) = config_base_and_rel(home, spec, env)?;
    let root_dir = match sys::open_profile_dir(&base) {
        Ok(d) => d,
        Err(e) if e.kind == ErrorKind::IoRefusal && !base.exists() => return Ok(None),
        Err(e) => return Err(e),
    };
    let parent_dir = if parents.is_empty() {
        root_dir
    } else {
        match root_dir.try_open_profile_client_rel(&parents)? {
            Some(d) => d,
            None => return Ok(None),
        }
    };
    match parent_dir.lookup_child(leaf)? {
        None => Ok(None),
        Some(meta) if meta.kind == EntryKind::File => {
            verify_host_config_custody(&parent_dir, leaf, &meta.identity)?;
            let (fh, id) = parent_dir.open_child_file(leaf, Some(&meta.identity))?;
            let (bytes, after) = fh.read_all_bounded(MAX_JSON_BYTES as u64)?;
            if after != id {
                return Err(err(
                    ErrorKind::ConcurrentChurn,
                    "goodfence-hostcfg-churn",
                    "hook config changed during read",
                ));
            }
            Ok(Some((bytes, after)))
        }
        Some(_) => Err(err(
            ErrorKind::CustodyEscape,
            "goodfence-config-symlink",
            "refusing to follow symlink or non-regular hook config",
        )),
    }
}

/// Atomically write a user hook config file with `0600` / `PRIVATE_FILE` DACL and CAS identity re-verification.
pub fn write_host_config_cas(
    home: &Path,
    spec: &HostSpec,
    env: Option<&BTreeMap<String, String>>,
    expected_pre: Option<&FileIdentity>,
    data: &[u8],
) -> FenceResult<()> {
    let (base, parents, leaf) = config_base_and_rel(home, spec, env)?;
    let root_dir = sys::open_profile_dir(&base)?;
    let parent_dir = if parents.is_empty() {
        root_dir
    } else {
        root_dir.ensure_profile_client_rel(&parents)?
    };
    let verify_target = || {
        let now = parent_dir.lookup_child(leaf)?;
        if let Some(cur) = &now {
            if cur.kind != EntryKind::File {
                return Err(err(
                    ErrorKind::CustodyEscape,
                    "goodfence-config-symlink",
                    "hook config replaced by symlink or non-regular file",
                ));
            }
            verify_host_config_custody(&parent_dir, leaf, &cur.identity)?;
        }
        match (expected_pre, now) {
            (None, None) => Ok(()),
            (Some(exp), Some(cur)) if cur.identity == *exp => Ok(()),
            _ => Err(err(
                ErrorKind::ConcurrentChurn,
                "goodfence-hostcfg-cas",
                "hook config changed concurrently before atomic rename",
            )),
        }
    };
    verify_target()?;
    sys::atomic_write_checked_with(&parent_dir, leaf, data, sys::WriteBudget::Patient, verify_target)
}

/// Safely unlink a user hook config file only if its identity still matches `expected_id` and custody checks pass.
fn unlink_host_config_cas(
    home: &Path,
    spec: &HostSpec,
    env: Option<&BTreeMap<String, String>>,
    expected_id: &FileIdentity,
) -> FenceResult<()> {
    let (base, parents, leaf) = config_base_and_rel(home, spec, env)?;
    let root_dir = sys::open_profile_dir(&base)?;
    let parent_dir = if parents.is_empty() {
        root_dir
    } else {
        root_dir.open_profile_client_rel(&parents)?
    };
    match parent_dir.lookup_child(leaf)? {
        Some(cur) if cur.kind == EntryKind::File => {
            verify_host_config_custody(&parent_dir, leaf, &cur.identity)?;
            if cur.identity != *expected_id {
                return Err(err(
                    ErrorKind::ConcurrentChurn,
                    "goodfence-hostcfg-cas",
                    "hook config changed concurrently before unlink",
                ));
            }
            parent_dir.unlink_child(leaf)
        }
        Some(_) => Err(err(
            ErrorKind::CustodyEscape,
            "goodfence-config-symlink",
            "refusing to unlink symlink or non-regular hook config",
        )),
        None => Err(err(
            ErrorKind::ConcurrentChurn,
            "goodfence-hostcfg-cas",
            "hook config changed concurrently before unlink",
        )),
    }
}

#[derive(Clone, Debug)]
pub struct DetectedHost {
    pub spec: &'static HostSpec,
    pub detected: bool,
    pub root_path: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
    pub hook_state: String,
}

/// Detect installed agent hosts and inspect their hook configs read-only (never follows symlinks).
pub fn detect_hosts_with_env(home: &Path, env: Option<&BTreeMap<String, String>>) -> FenceResult<Vec<DetectedHost>> {
    let profile = sys::open_profile_dir(home)?;
    let mut out = Vec::new();
    for spec in HOSTS {
        let root_path = resolve_host_root_with_env(home, spec, env);
        let config_path = resolve_config_path_with_env(home, spec, env);
        let (detected, root_symlink) = if spec.detect_dir.is_empty() {
            (false, false)
        } else if let Some(over) = env_override_dir(spec, env) {
            match sys::open_profile_dir(&over) {
                Ok(_) => (true, false),
                Err(e) if e.kind == ErrorKind::CustodyEscape => (true, true),
                Err(_) => (false, false),
            }
        } else {
            let parts: Vec<&str> = spec.detect_dir.split('/').filter(|s| !s.is_empty()).collect();
            match profile.try_open_profile_client_rel(&parts) {
                Ok(Some(_)) => (true, false),
                Ok(None) => (false, false),
                Err(e) if e.kind == ErrorKind::CustodyEscape => (true, true),
                Err(_) => (false, false),
            }
        };

        let hook_state = if !detected {
            "not-detected".to_owned()
        } else if root_symlink {
            "symlinked".to_owned()
        } else if spec.wire_protocol == WireProtocol::Delegate {
            "passthrough".to_owned()
        } else if !hosts::supports_config(spec) {
            "n/a".to_owned()
        } else {
            match read_host_config_strict(home, spec, env) {
                Ok(None) => "missing".to_owned(),
                Ok(Some((bytes, _))) => match jsonsplice::inspect_hook_config(&bytes, spec.id) {
                    Ok(Some(_)) => "configured".to_owned(),
                    Ok(None) => "missing".to_owned(),
                    Err(e) => e.reason.as_str().to_owned(),
                },
                Err(e) if e.kind == ErrorKind::CustodyEscape => "symlinked".to_owned(),
                Err(_) => "unreadable".to_owned(),
            }
        };

        out.push(DetectedHost {
            spec,
            detected,
            root_path,
            config_path,
            hook_state,
        });
    }
    Ok(out)
}

pub fn detect_hosts(home: &Path) -> FenceResult<Vec<DetectedHost>> {
    detect_hosts_with_env(home, None)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupOp {
    Apply,
    Remove,
    Rollback,
}

impl SetupOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Remove => "remove",
            Self::Rollback => "rollback",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupScope {
    User,
    Project,
}

impl SetupScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Project => "project",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionKind {
    SpliceConfig,
    RemoveConfig,
    RollbackRestore,
    RollbackUnlink,
    RollbackSpliceRemove,
    WriteProjectRules,
    RemoveProjectRules,
    InstallSkill,
    PrintOnly,
    Unchanged,
}

impl ActionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SpliceConfig => "splice-config",
            Self::RemoveConfig => "remove-config",
            Self::RollbackRestore => "rollback-restore",
            Self::RollbackUnlink => "rollback-unlink",
            Self::RollbackSpliceRemove => "rollback-splice-remove",
            Self::WriteProjectRules => "write-project-rules",
            Self::RemoveProjectRules => "remove-project-rules",
            Self::InstallSkill => "install-skill",
            Self::PrintOnly => "print-only",
            Self::Unchanged => "unchanged",
        }
    }

    pub const fn mutates(self) -> bool {
        matches!(
            self,
            Self::SpliceConfig
                | Self::RemoveConfig
                | Self::RollbackRestore
                | Self::RollbackUnlink
                | Self::RollbackSpliceRemove
                | Self::WriteProjectRules
                | Self::RemoveProjectRules
                | Self::InstallSkill
        )
    }
}

#[derive(Clone, Debug)]
pub struct PlannedAction {
    pub host: &'static str,
    pub enforcement_class: &'static str,
    pub kind: ActionKind,
    pub path: PathBuf,
    pub existed: bool,
    pub pre_identity: Option<FileIdentity>,
    pub pre_bytes: Option<Vec<u8>>,
    pub post_bytes: Option<Vec<u8>>,
    pub pre_sha256: Option<String>,
    pub post_sha256: Option<String>,
    pub diff: String,
    pub note: String,
}

#[derive(Clone, Debug)]
pub struct SetupPlan {
    pub op: SetupOp,
    pub scope: SetupScope,
    pub shell: String,
    pub exe_identity: String,
    pub actions: Vec<PlannedAction>,
    pub plan_sha256: String,
}

#[derive(Clone, Debug)]
pub struct PlanRequest {
    pub op: SetupOp,
    pub scope: SetupScope,
    pub hosts: Vec<String>,
    pub shell: Option<String>,
    pub home: PathBuf,
    pub project_root: Option<PathBuf>,
    pub exe: PathBuf,
    pub state_base_override: Option<PathBuf>,
    pub env: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug)]
struct BackupJournal {
    host: String,
    path: String,
    existed: bool,
    post_sha256: String,
}

fn backup_key(host: &str, path: &Path) -> String {
    let tag = &sha256_hex(path.to_string_lossy().as_bytes())[..16];
    format!("{host}_{tag}")
}

fn resolve_backup_state_base(override_base: Option<&Path>) -> FenceResult<PathBuf> {
    let base = match override_base {
        Some(p) => {
            validate_state_base_path(p)?;
            p.to_path_buf()
        }
        None => state_base(false)?,
    };
    reject_git_ancestors(&base)?;
    Ok(base)
}

fn verify_private_dir_strict(dir: &SafeDirHandle, path: &Path) -> FenceResult<()> {
    sys::verify_private_state_dir(dir)?;
    #[cfg(unix)]
    {
        let st = sys::lstat_posix(path)?;
        if (st.mode & 0o170_000) != 0o040_000 || st.uid != sys::current_euid() || (st.mode & 0o077) != 0 {
            return Err(err(
                ErrorKind::UnsafeAcl,
                "goodfence-backup-mode",
                "backup directory must be owner-private 0700",
            ));
        }
        if let Some(parent) = path.parent() {
            crate::supervisor::verify_posix_ancestors(parent, false)?;
        }
    }
    #[cfg(windows)]
    {
        let rebound = sys::open_private_dir(path)?;
        let a = rebound.dir_identity()?;
        let b = dir.dir_identity()?;
        if (a.volume_id, a.file_id) != (b.volume_id, b.file_id) {
            return Err(err(
                ErrorKind::CustodyEscape,
                "goodfence-backup-swap",
                "backup directory changed",
            ));
        }
    }
    Ok(())
}

fn open_existing_backups_dir(override_base: Option<&Path>) -> FenceResult<Option<SafeDirHandle>> {
    let base = resolve_backup_state_base(override_base)?;
    let backups_path = base.join("host-backups");
    if !backups_path.exists() {
        return Ok(None);
    }
    let dir = sys::open_private_dir(&backups_path)?;
    verify_private_dir_strict(&dir, dir.path())?;
    Ok(Some(dir))
}

fn create_backups_dir(override_base: Option<&Path>) -> FenceResult<SafeDirHandle> {
    let base = resolve_backup_state_base(override_base)?;
    let base_dir = sys::create_private_dir(&base)?;
    let canon_base = base_dir.path().to_path_buf();
    reject_git_ancestors(&canon_base)?;
    verify_private_dir_strict(&base_dir, &canon_base)?;
    let backups_path = canon_base.join("host-backups");
    let backups_dir = base_dir.create_private_child("host-backups")?;
    verify_private_dir_strict(&backups_dir, &backups_path)?;
    Ok(backups_dir)
}

fn read_backup_journal(
    backups_dir: &SafeDirHandle,
    host: &str,
    path: &Path,
) -> FenceResult<Option<(BackupJournal, Option<Vec<u8>>)>> {
    let key = backup_key(host, path);
    let journal_name = format!("{key}.json");
    let Some(meta) = backups_dir.lookup_child(&journal_name)? else {
        return Ok(None);
    };
    if meta.kind != EntryKind::File {
        return Err(err(
            ErrorKind::UnsafeAcl,
            "goodfence-backup-corrupt",
            "backup journal is not a regular file",
        ));
    }
    backups_dir.verify_single_link(&journal_name, &meta.identity)?;
    let raw = custody::acl::read_private(backups_dir, &journal_name, MAX_JSON_BYTES as u64)?;
    let Value::Object(map) = parse_strict_json(&raw)? else {
        return Err(err(
            ErrorKind::IoRefusal,
            "goodfence-backup-corrupt",
            "invalid backup journal JSON",
        ));
    };
    if map.get("schema").and_then(Value::as_u64) != Some(1) {
        return Err(err(
            ErrorKind::IoRefusal,
            "goodfence-backup-corrupt",
            "unsupported backup journal schema",
        ));
    }
    let (Some(j_host), Some(j_path), Some(existed), Some(post_sha256)) = (
        map.get("host").and_then(Value::as_str),
        map.get("path").and_then(Value::as_str),
        map.get("existed").and_then(Value::as_bool),
        map.get("post_sha256").and_then(Value::as_str),
    ) else {
        return Err(err(
            ErrorKind::IoRefusal,
            "goodfence-backup-corrupt",
            "missing required backup journal fields",
        ));
    };
    let pre_sha256 = match map.get("pre_sha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(err(
                ErrorKind::IoRefusal,
                "goodfence-backup-corrupt",
                "invalid pre_sha256 in backup journal",
            ));
        }
    };
    let pre_bytes = if existed {
        let pre_name = format!("{key}.pre");
        let pre_meta = backups_dir.lookup_child(&pre_name)?.ok_or_else(|| {
            err(
                ErrorKind::IoRefusal,
                "goodfence-backup-missing",
                "backup pre-image file missing",
            )
        })?;
        if pre_meta.kind != EntryKind::File {
            return Err(err(
                ErrorKind::UnsafeAcl,
                "goodfence-backup-corrupt",
                "backup pre-image is not a regular file",
            ));
        }
        backups_dir.verify_single_link(&pre_name, &pre_meta.identity)?;
        let bytes = custody::acl::read_private(backups_dir, &pre_name, MAX_JSON_BYTES as u64)?;
        if let Some(expected) = &pre_sha256
            && sha256_hex(&bytes) != *expected
        {
            return Err(err(
                ErrorKind::IoRefusal,
                "goodfence-backup-corrupt",
                "backup pre-image SHA-256 mismatch",
            ));
        }
        Some(bytes)
    } else {
        None
    };
    Ok(Some((
        BackupJournal {
            host: j_host.to_owned(),
            path: j_path.to_owned(),
            existed,
            post_sha256: post_sha256.to_owned(),
        },
        pre_bytes,
    )))
}

fn write_backup_journal(
    backups_dir: &SafeDirHandle,
    host: &str,
    path: &Path,
    existed: bool,
    pre_bytes: Option<&[u8]>,
    pre_sha256: Option<&str>,
    post_sha256: &str,
) -> FenceResult<()> {
    let key = backup_key(host, path);
    if existed
        && let Some(bytes) = pre_bytes
    {
        sys::atomic_write_private_with(backups_dir, &format!("{key}.pre"), bytes, sys::WriteBudget::Patient)?;
    }
    let doc = json!({
        "schema": 1,
        "host": host,
        "path": path.to_string_lossy(),
        "existed": existed,
        "pre_sha256": pre_sha256,
        "post_sha256": post_sha256,
    });
    let mut encoded = serde_json::to_string(&doc)
        .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-backup-encode", e.to_string()))?;
    encoded.push('\n');
    sys::atomic_write_private_with(backups_dir, &format!("{key}.json"), encoded.as_bytes(), sys::WriteBudget::Patient)
}

/// Produce a minimal, zero-context, secret-redacting unified diff between `pre` and `post`.
/// Unmodified user bytes are NEVER emitted; removed slices render as `-<redacted N bytes>`,
/// and rollback/skill insertions render as `+<kind N bytes>`.
fn redacted_diff(
    path: &Path,
    pre: Option<&[u8]>,
    post: Option<&[u8]>,
    redact_insert_kind: Option<&str>,
) -> String {
    if pre == post {
        return String::new();
    }
    let before = pre.unwrap_or_default();
    let after = post.unwrap_or_default();
    let start = before.iter().zip(after.iter()).take_while(|(a, b)| a == b).count();
    let end = before[start..]
        .iter()
        .rev()
        .zip(after[start..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let old = &before[start..before.len() - end];
    let new = &after[start..after.len() - end];

    let left: Vec<String> = if old.is_empty() {
        Vec::new()
    } else {
        vec![format!("<redacted {} bytes>", old.len())]
    };
    let right: Vec<String> = if new.is_empty() {
        Vec::new()
    } else if let Some(kind) = redact_insert_kind {
        vec![format!("<{kind} {} bytes>", new.len())]
    } else {
        String::from_utf8_lossy(new)
            .lines()
            .map(safe_display_text)
            .collect()
    };
    if left.is_empty() && right.is_empty() {
        return String::new();
    }
    let display = safe_display_text(&path.display().to_string());
    let mut out = String::new();
    let _ = writeln!(out, "--- {display}");
    let _ = writeln!(out, "+++ {display}");
    let l_hdr = if left.is_empty() { "0,0".to_owned() } else { format!("1,{}", left.len()) };
    let r_hdr = if right.is_empty() { "0,0".to_owned() } else { format!("1,{}", right.len()) };
    let _ = writeln!(out, "@@ -{l_hdr} +{r_hdr} @@");
    for line in &left {
        let _ = writeln!(out, "-{line}");
    }
    for line in &right {
        let _ = writeln!(out, "+{line}");
    }
    out
}

/// Produce a minimal, secret-redacting unified diff between `pre` and `post` for plan display.
pub fn unified_diff(path: &Path, pre: Option<&[u8]>, post: Option<&[u8]>) -> String {
    redacted_diff(path, pre, post, None)
}

fn splice_project_rules(existing: Option<&[u8]>, remove: bool) -> FenceResult<Option<Vec<u8>>> {
    let text = match existing {
        None => {
            return Ok(if remove {
                None
            } else {
                Some(format!("{PROJECT_RULES_BODY}\n").into_bytes())
            });
        }
        Some(raw) => std::str::from_utf8(raw)
            .map_err(|_| err(ErrorKind::UnsafeConfig, "goodfence-rules-utf8", "project rules file is not valid UTF-8"))?,
    };
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let snippet = PROJECT_RULES_BODY.replace('\n', eol);
    if let (Some(start), Some(end_tag)) = (text.find(RULES_BEGIN), text.find(RULES_END))
        && start < end_tag
    {
        let mut after_end = end_tag + RULES_END.len();
        if text[after_end..].starts_with("\r\n") {
            after_end += 2;
        } else if text[after_end..].starts_with('\n') {
            after_end += 1;
        }
        let mut out = String::with_capacity(text.len() + snippet.len() + eol.len());
        out.push_str(&text[..start]);
        if !remove {
            out.push_str(&snippet);
            out.push_str(eol);
        }
        out.push_str(&text[after_end..]);
        if out.as_bytes() == existing.unwrap_or_default() {
            return Ok(None);
        }
        return Ok(Some(out.into_bytes()));
    }
    if remove {
        return Ok(None);
    }
    let mut out = text.to_owned();
    if !out.is_empty() {
        let dbl = format!("{eol}{eol}");
        if !out.ends_with(&dbl) {
            if out.ends_with(eol) || out.ends_with('\n') {
                out.push_str(eol);
            } else {
                out.push_str(&dbl);
            }
        }
    }
    out.push_str(&snippet);
    out.push_str(eol);
    Ok(Some(out.into_bytes()))
}

fn read_project_file_strict(root: &Path, rel: &str) -> FenceResult<Option<(Vec<u8>, FileIdentity)>> {
    let root_dir = SafeDirHandle::open_root(root)?;
    let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    let Some((&leaf, parents)) = parts.split_last() else {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-rules-path", "invalid project rules path"));
    };
    let parent_dir = if parents.is_empty() {
        root_dir
    } else {
        match root_dir.try_open_profile_client_rel(parents)? {
            Some(d) => d,
            None => return Ok(None),
        }
    };
    match parent_dir.lookup_child(leaf)? {
        None => Ok(None),
        Some(meta) if meta.kind == EntryKind::File => {
            let (fh, id) = parent_dir.open_child_file(leaf, Some(&meta.identity))?;
            let (bytes, after) = fh.read_all_bounded(MAX_PROJECT_RULES_BYTES)?;
            if after != id {
                return Err(err(ErrorKind::ConcurrentChurn, "goodfence-rules-churn", "rules file changed during read"));
            }
            Ok(Some((bytes, after)))
        }
        Some(_) => Err(err(
            ErrorKind::CustodyEscape,
            "goodfence-rules-symlink",
            "refusing to follow symlink or non-regular project rules file",
        )),
    }
}

fn write_project_file_cas(
    root: &Path,
    rel: &str,
    expected_pre: Option<&FileIdentity>,
    data: &[u8],
) -> FenceResult<()> {
    let root_dir = SafeDirHandle::open_root(root)?;
    let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    let Some((&leaf, parents)) = parts.split_last() else {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-rules-path", "invalid project rules path"));
    };
    let parent_dir = if parents.is_empty() {
        root_dir
    } else {
        root_dir.ensure_profile_client_rel(parents)?
    };
    sys::atomic_write_profile_with(&parent_dir, leaf, data, sys::WriteBudget::Patient, || {
        let now = parent_dir.lookup_child(leaf)?;
        match (expected_pre, now) {
            (None, None) => Ok(()),
            (Some(exp), Some(cur)) if cur.kind == EntryKind::File && cur.identity == *exp => Ok(()),
            (_, Some(cur)) if cur.kind != EntryKind::File => Err(err(
                ErrorKind::CustodyEscape,
                "goodfence-rules-symlink",
                "project rules file replaced by symlink",
            )),
            _ => Err(err(
                ErrorKind::ConcurrentChurn,
                "goodfence-rules-cas",
                "project rules file changed concurrently",
            )),
        }
    })
}

fn unlink_project_file_cas(
    root: &Path,
    rel: &str,
    expected_id: &FileIdentity,
) -> FenceResult<()> {
    let root_dir = SafeDirHandle::open_root(root)?;
    let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    let Some((&leaf, parents)) = parts.split_last() else {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-rules-path", "invalid project rules path"));
    };
    let parent_dir = if parents.is_empty() {
        root_dir
    } else {
        root_dir.open_profile_client_rel(parents)?
    };
    match parent_dir.lookup_child(leaf)? {
        Some(cur) if cur.kind == EntryKind::File && cur.identity == *expected_id => {
            parent_dir.verify_single_link(leaf, &cur.identity)?;
            parent_dir.unlink_child(leaf)
        }
        Some(cur) if cur.kind != EntryKind::File => Err(err(
            ErrorKind::CustodyEscape,
            "goodfence-rules-symlink",
            "refusing to unlink symlink or non-regular project rules file",
        )),
        _ => Err(err(
            ErrorKind::ConcurrentChurn,
            "goodfence-rules-cas",
            "project rules file changed concurrently before unlink",
        )),
    }
}

fn compute_plan_sha256(
    op: SetupOp,
    scope: SetupScope,
    shell: &str,
    exe_identity: &str,
    actions: &[PlannedAction],
) -> String {
    let mut rows: Vec<Value> = actions
        .iter()
        .map(|a| {
            json!({
                "host": a.host,
                "kind": a.kind.as_str(),
                "path": a.path.to_string_lossy(),
                "existed": a.existed,
                "pre_sha256": a.pre_sha256,
                "post_sha256": a.post_sha256,
            })
        })
        .collect();
    rows.sort_by(|a, b| {
        (
            a["host"].as_str().unwrap_or(""),
            a["path"].as_str().unwrap_or(""),
        )
            .cmp(&(
                b["host"].as_str().unwrap_or(""),
                b["path"].as_str().unwrap_or(""),
            ))
    });
    let canonical = json!({
        "schema": 1,
        "op": op.as_str(),
        "scope": scope.as_str(),
        "shell": shell,
        "exe_identity": exe_identity,
        "actions": rows,
    });
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    sha256_hex(&bytes)
}

/// Build a deterministic, 100% read-only `SetupPlan` (creates ZERO files or state directories).
pub fn build_plan(req: &PlanRequest) -> FenceResult<SetupPlan> {
    let shell_label = req
        .shell
        .clone()
        .unwrap_or_else(|| if cfg!(windows) { "cmd".into() } else { "posix".into() });
    if let Some(sh) = req.shell.as_deref()
        && !matches!(sh, "cmd" | "powershell" | "pwsh" | "git-bash")
    {
        return Err(err(
            ErrorKind::UnsafeConfig,
            "goodfence-hook-shell",
            "expected cmd, powershell, pwsh or git-bash",
        ));
    }
    let exe_identity = crate::stop::adapter::verified_hook_exe_str(&req.exe)?;
    let selected_specs: Vec<&'static HostSpec> = if req.hosts.is_empty() {
        match req.scope {
            SetupScope::User => detect_hosts_with_env(&req.home, req.env.as_ref())?
                .into_iter()
                .filter(|d| d.detected)
                .map(|d| d.spec)
                .collect(),
            SetupScope::Project => HOSTS
                .iter()
                .filter(|h| !h.project_rules_rel.is_empty())
                .collect(),
        }
    } else {
        let mut out = Vec::new();
        for id in &req.hosts {
            let spec = hosts::get_host(id).ok_or_else(|| {
                err(
                    ErrorKind::UnsafeConfig,
                    "goodfence-setup-host",
                    format!("unsupported host `{id}`"),
                )
            })?;
            if !out.iter().any(|s: &&HostSpec| s.id == spec.id) {
                out.push(spec);
            }
        }
        out
    };

    let mut actions = Vec::new();
    match req.scope {
        SetupScope::User => {
            let backups_dir = if req.op == SetupOp::Rollback {
                open_existing_backups_dir(req.state_base_override.as_deref())?
            } else {
                None
            };
            for spec in &selected_specs {
                let Some(cfg_path) = resolve_config_path_with_env(&req.home, spec, req.env.as_ref()) else {
                    actions.push(PlannedAction {
                        host: spec.id,
                        enforcement_class: spec.enforcement_class.as_str(),
                        kind: ActionKind::PrintOnly,
                        path: PathBuf::new(),
                        existed: false,
                        pre_identity: None,
                        pre_bytes: None,
                        post_bytes: None,
                        pre_sha256: None,
                        post_sha256: None,
                        diff: String::new(),
                        note: format!(
                            "advisory/print-only host (`{}`): use `--scope project` or `goodfence attach --pre-push`",
                            spec.enforcement_class.as_str()
                        ),
                    });
                    continue;
                };
                // Enforce Stop-Line R2: only verified Tier 1 `auto_splice_user` hosts may be mutated in user scope!
                if !spec.auto_splice_user {
                    let preview = if hosts::supports_config(spec) {
                        stop_config_for_exe_with_shell(spec.id, &req.exe, req.shell.as_deref())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let note = if spec.wire_protocol == WireProtocol::Delegate {
                        "passthrough host: inherits Claude Code / Codex hooks (never mutated)".to_owned()
                    } else if preview.is_empty() {
                        format!("Tier 2 print-only host ({}); not auto-spliced", spec.enforcement_class.as_str())
                    } else {
                        format!(
                            "Tier 2 print-only host ({}); paste into {}:\n{preview}",
                            spec.enforcement_class.as_str(),
                            cfg_path.display()
                        )
                    };
                    actions.push(PlannedAction {
                        host: spec.id,
                        enforcement_class: spec.enforcement_class.as_str(),
                        kind: ActionKind::PrintOnly,
                        path: cfg_path,
                        existed: false,
                        pre_identity: None,
                        pre_bytes: None,
                        post_bytes: None,
                        pre_sha256: None,
                        post_sha256: None,
                        diff: String::new(),
                        note,
                    });
                    continue;
                }

                let existing = read_host_config_strict(&req.home, spec, req.env.as_ref())?;
                let existed = existing.is_some();
                let (pre_bytes, pre_identity) = match existing {
                    Some((b, id)) => (Some(b), Some(id)),
                    None => (None, None),
                };
                let pre_sha = pre_bytes.as_deref().map(sha256_hex);

                match req.op {
                    SetupOp::Apply => {
                        let (cmd, cmd_win) = render_host_commands_for_exe(spec.id, &req.exe, req.shell.as_deref())?;
                        let spliced = jsonsplice::splice_apply(
                            pre_bytes.as_deref(),
                            spec.id,
                            &cmd,
                            cmd_win.as_deref(),
                        )
                        .map_err(jsonsplice::SpliceError::into_fence_error)?;
                        let post_sha = sha256_hex(&spliced.bytes);
                        if !spliced.changed {
                            actions.push(PlannedAction {
                                host: spec.id,
                                enforcement_class: spec.enforcement_class.as_str(),
                                kind: ActionKind::Unchanged,
                                path: cfg_path,
                                existed,
                                pre_identity,
                                pre_bytes,
                                post_bytes: Some(spliced.bytes),
                                pre_sha256: pre_sha,
                                post_sha256: Some(post_sha),
                                diff: String::new(),
                                note: "already configured (no-op)".to_owned(),
                            });
                        } else {
                            let diff = unified_diff(&cfg_path, pre_bytes.as_deref(), Some(&spliced.bytes));
                            actions.push(PlannedAction {
                                host: spec.id,
                                enforcement_class: spec.enforcement_class.as_str(),
                                kind: ActionKind::SpliceConfig,
                                path: cfg_path,
                                existed,
                                pre_identity,
                                pre_bytes,
                                post_bytes: Some(spliced.bytes),
                                pre_sha256: pre_sha,
                                post_sha256: Some(post_sha),
                                diff,
                                note: if existed { "splice Stop hook into existing config" } else { "create Stop hook config" }.to_owned(),
                            });
                        }
                    }
                    SetupOp::Remove => {
                        let Some(raw) = pre_bytes.as_deref() else {
                            actions.push(PlannedAction {
                                host: spec.id,
                                enforcement_class: spec.enforcement_class.as_str(),
                                kind: ActionKind::Unchanged,
                                path: cfg_path,
                                existed: false,
                                pre_identity: None,
                                pre_bytes: None,
                                post_bytes: None,
                                pre_sha256: None,
                                post_sha256: None,
                                diff: String::new(),
                                note: "config absent (no-op)".to_owned(),
                            });
                            continue;
                        };
                        let spliced = jsonsplice::splice_remove(raw, spec.id)
                            .map_err(jsonsplice::SpliceError::into_fence_error)?;
                        let post_sha = sha256_hex(&spliced.bytes);
                        if !spliced.changed {
                            actions.push(PlannedAction {
                                host: spec.id,
                                enforcement_class: spec.enforcement_class.as_str(),
                                kind: ActionKind::Unchanged,
                                path: cfg_path,
                                existed: true,
                                pre_identity,
                                pre_bytes,
                                post_bytes: Some(spliced.bytes),
                                pre_sha256: pre_sha,
                                post_sha256: Some(post_sha),
                                diff: String::new(),
                                note: "no Goodfence Stop hook present (no-op)".to_owned(),
                            });
                        } else {
                            let diff = unified_diff(&cfg_path, pre_bytes.as_deref(), Some(&spliced.bytes));
                            actions.push(PlannedAction {
                                host: spec.id,
                                enforcement_class: spec.enforcement_class.as_str(),
                                kind: ActionKind::RemoveConfig,
                                path: cfg_path,
                                existed: true,
                                pre_identity,
                                pre_bytes,
                                post_bytes: Some(spliced.bytes),
                                pre_sha256: pre_sha,
                                post_sha256: Some(post_sha),
                                diff,
                                note: "remove owned Goodfence Stop hook".to_owned(),
                            });
                        }
                    }
                    SetupOp::Rollback => {
                        let Some(raw) = pre_bytes.as_deref() else {
                            actions.push(PlannedAction {
                                host: spec.id,
                                enforcement_class: spec.enforcement_class.as_str(),
                                kind: ActionKind::Unchanged,
                                path: cfg_path,
                                existed: false,
                                pre_identity: None,
                                pre_bytes: None,
                                post_bytes: None,
                                pre_sha256: None,
                                post_sha256: None,
                                diff: String::new(),
                                note: "config absent (nothing to roll back)".to_owned(),
                            });
                            continue;
                        };
                        let current_sha = pre_sha.clone().unwrap_or_default();
                        let journal = match backups_dir.as_ref() {
                            Some(dir) => read_backup_journal(dir, spec.id, &cfg_path)?,
                            None => None,
                        };
                        if let Some((j, restored)) = journal
                            && j.host == spec.id
                            && j.path == cfg_path.to_string_lossy()
                            && current_sha == j.post_sha256
                        {
                            if j.existed {
                                let target = restored.ok_or_else(|| {
                                    err(ErrorKind::IoRefusal, "goodfence-backup-missing", "missing backup pre-image")
                                })?;
                                let post_sha = sha256_hex(&target);
                                let diff = redacted_diff(&cfg_path, Some(raw), Some(&target), Some("hook"));
                                actions.push(PlannedAction {
                                    host: spec.id,
                                    enforcement_class: spec.enforcement_class.as_str(),
                                    kind: ActionKind::RollbackRestore,
                                    path: cfg_path,
                                    existed: true,
                                    pre_identity,
                                    pre_bytes,
                                    post_bytes: Some(target),
                                    pre_sha256: pre_sha,
                                    post_sha256: Some(post_sha),
                                    diff,
                                    note: "restore exact pre-image from private backup".to_owned(),
                                });
                            } else {
                                let diff = redacted_diff(&cfg_path, Some(raw), None, Some("hook"));
                                actions.push(PlannedAction {
                                    host: spec.id,
                                    enforcement_class: spec.enforcement_class.as_str(),
                                    kind: ActionKind::RollbackUnlink,
                                    path: cfg_path,
                                    existed: true,
                                    pre_identity,
                                    pre_bytes,
                                    post_bytes: None,
                                    pre_sha256: pre_sha,
                                    post_sha256: None,
                                    diff,
                                    note: "unlink config file created by setup (was absent)".to_owned(),
                                });
                            }
                        } else {
                            let spliced = jsonsplice::splice_remove(raw, spec.id)
                                .map_err(jsonsplice::SpliceError::into_fence_error)?;
                            let post_sha = sha256_hex(&spliced.bytes);
                            if !spliced.changed {
                                actions.push(PlannedAction {
                                    host: spec.id,
                                    enforcement_class: spec.enforcement_class.as_str(),
                                    kind: ActionKind::Unchanged,
                                    path: cfg_path,
                                    existed: true,
                                    pre_identity,
                                    pre_bytes,
                                    post_bytes: Some(spliced.bytes),
                                    pre_sha256: pre_sha,
                                    post_sha256: Some(post_sha),
                                    diff: String::new(),
                                    note: "no owned Goodfence Stop hook to roll back".to_owned(),
                                });
                            } else {
                                let diff = redacted_diff(&cfg_path, Some(raw), Some(&spliced.bytes), Some("hook"));
                                actions.push(PlannedAction {
                                    host: spec.id,
                                    enforcement_class: spec.enforcement_class.as_str(),
                                    kind: ActionKind::RollbackSpliceRemove,
                                    path: cfg_path,
                                    existed: true,
                                    pre_identity,
                                    pre_bytes,
                                    post_bytes: Some(spliced.bytes),
                                    pre_sha256: pre_sha,
                                    post_sha256: Some(post_sha),
                                    diff,
                                    note: "file modified since apply; safely removing owned Goodfence span only".to_owned(),
                                });
                            }
                        }
                    }
                }
            }
            // On Windows, `setup --apply` wires both user hooks and native bundled skills in one command.
            if cfg!(windows) && req.op == SetupOp::Apply {
                let skill_bytes = crate::skills::SKILL_MD.as_bytes();
                let post_sha = sha256_hex(skill_bytes);
                for spec in &selected_specs {
                    if let Some((skill_path, existing_bytes)) =
                        crate::skills::plan_skill_for_host(&req.home, spec, crate::skills::SKILL_MD)?
                    {
                        let existed = existing_bytes.is_some();
                        let pre_sha = existing_bytes.as_deref().map(sha256_hex);
                        let diff = redacted_diff(
                            &skill_path,
                            existing_bytes.as_deref(),
                            Some(skill_bytes),
                            Some("skill"),
                        );
                        actions.push(PlannedAction {
                            host: spec.id,
                            enforcement_class: spec.enforcement_class.as_str(),
                            kind: ActionKind::InstallSkill,
                            path: skill_path,
                            existed,
                            pre_identity: None,
                            pre_bytes: existing_bytes,
                            post_bytes: Some(skill_bytes.to_vec()),
                            pre_sha256: pre_sha,
                            post_sha256: Some(post_sha.clone()),
                            diff,
                            note: if existed {
                                "update bundled Goodfence SKILL.md"
                            } else {
                                "install bundled Goodfence SKILL.md"
                            }
                            .to_owned(),
                        });
                    }
                }
            }
        }
        SetupScope::Project => {
            let project_root = req.project_root.as_deref().unwrap_or_else(|| Path::new("."));
            let backups_dir = if req.op == SetupOp::Rollback {
                open_existing_backups_dir(req.state_base_override.as_deref())?
            } else {
                None
            };
            for spec in selected_specs {
                if spec.project_rules_rel.is_empty() {
                    actions.push(PlannedAction {
                        host: spec.id,
                        enforcement_class: spec.enforcement_class.as_str(),
                        kind: ActionKind::PrintOnly,
                        path: PathBuf::new(),
                        existed: false,
                        pre_identity: None,
                        pre_bytes: None,
                        post_bytes: None,
                        pre_sha256: None,
                        post_sha256: None,
                        diff: String::new(),
                        note: "no project-scope rules file for this host".to_owned(),
                    });
                    continue;
                }
                let path = join_rel(project_root, spec.project_rules_rel);
                let existing = read_project_file_strict(project_root, spec.project_rules_rel)?;
                let existed = existing.is_some();
                let (pre_bytes, pre_identity) = match existing {
                    Some((b, id)) => (Some(b), Some(id)),
                    None => (None, None),
                };
                let pre_sha = pre_bytes.as_deref().map(sha256_hex);
                match req.op {
                    SetupOp::Apply => match splice_project_rules(pre_bytes.as_deref(), false)? {
                        None => {
                            actions.push(PlannedAction {
                                host: spec.id,
                                enforcement_class: spec.enforcement_class.as_str(),
                                kind: ActionKind::Unchanged,
                                path,
                                existed,
                                pre_identity,
                                pre_bytes: pre_bytes.clone(),
                                post_bytes: pre_bytes,
                                pre_sha256: pre_sha.clone(),
                                post_sha256: pre_sha,
                                diff: String::new(),
                                note: "project rules unchanged (no-op)".to_owned(),
                            });
                        }
                        Some(post) => {
                            let post_sha = sha256_hex(&post);
                            let diff = unified_diff(&path, pre_bytes.as_deref(), Some(&post));
                            actions.push(PlannedAction {
                                host: spec.id,
                                enforcement_class: spec.enforcement_class.as_str(),
                                kind: ActionKind::WriteProjectRules,
                                path,
                                existed,
                                pre_identity,
                                pre_bytes,
                                post_bytes: Some(post),
                                pre_sha256: pre_sha,
                                post_sha256: Some(post_sha),
                                diff,
                                note: "write portable Goodfence project rules block (no machine paths)".to_owned(),
                            });
                        }
                    },
                    SetupOp::Remove => match splice_project_rules(pre_bytes.as_deref(), true)? {
                        None => {
                            actions.push(PlannedAction {
                                host: spec.id,
                                enforcement_class: spec.enforcement_class.as_str(),
                                kind: ActionKind::Unchanged,
                                path,
                                existed,
                                pre_identity,
                                pre_bytes: pre_bytes.clone(),
                                post_bytes: pre_bytes,
                                pre_sha256: pre_sha.clone(),
                                post_sha256: pre_sha,
                                diff: String::new(),
                                note: "project rules unchanged (no-op)".to_owned(),
                            });
                        }
                        Some(post) => {
                            let post_opt = (!post.is_empty() && post != b"\n" && post != b"\r\n").then_some(post);
                            let post_sha = post_opt.as_deref().map(sha256_hex);
                            let diff = unified_diff(&path, pre_bytes.as_deref(), post_opt.as_deref());
                            actions.push(PlannedAction {
                                host: spec.id,
                                enforcement_class: spec.enforcement_class.as_str(),
                                kind: ActionKind::RemoveProjectRules,
                                path,
                                existed,
                                pre_identity,
                                pre_bytes,
                                post_bytes: post_opt,
                                pre_sha256: pre_sha,
                                post_sha256: post_sha,
                                diff,
                                note: "remove portable Goodfence project rules block".to_owned(),
                            });
                        }
                    },
                    SetupOp::Rollback => {
                        let current_sha = pre_sha.clone().unwrap_or_default();
                        let journal = match backups_dir.as_ref() {
                            Some(dir) => read_backup_journal(dir, spec.id, &path)?,
                            None => None,
                        };
                        if let Some((j, restored)) = journal
                            && j.host == spec.id
                            && j.path == path.to_string_lossy()
                            && current_sha == j.post_sha256
                        {
                            if j.existed {
                                let target = restored.ok_or_else(|| {
                                    err(ErrorKind::IoRefusal, "goodfence-backup-missing", "missing backup pre-image")
                                })?;
                                let post_sha = sha256_hex(&target);
                                let diff = redacted_diff(&path, pre_bytes.as_deref(), Some(&target), Some("snippet"));
                                actions.push(PlannedAction {
                                    host: spec.id,
                                    enforcement_class: spec.enforcement_class.as_str(),
                                    kind: ActionKind::RollbackRestore,
                                    path,
                                    existed,
                                    pre_identity,
                                    pre_bytes,
                                    post_bytes: Some(target),
                                    pre_sha256: pre_sha,
                                    post_sha256: Some(post_sha),
                                    diff,
                                    note: "restore exact project rules pre-image from private backup".to_owned(),
                                });
                            } else if let Some(raw) = pre_bytes.as_deref() {
                                let diff = redacted_diff(&path, Some(raw), None, Some("snippet"));
                                actions.push(PlannedAction {
                                    host: spec.id,
                                    enforcement_class: spec.enforcement_class.as_str(),
                                    kind: ActionKind::RollbackUnlink,
                                    path,
                                    existed: true,
                                    pre_identity,
                                    pre_bytes,
                                    post_bytes: None,
                                    pre_sha256: pre_sha,
                                    post_sha256: None,
                                    diff,
                                    note: "unlink project rules file created by setup (was absent)".to_owned(),
                                });
                            } else {
                                actions.push(PlannedAction {
                                    host: spec.id,
                                    enforcement_class: spec.enforcement_class.as_str(),
                                    kind: ActionKind::Unchanged,
                                    path,
                                    existed: false,
                                    pre_identity: None,
                                    pre_bytes: None,
                                    post_bytes: None,
                                    pre_sha256: None,
                                    post_sha256: None,
                                    diff: String::new(),
                                    note: "project rules absent (nothing to roll back)".to_owned(),
                                });
                            }
                            continue;
                        }
                        let Some(raw) = pre_bytes.as_deref() else {
                            actions.push(PlannedAction {
                                host: spec.id,
                                enforcement_class: spec.enforcement_class.as_str(),
                                kind: ActionKind::Unchanged,
                                path,
                                existed: false,
                                pre_identity: None,
                                pre_bytes: None,
                                post_bytes: None,
                                pre_sha256: None,
                                post_sha256: None,
                                diff: String::new(),
                                note: "project rules absent (nothing to roll back)".to_owned(),
                            });
                            continue;
                        };
                        match splice_project_rules(Some(raw), true)? {
                                None => {
                                    actions.push(PlannedAction {
                                        host: spec.id,
                                        enforcement_class: spec.enforcement_class.as_str(),
                                        kind: ActionKind::Unchanged,
                                        path,
                                        existed: true,
                                        pre_identity,
                                        pre_bytes: pre_bytes.clone(),
                                        post_bytes: pre_bytes,
                                        pre_sha256: pre_sha.clone(),
                                        post_sha256: pre_sha,
                                        diff: String::new(),
                                        note: "no Goodfence project rules block to roll back".to_owned(),
                                    });
                                }
                                Some(post) => {
                                    let post_sha = sha256_hex(&post);
                                    let diff = redacted_diff(&path, Some(raw), Some(&post), Some("snippet"));
                                    actions.push(PlannedAction {
                                        host: spec.id,
                                        enforcement_class: spec.enforcement_class.as_str(),
                                        kind: ActionKind::RollbackSpliceRemove,
                                        path,
                                        existed: true,
                                        pre_identity,
                                        pre_bytes,
                                        post_bytes: Some(post),
                                        pre_sha256: pre_sha,
                                        post_sha256: Some(post_sha),
                                        diff,
                                        note: "file modified since apply; safely removing Goodfence rules block only".to_owned(),
                                    });
                                }
                            }
                    }
                }
            }
        }
    }

    let plan_sha256 = compute_plan_sha256(req.op, req.scope, &shell_label, &exe_identity, &actions);
    Ok(SetupPlan {
        op: req.op,
        scope: req.scope,
        shell: shell_label,
        exe_identity,
        actions,
        plan_sha256,
    })
}

/// Execute an approved `SetupPlan` with private backup custody and atomic CAS writes.
pub fn execute_plan(req: &PlanRequest, plan: &SetupPlan) -> FenceResult<usize> {
    let any_journaled_mutations = plan.actions.iter().any(|a| {
        matches!(
            a.kind,
            ActionKind::SpliceConfig
                | ActionKind::RemoveConfig
                | ActionKind::RollbackRestore
                | ActionKind::RollbackUnlink
                | ActionKind::RollbackSpliceRemove
                | ActionKind::WriteProjectRules
                | ActionKind::RemoveProjectRules
        )
    });
    let mut applied = 0usize;
    let backups_dir = if any_journaled_mutations {
        Some(create_backups_dir(req.state_base_override.as_deref())?)
    } else {
        None
    };
    let _lock = if let Some(dir) = backups_dir.as_ref() {
        Some(dir.state_lock_until(Instant::now() + Duration::from_secs(10))?)
    } else {
        None
    };

    for action in &plan.actions {
        if !action.kind.mutates() {
            continue;
        }
        let spec = hosts::get_host(action.host).ok_or_else(|| {
            err(
                ErrorKind::UnsafeConfig,
                "goodfence-setup-host",
                format!("unknown host `{}`", action.host),
            )
        })?;
        match action.kind {
            ActionKind::SpliceConfig | ActionKind::RemoveConfig => {
                let post = action.post_bytes.as_deref().ok_or_else(|| {
                    err(ErrorKind::IoRefusal, "goodfence-setup-empty", "missing planned bytes")
                })?;
                let post_sha = action.post_sha256.as_deref().unwrap_or("");
                if let Some(dir) = backups_dir.as_ref() {
                    write_backup_journal(
                        dir,
                        spec.id,
                        &action.path,
                        action.existed,
                        action.pre_bytes.as_deref(),
                        action.pre_sha256.as_deref(),
                        post_sha,
                    )?;
                }
                write_host_config_cas(&req.home, spec, req.env.as_ref(), action.pre_identity.as_ref(), post)?;
                applied += 1;
            }
            ActionKind::RollbackRestore | ActionKind::RollbackSpliceRemove => {
                let post = action.post_bytes.as_deref().ok_or_else(|| {
                    err(ErrorKind::IoRefusal, "goodfence-setup-empty", "missing rollback bytes")
                })?;
                match plan.scope {
                    SetupScope::User => {
                        write_host_config_cas(&req.home, spec, req.env.as_ref(), action.pre_identity.as_ref(), post)?;
                    }
                    SetupScope::Project => {
                        let root = req.project_root.as_deref().unwrap_or_else(|| Path::new("."));
                        write_project_file_cas(root, spec.project_rules_rel, action.pre_identity.as_ref(), post)?;
                    }
                }
                applied += 1;
            }
            ActionKind::RollbackUnlink => {
                let id = action.pre_identity.as_ref().ok_or_else(|| {
                    err(ErrorKind::IoRefusal, "goodfence-setup-empty", "missing file identity for unlink")
                })?;
                match plan.scope {
                    SetupScope::User => unlink_host_config_cas(&req.home, spec, req.env.as_ref(), id)?,
                    SetupScope::Project => {
                        let root = req.project_root.as_deref().unwrap_or_else(|| Path::new("."));
                        unlink_project_file_cas(root, spec.project_rules_rel, id)?;
                    }
                }
                applied += 1;
            }
            ActionKind::WriteProjectRules | ActionKind::RemoveProjectRules => {
                let root = req.project_root.as_deref().unwrap_or_else(|| Path::new("."));
                let post_sha = action.post_sha256.as_deref().unwrap_or("");
                if let Some(dir) = backups_dir.as_ref() {
                    write_backup_journal(
                        dir,
                        spec.id,
                        &action.path,
                        action.existed,
                        action.pre_bytes.as_deref(),
                        action.pre_sha256.as_deref(),
                        post_sha,
                    )?;
                }
                if let Some(post) = action.post_bytes.as_deref() {
                    write_project_file_cas(root, spec.project_rules_rel, action.pre_identity.as_ref(), post)?;
                } else {
                    let id = action.pre_identity.as_ref().ok_or_else(|| {
                        err(ErrorKind::IoRefusal, "goodfence-setup-empty", "missing file identity for unlink")
                    })?;
                    unlink_project_file_cas(root, spec.project_rules_rel, id)?;
                }
                applied += 1;
            }
            ActionKind::InstallSkill => {
                crate::skills::install_for_hosts(&req.home, crate::skills::SKILL_MD, Some(&[spec.id]), false)?;
                applied += 1;
            }
            ActionKind::PrintOnly | ActionKind::Unchanged => {}
        }
    }
    Ok(applied)
}
