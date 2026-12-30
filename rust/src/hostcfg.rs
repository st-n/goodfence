#![forbid(unsafe_code)]
//! Custody-safe host configuration detection, planning (`plan-sha256`), atomic CAS splicing,
//! private backup/journal management (`<state_dir>/host-backups/`), and safe rollback.

use crate::custody::{self, home::{Use, bind, locate}, paths, state::{base_for, reject_git_ancestors, validate_state_base_path}};
use crate::hosts::{self, HOSTS, HostSpec, WireProtocol};
use crate::jsonsplice::{self, MAX_JSON_BYTES};
use crate::skills::{EDITED, HINT, around, holds_hint};
use crate::stop::adapter::{render_host_commands_for_exe, stop_config_for_exe_with_shell};
use crate::stop::safe_display_text;
use crate::supervisor::{foreign::{self, Doubt}, only_ours, open_settings_dir, parse_strict_json, verify_private_dir};
use crate::sys::{self, SafeDirHandle};
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult, FileIdentity};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_PROJECT_RULES_BYTES: u64 = 512 * 1024;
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

/// The home folder for `doctor`, which only looks and so follows any link. `None` if it is not there.
pub(crate) fn existing_home_dir() -> FenceResult<Option<PathBuf>> {
    let Some(path) = locate(Use::Settings)? else { return Ok(None) };
    match std::fs::metadata(&path) {
        Ok(_) => Ok(Some(custody::acl::resolve_user_dir(&path).unwrap_or(path))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err(ErrorKind::IoRefusal, "goodfence-home", format!("cannot access `{}`: {e}", path.display()))),
    }
}

/// The folder that holds the settings of an app, which a variable of the app can move.
pub(crate) fn open_settings_base(base: &Path) -> FenceResult<SafeDirHandle> {
    open_settings_dir(&bind(base, Use::Settings, "user hook settings")?.0)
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
        verify_config_mode(st.mode, st.uid, st.gid, |_, _| st.has_own_group())?;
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
    let root_dir = match open_settings_base(&base) {
        Ok(d) => d,
        Err(e) if e.kind == ErrorKind::IoRefusal && !base.exists() => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut parent_dir = root_dir;
    for part in parents {
        let Some(dir) = parent_dir.try_open_profile_client_rel(&[part])? else { return Ok(None) };
        only_ours(&dir)?;
        parent_dir = dir;
    }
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

/// Atomically write a user hook config file with CAS identity re-verification. A new one gets `0600` / `PRIVATE_FILE`
/// DACL, and on Unix an old one keeps its rights if only its owner may write it.
pub fn write_host_config_cas(
    home: &Path,
    spec: &HostSpec,
    env: Option<&BTreeMap<String, String>>,
    expected_pre: Option<&FileIdentity>,
    data: &[u8],
) -> FenceResult<()> {
    let (base, parents, leaf) = config_base_and_rel(home, spec, env)?;
    let root_dir = open_settings_base(&base)?;
    let parent_dir = parents.iter().try_fold(root_dir, |above, part| {
        let dir = above.ensure_profile_client_rel(&[part])?;
        only_ours(&dir).map(|()| dir)
    })?;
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
    // A file that a group may write is closed, because a hook is a command. Windows gives these files a list of their own.
    let rights = if cfg!(unix) && expected_pre.is_some() { Some(parent_dir.child_rights(leaf)?) } else { None };
    if let Some(rights) = rights.filter(|rights| rights & 0o022 == 0) {
        return sys::atomic_write_like(&parent_dir, leaf, data, rights, verify_target);
    }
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
    let root_dir = open_settings_base(&base)?;
    let parent_dir = parents.iter().try_fold(root_dir, |above, part| {
        let dir = above.open_profile_client_rel(&[part])?;
        only_ours(&dir).map(|()| dir)
    })?;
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
    pub doubt: Option<Doubt>,
}

/// What is wrong with one entry for the hook. One that goodfence did not write is not judged.
fn entry_doubt(command: &str, spec: &HostSpec) -> Option<Doubt> {
    let start = command.strip_suffix(&format!(" hook stop --host {}", spec.id)).filter(|_| jsonsplice::runs_goodfence_stop(command, spec.id))?;
    let words = jsonsplice::tokenize_command(start)?;
    let (exe, is_older) = (Path::new(&words[0]), words[1..] == ["-I", "-m", "goodfence"]);
    if !exe.is_absolute() || !(is_older || words.len() == 1) {
        return None;
    }
    // The shell makes another path of these.
    let is_literal = !words[0].contains(['$', '`', '%', '*', '?', '[', '{']) && (cfg!(windows) || !words[0].contains('\\'));
    if is_literal { foreign::doubt(exe, is_older) } else { is_older.then_some(foreign::OLDER) }
}

/// The worst that is wrong with the entries for the hook. One that is switched off counts as absent.
pub(crate) fn doubt(raw: &[u8], spec: &HostSpec, on_windows: bool) -> Option<Doubt> {
    [foreign::DEAD, foreign::OLDER].into_iter().find(|wanted| {
        !jsonsplice::find_hooks(raw, spec, Some(on_windows), |event, command| event == spec.event_name && entry_doubt(command, spec) == Some(*wanted)).is_empty()
    })
}

/// Detect installed agent hosts and inspect their hook configs read-only (never follows symlinks).
pub fn detect_hosts_with_env(home: &Path, env: Option<&BTreeMap<String, String>>) -> FenceResult<Vec<DetectedHost>> {
    let profile = open_settings_base(home)?;
    let mut out = Vec::new();
    for spec in HOSTS {
        let root_path = resolve_host_root_with_env(home, spec, env);
        let config_path = resolve_config_path_with_env(home, spec, env);
        let (detected, root_symlink) = if spec.detect_dir.is_empty() {
            (false, false)
        } else if let Some(over) = env_override_dir(spec, env) {
            match open_settings_base(&over) {
                Ok(_) => (true, false),
                // The app is there. Reading its settings names the reason.
                Err(e) if e.kind == ErrorKind::UnsafeAcl => (true, false),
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
                    Ok(Some(_)) => match jsonsplice::complete_limits(&bytes, spec.id) {
                        Ok(None) => "configured".to_owned(),
                        Ok(Some((_, key))) => format!("{key}-too-low"),
                        Err(e) => e.reason.as_str().to_owned(),
                    },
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
            doubt: read_host_config_strict(home, spec, env).ok().flatten().and_then(|(bytes, _)| doubt(&bytes, spec, cfg!(windows))),
        });
    }
    Ok(out)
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
    /// A link to a copy of the skill.
    RemoveLink,
    /// The text of goodfence in a file, or a file that is all of goodfence.
    RemoveText,
    PrintOnly,
    Unchanged,
    /// Nobody can tell whether something of goodfence is in it.
    Unread,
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
            Self::RemoveLink => "remove-link",
            Self::RemoveText => "remove-text",
            Self::PrintOnly => "print-only",
            Self::Unchanged => "unchanged",
            Self::Unread => "unread",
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
                | Self::RemoveLink
                | Self::RemoveText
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
        None => base_for(Use::Settings)?,
    };
    reject_git_ancestors(&base)?;
    Ok(base)
}

fn open_existing_backups_dir(override_base: Option<&Path>) -> FenceResult<Option<SafeDirHandle>> {
    let base = resolve_backup_state_base(override_base)?;
    let backups_path = base.join("host-backups");
    if !backups_path.exists() {
        return Ok(None);
    }
    let dir = sys::open_private_dir(&backups_path)?;
    verify_private_dir(&dir, dir.path())?;
    Ok(Some(dir))
}

fn create_backups_dir(override_base: Option<&Path>) -> FenceResult<SafeDirHandle> {
    let base = resolve_backup_state_base(override_base)?;
    let base_dir = sys::create_private_dir(&base)?;
    let canon_base = base_dir.path().to_path_buf();
    reject_git_ancestors(&canon_base)?;
    verify_private_dir(&base_dir, &canon_base)?;
    let backups_path = canon_base.join("host-backups");
    let backups_dir = base_dir.create_private_child("host-backups")?;
    verify_private_dir(&backups_dir, &backups_path)?;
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

// After an update, the latest backup still has our older entry. A rollback must not put it back.
fn holds_hook(raw: &[u8], host: &str) -> FenceResult<bool> {
    if raw.is_empty() { return Ok(false); }
    Ok(jsonsplice::splice_remove(raw, host).map_err(jsonsplice::SpliceError::into_fence_error)?.changed)
}

/// Plain word search for a goodfence stop-hook call anywhere in a command string (including inside wrappers or quotes).
fn command_calls_hook(command: &str, spec: &HostSpec) -> bool {
    let cleaned = command.replace("\\\"", " ").replace("\\'", " ");
    for segment in cleaned.split([';', '|', '&', '\n', '#']) {
        let mut words = Vec::new();
        for tok in segment.split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '`' | '(' | ')')) {
            if tok.is_empty() {
                continue;
            }
            if let Some((flag, val)) = tok.split_once('=')
                && flag.starts_with("--")
            {
                words.push(flag);
                if !val.is_empty() {
                    words.push(val);
                }
            } else {
                words.push(tok);
            }
        }
        for at in 1..words.len() {
            if words.get(at..at + 2) != Some(&["hook", "stop"]) {
                continue;
            }
            let explicit_host = words[at + 2..].iter().enumerate().find_map(|(i, &w)| {
                (w == "--host").then(|| words.get(at + 2 + i + 1).copied())
            });
            let matches = match explicit_host {
                Some(Some(host)) => crate::stop::adapter::protocol(host) == Some(spec.wire_protocol),
                Some(None) => false,
                None => (words[at - 1].to_ascii_lowercase().contains("goodfence")
                    || jsonsplice::is_current_exe(words[at - 1]))
                    && spec.wire_protocol == WireProtocol::StopExit2,
            };
            if matches {
                return true;
            }
        }
    }
    false
}

/// Locations (section if any, event, and count) of hook entries calling goodfence for this agent.
fn foreign_hooks(raw: &[u8], spec: &HostSpec, skip_owned_event: bool) -> Vec<jsonsplice::HookPlace> {
    jsonsplice::find_hooks(raw, spec, None, |event, command| {
        !(skip_owned_event && event == spec.event_name && jsonsplice::runs_goodfence_stop(command, spec.id))
            && command_calls_hook(command, spec)
    })
}

fn has_owned_hook(raw: &[u8], spec: &HostSpec) -> bool {
    !jsonsplice::find_hooks(raw, spec, None, |event, command| {
        event == spec.event_name && jsonsplice::runs_goodfence_stop(command, spec.id)
    })
    .is_empty()
}

fn foreign_hooks_clause(places: &[jsonsplice::HookPlace]) -> String {
    let list: Vec<String> = places
        .iter()
        .map(|p| {
            let place = match &p.section {
                Some(sec) => format!("{sec}.{}", p.event),
                None => p.event.clone(),
            };
            let noun = if p.count == 1 { "entry" } else { "entries" };
            format!("{} {noun} in {place}", p.count)
        })
        .collect();
    let total: usize = places.iter().map(|p| p.count).sum();
    let verb = if total == 1 { "calls" } else { "call" };
    format!("{} {verb} the goodfence hook", list.join(", "))
}

fn foreign_hooks_sentence(places: &[jsonsplice::HookPlace], own_state: &str) -> String {
    format!("{own_state}; {} and must be removed by hand", foreign_hooks_clause(places))
}

/// Whether something runs our hook for this agent, also as a program of another name or inside another command.
fn names_hook(raw: &[u8], spec: &HostSpec) -> bool {
    !foreign_hooks(raw, spec, false).is_empty()
}

/// The entry of the user in the backup starts the same program as the one that setup made of it, on Windows too. That can
/// be put back.
fn only_completed(before: Option<&[u8]>, now: &[u8], host: &str) -> bool {
    let entry = |raw| jsonsplice::inspect_hook_config(raw, host).ok().flatten();
    before.and_then(entry).zip(entry(now)).is_some_and(|(old, now)| {
        old.command == now.command && (old.command_windows.is_none() || old.command_windows == now.command_windows)
    })
}

/// What was there before setup wrote the file, as long as nobody changed it since: `Some(None)` is no file. A backup that
/// cannot be read or that has something of ours too counts as none.
fn before_setup(req: &PlanRequest, host: &str, path: &Path, now: Option<&str>, has_ours: impl Fn(&[u8]) -> bool) -> Option<Option<Vec<u8>>> {
    let dir = open_existing_backups_dir(req.state_base_override.as_deref()).ok()??;
    let (journal, bytes) = read_backup_journal(&dir, host, path).ok()??;
    let is_of_now = journal.host == host && journal.path == path.to_string_lossy() && Some(journal.post_sha256.as_str()) == now;
    (is_of_now && !has_ours(bytes.as_deref().unwrap_or_default())).then_some(bytes)
}

fn holds_rules(raw: &[u8]) -> bool {
    std::str::from_utf8(raw).is_ok_and(holds_hint)
}

/// `None` leaves the file as it is: nothing is to do, or nobody can tell what of it is ours.
fn splice_project_rules(existing: Option<&[u8]>, remove: bool) -> FenceResult<Option<Vec<u8>>> {
    let Some(raw) = existing else { return Ok((!remove).then(|| format!("{HINT}\n").into_bytes())) };
    let text = std::str::from_utf8(raw)
        .map_err(|_| err(ErrorKind::UnsafeConfig, "goodfence-rules-utf8", "project rules file is not valid UTF-8"))?;
    if remove {
        return Ok(around(text).map(|(before, after, eol)| (before.to_owned() + after.strip_prefix(eol).unwrap_or(after)).into_bytes()));
    }
    // Our text never had another wording. Whatever else stands at our marks is somebody's.
    if holds_hint(text) {
        return Ok(None);
    }
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let gap = if text.is_empty() || text.ends_with(&eol.repeat(2)) {
        String::new()
    } else if text.ends_with('\n') {
        eol.to_owned()
    } else {
        eol.repeat(2)
    };
    Ok(Some(format!("{text}{gap}{}{eol}", HINT.replace('\n', eol)).into_bytes()))
}

/// What a removal leaves of the rules of a project: `None` changes nothing, and `Some(None)` is no file.
fn rules_without_ours(req: &PlanRequest, spec: &HostSpec, path: &Path, raw: Option<&[u8]>, now: Option<&str>) -> FenceResult<Option<Option<Vec<u8>>>> {
    match before_setup(req, spec.id, path, now, holds_rules) {
        None => Ok(splice_project_rules(raw, true)?.map(|rest| Some(rest).filter(|rest| !rest.is_empty()))),
        before => Ok(before),
    }
}

/// Why the rules of a project stay as they are.
fn rules_note(raw: Option<&[u8]>, usual: &str) -> String {
    let is_edited = raw.and_then(|raw| std::str::from_utf8(raw).ok()).is_some_and(|text| holds_hint(text) && around(text).is_none());
    if is_edited { EDITED } else { usual }.to_owned()
}

/// The only way into a project folder, for reading, writing and deleting. No part of the path may be a symlink:
/// a repository could otherwise lead a write to any folder of the user.
fn open_project_dir(root: &Path) -> FenceResult<SafeDirHandle> {
    let mut path = PathBuf::new();
    for part in std::path::absolute(root).map_err(|e| err(ErrorKind::IoRefusal, "goodfence-rules-root", e.to_string()))?.components() {
        if part == std::path::Component::ParentDir { path.pop(); } else { path.push(part); }
    }
    crate::git::admin::anchor(&path).map_err(|e| match e.kind {
        ErrorKind::CorruptGitObject | ErrorKind::UnsafeConfig => err(
            ErrorKind::CustodyEscape,
            "goodfence-rules-root",
            format!("the path to the project folder contains a symlink: {}", crate::stop::safe_display_text(&path.to_string_lossy())),
        ),
        _ => e,
    })
}

pub(crate) fn read_project_file_strict(root: &Path, rel: &str) -> FenceResult<Option<(Vec<u8>, FileIdentity)>> {
    let root_dir = open_project_dir(root)?;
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

pub(crate) fn write_project_file_cas(
    root: &Path,
    rel: &str,
    expected_pre: Option<&FileIdentity>,
    data: &[u8],
) -> FenceResult<()> {
    let root_dir = open_project_dir(root)?;
    let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    let Some((&leaf, parents)) = parts.split_last() else {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-rules-path", "invalid project rules path"));
    };
    let parent_dir = if parents.is_empty() {
        root_dir
    } else {
        root_dir.ensure_profile_client_rel(parents)?
    };
    let check = || {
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
    };
    if expected_pre.is_some() {
        return sys::atomic_write_like(&parent_dir, leaf, data, parent_dir.child_rights(leaf)?, check);
    }
    sys::atomic_write_profile_with(&parent_dir, leaf, data, sys::WriteBudget::Patient, check)
}

fn unlink_project_file_cas(
    root: &Path,
    rel: &str,
    expected_id: &FileIdentity,
) -> FenceResult<()> {
    let root_dir = open_project_dir(root)?;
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

/// A removal goes on past a file that nobody can read, so that it does not keep what is in the others.
fn unread(spec: &HostSpec, path: PathBuf, why: String) -> PlannedAction {
    PlannedAction {
        host: spec.id,
        enforcement_class: spec.enforcement_class.as_str(),
        kind: ActionKind::Unread,
        path,
        existed: true,
        pre_identity: None,
        pre_bytes: None,
        post_bytes: None,
        pre_sha256: None,
        post_sha256: None,
        diff: String::new(),
        note: why,
    }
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
                            "advisory/print-only host (`{}`): use `--scope project`, or a Git hook that runs `goodfence hook pre-push`",
                            spec.enforcement_class.as_str()
                        ),
                    });
                    continue;
                };
                let existing = read_host_config_strict(&req.home, spec, req.env.as_ref());
                // Only verified Tier 1 `auto_splice_user` hosts get a new entry in user scope. An entry that is there but
                // stops too early, is dead or is of an older version is completed, with the consent that every change needs.
                let completed = match &existing {
                    Ok(Some((bytes, _))) if req.op == SetupOp::Apply && !spec.auto_splice_user && hosts::supports_config(spec) => {
                        if doubt(bytes, spec, cfg!(windows)).is_some() {
                            let (cmd, cmd_win) = render_host_commands_for_exe(spec.id, &req.exe, req.shell.as_deref())?;
                            jsonsplice::splice_apply(Some(bytes), spec.id, &cmd, cmd_win.as_deref()).ok().map(|done| done.bytes)
                        } else {
                            jsonsplice::complete_limits(bytes, spec.id).ok().flatten().map(|(done, _)| done)
                        }
                    }
                    _ => None,
                };
                // The same entry can be put back, as long as nobody changed the file since.
                let restorable = match (&existing, backups_dir.as_ref()) {
                    (Ok(Some((bytes, _))), Some(dir)) if hosts::supports_config(spec) => read_backup_journal(dir, spec.id, &cfg_path)
                        .or_else(|e| if req.op == SetupOp::Remove { Ok(None) } else { Err(e) })?
                        .is_some_and(|(journal, _)| journal.existed && journal.post_sha256 == sha256_hex(bytes)),
                    _ => false,
                };
                if !spec.auto_splice_user && completed.is_none() && !restorable {
                    let preview = if hosts::supports_config(spec) {
                        stop_config_for_exe_with_shell(spec.id, &req.exe, req.shell.as_deref())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let note = if req.op == SetupOp::Remove && spec.wire_protocol != WireProtocol::Delegate {
                        match &existing {
                            Err(_) => "setup does not change this file; delete the entry with `goodfence hook stop` from it by hand".to_owned(),
                            Ok(None) => "nothing of goodfence is in it".to_owned(),
                            Ok(Some((raw, _))) => {
                                let found = foreign_hooks(raw, spec, false);
                                if !found.is_empty() {
                                    format!(
                                        "setup does not change this file; {}; delete the entry with `goodfence hook stop` from it by hand",
                                        foreign_hooks_clause(&found)
                                    )
                                } else if holds_hook(raw, spec.id).unwrap_or(true) {
                                    "setup does not change this file; delete the entry with `goodfence hook stop` from it by hand".to_owned()
                                } else {
                                    "nothing of goodfence is in it".to_owned()
                                }
                            }
                        }
                    } else if spec.wire_protocol == WireProtocol::Delegate {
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

                let existing = match existing {
                    Err(e) if req.op == SetupOp::Remove => {
                        actions.push(unread(spec, cfg_path, e.message));
                        continue;
                    }
                    existing => existing?,
                };
                let existed = existing.is_some();
                let (pre_bytes, pre_identity) = match existing {
                    Some((b, id)) => (Some(b), Some(id)),
                    None => (None, None),
                };
                let pre_sha = pre_bytes.as_deref().map(sha256_hex);

                match req.op {
                    SetupOp::Apply => {
                        let spliced = if let Some(bytes) = completed {
                            jsonsplice::SpliceResult { bytes, changed: true }
                        } else {
                            let (cmd, cmd_win) = render_host_commands_for_exe(spec.id, &req.exe, req.shell.as_deref())?;
                            match jsonsplice::splice_apply(pre_bytes.as_deref(), spec.id, &cmd, cmd_win.as_deref()) {
                                Ok(s) => s,
                                Err(e) => {
                                    let mut fe = e.into_fence_error();
                                    if let Some(raw) = pre_bytes.as_deref() {
                                        let extra = foreign_hooks(raw, spec, true);
                                        if !extra.is_empty() {
                                            let own = if has_owned_hook(raw, spec) { "setup's own entry stays" } else { "no entry of setup was present" };
                                            fe.message = format!(
                                                "{}; {} ({})",
                                                fe.message,
                                                cfg_path.display(),
                                                foreign_hooks_sentence(&extra, own)
                                            );
                                        }
                                    }
                                    return Err(fe);
                                }
                            }
                        };
                        let post_sha = sha256_hex(&spliced.bytes);
                        let extra_hooks = foreign_hooks(&spliced.bytes, spec, true);
                        let note_with_extra = |base: &str| {
                            if extra_hooks.is_empty() {
                                base.to_owned()
                            } else {
                                format!("{base}; {}", foreign_hooks_sentence(&extra_hooks, "setup's own entry stays"))
                            }
                        };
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
                                note: note_with_extra("already configured (no-op)"),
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
                                note: note_with_extra(if existed { "splice Stop hook into existing config" } else { "create Stop hook config" }),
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
                        let before = before_setup(req, spec.id, &cfg_path, pre_sha.as_deref(), |raw| {
                            names_hook(raw, spec) || holds_hook(raw, spec.id).unwrap_or(true)
                        });
                        if let Some(None) = before {
                            actions.push(PlannedAction {
                                host: spec.id,
                                enforcement_class: spec.enforcement_class.as_str(),
                                kind: ActionKind::RollbackUnlink,
                                diff: redacted_diff(&cfg_path, Some(raw), None, Some("hook")),
                                path: cfg_path,
                                existed: true,
                                pre_identity,
                                pre_bytes,
                                post_bytes: None,
                                pre_sha256: pre_sha,
                                post_sha256: None,
                                note: "unlink config file created by setup (was absent)".to_owned(),
                            });
                            continue;
                        }
                        let spliced = match (before, jsonsplice::splice_remove(raw, spec.id)) {
                            (Some(Some(bytes)), _) => jsonsplice::SpliceResult { bytes, changed: true },
                            (_, Ok(spliced)) => spliced,
                            (_, Err(e)) => {
                                let mut why = e.into_fence_error().message;
                                let extra = foreign_hooks(raw, spec, true);
                                if !extra.is_empty() {
                                    let own = if has_owned_hook(raw, spec) { "setup's own entry stays" } else { "no entry of setup was present" };
                                    why = format!("{why}; {}", foreign_hooks_sentence(&extra, own));
                                }
                                actions.push(unread(spec, cfg_path, why));
                                continue;
                            }
                        };
                        let left_hooks = foreign_hooks(&spliced.bytes, spec, false);
                        let post_sha = sha256_hex(&spliced.bytes);
                        if !spliced.changed {
                            let note = if left_hooks.is_empty() {
                                "no Goodfence Stop hook present (no-op)".to_owned()
                            } else {
                                foreign_hooks_sentence(&left_hooks, "no entry of setup was present")
                            };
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
                                note,
                            });
                        } else {
                            let diff = unified_diff(&cfg_path, pre_bytes.as_deref(), Some(&spliced.bytes));
                            let note = if left_hooks.is_empty() {
                                "remove owned Goodfence Stop hook".to_owned()
                            } else {
                                format!(
                                    "remove owned Goodfence Stop hook; {}",
                                    foreign_hooks_sentence(&left_hooks, "setup's own entry was taken away")
                                )
                            };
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
                                note,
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
                            && (only_completed(restored.as_deref(), raw, spec.id)
                                || !(holds_hook(raw, spec.id)? && holds_hook(restored.as_deref().unwrap_or_default(), spec.id)?))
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
                                    note: "file modified since apply, or updated by a later setup; removing owned Goodfence span only".to_owned(),
                                });
                            }
                        }
                    }
                }
            }
            if req.op == SetupOp::Remove {
                // Two agents can share a file or a folder, and each thing goes once.
                let mut seen = BTreeSet::new();
                for spec in &selected_specs {
                    for found in crate::skills::removals(&req.home, spec) {
                        let folder = found.path.parent().and_then(|dir| dir.canonicalize().ok());
                        if !seen.insert((folder, found.path.file_name().map(ToOwned::to_owned))) {
                            continue;
                        }
                        if let Some(why) = found.unread {
                            actions.push(unread(spec, found.path, why));
                            continue;
                        }
                        let kind = if found.is_link { ActionKind::RemoveLink } else { ActionKind::RemoveText };
                        actions.push(PlannedAction {
                            host: spec.id,
                            enforcement_class: spec.enforcement_class.as_str(),
                            kind,
                            path: found.path,
                            existed: true,
                            pre_identity: None,
                            pre_sha256: Some(sha256_hex(&found.before)),
                            post_sha256: found.after.as_deref().map(sha256_hex),
                            pre_bytes: Some(found.before),
                            post_bytes: found.after,
                            diff: String::new(),
                            note: "`goodfence skills install` brings it back".to_owned(),
                        });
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
                                post_bytes: pre_bytes.clone(),
                                pre_sha256: pre_sha.clone(),
                                post_sha256: pre_sha,
                                diff: String::new(),
                                note: rules_note(pre_bytes.as_deref(), "project rules unchanged (no-op)"),
                                pre_bytes,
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
                    SetupOp::Remove => match rules_without_ours(req, spec, &path, pre_bytes.as_deref(), pre_sha.as_deref())? {
                        None if pre_bytes.as_deref().is_some_and(holds_rules) => actions.push(unread(spec, path, EDITED.to_owned())),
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
                        Some(post_opt) => {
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
                            && ![pre_bytes.as_deref(), restored.as_deref()].iter().all(|side| side.is_some_and(holds_rules))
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
                                        post_bytes: pre_bytes.clone(),
                                        pre_sha256: pre_sha.clone(),
                                        post_sha256: pre_sha,
                                        diff: String::new(),
                                        note: rules_note(pre_bytes.as_deref(), "no Goodfence project rules block to roll back"),
                                        pre_bytes,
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
                                        note: "file modified since apply, or updated by a later setup; removing Goodfence rules block only".to_owned(),
                                    });
                                }
                            }
                    }
                }
            }
        }
    }

    // A person closed such a file, and a rename would not even ask.
    for action in actions.iter_mut().filter(|action| action.kind.mutates() && action.kind != ActionKind::RemoveLink) {
        if action.path.metadata().is_ok_and(|meta| meta.is_file() && meta.permissions().readonly()) {
            if req.op != SetupOp::Remove {
                let why = format!("{} is read-only, so it stays as it is; make it writable, or name the other agents with --host", action.path.display());
                return Err(err(ErrorKind::UnsafeConfig, "goodfence-setup-read-only", why));
            }
            let spec = hosts::get_host(action.host).expect("an agent of this plan");
            *action = unread(spec, std::mem::take(&mut action.path), "it is read-only".to_owned());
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
/// How much was done, and what is left because nobody could read or change it. Whatever comes after that is done all the same.
pub fn execute_plan(req: &PlanRequest, plan: &SetupPlan) -> FenceResult<(usize, Vec<String>)> {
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
    let (mut applied, mut left) = (0usize, Vec::new());
    // A folder that cannot hold the lock cannot hold a backup either. A lock of another run is waited for below.
    let create = || -> FenceResult<SafeDirHandle> {
        let dir = create_backups_dir(req.state_base_override.as_deref())?;
        drop(dir.try_state_lock()?);
        Ok(dir)
    };
    let no_backup = |place: PathBuf, e: &FenceError| format!("{} ({}), so there is no backup", place.display(), e.message);
    let backups_place = || resolve_backup_state_base(req.state_base_override.as_deref()).unwrap_or_default().join("host-backups");
    let backups_dir = match any_journaled_mutations.then(create) {
        // Without a backup, the person still gets goodfence out.
        Some(Err(e)) if req.op == SetupOp::Remove => {
            left.push(no_backup(backups_place(), &e));
            None
        }
        created => created.transpose()?,
    };
    let _lock = backups_dir.as_ref().map(|dir| dir.state_lock_until(Instant::now() + Duration::from_secs(10))).transpose()?;

    for action in &plan.actions {
        if !action.kind.mutates() {
            if action.kind == ActionKind::Unread {
                left.push(format!("{} ({})", action.path.display(), action.note));
            }
            continue;
        }
        let spec = hosts::get_host(action.host).ok_or_else(|| {
            err(
                ErrorKind::UnsafeConfig,
                "goodfence-setup-host",
                format!("unknown host `{}`", action.host),
            )
        })?;
        let journal = || {
            let Some(dir) = backups_dir.as_ref() else { return Ok(()) };
            let post_sha = action.post_sha256.as_deref().unwrap_or("");
            write_backup_journal(dir, spec.id, &action.path, action.existed, action.pre_bytes.as_deref(), action.pre_sha256.as_deref(), post_sha)
        };
        let missing = |what: &str| err(ErrorKind::IoRefusal, "goodfence-setup-empty", format!("missing {what}"));
        let change = || -> FenceResult<()> {
            let (post, id) = (action.post_bytes.as_deref(), action.pre_identity.as_ref());
            match action.kind {
                ActionKind::InstallSkill => {
                    crate::skills::install_for_hosts(&req.home, crate::skills::SKILL_MD, Some(&[spec.id]), false).map(drop)
                }
                ActionKind::RemoveLink | ActionKind::RemoveText => {
                    let before = action.pre_bytes.as_deref().unwrap_or_default();
                    crate::skills::remove(&action.path, before, post, action.kind == ActionKind::RemoveLink)
                }
                _ => {
                    let is_gone = action.kind == ActionKind::RollbackUnlink || action.kind == ActionKind::RemoveProjectRules && post.is_none();
                    let root = req.project_root.as_deref().unwrap_or_else(|| Path::new("."));
                    match (plan.scope, is_gone) {
                        (SetupScope::User, true) => unlink_host_config_cas(&req.home, spec, req.env.as_ref(), id.ok_or_else(|| missing("file identity"))?),
                        (SetupScope::User, false) => write_host_config_cas(&req.home, spec, req.env.as_ref(), id, post.ok_or_else(|| missing("planned bytes"))?),
                        (SetupScope::Project, true) => unlink_project_file_cas(root, spec.project_rules_rel, id.ok_or_else(|| missing("file identity"))?),
                        (SetupScope::Project, false) => write_project_file_cas(root, spec.project_rules_rel, id, post.ok_or_else(|| missing("planned bytes"))?),
                    }
                }
            }
        };
        if matches!(action.kind, ActionKind::SpliceConfig | ActionKind::WriteProjectRules) {
            journal()?;
        }
        match change() {
            Err(e) if req.op == SetupOp::Remove => {
                left.push(format!("{} ({})", action.path.display(), e.message));
                continue;
            }
            done => done?,
        }
        applied += 1;
        // After the change: a removal that fails leaves the backup of the installation, and the next one still gives that back.
        if matches!(action.kind, ActionKind::RemoveConfig | ActionKind::RemoveProjectRules)
            && let Err(e) = journal()
        {
            left.push(no_backup(backups_place().join(backup_key(spec.id, &action.path)), &e));
        }
    }
    Ok((applied, left))
}

#[cfg(unix)]
#[test]
fn settings_are_not_opened_where_others_can_change_them() {
    use std::os::unix::fs::PermissionsExt;
    let top = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-open-settings-{}", std::process::id()));
    std::fs::create_dir_all(top.join("app")).unwrap();
    let opened = [(0o777, 0o755), (0o755, 0o777), (0o1777, 0o755), (0o755, 0o755)].map(|(above, own)| {
        for (path, mode) in [(top.clone(), above), (top.join("app"), own)] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        open_settings_dir(&top.join("app")).map(drop).map_err(|e| e.code)
    });
    std::fs::remove_dir_all(&top).unwrap();
    let open = Err("goodfence-sec02-world-writable");
    assert_eq!(opened, [open, open, Ok(()), Ok(())]);
}
