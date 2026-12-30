#![forbid(unsafe_code)]

//! Self-exec 20 s kill-tree supervisor and strict checker JSON envelope validator (Wave 2 Lane T).

use super::process;

use crate::custody::paths;
use crate::sys::proc::spawn_isolated;
pub use crate::sys::proc::{block_new_spawns, kill_registered_trees};
use crate::types::{ErrorKind, FenceError, FenceResult};
use serde::Deserialize;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::{fmt, thread, time::{Duration, Instant}};

pub const DEFAULT_STOP_DEADLINE_MS: u64 = 20_000;
pub const STOP_RAYON_WORKERS: usize = 2;
pub const MAX_CHILD_STDOUT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_CHILD_STDERR_BYTES: usize = 64 * 1024;

pub(super) fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(kind, code, msg)
}
pub(super) fn io_err(code: &'static str, msg: impl Into<String>) -> FenceError { err(ErrorKind::IoRefusal, code, msg) }

/// Strictly parse JSON while rejecting duplicate object keys at every nesting level.
pub fn parse_strict_json(raw: &[u8]) -> FenceResult<Value> {
    let text = std::str::from_utf8(raw).map_err(|_| io_err("goodfence-json-utf8", "non-UTF-8 JSON payload"))?;
    let mut de = serde_json::Deserializer::from_str(text);
    let val = StrictValue::deserialize(&mut de).map_err(|e| io_err("goodfence-json-invalid", e.to_string()))?;
    de.end().map_err(|e| io_err("goodfence-json-trailing", e.to_string()))?;
    Ok(val.0)
}

struct StrictValue(Value);
impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StrictValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("strict JSON") }
            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> { Ok(StrictValue(Value::Bool(v))) }
            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> { Ok(StrictValue(Value::Number(Number::from(v)))) }
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> { Ok(StrictValue(Value::Number(Number::from(v)))) }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                Number::from_f64(v).map(|n| StrictValue(Value::Number(n))).ok_or_else(|| E::custom("invalid float"))
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> { Ok(StrictValue(Value::String(v.to_owned()))) }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> { Ok(StrictValue(Value::String(v))) }
            fn visit_none<E>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
            fn visit_unit<E>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(elem) = seq.next_element::<StrictValue>()? { out.push(elem.0); }
                Ok(StrictValue(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = Map::new();
                while let Some((k, v)) = map.next_entry::<String, StrictValue>()? {
                    if out.insert(k, v.0).is_some() { return Err(de::Error::custom("duplicate JSON key")); }
                }
                Ok(StrictValue(Value::Object(out)))
            }
        }
        deserializer.deserialize_any(V)
    }
}


/// Who besides root and this user can change a file or a folder with these rights: the code and the words of the refusal.
#[cfg(unix)]
fn others_change(st: &crate::sys::PosixStatInfo, strict_group_write: bool) -> Option<(&'static str, &'static str)> {
    if st.uid != crate::sys::current_euid() && st.uid != 0 {
        Some(("goodfence-ancestor-owner", "untrusted ancestor owner"))
    } else if st.mode & 0o002 != 0 {
        Some(("goodfence-sec02-world-writable", "world-writable ancestor"))
    } else if st.mode & 0o020 != 0 && (strict_group_write || !st.has_own_group()) {
        Some(("goodfence-sec02-group-writable", "group-writable ancestor"))
    } else {
        None
    }
}

/// As `verify_posix_ancestors`, for a folder whose files are believed. There the sticky bit is no excuse: whoever may add
/// a name can add a file that we would take for ours.
#[cfg(unix)]
pub(crate) fn verify_own_dir(dir: &Path) -> FenceResult<()> {
    verify_posix_ancestors(dir, false)?;
    verify_no_new_names(dir, false)
}

#[cfg(unix)]
fn verify_no_new_names(dir: &Path, strict_group_write: bool) -> FenceResult<()> {
    match others_change(&crate::sys::lstat_posix(dir)?, strict_group_write) {
        Some((code, _)) => Err(err(ErrorKind::UnsafeAcl, code, format!("others can write to {}", dir.display()))),
        None => Ok(()),
    }
}

/// Whether this is a file that only root and this user can have written.
#[cfg(unix)]
pub(crate) fn is_own_file(path: &Path) -> bool {
    crate::sys::lstat_posix(path).is_ok_and(|st| st.mode & 0o170_000 == 0o100_000 && others_change(&st, false).is_none())
}

/// Whether this user, the administrators and the system own this real folder and every one above it, and nobody else may
/// write there. The store of the sessions asks the same of its folders.
#[cfg(windows)]
pub(crate) fn verify_own_dir(dir: &Path) -> FenceResult<()> {
    dir.ancestors().try_for_each(|dir| {
        let rights = crate::sys::inspect_win_acl_path(dir)?.verify(false);
        rights.map_err(|e| err(e.kind, e.code, format!("others can write to {}", dir.display())))
    })
}

/// Whether this is a file that only this user, the administrators and the system can have written.
#[cfg(windows)]
pub(crate) fn is_own_file(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_file())
        && crate::sys::inspect_win_acl_path(path).is_ok_and(|rights| rights.verify(false).is_ok())
}

/// Whether nobody but root and this user can change what lies at this real path. Asks every folder up to `/`, also above
/// a shared one: with the sticky bit others can add names there, but not replace ours.
#[cfg(unix)]
pub(crate) fn verify_posix_ancestors(start_dir: &Path, strict_group_write: bool) -> FenceResult<()> {
    start_dir.ancestors().try_for_each(|dir| verify_folder(dir, strict_group_write, crate::custody::acl::is_sticky_temp_mode))
}

/// Whether `only_adds` holds for the mode of a folder, says whether those who may write there can add names but replace
/// none. Its owner can, so the owner is always asked.
#[cfg(unix)]
fn verify_folder(dir: &Path, strict_group_write: bool, only_adds: impl Fn(u32) -> bool) -> FenceResult<()> {
    let st = crate::sys::lstat_posix(dir)
        .map_err(|e| io_err("goodfence-ancestor-stat", format!("cannot stat ancestor {}: {}", dir.display(), e.message)))?;
    verify_rights(dir, st, strict_group_write, only_adds)
}

#[cfg(unix)]
fn verify_rights(dir: &Path, st: crate::sys::PosixStatInfo, strict_group_write: bool, only_adds: impl Fn(u32) -> bool) -> FenceResult<()> {
    match st.mode & 0o170_000 {
        0o040_000 => {}
        0o120_000 => return Err(err(ErrorKind::CustodyEscape, "goodfence-ancestor-symlink", format!("symlink in ancestor: {}", dir.display()))),
        _ => return Err(err(ErrorKind::CustodyEscape, "goodfence-ancestor-not-dir", format!("non-directory ancestor: {}", dir.display()))),
    }
    let rights = crate::sys::PosixStatInfo { mode: if only_adds(st.mode) { st.mode & !0o022 } else { st.mode }, ..st };
    match others_change(&rights, strict_group_write) {
        Some((code, what)) => Err(err(ErrorKind::UnsafeAcl, code, format!("{what}: {}", dir.display()))),
        None => Ok(()),
    }
}

/// Whether nobody else can change where this step of the way to a program leads. On the way the sticky bit counts also
/// where only a group may write: Nix gives its store the mode 1775. Beside the program, that group could add another.
/// For one that was only looked up, a new name there would be found in its place, so not even `/tmp` is excused.
#[cfg(unix)]
fn verify_step(step: &paths::Step, strict_group_write: bool, is_found: bool) -> FenceResult<()> {
    let only_adds = |mode| crate::custody::acl::is_sticky_temp_mode(mode) || (!step.is_last && mode & 0o1000 != 0);
    verify_folder(&step.folder, strict_group_write, only_adds)?;
    if step.is_last && is_found { verify_no_new_names(&step.folder, strict_group_write) } else { Ok(()) }
}

#[cfg(windows)]
fn verify_step(step: &paths::Step, strict_group_write: bool, is_found: bool) -> FenceResult<()> {
    let (folder, rights) = (step.folder.display().to_string(), crate::sys::inspect_win_acl_path(&step.folder)?);
    if step.is_last && is_found {
        crate::sys::inspect_win_acl_path(&step.folder)?.verify(false).map_err(|e| err(e.kind, e.code, format!("others can write to {folder}")))?;
    }
    rights.evaluate(&folder, false, strict_group_write).map(drop)
}

/// A folder for an app's settings. A hook is a command that runs as this user, so nobody else may change it there.
/// This asks the open folder. Those above it were asked when they were opened.
pub(crate) fn only_ours(dir: &crate::sys::SafeDirHandle) -> FenceResult<()> {
    #[cfg(unix)]
    return verify_rights(dir.path(), dir.rights()?, false, crate::custody::acl::is_sticky_temp_mode);
    #[cfg(windows)]
    {
        let _ = dir;
        Ok(())
    }
}

pub(crate) fn open_settings_dir(path: &Path) -> FenceResult<crate::sys::SafeDirHandle> {
    crate::sys::open_judged_dir(path, only_ours)
}

/// Whether the open folder still lies at `path`, private to this user, with nobody else able to change the way to it.
pub(crate) fn verify_private_dir(dir: &crate::sys::SafeDirHandle, path: &Path) -> FenceResult<()> {
    crate::sys::verify_private_state_dir(dir)?;
    #[cfg(unix)]
    {
        let st = crate::sys::lstat_posix(path)?;
        if st.uid != crate::sys::current_euid() || st.mode & 0o077 != 0 {
            return Err(err(ErrorKind::UnsafeAcl, "goodfence-state-mode", "state directory must be owner-private 0700"));
        }
        verify_posix_ancestors(path, false)
    }
    #[cfg(windows)]
    {
        // Rebind the no-follow chain and require the same leaf. Every parent
        // ACL is inspected on the handle used for the next relative open.
        let (now, held) = (crate::sys::open_private_dir(path)?.dir_identity()?, dir.dir_identity()?);
        if (now.volume_id, now.file_id) != (held.volume_id, held.file_id) {
            return Err(err(ErrorKind::CustodyEscape, "goodfence-state-swap", "state directory changed"));
        }
        Ok(())
    }
}

/// Verify that this program is a regular file of root or this user, and that nobody else can change it or the way to it.
pub fn verify_exe_path(path: &Path, strict_group_write: bool) -> FenceResult<PathBuf> {
    verify_program(path, strict_group_write, None)
}

/// The code of the refusal of a program that lies in a project or is reached through it.
pub(crate) const THROUGH_PROJECT: &str = "goodfence-exe-project";

/// The same for a program that was only looked up. No name on the way to it may stand in one of the `forbidden` folders.
pub(crate) fn verify_found_exe(path: &Path, strict_group_write: bool, forbidden: &[crate::types::CanonicalRootKey]) -> FenceResult<PathBuf> {
    verify_program(path, strict_group_write, Some(forbidden))
}

/// Whether a folder lies in one of `forbidden`. `None`: it cannot be opened.
fn lies_in(dir: &Path, forbidden: &[crate::types::CanonicalRootKey]) -> Option<bool> {
    let key = crate::sys::SafeDirHandle::open_root(dir).ok()?.canonical_root_key().ok()?;
    Some(crate::custody::assert_confined(&key, forbidden).is_err())
}

fn verify_program(path: &Path, strict_group_write: bool, forbidden: Option<&[crate::types::CanonicalRootKey]>) -> FenceResult<PathBuf> {
    if !path.is_absolute() {
        return Err(err(ErrorKind::CustodyEscape, "goodfence-exe-relative", "executable path is not absolute"));
    }
    paths::reject_hostile_os_path(path)?;
    let canon = std::fs::canonicalize(path).map_err(|e| io_err("goodfence-exe-canon", format!("cannot resolve exe: {e}")))?;
    paths::reject_hostile_os_path(&canon)?;
    let s = canon.to_str().ok_or_else(|| err(ErrorKind::UnsafePathName, "goodfence-exe-utf8", "non-UTF-8 exe path"))?;
    if s.chars().any(char::is_control) {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-exe-ctrl", "control character in exe path"));
    }
    let follow = |path: &Path| paths::follow(path).map_err(|e| io_err("goodfence-exe-canon", format!("cannot follow the way to it: {e}")));
    // Windows can give a folder a drive letter of its own. Only the real path shows what lies above it.
    let steps: Vec<_> = follow(path)?.1.into_iter().chain(follow(&canon)?.1).collect();
    // A folder that cannot be opened is none of them, because those are open already. `..` looks up no name, so nobody
    // can turn it: what stands before it is a name as any other.
    let mut names = steps.iter().filter(|step| step.name.is_some());
    if forbidden.is_some_and(|forbidden| !forbidden.is_empty() && names.clone().any(|step| lies_in(&step.folder, forbidden) == Some(true))) {
        return Err(err(ErrorKind::CustodyEscape, THROUGH_PROJECT, "reached through this repository"));
    }
    #[cfg(unix)]
    {
        let st = crate::sys::lstat_posix(&canon).map_err(|e| io_err("goodfence-exe-stat", format!("cannot stat exe: {}", e.message)))?;
        let mode = st.mode;
        if (mode & 0o170_000) != 0o100_000 {
            return Err(err(ErrorKind::CustodyEscape, "goodfence-exe-not-file", "executable is not a regular file"));
        }
        let euid = crate::sys::current_euid();
        if st.uid != euid && st.uid != 0 {
            return Err(err(ErrorKind::UnsafeAcl, "goodfence-exe-owner", "untrusted executable owner"));
        }
        if (mode & 0o002) != 0 || ((mode & 0o020) != 0 && (strict_group_write || !st.has_own_group())) {
            return Err(err(ErrorKind::UnsafeAcl, "goodfence-exe-writable", "executable is writable by non-owner"));
        }
        if (mode & 0o111) == 0 {
            return Err(io_err("goodfence-exe-noexec", "executable lacks execute permission"));
        }
    }
    #[cfg(windows)]
    {
        if !std::fs::symlink_metadata(&canon).map_err(|e| io_err("goodfence-exe-stat", e.to_string()))?.is_file() {
            return Err(err(ErrorKind::CustodyEscape, "goodfence-exe-not-file", "executable is not a regular file"));
        }
        crate::sys::inspect_win_acl_path(&canon)?.evaluate(s, true, strict_group_write)?;
    }
    names.try_for_each(|step| verify_step(step, strict_group_write, forbidden.is_some()))?;
    #[cfg(unix)]
    for entry in steps.iter().filter_map(|step| Some(step.folder.join(step.name.as_ref()?))) {
        verify_entry(&entry, crate::sys::current_euid())?;
    }
    Ok(canon)
}

/// In a shared folder the sticky bit keeps an entry from everybody but its owner, who can put another in its place, also
/// a folder that the way only passes. Asked for a real folder that `verify_step` let through.
#[cfg(unix)]
fn verify_entry(entry: &Path, us: u32) -> FenceResult<()> {
    let folder = entry.parent().map(crate::sys::lstat_posix).transpose()?;
    let is_shared = folder.is_some_and(|folder| folder.mode & 0o1000 != 0 && folder.mode & 0o022 != 0);
    let owner = crate::sys::lstat_posix(entry)?.uid;
    if is_shared && owner != 0 && owner != us {
        return Err(err(ErrorKind::UnsafeAcl, "goodfence-entry-owner", format!("belongs to another account: {}", entry.display())));
    }
    Ok(())
}

/// Resolve and verify the current native `goodfence` binary for self-exec supervision and host config.
pub fn verified_current_exe() -> FenceResult<PathBuf> {
    let exe = std::env::current_exe().map_err(|e| io_err("goodfence-current-exe", format!("current_exe failed: {e}")))?;
    verify_exe_path(&exe, false)
}

#[derive(Clone, Debug)]
pub struct ChildSpec {
    pub exe: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env_overrides: Vec<(String, String)>,
    pub stdout_limit: usize,
    pub stderr_limit: usize,
}

#[derive(Clone, Debug)]
pub struct ChildRawOutput {
    pub child_pid: u32,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub stdout_overflow: bool,
    pub elapsed: Duration,
}

/// The spawn half of `run_child`, for tests that hold the guard themselves.
#[cfg(test)]
pub(crate) fn spawn_isolated_exec(
    exe: &Path,
    args: &[String],
    cwd: &Path,
    env_overrides: &[(String, String)],
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
) -> FenceResult<crate::sys::proc::ChildGuard> {
    spawn_isolated(command(exe, args, cwd, Some(""), env_overrides).stdin(stdin).stdout(stdout).stderr(stderr))
}

/// `scrub` names a prefix: inherited variables that start with it are dropped (none if it is empty). `None`: all are.
fn command(exe: &Path, args: &[String], cwd: &Path, scrub: Option<&str>, env_overrides: &[(String, String)]) -> Command {
    let mut cmd = process::command(exe);
    cmd.args(args).current_dir(cwd);
    let Some(scrub) = scrub else {
        cmd.env_clear().envs(env_overrides.iter().map(|(k, v)| (k, v)));
        return cmd;
    };
    if !scrub.is_empty() {
        for (name, _) in std::env::vars_os() {
            if name.as_encoded_bytes().get(..scrub.len()).is_some_and(|p| p.eq_ignore_ascii_case(scrub.as_bytes())) {
                cmd.env_remove(name);
            }
        }
    }
    for (k, v) in env_overrides { cmd.env(k, v); }
    cmd
}

/// What a pipe gave, and whether that was cut at the limit.
type ReadOutput = std::io::Result<(Vec<u8>, bool)>;

fn spawn_bounded_reader<R: Read + Send + 'static>(
    mut reader: R,
    limit: usize,
    abort_on_overflow: bool,
) -> FenceResult<mpsc::Receiver<ReadOutput>> {
    let (tx, rx) = mpsc::channel();
    start_thread(move || {
        let (mut out, mut overflow, mut buf) = (Vec::new(), false, [0u8; 16384]);
        let result = loop {
            match reader.read(&mut buf) {
                Ok(0) => break Ok((out, overflow)),
                Ok(n) => {
                    let take = n.min(limit.saturating_sub(out.len()));
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        overflow = true;
                        if abort_on_overflow { break Ok((out, overflow)); }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(e), // Not the end of the data: the rest may have held a finding.
            }
        };
        let _ = tx.send(result);
    })?;
    Ok(rx)
}

fn start_thread(work: impl FnOnce() + Send + 'static) -> FenceResult<()> {
    thread::Builder::new().spawn(work).map(drop).map_err(|e| io_err("goodfence-thread", format!("cannot start a thread: {e}")))
}

/// Execute an isolated child process tree under a single wall-clock deadline with guaranteed kill-tree + reap.
pub fn run_child_with_deadline(spec: &ChildSpec, deadline: Instant) -> FenceResult<ChildRawOutput> {
    run_child_with_stdin_and_deadline(spec, None, deadline)
}

/// Execute an isolated child process tree with optional bounded stdin bytes under a single wall-clock deadline.
pub fn run_child_with_stdin_and_deadline(
    spec: &ChildSpec,
    stdin_bytes: Option<&[u8]>,
    deadline: Instant,
) -> FenceResult<ChildRawOutput> {
    run_child(spec, &spec.exe, Some(""), stdin_bytes, deadline)
}

/// Execute an isolated child process tree without the inherited variables whose names start with `scrub`. The program is
/// told that it was started as `name`. On Windows it only sees its own path.
pub(crate) fn run_scrubbed(
    spec: &ChildSpec,
    name: &Path,
    scrub: &str,
    stdin_bytes: Option<&[u8]>,
    deadline: Instant,
) -> FenceResult<ChildRawOutput> {
    run_child(spec, name, Some(scrub), stdin_bytes, deadline)
}

/// The same with the variables of `spec` alone.
pub(crate) fn run_fresh(spec: &ChildSpec, name: &Path, stdin_bytes: Option<&[u8]>, deadline: Instant) -> FenceResult<ChildRawOutput> {
    run_child(spec, name, None, stdin_bytes, deadline)
}

fn run_child(spec: &ChildSpec, name: &Path, scrub: Option<&str>, stdin_bytes: Option<&[u8]>, deadline: Instant) -> FenceResult<ChildRawOutput> {
    let start = Instant::now();
    if start >= deadline {
        return Err(io_err("goodfence-stop-timeout", "Stop deadline exceeded before spawn"));
    }
    let reap_margin = (deadline.saturating_duration_since(start) / 10).min(Duration::from_millis(40));
    let kill_at = deadline.checked_sub(reap_margin).unwrap_or(deadline);
    let stdin_stdio = if stdin_bytes.is_some() { Stdio::piped() } else { Stdio::null() };
    let mut child = command(&spec.exe, &spec.args, &spec.cwd, scrub, &spec.env_overrides);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::arg0(&mut child, name);
    #[cfg(windows)]
    let _ = name;
    let mut guard = spawn_isolated(child.stdin(stdin_stdio).stdout(Stdio::piped()).stderr(Stdio::piped()))?;
    if let Some(payload) = stdin_bytes {
        let mut stdin_pipe = guard.child_mut().stdin.take().ok_or_else(|| io_err("goodfence-pipe", "missing child stdin"))?;
        let owned = payload.to_vec();
        start_thread(move || {
            use std::io::Write;
            let _ = stdin_pipe.write_all(&owned);
            let _ = stdin_pipe.flush();
        })?;
    }
    let child_pid = guard.pid();
    let stdout_pipe = guard.child_mut().stdout.take().ok_or_else(|| io_err("goodfence-pipe", "missing child stdout"))?;
    let stderr_pipe = guard.child_mut().stderr.take().ok_or_else(|| io_err("goodfence-pipe", "missing child stderr"))?;
    let out_rx = spawn_bounded_reader(stdout_pipe, spec.stdout_limit, true)?;
    let err_rx = spawn_bounded_reader(stderr_pipe, spec.stderr_limit, false)?;

    let (mut exit_status, mut timed_out, mut out_res, mut err_res, mut poll_ms) = (None, false, None, None, 2u64);
    loop {
        if out_res.is_none() && let Ok(v) = out_rx.try_recv() { out_res = Some(v); }
        if err_res.is_none() && let Ok(v) = err_rx.try_recv() { err_res = Some(v); }
        match guard.has_exited() {
            Ok(true) => break,
            Ok(false) => {}
            Err(e) => {
                guard.kill_tree();
                return Err(io_err("goodfence-wait", format!("wait failed: {e}")));
            }
        }
        let now = Instant::now();
        if now >= kill_at { timed_out = true; guard.kill_tree(); break; }
        thread::sleep(Duration::from_millis(poll_ms).min(kill_at.saturating_duration_since(now)));
        poll_ms = (poll_ms + 2).min(10);
    }

    if !timed_out {
        let drain_until = (Instant::now() + Duration::from_millis(25)).min(kill_at);
        if out_res.is_none()
            && let Ok(v) = out_rx.recv_timeout(drain_until.saturating_duration_since(Instant::now()))
        {
            out_res = Some(v);
        }
        if err_res.is_none()
            && let Ok(v) = err_rx.recv_timeout(drain_until.saturating_duration_since(Instant::now()))
        {
            err_res = Some(v);
        }
        exit_status = Some(guard.finish().map_err(|e| io_err("goodfence-wait", e.to_string()))?);
    }

    // Never block past `deadline` (e.g. a `setsid` descendant holding stdout/stderr open); detach and fail closed.
    if out_res.is_none() {
        match out_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(v) => out_res = Some(v),
            Err(_) => { timed_out = true; guard.kill_tree(); }
        }
    }
    if err_res.is_none() {
        match err_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(v) => err_res = Some(v),
            Err(_) => { timed_out = true; guard.kill_tree(); }
        }
    }

    let read = |e: std::io::Error| io_err("goodfence-pipe-read", format!("cannot read the output of the child: {e}"));
    let (stdout, stdout_overflow) = out_res.transpose().map_err(read)?.unwrap_or_default();
    let (mut stderr, stderr_truncated) = err_res.transpose().map_err(read)?.unwrap_or_default();
    if stderr_truncated { stderr.extend_from_slice(b"\n... [stderr truncated]"); }
    let exit_code = exit_status.and_then(|s| s.code());
    #[cfg(unix)]
    let signal = { use std::os::unix::process::ExitStatusExt; exit_status.and_then(|s| s.signal()) };
    #[cfg(not(unix))]
    let signal = None;
    Ok(ChildRawOutput { child_pid, exit_code, signal, stdout, stderr, timed_out, stdout_overflow, elapsed: start.elapsed() })
}

#[cfg(test)]
pub(crate) fn test_python() -> std::process::Command {
    let default = if cfg!(windows) { "python" } else { "python3" };
    process::command(std::env::var_os("GOODFENCE_TEST_PYTHON").unwrap_or_else(|| default.into()))
}

#[cfg(all(test, unix))]
#[test]
fn whoever_owns_an_entry_of_a_shared_folder_can_turn_it() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let folder = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-entry-{}", std::process::id()));
    std::fs::create_dir(&folder).unwrap();
    std::fs::create_dir(folder.join("passed")).unwrap();
    symlink("passed", folder.join("link")).unwrap();
    let us = crate::sys::current_euid();
    // No test can make a file of another account, so another account asks about ours. Root may own anything.
    let refused = [0o755, 0o1755, 0o1775, 0o1777].map(|mode| {
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
        [us, us + 1].map(|who| ["passed", "link"].map(|name| verify_entry(&folder.join(name), who).is_err()))
    });
    std::fs::remove_dir_all(&folder).unwrap();
    let theirs = us != 0;
    assert_eq!(refused, [false, false, theirs, theirs].map(|shared| [[false; 2], [shared; 2]]));
}
