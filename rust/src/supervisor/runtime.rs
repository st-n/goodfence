#![forbid(unsafe_code)]

//! Self-exec 20 s kill-tree supervisor and strict checker JSON envelope validator (Wave 2 Lane T).

use super::process;

use crate::custody::paths;
use crate::sys::proc::{ChildGuard, spawn_isolated};
pub use crate::sys::proc::{block_new_spawns, kill_registered_trees};
use crate::types::{ErrorKind, FenceError, FenceResult};
use serde::Deserialize;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::{fmt, thread, time::{Duration, Instant}};

pub const DEFAULT_STOP_DEADLINE_MS: u64 = 20_000;
pub const STOP_RAYON_WORKERS: usize = 2;
pub const MAX_CHILD_STDOUT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_CHILD_STDERR_BYTES: usize = 64 * 1024;
const MAX_ERROR_DETAIL: usize = 1024;

fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(kind, code, msg)
}
fn io_err(code: &'static str, msg: impl Into<String>) -> FenceError { err(ErrorKind::IoRefusal, code, msg) }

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

#[cfg(unix)]
use crate::sys::is_upg_group;

/// Verify every non-sticky POSIX ancestor directory up to `/` (SEC-02 owner, world-write, and non-UPG group-write).
#[cfg(unix)]
pub(crate) fn verify_posix_ancestors(start_dir: &Path, strict_group_write: bool) -> FenceResult<()> {
    use std::os::unix::fs::MetadataExt;
    let euid = crate::sys::current_euid();
    let mut cur = Some(start_dir);
    while let Some(dir) = cur {
        let st = std::fs::symlink_metadata(dir)
            .map_err(|e| io_err("goodfence-ancestor-stat", format!("cannot stat ancestor {}: {e}", dir.display())))?;
        let mode = st.mode();
        if (mode & 0o170_000) == 0o120_000 {
            return Err(err(ErrorKind::CustodyEscape, "goodfence-ancestor-symlink", format!("symlink in ancestor: {}", dir.display())));
        }
        if (mode & 0o170_000) != 0o040_000 {
            return Err(err(ErrorKind::CustodyEscape, "goodfence-ancestor-not-dir", format!("non-directory ancestor: {}", dir.display())));
        }
        if crate::custody::acl::is_sticky_temp_mode(mode) {
            if st.uid() != 0 && st.uid() != euid {
                return Err(err(ErrorKind::UnsafeAcl, "goodfence-ancestor-owner", format!("untrusted sticky ancestor owner: {}", dir.display())));
            }
            break;
        }
        if st.uid() != euid && st.uid() != 0 {
            return Err(err(ErrorKind::UnsafeAcl, "goodfence-ancestor-owner", format!("untrusted ancestor owner: {}", dir.display())));
        }
        if (mode & 0o002) != 0 {
            return Err(err(ErrorKind::UnsafeAcl, "goodfence-sec02-world-writable", format!("world-writable ancestor: {}", dir.display())));
        }
        if (mode & 0o020) != 0 && (strict_group_write || !is_upg_group(st.uid(), st.gid())) {
            return Err(err(ErrorKind::UnsafeAcl, "goodfence-sec02-group-writable", format!("group-writable ancestor: {}", dir.display())));
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Verify an executable path is absolute, canonical, regular, owner/root-owned, and SEC-02/ACL safe across all ancestors.
pub fn verify_exe_path(path: &Path, strict_group_write: bool) -> FenceResult<PathBuf> {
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let st = std::fs::symlink_metadata(&canon)
            .map_err(|e| io_err("goodfence-exe-stat", format!("cannot stat exe: {e}")))?;
        let mode = st.mode();
        if (mode & 0o170_000) != 0o100_000 {
            return Err(err(ErrorKind::CustodyEscape, "goodfence-exe-not-file", "executable is not a regular file"));
        }
        let euid = crate::sys::current_euid();
        if st.uid() != euid && st.uid() != 0 {
            return Err(err(ErrorKind::UnsafeAcl, "goodfence-exe-owner", "untrusted executable owner"));
        }
        if (mode & 0o002) != 0 || ((mode & 0o020) != 0 && (strict_group_write || !is_upg_group(st.uid(), st.gid()))) {
            return Err(err(ErrorKind::UnsafeAcl, "goodfence-exe-writable", "executable is writable by non-owner"));
        }
        if (mode & 0o111) == 0 {
            return Err(io_err("goodfence-exe-noexec", "executable lacks execute permission"));
        }
        if let Some(parent) = canon.parent() {
            verify_posix_ancestors(parent, strict_group_write)?;
        }
        if let Some(orig_parent) = path.parent()
            && let Ok(orig_canon) = std::fs::canonicalize(orig_parent)
            && canon.parent() != Some(orig_canon.as_path())
        {
            verify_posix_ancestors(&orig_canon, strict_group_write)?;
        }
    }
    #[cfg(windows)]
    {
        if !std::fs::symlink_metadata(&canon).map_err(|e| io_err("goodfence-exe-stat", e.to_string()))?.is_file() {
            return Err(err(ErrorKind::CustodyEscape, "goodfence-exe-not-file", "executable is not a regular file"));
        }
        crate::sys::inspect_win_acl_path(&canon)?.evaluate(s, true, strict_group_write)?;
        if let Some(parent) = canon.parent() {
            let dir = crate::sys::SafeDirHandle::open_root(parent)?;
            crate::custody::check_host_acls(&dir, &[], strict_group_write)?;
        }
    }
    Ok(canon)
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

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatedFinding {
    pub severity: String,
    pub rule: String,
    pub file: String,
    pub line: u64,
    pub symbol: String,
    pub expected: String,
    pub actual: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedVerdict {
    pub ok: bool,
    pub mode: String,
    pub hard_fails: Vec<ValidatedFinding>,
    pub warn_count: usize,
    pub findings_digest: Option<String>,
    pub report_digest: String,
}

#[derive(Clone, Debug)]
pub struct SupervisedCheckResult {
    pub child_pid: u32,
    pub elapsed: Duration,
    pub verdict: ValidatedVerdict,
}

pub(crate) fn spawn_isolated_exec(
    exe: &Path,
    args: &[String],
    cwd: &Path,
    env_overrides: &[(String, String)],
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
) -> FenceResult<ChildGuard> {
    let mut cmd = process::command(exe);
    cmd.args(args).current_dir(cwd).stdin(stdin).stdout(stdout).stderr(stderr);
    for (k, v) in env_overrides { cmd.env(k, v); }
    spawn_isolated(&mut cmd)
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    mut reader: R,
    limit: usize,
    abort_on_overflow: bool,
) -> mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut out, mut overflow, mut buf) = (Vec::new(), false, [0u8; 16384]);
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(limit.saturating_sub(out.len()));
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        overflow = true;
                        if abort_on_overflow { break; }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send((out, overflow));
    });
    rx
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
    let start = Instant::now();
    if start >= deadline {
        return Err(io_err("goodfence-stop-timeout", "Stop deadline exceeded before spawn"));
    }
    let reap_margin = (deadline.saturating_duration_since(start) / 10).min(Duration::from_millis(40));
    let kill_at = deadline.checked_sub(reap_margin).unwrap_or(deadline);
    let stdin_stdio = if stdin_bytes.is_some() { Stdio::piped() } else { Stdio::null() };
    let mut guard = spawn_isolated_exec(
        &spec.exe, &spec.args, &spec.cwd, &spec.env_overrides, stdin_stdio, Stdio::piped(), Stdio::piped(),
    )?;
    if let Some(payload) = stdin_bytes {
        let mut stdin_pipe = guard.child_mut().stdin.take().ok_or_else(|| io_err("goodfence-pipe", "missing child stdin"))?;
        let owned = payload.to_vec();
        thread::spawn(move || {
            use std::io::Write;
            let _ = stdin_pipe.write_all(&owned);
            let _ = stdin_pipe.flush();
        });
    }
    let child_pid = guard.pid();
    let stdout_pipe = guard.child_mut().stdout.take().ok_or_else(|| io_err("goodfence-pipe", "missing child stdout"))?;
    let stderr_pipe = guard.child_mut().stderr.take().ok_or_else(|| io_err("goodfence-pipe", "missing child stderr"))?;
    let out_rx = spawn_bounded_reader(stdout_pipe, spec.stdout_limit, true);
    let err_rx = spawn_bounded_reader(stderr_pipe, spec.stderr_limit, false);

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

    let (stdout, stdout_overflow) = out_res.unwrap_or_default();
    let (mut stderr, stderr_truncated) = err_res.unwrap_or_default();
    if stderr_truncated { stderr.extend_from_slice(b"\n... [stderr truncated]"); }
    let exit_code = exit_status.and_then(|s| s.code());
    #[cfg(unix)]
    let signal = { use std::os::unix::process::ExitStatusExt; exit_status.and_then(|s| s.signal()) };
    #[cfg(not(unix))]
    let signal = None;
    Ok(ChildRawOutput { child_pid, exit_code, signal, stdout, stderr, timed_out, stdout_overflow, elapsed: start.elapsed() })
}

/// Build the self-exec `ChildSpec` for `goodfence check --root <root> --format json --workers <=2`.
pub fn build_checker_spec(root: &Path, workers: usize) -> FenceResult<ChildSpec> {
    let exe = verified_current_exe()?;
    let w = workers.clamp(1, STOP_RAYON_WORKERS).to_string();
    let root_str = root.to_str().ok_or_else(|| err(ErrorKind::UnsafePathName, "goodfence-root-utf8", "non-UTF-8 repo root"))?;
    let cwd = std::env::temp_dir();
    let cwd = if cwd.is_dir() { cwd } else { root.to_path_buf() };
    Ok(ChildSpec {
        exe,
        args: vec!["check".into(), "--root".into(), root_str.into(), "--format".into(), "json".into(), "--workers".into(), w.clone()],
        cwd,
        env_overrides: vec![("RAYON_NUM_THREADS".into(), w), ("GOODFENCE_NO_LOCAL_METRICS".into(), "1".into())],
        stdout_limit: MAX_CHILD_STDOUT_BYTES,
        stderr_limit: MAX_CHILD_STDERR_BYTES,
    })
}

/// Self-exec the current native binary to run `check --root <root> --format json --workers 2` under a single deadline.
pub fn run_checker_child(root: &Path, expected_mode: &str, deadline: Instant, workers: usize) -> FenceResult<SupervisedCheckResult> {
    checker(root, expected_mode, deadline, workers, false)
}

pub(crate) fn checker(root: &Path, expected_mode: &str, deadline: Instant, workers: usize, no_cache: bool) -> FenceResult<SupervisedCheckResult> {
    // Command inherits GOODFENCE_STATE_DIR. Keep its native OS string intact.
    let mut spec = build_checker_spec(root, workers)?;
    if no_cache { spec.args.push("--no-cache".into()); }
    let raw = run_child_with_deadline(&spec, deadline)?;
    let verdict = validate_checker_output(&raw, expected_mode)?;
    Ok(SupervisedCheckResult { child_pid: raw.child_pid, elapsed: raw.elapsed, verdict })
}

pub(super) fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes { use std::fmt::Write; let _ = write!(&mut s, "{b:02x}"); }
    s
}

pub fn extract_error_detail(stderr: &[u8], stdout: &[u8]) -> String {
    let (stdout_s, stderr_s) = (String::from_utf8_lossy(stdout), String::from_utf8_lossy(stderr));
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(stdout_s.trim())
        && let Some(Value::String(msg)) = map.get("error")
        && !msg.trim().is_empty()
    {
        return msg.trim().chars().take(MAX_ERROR_DETAIL).collect();
    }
    for stream in [stderr_s.as_ref(), stdout_s.as_ref()] {
        if let Some(line) = stream.lines().map(str::trim).rfind(|l| !l.is_empty() && !matches!(*l, "{" | "}" | "[" | "]")) {
            return line.chars().take(MAX_ERROR_DETAIL).collect();
        }
    }
    String::new()
}

/// Canonical SHA-256 digest (first 16 hex chars) matching Python `hook._findings_digest`.
pub fn findings_digest(hard_fails: &[ValidatedFinding]) -> String {
    let mut rows: Vec<(&str, &str, u64, &str, &str)> = hard_fails
        .iter()
        .map(|f| (f.rule.as_str(), f.file.as_str(), f.line, f.symbol.as_str(), f.actual.as_str()))
        .collect();
    rows.sort_unstable();
    hex_lower(&Sha256::digest(serde_json::to_string(&rows).unwrap_or_default().as_bytes())[..8])
}

/// Strictly validate child process output & JSON envelope (Wave 0 MC-4 parity).
pub fn validate_checker_output(raw: &ChildRawOutput, expected_mode: &str) -> FenceResult<ValidatedVerdict> {
    if raw.timed_out { return Err(io_err("goodfence-stop-timeout", "`goodfence check` timed out")); }
    if raw.stdout_overflow { return Err(io_err("goodfence-stop-stdout-limit", "checker stdout exceeded limit")); }
    let rc = match raw.exit_code {
        Some(code @ (0 | 1)) => code,
        Some(other) => {
            let detail = extract_error_detail(&raw.stderr, &raw.stdout);
            let suffix = if detail.is_empty() { format!("exit code {other}") } else { detail };
            return Err(io_err("goodfence-checker-error", format!("checker configuration/git error: {suffix}")));
        }
        None => {
            let sig = raw.signal.map_or_else(|| "unknown signal".into(), |s| format!("signal -{s}"));
            return Err(io_err("goodfence-checker-crash", format!("checker terminated by {sig}")));
        }
    };
    let parsed = parse_strict_json(&raw.stdout).map_err(|_| {
        let d = if rc == 1 { extract_error_detail(&raw.stderr, &[]) } else { String::new() };
        io_err("goodfence-checker-json", if d.is_empty() { "checker emitted invalid JSON output".into() } else { format!("checker emitted invalid JSON output: {d}") })
    })?;
    let Value::Object(map) = parsed else { return Err(io_err("goodfence-checker-schema", "checker emitted malformed JSON schema")); };
    let (Some(Value::Bool(ok)), Some(Value::Array(raw_findings))) = (map.get("ok"), map.get("findings")) else {
        return Err(io_err("goodfence-checker-schema", "checker emitted malformed JSON schema"));
    };
    let Some(Value::String(mode)) = map.get("mode") else {
        return Err(io_err("goodfence-checker-findings", "checker emitted malformed findings"));
    };
    if mode == "lease" {
        return Err(io_err("goodfence-checker-lease", "checker emitted standalone lease payload instead of full check verdict"));
    }
    if mode != expected_mode || map.contains_key("error") {
        return Err(io_err("goodfence-checker-findings", "checker emitted malformed findings"));
    }
    let (mut hard_fails, mut warn_count) = (Vec::new(), 0usize);
    for item in raw_findings {
        let Value::Object(f) = item else { return Err(io_err("goodfence-checker-findings", "checker emitted malformed findings")); };
        let sev = f.get("severity").and_then(Value::as_str);
        let line = f.get("line").and_then(Value::as_u64).filter(|&n| n >= 1);
        let gs = |k: &str| f.get(k).and_then(Value::as_str).map(str::to_owned);
        let (Some(severity), Some(line), Some(rule), Some(file), Some(symbol), Some(expected), Some(actual), Some(detail)) = (
            sev.filter(|s| matches!(*s, "WARN" | "HARD FAIL")).map(str::to_owned),
            line, gs("rule"), gs("file"), gs("symbol"), gs("expected"), gs("actual"), gs("detail"),
        ) else {
            return Err(io_err("goodfence-checker-findings", "checker emitted malformed findings"));
        };
        if f.len() != 8 || rule.trim().is_empty() || file.trim().is_empty() {
            return Err(io_err("goodfence-checker-findings", "checker emitted malformed findings"));
        }
        if severity == "HARD FAIL" {
            hard_fails.push(ValidatedFinding { severity, rule, file, line, symbol, expected, actual, detail });
        } else if crate::authority::non_waivable(&rule) {
            return Err(io_err("goodfence-checker-findings", "non-waivable rule emitted with WARN severity"));
        } else {
            warn_count += 1;
        }
    }
    if map.get("hard_fail").and_then(Value::as_u64) != Some(hard_fails.len() as u64)
        || map.get("warn").is_some_and(|w| w.as_u64() != Some(warn_count as u64))
    {
        return Err(io_err("goodfence-checker-count", "checker emitted inconsistent failure count"));
    }
    if rc == 0 && (!*ok || !hard_fails.is_empty()) {
        return Err(io_err("goodfence-checker-inconsistent", "checker exited 0 with inconsistent JSON findings"));
    }
    if rc == 1 && (*ok || hard_fails.is_empty()) {
        return Err(io_err("goodfence-checker-inconsistent", "checker exited 1 with inconsistent HARD FAIL findings"));
    }
    Ok(ValidatedVerdict {
        ok: *ok,
        mode: mode.clone(),
        findings_digest: (!hard_fails.is_empty()).then(|| findings_digest(&hard_fails)),
        hard_fails,
        warn_count,
        report_digest: hex_lower(&Sha256::digest(&raw.stdout)),
    })
}

#[cfg(test)]
pub(crate) fn test_python() -> std::process::Command {
    let default = if cfg!(windows) { "python" } else { "python3" };
    process::command(std::env::var_os("GOODFENCE_TEST_PYTHON").unwrap_or_else(|| default.into()))
}
