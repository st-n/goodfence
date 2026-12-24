#![forbid(unsafe_code)]
//! Stop gate shared by the native entry point and both host transports.

use super::authority::{self, RepoInspection};
use super::display::{fits_a_record, safe_display_text};
use super::state::{BlockCounts, SessionStore};
use crate::supervisor::{DEFAULT_STOP_DEADLINE_MS, STOP_RAYON_WORKERS, SupervisedCheckResult, parse_strict_json, run_checker_child};
use crate::types::{ErrorKind, FenceError, FenceResult};
use serde_json::Value;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, mpsc};
use std::{thread, time::{Duration, Instant}};

pub const MAX_IDENTICAL_BLOCKS_PER_SESSION: u64 = 3;
pub const MAX_TOTAL_BLOCKS_PER_CYCLE: u64 = 6;
pub const MAX_HOOK_PAYLOAD_BYTES: usize = 1024 * 1024;
const WORKER_LIMIT_MS: u64 = 19_000;
const MAX_ERROR_DETAIL: usize = 1024;
/// A host that never closes stdin gets at most this long, inside the Stop deadline.
const STDIN_WAIT: Duration = Duration::from_secs(2);

#[derive(Clone, Debug)]
pub struct StopArgs {
    pub root: PathBuf,
    pub host: Option<String>,
    pub deadline_ms: u64,
}
impl StopArgs {
    pub fn effective_deadline_ms(&self) -> u64 {
        if self.deadline_ms == 0 { DEFAULT_STOP_DEADLINE_MS } else { self.deadline_ms.min(DEFAULT_STOP_DEADLINE_MS) }
    }
}

#[derive(Clone, Debug)]
pub struct StopOutcome {
    pub exit_code: i32,
    pub halt_cause: Option<String>,
    pub child_pid: Option<u32>,
    pub report_digest: Option<String>,
    pub session_id: Option<String>,
    pub block_counts: Option<BlockCounts>,
    pub stderr_summary: String,
}

/// Pluggable checker child runner (default `SelfExecChecker` self-execs current native `goodfence`).
pub trait CheckerRunner {
    fn run_check(&self, root: &Path, expected_mode: &str, deadline: Instant, workers: usize) -> FenceResult<SupervisedCheckResult>;
}
pub(super) struct Uncached;
impl CheckerRunner for Uncached {
    fn run_check(&self, root: &Path, mode: &str, deadline: Instant, workers: usize) -> FenceResult<SupervisedCheckResult> {
        crate::supervisor::checker(root, mode, deadline, workers, true)
    }
}
pub struct SelfExecChecker;
impl CheckerRunner for SelfExecChecker {
    fn run_check(&self, root: &Path, expected_mode: &str, deadline: Instant, workers: usize) -> FenceResult<SupervisedCheckResult> {
        run_checker_child(root, expected_mode, deadline, workers)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookPayload {
    pub session_id: String,
    pub explicit_new_turn: bool,
}

/// Strictly parse hook JSON payload from stdin (<= 1 MiB, duplicate keys refused, bool `stop_hook_active`).
pub fn parse_hook_payload(raw: &[u8]) -> FenceResult<HookPayload> {
    let bad = || FenceError::new(ErrorKind::IoRefusal, "goodfence-payload-json", "malformed hook JSON payload on stdin");
    if raw.len() > MAX_HOOK_PAYLOAD_BYTES {
        return Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-payload-size", "hook payload exceeds 1 MiB"));
    }
    let text = std::str::from_utf8(raw).map_err(|_| bad())?;
    if text.trim().is_empty() {
        return Ok(HookPayload { session_id: "default".into(), explicit_new_turn: false });
    }
    let Value::Object(map) = parse_strict_json(raw).map_err(|_| bad())? else { return Err(bad()); };
    let explicit_new_turn = match map.get("stop_hook_active") {
        None => false,
        Some(Value::Bool(b)) => !*b,
        Some(_) => return Err(bad()),
    };
    let session_id = ["session_id", "transcript_path"]
        .into_iter()
        .find_map(|k| map.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("default")
        .to_owned();
    Ok(HookPayload { session_id, explicit_new_turn })
}

pub(super) fn read_stdin_bounded(deadline: Instant) -> FenceResult<Vec<u8>> {
    if std::io::stdin().is_terminal() { return Ok(Vec::new()); }
    let now = Instant::now();
    if now >= deadline { return Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-stdin-timeout", "hook stdin deadline exceeded")); }
    let wait = deadline.saturating_duration_since(now).min(STDIN_WAIT);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut stdin, mut buf, mut chunk, mut res) = (std::io::stdin().lock(), Vec::new(), [0u8; 8192], Ok(()));
        while buf.len() <= MAX_HOOK_PAYLOAD_BYTES {
            match stdin.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => { res = Err(e); break; }
            }
        }
        let _ = tx.send(res.map(|()| buf));
    });
    match rx.recv_timeout(wait) {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(e)) => Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-stdin-io", format!("stdin read failed: {e}"))),
        Err(_) => Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-stdin-timeout", "hook stdin deadline exceeded")),
    }
}

fn fail_outcome(
    cause: impl Into<String>, child_pid: Option<u32>, report_digest: Option<String>,
    session_id: Option<String>, block_counts: Option<BlockCounts>,
) -> StopOutcome {
    let clean: String = safe_display_text(&cause.into()).chars().take(MAX_ERROR_DETAIL).collect();
    let msg = if clean.trim().is_empty() { "Stop hook failed".into() } else { clean };
    let stderr_summary = format!("goodfence stop hook: {msg}");
    StopOutcome { exit_code: 2, halt_cause: Some(msg), child_pid, report_digest, session_id, block_counts, stderr_summary }
}

/// Core fail-closed Stop gate supervisor. Always returns `exit_code == 2` on error, refusal, or cap.
pub fn supervise_stop(args: &StopArgs, runner: &dyn CheckerRunner, stdin_payload: Option<&[u8]>) -> StopOutcome {
    supervise_stop_with_state_base(args, runner, stdin_payload, None)
}

pub fn supervise_stop_with_state_base(
    args: &StopArgs, runner: &dyn CheckerRunner, stdin_payload: Option<&[u8]>, state_base_override: Option<&Path>,
) -> StopOutcome {
    supervise_stop_by(args, runner, stdin_payload, state_base_override, worker_deadline(args))
}

/// The gate under a deadline the caller already started (the Antigravity adapter spends part of it on stdin).
pub(super) fn supervise_stop_by(
    args: &StopArgs, runner: &dyn CheckerRunner, stdin_payload: Option<&[u8]>, state_base_override: Option<&Path>, deadline: Instant,
) -> StopOutcome {
    let warnings = OnceLock::new();
    let outcome = supervise_until(args, runner, stdin_payload, state_base_override, deadline, &warnings);
    with_warnings(outcome, &warnings)
}

/// The one Stop budget: discovery, stdin, checker and state, leaving `1 s` of the `20 s` for delivery.
pub(super) fn worker_deadline(args: &StopArgs) -> Instant {
    Instant::now() + Duration::from_millis(args.effective_deadline_ms().min(WORKER_LIMIT_MS))
}

// Never join a worker blocked on filesystem access or an undrained host pipe.
pub(super) fn bounded<T: Send + 'static>(deadline: Instant, work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    thread::Builder::new().spawn(move || { let _ = tx.send(work()); }).ok()?;
    let value = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok()?;
    (Instant::now() <= deadline).then_some(value)
}

pub(super) fn run_worker(args: &StopArgs, no_cache: bool) -> StopOutcome {
    run_worker_with(args, no_cache, None, worker_deadline(args))
}

/// `stdin_payload == Some` replaces the host stdin with a payload the adapter already read and translated
/// under the same `deadline`, so the read and the gate share one budget.
pub(super) fn run_worker_with(args: &StopArgs, no_cache: bool, stdin_payload: Option<Vec<u8>>, deadline: Instant) -> StopOutcome {
    let args = args.clone();
    let warnings = Arc::new(OnceLock::new());
    let report = warnings.clone();
    let outcome = bounded(deadline, move || {
        let runner: &dyn CheckerRunner = if no_cache { &Uncached } else { &SelfExecChecker };
        supervise_until(&args, runner, stdin_payload.as_deref(), None, deadline, &report)
    }).unwrap_or_else(|| {
        crate::supervisor::block_new_spawns();
        crate::supervisor::kill_registered_trees();
        let cause = if Instant::now() >= deadline { "Stop deadline exceeded" } else { "Stop worker failed" };
        fail_outcome(cause, None, None, None, None)
    });
    with_warnings(outcome, &warnings)
}

// Publish warnings as soon as the ACL walk completes, so a later refusal
// or deadline cannot lose them. Only the adapter writes to the host.
fn with_warnings(mut outcome: StopOutcome, warnings: &OnceLock<String>) -> StopOutcome {
    if let Some(text) = warnings.get() {
        if outcome.stderr_summary.is_empty() {
            outcome.stderr_summary = text.clone();
        } else {
            outcome.stderr_summary = format!("{text}\n{}", outcome.stderr_summary);
        }
    }
    outcome
}

// The per-session lock does not cover other sessions' atomic renames. A
// temporary sibling can disappear during the directory scan in mutate_locked.
// Only this pre-write failure is replayable. Never retry an ambiguous write.
pub(super) fn update_session<T>(deadline: Instant, update: impl Fn() -> FenceResult<T>) -> FenceResult<T> {
    let mut result = update();
    for _ in 0..8 {
        if !matches!(&result, Err(e) if e.kind == ErrorKind::ConcurrentChurn && e.code == "goodfence-enum-stat")
            || Instant::now() >= deadline
        {
            break;
        }
        result = update();
    }
    result
}

fn supervise_until(
    args: &StopArgs, runner: &dyn CheckerRunner, stdin_payload: Option<&[u8]>, state_base_override: Option<&Path>,
    deadline: Instant, warnings: &OnceLock<String>,
) -> StopOutcome {
    let report = |lines: &[String]| { let _ = warnings.set(lines.join("\n")); };
    let (toplevel, admin, snapshot) = match authority::inspect_and_snapshot(&args.root, report) {
        Ok(RepoInspection::NotGitRepo | RepoInspection::Unattached) => {
            return StopOutcome { exit_code: 0, halt_cause: None, child_pid: None, report_digest: None, session_id: None, block_counts: None, stderr_summary: String::new() };
        }
        Ok(RepoInspection::Attached(att)) => (att.toplevel, att.admin, att.snapshot),
        Err(e) => return fail_outcome(e.message, None, None, None, None),
    };
    let raw_stdin = match stdin_payload {
        Some(bytes) => bytes.to_vec(),
        None => match read_stdin_bounded(deadline) {
            Ok(bytes) => bytes,
            Err(e) => return fail_outcome(e.message, None, None, None, None),
        },
    };
    let payload = match parse_hook_payload(&raw_stdin) {
        Ok(p) => p,
        Err(e) => return fail_outcome(e.message, None, None, None, None),
    };
    let sess = payload.session_id;
    let store = match SessionStore::open_with_base(&admin, state_base_override) {
        Ok(s) => s,
        Err(e) => return fail_outcome(e.message, None, None, Some(sess), None),
    };
    let now = Instant::now();
    if now >= deadline { return fail_outcome("Stop deadline exceeded", None, None, Some(sess), None); }
    // Leave room for a slow Windows close and the final publication reserve.
    #[cfg(windows)]
    let post_margin = (deadline.saturating_duration_since(now) / 8).min(Duration::from_millis(1_000));
    #[cfg(unix)]
    let post_margin = (deadline.saturating_duration_since(now) / 10).min(Duration::from_millis(500));
    let checker_deadline = deadline.checked_sub(post_margin).unwrap_or(deadline);
    // Local counts are prepared alongside the checker. The child never counts (`GOODFENCE_NO_LOCAL_METRICS=1`).
    let ready = crate::impact::Ready::start(&toplevel);
    let checked = match runner.run_check(&toplevel, snapshot.mode.as_str(), checker_deadline, STOP_RAYON_WORKERS) {
        Ok(c) => c,
        Err(e) => return fail_outcome(e.message, None, None, Some(sess), None),
    };
    let (child_pid, report_digest) = (Some(checked.child_pid), Some(checked.verdict.report_digest.clone()));
    if let Err(e) = authority::verify_unchanged(&toplevel, &snapshot) {
        return fail_outcome(e.message, child_pid, report_digest, Some(sess), None);
    }
    if Instant::now() >= deadline {
        return fail_outcome("Stop deadline exceeded", child_pid, report_digest, Some(sess), None);
    }
    if checked.verdict.ok {
        let taken = match update_session(deadline, || store.reset_session(&sess, deadline)) {
            Ok(taken) => taken,
            Err(e) => return fail_outcome(e.message, child_pid, report_digest, Some(sess), None),
        };
        if let Err(e) = update_session(deadline, || store.reset_rearms(deadline)) {
            return fail_outcome(e.message, child_pid, report_digest, Some(sess), None);
        }
        if let Some(ready) = ready.as_ref().filter(|_| sess != "default" && !payload.explicit_new_turn) {
            ready.observe(deadline, taken.as_ref(), "fixed"); // A new turn discards the prior attribution instead.
        }
        return StopOutcome { exit_code: 0, halt_cause: None, child_pid, report_digest, session_id: Some(sess), block_counts: None, stderr_summary: String::new() };
    }
    let Some(digest) = checked.verdict.findings_digest.as_deref() else {
        return fail_outcome("missing findings digest", child_pid, report_digest, Some(sess), None);
    };
    let hard = || checked.verdict.hard_fails.iter().map(|f| (f.rule.as_str(), f.file.as_str()));
    let seed = ready.as_ref().filter(|_| sess != "default").and_then(|r| r.seed(hard()));
    let counts = match update_session(deadline, || {
        store.record_block(&sess, digest, payload.explicit_new_turn, (MAX_IDENTICAL_BLOCKS_PER_SESSION, MAX_TOTAL_BLOCKS_PER_CYCLE), deadline, seed.clone())
    }) {
        Ok(c) => c,
        Err(e) => return fail_outcome(e.message, child_pid, report_digest, Some(sess), None),
    };
    let advisory_cascade = args
        .host
        .as_deref()
        .and_then(crate::hosts::get_host)
        .is_some_and(|spec| spec.wire_protocol == crate::hosts::WireProtocol::CascadePost);
    if !advisory_cascade {
        let fresh_cycle = payload.explicit_new_turn || counts.total_blocks == 1;
        let rearms = match update_session(deadline, || store.observe_rearm(fresh_cycle, deadline)) {
            Ok(r) => r,
            Err(e) => return fail_outcome(e.message, child_pid, report_digest, Some(sess), Some(counts)),
        };
        if let Some(ready) = &ready { ready.observe(deadline, ready.seed(hard()).as_ref(), "blocked"); }
        if rearms > super::state::MAX_REARMS_PER_REPO {
            return fail_outcome("Stop re-arm limit reached", child_pid, report_digest, Some(sess), Some(counts));
        }
    } else if let Some(ready) = &ready {
        ready.observe(deadline, ready.seed(hard()).as_ref(), "blocked");
    }
    if counts.identical_blocks > MAX_IDENTICAL_BLOCKS_PER_SESSION || counts.total_blocks > MAX_TOTAL_BLOCKS_PER_CYCLE {
        let primary = checked.verdict.hard_fails.iter().find(|f| crate::authority::non_waivable(&f.rule))
            .or_else(|| checked.verdict.hard_fails.first()).map(|f| f.rule.as_str()).unwrap_or("unknown");
        return fail_outcome(format!("Stop correction limit reached for {primary}"), child_pid, report_digest, Some(sess), Some(counts));
    }
    let mut lines = vec![format!(
        "goodfence stop hook: {} HARD FAIL(s) detected (block {}/{}, total {}/{}):",
        checked.verdict.hard_fails.len(), counts.identical_blocks, MAX_IDENTICAL_BLOCKS_PER_SESSION,
        counts.total_blocks, MAX_TOTAL_BLOCKS_PER_CYCLE
    )];
    for f in checked.verdict.hard_fails.iter().take(17) {
        lines.push(safe_display_text(&format!("  - [{}] {}:{} {}: {} -> {}", f.rule, f.file, f.line, f.symbol, f.expected, f.actual)));
        if !fits_a_record(&lines.join("\n")) {
            lines.pop();
        }
    }
    let rest = checked.verdict.hard_fails.len() + 1 - lines.len();
    if rest > 0 {
        lines.push(format!("  ... ({rest} more; run `goodfence check` for full output)"));
    }
    StopOutcome {
        exit_code: 2, halt_cause: None, child_pid, report_digest, session_id: Some(sess),
        block_counts: Some(counts), stderr_summary: lines.join("\n"),
    }
}
