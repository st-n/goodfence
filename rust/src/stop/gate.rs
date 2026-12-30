#![forbid(unsafe_code)]
//! Stop gate shared by the native entry point and both host transports.

use super::authority::{self, AttachedRepo, AuthorityMode, PolicyChange, RepoInspection};
use super::conversation::Conversation;
use super::display::{fits_a_record, safe_display_text};
use super::outcome::{Cause, Receipt, StopOutcome, Verdict};
use super::release::{self, Release};
use super::state::{BlockCounts, LOCK_WAIT, SessionStore};
use crate::authority::{Finding, Outcome};
use crate::check::report::{Channel, Report};
use crate::git::belonging;
use crate::hosts::WireProtocol;
use crate::sys::last_word;
use crate::supervisor::{
    DEFAULT_STOP_DEADLINE_MS, STOP_RAYON_WORKERS, parse_strict_json,
    verdict::{CheckJob, SupervisedCheckResult, ValidatedFinding, findings_digest, run_checker_child},
};
use crate::types::{ErrorKind, FenceError, FenceResult};
use serde_json::Value;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::{thread, time::{Duration, Instant}};

pub const MAX_IDENTICAL_BLOCKS_PER_SESSION: u64 = 3;
pub const MAX_TOTAL_BLOCKS_PER_CYCLE: u64 = 6;
pub const MAX_HOOK_PAYLOAD_BYTES: usize = 1024 * 1024;
const WORKER_LIMIT_MS: u64 = 19_000;
/// A host that never closes stdin gets at most this long, inside the Stop deadline.
const STDIN_WAIT: Duration = Duration::from_secs(2);
/// The key in the session store for a message without an id. No id is empty, so it cannot be one.
const NO_ID: &str = "";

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

/// Pluggable checker child runner (default `SelfExecChecker` self-execs current native `goodfence`).
pub trait CheckerRunner {
    fn run_check(&self, job: &CheckJob, deadline: Instant, workers: usize) -> FenceResult<SupervisedCheckResult>;
}
pub(super) struct Uncached;
impl CheckerRunner for Uncached {
    fn run_check(&self, job: &CheckJob, deadline: Instant, workers: usize) -> FenceResult<SupervisedCheckResult> {
        run_checker_child(job, deadline, workers, true)
    }
}
pub struct SelfExecChecker;
impl CheckerRunner for SelfExecChecker {
    fn run_check(&self, job: &CheckJob, deadline: Instant, workers: usize) -> FenceResult<SupervisedCheckResult> {
        run_checker_child(job, deadline, workers, false)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HookPayload {
    pub session_id: Option<String>,
    /// The word of the host, if it gives one: no Stop hook made the agent go on in this turn.
    pub new_turn: Option<bool>,
}

impl HookPayload {
    pub(super) fn conversation(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    fn session_key(&self) -> &str {
        self.conversation().unwrap_or(NO_ID)
    }
}

/// Strictly parse hook JSON payload from stdin (<= 1 MiB, duplicate keys refused, bool `stop_hook_active`).
pub fn parse_hook_payload(raw: &[u8]) -> FenceResult<HookPayload> {
    let bad = || FenceError::new(ErrorKind::IoRefusal, "goodfence-payload-json", "malformed hook JSON payload on stdin");
    if raw.len() > MAX_HOOK_PAYLOAD_BYTES {
        return Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-payload-size", "hook payload exceeds 1 MiB"));
    }
    let text = std::str::from_utf8(raw).map_err(|_| bad())?;
    if text.trim().is_empty() {
        return Ok(HookPayload::default());
    }
    let Value::Object(map) = parse_strict_json(raw).map_err(|_| bad())? else { return Err(bad()); };
    let new_turn = match map.get("stop_hook_active") {
        None => None,
        Some(Value::Bool(active)) => Some(!*active),
        Some(_) => return Err(bad()),
    };
    let session_id = ["session_id", "transcript_path"]
        .into_iter()
        .find_map(|k| map.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()))
        .map(str::to_owned);
    Ok(HookPayload { session_id, new_turn })
}

pub(super) fn read_stdin_bounded(deadline: Instant) -> FenceResult<Vec<u8>> {
    if std::io::stdin().is_terminal() { return Ok(Vec::new()); }
    let now = Instant::now();
    if now >= deadline { return Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-stdin-timeout", "hook stdin deadline exceeded")); }
    let wait = deadline.saturating_duration_since(now).min(STDIN_WAIT);
    let read = bounded(now + wait, move || {
        let (mut stdin, mut buf, mut chunk, mut res) = (std::io::stdin().lock(), Vec::new(), [0u8; 8192], Ok(()));
        while buf.len() <= MAX_HOOK_PAYLOAD_BYTES {
            match stdin.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                // A host may share its end without blocking. The deadline of the caller ends the wait.
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
                Err(e) => { res = Err(e); break; }
            }
        }
        res.map(|()| buf)
    });
    match read {
        Some(Ok(bytes)) => Ok(bytes),
        Some(Err(e)) => Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-stdin-io", format!("stdin read failed: {e}"))),
        None => Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-stdin-timeout", "hook stdin deadline exceeded")),
    }
}

/// Core fail-closed Stop gate supervisor. Its exit code is 2 on every error, refusal, or cap.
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

pub(super) fn worker_budget(args: &StopArgs) -> Duration {
    Duration::from_millis(args.effective_deadline_ms().min(WORKER_LIMIT_MS))
}

/// The one Stop budget: discovery, stdin, checker and state, leaving `1 s` of the `20 s` for delivery.
pub(super) fn worker_deadline(args: &StopArgs) -> Instant {
    Instant::now() + worker_budget(args)
}

/// Never joins a worker blocked on filesystem access or an undrained host pipe. Where no thread can start, the work runs
/// here, if the alarm of the command ends a hang.
pub(super) fn bounded<T: Send + 'static>(deadline: Instant, work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    let work = Arc::new(Mutex::new(Some(work)));
    let take = |work: &Mutex<Option<_>>| work.lock().ok().and_then(|mut work| work.take());
    let theirs = work.clone();
    let started = thread::Builder::new().spawn(move || {
        if let Some(work) = take(&theirs) { let _ = tx.send(work()); }
    });
    let value = if started.is_ok() {
        rx.recv_timeout(deadline.saturating_duration_since(Instant::now())).ok()?
    } else if last_word::ends_a_hang() {
        take(&work)?()
    } else {
        return None;
    };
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
        if Instant::now() >= deadline {
            StopOutcome::undecided(Cause::Deadline, "Stop deadline exceeded")
        } else {
            StopOutcome::undecided(Cause::Engine, "Stop worker failed")
        }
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

/// What the checks found, and the first reason why something was not judged.
#[derive(Default)]
struct Judged {
    findings: Vec<ValidatedFinding>,
    /// Tests that are gone. A person is asked about them once.
    removed_tests: Vec<ValidatedFinding>,
    /// How many of the last findings only show against the first base of the conversation.
    since_first: usize,
    /// The protected policy changed during the conversation, and this branch has it.
    policy_moved: bool,
    child_pid: Option<u32>,
    report_digest: Option<String>,
    /// Stands for the content of all files, if the check could tell.
    tree: Option<String>,
    /// What blocks nothing and is said once.
    told: Vec<ValidatedFinding>,
    unjudged: Option<(Cause, String)>,
    /// The line about program files that no rule reads.
    not_judged: Option<String>,
    /// The line of a check that compared nothing, or not the commits.
    not_compared: Option<&'static str>,
    /// As in `AttachedRepo`.
    compared: Option<String>,
}

impl Judged {
    /// The findings for the local counts. The checks that found them do not count.
    fn report(&self, att: &AttachedRepo) -> Report {
        let findings = self.findings.iter().map(|f| Finding {
            severity: f.severity.clone(),
            rule: f.rule.clone(),
            file: f.file.clone(),
            line: u32::try_from(f.line).unwrap_or(u32::MAX),
            symbol: f.symbol.clone(),
            expected: f.expected.clone(),
            actual: f.actual.clone(),
            detail: f.detail.clone(),
            anchor: String::new(),
            words: String::new(),
            subject: vec![],
            amount: 1,
        });
        let outcome = Outcome::of(att.snapshot.mode.as_str(), findings.collect());
        let mut report = Report::new(Ok(outcome), att.toplevel.clone(), Channel::Stop, self.unjudged.is_none());
        report.base.clone_from(&att.snapshot.base_oid);
        report
    }

    fn stop(&mut self, error: &FenceError) {
        self.unjudged.get_or_insert_with(|| (Cause::of(error), error.message.clone()));
    }
}

fn policy_finding(change: &PolicyChange) -> ValidatedFinding {
    ValidatedFinding {
        severity: "HARD FAIL".into(), rule: "goodfence-policy-drift".into(), file: change.path.clone(), line: 1,
        symbol: "policy".into(), expected: "the policy of the protected branch".into(),
        actual: format!("{}; if you changed it, undo that; if not, leave it and tell the user", change.how), detail: String::new(),
    }
}

/// The owner may have done this, or somebody who moved the branch. Only a person can tell, and reverting it is wrong in
/// the first case.
fn moved_policy_finding(change: &PolicyChange) -> ValidatedFinding {
    ValidatedFinding {
        expected: "the policy at the start of this conversation".into(),
        actual: "changed on the protected branch since then; do not revert it, tell the user".into(),
        ..policy_finding(change)
    }
}

/// Compare the tree with the protected base, and with the first base of this conversation if that is another one.
fn judge(att: &AttachedRepo, kept: Option<&Kept>, runner: &dyn CheckerRunner, deadline: Instant) -> Judged {
    let snapshot = &att.snapshot;
    let mut judged = Judged { compared: att.compared.clone(), ..Judged::default() };
    // The law judges what a policy file says. Another file in its place, or none, is still nobody's work.
    let told = |change: &&PolicyChange| !snapshot.law || snapshot.policy_gone || !authority::POLICY_FILES.contains(&change.path.as_str());
    let changes: Vec<PolicyChange> = snapshot.policy_changes.iter().filter(told).cloned().collect();
    let mut moved = Vec::new();
    let job = |target: Option<String>, base_policy| CheckJob { root: att.toplevel.clone(), mode: snapshot.mode.as_str(), target, base_policy };
    let mut jobs = Vec::new();
    let mut unjudged = att.unjudged.clone();
    if unjudged.is_none() {
        jobs.push(job(att.compare.clone(), !changes.is_empty()));
    }
    if snapshot.mode == AuthorityMode::Team && let Some(first) = kept.and_then(|kept| kept.first.as_deref()) && snapshot.base_oid.as_deref() != Some(first) {
        match authority::since_base(att, first) {
            Ok((base, _)) if snapshot.base_oid.as_ref() == Some(&base) => {}
            Ok((base, since)) => {
                // The remembered commit stands in for a protected branch that is gone.
                unjudged = unjudged.filter(|e| Cause::of(e) != Cause::Target);
                moved = since.into_iter().filter(|c| !changes.iter().any(|old| old.path == c.path)).collect();
                let now = snapshot.base_oid.as_deref().unwrap_or("none");
                if kept.is_some_and(|kept| kept.notes.knows_policy(&kept.repo, now)) { moved.clear(); }
                jobs.push(job(Some(base), !snapshot.law));
            }
            Err(e) => { unjudged.get_or_insert(e); }
        }
    }
    judged.findings = changes.iter().map(policy_finding).chain(moved.iter().map(moved_policy_finding)).collect();
    judged.policy_moved = !moved.is_empty();
    if let Some(error) = unjudged {
        judged.stop(&error);
        return judged;
    }
    for (i, job) in jobs.iter().enumerate() {
        let checked = match runner.run_check(job, deadline, STOP_RAYON_WORKERS) {
            Ok(checked) => checked,
            Err(e) => { judged.stop(&e); break; }
        };
        judged.child_pid = Some(checked.child_pid);
        judged.report_digest = Some(checked.verdict.report_digest);
        judged.not_judged = judged.not_judged.or(checked.verdict.not_judged);
        if i == 0 {
            judged.not_compared = checked.verdict.not_compared;
            (judged.tree, judged.told) = (checked.verdict.tree, checked.verdict.told);
        }
        judged.removed_tests.extend(checked.verdict.removed_tests);
        let known = judged.findings.len();
        let same = |a: &ValidatedFinding, b: &ValidatedFinding| (&a.rule, &a.file, &a.symbol, &a.actual) == (&b.rule, &b.file, &b.symbol, &b.actual);
        // What the protected policy became during the conversation is said above, and is no change of this work.
        let is_of_work = |f: &ValidatedFinding| i == 0 || !snapshot.law || f.file != crate::authority::FILES[0];
        for finding in checked.verdict.hard_fails.into_iter().filter(is_of_work) {
            if !judged.findings[..known].iter().any(|old| same(old, &finding)) { judged.findings.push(finding); }
        }
        if i > 0 { judged.since_first = judged.findings.len() - known; }
    }
    if matches!(judged.unjudged, Some((Cause::Refused, _))) {
        judged.findings.extend(super::entries::unreadable(&att.admin, snapshot.base_oid.as_deref(), deadline));
    }
    if let Err(e) = authority::verify_unchanged(&att.toplevel, snapshot) {
        judged.findings.clear();
        judged.unjudged = Some((Cause::of(&e), e.message));
    }
    judged
}

/// The same list never stops an agent twice. Without the memory of the clone it is asked again, which is a repetition and
/// no gap.
fn ask_about_removed_tests(judged: &mut Judged, kept: Option<&Kept>, deadline: Instant) {
    let mut removed = std::mem::take(&mut judged.removed_tests);
    removed.sort_by(|a, b| (&a.file, &a.symbol).cmp(&(&b.file, &b.symbol)));
    removed.dedup_by(|a, b| (&a.file, &a.symbol) == (&b.file, &b.symbol));
    if removed.is_empty() {
        return;
    }
    let list: Vec<_> = removed.iter().map(|test| [&test.file, &test.symbol]).collect();
    let list = blake3::hash(serde_json::json!(list).to_string().as_bytes()).to_hex();
    if kept.is_some_and(|kept| update_session(deadline, || kept.store.note_asked(&list, deadline)).is_ok_and(|news| !news)) {
        return;
    }
    judged.findings.extend(removed.into_iter().map(|test| ValidatedFinding {
        severity: "HARD FAIL".into(),
        expected: "the test, or a sentence to the user that says why it is gone".into(),
        detail: "This is asked once: if the test should go, tell the user and end your turn again".into(),
        ..test
    }));
}

/// The lines after the findings: what was not judged, what an earlier stop left open, and what the next stop does.
fn closing_lines(judged: &Judged, earlier: Option<&Release>, last: bool, host: Option<WireProtocol>) -> Vec<String> {
    let mut lines = Vec::new();
    lines.extend(judged.compared.as_ref().map(|line| format!("  {line}")));
    lines.extend(judged.not_compared.map(|line| format!("  {line}.")));
    if judged.since_first > 0 {
        lines.push(format!("  The last {} show against the commit that this conversation started from.", judged.since_first));
    }
    if let Some((cause, _)) = &judged.unjudged {
        lines.push(format!("  The rest was NOT checked: {}.", cause.what()));
    }
    if let Some(earlier) = earlier {
        lines.push(format!("  Also open: {}.", earlier.line()));
    }
    if last {
        lines.push(match host {
            Some(WireProtocol::AgyContinue | WireProtocol::CursorFollowup | WireProtocol::AgentStopBlock) =>
                "  This was the last block. The next stop is let through with these findings. Tell the user what is still open.",
            _ => "  This was the last block. The next stop ends the turn for the owner.",
        }.into());
    } else {
        lines.push(NO_REPAIR.into());
    }
    lines
}

const NO_REPAIR: &str = "  No good repair in this task? Change nothing more, tell the user what is left, and stop.";

/// What is left, for the person who decides about it. The way to approve comes first, because a long list is cut.
fn left_open(findings: &[ValidatedFinding], att: &AttachedRepo) -> String {
    let policy = std::fs::read(att.toplevel.join(crate::authority::FILES[0])).map(|raw| [(crate::authority::FILES[0].to_owned(), raw)].into());
    let way = if att.fetched && policy.is_ok_and(|policy| crate::law::takes(&policy)) {
        ". If it should stay, run `goodfence accept` at a terminal"
    } else {
        ""
    };
    let list: Vec<_> = findings.iter().take(8).map(|f| format!("[{}] {}:{} {}", f.rule, f.file, f.line, f.actual)).collect();
    let more = findings.len() - list.len();
    let compared = att.compared.as_ref().map(|line| format!(" {line}")).unwrap_or_default();
    format!("{way}.{compared} Unfixed: {}{}", list.join("; "), if more > 0 { format!("; {more} more") } else { String::new() })
}

/// The text for an agent about things that block nothing.
fn told_text(told: &[&ValidatedFinding]) -> String {
    let told: Vec<_> = told.iter().map(|&f| f.clone()).collect();
    let head = "goodfence stop hook: said once, and the next stop is let through:".to_owned();
    listed(head, &told, "goodfence check", &["  Clean up what this task made worse.".to_owned(), NO_REPAIR.to_owned()])
}

/// `command` judges what this stop judged.
fn correction_text(judged: &Judged, counts: Option<BlockCounts>, command: &str, closing: &[String]) -> String {
    let count = counts.map_or("this block cannot be counted".to_owned(), |counts| format!(
        "block {}/{MAX_IDENTICAL_BLOCKS_PER_SESSION}, total {}/{MAX_TOTAL_BLOCKS_PER_CYCLE}", counts.identical_blocks, counts.total_blocks
    ));
    let head = format!("goodfence stop hook: {} HARD FAIL(s) detected ({count}):", judged.findings.len());
    listed(head, &judged.findings, command, closing)
}

/// As many findings as one record holds, between the first line and the last ones.
fn listed(head: String, findings: &[ValidatedFinding], command: &str, closing: &[String]) -> String {
    let mut lines = vec![head];
    let tail = closing.join("\n");
    let mut said = std::collections::BTreeSet::new();
    for f in findings.iter().take(17) {
        let place = crate::authority::words::place(&f.file, &f.symbol, &f.actual);
        let short = safe_display_text(&format!("  - [{}] {}:{} {place}{} -> {}", f.rule, f.file, f.line, f.expected, f.actual));
        let why = crate::authority::words::why(&f.rule, &f.detail);
        let long = (!f.detail.is_empty() && said.insert(why.clone())).then(|| format!("{short}\n      {}", safe_display_text(&why)));
        for line in long.into_iter().chain([short]) {
            lines.push(line);
            if fits_a_record(&format!("{}\n{tail}", lines.join("\n"))) {
                break;
            }
            lines.pop();
        }
    }
    let rest = findings.len() + 1 - lines.len();
    if rest > 0 {
        lines.push(format!("  ... ({rest} more; run `{command}` for all)"));
    }
    lines.extend_from_slice(closing);
    lines.join("\n")
}

fn supervise_until(
    args: &StopArgs, runner: &dyn CheckerRunner, stdin_payload: Option<&[u8]>, state_base: Option<&Path>,
    deadline: Instant, warnings: &OnceLock<String>,
) -> StopOutcome {
    let report = |lines: &[String]| { let _ = warnings.set(lines.join("\n")); };
    let att = match authority::inspect_and_snapshot(&args.root, report) {
        Ok(RepoInspection::NotGitRepo | RepoInspection::Unattached) => {
            return if let Err(e) = authority::refuse_orphan_policy(&args.root) {
                StopOutcome::failed(&e)
            } else if was_attached(args, stdin_payload, state_base, deadline) {
                StopOutcome::undecided(Cause::Policy, "this conversation started with a goodfence policy, and now there is none")
            } else {
                StopOutcome::new(Verdict::NotApplicable)
            };
        }
        Ok(RepoInspection::Attached(att)) => att,
        Err(e) => return StopOutcome::failed(&e),
    };
    let raw_stdin = match stdin_payload {
        Some(bytes) => Ok(bytes.to_vec()),
        None => read_stdin_bounded(deadline),
    };
    let payload = match raw_stdin.and_then(|raw| parse_hook_payload(&raw)) {
        Ok(p) => p,
        Err(e) => return StopOutcome::failed(&e),
    };
    let mut out = StopOutcome::new(Verdict::Clean);
    out.session_id = payload.session_id.clone();
    if let Err((cause, text)) = supervise_attached(args, runner, &payload, &att, state_base, deadline, &mut out) {
        out.set(Verdict::Undecided(cause, text));
    }
    out
}

/// Whether this conversation was judged in this repository before. A deleted policy and a deleted branch leave no other
/// trace in the repository itself, and a deleted repository none at all.
fn was_attached(args: &StopArgs, stdin_payload: Option<&[u8]>, state_base: Option<&Path>, deadline: Instant) -> bool {
    let Ok(here) = args.root.canonicalize() else { return false };
    // In a folder that others can write no repository counts as found, but it is still there.
    let found = authority::discover_git_toplevel(&args.root).unwrap_or_else(|_| here.ancestors().find(|dir| belonging::is_top(dir)).map(Path::to_path_buf));
    let root = found.unwrap_or(here);
    let repo = release::repo_key(&root);
    // Most repositories have no goodfence, and a host may keep stdin open. So do not wait for the message without need.
    if !super::state::knows_repository(state_base, &repo).unwrap_or_else(|| super::conversation::any_knows_repository(state_base, &repo)) {
        return false;
    }
    let raw = stdin_payload.map_or_else(|| read_stdin_bounded(deadline), |raw| Ok(raw.to_vec()));
    let Ok(payload) = raw.and_then(|raw| parse_hook_payload(&raw)) else { return true };
    let host = args.host.as_deref().unwrap_or("direct");
    Conversation::at(state_base, host, payload.conversation(), &root).is_ok_and(|notes| notes.knows_repository(&repo))
}

/// The private memory of a stop. It can fail without changing what the checks find.
struct Kept {
    repo: String,
    /// Nothing in the state folder knew any earlier stop.
    folder_is_new: bool,
    store: SessionStore,
    notes: Conversation,
    /// Whether an earlier stop of this conversation left its note.
    seen: bool,
    first: Option<String>,
}

impl Kept {
    fn open(args: &StopArgs, payload: &HookPayload, att: &AttachedRepo, state_base: Option<&Path>) -> FenceResult<Self> {
        let repo = release::repo_key(att.admin.root.path());
        let folder_is_new = super::conversation::remembers_nothing(state_base);
        // The notes can lie elsewhere. They say later that this project had a policy, also if the store is refused.
        let notes = open_notes(args, payload, att, state_base)?;
        let seen = notes.seen()?;
        let first = notes.first_base(&repo, att.snapshot.base_oid.as_deref())?;
        let store = SessionStore::open_with_base(&att.admin, state_base)?;
        Ok(Self { repo, folder_is_new, store, notes, seen, first })
    }

    fn count(&self, payload: &HookPayload, tree: Option<&str>, digest: &str, seed: Option<[String; 2]>, observer: bool, deadline: Instant) -> FenceResult<Round> {
        const LIMITS: (u64, u64) = (MAX_IDENTICAL_BLOCKS_PER_SESSION, MAX_TOTAL_BLOCKS_PER_CYCLE);
        let new_turn = payload.new_turn == Some(true);
        let mut counts = update_session(deadline, || {
            self.store.record_block(payload.session_key(), digest, new_turn, LIMITS, deadline, seed.clone())
        })?;
        let (mut over, mut receipt) = (None, None);
        if !observer {
            // The store may have been deleted between two stops. The higher count holds.
            let noted = self.notes.count_block(&self.repo, new_turn, LIMITS.1 + 1).ok();
            counts.total_blocks = counts.total_blocks.max(noted.unwrap_or(0));
            let fresh_cycle = new_turn || counts.total_blocks == 1;
            let Ok(rearms) = update_session(deadline, || self.store.observe_rearm(fresh_cycle, deadline)) else {
                return Ok(count_without_store(noted, payload, observer));
            };
            if rearms > super::state::MAX_REARMS_PER_REPO {
                over = Some(Over::Turns);
            } else if counts.identical_blocks > LIMITS.0 || counts.total_blocks > LIMITS.1 {
                over = Some(Over::Spent);
            } else if payload.new_turn == Some(false) && !self.seen && self.folder_is_new {
                over = Some(Over::Uncountable); // The host went on for a hook, but the whole folder forgets.
            } else if let Some(tree) = tree {
                match self.notes.heard(&self.repo, tree, digest) {
                    Ok(()) => over = Some(Over::Unchanged),
                    Err(note) => receipt = Some(note),
                }
            }
        }
        Ok(Round { counts: Some(counts), over, receipt })
    }
}

fn open_notes(args: &StopArgs, payload: &HookPayload, att: &AttachedRepo, state_base: Option<&Path>) -> FenceResult<Conversation> {
    Conversation::open(state_base, args.host.as_deref().unwrap_or("direct"), payload.conversation(), att.admin.root.path())
}

/// Why this stop is let through although findings remain.
#[derive(Clone, Copy, PartialEq)]
enum Over {
    /// The same findings again, and no file has changed: the agent has no repair.
    Unchanged,
    Spent,
    Turns,
    Uncountable,
}

struct Round {
    counts: Option<BlockCounts>,
    over: Option<Over>,
    /// To note that the agent has heard of this block.
    receipt: Option<Receipt>,
}

/// Without the session store the agent is held at most once in a turn. The notes of the conversation say whether it was,
/// and where they fail too, the host: it knows whether a hook already made the agent go on. One that says nothing about
/// it would hear the same for ever.
fn count_without_store(noted: Option<u64>, payload: &HookPayload, observer: bool) -> Round {
    let is_first = noted.map_or(payload.new_turn == Some(true), |n| n == 1);
    Round { counts: None, over: (!is_first && !observer).then_some(Over::Uncountable), receipt: None }
}

fn supervise_attached(
    args: &StopArgs, runner: &dyn CheckerRunner, payload: &HookPayload, att: &AttachedRepo, state_base: Option<&Path>,
    deadline: Instant, out: &mut StopOutcome,
) -> Result<(), (Cause, String)> {
    let state = |e: FenceError| (Cause::State, e.message);
    let in_time = || if Instant::now() < deadline { Ok(()) } else { Err((Cause::Deadline, "Stop deadline exceeded".to_owned())) };
    let root = att.admin.root.path();
    let host = args.host.as_deref().and_then(super::record::protocol);
    let kept = Kept::open(args, payload, att, state_base);
    in_time()?;
    let now = Instant::now();
    // Leave room for a slow Windows close and the final publication reserve.
    #[cfg(windows)]
    let post_margin = (deadline.saturating_duration_since(now) / 8).min(Duration::from_millis(1_000));
    #[cfg(unix)]
    let post_margin = (deadline.saturating_duration_since(now) / 10).min(Duration::from_millis(500));
    let checker_deadline = deadline.checked_sub(post_margin).unwrap_or(deadline);
    // Local counts are prepared alongside the checker. The child never counts (`GOODFENCE_NO_LOCAL_METRICS=1`).
    let ready = crate::impact::Ready::start(&att.toplevel);
    let mut judged = judge(att, kept.as_ref().ok(), runner, checker_deadline);
    let repo = release::repo_key(root);
    (out.child_pid, out.report_digest) = (judged.child_pid, judged.report_digest.clone());
    in_time()?;
    // A lock that somebody holds must not use up the time that the findings need to go out.
    let (soon, latest) = (Instant::now() + LOCK_WAIT, deadline.checked_sub(post_margin / 4).unwrap_or(deadline));
    ask_about_removed_tests(&mut judged, kept.as_ref().ok(), soon.min(latest));
    crate::impact::observe_until(&judged.report(att), &att.snapshot.head_oid, soon.min(latest));
    // A queue of other stops may take longer, as long as the time for the answer stays.
    let count_deadline = deadline.checked_sub(LOCK_WAIT).map_or(soon, |reserve| reserve.max(soon)).min(latest);
    let earlier = release::pending(state_base, root);
    if judged.findings.is_empty() {
        if let Some((cause, text)) = judged.unjudged {
            return Err((cause, judged.compared.map_or_else(|| text.clone(), |line| format!("{text}. {line}"))));
        }
        // Somebody accepted the findings, or the target moved. Nobody repaired anything then.
        let is_same = judged.tree.as_ref().is_some_and(|tree| kept.as_ref().is_ok_and(|kept| kept.notes.has_blocked(&repo, tree)));
        match &kept {
            Ok(kept) => kept.notes.forget_blocks(&repo),
            Err(_) => if let Ok(notes) = open_notes(args, payload, att, state_base) { notes.forget_blocks(&repo); },
        }
        // This needs no count, so it comes before everything that a store without locks refuses.
        if let Some(earlier) = earlier {
            release::clear(state_base, root).map_err(state)?;
            let now = if is_same { "nothing is open any more, though no file has changed" } else { "now clean" };
            out.stderr_summary = format!("goodfence stop hook: {now}; {}", earlier.line());
        }
        let kept = kept.map_err(state)?;
        let taken = update_session(count_deadline, || kept.store.reset_session(payload.session_key(), count_deadline)).map_err(state)?;
        update_session(count_deadline, || kept.store.reset_rearms(count_deadline)).map_err(state)?;
        if let Some(ready) = ready.as_ref().filter(|_| !is_same && payload.conversation().is_some() && payload.new_turn != Some(true)) {
            ready.observe(deadline, taken.as_ref(), "fixed"); // A new turn discards the prior attribution instead.
        }
        let list = judged.not_judged.as_deref().map(crate::authority::words::languages).unwrap_or_default();
        // Telling twice is better than a refusal over a line of information.
        let news = update_session(count_deadline, || kept.store.note_unjudged(&list, count_deadline)).unwrap_or(true);
        out.notice = judged.not_judged.filter(|_| news);
        for line in judged.compared.as_deref().into_iter().chain(judged.not_compared) {
            out.stderr_summary = [&out.stderr_summary, &format!("goodfence stop hook: {line}")]
                .into_iter().filter(|text| !text.is_empty()).map(String::as_str).collect::<Vec<_>>().join("\n");
            // A branch of the remote that is HEAD has everything already. Elsewhere the log is the only channel.
            let is_news = att.target_is_local || judged.not_compared != Some(line);
            if is_news && host == Some(WireProtocol::StopExit2) {
                out.notice = Some(match out.notice.take() {
                    None => line.to_owned(),
                    Some(told) => format!("{}; {told}", line.trim_end_matches('.')),
                });
            }
        }
        // The amounts change with each edit, so only the place counts. Else an agent that goes on hears of it at every stop.
        let is_new = |f: &&ValidatedFinding, what| kept.notes.is_first(&repo, what, &findings_digest(&[ValidatedFinding { line: 1, actual: String::new(), ..(**f).clone() }]));
        let news: Vec<_> = judged.told.iter().filter(|f| host != Some(WireProtocol::CascadePost) && is_new(f, "once")).collect();
        if !news.is_empty() {
            out.set(Verdict::Findings);
            out.stderr_summary = told_text(&news);
            return Ok(());
        }
        let left: Vec<_> = judged.told.iter().filter(|f| is_new(f, "left")).map(|f| f.file.as_str()).collect();
        if !left.is_empty() {
            let line = format!("unfixed, and it blocks nothing: {}", left.join(", "));
            out.notice = Some(out.notice.take().map_or_else(|| line.clone(), |told| format!("{told}; {line}")));
        }
        return Ok(());
    }
    let digest = findings_digest(&judged.findings);
    let hard = || judged.findings.iter().map(|f| (f.rule.as_str(), f.file.as_str()));
    let seed = ready.as_ref().filter(|_| payload.conversation().is_some()).and_then(|r| r.seed(hard()));
    let observer = host == Some(WireProtocol::CascadePost);
    // The findings are known, so a state folder that fails can cost the count but not the answer.
    let counted = kept.and_then(|kept| {
        if judged.policy_moved {
            out.receipt = Some(kept.notes.policy_receipt(&repo, att.snapshot.base_oid.as_deref().unwrap_or("none")));
        }
        kept.count(payload, judged.tree.as_deref(), &digest, seed, observer, count_deadline)
    });
    let round = counted.unwrap_or_else(|_| {
        let notes = open_notes(args, payload, att, state_base).ok();
        count_without_store(notes.and_then(|notes| notes.count_block(&repo, payload.new_turn == Some(true), 1).ok()), payload, observer)
    });
    let state_works = round.counts.is_some();
    out.block_counts = round.counts;
    out.receipt = out.receipt.take().or(round.receipt);
    if let Some(ready) = &ready { ready.observe(deadline, ready.seed(hard()).as_ref(), "blocked"); }
    let primary = judged.findings.iter().find(|f| crate::authority::non_waivable(&f.rule)).unwrap_or(&judged.findings[0]).rule.as_str();
    if let Some(over) = round.over {
        let recorded = release::note(state_base, root, hard().map(|(rule, _)| rule)).is_ok();
        out.receipt = None;
        if over == Over::Turns {
            return Err((Cause::Turns, "Stop re-arm limit reached".into()));
        }
        let why = match over {
            Over::Unchanged => "no file has changed since the last stop".to_owned(),
            Over::Spent => format!("Stop correction limit reached for {primary}"),
            _ => format!("goodfence cannot remember earlier stops here, so nothing would end this round; still open: {primary}"),
        };
        let lost = if recorded { "" } else { " (goodfence could not keep a record of this)" };
        out.set(Verdict::GivenUp(format!("{why}{lost}{}", left_open(&judged.findings, att))));
        return Ok(());
    }
    let last = round.counts.is_some_and(|c| {
        c.identical_blocks == MAX_IDENTICAL_BLOCKS_PER_SESSION || c.total_blocks == MAX_TOTAL_BLOCKS_PER_CYCLE
    });
    let mut closing = closing_lines(&judged, earlier.as_ref(), last, host);
    if !state_works {
        closing.insert(0, format!("  Also: {}. `goodfence doctor --install` names the reason.", Cause::State.what()));
    }
    out.set(Verdict::Findings);
    let mut command = "goodfence check".to_owned();
    if let Some(base) = &att.compare {
        command.push_str(&format!(" --target {}", &base[..12]));
        if !att.snapshot.law && !att.snapshot.policy_changes.is_empty() { command.push_str(" --base-policy"); }
    }
    out.stderr_summary = correction_text(&judged, round.counts, &command, &closing);
    Ok(())
}
