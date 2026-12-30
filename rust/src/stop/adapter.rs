#![forbid(unsafe_code)]

//! Registry-driven Stop host transports (`stop_exit2`, `agy_continue`, `after_agent_deny`,
//! `cursor_followup`, `agent_stop_block`, `cascade_post`) and Stop hook config rendering.

use super::display::{MAX_HALT_BYTES, safe_display_text, shell_quote_exe};
use super::conversation::{self, Conversation};
use super::dying;
use super::folders;
use super::gate::{self, CheckerRunner, HookPayload, StopArgs, parse_hook_payload, supervise_stop_with_state_base};
use super::record::{
    ALLOW_JSON, BLOCK_PREFIX, CONTINUE_PREFIX, DENY_PREFIX, FOLLOWUP_PREFIX, NOTICE_PREFIX, ON_STDERR, RECORD_SUFFIX, format_bounded_record, stdout_is_read,
};
pub use super::record::format_halt_json;
pub(crate) use super::record::protocol;
use super::outcome::{Cause, Receipt, StopOutcome, Verdict};
use crate::hosts::{self, WireProtocol};
use crate::jsonsplice;
use crate::sys::last_word;
use crate::supervisor::parse_strict_json;
use crate::supervisor::{verified_current_exe, verify_exe_path};
use crate::types::{ErrorKind, FenceError, FenceResult};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const DEFAULT_STOP_TIMEOUT_S: u64 = hosts::DEFAULT_STOP_TIMEOUT_S;
pub const HOST_KILL_TREE_MARGIN_S: u64 = hosts::HOST_KILL_TREE_MARGIN_S;
pub const MIN_HOST_STOP_TIMEOUT_S: u64 = hosts::MIN_HOST_STOP_TIMEOUT_S;

fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(kind, code, msg)
}

pub fn validate_transport_host(host: &str) -> FenceResult<&'static str> {
    if host == "claude" {
        return Ok("claude");
    }
    hosts::get_host(host)
        .filter(|spec| hosts::supports_transport(spec))
        .map(|spec| spec.id)
        .ok_or_else(|| err(ErrorKind::UnsafeConfig, "goodfence-stop-host", format!("unsupported Stop host `{host}`")))
}

pub fn validate_config_host(host: &str) -> FenceResult<&'static str> {
    hosts::get_host(host)
        .filter(|spec| hosts::supports_config(spec))
        .map(|spec| spec.id)
        .ok_or_else(|| err(ErrorKind::UnsafeConfig, "goodfence-stop-host", format!("unsupported Stop host `{host}`")))
}

pub(super) fn wire_protocol_for_host(host: &str) -> FenceResult<WireProtocol> {
    let canonical = validate_transport_host(host)?;
    protocol(canonical)
        .ok_or_else(|| err(ErrorKind::UnsafeConfig, "goodfence-stop-host", format!("unsupported Stop host `{host}`")))
}

fn root_given(args: &StopArgs) -> bool {
    !args.root.as_os_str().is_empty()
}

/// Write and flush the complete ASCII JSON halt record in one unbuffered write (`QA-M5-2`).
/// Any partial write, `BrokenPipe`/EPIPE, closed fd, `/dev/full`, or flush error returns `Err` (caller MUST exit 2).
pub fn write_halt_record<W: Write>(writer: &mut W, cause: &str) -> FenceResult<()> {
    write_record(writer, &format_halt_json(cause)?)
}

/// One unbuffered write of a complete record; a short write, EPIPE or flush error is a refusal.
fn write_record<W: Write>(writer: &mut W, payload: &str) -> FenceResult<()> {
    let bytes = payload.as_bytes();
    let written = loop {
        match writer.write(bytes) {
            Ok(n) => break n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(err(ErrorKind::IoRefusal, "goodfence-halt-write", format!("stdout write failed: {e}"))),
        }
    };
    if written != bytes.len() {
        return Err(err(
            ErrorKind::IoRefusal,
            "goodfence-halt-short-write",
            format!("truncated halt write: {written}/{}", bytes.len()),
        ));
    }
    writer
        .flush()
        .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-halt-flush", format!("stdout flush failed: {e}")))
}

/// Write and flush the halt record directly to process stdout (`QA-M5-2`: rejects closed/`/dev/null` stdout too).
pub fn write_halt_to_stdout(cause: &str) -> FenceResult<()> {
    if send(&format_halt_json(cause)?, 0) { Ok(()) } else { Err(err(ErrorKind::IoRefusal, "goodfence-halt-write", "stdout write failed")) }
}

fn send(record: &str, code: i32) -> bool {
    const PATIENCE: Duration = Duration::from_millis(500);
    let record = record.as_bytes().to_vec();
    stdout_is_read() && in_time(PATIENCE, move || last_word::answer(&record, code, PATIENCE))
}

#[cfg(unix)]
fn in_time(_patience: Duration, write: impl FnOnce() -> bool + Send + 'static) -> bool {
    write()
}

/// Windows cannot ask a pipe for room, so another thread takes the risk of a write that blocks.
#[cfg(not(unix))]
fn in_time(patience: Duration, write: impl FnOnce() -> bool + Send + 'static) -> bool {
    gate::bounded(Instant::now() + patience, write) == Some(true)
}

pub(crate) fn diagnostic(message: &str) {
    const PATIENCE: Duration = Duration::from_millis(100);
    if !message.is_empty() {
        for part in format!("{message}\n").into_bytes().chunks(MAX_HALT_BYTES) {
            let part = part.to_vec();
            if !in_time(PATIENCE, move || last_word::write(2, &part, PATIENCE)) {
                return;
            }
        }
    }
}

/// Claude Code takes exit 2 with a blank stdout and `no such file` or `can't open` on stderr for a missing script,
/// Codex exit 2 with a blank stderr for a broken one. Both then let the agent stop, so this names no finding, path or error.
const UNDELIVERED: &str =
    "goodfence stop hook: Stop refused, but the answer could not be written; run `goodfence check`";
/// The answer of a host that can end the turn: a block, or a halt whose reason the user sees. `None` lets the agent stop.
fn turn_record(outcome: &StopOutcome, ask: &str) -> FenceResult<Option<String>> {
    match &outcome.verdict {
        Verdict::Clean | Verdict::NotApplicable => Ok(None),
        Verdict::Findings => Ok(Some(format_bounded_record(ask, RECORD_SUFFIX, &outcome.stderr_summary))),
        Verdict::GivenUp(text) => format_halt_json(text).map(Some),
        Verdict::Undecided(cause, detail) => format_halt_json(&cause.halt_for(outcome.host, detail)).map(Some),
    }
}

/// An answer, and what is due once stdout holds all of it: the proof that it was given, then the log.
pub(super) struct Reply {
    pub(super) record: String,
    receipt: Option<Receipt>,
    log: String,
    /// The log if the answer cannot be written.
    lost: String,
}

impl Reply {
    fn deliver(self, code: i32, write: impl FnOnce(&str) -> bool) -> i32 {
        let written = write(&self.record);
        if let Some(receipt) = self.receipt {
            // The state folder may hang, and the answer is out already.
            gate::bounded(Instant::now() + Duration::from_millis(200), move || receipt.settle(written));
        }
        diagnostic(if written { &self.log } else { &self.lost });
        if written { code } else { 2 }
    }
}

/// Only a complete host record exits 0.
fn deliver_with(outcome: StopOutcome, host: bool, write: impl FnOnce(&str) -> bool) -> i32 {
    let log = outcome.log();
    let record = match turn_record(&outcome, BLOCK_PREFIX) {
        Ok(None) => {
            if let Some(notice) = outcome.notice_line() {
                // Hosts show a person this field of the answer, but not the stderr of a hook that succeeded.
                if host { write(&format_bounded_record(NOTICE_PREFIX, RECORD_SUFFIX, &notice)); } else { diagnostic(&notice); }
            }
            diagnostic(&log);
            return 0;
        }
        Ok(Some(record)) if host => record,
        Ok(Some(_)) => ON_STDERR.to_owned(),
        Err(_) => {
            diagnostic(UNDELIVERED);
            return 2;
        }
    };
    Reply { record, receipt: outcome.receipt, log, lost: UNDELIVERED.into() }.deliver(if host { 0 } else { 2 }, write)
}

pub(super) fn deliver(outcome: StopOutcome, host: bool) -> i32 {
    deliver_with(outcome, host, |record| send(record, if host { 0 } else { 2 }))
}

/// Antigravity allows the stop with `{}`; it only reads this strict protojson record on stdout.
pub const ANTIGRAVITY_ALLOW: &str = "{}\n";
/// The folders that a message names. An app without an open folder says so with an empty list. A message that says
/// nothing, or gives a path that is not absolute, names no work that could be judged.
#[derive(Debug, PartialEq, Eq)]
pub enum Work {
    Folders(Vec<PathBuf>),
    NoFolderOpen,
    Unnamed,
}

/// A parsed host message: allow at once, or gate the folders with a translated payload.
#[derive(Debug, PartialEq, Eq)]
pub enum AntigravityStop {
    Allow,
    Gate { work: Work, payload: Vec<u8> },
}

fn parse_strict_object(raw: &[u8]) -> FenceResult<serde_json::Map<String, Value>> {
    parse_hook_payload(raw)?; // size, UTF-8, strict JSON object, duplicate keys
    match std::str::from_utf8(raw).map(str::trim) {
        Ok("") => Ok(serde_json::Map::new()),
        _ => match parse_strict_json(raw)? {
            Value::Object(map) => Ok(map),
            _ => Ok(serde_json::Map::new()),
        },
    }
}

/// `keys` in the order of preference. Each holds a path or a list of paths.
fn work(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Work {
    let given: Vec<_> = keys.iter().filter_map(|key| map.get(*key)).collect();
    let listed = given.iter().flat_map(|value| value.as_array().map_or(std::slice::from_ref(*value), Vec::as_slice));
    let mut folders = Vec::new();
    for path in listed.clone().filter_map(Value::as_str).map(Path::new).filter(|path| path.is_absolute()) {
        if !folders.iter().any(|known| known == path) { folders.push(path.to_path_buf()); }
    }
    if !folders.is_empty() {
        Work::Folders(folders)
    } else if !given.is_empty() && listed.count() == 0 {
        Work::NoFolderOpen
    } else {
        Work::Unnamed
    }
}

fn encode_translated_payload(session_id: Option<&str>, stop_hook_active: Option<bool>) -> FenceResult<Vec<u8>> {
    let mut doc = serde_json::Map::new();
    if let Some(id) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
        doc.insert("session_id".into(), id.into());
    }
    if let Some(active) = stop_hook_active {
        doc.insert("stop_hook_active".into(), active.into());
    }
    serde_json::to_vec(&doc).map_err(|e| err(ErrorKind::IoRefusal, "goodfence-payload-json", e.to_string()))
}

/// Antigravity sends camelCase fields and runs the hook from the directory of `hooks.json`, so the workspace
/// comes from `cwd`, then `workspacePaths` (absolute only). A turn that the user or the host ended (`USER_CANCELED`,
/// `ERROR`, or a limit such as `MAX_INVOCATIONS`) is never blocked. Any other `terminationReason` is checked, so that a
/// new or damaged value does not switch the check off. `conversationId` keys the caps, and a boolean `continuationActive` is forwarded as `stop_hook_active` (absent stays absent; `false` starts a turn).
pub fn parse_antigravity_payload(raw: &[u8]) -> FenceResult<AntigravityStop> {
    let map = parse_strict_object(raw)?;
    let turn = match map.get("continuationActive") {
        None => None,
        Some(Value::Bool(active)) => Some(*active),
        Some(_) => return Err(err(ErrorKind::IoRefusal, "goodfence-payload-json", "invalid continuationActive")),
    };
    const ENDED: [&str; 5] = ["USER_CANCELED", "ERROR", "MAX_INVOCATIONS", "MAX_FORCED_INVOCATIONS", "MAX_TOKEN_BUDGET_EXCEEDED"];
    if map.get("terminationReason").and_then(Value::as_str).is_some_and(|reason| ENDED.contains(&reason)) {
        return Ok(AntigravityStop::Allow);
    }
    let session = map.get("conversationId").and_then(Value::as_str);
    let payload = encode_translated_payload(session, turn)?;
    Ok(AntigravityStop::Gate { work: work(&map, &["cwd", "workspacePaths"]), payload })
}

fn parse_after_agent_payload(raw: &[u8]) -> FenceResult<(Work, Vec<u8>)> {
    let map = parse_strict_object(raw)?;
    let turn = map.get("stop_hook_active").and_then(Value::as_bool);
    let work = work(&map, &["cwd"]);
    let session = ["session_id", "transcript_path"]
        .into_iter()
        .find_map(|k| map.get(k).and_then(Value::as_str).filter(|s| !s.trim().is_empty()));
    let payload = encode_translated_payload(session, turn)?;
    Ok((work, payload))
}

/// Cursor `stop` payload: `conversation_id`, `workspace_roots` preferred over `cwd`, `loop_count > 0`. A turn that the
/// user or an error ended (`aborted`, `error`) is not checked. A new value, or none, is.
pub fn parse_cursor_payload(raw: &[u8]) -> FenceResult<AntigravityStop> {
    let map = parse_strict_object(raw)?;
    if map.get("status").and_then(Value::as_str).is_some_and(|status| matches!(status, "aborted" | "error")) {
        return Ok(AntigravityStop::Allow);
    }
    let loop_active = match map.get("loop_count") {
        None => None,
        Some(v) => match v.as_u64() {
            Some(n) => Some(n > 0),
            None => return Err(err(ErrorKind::IoRefusal, "goodfence-payload-json", "invalid loop_count")),
        },
    };
    let session = ["conversation_id", "session_id"]
        .into_iter()
        .find_map(|k| map.get(k).and_then(Value::as_str).filter(|s| !s.trim().is_empty()));
    let payload = encode_translated_payload(session, loop_active)?;
    Ok(AntigravityStop::Gate { work: work(&map, &["workspace_roots", "cwd"]), payload })
}

/// VS Code Copilot `agentStop` payload: `sessionId`/`session_id`, `cwd`, `stop_hook_active`.
pub fn parse_copilot_payload(raw: &[u8]) -> FenceResult<(Work, Vec<u8>)> {
    let map = parse_strict_object(raw)?;
    let turn = map.get("stop_hook_active").and_then(Value::as_bool);
    let work = work(&map, &["cwd"]);
    let session = ["sessionId", "session_id", "transcript_path"]
        .into_iter()
        .find_map(|k| map.get(k).and_then(Value::as_str).filter(|s| !s.trim().is_empty()));
    let payload = encode_translated_payload(session, turn)?;
    Ok((work, payload))
}

fn parse_windsurf_payload(raw: &[u8]) -> FenceResult<(Work, Vec<u8>)> {
    let map = parse_strict_object(raw)?;
    let work = work(&map, &["cwd", "workspace_path"]);
    let session = ["trajectory_id", "conversation_id", "session_id"]
        .into_iter()
        .find_map(|k| map.get(k).and_then(Value::as_str).filter(|s| !s.trim().is_empty()));
    let payload = encode_translated_payload(session, None)?;
    Ok((work, payload))
}

/// The answer of a host that can only make the agent go on, or let it stop with `{}`.
///
/// Findings ask for another round. A check that could not run tells the agent once and then lets go: `claim` gives the
/// right to that, so a fault that stays can never make a loop. A stop that is given up was announced with its last block
/// and is on record. Nobody goes on for our own state folder alone: the work was checked, and nothing was found.
fn nudge(outcome: &mut StopOutcome, ask: &str, claim: impl FnOnce(Cause) -> Option<Receipt>) -> String {
    match &outcome.verdict {
        Verdict::Clean | Verdict::NotApplicable | Verdict::GivenUp(_) | Verdict::Undecided(Cause::State, _) => ALLOW_JSON.to_owned(),
        Verdict::Findings => format_bounded_record(ask, RECORD_SUFFIX, &outcome.stderr_summary),
        Verdict::Undecided(cause, _) => {
            let notice = format_bounded_record(ask, RECORD_SUFFIX, &cause.notice_for(outcome.host));
            outcome.receipt = claim(*cause);
            if outcome.receipt.is_some() { notice } else { ALLOW_JSON.to_owned() }
        }
    }
}

/// Every byte of a JSON host record, then a flush: a short write continues, any error is a refusal.
fn write_complete<W: Write>(writer: &mut W, payload: &str) -> FenceResult<()> {
    writer
        .write_all(payload.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-record-write", format!("stdout write failed: {e}")))
}

fn parse_payload(protocol: WireProtocol, raw: &[u8]) -> FenceResult<AntigravityStop> {
    let (work, payload) = match protocol {
        WireProtocol::AgyContinue => return parse_antigravity_payload(raw),
        WireProtocol::CursorFollowup => return parse_cursor_payload(raw),
        WireProtocol::AfterAgentDeny => parse_after_agent_payload(raw),
        WireProtocol::AgentStopBlock => parse_copilot_payload(raw),
        WireProtocol::CascadePost => parse_windsurf_payload(raw),
        WireProtocol::StopExit2 | WireProtocol::Delegate | WireProtocol::None => {
            Err(err(ErrorKind::UnsafeConfig, "goodfence-stop-host", "non-JSON wire protocol"))
        }
    }?;
    Ok(AntigravityStop::Gate { work, payload })
}

/// One budget for the whole adapter: `read` gets the deadline (capped at `2 s` for stdin by the reader) and
/// `gate` gets the very same instant, so a slow host pipe shortens the check instead of extending the hook.
pub(super) fn json_protocol_reply(
    protocol: WireProtocol,
    args: &StopArgs,
    root_explicit: bool,
    state_base: Option<&Path>,
    read: impl FnOnce(Instant) -> FenceResult<Vec<u8>>,
    gate: impl Fn(&StopArgs, Vec<u8>, Instant) -> StopOutcome,
) -> FenceResult<Reply> {
    let deadline = gate::worker_deadline(args);
    let host = args.host.as_deref().unwrap_or_default();
    let mut gate_args = args.clone();
    if !root_explicit {
        gate_args.root = PathBuf::from(".");
    }
    let mut outcome = StopOutcome::new(Verdict::NotApplicable);
    let mut told = HookPayload::default();
    // The conversation is known before the repository is opened: a repository that cannot be opened is a reason to tell.
    let mut began = None;
    match read(deadline).and_then(|raw| {
        began = folders::began(&raw);
        parse_payload(protocol, &raw)
    }) {
        Err(e) => outcome = StopOutcome::undecided(Cause::Payload, format!("malformed {host} Stop payload: {}", e.message)),
        Ok(AntigravityStop::Allow) => {}
        Ok(AntigravityStop::Gate { work, payload }) => {
            told = parse_hook_payload(&payload)?;
            let unnamed = !root_explicit && work == Work::Unnamed;
            let roots = match work {
                Work::Folders(folders) if !root_explicit => folders,
                _ => vec![gate_args.root.clone()],
            };
            let judged = folders::judge(&gate_args, root_explicit, &roots, began, deadline, |one| {
                dying::prepare(protocol, host, &told, &one.root);
                gate(one, payload.clone(), deadline)
            });
            (outcome, gate_args.root) = (judged.outcome, judged.place);
            if unnamed && outcome.verdict == Verdict::NotApplicable {
                outcome = StopOutcome::undecided(Cause::Payload, format!("the {host} Stop payload names no folder"));
            }
        }
    }
    outcome.host = validate_transport_host(host).ok();
    // A busy machine must not cost the notice, so the notes get what is left of the time, up to a second each.
    let soon = || Instant::now() + deadline.saturating_duration_since(Instant::now()).clamp(Duration::from_millis(200), Duration::from_secs(1));
    let memory = || {
        let (base, host, root) = (state_base.map(Path::to_path_buf), host.to_owned(), gate_args.root.clone());
        let id = told.session_id.clone();
        let open = move || Conversation::open(base.as_deref(), &host, id.as_deref(), &conversation::workspace(&root));
        gate::bounded(soon(), open)
            .unwrap_or_else(|| Err(err(ErrorKind::IoRefusal, "goodfence-state-hang", "the state folder does not answer")))
    };
    let claim = |cause| {
        let (memory, new_turn) = (memory(), told.new_turn);
        let hangs = Err(err(ErrorKind::IoRefusal, "goodfence-state-hang", "the state folder does not answer"));
        gate::bounded(soon(), move || Conversation::claim(&memory, cause, new_turn))
            .unwrap_or_else(|| Conversation::claim(&hangs, cause, new_turn))
    };
    let record = match protocol {
        WireProtocol::AgyContinue => nudge(&mut outcome, CONTINUE_PREFIX, claim),
        WireProtocol::CursorFollowup => nudge(&mut outcome, FOLLOWUP_PREFIX, claim),
        WireProtocol::AgentStopBlock => nudge(&mut outcome, BLOCK_PREFIX, claim),
        WireProtocol::AfterAgentDeny => turn_record(&outcome, DENY_PREFIX)?.unwrap_or_else(|| ALLOW_JSON.to_owned()),
        // An observer after the fact: the log is all it has.
        WireProtocol::CascadePost => ALLOW_JSON.to_owned(),
        WireProtocol::StopExit2 | WireProtocol::Delegate | WireProtocol::None => {
            return Err(err(ErrorKind::UnsafeConfig, "goodfence-stop-host", "non-JSON wire protocol"));
        }
    };
    if outcome.verdict == Verdict::Clean && let Ok(memory) = memory() {
        memory.checked();
    }
    let log = match outcome.notice_line() {
        Some(notice) => format!("{notice}\n{}", outcome.log()).trim_end().to_owned(),
        None => outcome.log(),
    };
    // `{}` asks for nothing, so nothing was refused if it gets lost.
    let lost = if record == ALLOW_JSON { log.clone() } else { format!("{log}\n{UNDELIVERED}") };
    Ok(Reply { record, receipt: outcome.receipt, log, lost })
}

/// Testable Antigravity transport: explicit stdin bytes, checker runner, state base and writer.
pub fn antigravity_transport_with_io_and_state<W: Write>(
    args: &StopArgs,
    root_explicit: bool,
    runner: &dyn CheckerRunner,
    stdin_payload: &[u8],
    state_base_override: Option<&Path>,
    out: &mut W,
) -> i32 {
    let reply = json_protocol_reply(WireProtocol::AgyContinue, args, root_explicit, state_base_override, |_| Ok(stdin_payload.to_vec()), |gate_args, payload, deadline| {
        gate::supervise_stop_by(gate_args, runner, Some(&payload), state_base_override, deadline)
    });
    reply.map_or(2, |reply| reply.deliver(0, |record| write_complete(out, record).is_ok()))
}

/// Testable host transport across all 6 wire protocols. An empty `args.root` means no explicit `--root`.
pub fn stop_transport_with_io_and_state<W: Write>(
    host: &str,
    args: &StopArgs,
    runner: &dyn CheckerRunner,
    stdin_payload: Option<&[u8]>,
    state_base_override: Option<&Path>,
    out: &mut W,
) -> FenceResult<i32> {
    let canonical = validate_transport_host(host)?;
    let protocol = wire_protocol_for_host(canonical)?;
    if protocol == WireProtocol::StopExit2 {
        let outcome = supervise_stop_with_state_base(args, runner, stdin_payload, state_base_override);
        return Ok(deliver_with(outcome, true, |record| write_record(out, record).is_ok()));
    }
    let mut host_args = args.clone();
    host_args.host = Some(canonical.to_owned());
    let raw = stdin_payload.unwrap_or_default().to_vec();
    let reply = json_protocol_reply(protocol, &host_args, root_given(args), state_base_override, |_| Ok(raw), |gate_args, payload, deadline| {
        gate::supervise_stop_by(gate_args, runner, Some(&payload), state_base_override, deadline)
    })?;
    Ok(reply.deliver(0, |record| write_complete(out, record).is_ok()))
}

/// CLI host transport dispatch across all 6 wire protocols.
pub(super) fn run_host_transport(host: &str, args: &StopArgs, root_explicit: bool, no_cache: bool) -> FenceResult<i32> {
    let canonical = validate_transport_host(host)?;
    let protocol = wire_protocol_for_host(canonical)?;
    if protocol == WireProtocol::StopExit2 {
        let deadline = gate::worker_deadline(args);
        let outcome = match gate::read_stdin_bounded(deadline) {
            Ok(raw) => {
                // The folder of the process comes first, whatever the message names beside it.
                let mut folders = vec![args.root.clone()];
                if let Ok(map) = parse_strict_object(&raw) && let Work::Folders(named) = work(&map, &["cwd"]) {
                    folders.extend(named);
                }
                folders::judge(args, root_explicit, &folders, folders::began(&raw), deadline, |one| {
                    gate::run_worker_with(one, no_cache, Some(raw.clone()), deadline)
                }).outcome
            }
            // The gate refuses it too, but only where goodfence is in use.
            Err(_) => folders::judge(args, root_explicit, std::slice::from_ref(&args.root), None, deadline, |one| {
                gate::run_worker_with(one, no_cache, None, deadline)
            }).outcome,
        };
        let mut outcome = outcome;
        outcome.host = Some(canonical);
        return Ok(deliver(outcome, true));
    }
    let mut host_args = args.clone();
    host_args.host = Some(canonical.to_owned());
    let reply = json_protocol_reply(protocol, &host_args, root_explicit, None, gate::read_stdin_bounded, |gate_args, payload, deadline| {
        gate::run_worker_with(gate_args, no_cache, Some(payload), deadline)
    })?;
    Ok(reply.deliver(0, |record| send(record, 0)))
}

/// Library entry point across all 6 wire protocols.
pub fn stop_transport(host: &str, args: &StopArgs) -> FenceResult<i32> {
    run_host_transport(host, args, root_given(args), false)
}

pub(crate) fn windows_exe(exe: &str, shell: &str) -> FenceResult<String> {
    // canonicalize emits a verbatim path. Only remove the prefix for a
    // conventional absolute drive path, never for UNC, devices or streams.
    let path = exe.strip_prefix(r"\\?\").unwrap_or(exe);
    if !matches!(path.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
        || path[3..].split(['\\', '/']).any(|part| part.is_empty() || part.ends_with(['.', ' ']))
        || !path[3..].chars().all(|c| {
            c.is_alphanumeric()
                || unicode_normalization::char::is_combining_mark(c)
                || " \\/.-_()'+@&#~[]".contains(c)
        })
        || safe_display_text(path) != path
    {
        return Err(err(
            ErrorKind::UnsafePathName,
            "goodfence-exe-unsafe",
            "unsafe Windows hook executable path",
        ));
    }
    // The host's launcher determines the grammar. Never infer it from the
    // terminal used to print the config. Expansion characters stay forbidden.
    match shell {
        "cmd" => Ok(format!("\"{path}\"")),
        "powershell" | "pwsh" => Ok(format!("& '{}'", path.replace('\'', "''"))),
        "git-bash" => Ok(shell_quote_exe(&path.replace('\\', "/"))),
        _ => Err(err(
            ErrorKind::UnsafeConfig,
            "goodfence-hook-shell",
            "expected cmd, powershell, pwsh or git-bash",
        )),
    }
}

/// N8: a Homebrew upgrade deletes the old `Cellar/goodfence/<version>` tree, so a Stop hook that names it breaks.
/// Given the canonical `<prefix>/Cellar/goodfence/<version>/bin/<name>`, return `<prefix>/opt/goodfence/bin/<name>`
/// only when that path is a verified executable that resolves to the very same file (same canonical path, device
/// and inode). Anything else (another formula, a missing or newer `opt` link, a copy) keeps the Cellar path.
#[cfg(unix)]
pub(crate) fn stable_homebrew_path(canonical: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Component::Normal;
    let parts: Vec<_> = canonical.components().collect();
    let [prefix @ .., Normal(cellar), Normal(formula), Normal(_version), Normal(bin), Normal(name)] =
        parts.as_slice()
    else {
        return None;
    };
    if *cellar != "Cellar" || *formula != "goodfence" || *bin != "bin" || prefix.is_empty() {
        return None;
    }
    let mut stable: PathBuf = prefix.iter().collect();
    stable.extend(["opt", "goodfence", "bin"]);
    stable.push(name);
    let resolved = verify_exe_path(&stable, false).ok()?;
    let (a, b) = (std::fs::metadata(&stable).ok()?, std::fs::metadata(canonical).ok()?);
    (resolved == canonical && (a.dev(), a.ino()) == (b.dev(), b.ino())).then_some(stable)
}

#[cfg(not(unix))]
pub(crate) fn stable_homebrew_path(_canonical: &Path) -> Option<PathBuf> {
    None
}

/// Resolve verified executable string for hook config rendering (applying Homebrew stable `opt/` preference on Unix).
pub(crate) fn verified_hook_exe_str(exe: &Path) -> FenceResult<String> {
    let canonical = verify_exe_path(exe, false)?;
    let verified = stable_homebrew_path(&canonical).unwrap_or(canonical);
    let exe_str = verified
        .to_str()
        .ok_or_else(|| err(ErrorKind::UnsafePathName, "goodfence-exe-utf8", "non-UTF-8 exe path"))?;
    if safe_display_text(exe_str) != exe_str {
        return Err(err(
            ErrorKind::UnsafePathName,
            "goodfence-exe-unsafe",
            "unsafe characters in executable path",
        ));
    }
    Ok(exe_str.to_owned())
}

/// Render `(command, Option<command_windows>)` for a verified executable and host.
pub(crate) fn render_host_commands_for_exe(
    host: &str,
    exe: &Path,
    shell: Option<&str>,
) -> FenceResult<(String, Option<String>)> {
    let canonical_host = validate_config_host(host)?;
    let spec = hosts::get_host(canonical_host)
        .ok_or_else(|| err(ErrorKind::UnsafeConfig, "goodfence-stop-host", format!("unsupported Stop host `{host}`")))?;
    let exe_str = verified_hook_exe_str(exe)?;
    #[cfg(windows)]
    let (quoted, win_quoted) = {
        let sh = shell.unwrap_or("cmd");
        let q = windows_exe(&exe_str, sh)?;
        let wq = spec.supports_command_windows.then(|| q.clone());
        (q, wq)
    };
    #[cfg(not(windows))]
    let (quoted, win_quoted) = {
        let q = if let Some(sh) = shell {
            if !matches!(sh, "cmd" | "powershell" | "pwsh" | "git-bash") {
                return Err(err(
                    ErrorKind::UnsafeConfig,
                    "goodfence-hook-shell",
                    "expected cmd, powershell, pwsh or git-bash",
                ));
            }
            // On Unix, non-drive paths still use POSIX quoting unless a Windows drive path was passed.
            if exe_str.as_bytes().get(1) == Some(&b':') {
                windows_exe(&exe_str, sh)?
            } else {
                shell_quote_exe(&exe_str)
            }
        } else {
            shell_quote_exe(&exe_str)
        };
        let _ = spec;
        (q, None::<String>)
    };
    let command = format!("{quoted} hook stop --host {canonical_host}");
    let command_windows = win_quoted.map(|wq| format!("{wq} hook stop --host {canonical_host}"));
    Ok((command, command_windows))
}

/// Cross-platform helper for rendering Windows Stop config JSON (emits `commandWindows` for `codex`).
pub fn render_windows_stop_config_for_path(host: &str, exe_str: &str, shell: &str) -> FenceResult<String> {
    let canonical_host = validate_config_host(host)?;
    let spec = hosts::get_host(canonical_host)
        .ok_or_else(|| err(ErrorKind::UnsafeConfig, "goodfence-stop-host", format!("unsupported Stop host `{host}`")))?;
    let quoted = windows_exe(exe_str, shell)?;
    let command = format!("{quoted} hook stop --host {canonical_host}");
    let command_windows = spec.supports_command_windows.then_some(command.as_str());
    render_config_doc(canonical_host, &command, command_windows)
}

fn render_config_doc(host: &str, command: &str, command_windows: Option<&str>) -> FenceResult<String> {
    let spliced = jsonsplice::splice_apply(None, host, command, command_windows)
        .map_err(jsonsplice::SpliceError::into_fence_error)?;
    let text = String::from_utf8(spliced.bytes)
        .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-config-json", e.to_string()))?;
    Ok(text.trim_end_matches('\n').to_owned())
}

/// Emit host Stop hook configuration for a specific verified executable (`QA-M6-3`: timeout >= 30 s).
pub fn stop_config_for_exe(host: &str, exe: &Path) -> FenceResult<String> {
    stop_config_for_exe_with_shell(host, exe, None)
}

pub fn stop_config_for_exe_with_shell(host: &str, exe: &Path, shell: Option<&str>) -> FenceResult<String> {
    let canonical_host = validate_config_host(host)?;
    let (command, command_windows) = render_host_commands_for_exe(canonical_host, exe, shell)?;
    render_config_doc(canonical_host, &command, command_windows.as_deref())
}

/// Emit `hook stop-config --host <id>` using the verified current native binary (`QA-M6-3`).
pub fn stop_config(host: &str) -> FenceResult<String> {
    stop_config_for_exe(host, &verified_current_exe()?)
}
