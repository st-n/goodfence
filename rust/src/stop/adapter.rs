#![forbid(unsafe_code)]

//! Registry-driven Stop host transports (`stop_exit2`, `agy_continue`, `after_agent_deny`,
//! `cursor_followup`, `agent_stop_block`, `cascade_post`) and Stop hook config rendering.

use super::display::safe_display_text;
use super::gate::{self, CheckerRunner, StopArgs, StopOutcome, parse_hook_payload, supervise_stop_with_state_base};
use crate::hosts::{self, WireProtocol};
use crate::jsonsplice;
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
const MAX_CAUSE_CHARS: usize = 1024;
const MAX_HALT_BYTES: usize = 4096;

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

fn wire_protocol_for_host(host: &str) -> FenceResult<WireProtocol> {
    let canonical = validate_transport_host(host)?;
    if canonical == "claude" {
        return Ok(WireProtocol::StopExit2);
    }
    hosts::get_host(canonical)
        .map(|spec| spec.wire_protocol)
        .ok_or_else(|| err(ErrorKind::UnsafeConfig, "goodfence-stop-host", format!("unsupported Stop host `{host}`")))
}

const HALT_PREFIX: &str = "{\"continue\":false,\"stopReason\":";
const HALT_SUFFIX: &str = "}\n";

/// Encode `s` as a strictly-ASCII JSON string literal truncated cleanly at a valid character/surrogate boundary
/// so the returned literal (including surrounding quotes) never exceeds `max_bytes`.
fn encode_ascii_json_string_bounded(s: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_bytes) + 2);
    out.push('"');
    let mut unit_buf = String::with_capacity(12);
    for ch in s.chars() {
        unit_buf.clear();
        match ch {
            '"' => unit_buf.push_str("\\\""),
            '\\' => unit_buf.push_str("\\\\"),
            '\u{08}' => unit_buf.push_str("\\b"),
            '\u{0C}' => unit_buf.push_str("\\f"),
            '\n' => unit_buf.push_str("\\n"),
            '\r' => unit_buf.push_str("\\r"),
            '\t' => unit_buf.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7F}' => {
                use std::fmt::Write;
                let _ = write!(&mut unit_buf, "\\u{:04x}", c as u32);
            }
            c if c.is_ascii() => unit_buf.push(c),
            c => {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    use std::fmt::Write;
                    let _ = write!(&mut unit_buf, "\\u{u:04x}");
                }
            }
        }
        if out.len() + unit_buf.len() + 1 > max_bytes {
            break;
        }
        out.push_str(&unit_buf);
    }
    out.push('"');
    out
}

/// Whether `text` leaves room in every host's record for the envelope and the line that counts the other findings.
pub(super) fn fits_a_record(text: &str) -> bool {
    encode_ascii_json_string_bounded(text, usize::MAX).len() < MAX_HALT_BYTES - 100
}

fn format_bounded_record(prefix: &str, suffix: &str, text: &str) -> String {
    let budget = MAX_HALT_BYTES - prefix.len() - suffix.len();
    format!("{prefix}{}{suffix}", encode_ascii_json_string_bounded(text, budget))
}

/// Format a strictly complete, pure-ASCII halt record ending in `\n` guaranteed `<= MAX_HALT_BYTES`.
pub fn format_halt_json(cause: &str) -> FenceResult<String> {
    let clean: String = safe_display_text(cause).chars().take(MAX_CAUSE_CHARS).collect();
    let reason = if clean.trim().is_empty() {
        "Owner required: Stop hook failed".into()
    } else {
        format!("Owner required: {clean}")
    };
    let payload = format_bounded_record(HALT_PREFIX, HALT_SUFFIX, &reason);
    if !payload.is_ascii() || payload.len() > MAX_HALT_BYTES {
        return Err(err(ErrorKind::IoRefusal, "goodfence-halt-encode", "halt JSON exceeded ASCII/size bounds"));
    }
    let parsed: Value = serde_json::from_str(&payload)
        .map_err(|_| err(ErrorKind::IoRefusal, "goodfence-halt-encode", "halt JSON self-check failed"))?;
    let valid = parsed.as_object().is_some_and(|m| {
        m.len() == 2
            && m.get("continue") == Some(&Value::Bool(false))
            && m.get("stopReason").and_then(Value::as_str).is_some_and(|s| s.starts_with("Owner required: "))
    });
    if !valid {
        return Err(err(ErrorKind::IoRefusal, "goodfence-halt-encode", "halt JSON schema mismatch"));
    }
    Ok(payload)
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

#[cfg(unix)]
fn reject_null_or_closed_stdout() -> FenceResult<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let stdout_meta = std::fs::metadata("/dev/fd/1")
        .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-stdout-closed", format!("stdout unavailable: {e}")))?;
    if let Ok(null_meta) = std::fs::metadata("/dev/null")
        && stdout_meta.file_type().is_char_device()
        && stdout_meta.rdev() == null_meta.rdev()
    {
        return Err(err(
            ErrorKind::IoRefusal,
            "goodfence-stdout-devnull",
            "stdout is /dev/null or closed before exec",
        ));
    }
    Ok(())
}

/// Write and flush the halt record directly to process stdout (`QA-M5-2`: rejects closed/`/dev/null` stdout too).
pub fn write_halt_to_stdout(cause: &str) -> FenceResult<()> {
    write_to_stdout(&format_halt_json(cause)?)
}

fn write_to_stdout(record: &str) -> FenceResult<()> {
    #[cfg(unix)]
    reject_null_or_closed_stdout()?;
    write_record(&mut std::io::stdout().lock(), record)
}

/// Write a complete JSON record to process stdout with bounded deadline (rejects closed/`/dev/null` stdout on Unix).
fn write_json_to_stdout(record: String) -> i32 {
    #[cfg(unix)]
    if reject_null_or_closed_stdout().is_err() {
        return 2;
    }
    let written = gate::bounded(Instant::now() + Duration::from_millis(300), move || {
        write_complete(&mut std::io::stdout().lock(), &record).is_ok()
    });
    if written == Some(true) { 0 } else { 2 }
}

pub(crate) fn diagnostic(message: String) {
    if !message.is_empty() {
        gate::bounded(Instant::now() + Duration::from_millis(200), move || {
            let _ = writeln!(std::io::stderr(), "{message}");
        });
    }
}

/// Claude Code takes exit 2 with a blank stdout and `no such file` or `can't open` on stderr for a missing script,
/// Codex exit 2 with a blank stderr for a broken one. Both then let the agent stop, so this names no finding, path or error.
const UNDELIVERED: &str =
    "goodfence stop hook: Stop refused, but the answer could not be written; run `goodfence check`";
/// Without a host there is no record. This line keeps stdout from being blank.
const ON_STDERR: &str = "goodfence: Stop refused, the reason is on stderr\n";

/// A refusal goes to stdout first, and stderr gets the reason only once stdout holds the whole answer.
/// Only a complete host record exits 0.
fn deliver_with(outcome: StopOutcome, host: bool, write: impl FnOnce(String) -> bool) -> i32 {
    if outcome.exit_code == 0 {
        diagnostic(outcome.stderr_summary);
        return 0;
    }
    let answer = match &outcome.halt_cause {
        _ if !host => Ok(ON_STDERR.to_owned()),
        Some(cause) => format_halt_json(cause),
        None => Ok(format_bounded_record(BLOCK_PREFIX, RECORD_SUFFIX, &outcome.stderr_summary)),
    };
    let written = answer.is_ok_and(write);
    diagnostic(if written { outcome.stderr_summary } else { UNDELIVERED.to_owned() });
    if host && written { 0 } else { 2 }
}

pub(super) fn deliver(outcome: StopOutcome, host: bool) -> i32 {
    deliver_with(outcome, host, |answer| {
        gate::bounded(Instant::now() + Duration::from_millis(300), move || write_to_stdout(&answer).is_ok()) == Some(true)
    })
}

/// Antigravity allows the stop with `{}`; it only reads this strict protojson record on stdout.
pub const ANTIGRAVITY_ALLOW: &str = "{}\n";
const ALLOW_JSON: &str = "{}\n";
const CONTINUE_PREFIX: &str = "{\"decision\":\"continue\",\"reason\":";
const DENY_PREFIX: &str = "{\"decision\":\"deny\",\"reason\":";
const BLOCK_PREFIX: &str = "{\"decision\":\"block\",\"reason\":";
const FOLLOWUP_PREFIX: &str = "{\"followup_message\":";
const RECORD_SUFFIX: &str = "}\n";

/// A parsed Antigravity `Stop` payload: allow at once, or gate the workspace with a translated payload.
#[derive(Debug, PartialEq, Eq)]
pub enum AntigravityStop {
    Allow,
    Gate { probe: Option<PathBuf>, payload: Vec<u8> },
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

fn first_abs_path<'a>(candidates: impl IntoIterator<Item = Option<&'a Value>>) -> Option<PathBuf> {
    candidates
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(Path::new)
        .find(|path| path.is_absolute())
        .map(Path::to_path_buf)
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
/// comes from `cwd`, then `workspacePaths[0]` (absolute only). Any `terminationReason` other than
/// `NO_TOOL_CALL` (`USER_CANCELED`, `ERROR`, `MAX_INVOCATIONS`) is never blocked. `conversationId` keys the caps,
/// and a boolean `continuationActive` is forwarded as `stop_hook_active` (absent stays absent; `false` starts a turn).
pub fn parse_antigravity_payload(raw: &[u8]) -> FenceResult<AntigravityStop> {
    let map = parse_strict_object(raw)?;
    let turn = match map.get("continuationActive") {
        None => None,
        Some(Value::Bool(active)) => Some(*active),
        Some(_) => return Err(err(ErrorKind::IoRefusal, "goodfence-payload-json", "invalid continuationActive")),
    };
    if map.get("terminationReason").is_some_and(|r| r.as_str() != Some("NO_TOOL_CALL")) {
        return Ok(AntigravityStop::Allow);
    }
    let first_ws = map.get("workspacePaths").and_then(Value::as_array).and_then(|paths| paths.first());
    let probe = first_abs_path([map.get("cwd"), first_ws]);
    let session = map.get("conversationId").and_then(Value::as_str);
    let payload = encode_translated_payload(session, turn)?;
    Ok(AntigravityStop::Gate { probe, payload })
}

fn parse_after_agent_payload(raw: &[u8]) -> FenceResult<(Option<PathBuf>, Vec<u8>)> {
    let map = parse_strict_object(raw)?;
    let turn = map.get("stop_hook_active").and_then(Value::as_bool);
    let probe = first_abs_path([map.get("cwd")]);
    let session = ["session_id", "transcript_path"]
        .into_iter()
        .find_map(|k| map.get(k).and_then(Value::as_str).filter(|s| !s.trim().is_empty()));
    let payload = encode_translated_payload(session, turn)?;
    Ok((probe, payload))
}

/// Cursor `stop` payload: `conversation_id`, `workspace_roots[0]` preferred over `cwd`, `status == "completed"`, `loop_count > 0`.
pub fn parse_cursor_payload(raw: &[u8]) -> FenceResult<AntigravityStop> {
    let map = parse_strict_object(raw)?;
    if map.get("status").and_then(Value::as_str) != Some("completed") {
        return Ok(AntigravityStop::Allow);
    }
    let loop_active = match map.get("loop_count") {
        None => None,
        Some(v) => match v.as_u64() {
            Some(n) => Some(n > 0),
            None => return Err(err(ErrorKind::IoRefusal, "goodfence-payload-json", "invalid loop_count")),
        },
    };
    let first_ws = map.get("workspace_roots").and_then(Value::as_array).and_then(|roots| roots.first());
    let probe = first_abs_path([first_ws, map.get("cwd")]);
    let session = ["conversation_id", "session_id"]
        .into_iter()
        .find_map(|k| map.get(k).and_then(Value::as_str).filter(|s| !s.trim().is_empty()));
    let payload = encode_translated_payload(session, loop_active)?;
    Ok(AntigravityStop::Gate { probe, payload })
}

/// VS Code Copilot `agentStop` payload: `sessionId`/`session_id`, `cwd`, `stop_hook_active`.
pub fn parse_copilot_payload(raw: &[u8]) -> FenceResult<(Option<PathBuf>, Vec<u8>)> {
    let map = parse_strict_object(raw)?;
    let turn = map.get("stop_hook_active").and_then(Value::as_bool);
    let probe = first_abs_path([map.get("cwd")]);
    let session = ["sessionId", "session_id", "transcript_path"]
        .into_iter()
        .find_map(|k| map.get(k).and_then(Value::as_str).filter(|s| !s.trim().is_empty()));
    let payload = encode_translated_payload(session, turn)?;
    Ok((probe, payload))
}

fn parse_windsurf_payload(raw: &[u8]) -> FenceResult<(Option<PathBuf>, Vec<u8>)> {
    let map = parse_strict_object(raw)?;
    let probe = first_abs_path([map.get("cwd"), map.get("workspace_path")]);
    let session = ["trajectory_id", "conversation_id", "session_id"]
        .into_iter()
        .find_map(|k| map.get(k).and_then(Value::as_str).filter(|s| !s.trim().is_empty()));
    let payload = encode_translated_payload(session, None)?;
    Ok((probe, payload))
}

/// Map a gate outcome to Antigravity's record: only a correction block continues the agent. A terminal halt
/// (cap, infrastructure or authority refusal) allows the stop and is logged to stderr by the caller.
/// The record, newline included, is at most `MAX_HALT_BYTES` (`4096`); a longer reason is cut at a character.
pub fn antigravity_record(outcome: &StopOutcome) -> String {
    if outcome.exit_code != 2 || outcome.halt_cause.is_some() {
        return ANTIGRAVITY_ALLOW.to_owned();
    }
    format_bounded_record(CONTINUE_PREFIX, RECORD_SUFFIX, &outcome.stderr_summary)
}

fn after_agent_deny_record(outcome: &StopOutcome) -> FenceResult<String> {
    if let Some(cause) = &outcome.halt_cause {
        return format_halt_json(cause);
    }
    if outcome.exit_code == 2 {
        return Ok(format_bounded_record(DENY_PREFIX, RECORD_SUFFIX, &outcome.stderr_summary));
    }
    Ok(ALLOW_JSON.to_owned())
}

fn cursor_record(outcome: &StopOutcome) -> String {
    if outcome.exit_code != 2 || outcome.halt_cause.is_some() {
        return ALLOW_JSON.to_owned();
    }
    format_bounded_record(FOLLOWUP_PREFIX, RECORD_SUFFIX, &outcome.stderr_summary)
}

fn copilot_record(outcome: &StopOutcome) -> String {
    if outcome.exit_code != 2 || outcome.halt_cause.is_some() {
        return ALLOW_JSON.to_owned();
    }
    format_bounded_record(BLOCK_PREFIX, RECORD_SUFFIX, &outcome.stderr_summary)
}

/// Every byte of a JSON host record, then a flush: a short write continues, any error is a refusal.
fn write_complete<W: Write>(writer: &mut W, payload: &str) -> FenceResult<()> {
    writer
        .write_all(payload.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-record-write", format!("stdout write failed: {e}")))
}

fn gate_with_probe(
    args: &StopArgs,
    root_explicit: bool,
    probe: Option<PathBuf>,
    payload: Vec<u8>,
    deadline: Instant,
    gate: impl FnOnce(&StopArgs, Vec<u8>, Instant) -> StopOutcome,
) -> StopOutcome {
    let mut gate_args = args.clone();
    if !root_explicit {
        gate_args.root = probe.unwrap_or_else(|| PathBuf::from("."));
    }
    let outcome = gate(&gate_args, payload, deadline);
    diagnostic(outcome.stderr_summary.clone());
    outcome
}

/// One budget for the whole adapter: `read` gets the deadline (capped at `2 s` for stdin by the reader) and
/// `gate` gets the very same instant, so a slow host pipe shortens the check instead of extending the hook.
pub(super) fn antigravity_with(
    args: &StopArgs,
    root_explicit: bool,
    read: impl FnOnce(Instant) -> FenceResult<Vec<u8>>,
    gate: impl FnOnce(&StopArgs, Vec<u8>, Instant) -> StopOutcome,
) -> String {
    let deadline = gate::worker_deadline(args);
    match read(deadline).and_then(|bytes| parse_antigravity_payload(&bytes)) {
        Err(e) => {
            diagnostic(format!(
                "goodfence stop hook: malformed Antigravity Stop payload: {}",
                safe_display_text(&e.message)
            ));
            ANTIGRAVITY_ALLOW.to_owned()
        }
        Ok(AntigravityStop::Allow) => ANTIGRAVITY_ALLOW.to_owned(),
        Ok(AntigravityStop::Gate { probe, payload }) => {
            let outcome = gate_with_probe(args, root_explicit, probe, payload, deadline, gate);
            antigravity_record(&outcome)
        }
    }
}

fn json_protocol_record(
    protocol: WireProtocol,
    args: &StopArgs,
    root_explicit: bool,
    read: impl FnOnce(Instant) -> FenceResult<Vec<u8>>,
    gate: impl FnOnce(&StopArgs, Vec<u8>, Instant) -> StopOutcome,
) -> FenceResult<String> {
    let deadline = gate::worker_deadline(args);
    match protocol {
        WireProtocol::AgyContinue => Ok(antigravity_with(args, root_explicit, read, gate)),
        WireProtocol::AfterAgentDeny => match read(deadline).and_then(|b| parse_after_agent_payload(&b)) {
            Err(e) => {
                diagnostic(format!(
                    "goodfence stop hook: malformed Gemini AfterAgent payload: {}",
                    safe_display_text(&e.message)
                ));
                format_halt_json(&e.message)
            }
            Ok((probe, payload)) => {
                let outcome = gate_with_probe(args, root_explicit, probe, payload, deadline, gate);
                after_agent_deny_record(&outcome)
            }
        },
        WireProtocol::CursorFollowup => match read(deadline).and_then(|b| parse_cursor_payload(&b)) {
            Err(e) => {
                diagnostic(format!(
                    "goodfence stop hook: malformed Cursor Stop payload: {}",
                    safe_display_text(&e.message)
                ));
                Ok(ALLOW_JSON.to_owned())
            }
            Ok(AntigravityStop::Allow) => Ok(ALLOW_JSON.to_owned()),
            Ok(AntigravityStop::Gate { probe, payload }) => {
                let outcome = gate_with_probe(args, root_explicit, probe, payload, deadline, gate);
                Ok(cursor_record(&outcome))
            }
        },
        WireProtocol::AgentStopBlock => match read(deadline).and_then(|b| parse_copilot_payload(&b)) {
            Err(e) => {
                diagnostic(format!(
                    "goodfence stop hook: malformed Copilot agentStop payload: {}",
                    safe_display_text(&e.message)
                ));
                Ok(ALLOW_JSON.to_owned())
            }
            Ok((probe, payload)) => {
                let outcome = gate_with_probe(args, root_explicit, probe, payload, deadline, gate);
                Ok(copilot_record(&outcome))
            }
        },
        WireProtocol::CascadePost => {
            match read(deadline).and_then(|b| parse_windsurf_payload(&b)) {
                Err(e) => {
                    diagnostic(format!(
                        "goodfence stop hook: malformed Windsurf post_cascade_response payload: {}",
                        safe_display_text(&e.message)
                    ));
                }
                Ok((probe, payload)) => {
                    let _ = gate_with_probe(args, root_explicit, probe, payload, deadline, gate);
                }
            }
            Ok(ALLOW_JSON.to_owned())
        }
        WireProtocol::StopExit2 | WireProtocol::Delegate | WireProtocol::None => {
            Err(err(ErrorKind::UnsafeConfig, "goodfence-stop-host", "non-JSON wire protocol"))
        }
    }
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
    let record = antigravity_with(args, root_explicit, |_| Ok(stdin_payload.to_vec()), |gate_args, payload, deadline| {
        gate::supervise_stop_by(gate_args, runner, Some(&payload), state_base_override, deadline)
    });
    if write_complete(out, &record).is_ok() { 0 } else { 2 }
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
        return Ok(deliver_with(outcome, true, |answer| write_record(out, &answer).is_ok()));
    }
    let mut host_args = args.clone();
    host_args.host = Some(canonical.to_owned());
    let raw = stdin_payload.unwrap_or_default().to_vec();
    let record = json_protocol_record(protocol, &host_args, root_given(args), |_| Ok(raw), |gate_args, payload, deadline| {
        gate::supervise_stop_by(gate_args, runner, Some(&payload), state_base_override, deadline)
    })?;
    Ok(if write_complete(out, &record).is_ok() { 0 } else { 2 })
}

/// CLI host transport dispatch across all 6 wire protocols.
pub(super) fn run_host_transport(host: &str, args: &StopArgs, root_explicit: bool, no_cache: bool) -> FenceResult<i32> {
    let canonical = validate_transport_host(host)?;
    let protocol = wire_protocol_for_host(canonical)?;
    if protocol == WireProtocol::StopExit2 {
        return Ok(deliver(gate::run_worker(args, no_cache), true));
    }
    let mut host_args = args.clone();
    host_args.host = Some(canonical.to_owned());
    let record = json_protocol_record(protocol, &host_args, root_explicit, gate::read_stdin_bounded, |gate_args, payload, deadline| {
        gate::run_worker_with(gate_args, no_cache, Some(payload), deadline)
    })?;
    let refuses = record != ALLOW_JSON;
    let code = write_json_to_stdout(record);
    if code != 0 && refuses {
        diagnostic(UNDELIVERED.to_owned());
    }
    Ok(code)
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

pub(crate) fn shell_quote_exe(exe: &str) -> String {
    if !exe.is_empty()
        && exe
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'@' | b':' | b'+' | b'='))
    {
        exe.to_owned()
    } else {
        format!("'{}'", exe.replace('\'', "'\"'\"'"))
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
