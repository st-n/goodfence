#![forbid(unsafe_code)]

//! Claude Code, Codex & Antigravity Stop host transport (`QA-M5-2` strict write guard, `QA-M6-3` host timeout coupling).

use super::display::safe_display_text;
use super::gate::{self, CheckerRunner, StopArgs, StopOutcome, parse_hook_payload, supervise_stop_with_state_base};
use crate::supervisor::parse_strict_json;
use crate::supervisor::{DEFAULT_STOP_DEADLINE_MS, verified_current_exe, verify_exe_path};
use crate::types::{ErrorKind, FenceError, FenceResult};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const DEFAULT_STOP_TIMEOUT_S: u64 = DEFAULT_STOP_DEADLINE_MS / 1000;
pub const HOST_KILL_TREE_MARGIN_S: u64 = 10;
pub const MIN_HOST_STOP_TIMEOUT_S: u64 = DEFAULT_STOP_TIMEOUT_S + HOST_KILL_TREE_MARGIN_S;
const MAX_CAUSE_CHARS: usize = 1024;
const MAX_HALT_BYTES: usize = 4096;

fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError { FenceError::new(kind, code, msg) }

pub fn validate_transport_host(host: &str) -> FenceResult<&'static str> {
    match host {
        "claude-code" => Ok("claude-code"),
        "claude" => Ok("claude"),
        "codex" => Ok("codex"),
        "antigravity" => Ok("antigravity"),
        _ => Err(err(ErrorKind::UnsafeConfig, "goodfence-stop-host", format!("unsupported Stop host `{host}`"))),
    }
}

pub fn validate_config_host(host: &str) -> FenceResult<&'static str> {
    match host {
        "claude-code" => Ok("claude-code"),
        "codex" => Ok("codex"),
        "antigravity" => Ok("antigravity"),
        _ => Err(err(ErrorKind::UnsafeConfig, "goodfence-stop-host", format!("unsupported Stop host `{host}`"))),
    }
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

/// Format a strictly complete, pure-ASCII halt record ending in `\n` guaranteed `<= MAX_HALT_BYTES`.
pub fn format_halt_json(cause: &str) -> FenceResult<String> {
    let clean: String = safe_display_text(cause).chars().take(MAX_CAUSE_CHARS).collect();
    let reason = if clean.trim().is_empty() { "Owner required: Stop hook failed".into() } else { format!("Owner required: {clean}") };
    let max_literal_bytes = MAX_HALT_BYTES - HALT_PREFIX.len() - HALT_SUFFIX.len();
    let payload = format!("{HALT_PREFIX}{}{HALT_SUFFIX}", encode_ascii_json_string_bounded(&reason, max_literal_bytes));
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
    if !valid { return Err(err(ErrorKind::IoRefusal, "goodfence-halt-encode", "halt JSON schema mismatch")); }
    Ok(payload)
}

fn root_given(args: &StopArgs) -> bool { !args.root.as_os_str().is_empty() }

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
        return Err(err(ErrorKind::IoRefusal, "goodfence-halt-short-write", format!("truncated halt write: {written}/{}", bytes.len())));
    }
    writer.flush().map_err(|e| err(ErrorKind::IoRefusal, "goodfence-halt-flush", format!("stdout flush failed: {e}")))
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
        return Err(err(ErrorKind::IoRefusal, "goodfence-stdout-devnull", "stdout is /dev/null or closed before exec"));
    }
    Ok(())
}

/// Write and flush the halt record directly to process stdout (`QA-M5-2`: rejects closed/`/dev/null` stdout too).
pub fn write_halt_to_stdout(cause: &str) -> FenceResult<()> {
    #[cfg(unix)]
    reject_null_or_closed_stdout()?;
    let mut stdout = std::io::stdout().lock();
    write_halt_record(&mut stdout, cause)
}

/// Testable host transport. `antigravity` takes its own adapter; an empty `args.root` means no `--root`.
pub fn stop_transport_with_io_and_state<W: Write>(
    host: &str, args: &StopArgs, runner: &dyn CheckerRunner, stdin_payload: Option<&[u8]>, state_base_override: Option<&Path>, out: &mut W,
) -> FenceResult<i32> {
    if validate_transport_host(host)? == "antigravity" {
        let raw = stdin_payload.unwrap_or_default();
        return Ok(antigravity_transport_with_io_and_state(args, root_given(args), runner, raw, state_base_override, out));
    }
    let outcome = supervise_stop_with_state_base(args, runner, stdin_payload, state_base_override);
    Ok(deliver_with(outcome, true, |cause| write_halt_record(out, &cause).is_ok()))
}

pub(crate) fn diagnostic(message: String) {
    if !message.is_empty() {
        gate::bounded(Instant::now() + Duration::from_millis(200), move || {
            let _ = writeln!(std::io::stderr(), "{message}");
        });
    }
}

fn deliver_with(outcome: StopOutcome, host: bool, halt: impl FnOnce(String) -> bool) -> i32 {
    // Ordinary correction blocks keep rc=2. Only a flushed owner halt changes it to 0.
    let code = match outcome.halt_cause {
        Some(cause) if host => if halt(cause) { 0 } else { 2 },
        _ => outcome.exit_code,
    };
    diagnostic(outcome.stderr_summary);
    code
}

pub(super) fn deliver(outcome: StopOutcome, host: bool) -> i32 {
    deliver_with(outcome, host, |cause| {
        gate::bounded(Instant::now() + Duration::from_millis(300), move || {
            write_halt_to_stdout(&cause).is_ok()
        }) == Some(true)
    })
}

/// Library entry point. For `antigravity` an empty `args.root` (Python's `repo=None`) takes the workspace from
/// the payload's `cwd`, then `workspacePaths[0]`; any other root is explicit and wins.
pub fn stop_transport(host: &str, args: &StopArgs) -> FenceResult<i32> {
    if validate_transport_host(host)? == "antigravity" {
        return Ok(antigravity(args, root_given(args), false));
    }
    Ok(deliver(gate::run_worker(args, false), true))
}

/// Antigravity allows the stop with `{}`; it only reads this strict protojson record on stdout.
pub const ANTIGRAVITY_ALLOW: &str = "{}\n";
const CONTINUE_PREFIX: &str = "{\"decision\":\"continue\",\"reason\":";
const CONTINUE_SUFFIX: &str = "}\n";

/// A parsed Antigravity `Stop` payload: allow at once, or gate the workspace with a translated payload.
#[derive(Debug, PartialEq, Eq)]
pub enum AntigravityStop {
    Allow,
    Gate { probe: Option<PathBuf>, payload: Vec<u8> },
}

/// Antigravity sends camelCase fields and runs the hook from the directory of `hooks.json`, so the workspace
/// comes from `cwd`, then `workspacePaths[0]` (absolute only). Any `terminationReason` other than
/// `NO_TOOL_CALL` (`USER_CANCELED`, `ERROR`, `MAX_INVOCATIONS`) is never blocked. `conversationId` keys the caps,
/// and a boolean `continuationActive` is forwarded as `stop_hook_active` (absent stays absent; `false` starts a turn).
pub fn parse_antigravity_payload(raw: &[u8]) -> FenceResult<AntigravityStop> {
    parse_hook_payload(raw)?; // size, UTF-8, strict JSON object, duplicate keys
    let map = match std::str::from_utf8(raw).map(str::trim) {
        Ok("") => serde_json::Map::new(),
        _ => match parse_strict_json(raw)? { Value::Object(map) => map, _ => serde_json::Map::new() },
    };
    let turn = match map.get("continuationActive") {
        None => None,
        Some(Value::Bool(active)) => Some(*active),
        Some(_) => return Err(err(ErrorKind::IoRefusal, "goodfence-payload-json", "invalid continuationActive")),
    };
    if map.get("terminationReason").is_some_and(|r| r.as_str() != Some("NO_TOOL_CALL")) {
        return Ok(AntigravityStop::Allow);
    }
    let first_workspace = map.get("workspacePaths").and_then(Value::as_array).and_then(|paths| paths.first());
    let probe = [map.get("cwd"), first_workspace].into_iter().flatten().filter_map(Value::as_str)
        .map(Path::new).find(|path| path.is_absolute()).map(Path::to_path_buf);
    let mut doc = serde_json::Map::new();
    if let Some(id) = map.get("conversationId").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        doc.insert("session_id".into(), id.into());
    }
    if let Some(active) = turn {
        doc.insert("stop_hook_active".into(), active.into());
    }
    let payload = serde_json::to_vec(&doc).map_err(|e| err(ErrorKind::IoRefusal, "goodfence-payload-json", e.to_string()))?;
    Ok(AntigravityStop::Gate { probe, payload })
}

/// Map a gate outcome to Antigravity's record: only a correction block continues the agent. A terminal halt
/// (cap, infrastructure or authority refusal) allows the stop and is logged to stderr by the caller.
/// The record, newline included, is at most `MAX_HALT_BYTES` (`4096`); a longer reason is cut at a character.
pub fn antigravity_record(outcome: &StopOutcome) -> String {
    if outcome.exit_code != 2 || outcome.halt_cause.is_some() {
        return ANTIGRAVITY_ALLOW.to_owned();
    }
    let budget = MAX_HALT_BYTES - CONTINUE_PREFIX.len() - CONTINUE_SUFFIX.len();
    format!("{CONTINUE_PREFIX}{}{CONTINUE_SUFFIX}", encode_ascii_json_string_bounded(&outcome.stderr_summary, budget))
}

/// Every byte of an Antigravity record, then a flush: a short write continues, any error is a refusal.
fn write_complete<W: Write>(writer: &mut W, payload: &str) -> FenceResult<()> {
    writer.write_all(payload.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-record-write", format!("stdout write failed: {e}")))
}

/// One budget for the whole adapter: `read` gets the deadline (capped at `2 s` for stdin by the reader) and
/// `gate` gets the very same instant, so a slow host pipe shortens the check instead of extending the hook.
pub(super) fn antigravity_with(
    args: &StopArgs, root_explicit: bool, read: impl FnOnce(Instant) -> FenceResult<Vec<u8>>,
    gate: impl FnOnce(&StopArgs, Vec<u8>, Instant) -> StopOutcome,
) -> String {
    let deadline = gate::worker_deadline(args);
    match read(deadline).and_then(|bytes| parse_antigravity_payload(&bytes)) {
        Err(e) => {
            diagnostic(format!("goodfence stop hook: malformed Antigravity Stop payload: {}", safe_display_text(&e.message)));
            ANTIGRAVITY_ALLOW.to_owned()
        }
        Ok(AntigravityStop::Allow) => ANTIGRAVITY_ALLOW.to_owned(),
        Ok(AntigravityStop::Gate { probe, payload }) => {
            let mut gate_args = args.clone();
            if !root_explicit {
                gate_args.root = probe.unwrap_or_else(|| PathBuf::from("."));
            }
            let outcome = gate(&gate_args, payload, deadline);
            diagnostic(outcome.stderr_summary.clone());
            antigravity_record(&outcome)
        }
    }
}

/// Testable Antigravity transport: explicit stdin bytes, checker runner, state base and writer.
pub fn antigravity_transport_with_io_and_state<W: Write>(
    args: &StopArgs, root_explicit: bool, runner: &dyn CheckerRunner, stdin_payload: &[u8], state_base_override: Option<&Path>, out: &mut W,
) -> i32 {
    let record = antigravity_with(args, root_explicit, |_| Ok(stdin_payload.to_vec()), |gate_args, payload, deadline| {
        gate::supervise_stop_by(gate_args, runner, Some(&payload), state_base_override, deadline)
    });
    if write_complete(out, &record).is_ok() { 0 } else { 2 }
}

/// Antigravity Stop: rc 0 with a strict protojson record, because Antigravity fails open on a non-zero exit.
pub(super) fn antigravity(args: &StopArgs, root_explicit: bool, no_cache: bool) -> i32 {
    let record = antigravity_with(args, root_explicit, gate::read_stdin_bounded, |gate_args, payload, deadline| {
        gate::run_worker_with(gate_args, no_cache, Some(payload), deadline)
    });
    #[cfg(unix)]
    if reject_null_or_closed_stdout().is_err() {
        return 2;
    }
    let written = gate::bounded(Instant::now() + Duration::from_millis(300), move || {
        write_complete(&mut std::io::stdout().lock(), &record).is_ok()
    });
    if written == Some(true) { 0 } else { 2 }
}

#[cfg(any(windows, test))]
pub(super) fn windows_exe(exe: &str, shell: &str) -> FenceResult<String> {
    // canonicalize emits a verbatim path. Only remove the prefix for a
    // conventional absolute drive path, never for UNC, devices or streams.
    let path = exe.strip_prefix(r"\\?\").unwrap_or(exe);
    if !matches!(path.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
        || path[3..].split(['\\', '/']).any(|part| part.is_empty() || part.ends_with(['.', ' ']))
        || !path[3..].chars().all(|c| {
            c.is_alphanumeric() || unicode_normalization::char::is_combining_mark(c)
                || " \\/.-_()'+@&#~[]".contains(c)
        })
        || safe_display_text(path) != path
    {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-exe-unsafe", "unsafe Windows hook executable path"));
    }
    // The host's launcher determines the grammar. Never infer it from the
    // terminal used to print the config. Expansion characters stay forbidden.
    match shell {
        "cmd" => Ok(format!("\"{path}\"")),
        "powershell" | "pwsh" => Ok(format!("& '{}'", path.replace('\'', "''"))),
        "git-bash" => Ok(shell_quote_exe(&path.replace('\\', "/"))),
        _ => Err(err(ErrorKind::UnsafeConfig, "goodfence-hook-shell", "expected cmd, powershell, pwsh or git-bash")),
    }
}

fn shell_quote_exe(exe: &str) -> String {
    if !exe.is_empty() && exe.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'@' | b':' | b'+' | b'=')) {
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
fn stable_homebrew_path(canonical: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Component::Normal;
    let parts: Vec<_> = canonical.components().collect();
    let [prefix @ .., Normal(cellar), Normal(formula), Normal(_version), Normal(bin), Normal(name)] = parts.as_slice() else { return None };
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
fn stable_homebrew_path(_canonical: &Path) -> Option<PathBuf> { None }

/// Emit host Stop hook configuration for a specific verified executable (`QA-M6-3`: timeout >= 30 s).
pub fn stop_config_for_exe(host: &str, exe: &Path) -> FenceResult<String> {
    #[cfg(windows)]
    return render_config(host, exe, |path| windows_exe(path, "cmd"));
    #[cfg(not(windows))]
    return render_config(host, exe, |path| Ok(shell_quote_exe(path)));
}

#[cfg(windows)]
pub(crate) fn windows_stop_config(host: &str, shell: &str) -> FenceResult<String> {
    render_config(host, &verified_current_exe()?, |path| windows_exe(path, shell))
}

fn render_config(host: &str, exe: &Path, quote: impl FnOnce(&str) -> FenceResult<String>) -> FenceResult<String> {
    let canonical_host = validate_config_host(host)?;
    let canonical = verify_exe_path(exe, false)?;
    let verified = stable_homebrew_path(&canonical).unwrap_or(canonical);
    let exe_str = verified.to_str().ok_or_else(|| err(ErrorKind::UnsafePathName, "goodfence-exe-utf8", "non-UTF-8 exe path"))?;
    if safe_display_text(exe_str) != exe_str {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-exe-unsafe", "unsafe characters in executable path"));
    }
    let quoted = quote(exe_str)?;
    let command = format!("{quoted} hook stop --host {canonical_host}");
    let hook = json!({ "type": "command", "command": command, "timeout": MIN_HOST_STOP_TIMEOUT_S });
    // Antigravity (`~/.gemini/config/hooks.json`) takes a named hook with a flat `Stop` handler list.
    let doc = if canonical_host == "antigravity" {
        json!({ "goodfence-stop": { "Stop": [hook] } })
    } else {
        json!({ "hooks": { "Stop": [{ "hooks": [hook] }] } })
    };
    serde_json::to_string(&doc).map_err(|e| err(ErrorKind::IoRefusal, "goodfence-config-json", e.to_string()))
}

/// Emit `hook stop-config --host claude-code|codex|antigravity` using the verified current native binary (`QA-M6-3`).
pub fn stop_config(host: &str) -> FenceResult<String> { stop_config_for_exe(host, &verified_current_exe()?) }
