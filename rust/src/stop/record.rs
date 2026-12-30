#![forbid(unsafe_code)]
//! The records that the agent apps read on stdout.

use super::display::{MAX_HALT_BYTES, encode_ascii_json_string_bounded, safe_display_text};
use crate::hosts::{WireProtocol, get_host};
use crate::types::{ErrorKind, FenceError, FenceResult};
use serde_json::Value;

const MAX_CAUSE_CHARS: usize = 1024;
/// Without a host there is no record. This line keeps stdout from being blank.
pub(super) const ON_STDERR: &str = "goodfence: Stop refused, the reason is on stderr\n";
pub(super) const ALLOW_JSON: &str = "{}\n";
pub(super) const CONTINUE_PREFIX: &str = "{\"decision\":\"continue\",\"reason\":";
pub(super) const DENY_PREFIX: &str = "{\"decision\":\"deny\",\"reason\":";
pub(super) const BLOCK_PREFIX: &str = "{\"decision\":\"block\",\"reason\":";
pub(super) const FOLLOWUP_PREFIX: &str = "{\"followup_message\":";
pub(super) const NOTICE_PREFIX: &str = "{\"systemMessage\":";
pub(super) const RECORD_SUFFIX: &str = "}\n";
const HALT_PREFIX: &str = "{\"continue\":false,\"stopReason\":";
const HALT_SUFFIX: &str = "}\n";

/// How the app reads the answer. `claude` is an older name that only the hook command takes.
pub(crate) fn protocol(id: &str) -> Option<WireProtocol> {
    get_host(if id == "claude" { "claude-code" } else { id }).map(|spec| spec.wire_protocol)
}

pub(super) fn format_bounded_record(prefix: &str, suffix: &str, text: &str) -> String {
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
        return Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-halt-encode", "halt JSON exceeded ASCII/size bounds"));
    }
    let parsed: Value = serde_json::from_str(&payload)
        .map_err(|_| FenceError::new(ErrorKind::IoRefusal, "goodfence-halt-encode", "halt JSON self-check failed"))?;
    let valid = parsed.as_object().is_some_and(|m| {
        m.len() == 2
            && m.get("continue") == Some(&Value::Bool(false))
            && m.get("stopReason").and_then(Value::as_str).is_some_and(|s| s.starts_with("Owner required: "))
    });
    if !valid {
        return Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-halt-encode", "halt JSON schema mismatch"));
    }
    Ok(payload)
}

#[cfg(unix)]
fn reject_null_or_closed_stdout() -> FenceResult<()> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    // Not by its path: while many programs run, macOS calls `/dev/fd/1` closed although it is open.
    let stdout = std::io::stdout().as_fd().try_clone_to_owned();
    let stdout_meta = stdout.and_then(|fd| std::fs::File::from(fd).metadata())
        .map_err(|e| FenceError::new(ErrorKind::IoRefusal, "goodfence-stdout-closed", format!("stdout unavailable: {e}")))?;
    if let Ok(null_meta) = std::fs::metadata("/dev/null")
        && stdout_meta.file_type().is_char_device()
        && stdout_meta.rdev() == null_meta.rdev()
    {
        return Err(FenceError::new(
            ErrorKind::IoRefusal,
            "goodfence-stdout-devnull",
            "stdout is /dev/null or closed before exec",
        ));
    }
    Ok(())
}

/// Whether anybody can read the answer.
pub(super) fn stdout_is_read() -> bool {
    #[cfg(unix)]
    return reject_null_or_closed_stdout().is_ok();
    #[cfg(not(unix))]
    true
}
