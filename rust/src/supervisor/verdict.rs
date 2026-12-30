#![forbid(unsafe_code)]

//! Runs `goodfence check` as a child and reads its answer. The rules of the check are known here and not in
//! `runtime`, so everything that only starts a program stays free of them.

use super::runtime::{
    ChildRawOutput, ChildSpec, MAX_CHILD_STDERR_BYTES, MAX_CHILD_STDOUT_BYTES, STOP_RAYON_WORKERS, err, io_err, parse_strict_json,
    run_child_with_deadline, verified_current_exe,
};
use crate::types::{ErrorKind, FenceResult};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_ERROR_DETAIL: usize = 1024;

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
    /// Tests that are gone where the policy only wants that told.
    pub removed_tests: Vec<ValidatedFinding>,
    /// Warnings that the agent hears once.
    pub told: Vec<ValidatedFinding>,
    /// Stands for the content of all files, if the check could tell.
    pub tree: Option<String>,
    pub warn_count: usize,
    /// The line of a check that compared nothing, or not the commits.
    pub not_compared: Option<&'static str>,
    pub findings_digest: Option<String>,
    pub report_digest: String,
    /// The line about program files that no rule reads.
    pub not_judged: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SupervisedCheckResult {
    pub child_pid: u32,
    pub elapsed: Duration,
    pub verdict: ValidatedVerdict,
}

/// Build the self-exec `ChildSpec` for `goodfence check --root <root> --format json --workers <=2`.
pub fn build_checker_spec(root: &Path, workers: usize) -> FenceResult<ChildSpec> {
    let exe = verified_current_exe()?;
    let w = workers.clamp(1, STOP_RAYON_WORKERS).to_string();
    let root_str = root.to_str().ok_or_else(|| err(ErrorKind::UnsafePathName, "goodfence-root-utf8", "non-UTF-8 repo root"))?;
    // Every path is absolute, so the checker needs no folder of the project or of the user.
    let cwd = crate::sys::system_folder();
    Ok(ChildSpec {
        exe,
        args: vec!["check".into(), "--root".into(), root_str.into(), "--format".into(), "json".into(), "--workers".into(), w.clone()],
        cwd,
        env_overrides: vec![("RAYON_NUM_THREADS".into(), w), ("GOODFENCE_NO_LOCAL_METRICS".into(), "1".into())],
        stdout_limit: MAX_CHILD_STDOUT_BYTES,
        stderr_limit: MAX_CHILD_STDERR_BYTES,
    })
}

/// One comparison of the working tree with a commit.
#[derive(Clone, Debug)]
pub struct CheckJob {
    pub root: PathBuf,
    pub mode: &'static str,
    /// The commit to compare with. Without one the check takes the target of the committed config.
    pub target: Option<String>,
    /// Judge with the policy of `target`, because the work changed its own.
    pub base_policy: bool,
}

/// Self-exec the current native binary to run `check --root <root> --format json --workers 2` under a single deadline.
pub fn run_checker_child(job: &CheckJob, deadline: Instant, workers: usize, no_cache: bool) -> FenceResult<SupervisedCheckResult> {
    // Command inherits GOODFENCE_STATE_DIR. Keep its native OS string intact.
    let mut spec = build_checker_spec(&job.root, workers)?;
    spec.args.push("--for-stop".into());
    if no_cache { spec.args.push("--no-cache".into()); }
    if let Some(target) = &job.target { spec.args.extend(["--target".into(), target.clone()]); }
    if job.base_policy { spec.args.push("--base-policy".into()); }
    let raw = run_child_with_deadline(&spec, deadline)?;
    let verdict = validate_checker_output(&raw, job.mode)?;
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
        // Any other code comes from a program that failed, not from a check that refused.
        Some(other) if other != 2 => return Err(io_err("goodfence-checker-crash", format!("checker ended with exit code {other}"))),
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
    let (mut hard_fails, mut removed_tests, mut told, mut warn_count, mut gaps) = (Vec::new(), Vec::new(), Vec::new(), 0usize, Vec::new());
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
        } else if crate::types::non_waivable(&rule) && !crate::authority::is_known_before(&rule, &detail) {
            return Err(io_err("goodfence-checker-findings", "non-waivable rule emitted with WARN severity"));
        } else {
            warn_count += 1;
            // Only a finding stops the work, but a clean answer must not hide what nobody could read.
            if rule == crate::authority::UNREADABLE && detail != crate::git::status::LINKED {
                let is_read = crate::custody::paths::is_only_a_name(&detail);
                gaps.push(if is_read { format!("{file}: {detail}") } else { format!("cannot be read: {file}") });
            }
            if rule == "goodfence-test-removed" {
                removed_tests.push(ValidatedFinding { severity, rule, file, line, symbol, expected, actual, detail });
            } else if detail.ends_with(crate::authority::words::ONCE) {
                told.push(ValidatedFinding { severity, rule, file, line, symbol, expected, actual, detail });
            }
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
    let notices = map.get("notices").and_then(Value::as_array);
    let not_compared = crate::authority::NOT_COMPARED.into_iter().find(|line| notices.is_some_and(|n| n.iter().any(|v| v == line)));
    let mark = crate::authority::words::NOT_JUDGED;
    let line = notices.and_then(|rows| rows.iter().filter_map(Value::as_str).find_map(|row| row.strip_prefix(mark)));
    let parts: Vec<String> = line.map(str::to_owned).into_iter().chain(gaps).collect();
    let not_judged = (!parts.is_empty()).then(|| format!("{mark}{}", parts.join("; ")));
    Ok(ValidatedVerdict {
        ok: *ok,
        not_compared,
        mode: mode.clone(),
        findings_digest: (!hard_fails.is_empty()).then(|| findings_digest(&hard_fails)),
        hard_fails,
        removed_tests,
        told,
        // It becomes part of a file name.
        tree: map.get("tree").and_then(Value::as_str).filter(|t| t.len() == 16 && t.bytes().all(|b| b.is_ascii_hexdigit())).map(str::to_owned),
        warn_count,
        report_digest: hex_lower(&Sha256::digest(&raw.stdout)),
        not_judged,
    })
}
