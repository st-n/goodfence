#![forbid(unsafe_code)]
//! Fail-closed parser for Stop CLI `--repo <path>` and `--timeout <seconds>` aliases.

use crate::stop::DEFAULT_STOP_TIMEOUT_S;
use std::ffi::OsStr;
use std::fmt;
use std::path::PathBuf;

pub const DEFAULT_TIMEOUT_S: u64 = DEFAULT_STOP_TIMEOUT_S;
pub const MS_PER_SECOND: u64 = 1_000;

/// Parsed Stop target and deadline options with explicit provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopAliasArgs {
    pub root: Option<PathBuf>,
    pub deadline_ms: Option<u64>,
    pub root_explicit: bool,
}

/// Specific refusal reason for invalid Stop alias arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopAliasError {
    NonUtf8(&'static str),
    MissingValue(&'static str),
    EmptyValue(&'static str),
    InvalidTimeout(String),
    TimeoutZero,
    TimeoutOverflow,
    InvalidDeadlineMs(String),
    DuplicateFlag(&'static str),
    ConflictingFlags(&'static str),
    UnknownFlag(String),
}

impl fmt::Display for StopAliasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonUtf8(flag) => write!(f, "non-UTF-8 value for {flag}"),
            Self::MissingValue(flag) => write!(f, "missing value for {flag}"),
            Self::EmptyValue(flag) => write!(f, "empty value for {flag}"),
            Self::InvalidTimeout(raw) => write!(f, "invalid --timeout value `{raw}`"),
            Self::TimeoutZero => f.write_str("--timeout must be greater than zero"),
            Self::TimeoutOverflow => f.write_str("--timeout overflows millisecond conversion"),
            Self::InvalidDeadlineMs(raw) => write!(f, "invalid --deadline-ms value `{raw}`"),
            Self::DuplicateFlag(flag) => write!(f, "duplicate option {flag}"),
            Self::ConflictingFlags(msg) => f.write_str(msg),
            Self::UnknownFlag(flag) => write!(f, "unsupported stop argument {flag}"),
        }
    }
}

impl std::error::Error for StopAliasError {}

/// Overflow-safe conversion from positive whole seconds to milliseconds.
pub fn seconds_to_ms(seconds: u64) -> Result<u64, StopAliasError> {
    if seconds == 0 {
        return Err(StopAliasError::TimeoutZero);
    }
    seconds
        .checked_mul(MS_PER_SECOND)
        .ok_or(StopAliasError::TimeoutOverflow)
}

/// Parse a strict positive base-10 integer `--timeout <seconds>` string into milliseconds.
/// Rejects negative values, zero, floats, NaN/Inf, signs, whitespace, and overflow.
pub fn parse_timeout_seconds(raw: &str) -> Result<u64, StopAliasError> {
    if raw.is_empty() {
        return Err(StopAliasError::EmptyValue("--timeout"));
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StopAliasError::InvalidTimeout(raw.to_owned()));
    }
    let seconds = raw
        .parse::<u64>()
        .map_err(|_| StopAliasError::TimeoutOverflow)?;
    seconds_to_ms(seconds)
}

/// Parse an `OsStr` `--timeout` value, refusing non-UTF-8 bytes before integer decoding.
pub fn parse_timeout_seconds_os(raw: &OsStr) -> Result<u64, StopAliasError> {
    let text = raw
        .to_str()
        .ok_or(StopAliasError::NonUtf8("--timeout"))?;
    parse_timeout_seconds(text)
}

/// Parse an `OsStr` `--repo` path value, refusing non-UTF-8 bytes, empty strings, and `--*` flags.
pub fn parse_repo_path_os(raw: &OsStr) -> Result<PathBuf, StopAliasError> {
    let text = raw.to_str().ok_or(StopAliasError::NonUtf8("--repo"))?;
    validate_path_value(text, "--repo")
}

fn validate_path_value(value: &str, flag: &'static str) -> Result<PathBuf, StopAliasError> {
    if value.is_empty() {
        return Err(StopAliasError::EmptyValue(flag));
    }
    if value.starts_with("--") {
        return Err(StopAliasError::MissingValue(flag));
    }
    Ok(PathBuf::from(value))
}

fn parse_deadline_ms(raw: &str) -> Result<u64, StopAliasError> {
    if raw.is_empty() {
        return Err(StopAliasError::EmptyValue("--deadline-ms"));
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StopAliasError::InvalidDeadlineMs(raw.to_owned()));
    }
    raw.parse::<u64>()
        .map_err(|_| StopAliasError::InvalidDeadlineMs(raw.to_owned()))
}

fn take_value<'a>(
    flag: &'static str,
    inline: Option<&'a str>,
    iter: &mut impl Iterator<Item = &'a str>,
) -> Result<&'a str, StopAliasError> {
    let value = match inline {
        Some(v) => v,
        None => iter.next().ok_or(StopAliasError::MissingValue(flag))?,
    };
    if value.is_empty() {
        return Err(StopAliasError::EmptyValue(flag));
    }
    if inline.is_none() && value.starts_with("--") {
        return Err(StopAliasError::MissingValue(flag));
    }
    Ok(value)
}

fn record_root(
    out: &mut StopAliasArgs,
    flag: &'static str,
    seen_flag: &mut Option<&'static str>,
    value: &str,
) -> Result<(), StopAliasError> {
    if let Some(prev) = *seen_flag {
        return Err(if prev == flag {
            StopAliasError::DuplicateFlag(flag)
        } else {
            StopAliasError::ConflictingFlags("cannot combine --repo and --root")
        });
    }
    *seen_flag = Some(flag);
    out.root = Some(validate_path_value(value, flag)?);
    out.root_explicit = true;
    Ok(())
}

fn record_deadline(
    out: &mut StopAliasArgs,
    flag: &'static str,
    seen_flag: &mut Option<&'static str>,
    ms: u64,
) -> Result<(), StopAliasError> {
    if let Some(prev) = *seen_flag {
        return Err(if prev == flag {
            StopAliasError::DuplicateFlag(flag)
        } else {
            StopAliasError::ConflictingFlags("cannot combine --timeout and --deadline-ms")
        });
    }
    *seen_flag = Some(flag);
    out.deadline_ms = Some(ms);
    Ok(())
}

/// Parse Stop CLI target/deadline aliases (`--repo`, `--root`, `--timeout`, `--deadline-ms`)
/// from raw `OsStr` tokens, rejecting non-UTF-8, duplicate/conflicting, or malformed inputs.
pub fn parse_stop_aliases_os<I, S>(args: I) -> Result<StopAliasArgs, StopAliasError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut decoded = Vec::new();
    for item in args {
        let Some(text) = item.as_ref().to_str() else {
            return Err(StopAliasError::NonUtf8("argv"));
        };
        decoded.push(text.to_owned());
    }
    parse_stop_aliases(decoded.iter().map(String::as_str))
}

pub(crate) fn parse_stop_aliases<'a>(
    mut it: impl Iterator<Item = &'a str>,
) -> Result<StopAliasArgs, StopAliasError> {
    let mut out = StopAliasArgs {
        root: None,
        deadline_ms: None,
        root_explicit: false,
    };
    let mut seen_root = None;
    let mut seen_deadline = None;
    while let Some(token) = it.next() {
        let (flag, inline) = match token.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (token, None),
        };
        match flag {
            "--repo" => {
                let val = take_value("--repo", inline, &mut it)?;
                record_root(&mut out, "--repo", &mut seen_root, val)?;
            }
            "--root" => {
                let val = take_value("--root", inline, &mut it)?;
                record_root(&mut out, "--root", &mut seen_root, val)?;
            }
            "--timeout" => {
                let val = take_value("--timeout", inline, &mut it)?;
                let ms = parse_timeout_seconds(val)?;
                record_deadline(&mut out, "--timeout", &mut seen_deadline, ms)?;
            }
            "--deadline-ms" => {
                let val = take_value("--deadline-ms", inline, &mut it)?;
                let ms = parse_deadline_ms(val)?;
                record_deadline(&mut out, "--deadline-ms", &mut seen_deadline, ms)?;
            }
            other => return Err(StopAliasError::UnknownFlag(other.to_owned())),
        }
    }
    Ok(out)
}
