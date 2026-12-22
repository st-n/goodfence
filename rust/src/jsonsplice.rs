#![forbid(unsafe_code)]
//! Strict RFC 8259 byte-span JSON splicer and shell-aware Goodfence Stop command ownership matcher.
//!
//! Invariant (`C1`): `out = in[..i] + ins + in[j..]`. Untouched bytes (including `1E400`, `1.10`,
//! `1e2`, `-0`, whitespace, CRLF, key order, and final EOL) are preserved verbatim.

use crate::hosts::{self, ConfigShape, HostSpec, TimeoutUnit, WireProtocol};
use crate::types::{ErrorKind, FenceError};
use std::collections::HashSet;
use std::fmt;

pub const MAX_JSON_BYTES: usize = 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpliceReason {
    Bom,
    InvalidUtf8,
    InvalidJson,
    DuplicateKey,
    WrongType,
    TooDeep,
    TooLarge,
    AmbiguousOwned,
    DisabledOwned,
    ExtraFields,
    UnsupportedHost,
}

impl SpliceReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bom => "bom",
            Self::InvalidUtf8 => "invalid-utf8",
            Self::InvalidJson => "invalid-json",
            Self::DuplicateKey => "duplicate-key",
            Self::WrongType => "wrong-type",
            Self::TooDeep => "too-deep",
            Self::TooLarge => "too-large",
            Self::AmbiguousOwned => "ambiguous-owned",
            Self::DisabledOwned => "disabled-owned",
            Self::ExtraFields => "extra-fields",
            Self::UnsupportedHost => "unsupported-host",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpliceError {
    pub reason: SpliceReason,
    pub message: String,
}

impl SpliceError {
    fn new(reason: SpliceReason, msg: impl Into<String>) -> Self {
        Self { reason, message: msg.into() }
    }

    pub fn into_fence_error(self) -> FenceError {
        FenceError::new(
            ErrorKind::UnsafeConfig,
            "goodfence-json-splice",
            format!("{}: {}", self.reason.as_str(), self.message),
        )
    }
}

impl fmt::Display for SpliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason.as_str(), self.message)
    }
}

impl std::error::Error for SpliceError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpliceResult {
    pub bytes: Vec<u8>,
    pub changed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedHandlerInfo {
    pub command: Option<String>,
    pub command_windows: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span {
    start: usize,
    end: usize,
}

#[derive(Debug)]
struct JsonNode {
    span: Span,
    kind: JsonKind,
}

type ObjectMember = (String, Span, JsonNode);

#[derive(Debug)]
enum JsonKind {
    Null,
    Bool(bool),
    Number,
    String(String),
    Array(Vec<JsonNode>),
    Object(Vec<ObjectMember>),
}

impl JsonNode {
    fn as_object(&self) -> Option<&[ObjectMember]> {
        match &self.kind {
            JsonKind::Object(members) => Some(members),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonNode]> {
        match &self.kind {
            JsonKind::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match &self.kind {
            JsonKind::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self.kind {
            JsonKind::Bool(b) => Some(b),
            _ => None,
        }
    }

    fn get_member(&self, key: &str) -> Option<&JsonNode> {
        let members = self.as_object()?;
        members.iter().find(|(k, _, _)| k == key).map(|(_, _, v)| v)
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn parse(raw: &'a [u8]) -> Result<JsonNode, SpliceError> {
        if raw.len() > MAX_JSON_BYTES {
            return Err(SpliceError::new(SpliceReason::TooLarge, "JSON exceeds 1 MiB"));
        }
        if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return Err(SpliceError::new(SpliceReason::Bom, "UTF-8 BOM is not permitted"));
        }
        let src = std::str::from_utf8(raw)
            .map_err(|_| SpliceError::new(SpliceReason::InvalidUtf8, "invalid UTF-8"))?;
        let mut p = Self { src, bytes: raw, pos: 0 };
        p.skip_ws();
        if p.pos >= p.bytes.len() {
            return Err(SpliceError::new(SpliceReason::InvalidJson, "empty JSON document"));
        }
        let root = p.parse_value(0)?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(SpliceError::new(SpliceReason::InvalidJson, "trailing content after JSON root"));
        }
        Ok(root)
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonNode, SpliceError> {
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => {
                let (s, span) = self.parse_string()?;
                Ok(JsonNode { span, kind: JsonKind::String(s) })
            }
            Some(b't') => self.parse_literal(b"true", JsonKind::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonKind::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonKind::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(SpliceError::new(SpliceReason::InvalidJson, "unexpected token")),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], kind: JsonKind) -> Result<JsonNode, SpliceError> {
        let start = self.pos;
        if self.bytes.get(start..start + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(JsonNode { span: Span { start, end: self.pos }, kind })
        } else {
            Err(SpliceError::new(SpliceReason::InvalidJson, "invalid literal"))
        }
    }

    fn parse_number(&mut self) -> Result<JsonNode, SpliceError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(SpliceError::new(SpliceReason::InvalidJson, "invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(SpliceError::new(SpliceReason::InvalidJson, "missing fraction digits"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(SpliceError::new(SpliceReason::InvalidJson, "missing exponent digits"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(JsonNode { span: Span { start, end: self.pos }, kind: JsonKind::Number })
    }

    fn parse_hex4(&mut self) -> Result<u16, SpliceError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| SpliceError::new(SpliceReason::InvalidJson, "truncated unicode escape"))?;
        let mut val = 0u16;
        for &b in slice {
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(SpliceError::new(SpliceReason::InvalidJson, "invalid hex digit in unicode escape")),
            };
            val = (val << 4) | d;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<(String, Span), SpliceError> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(SpliceError::new(SpliceReason::InvalidJson, "expected string"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok((out, Span { start, end: self.pos }));
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| SpliceError::new(SpliceReason::InvalidJson, "unterminated escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(SpliceError::new(
                                        SpliceReason::InvalidJson,
                                        "unpaired high surrogate",
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(SpliceError::new(
                                        SpliceReason::InvalidJson,
                                        "invalid low surrogate",
                                    ));
                                }
                                let cp = 0x10000 + ((u32::from(code) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(cp).ok_or_else(|| {
                                    SpliceError::new(SpliceReason::InvalidJson, "invalid surrogate pair")
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(SpliceError::new(
                                    SpliceReason::InvalidJson,
                                    "unpaired low surrogate",
                                ));
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    SpliceError::new(SpliceReason::InvalidJson, "invalid code point")
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(SpliceError::new(SpliceReason::InvalidJson, "invalid escape sequence")),
                    }
                }
                0x00..=0x1F => {
                    return Err(SpliceError::new(
                        SpliceReason::InvalidJson,
                        "unescaped control character in string",
                    ));
                }
                _ => {
                    let rest = &self.src[self.pos..];
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| SpliceError::new(SpliceReason::InvalidJson, "unexpected EOF"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(SpliceError::new(SpliceReason::InvalidJson, "unterminated string"))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonNode, SpliceError> {
        if depth > MAX_JSON_DEPTH {
            return Err(SpliceError::new(SpliceReason::TooDeep, "JSON nesting exceeds 64"));
        }
        let start = self.pos;
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonNode {
                span: Span { start, end: self.pos },
                kind: JsonKind::Array(items),
            });
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonNode {
                        span: Span { start, end: self.pos },
                        kind: JsonKind::Array(items),
                    });
                }
                _ => return Err(SpliceError::new(SpliceReason::InvalidJson, "expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonNode, SpliceError> {
        if depth > MAX_JSON_DEPTH {
            return Err(SpliceError::new(SpliceReason::TooDeep, "JSON nesting exceeds 64"));
        }
        let start = self.pos;
        self.pos += 1; // '{'
        self.skip_ws();
        let mut members = Vec::new();
        let mut seen = HashSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonNode {
                span: Span { start, end: self.pos },
                kind: JsonKind::Object(members),
            });
        }
        loop {
            let (key, key_span) = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(SpliceError::new(
                    SpliceReason::DuplicateKey,
                    format!("duplicate JSON key `{key}`"),
                ));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(SpliceError::new(SpliceReason::InvalidJson, "expected ':' after object key"));
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_value(depth)?;
            members.push((key, key_span, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonNode {
                        span: Span { start, end: self.pos },
                        kind: JsonKind::Object(members),
                    });
                }
                _ => return Err(SpliceError::new(SpliceReason::InvalidJson, "expected ',' or '}' in object")),
            }
        }
    }
}

/// Tokenize a hook command string supporting POSIX single/double quotes, Windows `cmd` double quotes,
/// and PowerShell `& '...'` (`''` single-quote escape). Rejects unclosed quotes and unquoted shell
/// metacharacters (`;`, `|`, `&`, `<`, `>`, `$`, `` ` ``, `(`, `)`, newlines).
pub fn tokenize_command(command: &str) -> Option<Vec<String>> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('&')
        && rest.chars().next().is_some_and(char::is_whitespace)
    {
        return tokenize_powershell(rest.trim_start());
    }
    tokenize_posix_or_cmd(trimmed)
}

fn is_forbidden_unquoted(ch: char) -> bool {
    matches!(ch, ';' | '|' | '&' | '<' | '>' | '`' | '$' | '(' | ')' | '\n' | '\r' | '\0')
}

fn tokenize_powershell(s: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        let mut word = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_ascii_whitespace() {
                break;
            }
            match c {
                '\'' => {
                    chars.next();
                    let mut closed = false;
                    while let Some(inner) = chars.next() {
                        if inner == '\'' {
                            if chars.peek() == Some(&'\'') {
                                chars.next();
                                word.push('\'');
                            } else {
                                closed = true;
                                break;
                            }
                        } else if inner == '\0' {
                            return None;
                        } else {
                            word.push(inner);
                        }
                    }
                    if !closed {
                        return None;
                    }
                }
                '"' => {
                    chars.next();
                    let mut closed = false;
                    while let Some(inner) = chars.next() {
                        match inner {
                            '"' => {
                                closed = true;
                                break;
                            }
                            '`' => {
                                let esc = chars.next()?;
                                word.push(esc);
                            }
                            '\0' => return None,
                            _ => word.push(inner),
                        }
                    }
                    if !closed {
                        return None;
                    }
                }
                _ if is_forbidden_unquoted(c) => return None,
                _ => {
                    chars.next();
                    word.push(c);
                }
            }
        }
        words.push(word);
    }
    (!words.is_empty()).then_some(words)
}

fn tokenize_posix_or_cmd(s: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        let mut word = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_ascii_whitespace() {
                break;
            }
            match c {
                '\'' => {
                    chars.next();
                    let mut closed = false;
                    for inner in chars.by_ref() {
                        if inner == '\'' {
                            closed = true;
                            break;
                        }
                        if inner == '\0' {
                            return None;
                        }
                        word.push(inner);
                    }
                    if !closed {
                        return None;
                    }
                }
                '"' => {
                    chars.next();
                    let mut closed = false;
                    while let Some(inner) = chars.next() {
                        match inner {
                            '"' => {
                                closed = true;
                                break;
                            }
                            '\\' if chars.peek() == Some(&'"') => {
                                chars.next();
                                word.push('"');
                            }
                            '\0' => return None,
                            _ => word.push(inner),
                        }
                    }
                    if !closed {
                        return None;
                    }
                }
                _ if is_forbidden_unquoted(c) => return None,
                _ => {
                    chars.next();
                    word.push(c);
                }
            }
        }
        words.push(word);
    }
    (!words.is_empty()).then_some(words)
}

fn prog_name(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}

fn is_safe_env_assignment(word: &str) -> bool {
    let Some((name, val)) = word.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return false;
    }
    !val.chars().any(is_forbidden_unquoted)
}

fn is_python_prog(p0: &str) -> bool {
    if p0 == "py" || p0 == "python" {
        return true;
    }
    let Some(rest) = p0.strip_prefix("python") else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    match rest.split_once('.') {
        Some((maj, min)) => {
            !maj.is_empty()
                && !min.is_empty()
                && maj.bytes().all(|b| b.is_ascii_digit())
                && min.bytes().all(|b| b.is_ascii_digit())
        }
        None => rest.bytes().all(|b| b.is_ascii_digit()),
    }
}

fn is_goodfence_prefix(prefix: &[String]) -> bool {
    if prefix.is_empty() {
        return false;
    }
    let mut i = usize::from(prog_name(&prefix[0]) == "env");
    while i < prefix.len() && is_safe_env_assignment(&prefix[i]) {
        i += 1;
    }
    let cmd = &prefix[i..];
    let Some(first) = cmd.first() else {
        return false;
    };
    let p0 = prog_name(first);
    if cmd.len() == 1 && matches!(p0.as_str(), "goodfence" | "goodfence-native") {
        return true;
    }
    if cmd.len() == 2 && p0 == "uvx" && cmd[1] == "goodfence" {
        return true;
    }
    cmd.len() >= 3
        && is_python_prog(&p0)
        && cmd[cmd.len() - 2] == "-m"
        && cmd[cmd.len() - 1] == "goodfence"
        && cmd[1..cmd.len() - 2].iter().all(|a| {
            a.len() > 1
                && a.starts_with('-')
                && a[1..].bytes().all(|b| b"BISEsuOq".contains(&b))
        })
}

/// Shared shell-aware command ownership matcher.
/// Rejects `--host claude`, unknown trailing flags, and wrapper commands like `echo goodfence hook stop ...`.
pub fn runs_goodfence_stop(command: &str, host: &str) -> bool {
    let Some(spec) = hosts::get_host(host) else {
        return false;
    };
    if !hosts::supports_transport(spec) {
        return false;
    }
    let Some(words) = tokenize_command(command) else {
        return false;
    };
    let Some(idx) = (1..words.len().saturating_sub(1))
        .find(|&i| words[i] == "hook" && words[i + 1] == "stop" && is_goodfence_prefix(&words[..i]))
    else {
        return false;
    };
    let rest = &words[idx + 2..];
    let mut i = 0usize;
    let mut named_host: Option<&str> = None;
    while i < rest.len() {
        let tok = rest[i].as_str();
        if tok == "--no-cache" {
            i += 1;
            continue;
        }
        let (flag, val) = if let Some((f, v)) = tok.split_once('=') {
            i += 1;
            (f, v)
        } else {
            let Some(v) = rest.get(i + 1).map(String::as_str) else {
                return false;
            };
            i += 2;
            (tok, v)
        };
        if val.is_empty() || val.starts_with("--") {
            return false;
        }
        match flag {
            "--host" => {
                if named_host.is_some() {
                    return false;
                }
                named_host = Some(val);
            }
            "--root" | "--repo" => {}
            "--timeout" | "--deadline-ms" => {
                if !val.parse::<u64>().ok().is_some_and(|n| n > 0) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    match named_host {
        Some(h) => h == spec.id,
        None => spec.wire_protocol == WireProtocol::StopExit2,
    }
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

/// Canonical compact JSON for a single Goodfence handler entry for `spec`.
pub fn render_handler_json(spec: &HostSpec, command: &str, command_windows: Option<&str>) -> String {
    let mut parts = Vec::with_capacity(4);
    if !matches!(spec.config_shape, ConfigShape::VersionedFlatStop | ConfigShape::CascadePostResponse) {
        parts.push("\"type\":\"command\"".to_owned());
    }
    parts.push(format!("\"command\":{}", json_str(command)));
    if spec.supports_command_windows
        && let Some(cw) = command_windows
    {
        parts.push(format!("\"commandWindows\":{}", json_str(cw)));
    }
    match (spec.config_shape, spec.timeout_unit) {
        (ConfigShape::VersionedAgentStop, TimeoutUnit::S) => {
            parts.push(format!("\"timeoutSec\":{}", spec.timeout_value));
        }
        (_, TimeoutUnit::S | TimeoutUnit::Ms) => {
            parts.push(format!("\"timeout\":{}", spec.timeout_value));
        }
        (_, TimeoutUnit::None) => {}
    }
    format!("{{{}}}", parts.join(","))
}

fn render_group_json(spec: &HostSpec, handler_json: &str) -> String {
    match spec.config_shape {
        ConfigShape::NestedHooksStop | ConfigShape::NestedHooksAfterAgent => {
            format!("{{\"hooks\":[{handler_json}]}}")
        }
        _ => handler_json.to_owned(),
    }
}

fn render_full_document(spec: &HostSpec, handler_json: &str) -> String {
    match spec.config_shape {
        ConfigShape::NestedHooksStop | ConfigShape::NestedHooksAfterAgent => {
            format!(
                "{{\"hooks\":{{\"{}\":[{{\"hooks\":[{handler_json}]}}]}}}}\n",
                spec.event_name
            )
        }
        ConfigShape::NamedFlatStop => {
            format!("{{\"goodfence-stop\":{{\"{}\":[{handler_json}]}}}}\n", spec.event_name)
        }
        ConfigShape::VersionedFlatStop | ConfigShape::VersionedAgentStop => {
            format!("{{\"version\":1,\"hooks\":{{\"{}\":[{handler_json}]}}}}\n", spec.event_name)
        }
        ConfigShape::CascadePostResponse => {
            format!("{{\"hooks\":{{\"{}\":[{handler_json}]}}}}\n", spec.event_name)
        }
        ConfigShape::None => "{}\n".to_owned(),
    }
}

fn node_is_disabled(node: &JsonNode) -> bool {
    node.get_member("enabled").is_some_and(|v| v.as_bool() != Some(true))
        || node.get_member("disabled").is_some_and(|v| v.as_bool() != Some(false))
}

fn is_handler_owned(handler: &JsonNode, host: &str) -> bool {
    let Some(members) = handler.as_object() else {
        return false;
    };
    let mut saw_owned = false;
    for (k, _, v) in members {
        if matches!(k.as_str(), "command" | "commandWindows")
            && let Some(cmd) = v.as_str()
            && runs_goodfence_stop(cmd, host)
        {
            saw_owned = true;
        }
    }
    saw_owned
}

fn validate_owned_handler(handler: &JsonNode, spec: &HostSpec, container_disabled: bool) -> Result<OwnedHandlerInfo, SpliceError> {
    let Some(members) = handler.as_object() else {
        return Err(SpliceError::new(SpliceReason::WrongType, "handler is not an object"));
    };
    if container_disabled || node_is_disabled(handler) {
        return Err(SpliceError::new(
            SpliceReason::DisabledOwned,
            "owned Goodfence hook entry is disabled",
        ));
    }
    let timeout_key = if spec.config_shape == ConfigShape::VersionedAgentStop {
        "timeoutSec"
    } else {
        "timeout"
    };
    let mut command = None;
    let mut command_windows = None;
    for (k, _, v) in members {
        match k.as_str() {
            "type" => {
                if v.as_str() != Some("command") {
                    return Err(SpliceError::new(
                        SpliceReason::ExtraFields,
                        "owned handler has non-command type",
                    ));
                }
            }
            "command" => {
                let Some(s) = v.as_str() else {
                    return Err(SpliceError::new(SpliceReason::ExtraFields, "non-string command"));
                };
                if !runs_goodfence_stop(s, spec.id) {
                    return Err(SpliceError::new(
                        SpliceReason::ExtraFields,
                        "owned handler has foreign command field",
                    ));
                }
                command = Some(s.to_owned());
            }
            "commandWindows" if spec.supports_command_windows => {
                let Some(s) = v.as_str() else {
                    return Err(SpliceError::new(
                        SpliceReason::ExtraFields,
                        "non-string commandWindows",
                    ));
                };
                if !runs_goodfence_stop(s, spec.id) {
                    return Err(SpliceError::new(
                        SpliceReason::ExtraFields,
                        "owned handler has foreign commandWindows field",
                    ));
                }
                command_windows = Some(s.to_owned());
            }
            k_name if k_name == timeout_key => {
                if !matches!(v.kind, JsonKind::Number) {
                    return Err(SpliceError::new(SpliceReason::ExtraFields, "non-numeric timeout"));
                }
            }
            _ => {
                return Err(SpliceError::new(
                    SpliceReason::ExtraFields,
                    format!("owned handler contains extra field `{k}`"),
                ));
            }
        }
    }
    if command.is_none() {
        return Err(SpliceError::new(
            SpliceReason::ExtraFields,
            "owned handler missing `command` field",
        ));
    }
    Ok(OwnedHandlerInfo { command, command_windows })
}

struct OwnedLocation<'a> {
    parent_array: &'a [JsonNode],
    remove_idx: usize,
    handler_span: Span,
    info: OwnedHandlerInfo,
    handler_node: &'a JsonNode,
}

fn handler_matches_desired(
    raw: &[u8],
    handler: &JsonNode,
    spec: &HostSpec,
    command: &str,
    command_windows: Option<&str>,
) -> bool {
    let canonical = render_handler_json(spec, command, command_windows);
    if &raw[handler.span.start..handler.span.end] == canonical.as_bytes() {
        return true;
    }
    let Some(members) = handler.as_object() else {
        return false;
    };
    let want_type = !matches!(spec.config_shape, ConfigShape::VersionedFlatStop | ConfigShape::CascadePostResponse);
    let want_cw = spec.supports_command_windows && command_windows.is_some();
    let timeout_key = if spec.config_shape == ConfigShape::VersionedAgentStop {
        Some("timeoutSec")
    } else if spec.timeout_unit != TimeoutUnit::None {
        Some("timeout")
    } else {
        None
    };
    let expected_len = usize::from(want_type) + 1 + usize::from(want_cw) + usize::from(timeout_key.is_some());
    if members.len() != expected_len {
        return false;
    }
    if want_type && handler.get_member("type").and_then(JsonNode::as_str) != Some("command") {
        return false;
    }
    if handler.get_member("command").and_then(JsonNode::as_str) != Some(command) {
        return false;
    }
    if want_cw && handler.get_member("commandWindows").and_then(JsonNode::as_str) != command_windows {
        return false;
    }
    if let Some(tk) = timeout_key {
        let Some(t_node) = handler.get_member(tk) else {
            return false;
        };
        let t_str = std::str::from_utf8(&raw[t_node.span.start..t_node.span.end]).ok();
        if t_str != Some(spec.timeout_value.to_string().as_str()) {
            return false;
        }
    }
    true
}

struct PendingOwned<'a> {
    parent_array: &'a [JsonNode],
    remove_idx: usize,
    handler: &'a JsonNode,
    container_disabled: bool,
    extra_group_fields: bool,
}

fn finish_owned<'a>(pending: Vec<PendingOwned<'a>>, spec: &HostSpec) -> Result<Option<OwnedLocation<'a>>, SpliceError> {
    if pending.len() > 1 {
        return Err(SpliceError::new(
            SpliceReason::AmbiguousOwned,
            "multiple owned Goodfence hook entries found",
        ));
    }
    let Some(cand) = pending.into_iter().next() else {
        return Ok(None);
    };
    let info = validate_owned_handler(cand.handler, spec, cand.container_disabled)?;
    if cand.extra_group_fields {
        return Err(SpliceError::new(
            SpliceReason::ExtraFields,
            "owned Goodfence handler group has extra fields or mixed handlers",
        ));
    }
    Ok(Some(OwnedLocation {
        parent_array: cand.parent_array,
        remove_idx: cand.remove_idx,
        handler_span: cand.handler.span,
        info,
        handler_node: cand.handler,
    }))
}

fn scan_owned<'a>(root: &'a JsonNode, spec: &HostSpec) -> Result<Option<OwnedLocation<'a>>, SpliceError> {
    let Some(root_members) = root.as_object() else {
        return Err(SpliceError::new(SpliceReason::WrongType, "root JSON value must be an object"));
    };
    let root_disabled = node_is_disabled(root);
    match spec.config_shape {
        ConfigShape::NestedHooksStop | ConfigShape::NestedHooksAfterAgent => {
            let Some(hooks_node) = root.get_member("hooks") else {
                return Ok(None);
            };
            if hooks_node.as_object().is_none() {
                return Err(SpliceError::new(SpliceReason::WrongType, "`hooks` must be an object"));
            }
            let hooks_disabled = root_disabled || node_is_disabled(hooks_node);
            let Some(event_node) = hooks_node.get_member(spec.event_name) else {
                return Ok(None);
            };
            let Some(groups) = event_node.as_array() else {
                return Err(SpliceError::new(
                    SpliceReason::WrongType,
                    format!("`hooks.{}` must be an array", spec.event_name),
                ));
            };
            let mut found = Vec::new();
            for (g_idx, group) in groups.iter().enumerate() {
                let Some(g_members) = group.as_object() else {
                    return Err(SpliceError::new(
                        SpliceReason::WrongType,
                        format!("`hooks.{}[]` entry must be an object", spec.event_name),
                    ));
                };
                let Some(inner) = group.get_member("hooks") else {
                    return Err(SpliceError::new(
                        SpliceReason::WrongType,
                        format!("`hooks.{}[]` entry missing `hooks` array", spec.event_name),
                    ));
                };
                let Some(handlers) = inner.as_array() else {
                    return Err(SpliceError::new(
                        SpliceReason::WrongType,
                        format!("`hooks.{}[].hooks` must be an array", spec.event_name),
                    ));
                };
                let container_disabled = hooks_disabled || node_is_disabled(group);
                for h in handlers {
                    if h.as_object().is_none() {
                        return Err(SpliceError::new(
                            SpliceReason::WrongType,
                            "hook handler must be an object",
                        ));
                    }
                    if is_handler_owned(h, spec.id) {
                        found.push(PendingOwned {
                            parent_array: groups,
                            remove_idx: g_idx,
                            handler: h,
                            container_disabled,
                            extra_group_fields: g_members.len() != 1 || handlers.len() != 1,
                        });
                    }
                }
            }
            finish_owned(found, spec)
        }
        ConfigShape::NamedFlatStop => {
            if let Some(gf_node) = root.get_member("goodfence-stop") {
                if gf_node.as_object().is_none() {
                    return Err(SpliceError::new(
                        SpliceReason::WrongType,
                        "`goodfence-stop` must be an object",
                    ));
                }
                if let Some(stop_node) = gf_node.get_member(spec.event_name)
                    && stop_node.as_array().is_none()
                {
                    return Err(SpliceError::new(
                        SpliceReason::WrongType,
                        format!("`goodfence-stop.{}` must be an array", spec.event_name),
                    ));
                }
            }
            let mut found = Vec::new();
            let mut named_section_disabled = false;
            for (name, _, named_obj) in root_members {
                if named_obj.as_object().is_none() {
                    continue;
                }
                let section_disabled = node_is_disabled(named_obj);
                if name == "goodfence-stop" && section_disabled {
                    named_section_disabled = true;
                }
                let Some(stop_node) = named_obj.get_member(spec.event_name) else {
                    continue;
                };
                let Some(handlers) = stop_node.as_array() else {
                    continue;
                };
                for (h_idx, h) in handlers.iter().enumerate() {
                    if h.as_object().is_none() {
                        return Err(SpliceError::new(
                            SpliceReason::WrongType,
                            "hook handler must be an object",
                        ));
                    }
                    if is_handler_owned(h, spec.id) {
                        found.push(PendingOwned {
                            parent_array: handlers,
                            remove_idx: h_idx,
                            handler: h,
                            container_disabled: root_disabled || section_disabled,
                            extra_group_fields: false,
                        });
                    }
                }
            }
            if named_section_disabled {
                return Err(SpliceError::new(
                    SpliceReason::DisabledOwned,
                    "`goodfence-stop` is disabled",
                ));
            }
            finish_owned(found, spec)
        }
        ConfigShape::VersionedFlatStop | ConfigShape::VersionedAgentStop | ConfigShape::CascadePostResponse => {
            let Some(hooks_node) = root.get_member("hooks") else {
                return Ok(None);
            };
            if hooks_node.as_object().is_none() {
                return Err(SpliceError::new(SpliceReason::WrongType, "`hooks` must be an object"));
            }
            let hooks_disabled = root_disabled || node_is_disabled(hooks_node);
            let Some(event_node) = hooks_node.get_member(spec.event_name) else {
                return Ok(None);
            };
            let Some(handlers) = event_node.as_array() else {
                return Err(SpliceError::new(
                    SpliceReason::WrongType,
                    format!("`hooks.{}` must be an array", spec.event_name),
                ));
            };
            let mut found = Vec::new();
            for (h_idx, h) in handlers.iter().enumerate() {
                if h.as_object().is_none() {
                    return Err(SpliceError::new(
                        SpliceReason::WrongType,
                        "hook handler must be an object",
                    ));
                }
                if is_handler_owned(h, spec.id) {
                    found.push(PendingOwned {
                        parent_array: handlers,
                        remove_idx: h_idx,
                        handler: h,
                        container_disabled: hooks_disabled,
                        extra_group_fields: false,
                    });
                }
            }
            finish_owned(found, spec)
        }
        ConfigShape::None => Err(SpliceError::new(
            SpliceReason::UnsupportedHost,
            format!("host `{}` has no JSON hook config shape", spec.id),
        )),
    }
}

fn apply_span(raw: &[u8], i: usize, j: usize, ins: &str) -> Result<SpliceResult, SpliceError> {
    let out_len = i + ins.len() + (raw.len() - j);
    if out_len > MAX_JSON_BYTES {
        return Err(SpliceError::new(SpliceReason::TooLarge, "spliced JSON exceeds 1 MiB"));
    }
    let mut out = Vec::with_capacity(out_len);
    out.extend_from_slice(&raw[..i]);
    out.extend_from_slice(ins.as_bytes());
    out.extend_from_slice(&raw[j..]);
    let changed = out != raw;
    Ok(SpliceResult { bytes: out, changed })
}

fn insert_object_member(
    raw: &[u8],
    members: &[ObjectMember],
    open_brace: usize,
    key: &str,
    val_json: &str,
) -> Result<SpliceResult, SpliceError> {
    if let Some((_, _, last_val)) = members.last() {
        let ins = format!(",{}:{val_json}", json_str(key));
        apply_span(raw, last_val.span.end, last_val.span.end, &ins)
    } else {
        let ins = format!("{}:{val_json}", json_str(key));
        apply_span(raw, open_brace + 1, open_brace + 1, &ins)
    }
}

fn insert_array_item(
    raw: &[u8],
    items: &[JsonNode],
    open_bracket: usize,
    elem_json: &str,
) -> Result<SpliceResult, SpliceError> {
    if let Some(last) = items.last() {
        let ins = format!(",{elem_json}");
        apply_span(raw, last.span.end, last.span.end, &ins)
    } else {
        apply_span(raw, open_bracket + 1, open_bracket + 1, elem_json)
    }
}

fn remove_array_item(raw: &[u8], items: &[JsonNode], idx: usize) -> Result<SpliceResult, SpliceError> {
    let item = &items[idx];
    if items.len() == 1 {
        return apply_span(raw, item.span.start, item.span.end, "");
    }
    if idx + 1 < items.len() {
        let between = &raw[item.span.end..items[idx + 1].span.start];
        let comma_rel = between
            .iter()
            .position(|&b| b == b',')
            .ok_or_else(|| SpliceError::new(SpliceReason::InvalidJson, "missing array comma"))?;
        let comma_pos = item.span.end + comma_rel;
        let preserved = std::str::from_utf8(&raw[item.span.end..comma_pos])
            .map_err(|_| SpliceError::new(SpliceReason::InvalidUtf8, "invalid UTF-8"))?;
        return apply_span(raw, item.span.start, comma_pos + 1, preserved);
    }
    let prev_end = items[idx - 1].span.end;
    let between = &raw[prev_end..item.span.start];
    let comma_rel = between
        .iter()
        .position(|&b| b == b',')
        .ok_or_else(|| SpliceError::new(SpliceReason::InvalidJson, "missing array comma"))?;
    let comma_pos = prev_end + comma_rel;
    let preserved = std::str::from_utf8(&raw[comma_pos + 1..item.span.start])
        .map_err(|_| SpliceError::new(SpliceReason::InvalidUtf8, "invalid UTF-8"))?;
    apply_span(raw, comma_pos, item.span.end, preserved)
}

/// Strictly parse and inspect a host JSON config for an owned Goodfence Stop handler.
pub fn inspect_hook_config(input: &[u8], host: &str) -> Result<Option<OwnedHandlerInfo>, SpliceError> {
    let spec = hosts::get_host(host)
        .filter(|h| hosts::supports_config(h))
        .ok_or_else(|| SpliceError::new(SpliceReason::UnsupportedHost, format!("unsupported host `{host}`")))?;
    let root = Parser::parse(input)?;
    Ok(scan_owned(&root, spec)?.map(|loc| loc.info))
}

/// Splice (insert or upgrade in place) a Goodfence Stop hook entry into `input` (`None` = missing file).
pub fn splice_apply(
    input: Option<&[u8]>,
    host: &str,
    command: &str,
    command_windows: Option<&str>,
) -> Result<SpliceResult, SpliceError> {
    let spec = hosts::get_host(host)
        .filter(|h| hosts::supports_config(h))
        .ok_or_else(|| SpliceError::new(SpliceReason::UnsupportedHost, format!("unsupported host `{host}`")))?;
    let handler_json = render_handler_json(spec, command, command_windows);
    let Some(raw) = input else {
        let doc = render_full_document(spec, &handler_json);
        if doc.len() > MAX_JSON_BYTES {
            return Err(SpliceError::new(SpliceReason::TooLarge, "spliced JSON exceeds 1 MiB"));
        }
        return Ok(SpliceResult { bytes: doc.into_bytes(), changed: true });
    };
    let root = Parser::parse(raw)?;
    if let Some(owned) = scan_owned(&root, spec)? {
        if handler_matches_desired(raw, owned.handler_node, spec, command, command_windows) {
            return Ok(SpliceResult { bytes: raw.to_vec(), changed: false });
        }
        return apply_span(raw, owned.handler_span.start, owned.handler_span.end, &handler_json);
    }
    let Some(root_members) = root.as_object() else {
        return Err(SpliceError::new(SpliceReason::WrongType, "root JSON value must be an object"));
    };
    let elem_json = render_group_json(spec, &handler_json);
    match spec.config_shape {
        ConfigShape::NamedFlatStop => {
            if let Some(gf_node) = root.get_member("goodfence-stop") {
                let Some(gf_members) = gf_node.as_object() else {
                    return Err(SpliceError::new(
                        SpliceReason::WrongType,
                        "`goodfence-stop` must be an object",
                    ));
                };
                if let Some(stop_node) = gf_node.get_member(spec.event_name) {
                    let Some(items) = stop_node.as_array() else {
                        return Err(SpliceError::new(
                            SpliceReason::WrongType,
                            format!("`goodfence-stop.{}` must be an array", spec.event_name),
                        ));
                    };
                    insert_array_item(raw, items, stop_node.span.start, &elem_json)
                } else {
                    insert_object_member(raw, gf_members, gf_node.span.start, spec.event_name, &format!("[{elem_json}]"))
                }
            } else {
                let val = format!("{{\"{}\":[{elem_json}]}}", spec.event_name);
                insert_object_member(raw, root_members, root.span.start, "goodfence-stop", &val)
            }
        }
        ConfigShape::NestedHooksStop
        | ConfigShape::NestedHooksAfterAgent
        | ConfigShape::VersionedFlatStop
        | ConfigShape::VersionedAgentStop
        | ConfigShape::CascadePostResponse => {
            if let Some(hooks_node) = root.get_member("hooks") {
                let Some(hooks_members) = hooks_node.as_object() else {
                    return Err(SpliceError::new(SpliceReason::WrongType, "`hooks` must be an object"));
                };
                if let Some(event_node) = hooks_node.get_member(spec.event_name) {
                    let Some(items) = event_node.as_array() else {
                        return Err(SpliceError::new(
                            SpliceReason::WrongType,
                            format!("`hooks.{}` must be an array", spec.event_name),
                        ));
                    };
                    insert_array_item(raw, items, event_node.span.start, &elem_json)
                } else {
                    insert_object_member(raw, hooks_members, hooks_node.span.start, spec.event_name, &format!("[{elem_json}]"))
                }
            } else {
                let val = format!("{{\"{}\":[{elem_json}]}}", spec.event_name);
                insert_object_member(raw, root_members, root.span.start, "hooks", &val)
            }
        }
        ConfigShape::None => Err(SpliceError::new(
            SpliceReason::UnsupportedHost,
            format!("host `{}` has no JSON hook config shape", spec.id),
        )),
    }
}

/// Remove the owned Goodfence Stop hook entry from `input`, preserving empty parent containers.
pub fn splice_remove(input: &[u8], host: &str) -> Result<SpliceResult, SpliceError> {
    let spec = hosts::get_host(host)
        .filter(|h| hosts::supports_config(h))
        .ok_or_else(|| SpliceError::new(SpliceReason::UnsupportedHost, format!("unsupported host `{host}`")))?;
    let root = Parser::parse(input)?;
    let Some(owned) = scan_owned(&root, spec)? else {
        return Ok(SpliceResult { bytes: input.to_vec(), changed: false });
    };
    remove_array_item(input, owned.parent_array, owned.remove_idx)
}
