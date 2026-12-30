#![forbid(unsafe_code)]
//! JSON with comments and TOML as JSON values that keep every difference between two texts.

use std::{borrow::Cow, collections::BTreeMap};

use super::makefile::rewrite_json;

fn copy_json_string(src: &str, start: usize, out: &mut String) -> usize {
    let mut chars = src[start..].char_indices();
    if let Some((_, quote)) = chars.next() {
        out.push(quote);
    }
    while let Some((off, ch)) = chars.next() {
        out.push(ch);
        if ch == '\\' {
            if let Some((_, esc)) = chars.next() {
                out.push(esc);
            }
            continue;
        }
        if ch == '"' {
            return start + off + 1;
        }
    }
    src.len()
}

/// Where a `//` comment ends. It has to be the place where the tool itself ends it: behind it there are settings again.
pub(super) const TYPESCRIPT: &[char] = &['\n', '\r', '\u{2028}', '\u{2029}'];
pub(super) const PYRIGHT: &[char] = &['\n', '\r'];
pub(super) const ESLINT: &[char] = &['\n'];

pub(super) fn strip_jsonc(text: &str, line_ends: &[char]) -> Result<String, &'static str> {
    let bytes = text.as_bytes();
    let mut no_comments = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'"' {
            i = copy_json_string(text, i, &mut no_comments);
        } else if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i = text[i..].find(line_ends).map_or(bytes.len(), |end| i + end);
        } else if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let Some(rel) = text[i + 2..].find("*/") else {
                return Err("jsonc-unterminated-comment");
            };
            let end = i + 2 + rel;
            for _ in text[i + 2..end].bytes().filter(|&b| b == b'\n') {
                no_comments.push('\n');
            }
            i = end + 2;
        } else {
            let ch = text[i..].chars().next().unwrap();
            no_comments.push(if line_ends.contains(&ch) { '\n' } else { ch });
            i += ch.len_utf8();
        }
    }
    let src_bytes = no_comments.as_bytes();
    let mut cleaned = String::with_capacity(no_comments.len());
    let mut j = 0;
    while j < src_bytes.len() {
        let c = src_bytes[j];
        if c == b'"' {
            j = copy_json_string(&no_comments, j, &mut cleaned);
        } else if c == b',' {
            let mut k = j + 1;
            while k < src_bytes.len() && matches!(src_bytes[k], b' ' | b'\t' | b'\n' | b'\r') {
                k += 1;
            }
            if k < src_bytes.len() && matches!(src_bytes[k], b'}' | b']') {
                j += 1;
            } else {
                cleaned.push(',');
                j += 1;
            }
        } else {
            let ch = no_comments[j..].chars().next().unwrap();
            cleaned.push(ch);
            j += ch.len_utf8();
        }
    }
    Ok(cleaned)
}

/// A settings file of TypeScript with the brackets that are missing at its end, without comments. None if anything else is
/// wrong with its brackets, strings or comments.
pub(super) fn close_jsonc(text: &str) -> Option<String> {
    let mut text = strip_jsonc(text, TYPESCRIPT).ok()?;
    let (mut open, mut in_string, mut escaped) = (vec![], false, false);
    for ch in text.chars() {
        match ch {
            '\n' if in_string => return None,
            _ if escaped => escaped = false,
            '\\' => escaped = in_string,
            '"' => in_string = !in_string,
            _ if in_string => {}
            '{' => open.push('}'),
            '[' => open.push(']'),
            '}' | ']' if open.pop() != Some(ch) => return None,
            _ => {}
        }
    }
    text.extend(open.iter().rev());
    (!in_string).then_some(text)
}

/// Stands for a value that is not a string and that `serde_json` cannot hold exactly. The NUL in front keeps it
/// apart from every string, because a string that starts with one gets a second (see [`string`]).
pub(super) fn exactly(written: &str) -> serde_json::Value {
    serde_json::Value::String(format!("\0{written}"))
}

pub(super) fn string(text: &str) -> serde_json::Value {
    if text.starts_with('\0') { exactly(text) } else { serde_json::Value::String(text.to_owned()) }
}

/// The decimal value of a number with a fraction or an exponent: `1e2` and `100.0` are equal, `1e400` and `-1e400`
/// are not. A float would round both of them.
fn decimal(token: &str) -> String {
    let (sign, token) = token.strip_prefix('-').map_or(("", token), |rest| ("-", rest));
    let (mantissa, exponent) = token.split_once(['e', 'E']).unwrap_or((token, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let all = format!("{whole}{fraction}");
    let digits = all.trim_start_matches('0').trim_end_matches('0');
    if digits.is_empty() {
        return format!("{sign}0e0");
    }
    let zeros = all.len() - all.trim_end_matches('0').len();
    exponent.parse::<i64>().ok().and_then(|e| e.checked_sub(fraction.len() as i64)?.checked_add(zeros as i64))
        .map_or_else(|| format!("{sign}{token}"), |e| format!("{sign}{digits}e{e}"))
}

/// The stand-in for a number, or `None` for a whole number that fits.
pub(super) fn number(token: &str) -> Option<String> {
    if token.contains(['.', 'e', 'E']) {
        return Some(decimal(token));
    }
    (token.parse::<i64>().is_err() && token.parse::<u64>().is_err()).then(|| token.to_owned())
}

/// Two texts that say different things must not become one value.
pub(super) fn exact_json(text: &str) -> Cow<'_, str> {
    rewrite_json(text, |token| match token.strip_prefix("\"\\u0000") {
        Some(rest) => Some(format!("\"\\u0000\\u0000{rest}")),
        None if token.starts_with('"') => None,
        None => number(token).map(|written| format!("\"\\u0000{written}\"")),
    })
}

pub(super) fn toml_to_json(val: &toml::Value) -> serde_json::Value {
    match val {
        toml::Value::String(s) => string(s),
        toml::Value::Integer(n) => serde_json::Value::Number((*n).into()),
        toml::Value::Float(f) if f.is_finite() => exactly(&decimal(&format!("{f:e}"))),
        toml::Value::Float(f) => exactly(&f.to_string()),
        toml::Value::Boolean(b) => serde_json::Value::Bool(*b),
        toml::Value::Datetime(dt) => exactly(&dt.to_string()),
        toml::Value::Array(arr) => serde_json::Value::Array(arr.iter().map(toml_to_json).collect()),
        toml::Value::Table(tbl) => {
            let mut map = serde_json::Map::new();
            let sorted: BTreeMap<&String, &toml::Value> = tbl.iter().collect();
            for (k, v) in sorted {
                map.insert(k.clone(), toml_to_json(v));
            }
            serde_json::Value::Object(map)
        }
    }
}
