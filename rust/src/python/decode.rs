//! PEP 263 is a bytes protocol. The worktree facts oracle separately uses
//! UTF-8 with replacement and universal newlines, even for cookie files.
use super::tokenize::{Kind, Token, items};
use encoding_rs::Encoding;
use std::borrow::Cow;

pub fn decode_cookie(bytes: &[u8]) -> Option<(String, Cow<'_, str>)> {
    let bom = bytes.starts_with(b"\xef\xbb\xbf");
    let data = if bom { &bytes[3..] } else { bytes };
    let mut label = "utf-8";
    'detect: for line in data.split(|&c| c == b'\n').take(2) {
        if line.contains(&0) {
            return None;
        }
        let line = &line[line
            .iter()
            .take_while(|&&c| matches!(c, b' ' | b'\t' | 12))
            .count()..];
        if !line.starts_with(b"#") {
            if line.is_empty() || line.starts_with(b"\r") {
                continue;
            }
            break;
        }
        for i in memchr::memmem::find_iter(line, b"coding") {
            let rest = &line[i + 6..];
            if !matches!(rest.first(), Some(b':' | b'=')) {
                continue;
            }
            let rest = &rest[1 + rest[1..]
                .iter()
                .take_while(|&&c| matches!(c, b' ' | b'\t'))
                .count()..];
            let n = rest
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || b"-_.".contains(c))
                .count();
            if n > 0 {
                label = str::from_utf8(&rest[..n]).ok()?;
                break 'detect;
            }
        }
    }
    let normal = label[..label.len().min(12)]
        .to_ascii_lowercase()
        .replace('_', "-");
    let family =
        |s: &str| normal == s || normal.strip_prefix(s).is_some_and(|r| r.starts_with('-'));
    if family("utf-8") {
        label = "utf-8"
    }
    if ["latin-1", "iso-8859-1", "iso-latin-1"]
        .into_iter()
        .any(family)
    {
        label = "iso-8859-1"
    }
    if bom && label != "utf-8" {
        return None;
    }
    let decoded = match &*label.to_ascii_lowercase().replace('_', "-") {
        "latin1" | "iso-8859-1" | "iso8859-1" | "l1" | "latin" | "cp819" => {
            Cow::Owned(data.iter().copied().map(char::from).collect())
        }
        "cp1252" | "windows-1252"
            if data
                .iter()
                .any(|c| matches!(c, 0x81 | 0x8d | 0x8f | 0x90 | 0x9d)) =>
        {
            return None;
        }
        "ascii" | "us-ascii" if !data.is_ascii() => return None,
        "ascii" | "us-ascii" | "utf8" | "utf-8" | "utf" => {
            Cow::Borrowed(str::from_utf8(data).ok()?)
        }
        other => Encoding::for_label_no_replacement(other.as_bytes())?
            .decode_without_bom_handling_and_without_replacement(data)?,
    };
    Some((if bom { "utf-8-sig" } else { label }.into(), decoded))
}

pub(super) enum SkipSource<'a> {
    Text(Cow<'a, str>),
    UnsupportedCookie,
}

fn first_two_lines(data: &[u8]) -> [Option<&[u8]>; 2] {
    let mut out = [None, None];
    let mut pos = 0;
    for slot in &mut out {
        let end = data[pos..]
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
            .map_or(data.len(), |i| pos + i);
        *slot = Some(&data[pos..end]);
        if end >= data.len() {
            break;
        }
        pos = end + if data[end] == b'\r' && data.get(end + 1) == Some(&b'\n') { 2 } else { 1 };
    }
    out
}

/// Decode Python bytes with PEP 263 awareness for skip scanning, matching `ratchet._decode_python_skip_source`.
pub(super) fn decode_for_skips(bytes: &[u8]) -> SkipSource<'_> {
    let bom = bytes.starts_with(b"\xef\xbb\xbf");
    let data = if bom { &bytes[3..] } else { bytes };
    let mut label: Option<&str> = None;
    'detect: for line in first_two_lines(data).into_iter().flatten() {
        if line.contains(&0) {
            break;
        }
        let line = &line[line
            .iter()
            .take_while(|&&c| matches!(c, b' ' | b'\t' | 12))
            .count()..];
        if line.is_empty() {
            continue;
        }
        if !line.starts_with(b"#") {
            break;
        }
        for i in memchr::memmem::find_iter(line, b"coding") {
            let rest = &line[i + 6..];
            if !matches!(rest.first(), Some(b':' | b'=')) {
                continue;
            }
            let rest = &rest[1 + rest[1..]
                .iter()
                .take_while(|&&c| matches!(c, b' ' | b'\t'))
                .count()..];
            let n = rest
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || b"-_.".contains(c))
                .count();
            if n > 0 {
                if let Ok(found) = str::from_utf8(&rest[..n]) {
                    label = Some(found);
                }
                break 'detect;
            }
        }
    }
    let Some(label) = label else {
        return SkipSource::Text(String::from_utf8_lossy(data));
    };
    if bom {
        return SkipSource::Text(String::from_utf8_lossy(data));
    }
    let normal = label[..label.len().min(12)]
        .to_ascii_lowercase()
        .replace('_', "-");
    let full = label.to_ascii_lowercase().replace('_', "-");
    let family =
        |s: &str| normal == s || normal.strip_prefix(s).is_some_and(|r| r.starts_with('-'));
    if family("utf-8") || matches!(full.as_str(), "utf8" | "utf" | "ascii" | "us-ascii") {
        return SkipSource::Text(String::from_utf8_lossy(data));
    }
    if ["latin-1", "iso-8859-1", "iso-latin-1"]
        .into_iter()
        .any(family)
        || matches!(
            full.as_str(),
            "latin1" | "iso8859-1" | "l1" | "latin" | "cp819"
        )
    {
        return SkipSource::Text(Cow::Owned(data.iter().copied().map(char::from).collect()));
    }
    if matches!(full.as_str(), "cp1252" | "windows-1252") {
        if data
            .iter()
            .any(|c| matches!(c, 0x81 | 0x8d | 0x8f | 0x90 | 0x9d))
        {
            return SkipSource::Text(String::from_utf8_lossy(data));
        }
        if let Some(decoded) = encoding_rs::WINDOWS_1252
            .decode_without_bom_handling_and_without_replacement(data)
        {
            return SkipSource::Text(decoded);
        }
        return SkipSource::Text(String::from_utf8_lossy(data));
    }
    SkipSource::UnsupportedCookie
}

fn string_parts<'a>(t: &Token<'a>) -> Option<(&'a str, &'a str)> {
    if t.kind != Kind::Str {
        return None;
    }
    let first = t.raw.find(['\'', '"'])?;
    let prefix = &t.raw[..first];
    let quoted = &t.raw[first..];
    let width = if quoted.starts_with("\"\"\"") || quoted.starts_with("'''") {
        3
    } else {
        1
    };
    let inner = quoted.get(width..quoted.len().checked_sub(width)?)?;
    Some((prefix, inner))
}

/// Decode constant (possibly adjacent) text literals. A non-constant argument
/// stays unresolved, including bytes, interpolation and name expressions.
pub(super) fn literal(mut tokens: &[Token]) -> Option<String> {
    while let [open, inner @ .., close] = tokens
        && open.raw == "("
        && close.raw == ")"
    {
        tokens = inner;
    }
    let mut result = String::new();
    for t in tokens {
        let (prefix, inner) = string_parts(t)?;
        if prefix.contains(['b', 'B']) {
            return None;
        }
        if prefix.contains(['r', 'R']) {
            result.push_str(inner);
            continue;
        }
        let mut chars = inner.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch != '\\' {
                result.push(ch);
                continue;
            }
            let esc = chars.next()?;
            result.push(match esc {
                '\n' => continue,
                't' => '\t',
                'r' => '\r',
                'n' => '\n',
                'b' => '\x08',
                'a' => '\x07',
                'v' => '\x0b',
                'f' => '\x0c',
                '\\' | '\'' | '"' => esc,
                'x' | 'u' | 'U' => {
                    let n = match esc {
                        'x' => 2,
                        'u' => 4,
                        _ => 8,
                    };
                    let code =
                        (0..n).try_fold(0u32, |v, _| Some(v * 16 + chars.next()?.to_digit(16)?))?;
                    char::from_u32(code)?
                }
                '0'..='7' => {
                    let mut code = esc.to_digit(8)?;
                    for _ in 0..2 {
                        let Some(d) = chars.next_if(|c| c.is_digit(8)) else {
                            break;
                        };
                        code = code * 8 + d.to_digit(8)?;
                    }
                    char::from_u32(code)?
                }
                _ => return None,
            });
        }
    }
    (!tokens.is_empty()).then_some(result)
}

fn zero(t: &Token) -> bool {
    if t.kind != Kind::Number {
        return false;
    }
    let value = t.raw.replace('_', "");
    if matches!(
        value.as_bytes(),
        [b'0', b'x' | b'X' | b'o' | b'O' | b'b' | b'B', ..]
    ) {
        return value[2..].bytes().all(|b| b == b'0');
    }
    value.trim_end_matches(['j', 'J']).parse::<f64>() == Ok(0.0)
}

fn empty_string(t: &Token) -> bool {
    string_parts(t).is_some_and(|(prefix, inner)| {
        inner.is_empty()
            || !prefix.contains(['r', 'R']) && inner.trim_start_matches("\\\n").is_empty()
    })
}

pub(super) fn from_list(mut list: &[Token]) -> Option<Vec<String>> {
    // A single parenthesized value without a comma is not a tuple.
    while let [open, inner @ .., close] = list
        && open.raw == "("
        && close.raw == ")"
        && !inner.is_empty()
        && items(inner).nth(1).is_none()
    {
        list = inner;
    }
    if matches!(list, [v] if matches!(v.raw, "False" | "None") || zero(v))
        || !list.is_empty() && list.iter().all(empty_string)
    {
        return Some(vec![]);
    }
    let [open, inner @ .., close] = list else {
        return None;
    };
    match (open.raw, close.raw) {
        ("[", "]") | ("(", ")") => {}
        ("{", "}") if !inner.is_empty() => {}
        _ => return None,
    }
    let mut seen = rustc_hash::FxHashSet::default();
    let mut children = Vec::new();
    for item in items(inner).filter(|v| !v.is_empty()) {
        let child = literal(item)?;
        if seen.insert(child.clone()) {
            children.push(child);
        }
    }
    Some(children)
}
