#![forbid(unsafe_code)]
//! PowerShell lexer character classes, keyword tables, backtick decoder, and token matchers.

pub(crate) use crate::cfamily::tokens::is_unicode_white_space as is_ws;
use crate::cfamily::unicode_tables::{in_ranges, is_py_non_ascii_alpha};

#[cfg(test)]
thread_local! {
    /// Steps in PowerShell lexing and flow analysis, so tests check scaling without a clock.
    pub(crate) static WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn work(n: usize) {
    #[cfg(test)]
    WORK.set(WORK.get() + n as u64);
    #[cfg(not(test))]
    let _ = n;
}

const PY_NON_ASCII_ND: &[(u32, u32)] = &[
    (0x0660, 0x0669), (0x06f0, 0x06f9), (0x07c0, 0x07c9), (0x0966, 0x096f), (0x09e6, 0x09ef),
    (0x0a66, 0x0a6f), (0x0ae6, 0x0aef), (0x0b66, 0x0b6f), (0x0be6, 0x0bef), (0x0c66, 0x0c6f),
    (0x0ce6, 0x0cef), (0x0d66, 0x0d6f), (0x0de6, 0x0def), (0x0e50, 0x0e59), (0x0ed0, 0x0ed9),
    (0x0f20, 0x0f29), (0x1040, 0x1049), (0x1090, 0x1099), (0x17e0, 0x17e9), (0x1810, 0x1819),
    (0x1946, 0x194f), (0x19d0, 0x19d9), (0x1a80, 0x1a89), (0x1a90, 0x1a99), (0x1b50, 0x1b59),
    (0x1bb0, 0x1bb9), (0x1c40, 0x1c49), (0x1c50, 0x1c59), (0xa620, 0xa629), (0xa8d0, 0xa8d9),
    (0xa900, 0xa909), (0xa9d0, 0xa9d9), (0xa9f0, 0xa9f9), (0xaa50, 0xaa59), (0xabf0, 0xabf9),
    (0xff10, 0xff19), (0x104a0, 0x104a9), (0x10d30, 0x10d39), (0x10d40, 0x10d49), (0x11066, 0x1106f),
    (0x110f0, 0x110f9), (0x11136, 0x1113f), (0x111d0, 0x111d9), (0x112f0, 0x112f9), (0x11450, 0x11459),
    (0x114d0, 0x114d9), (0x11650, 0x11659), (0x116c0, 0x116c9), (0x116d0, 0x116e3), (0x11730, 0x11739),
    (0x118e0, 0x118e9), (0x11950, 0x11959), (0x11bf0, 0x11bf9), (0x11c50, 0x11c59), (0x11d50, 0x11d59),
    (0x11da0, 0x11da9), (0x11f50, 0x11f59), (0x16130, 0x16139), (0x16a60, 0x16a69), (0x16ac0, 0x16ac9),
    (0x16b50, 0x16b59), (0x16d70, 0x16d79), (0x1ccf0, 0x1ccf9), (0x1d7ce, 0x1d7ff), (0x1e140, 0x1e149),
    (0x1e2f0, 0x1e2f9), (0x1e4f0, 0x1e4f9), (0x1e5f1, 0x1e5fa), (0x1e950, 0x1e959), (0x1fbf0, 0x1fbf9),
];

#[inline]
fn is_py_non_ascii_nd(ch: char) -> bool {
    in_ranges(ch as u32, PY_NON_ASCII_ND)
}

#[inline]
pub(crate) fn is_alpha_char(c: char) -> bool {
    c.is_ascii_alphabetic() || (!c.is_ascii() && is_py_non_ascii_alpha(c))
}

#[inline]
pub(crate) fn is_word_char(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_alphanumeric() || c == '_'
    } else {
        is_py_non_ascii_alpha(c) || is_py_non_ascii_nd(c)
    }
}

pub fn py_lower(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
        } else if is_py_non_ascii_alpha(c) || matches!(c as u32, 0x2160..=0x216F | 0x24B6..=0x24CF) {
            for lc in c.to_lowercase() {
                out.push(lc);
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub(crate) fn is_sq(c: char) -> bool {
    matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}')
}

pub(crate) fn is_dq(c: char) -> bool {
    matches!(c, '"' | '\u{201c}' | '\u{201d}' | '\u{201e}')
}

pub fn is_dash(c: char) -> bool {
    matches!(c, '-' | '\u{2013}' | '\u{2014}' | '\u{2015}')
}

pub(crate) fn is_term(c: char) -> bool {
    is_ws(c) || matches!(c, ';' | '|' | '&' | '(' | ')' | '{' | '}' | ',')
}

pub(crate) fn decode_backtick(s: &str, i: usize) -> (Option<char>, usize) {
    let b = s.as_bytes();
    if i + 1 >= b.len() {
        return (None, b.len());
    }
    if b[i + 1] == b'u' && b.get(i + 2) == Some(&b'{') {
        let mut j = i + 3;
        let lim = (i + 9).min(b.len());
        while j < lim && b[j].is_ascii_hexdigit() {
            j += 1;
        }
        if j > i + 3 && b.get(j) == Some(&b'}')
            && let Ok(cp) = u32::from_str_radix(&s[i + 3..j], 16)
            && let Some(ch) = char::from_u32(cp)
        {
            return (Some(ch), j + 1);
        }
    }
    let ch = s[i + 1..].chars().next().expect("in bounds");
    (Some(ch), i + 1 + ch.len_utf8())
}

pub(crate) fn unescape_backticks(text: &str) -> String {
    if !text.contains('`') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let ch = text[i..].chars().next().expect("in bounds");
        if ch == '`' && i + 1 < text.len() {
            let (dec, nxt) = decode_backtick(text, i);
            if let Some(c) = dec {
                out.push(c);
            }
            i = nxt;
        } else {
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

pub fn unescape_var_name(raw_name: &str) -> String {
    let inner = raw_name.strip_prefix('{').and_then(|s| s.strip_suffix('}')).unwrap_or(raw_name);
    py_lower(&unescape_backticks(inner))
}

pub(crate) fn is_kw(w: &str) -> bool {
    matches!(
        w,
        "if" | "elseif"
            | "else"
            | "foreach"
            | "for"
            | "while"
            | "do"
            | "until"
            | "switch"
            | "function"
            | "filter"
            | "workflow"
            | "param"
            | "begin"
            | "process"
            | "end"
            | "dynamicparam"
            | "clean"
            | "try"
            | "catch"
            | "finally"
            | "trap"
            | "return"
            | "throw"
            | "exit"
            | "break"
            | "continue"
            | "in"
            | "class"
            | "enum"
            | "using"
            | "data"
            | "static"
            | "hidden"
    )
}

pub(crate) fn is_val_kw(w: &str) -> bool {
    matches!(w, "return" | "throw" | "exit")
}

pub(crate) fn is_cmd_head_kw(w: &str) -> bool {
    matches!(w, "function" | "filter" | "workflow" | "using" | "class" | "enum" | "in")
}

pub(crate) fn match_var<'a>(
    s: &'a str,
    start: usize,
    no_close_brace: &mut usize,
) -> Option<(usize, &'a str)> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let p = start + 1;
    if p >= bytes.len() {
        return None;
    }
    if bytes[p] == b'{' {
        if start >= *no_close_brace {
            return None;
        }
        let mut q = p + 1;
        while q < s.len() {
            work(1);
            let ch = s[q..].chars().next()?;
            if ch == '`' {
                if q + 1 >= s.len() {
                    *no_close_brace = start;
                    return None;
                }
                q = decode_backtick(s, q).1;
                continue;
            }
            if ch == '}' {
                return Some((q + 1, &s[p..q + 1]));
            }
            q += ch.len_utf8();
        }
        *no_close_brace = start;
        return None;
    }
    let mut r = p;
    while r < bytes.len() {
        let mut q = r;
        while q < bytes.len()
            && (bytes[q].is_ascii_alphanumeric() || bytes[q] == b'_' || bytes[q] == b'?')
        {
            q += 1;
        }
        if q > r
            && bytes.get(q) == Some(&b':')
            && bytes.get(q + 1) != Some(&b':')
            && s[q + 1..].chars().next().is_some_and(|ch| is_word_char(ch) || ch == '?')
        {
            r = q + 1;
        } else {
            break;
        }
    }
    let mut end = r;
    while let Some(ch) = s[end..].chars().next() {
        if is_word_char(ch) || ch == '?' {
            end += ch.len_utf8();
        } else {
            break;
        }
    }
    if end > r {
        return Some((end, &s[p..end]));
    }
    if r == p && matches!(bytes[p], b'$' | b'^' | b'?') {
        return Some((p + 1, &s[p..p + 1]));
    }
    None
}

pub(crate) fn match_num(s: &str, start: usize) -> Option<usize> {
    let b = s.as_bytes();
    if start >= b.len() {
        return None;
    }
    let mut p = start;
    if b.get(p) == Some(&b'0')
        && matches!(b.get(p + 1), Some(b'x' | b'X'))
        && b.get(p + 2).is_some_and(u8::is_ascii_hexdigit)
    {
        p += 2;
        while p < b.len() && b[p].is_ascii_hexdigit() {
            p += 1;
        }
    } else if b.get(p) == Some(&b'0')
        && matches!(b.get(p + 1), Some(b'b' | b'B'))
        && matches!(b.get(p + 2), Some(b'0' | b'1'))
    {
        p += 2;
        while p < b.len() && matches!(b[p], b'0' | b'1') {
            p += 1;
        }
    } else if b[p].is_ascii_digit() {
        while p < b.len() && b[p].is_ascii_digit() {
            p += 1;
        }
        if b.get(p) == Some(&b'.') && b.get(p + 1) != Some(&b'.') {
            p += 1;
            while p < b.len() && b[p].is_ascii_digit() {
                p += 1;
            }
        }
        if matches!(b.get(p), Some(b'e' | b'E')) {
            let mut q = p + 1 + usize::from(matches!(b.get(p + 1), Some(b'+' | b'-')));
            if q < b.len() && b[q].is_ascii_digit() {
                while q < b.len() && b[q].is_ascii_digit() {
                    q += 1;
                }
                p = q;
            }
        }
    } else {
        return None;
    }
    if matches!(b.get(p), Some(b'u' | b'U')) {
        p += 1;
        if matches!(
            b.get(p),
            Some(b'l' | b's' | b'y' | b'n' | b'L' | b'S' | b'Y' | b'N')
        ) {
            p += 1;
        }
    } else if matches!(
        b.get(p),
        Some(b'l' | b's' | b'y' | b'n' | b'L' | b'S' | b'Y' | b'N' | b'd' | b'D')
    ) {
        p += 1;
    }
    if matches!(
        b.get(p),
        Some(b'k' | b'm' | b'g' | b't' | b'p' | b'K' | b'M' | b'G' | b'T' | b'P')
    ) && matches!(b.get(p + 1), Some(b'b' | b'B'))
    {
        p += 2;
    }
    Some(p)
}

pub(crate) fn match_redir(s: &str, start: usize) -> Option<usize> {
    let b = s.as_bytes();
    if start >= b.len() {
        return None;
    }
    if b[start] == b'<' {
        return Some(start + 1);
    }
    let mut p = start + usize::from(b[start].is_ascii_digit() || b[start] == b'*');
    if b.get(p) != Some(&b'>') {
        return None;
    }
    p += 1 + usize::from(b.get(p + 1) == Some(&b'>'));
    if b.get(p) == Some(&b'&') && b.get(p + 1).is_some_and(u8::is_ascii_digit) {
        p += 2;
    }
    Some(p)
}

pub(crate) fn match_assign(s: &str, start: usize) -> Option<usize> {
    let b = s.as_bytes();
    let &first = b.get(start)?;
    if matches!(first, b'-' | b'+' | b'*' | b'/' | b'%' | b'?') {
        if b.get(start + 1) == Some(&b'=') && b.get(start + 2) != Some(&b'=') {
            return Some(start + 2);
        }
        if b.get(start + 1) == Some(&b'?')
            && b.get(start + 2) == Some(&b'=')
            && b.get(start + 3) != Some(&b'=')
        {
            return Some(start + 3);
        }
        return None;
    }
    if first == b'=' && b.get(start + 1) != Some(&b'=') {
        return Some(start + 1);
    }
    None
}

pub fn count_lines(text: &str) -> u32 {
    if text.is_empty() {
        return 0;
    }
    text.as_bytes().iter().filter(|&&b| b == b'\n').count() as u32
        + u32::from(!text.ends_with('\n'))
}
