#![forbid(unsafe_code)]

//! `memchr3`-accelerated C-family, Rust, and WGSL lexers over 32-byte zero-padded buffers.

use crate::cfamily::unicode_tables::{
    is_js_non_ascii_cont_cat, is_py_non_ascii_alpha, is_py_non_ascii_digit,
    is_py_non_ascii_ident_extra, is_py_non_ascii_numeric,
};
use std::borrow::Cow;
use memchr::{memchr, memchr2, memchr3, memchr_iter};
use rustc_hash::FxHashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokKind {
    Ident,
    RawIdent,
    Num,
    Str,
    Char,
    Regex,
    Op,
    Comment,
    Preproc,
    Eof,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum JsRole {
    #[default]
    None,
    ExprColon,
    Hole,
    TypeClose,
    JsxClose,
    NonNull,
    TypeWord,
    Expression,
    Object,
    ExprClose,
    ControlClose,
    JsxAttr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tok {
    pub kind: TokKind,
    pub start: usize,
    pub end: usize,
    pub line: u32,
    pub js_role: JsRole,
    pub hidden_raw: bool,
}

impl Tok {
    #[inline]
    pub fn raw<'a>(&self, src: &'a str) -> &'a str {
        if self.hidden_raw { "" } else { &src[self.start..self.end] }
    }

    #[inline]
    pub fn slice<'a>(&self, src: &'a str) -> &'a str {
        &src[self.start..self.end]
    }
}

/// Padded UTF-8 text buffer guaranteeing at least 32 trailing zero bytes after `text.len()`.
pub struct PaddedText {
    buf: Vec<u8>,
    len: usize,
}

impl PaddedText {
    pub fn from_string(mut s: String) -> Self {
        let len = s.len();
        s.reserve(32);
        let mut buf = s.into_bytes();
        buf.resize(len + 32, 0);
        Self { buf, len }
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    #[inline]
    pub fn padded(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[inline]
pub fn count_newlines(bytes: &[u8]) -> u32 {
    memchr_iter(b'\n', bytes).count() as u32
}

#[inline]
pub fn py_is_alpha(ch: char) -> bool {
    if ch.is_ascii() { ch.is_ascii_alphabetic() } else { is_py_non_ascii_alpha(ch) }
}

#[inline]
pub fn py_is_digit(ch: char) -> bool {
    if ch.is_ascii() { ch.is_ascii_digit() } else { is_py_non_ascii_digit(ch) }
}

#[inline]
pub fn py_is_alnum(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric()
    } else {
        is_py_non_ascii_alpha(ch) || is_py_non_ascii_numeric(ch)
    }
}

#[inline]
pub fn py_is_space(ch: char) -> bool {
    if ch.is_ascii() {
        matches!(ch as u8, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
    } else {
        ch.is_whitespace() || ch == '\u{0085}'
    }
}

#[inline]
pub fn js_ident_start(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphabetic() || matches!(ch, '_' | '$')
    } else {
        matches!(ch, '\u{309b}' | '\u{309c}') || is_py_non_ascii_alpha(ch) || is_py_non_ascii_ident_extra(ch)
    }
}

#[inline]
pub(crate) fn next_char(src: &str, i: usize) -> (char, usize) {
    let b = src.as_bytes()[i];
    if b < 0x80 {
        (b as char, 1)
    } else {
        let ch = src[i..].chars().next().unwrap_or('\0');
        (ch, ch.len_utf8())
    }
}

#[inline]
pub(crate) fn prev_char(src: &str, i: usize) -> char {
    if i == 0 {
        return '\0';
    }
    let b = src.as_bytes()[i - 1];
    if b < 0x80 {
        b as char
    } else {
        src[..i].chars().next_back().unwrap_or('\0')
    }
}

#[inline]
pub(crate) fn is_line_sep_u2028_u2029(pad: &[u8], i: usize) -> bool {
    pad[i] == 0xE2 && pad[i + 1] == 0x80 && (pad[i + 2] == 0xA8 || pad[i + 2] == 0xA9)
}

#[inline]
pub(crate) fn is_nel_u0085(pad: &[u8], i: usize) -> bool {
    pad[i] == 0xC2 && pad[i + 1] == 0x85
}

pub fn has_wgsl_break(src: &str, start: usize, end: usize) -> bool {
    let b = src.as_bytes();
    let mut i = start;
    while i < end {
        let c = b[i];
        if matches!(c, b'\n' | b'\r' | 0x0b | 0x0c) {
            return true;
        }
        if c == 0xC2 && i + 1 < end && b[i + 1] == 0x85 {
            return true;
        }
        if c == 0xE2 && i + 2 < end && b[i + 1] == 0x80 && (b[i + 2] == 0xA8 || b[i + 2] == 0xA9) {
            return true;
        }
        i += 1;
    }
    false
}

pub(crate) fn has_js_line_break(src: &str, pad: &[u8], start: usize, end: usize) -> bool {
    let mut p = start;
    while p < end {
        let Some(rel) = memchr3(b'\n', b'\r', 0xE2, &src.as_bytes()[p..end]) else {
            return false;
        };
        let pos = p + rel;
        if pad[pos] == b'\n' || pad[pos] == b'\r' || is_line_sep_u2028_u2029(pad, pos) {
            return true;
        }
        p = pos + 1;
    }
    false
}

pub fn block_comment_span(pad: &[u8], n: usize, i: usize, nested: bool) -> (usize, bool) {
    if !nested {
        let mut p = i + 2;
        while p < n {
            let Some(rel) = memchr(b'*', &pad[p..n]) else {
                return (n, false);
            };
            let pos = p + rel;
            if pos + 1 < n && pad[pos + 1] == b'/' {
                return (pos + 2, true);
            }
            p = pos + 1;
        }
        return (n, false);
    }
    let mut j = i + 2;
    let mut depth: u32 = 1;
    while j < n && depth > 0 {
        let Some(rel) = memchr2(b'/', b'*', &pad[j..n]) else {
            return (n, false);
        };
        let pos = j + rel;
        if pos + 1 < n && pad[pos] == b'*' && pad[pos + 1] == b'/' {
            depth -= 1;
            j = pos + 2;
        } else if pos + 1 < n && pad[pos] == b'/' && pad[pos + 1] == b'*' {
            depth += 1;
            j = pos + 2;
        } else {
            j = pos + 1;
        }
    }
    (j, depth == 0)
}

pub fn block_comment_end(pad: &[u8], n: usize, i: usize, nested: bool) -> usize {
    block_comment_span(pad, n, i, nested).0
}

pub(crate) fn scan_quoted(pad: &[u8], n: usize, quote_idx: usize, quote_ch: u8, line: u32) -> (usize, u32) {
    quoted(pad, n, quote_idx, quote_ch, line, false)
}

fn quoted(pad: &[u8], n: usize, quote_idx: usize, quote_ch: u8, mut line: u32, splice: bool) -> (usize, u32) {
    let mut j = quote_idx + 1;
    while j < n {
        let Some(rel) = memchr3(quote_ch, b'\\', b'\n', &pad[j..n]) else {
            return (n, line);
        };
        let pos = j + rel;
        let b = pad[pos];
        if b == b'\\' {
            if let Some(next) = splice_end(&pad[..n], pos, splice) {
                line += 1;
                j = next;
                continue;
            }
            j = (pos + 2).min(n);
        } else if b == quote_ch {
            return (pos + 1, line);
        } else {
            // b == b'\n' -> stop_at_newline = true
            return (pos, line);
        }
    }
    (n, line)
}

pub(crate) fn js_regex_span(src: &str, pad: &[u8], n: usize, slash_idx: usize) -> (usize, bool) {
    let mut j = slash_idx + 1;
    let mut in_class = false;
    while j < n {
        let b = pad[j];
        if b == b'\n' || b == b'\r' {
            break;
        }
        if b == b'\\' {
            j += 1;
            if j == n || pad[j] == b'\n' || pad[j] == b'\r' {
                break;
            }
            let (_, w) = next_char(src, j);
            j += w;
            continue;
        }
        if b == b'[' {
            in_class = true;
            j += 1;
        } else if b == b']' {
            in_class = false;
            j += 1;
        } else if b == b'/' && !in_class {
            j += 1;
            while j < n {
                let (ch, w) = next_char(src, j);
                if py_is_alpha(ch) {
                    j += w;
                } else {
                    break;
                }
            }
            return (j, true);
        } else {
            let (_, w) = next_char(src, j);
            j += w;
        }
    }
    (j, false)
}

pub(crate) fn template_segment(pad: &[u8], n: usize, mut j: usize) -> (usize, bool) {
    while j < n {
        let Some(rel) = memchr3(b'`', b'\\', b'$', &pad[j..n]) else {
            return (n, false);
        };
        let pos = j + rel;
        let b = pad[pos];
        if b == b'\\' {
            j = (pos + 2).min(n);
        } else if b == b'$' {
            if pos + 1 < n && pad[pos + 1] == b'{' {
                return (pos + 2, true);
            }
            j = pos + 1;
        } else {
            return (pos + 1, false);
        }
    }
    (n, false)
}

pub(crate) fn probe_template_end(src: &str, pad: &[u8], n: usize, start: usize, fuel: &mut i64) -> Option<usize> {
    let mut stack: Vec<u32> = vec![0];
    let mut j = start + 1;
    *fuel -= 1;
    let mut prev: u8 = 0;
    while !stack.is_empty() && j < n && *fuel >= 0 {
        let pos = j;
        if *stack.last().unwrap() == 0 {
            let (end, opened) = template_segment(pad, n, j);
            j = end;
            if opened {
                *stack.last_mut().unwrap() = 1;
                prev = b'{';
            } else {
                stack.pop();
                prev = b'`';
            }
        } else {
            let b = pad[j];
            j += 1;
            if b == b'\'' || b == b'"' {
                let (end, _) = scan_quoted(pad, n, pos, b, 1);
                j = end;
            } else if b == b'/' && pos + 1 < n && pad[pos + 1] == b'/' {
                let end = memchr(b'\n', &pad[pos + 2..n]).map_or(n, |r| pos + 2 + r);
                j = end;
                *fuel -= (j - pos) as i64;
                continue;
            } else if b == b'/' && pos + 1 < n && pad[pos + 1] == b'*' {
                j = block_comment_end(pad, n, pos, false);
                *fuel -= (j - pos) as i64;
                continue;
            } else if b == b'/' && matches!(prev, b'(' | b'{' | b'[' | b',' | b';' | b'=' | b':' | b'?' | b'!' | b'&' | b'|') {
                let (end, closed) = js_regex_span(src, pad, n, pos);
                if closed {
                    j = end;
                } else {
                    *fuel -= (end - j) as i64;
                }
            } else if b == b'`' {
                stack.push(0);
            } else if b == b'{' {
                *stack.last_mut().unwrap() += 1;
            } else if b == b'}' {
                *stack.last_mut().unwrap() -= 1;
            }
            if !b.is_ascii_whitespace() {
                prev = b;
            }
        }
        *fuel -= (j - pos) as i64;
    }
    if *fuel >= 0 { Some(j) } else { None }
}

#[derive(Clone, Copy)]
pub(crate) enum LineBreakMode {
    LfOnly,
    LineComment,   // \n \u2028 \u2029
    CsLineComment, // \n \u0085 \u2028 \u2029
    Wgsl,          // \n \r \v \f \u0085 \u2028 \u2029
}

pub(crate) fn line_end(pad: &[u8], n: usize, mut j: usize, splice: bool, mode: LineBreakMode) -> usize {
    loop {
        let nl = match mode {
            LineBreakMode::LfOnly => memchr(b'\n', &pad[j..n]).map(|r| j + r),
            LineBreakMode::LineComment => {
                let mut p = j;
                let mut found = None;
                while p < n {
                    let Some(rel) = memchr2(b'\n', 0xE2, &pad[p..n]) else { break };
                    let pos = p + rel;
                    if pad[pos] == b'\n' || is_line_sep_u2028_u2029(pad, pos) {
                        found = Some(pos);
                        break;
                    }
                    p = pos + 1;
                }
                found
            }
            LineBreakMode::CsLineComment => {
                let mut p = j;
                let mut found = None;
                while p < n {
                    let Some(rel) = memchr3(b'\n', 0xC2, 0xE2, &pad[p..n]) else { break };
                    let pos = p + rel;
                    if pad[pos] == b'\n' || is_nel_u0085(pad, pos) || is_line_sep_u2028_u2029(pad, pos) {
                        found = Some(pos);
                        break;
                    }
                    p = pos + 1;
                }
                found
            }
            LineBreakMode::Wgsl => {
                let mut p = j;
                let mut found = None;
                while p < n {
                    let c = pad[p];
                    if matches!(c, b'\n' | b'\r' | 0x0b | 0x0c)
                        || is_nel_u0085(pad, p)
                        || is_line_sep_u2028_u2029(pad, p)
                    {
                        found = Some(p);
                        break;
                    }
                    p += 1;
                }
                found
            }
        };
        let Some(nl) = nl else { return n };
        if !splice || pad[nl] != b'\n' {
            return nl;
        }
        let mut k = nl - usize::from(nl > j && pad[nl - 1] == b'\r');
        while k > j && splice_space(pad[k - 1]) {
            k -= 1;
        }
        if k == j || pad[k - 1] != b'\\' {
            return nl;
        }
        j = nl + 1;
    }
}

pub(crate) fn scan_cpp_raw_string(pad: &[u8], n: usize, i: usize) -> Option<usize> {
    let r_idx = if pad[i] == b'R' && pad[i + 1] == b'"' {
        i
    } else if pad[i] == b'u' && pad[i + 1] == b'8' && pad[i + 2] == b'R' && pad[i + 3] == b'"' {
        i + 2
    } else if matches!(pad[i], b'u' | b'U' | b'L') && pad[i + 1] == b'R' && pad[i + 2] == b'"' {
        i + 1
    } else {
        return None;
    };
    let start = r_idx + 2;
    let lim = (start + 17).min(n);
    let paren = memchr(b'(', &pad[start..lim])? + start;
    let delim = &pad[start..paren];
    if delim.iter().any(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b'\\')) {
        return None;
    }
    let mut p = paren + 1;
    while p < n {
        let Some(rel) = memchr(b')', &pad[p..n]) else {
            return Some(n);
        };
        let pos = p + rel;
        let after = pos + 1 + delim.len();
        if after < n && &pad[pos + 1..after] == delim && pad[after] == b'"' {
            return Some(after + 1);
        }
        p = pos + 1;
    }
    Some(n)
}

fn splice_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | 0x0b | 0x0c)
}

pub(super) fn splice_end(bytes: &[u8], slash: usize, spaces: bool) -> Option<usize> {
    let mut k = slash + 1;
    while spaces && bytes.get(k).is_some_and(|&b| splice_space(b)) {
        k += 1;
    }
    k += usize::from(bytes.get(k) == Some(&b'\r'));
    (bytes.get(k) == Some(&b'\n')).then_some(k + 1)
}

fn skip_splices(bytes: &[u8], mut i: usize) -> usize {
    while bytes.get(i) == Some(&b'\\') && let Some(next) = splice_end(bytes, i, true) {
        i = next;
    }
    i
}

pub(crate) fn scan_preproc_line(src: &str, pad: &[u8], n: usize, i: usize, line: u32, splice: bool, cpp: bool) -> (usize, u32) {
    if !splice {
        let end = line_end(pad, n, i + 1, false, LineBreakMode::LfOnly);
        return (end, line);
    }
    let mut j = i + 1;
    // Only # and #include can consume multiline trivia. Track the unmatched suffix once.
    let mut head = Some("include");
    'directive: loop {
        j = skip_splices(&pad[..n], j);
        if j >= n || pad[j] == b'\n' {
            break;
        }
        let b = pad[j];
        let before_operand = matches!(head, Some("include" | ""));
        if b == b'/' {
            let next = skip_splices(&pad[..n], j + 1);
            if pad[next] == b'/' {
                j = line_end(pad, n, next + 1, true, LineBreakMode::LineComment);
                break;
            }
            if pad[next] == b'*' {
                head = head.filter(|_| before_operand);
                let mut k = next + 1;
                loop {
                    k = skip_splices(&pad[..n], k);
                    if k >= n || (!before_operand && pad[k] == b'\n') {
                        break 'directive;
                    }
                    if pad[k] == b'*' {
                        let end = skip_splices(&pad[..n], k + 1);
                        if pad[end] == b'/' {
                            j = end + 1;
                            continue 'directive;
                        }
                    }
                    k += 1;
                }
            }
        }
        let (ch, width) = next_char(src, j);
        if !before_operand || !py_is_space(ch) {
            head = head.and_then(|suffix| suffix.strip_prefix(ch));
        }
        let prev_c = prev_char(src, j);
        let at_word_start = !(py_is_alnum(prev_c) || prev_c == '_');
        let mut ch_b = b;
        if at_word_start && matches!(ch_b, b'u' | b'U' | b'L') {
            if ch_b == b'u' && pad[j + 1] == b'8' && pad[j + 2] == b'\'' {
                j += 2;
                ch_b = b'\'';
            } else if pad[j + 1] == b'\'' {
                j += 1;
                ch_b = b'\'';
            }
        }
        if ch_b == b'"' || (ch_b == b'\'' && at_word_start) {
            let (end, end_line) = quoted(pad, n, j, ch_b, 0, true);
            if ch_b == b'"' {
                j = end;
                continue;
            }
            if end_line == 0 && end > j + 1 && pad[end - 1] == b'\'' {
                let mut esc = end - 2;
                while pad[esc] == b'\\' {
                    if esc == 0 {
                        break;
                    }
                    esc -= 1;
                }
                if (end - esc) % 2 == 0 {
                    j = end;
                    continue;
                }
            }
        }
        if cpp && matches!(ch_b, b'R' | b'u' | b'U' | b'L') && at_word_start
            && let Some(end) = scan_cpp_raw_string(pad, n, j) {
                j = end;
                continue;
            }
        j += width;
    }
    (j, line + count_newlines(&pad[i..j]))
}

pub(crate) fn scan_number(src: &str, pad: &[u8], n: usize, i: usize, strict_dot: bool, cpp_sep: bool) -> usize {
    let mut j = i;
    let mut mode: u8 = 0; // 0=dec, 1=hex, 2=bin, 3=oct
    let mut is_hex = false;
    if pad[i] == b'0' && i + 1 < n {
        match pad[i + 1] {
            b'x' | b'X' => {
                j += 2;
                mode = 1;
                is_hex = true;
            }
            b'b' | b'B' => {
                j += 2;
                mode = 2;
            }
            b'o' | b'O' => {
                j += 2;
                mode = 3;
            }
            _ => {}
        }
    }
    let in_digits = |b: u8, mode: u8| -> bool {
        match mode {
            0 => b.is_ascii_digit(),
            1 => b.is_ascii_hexdigit(),
            2 => b == b'0' || b == b'1',
            3 => matches!(b, b'0'..=b'7'),
            _ => false,
        }
    };
    let mut dot = false;
    while j < n {
        let b = pad[j];
        if in_digits(b, mode) || b == b'_' {
            j += 1;
        } else if b >= 0x80 && mode == 0 {
            let (ch, w) = next_char(src, j);
            if py_is_digit(ch) {
                j += w;
            } else {
                break;
            }
        } else if b == b'.' && !dot {
            let ok = if !strict_dot {
                true
            } else if j + 1 < n {
                if is_hex {
                    in_digits(pad[j + 1], 1)
                } else {
                    let (nc, _) = next_char(src, j + 1);
                    py_is_digit(nc)
                }
            } else {
                false
            };
            if ok {
                dot = true;
                j += 1;
            } else {
                break;
            }
        } else if cpp_sep && b == b'\'' && j + 1 < n && py_is_alnum(next_char(src, j + 1).0) {
            let (_, w) = next_char(src, j + 1);
            j += 1 + w;
        } else {
            break;
        }
    }
    if j < n && ((mode == 0 && matches!(pad[j], b'e' | b'E')) || (is_hex && matches!(pad[j], b'p' | b'P'))) {
        let mut digit = j + 1;
        if digit < n && matches!(pad[digit], b'+' | b'-') {
            digit += 1;
        }
        if digit < n {
            let (ch, w) = next_char(src, digit);
            if py_is_digit(ch) {
                j = digit + w;
            }
        }
    }
    while j < n {
        let b = pad[j];
        if b < 0x80 {
            if b.is_ascii_alphanumeric() || b == b'_' {
                j += 1;
            } else if cpp_sep && b == b'\'' && j + 1 < n && py_is_alnum(next_char(src, j + 1).0) {
                let (_, w) = next_char(src, j + 1);
                j += 1 + w;
            } else {
                break;
            }
        } else {
            let (ch, w) = next_char(src, j);
            if py_is_alnum(ch) {
                j += w;
            } else {
                break;
            }
        }
    }
    j
}

fn parse_js_unicode_escape(pad: &[u8], n: usize, i: usize) -> Option<(char, usize)> {
    if i + 2 >= n || pad[i] != b'\\' || pad[i + 1] != b'u' {
        return None;
    }
    if pad[i + 2] == b'{' {
        let mut j = i + 3;
        let mut val: u32 = 0;
        let mut digits = 0usize;
        while j < n && pad[j].is_ascii_hexdigit() {
            val = val.saturating_mul(16).saturating_add(hex_val(pad[j]));
            digits += 1;
            j += 1;
        }
        if digits > 0 && j < n && pad[j] == b'}' {
            let ch = if val <= 0x10FFFF { char::from_u32(val).unwrap_or('\0') } else { '\0' };
            return Some((ch, j + 1));
        }
        None
    } else if i + 6 <= n && pad[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit) {
        let val = (hex_val(pad[i + 2]) << 12)
            | (hex_val(pad[i + 3]) << 8)
            | (hex_val(pad[i + 4]) << 4)
            | hex_val(pad[i + 5]);
        let ch = char::from_u32(val).unwrap_or('\0');
        Some((ch, i + 6))
    } else {
        None
    }
}

#[inline]
pub(crate) fn hex_val(b: u8) -> u32 {
    match b {
        b'0'..=b'9' => (b - b'0') as u32,
        b'a'..=b'f' => (b - b'a' + 10) as u32,
        b'A'..=b'F' => (b - b'A' + 10) as u32,
        _ => 0,
    }
}

fn js_ident_continue_char(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'
    } else {
        js_ident_start(ch)
            || is_js_non_ascii_cont_cat(ch)
            || matches!(
                ch,
                '\u{00b7}' | '\u{0387}' | '\u{19da}' | '\u{200c}' | '\u{200d}' | '\u{30fb}' | '\u{ff65}'
                    | '\u{1369}'..='\u{1371}'
            )
    }
}

pub(crate) fn js_ident_continue_end(src: &str, pad: &[u8], n: usize, mut i: usize) -> usize {
    while i < n && (pad[i].is_ascii_alphanumeric() || pad[i] == b'_' || pad[i] == b'$') {
        i += 1;
    }
    while i < n {
        if pad[i] == b'\\' {
            if let Some((ch, end)) = parse_js_unicode_escape(pad, n, i)
                && ch != '\0' && js_ident_continue_char(ch) {
                    i = end;
                    continue;
                }
            break;
        }
        let (ch, w) = next_char(src, i);
        if !js_ident_continue_char(ch) {
            break;
        }
        i += w;
    }
    i
}

pub(crate) fn js_escaped_ident_end(src: &str, pad: &[u8], n: usize, i: usize) -> usize {
    if let Some((ch, end)) = parse_js_unicode_escape(pad, n, i)
        && ch != '\0' && js_ident_start(ch) {
            return js_ident_continue_end(src, pad, n, end);
        }
    i
}

fn cs_escape(src: &str) -> Option<(char, usize)> {
    let len = if src.starts_with("\\u") { 6 } else if src.starts_with("\\U") { 10 } else { return None };
    let hex = src.get(2..len)?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((char::from_u32(u32::from_str_radix(hex, 16).ok()?)?, len))
}

fn decode_identifier(raw: &str, cs: bool) -> Cow<'_, str> {
    if !raw.contains('\\') {
        return Cow::Borrowed(raw);
    }
    let mut name = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find('\\') {
        name.push_str(&rest[..i]);
        let tail = &rest[i..];
        let escape = if cs {
            cs_escape(tail)
        } else {
            parse_js_unicode_escape(tail.as_bytes(), tail.len(), 0)
        };
        if let Some((ch, len)) = escape {
            name.push(ch);
            rest = &tail[len..];
        } else {
            name.push('\\');
            rest = &tail[1..];
        }
    }
    name.push_str(rest);
    Cow::Owned(name)
}

pub fn js_identifier(raw: &str) -> Cow<'_, str> {
    decode_identifier(raw, false)
}

pub(crate) fn cs_identifier(raw: &str) -> Cow<'_, str> {
    decode_identifier(raw.strip_prefix('@').unwrap_or(raw), true)
}

pub(crate) fn cs_ident_end(src: &str, pad: &[u8], n: usize, i: usize) -> Option<usize> {
    let start = i + usize::from(pad[i] == b'@');
    let tail = &src[start..];
    let (ch, len) = if tail.starts_with('\\') {
        cs_escape(tail)?
    } else {
        let ch = tail.chars().next()?;
        (ch, ch.len_utf8())
    };
    (ch == '_' || py_is_alpha(ch)).then(|| ident_end(src, pad, n, start + len, 1))
}

pub(crate) fn ident_end(src: &str, pad: &[u8], n: usize, mut j: usize, dollar_mode: u8) -> usize {
    // dollar_mode: 0=none, 1=csharp ('"', '@"'), 2=kotlin ('"')
    while j < n {
        let b = pad[j];
        if b < 0x80 {
            if b == b'\\' && dollar_mode == 1 {
                let Some((ch, len)) = cs_escape(&src[j..]) else { break };
                if !py_is_alnum(ch) && ch != '_' && !is_js_non_ascii_cont_cat(ch) && !matches!(ch, '\u{200c}' | '\u{200d}') {
                    break;
                }
                j += len;
            } else if b == b'$' && dollar_mode != 0 {
                let mut end = j + 1;
                while end < n && pad[end] == b'$' {
                    end += 1;
                }
                let opener = pad[end] == b'"' || (dollar_mode == 1 && pad[end] == b'@' && pad[end + 1] == b'"');
                if opener {
                    break;
                }
                j = end;
            } else if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' {
                j += 1;
            } else {
                break;
            }
        } else {
            let (ch, w) = next_char(src, j);
            if py_is_alnum(ch) {
                j += w;
            } else {
                break;
            }
        }
    }
    j
}

pub(crate) fn kotlin_ident_end(pad: &[u8], n: usize, i: usize) -> usize {
    let j = memchr3(b'`', b'\r', b'\n', &pad[i + 1..n]).map_or(n, |r| i + 1 + r);
    if j < n && pad[j] == b'`' { j + 1 } else { j }
}

fn kotlin_string_start(pad: &[u8], n: usize, i: usize) -> (u8, usize, usize) {
    // Returns (quote_len: 0|1|3, arity, body_start)
    let mut j = i;
    while j < n && pad[j] == b'$' {
        j += 1;
    }
    let arity = (j - i).max(1);
    if pad[j] == b'"' && pad[j + 1] == b'"' && pad[j + 2] == b'"' {
        (3, arity, j + 3)
    } else if pad[j] == b'"' {
        (1, arity, j + 1)
    } else {
        (0, arity, j)
    }
}

pub(crate) fn scan_kotlin_string<F: FnMut(usize, usize, u32)>(
    pad: &[u8],
    n: usize,
    i: usize,
    line: u32,
    mut emit_comment: F,
) -> (usize, u32) {
    let (qlen, arity, mut j) = kotlin_string_start(pad, n, i);
    if qlen == 0 {
        return (i, line);
    }
    // delim: 0 = '}', 1 = '"', 3 = '"""'
    let mut stack: Vec<(u8, usize)> = vec![(qlen, arity)];
    let mut comment_end = i;
    let mut comment_line = line;
    while let Some(&(delim, cur_arity)) = stack.last() {
        if j >= n {
            break;
        }
        let b = pad[j];
        if delim == 0 {
            if b == b'{' {
                stack.push((0, 0));
                j += 1;
            } else if b == b'}' {
                stack.pop();
                j += 1;
            } else if b == b'"' || b == b'$' {
                let (ql, ar, nxt) = kotlin_string_start(pad, n, j);
                if ql != 0 {
                    stack.push((ql, ar));
                }
                j = nxt;
            } else if b == b'\'' {
                let (end, _) = scan_quoted(pad, n, j, b'\'', line);
                j = end;
            } else if b == b'`' {
                j = kotlin_ident_end(pad, n, j);
            } else if b == b'/' && (pad[j + 1] == b'/' || pad[j + 1] == b'*') {
                let end = if pad[j + 1] == b'/' {
                    memchr(b'\n', &pad[j + 2..n]).map_or(n, |r| j + 2 + r)
                } else {
                    block_comment_end(pad, n, j, true)
                };
                comment_line += count_newlines(&pad[comment_end..j]);
                emit_comment(j, end, comment_line);
                comment_line += count_newlines(&pad[j..end]);
                comment_end = end;
                j = end;
            } else {
                j += 1;
            }
        } else if b == b'$' {
            let mut k = j + 1;
            while k < n && pad[k] == b'$' {
                k += 1;
            }
            if k - j >= cur_arity && pad[k] == b'{' {
                stack.push((0, 0));
                k += 1;
            }
            j = k;
        } else if (delim == 3 && b == b'"' && pad[j + 1] == b'"' && pad[j + 2] == b'"')
            || (delim == 1 && b == b'"')
        {
            j += delim as usize;
            if delim == 3 {
                while j < n && pad[j] == b'"' {
                    j += 1;
                }
            }
            stack.pop();
        } else if delim == 1 {
            if b == b'\n' || b == b'\r' {
                stack.pop();
            } else if b == b'\\' && j + 1 < n && pad[j + 1] != b'\r' && pad[j + 1] != b'\n' {
                j += 2;
            } else {
                j += 1;
            }
        } else {
            j += 1;
        }
    }
    (j, line + count_newlines(&pad[i..j]))
}

#[derive(Clone, Copy)]
pub(crate) enum TmplBody {
    Js,
    Swift { quote_len: u8, hashes: usize, one_line: bool },
    CSharp { width: usize, arity: usize, verbatim: bool },
}

impl TmplBody {
    pub(crate) fn scan(self, pad: &[u8], n: usize, j: usize, line: u32) -> (usize, u32, Option<(u8, usize)>) {
        match self {
            TmplBody::Js => {
                let (end, opened) = template_segment(pad, n, j);
                let new_line = line + count_newlines(&pad[j..end]);
                (end, new_line, if opened { Some((b'}', 1)) } else { None })
            }
            TmplBody::Swift { quote_len, hashes, one_line } => {
                let start = j;
                let mut p = j;
                while p < n {
                    let b = pad[p];
                    if b == b'"' {
                        let q_ok = quote_len == 1 || (pad[p + 1] == b'"' && pad[p + 2] == b'"');
                        if q_ok && p + (quote_len as usize) + hashes <= n
                            && pad[p + quote_len as usize..p + quote_len as usize + hashes].iter().all(|&c| c == b'#')
                        {
                            p += quote_len as usize + hashes;
                            break;
                        }
                    }
                    if b == b'\\'
                        && p + 1 + hashes <= n
                        && pad[p + 1..p + 1 + hashes].iter().all(|&c| c == b'#')
                    {
                        p += 1 + hashes;
                        if p < n && pad[p] == b'(' {
                            return (p + 1, line + count_newlines(&pad[start..p]), Some((b')', 1)));
                        }
                        if p < n && pad[p] != b'\n' {
                            p += 1;
                        }
                    } else if b == b'\n' && one_line {
                        break;
                    } else {
                        p += 1;
                    }
                }
                (p, line + count_newlines(&pad[start..p]), None)
            }
            TmplBody::CSharp { width, arity, verbatim } => {
                let start = j;
                let raw = width > 1;
                let escaped = !raw && !verbatim;
                let mut p = j;
                while p < n {
                    let b = pad[p];
                    if b == b'"' {
                        if raw {
                            let mut end = p + 1;
                            while end < n && pad[end] == b'"' {
                                end += 1;
                            }
                            let closed = end - p >= width;
                            p = end;
                            if closed {
                                break;
                            }
                            continue;
                        }
                        if verbatim && pad[p + 1] == b'"' {
                            p += 2;
                            continue;
                        }
                        p += 1;
                        break;
                    } else if b == b'{' && arity > 0 {
                        let mut k = p + 1;
                        while k < n && pad[k] == b'{' {
                            k += 1;
                        }
                        let entered = if raw { k - p >= arity } else { (k - p) % 2 == 1 };
                        p = k;
                        if entered {
                            return (p, line + count_newlines(&pad[start..p]), Some((b'}', arity)));
                        }
                        continue;
                    } else if escaped {
                        if b == b'\r' || b == b'\n' {
                            break;
                        }
                        if b == b'\\' && p + 1 < n && pad[p + 1] != b'\r' && pad[p + 1] != b'\n' {
                            p += 1;
                        }
                    }
                    p += 1;
                }
                (p, line + count_newlines(&pad[start..p]), None)
            }
        }
    }
}

pub(crate) fn swift_body(pad: &[u8], n: usize, i: usize) -> Option<(TmplBody, usize, bool)> {
    let mut j = i;
    while j < n && pad[j] == b'#' {
        j += 1;
    }
    if pad[j] != b'"' {
        return None;
    }
    let quote_len: u8 = if pad[j + 1] == b'"' && pad[j + 2] == b'"' { 3 } else { 1 };
    let one_line = quote_len == 1;
    let body = TmplBody::Swift { quote_len, hashes: j - i, one_line };
    Some((body, j + quote_len as usize, one_line))
}

pub(crate) fn scan_swift_regex(pad: &[u8], n: usize, i: usize, absent: &mut FxHashSet<usize>) -> Option<usize> {
    let mut j = i;
    while j < n && pad[j] == b'#' {
        j += 1;
    }
    let width = j - i;
    if width == 0 || absent.contains(&width) || pad[j] != b'/' {
        return None;
    }
    j += 1;
    while j < n {
        if pad[j] == b'/' && j + 1 + width <= n && pad[j + 1..j + 1 + width].iter().all(|&c| c == b'#') {
            return Some(j + 1 + width);
        }
        j += if pad[j] == b'\\' { 2 } else { 1 };
    }
    absent.insert(width);
    None
}

pub(crate) fn csharp_body(pad: &[u8], n: usize, i: usize) -> Option<(TmplBody, usize)> {
    let mut verbatim = pad[i] == b'@';
    let dollars = if verbatim { i + 1 } else { i };
    let mut j = dollars;
    while j < n && pad[j] == b'$' {
        j += 1;
    }
    let arity = j - dollars;
    if !verbatim && arity > 0 && pad[j] == b'@' {
        verbatim = true;
        j += 1;
    }
    let mut q = j;
    while q < n && pad[q] == b'"' {
        q += 1;
    }
    if q == j {
        return None;
    }
    let width = if q - j >= 3 && !verbatim { q - j } else { 1 };
    Some((TmplBody::CSharp { width, arity, verbatim }, j + width))
}


pub(super) fn merge_wgsl_directive(src: &str, tokens: &[Tok], start: usize) -> Result<(Tok, usize), &'static str> {
    let first = tokens[start];
    let mut end = first.end;
    let mut name: &str = "";
    let mut depth: i32 = 0;
    let mut idx = start + 1;
    while idx < tokens.len() {
        let tok = tokens[idx];
        let raw = tok.raw(src);
        let continuation = name == "import" && raw == "{" && matches!(tokens[idx - 1].raw(src), "import" | "::");
        if depth == 0 && !continuation && has_wgsl_break(src, end, tok.start) {
            break;
        }
        if tok.kind != TokKind::Comment {
            if name.is_empty() {
                name = raw;
            } else if name == "import" {
                if raw == "{" {
                    depth += 1;
                    if depth > 64 {
                        return Err("import group depth exceeded");
                    }
                } else if raw == "}" {
                    depth -= 1;
                    if depth < 0 {
                        return Err("unmatched import brace");
                    }
                }
            }
        }
        end = tok.end;
        idx += 1;
        if depth == 0 && tok.kind == TokKind::Comment && has_wgsl_break(src, tok.start, tok.end) {
            break;
        }
    }
    if depth != 0 {
        return Err("unterminated import group");
    }
    Ok((
        Tok { kind: TokKind::Preproc, start: first.start, end, line: first.line, js_role: JsRole::None, hidden_raw: false },
        idx,
    ))
}
