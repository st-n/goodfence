#![forbid(unsafe_code)]

//! Padded text, token types, character classes, delimiter pairing and preprocessor text shared by the extractors.

use crate::cfamily::unicode_tables::{
    is_py_non_ascii_alpha, is_py_non_ascii_digit, is_py_non_ascii_ident_extra, is_py_non_ascii_numeric,
};
use crate::facts_types::DirectiveFact;
use memchr::{memchr, memchr2, memchr3, memchr_iter};
use rustc_hash::FxHashSet;
use std::borrow::Cow;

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

#[cfg(test)]
thread_local! {
    /// Token reads on this thread: the work of a reader, free of the clock.
    pub(crate) static READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl Tok {
    #[inline]
    pub fn raw<'a>(&self, src: &'a str) -> &'a str {
        #[cfg(test)]
        READS.with(|n| n.set(n.get() + 1));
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
    crate::borders::is_space(ch)
}

#[inline]
pub fn is_unicode_zs(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\u{00A0}' | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

#[inline]
pub fn is_js_ws(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t' | '\n' | '\r' | '\x0B' | '\x0C' | '\u{2028}' | '\u{2029}' | '\u{FEFF}'
    ) || is_unicode_zs(ch)
}

#[inline]
pub fn is_rust_extra_ws(ch: char) -> bool {
    matches!(ch, '\x0B' | '\x0C' | '\u{0085}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}')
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

pub fn delim_ends(toks: &[Tok], src: &str) -> Vec<isize> {
    let mut ends = vec![-1isize; toks.len()];
    let mut parens = Vec::new();
    let mut brackets = Vec::new();
    let mut braces = Vec::new();
    for (i, tok) in toks.iter().enumerate() {
        match tok.raw(src) {
            "(" => parens.push(i),
            "[" => brackets.push(i),
            "{" => braces.push(i),
            ")" => {
                if let Some(o) = parens.pop() {
                    ends[o] = i as isize;
                }
            }
            "]" => {
                if let Some(o) = brackets.pop() {
                    ends[o] = i as isize;
                }
            }
            "}" => {
                if let Some(o) = braces.pop() {
                    ends[o] = i as isize;
                }
            }
            _ => {}
        }
    }
    ends
}

#[inline]
pub(crate) fn slice_safe<T>(s: &[T], lo: usize, hi: usize) -> &[T] {
    if lo <= hi && hi <= s.len() { &s[lo..hi] } else { &[] }
}

pub(crate) fn match_delim(toks: &[Tok], open_idx: usize, src: &str) -> usize {
    let open = toks[open_idx].raw(src);
    let close = match open {
        "(" => ")",
        "[" => "]",
        "{" => "}",
        _ => return toks.len().saturating_sub(1),
    };
    let mut depth = 0usize;
    for (idx, tok) in toks.iter().enumerate().skip(open_idx) {
        let r = tok.raw(src);
        if r == open {
            depth += 1;
        } else if r == close {
            depth -= 1;
            if depth == 0 {
                return idx;
            }
        }
    }
    toks.len().saturating_sub(1)
}

/// A longer head of a function or first argument of a test is named by this many tokens.
pub(crate) const LONGEST_HEAD: usize = 1024;

/// What a walk over tokens does at one token.
pub(crate) enum Step {
    Stop,
    Next(usize),
    /// Go on, and report this token if no later one is reported.
    Mark(usize),
}

/// Remembers where walks end, so that many walks over the same tokens cost as much as one.
/// All walks of one value must take the same steps.
#[derive(Default)]
pub(crate) struct Walks {
    // End and last marked token for each token already passed, both plus one.
    known: Vec<(u32, u32)>,
}

impl Walks {
    pub(crate) fn end(&mut self, start: usize, count: usize, step: impl Fn(usize) -> Step) -> (usize, Option<usize>) {
        self.known.resize(count, (0, 0));
        let mut path = Vec::new();
        let mut at = start;
        let (end, mut mark) = loop {
            match self.known.get(at) {
                None => break (count as u32, 0),
                Some(&(0, _)) => {}
                Some(&(end, mark)) => break (end - 1, mark),
            }
            match step(at) {
                Step::Stop => break (at as u32, 0),
                Step::Next(next) => {
                    path.push((at, false));
                    at = next;
                }
                Step::Mark(next) => {
                    path.push((at, true));
                    at = next;
                }
            }
        };
        for (passed, marked) in path.into_iter().rev() {
            if marked && mark == 0 {
                mark = passed as u32 + 1;
            }
            self.known[passed] = (end + 1, mark);
        }
        (end as usize, mark.checked_sub(1).map(|m| m as usize))
    }
}

/// `match_delim` from the table of `delim_ends`, which already knows that a delimiter stays open.
#[inline]
pub(crate) fn delim_close(toks: &[Tok], i: usize, ends: &[isize]) -> usize {
    if ends[i] >= 0 { ends[i] as usize } else { toks.len().saturating_sub(1) }
}

pub(crate) fn after_generic_params(
    toks: &[Tok],
    mut j: usize,
    hi: usize,
    strict: bool,
    mut failed: Option<&mut FxHashSet<usize>>,
    src: &str,
) -> usize {
    let mut depth: isize = 0;
    let mut pending: Vec<usize> = Vec::new();
    while j < hi {
        let raw = toks[j].raw(src);
        if strict && matches!(raw, ";" | "{" | "}" | "=" | "&&" | "||" | "(" | ")") {
            break;
        }
        if raw == "<"
            && let Some(ref f) = failed {
                if f.contains(&j) {
                    break;
                }
                pending.push(j);
            }
        j += 1;
        if raw == "<" {
            depth += 1;
        } else if matches!(raw, ">" | ">>" | ">>>") {
            depth -= raw.len() as isize;
            if depth == 0 {
                return j;
            }
            if depth < 0 {
                return if strict { hi } else { j };
            }
            if failed.is_some() {
                pending.truncate(depth as usize);
            }
        }
    }
    if let Some(ref mut f) = failed {
        f.extend(pending);
    }
    hi
}

// ---------------------------------------------------------------------------
// Preprocessor conditional branch filter (_cfamily.py:770-802)
// ---------------------------------------------------------------------------

pub(crate) fn strip_directive_comments(s: &str) -> String {
    let b = s.as_bytes();
    let n = b.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;
    while i < n {
        // A path in quotes may contain what looks like a comment.
        if b[i] == b'"'
            && let Some(len) = memchr::memchr(b'"', &b[i + 1..])
        {
            out.push_str(&s[i..i + len + 2]);
            i += len + 2;
            continue;
        }
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'/' {
            out.push(' ');
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
            out.push(' ');
            i += 2;
            while i + 1 < n && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

// ---------------------------------------------------------------------------
// Shared whitespace, identifier canonicalization, C++ splices & bare-CR (I2-46, I2-50, I2-55, I2-58)
// ---------------------------------------------------------------------------

/// Contract X6: Unicode `White_Space` (25 code points), explicitly excluding U+001C..=U+001F.
#[inline]
pub(crate) fn is_unicode_white_space(ch: char) -> bool {
    matches!(
        ch,
        '\u{0009}'..='\u{000D}'
            | '\u{0020}'
            | '\u{0085}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
    )
}

pub(crate) fn contains_reproducer_ci(s: &str) -> bool {
    let b = s.as_bytes();
    let needle = b"reproducer";
    if b.len() < needle.len() + 1 {
        return false;
    }
    for i in 0..=b.len() - needle.len() - 1 {
        if b[i..i + needle.len()].eq_ignore_ascii_case(needle)
            && s[i + needle.len()..]
                .trim_start_matches(is_unicode_white_space)
                .starts_with(':')
        {
            return true;
        }
    }
    false
}

fn cpp_splice_end_after(bytes: &[u8], after_marker: usize) -> Option<usize> {
    let mut k = after_marker;
    while bytes.get(k).is_some_and(|&b| matches!(b, b' ' | b'\t' | 0x0b | 0x0c)) {
        k += 1;
    }
    k += usize::from(bytes.get(k) == Some(&b'\r'));
    (bytes.get(k) == Some(&b'\n')).then_some(k + 1)
}

fn cpp_splice_at(bytes: &[u8], pos: usize) -> Option<usize> {
    if bytes.get(pos) == Some(&b'\\') {
        cpp_splice_end_after(bytes, pos + 1)
    } else if bytes.get(pos..pos + 3) == Some(b"??/") {
        cpp_splice_end_after(bytes, pos + 3)
    } else {
        None
    }
}

pub(crate) fn splice_cpp_raw(raw: &str) -> Cow<'_, str> {
    if !raw.contains('\\') && !raw.contains("??/") {
        return Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let mut result = String::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(next) = cpp_splice_at(bytes, i) {
            result.push_str(&raw[start..i]);
            start = next;
            i = next;
        } else {
            i += 1;
        }
    }
    if start == 0 {
        return Cow::Borrowed(raw);
    }
    result.push_str(&raw[start..]);
    Cow::Owned(result)
}

fn match_splice_toks(toks: &[Tok], probe: usize, src: &str, expected_pos: Option<usize>) -> Option<(usize, usize)> {
    let tok = *toks.get(probe)?;
    if tok.kind != TokKind::Op || expected_pos.is_some_and(|p| tok.start != p) {
        return None;
    }
    let bytes = src.as_bytes();
    let r = tok.raw(src);
    if r == "\\" {
        return cpp_splice_end_after(bytes, tok.start + 1).map(|after| (1, after));
    }
    if r == "??"
        && let Some(slash) = toks.get(probe + 1)
        && slash.kind == TokKind::Op
        && slash.raw(src) == "/"
        && slash.start == tok.end
    {
        return cpp_splice_end_after(bytes, slash.end).map(|after| (2, after));
    }
    if r == "?"
        && let Some(q2) = toks.get(probe + 1)
        && let Some(slash) = toks.get(probe + 2)
        && q2.kind == TokKind::Op
        && q2.raw(src) == "?"
        && q2.start == tok.end
        && slash.kind == TokKind::Op
        && slash.raw(src) == "/"
        && slash.start == q2.end
    {
        return cpp_splice_end_after(bytes, slash.end).map(|after| (3, after));
    }
    None
}

/// I2-50 / D8: Join C/C++ backslash-newline and `??/` trigraph splices across identifier tokens while preserving raw spans.
pub(crate) fn join_cpp_splices(toks: &[Tok], src: &str) -> Vec<Tok> {
    if !src.contains('\\') && !src.contains("??/") {
        return toks.to_vec();
    }
    let mut out = Vec::with_capacity(toks.len());
    let mut i = 0;
    while i < toks.len() {
        if let Some((skip, _)) = match_splice_toks(toks, i, src, None) {
            i += skip;
            continue;
        }
        let tok = toks[i];
        if tok.kind == TokKind::Ident {
            let mut merged = tok;
            let mut k = i + 1;
            loop {
                let mut probe = k;
                let mut pos = merged.end;
                let mut saw_splice = false;
                while let Some((skip, after)) = match_splice_toks(toks, probe, src, Some(pos)) {
                    saw_splice = true;
                    pos = after;
                    probe += skip;
                }
                if saw_splice
                    && probe < toks.len()
                    && toks[probe].start == pos
                    && (toks[probe].kind == TokKind::Ident
                        || (toks[probe].kind == TokKind::Num
                            && toks[probe]
                                .raw(src)
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_')))
                {
                    merged.end = toks[probe].end;
                    k = probe + 1;
                } else {
                    break;
                }
            }
            out.push(merged);
            i = k;
            continue;
        }
        out.push(tok);
        i += 1;
    }
    out
}

/// Whether a literal is a plain text that begins with `reproducer:` and goes on.
pub(crate) fn gives_reproducer(literal: &str) -> bool {
    let text = literal.trim_start_matches(['r', 'R', 'u', 'U', '@', '#']);
    let Some((word, rest)) = text.trim_start_matches(['"', '\'']).split_once(':') else { return false };
    word.trim().eq_ignore_ascii_case("reproducer") && rest.contains(char::is_alphanumeric)
}

/// Whether an argument is such a text and nothing else.
pub(crate) fn is_reproducer(arg: &[Tok], src: &str) -> bool {
    matches!(arg, [text] if text.kind == TokKind::Str && gives_reproducer(text.raw(src)))
}

pub(crate) fn has_reproducer_in_str_tokens(toks: &[Tok], src: &str) -> bool {
    toks.iter().any(|t| t.kind == TokKind::Str && contains_reproducer_ci(t.raw(src)))
}

pub(crate) fn snippet_from_tokens(toks: &[Tok], src: &str) -> String {
    let between = |i: usize| if i > 0 { " " } else { "" };
    toks.iter().enumerate().flat_map(|(i, t)| [between(i), t.raw(src)]).flat_map(str::chars).take(80).collect()
}

pub(crate) fn token_line_bounds(toks: &[Tok], src: &str) -> (u32, u32) {
    let mut lo = u32::MAX;
    let mut hi = 0u32;
    for t in toks {
        lo = lo.min(t.line);
        hi = hi.max(t.line + count_newlines(t.raw(src).as_bytes()));
    }
    if lo == u32::MAX { (1, 1) } else { (lo, hi.max(lo)) }
}

/// Where each trait begins that switches a Swift test off: `.disabled` without `(if: false)` or `{ false }`, or
/// `.enabled(if: false)` as a trait of its own and not as a value that the test gets. `.disabled` inside another value
/// counts too, unless a trait before it is off already.
pub(crate) fn swift_traits_off(args: &[Tok], src: &str) -> Vec<usize> {
    let word = |i: usize| args.get(i).map_or("", |t| t.raw(src));
    let never_holds = |i: usize| {
        let at = i + 3;
        let value = (at..args.len()).find(|&i| word(i) != "(").unwrap_or(at);
        let after = 2 * value - at + 1;
        ["(", "if", ":"].iter().zip(i..).all(|(want, i)| word(i) == *want)
            && word(value) == "false"
            && (value + 1..after).all(|i| word(i) == ")")
            && matches!(word(after), "," | ")")
    };
    // `.disabled("why") { false }`
    let is_refused = |i: usize| {
        let block = if word(i) == "(" { match_delim(args, i, src) + 1 } else { i };
        ["{", "false", "}"].iter().zip(block..).all(|(want, i)| word(i) == *want)
    };
    // Before a trait of its own stand at most the names of its type.
    let (mut depth, mut is_own) = (0usize, true);
    let mut found = Vec::new();
    for (i, arg) in args.iter().enumerate() {
        match word(i) {
            // Brackets around a whole trait change nothing.
            "(" if is_own && (i == 0 || matches!(word(i - 1), "," | "(")) => continue,
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            "." => {
                let is_off = match word(i + 1).trim_matches('`') {
                    "disabled" => (is_own || found.is_empty()) && !never_holds(i + 2) && !is_refused(i + 2),
                    "enabled" => is_own && never_holds(i + 2),
                    _ => false,
                };
                if is_off {
                    found.push(i);
                }
                continue;
            }
            _ => {}
        }
        is_own = depth == 0 && (word(i) == "," || is_own && arg.kind == TokKind::Ident);
    }
    found
}

pub(crate) fn split_top_level_commas<'a>(toks: &'a [Tok], src: &str) -> Vec<&'a [Tok]> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    for (i, t) in toks.iter().enumerate() {
        let r = t.raw(src);
        match r {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            "," if depth == 0 => {
                if i > start {
                    parts.push(&toks[start..i]);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < toks.len() {
        parts.push(&toks[start..]);
    }
    parts
}

pub(crate) fn read_dotted_ident<'a>(toks: &[Tok], start: usize, src: &'a str) -> (Vec<&'a str>, usize) {
    if start >= toks.len() || toks[start].kind != TokKind::Ident {
        return (Vec::new(), start);
    }
    let mut names = vec![toks[start].raw(src)];
    let mut j = start + 1;
    while j + 1 < toks.len() && toks[j].raw(src) == "." && toks[j + 1].kind == TokKind::Ident {
        names.push(toks[j + 1].raw(src));
        j += 2;
    }
    (names, j)
}

pub(crate) fn extract_jsts_suppressions(toks: &[Tok], src: &str) -> Vec<DirectiveFact> {
    let mut hits = Vec::new();
    const NEEDLES: &[&str] = &[
        "eslint-disable-next-line",
        "eslint-disable-line",
        "eslint-disable",
        "@ts-ignore",
        "@ts-expect-error",
        "@ts-nocheck",
    ];
    for &tok in toks {
        if tok.kind != TokKind::Comment {
            continue;
        }
        let raw = tok.raw(src);
        let (mut pos, mut counted, mut line) = (0, 0, tok.line);
        while let Some(rel) = memchr2(b'@', b'e', &raw.as_bytes()[pos..]) {
            let mstart = pos + rel;
            // The list names a longer word before its own beginning.
            let Some(kw) = NEEDLES.iter().find(|&&n| raw.as_bytes()[mstart..].starts_with(n.as_bytes())) else {
                pos = mstart + 1;
                continue;
            };
            let after = mstart + kw.len();
            let tail_end = raw[after..].find(['\r', '\n', '*']).map_or(raw.len(), |r| after + r);
            line += count_newlines(&raw.as_bytes()[counted..mstart]);
            counted = mstart;
            let detail = raw[after..tail_end].trim_matches(py_is_space);
            hits.push(DirectiveFact {
                kind: "suppression".to_string(),
                rule: kw.to_string(),
                line,
                end_line: 0,
                detail: if detail.is_empty() { kw.to_string() } else { detail.to_string() },
            });
            pos = tail_end;
        }
    }
    hits
}

pub(crate) fn scan_nolint_in_comment(raw: &str, base_line: u32, out: &mut Vec<DirectiveFact>) {
    let b = raw.as_bytes();
    let n = b.len();
    let mut pos = 0;
    let (mut counted, mut line) = (0, base_line);
    while let Some(rel) = raw[pos..].find("NOLINT") {
        let start = pos + rel;
        let word_boundary = start == 0 || {
            let prev = raw[..start].chars().next_back().unwrap();
            !(py_is_alnum(prev) || prev == '_')
        };
        if !word_boundary {
            pos = start + 6;
            continue;
        }
        let mut end = start + 6;
        if raw[end..].starts_with("NEXTLINE") {
            end += 8;
        } else if raw[end..].starts_with("BEGIN") {
            end += 5;
        }
        if end < n && b[end].is_ascii_uppercase() {
            pos = end;
            continue;
        }
        let mut detail = "all";
        if end < n && b[end] == b'('
            && let Some(close_rel) = raw[end + 1..].find(')')
        {
            detail = raw[end + 1..end + 1 + close_rel].trim_matches(py_is_space);
            end = end + 2 + close_rel;
        }
        line += count_newlines(&b[counted..start]);
        counted = start;
        out.push(DirectiveFact {
            kind: "suppression".to_string(),
            rule: "NOLINT".to_string(),
            line,
            end_line: 0,
            detail: if detail.is_empty() { "all".to_string() } else { detail.to_string() },
        });
        pos = end;
    }
}

fn hex_digit(b: u8) -> u32 {
    match b {
        b'0'..=b'9' => (b - b'0') as u32,
        b'a'..=b'f' => (b - b'a' + 10) as u32,
        b'A'..=b'F' => (b - b'A' + 10) as u32,
        _ => 0,
    }
}

pub(super) fn has_unescaped_template_hole(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == b'$' && i + 1 < b.len() && b[i + 1] == b'{' {
            return true;
        }
        i += 1;
    }
    false
}

pub fn js_literal(tok: Tok, src: &str) -> Option<String> {
    if tok.kind != TokKind::Str {
        return None;
    }
    let raw = tok.slice(src);
    if raw.len() < 2 {
        return None;
    }
    let b = raw.as_bytes();
    let q = b[0];
    if q != b[raw.len() - 1] || !matches!(q, b'"' | b'\'' | b'`') {
        return None;
    }
    let inner = &raw[1..raw.len() - 1];
    if q == b'`' && has_unescaped_template_hole(inner) {
        return None;
    }
    let mut out = String::with_capacity(inner.len());
    let ib = inner.as_bytes();
    let mut i = 0;
    while i < ib.len() {
        if ib[i] == b'\\' {
            let nxt = *ib.get(i + 1)?;
            match nxt {
                b'\n' => {
                    i += 2;
                    continue;
                }
                b'b' => {
                    out.push('\x08');
                    i += 2;
                    continue;
                }
                b'f' => {
                    out.push('\x0c');
                    i += 2;
                    continue;
                }
                b'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                b'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                b't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                b'v' => {
                    out.push('\x0b');
                    i += 2;
                    continue;
                }
                b'\r' => {
                    i += 2 + usize::from(ib.get(i + 2) == Some(&b'\n'));
                    continue;
                }
                b'0'..=b'7' => {
                    let mut end = i + 2;
                    let max = i + if nxt < b'4' { 4 } else { 3 };
                    while end < max && matches!(ib.get(end), Some(b'0'..=b'7')) {
                        end += 1;
                    }
                    if q == b'`' && &inner[i + 1..end] != "0" {
                        return None;
                    }
                    out.push(u8::from_str_radix(&inner[i + 1..end], 8).ok()? as char);
                    i = end;
                    continue;
                }
                b'x' if i + 4 <= ib.len() && ib[i + 2].is_ascii_hexdigit() && ib[i + 3].is_ascii_hexdigit() => {
                    let v = (hex_digit(ib[i + 2]) << 4) | hex_digit(ib[i + 3]);
                    out.push(char::from_u32(v)?);
                    i += 4;
                    continue;
                }
                b'u' if i + 2 < ib.len() && ib[i + 2] == b'{' => {
                    let mut j = i + 3;
                    let mut v: u32 = 0;
                    let mut cnt = 0;
                    while j < ib.len() && ib[j].is_ascii_hexdigit() {
                        v = v.checked_mul(16)?.checked_add(hex_digit(ib[j]))?;
                        cnt += 1;
                        j += 1;
                    }
                    if cnt > 0 && j < ib.len() && ib[j] == b'}' {
                        out.push(char::from_u32(v)?);
                        i = j + 1;
                        continue;
                    }
                    return None;
                }
                b'u' if i + 6 <= ib.len() && ib[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit) => {
                    let v = (hex_digit(ib[i + 2]) << 12)
                        | (hex_digit(ib[i + 3]) << 8)
                        | (hex_digit(ib[i + 4]) << 4)
                        | hex_digit(ib[i + 5]);
                    if (0xD800..=0xDBFF).contains(&v)
                        && i + 12 <= ib.len()
                        && ib[i + 6] == b'\\'
                        && ib[i + 7] == b'u'
                        && ib[i + 8..i + 12].iter().all(u8::is_ascii_hexdigit)
                    {
                        let lo = (hex_digit(ib[i + 8]) << 12)
                            | (hex_digit(ib[i + 9]) << 8)
                            | (hex_digit(ib[i + 10]) << 4)
                            | hex_digit(ib[i + 11]);
                        if (0xDC00..=0xDFFF).contains(&lo) {
                            let cp = 0x10000 + (((v - 0xD800) << 10) | (lo - 0xDC00));
                            out.push(char::from_u32(cp)?);
                            i += 12;
                            continue;
                        }
                    }
                    out.push(char::from_u32(v)?);
                    i += 6;
                    continue;
                }
                b'u' | b'x' => return None,
                _ => {
                    let ch = inner[i + 1..].chars().next()?;
                    if !matches!(ch, '\u{2028}' | '\u{2029}') {
                        out.push(ch);
                    }
                    i += 1 + ch.len_utf8();
                    continue;
                }
            }
        }
        let ch = inner[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}
