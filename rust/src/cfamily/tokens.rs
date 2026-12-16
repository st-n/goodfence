#![forbid(unsafe_code)]

//! Token ranges, delimiter pairing and preprocessor text shared by the extractors.

use crate::cfamily::lex::Tok;
use rustc_hash::FxHashSet;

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

#[inline]
pub(crate) fn delim_close(toks: &[Tok], i: usize, ends: &[isize], src: &str) -> usize {
    if ends[i] >= 0 { ends[i] as usize } else { match_delim(toks, i, src) }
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
