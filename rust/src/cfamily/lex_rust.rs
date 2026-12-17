#![forbid(unsafe_code)]

//! Rust lexer (`rust.py:_lex_rust`).

use crate::cfamily::lang_rules::match_rust_multi_op;
use crate::cfamily::tokens::{
    JsRole, PaddedText, Tok, TokKind, block_comment_end, count_newlines, is_rust_extra_ws,
    next_char, py_is_alnum, py_is_alpha, py_is_digit,
};
use memchr::{memchr, memchr2};

// ---------------------------------------------------------------------------
// Dedicated Rust lexer (mirrors src/goodfence/langs/rust.py:_lex_rust)
// ---------------------------------------------------------------------------

fn rust_scan_quoted(pad: &[u8], n: usize, quote_idx: usize, line: u32) -> (usize, u32) {
    let mut j = quote_idx + 1;
    while j < n {
        let Some(rel) = memchr2(b'"', b'\\', &pad[j..n]) else {
            return (n, line + count_newlines(&pad[quote_idx..n]));
        };
        let pos = j + rel;
        if pad[pos] == b'"' {
            return (pos + 1, line + count_newlines(&pad[quote_idx..pos]));
        }
        j = (pos + 2).min(n);
    }
    (n, line + count_newlines(&pad[quote_idx..n]))
}

fn rust_scan_char_end(src: &str, pad: &[u8], n: usize, q: usize) -> Option<usize> {
    if q + 1 < n && pad[q + 1] == b'\\' {
        if q + 2 >= n {
            return None;
        }
        let esc = pad[q + 2];
        if esc == b'u' && q + 3 < n && pad[q + 3] == b'{' {
            let mut j = q + 4;
            while j < n && (pad[j].is_ascii_hexdigit() || pad[j] == b'_') {
                j += 1;
            }
            return if j > q + 4 && j + 1 < n && pad[j] == b'}' && pad[j + 1] == b'\'' {
                Some(j + 2)
            } else {
                None
            };
        }
        if esc == b'x' && q + 5 < n && pad[q + 5] == b'\'' {
            return if pad[q + 3].is_ascii_hexdigit() && pad[q + 4].is_ascii_hexdigit() {
                Some(q + 6)
            } else {
                None
            };
        }
        let (ec, ew) = next_char(src, q + 2);
        return if ec != '\n' && ec != '\r' && q + 2 + ew < n && pad[q + 2 + ew] == b'\'' {
            Some(q + 2 + ew + 1)
        } else {
            None
        };
    }
    if q + 1 < n {
        let (c, w) = next_char(src, q + 1);
        if c != '\'' && c != '\n' && c != '\r' && q + 1 + w < n && pad[q + 1 + w] == b'\'' {
            return Some(q + 1 + w + 1);
        }
    }
    None
}

fn rust_word_end(src: &str, pad: &[u8], n: usize, mut i: usize) -> usize {
    while i < n {
        let b = pad[i];
        if b < 0x80 {
            if b.is_ascii_alphanumeric() || b == b'_' {
                i += 1;
            } else {
                break;
            }
        } else {
            let (ch, w) = next_char(src, i);
            if py_is_alnum(ch) {
                i += w;
            } else {
                break;
            }
        }
    }
    i
}

fn rust_digits_end(src: &str, pad: &[u8], n: usize, mut i: usize) -> usize {
    while i < n {
        let b = pad[i];
        if b < 0x80 {
            if b.is_ascii_digit() || b == b'_' {
                i += 1;
            } else {
                break;
            }
        } else {
            let (ch, w) = next_char(src, i);
            if py_is_digit(ch) {
                i += w;
            } else {
                break;
            }
        }
    }
    i
}

fn is_rust_num_suffix(s: &str) -> bool {
    let s = s.strip_prefix('_').unwrap_or(s);
    matches!(
        s,
        "f32" | "f64" | "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "i8" | "i16" | "i32" | "i64" | "i128" | "isize"
    )
}

pub fn lex_rust(text: &PaddedText) -> Vec<Tok> {
    let src = text.as_str();
    let pad = text.padded();
    let n = text.len();
    let mut i = 0usize;
    let mut line: u32 = 1;
    let mut tokens = Vec::with_capacity(n / 4 + 8);
    while i < n {
        let b = pad[i];
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)
            || (b >= 0x80 && is_rust_extra_ws(next_char(src, i).0))
        {
            if b < 0x80 {
                let start = i;
                while i < n && matches!(pad[i], b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c) {
                    i += 1;
                }
                line += count_newlines(&pad[start..i]);
            } else {
                i += next_char(src, i).1;
            }
            continue;
        }
        let start = i;
        let sline = line;
        if b == b'/' && pad[i + 1] == b'/' {
            let end = memchr(b'\n', &pad[i + 2..n]).map_or(n, |r| i + 2 + r);
            i = end;
            tokens.push(Tok { kind: TokKind::Comment, start, end: i, line: sline, js_role: JsRole::None, hidden_raw: false });
            continue;
        }
        if b == b'/' && pad[i + 1] == b'*' {
            let end = block_comment_end(pad, n, i, true);
            line += count_newlines(&pad[start..end]);
            i = end;
            tokens.push(Tok { kind: TokKind::Comment, start, end: i, line: sline, js_role: JsRole::None, hidden_raw: false });
            continue;
        }
        if matches!(b, b'r' | b'b' | b'c') {
            let raw_p = if b == b'r' {
                Some(i + 1)
            } else if i + 1 < n && pad[i + 1] == b'r' {
                Some(i + 2)
            } else {
                None
            };
            if let Some(rp) = raw_p {
                let mut j = rp;
                while j < n && pad[j] == b'#' {
                    j += 1;
                }
                if j < n && pad[j] == b'"' {
                    let hashes = j - rp;
                    let mut p = j + 1;
                    let mut end = n;
                    while p < n {
                        let Some(rel) = memchr(b'"', &pad[p..n]) else {
                            break;
                        };
                        let pos = p + rel;
                        if pos + 1 + hashes <= n && pad[pos + 1..pos + 1 + hashes].iter().all(|&c| c == b'#') {
                            end = pos + 1 + hashes;
                            break;
                        }
                        p = pos + 1;
                    }
                    line += count_newlines(&pad[j + 1..end]);
                    tokens.push(Tok { kind: TokKind::Str, start, end, line: sline, js_role: JsRole::None, hidden_raw: false });
                    i = end;
                    continue;
                }
            }
            if b == b'r' && i + 2 < n && pad[i + 1] == b'#' {
                let (c2, _) = next_char(src, i + 2);
                if py_is_alpha(c2) || c2 == '_' {
                    let j = rust_word_end(src, pad, n, i + 2);
                    tokens.push(Tok { kind: TokKind::RawIdent, start, end: j, line: sline, js_role: JsRole::None, hidden_raw: false });
                    i = j;
                    continue;
                }
            }
            if matches!(b, b'b' | b'c') && i + 1 < n && pad[i + 1] == b'"' {
                let (end, nline) = rust_scan_quoted(pad, n, i + 1, line);
                line = nline;
                tokens.push(Tok { kind: TokKind::Str, start, end, line: sline, js_role: JsRole::None, hidden_raw: false });
                i = end;
                continue;
            }
            if b == b'b' && i + 1 < n && pad[i + 1] == b'\''
                && let Some(end) = rust_scan_char_end(src, pad, n, i + 1) {
                    tokens.push(Tok { kind: TokKind::Char, start, end, line: sline, js_role: JsRole::None, hidden_raw: false });
                    i = end;
                    continue;
                }
        }
        if b == b'"' {
            let (end, nline) = rust_scan_quoted(pad, n, i, line);
            line = nline;
            tokens.push(Tok { kind: TokKind::Str, start, end, line: sline, js_role: JsRole::None, hidden_raw: false });
            i = end;
            continue;
        }
        if b == b'\'' {
            if let Some(end) = rust_scan_char_end(src, pad, n, i) {
                tokens.push(Tok { kind: TokKind::Char, start, end, line: sline, js_role: JsRole::None, hidden_raw: false });
                i = end;
            } else {
                tokens.push(Tok { kind: TokKind::Op, start, end: start + 1, line: sline, js_role: JsRole::None, hidden_raw: false });
                i += 1;
            }
            continue;
        }
        let (ch, w) = next_char(src, i);
        if py_is_alpha(ch) || ch == '_' {
            let j = rust_word_end(src, pad, n, i);
            tokens.push(Tok { kind: TokKind::Ident, start, end: j, line: sline, js_role: JsRole::None, hidden_raw: false });
            i = j;
            continue;
        }
        if py_is_digit(ch) {
            let mut j = i + w;
            if ch == '0' && j < n && matches!(pad[j], b'x' | b'X' | b'b' | b'B' | b'o' | b'O') {
                j = rust_word_end(src, pad, n, j);
            } else {
                j = rust_digits_end(src, pad, n, j);
                if j + 1 < n && pad[j] == b'.' && py_is_digit(next_char(src, j + 1).0) {
                    j = rust_digits_end(src, pad, n, j + 1 + next_char(src, j + 1).1);
                }
                if j < n && matches!(pad[j], b'e' | b'E') {
                    let k = j + 1 + usize::from(j + 1 < n && matches!(pad[j + 1], b'+' | b'-'));
                    if k < n && py_is_digit(next_char(src, k).0) {
                        j = rust_digits_end(src, pad, n, k + next_char(src, k).1);
                    }
                }
                if j < n {
                    let (jc, _) = next_char(src, j);
                    if py_is_alpha(jc) || jc == '_' {
                        let k = rust_word_end(src, pad, n, j);
                        if is_rust_num_suffix(&src[j..k]) {
                            j = k;
                        }
                    }
                }
            }
            tokens.push(Tok { kind: TokKind::Num, start, end: j, line: sline, js_role: JsRole::None, hidden_raw: false });
            i = j;
            continue;
        }
        let op_len = if b < 0x80 { match_rust_multi_op(&pad[i..]) } else { w };
        let end = (i + op_len).min(n);
        tokens.push(Tok { kind: TokKind::Op, start, end, line: sline, js_role: JsRole::None, hidden_raw: false });
        i = end;
    }
    tokens
}
