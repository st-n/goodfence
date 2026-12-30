#![forbid(unsafe_code)]
//! Python skip-directive scope binding and active test signature computation.

use super::index::{index_python, locate_python_skip, python_skip_mode};
use crate::cfamily::brace_replay::canon_ident;
use crate::facts_types::{
    FileFacts, FileRole, LangDialect::Python2, PaddedSource, snapshot::DirectiveFact,
};
use std::borrow::Cow;

pub(crate) use super::index::{Piece, bound_places};

pub(crate) fn decode_python_text(raw: &[u8]) -> String {
    let text = super::decode::decode_cookie(raw)
        .map(|(_, s)| s)
        .unwrap_or_else(|| String::from_utf8_lossy(raw));
    text.strip_prefix('\u{feff}')
        .unwrap_or(&text)
        .replace("\r\n", "\n")
        .replace('\r', "\n")
}

/// The comments of a file, each from its `#` to the end of the line. If it is no Python, every `#` can begin one.
pub(crate) fn comments(raw: &[u8]) -> Vec<String> {
    let text = decode_python_text(raw);
    let lex = super::tokenize::Lex::scan(&text);
    if lex.invalid {
        return text.lines().filter_map(|line| Some(line[line.find('#')?..].to_owned())).collect();
    }
    lex.comments.iter().map(|(_, comment)| (*comment).to_owned()).collect()
}

/// The pieces a tokenizer hands out before it stops at an error: what follows cannot run, so a test
/// there has no body. A new line inside brackets does not start a statement.
pub(crate) fn readable_pieces(src: &str) -> Vec<Piece<'_>> {
    let mut out = pieces(src);
    if let Some(end) = super::tokenize::Lex::scan(src).stopped {
        let base = src.as_ptr() as usize;
        out.retain(|p| (p.raw.as_ptr() as usize) < base + end);
    }
    let mut depth = 0usize;
    for p in &mut out {
        p.logical_start &= depth == 0;
        match p.raw {
            _ if p.is_str => {}
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    out
}

// The raw Python extractor owns skip recognition. Only for those hits, index
// named suites and locate full token spans in the decoded source. Brackets,
// comments, f/t-strings and quotes inside a literal cannot open or close a suite.
enum FFrame<'a> {
    FStr { quote: &'a [u8], raw: bool, in_spec: bool },
    Expr { nest: usize },
}

fn pieces(src: &str) -> Vec<Piece<'_>> {
    let b = src.as_bytes();
    let mut out = vec![];
    let mut stack: Vec<FFrame<'_>> = vec![];
    let (mut i, mut bol, mut line) = (0usize, 0usize, 1u32);
    let mut logical_start = true;
    let mut brackets = 0usize;
    while i < b.len() {
        if let Some(&FFrame::FStr { quote, raw, in_spec }) = stack.last() {
            let start = i;
            let first = line;
            let column = i - bol;
            let mut hit_delim = false;
            let mut hit_brace = 0u8;
            let mut broken_nl = false;
            while i < b.len() {
                if b[i..].starts_with(quote) {
                    hit_delim = true;
                    break;
                }
                match b[i] {
                    b'\\' => {
                        if !raw && b[i..].starts_with(b"\\N{") {
                            i += 3;
                            while i < b.len()
                                && b[i] != b'}'
                                && !(quote.len() == 1 && b[i] == b'\n')
                            {
                                if b[i] == b'\n' {
                                    line += 1;
                                    bol = i + 1;
                                }
                                i += 1;
                            }
                            if i < b.len() && b[i] == b'}' {
                                i += 1;
                            }
                        } else if matches!(b.get(i + 1), Some(b'{' | b'}')) {
                            i += 1;
                        } else if i + 1 < b.len() {
                            if b[i + 1] == b'\n' {
                                line += 1;
                                bol = i + 2;
                            }
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    b'\n' => {
                        line += 1;
                        i += 1;
                        bol = i;
                        if quote.len() == 1 {
                            broken_nl = true;
                            break;
                        }
                    }
                    c @ (b'{' | b'}') if !in_spec && b.get(i + 1) == Some(&c) => {
                        i += 2;
                    }
                    b'{' => {
                        hit_brace = b'{';
                        break;
                    }
                    b'}' if in_spec => {
                        hit_brace = b'}';
                        break;
                    }
                    _ => i += 1,
                }
            }
            if i > start {
                out.push(Piece {
                    raw: &src[start..i],
                    line: first,
                    end: line,
                    column,
                    logical_start: false,
                    is_ident: false,
                    is_str: true,
                });
            }
            if hit_delim {
                stack.pop();
                if !in_spec {
                    let qend = i + quote.len();
                    out.push(Piece {
                        raw: &src[i..qend],
                        line,
                        end: line,
                        column: i - bol,
                        logical_start: false,
                        is_ident: false,
                        is_str: true,
                    });
                    i = qend;
                }
            } else if hit_brace == b'{' {
                out.push(Piece {
                    raw: &src[i..i + 1],
                    line,
                    end: line,
                    column: i - bol,
                    logical_start: false,
                    is_ident: false,
                    is_str: false,
                });
                i += 1;
                if stack.len() < 200 {
                    stack.push(FFrame::Expr { nest: 0 });
                }
            } else if hit_brace == b'}' {
                out.push(Piece {
                    raw: &src[i..i + 1],
                    line,
                    end: line,
                    column: i - bol,
                    logical_start: false,
                    is_ident: false,
                    is_str: false,
                });
                i += 1;
                stack.pop();
            } else if broken_nl {
                stack.pop();
                if stack.is_empty() && brackets == 0 {
                    logical_start = true;
                }
            } else {
                stack.pop();
            }
            continue;
        }

        let start = i;
        let column = i - bol;
        let first = line;
        match b[i] {
            b'#' => {
                i += b[i..].iter().position(|&v| v == b'\n').unwrap_or(b.len() - i);
                continue;
            }
            b'\n' => {
                line += 1;
                i += 1;
                bol = i;
                // A line break inside brackets does not end the statement.
                if stack.is_empty() && brackets == 0 {
                    logical_start = true;
                }
                continue;
            }
            b'\\' if b.get(i + 1) == Some(&b'\n') => {
                line += 1;
                i += 2;
                bol = i;
                continue;
            }
            v if v.is_ascii_whitespace() => {
                i += 1;
                continue;
            }
            _ => {}
        }

        if let Some(FFrame::Expr { nest }) = stack.last_mut() {
            match b[i] {
                b'}' if *nest == 0 => {
                    out.push(Piece {
                        raw: &src[i..i + 1],
                        line: first,
                        end: first,
                        column,
                        logical_start: false,
                        is_ident: false,
                        is_str: false,
                    });
                    i += 1;
                    stack.pop();
                    continue;
                }
                b':' if *nest == 0 => {
                    out.push(Piece {
                        raw: &src[i..i + 1],
                        line: first,
                        end: first,
                        column,
                        logical_start: false,
                        is_ident: false,
                        is_str: false,
                    });
                    i += 1;
                    let parent = stack
                        .iter()
                        .rev()
                        .skip(1)
                        .find_map(|f| match *f {
                            FFrame::FStr { quote, raw, .. } => Some((quote, raw)),
                            FFrame::Expr { .. } => None,
                        });
                    if let Some((quote, raw)) = parent {
                        *stack.last_mut().unwrap() = FFrame::FStr { quote, raw, in_spec: true };
                    }
                    continue;
                }
                b'(' | b'[' | b'{' => *nest += 1,
                b')' | b']' | b'}' => *nest = nest.saturating_sub(1),
                _ => {}
            }
        } else {
            match b[i] {
                b'(' | b'[' | b'{' => brackets += 1,
                b')' | b']' | b'}' => brackets = brackets.saturating_sub(1),
                _ => {}
            }
        }

        let is_ls = if stack.is_empty() {
            std::mem::take(&mut logical_start)
        } else {
            false
        };
        let mut p_end = i;
        while p_end < b.len()
            && (b[p_end].is_ascii_alphanumeric() || b[p_end] == b'_' || b[p_end] >= 128)
        {
            p_end += 1;
        }
        let plen = p_end - i;
        let is_str_start = plen <= 2
            && matches!(b.get(p_end), Some(b'\'' | b'"'))
            && matches!(
                src[i..p_end].to_ascii_lowercase().as_str(),
                "" | "u" | "b" | "r" | "br" | "rb" | "f" | "fr" | "rf" | "t" | "tr" | "rt"
            );
        if is_str_start {
            let q = b[p_end];
            let width = if b[p_end..].starts_with(&[q, q, q]) { 3 } else { 1 };
            let quote = &b[p_end..p_end + width];
            let lower = src[i..p_end].to_ascii_lowercase();
            if lower.contains(['f', 't']) {
                i = p_end + width;
                out.push(Piece {
                    raw: &src[start..i],
                    line: first,
                    end: first,
                    column,
                    logical_start: is_ls,
                    is_ident: false,
                    is_str: true,
                });
                if stack.len() < 200 {
                    stack.push(FFrame::FStr {
                        quote,
                        raw: lower.contains('r'),
                        in_spec: false,
                    });
                }
                continue;
            }
            i = p_end + width;
            while i < b.len() {
                if b[i..].starts_with(quote) {
                    i += width;
                    break;
                }
                let escape = b[i] == b'\\' && i + 1 < b.len();
                if escape {
                    i += 1;
                }
                if b[i] == b'\n' {
                    if width == 1 && !escape {
                        break;
                    }
                    line += 1;
                    bol = i + 1;
                }
                i += 1;
            }
            out.push(Piece {
                raw: &src[start..i],
                line: first,
                end: line,
                column,
                logical_start: is_ls,
                is_ident: false,
                is_str: true,
            });
            continue;
        }
        let is_ident = if plen > 0 {
            i = p_end;
            !b[start].is_ascii_digit()
        } else {
            let op_len = if matches!(b.get(i..i + 3), Some(b"**=" | b"//=" | b"<<=" | b">>=")) {
                3
            } else if matches!(
                b.get(i..i + 2),
                Some(
                    b":=" | b"==" | b"!=" | b"<=" | b">=" | b"+=" | b"-=" | b"*=" | b"/="
                        | b"%=" | b"&=" | b"|=" | b"^=" | b"@="
                )
            ) {
                2
            } else {
                1
            };
            i += op_len;
            false
        };
        out.push(Piece {
            raw: &src[start..i],
            line: first,
            end: line,
            column,
            logical_start: is_ls,
            is_ident,
            is_str: false,
        });
    }
    out
}

pub(crate) fn bind_python(raw: &[u8], facts: &mut FileFacts) {
    let has_skip = facts.directives.iter().any(|d| {
        matches!(d.rule.as_str(), "goodfence-test-skip-added" | "goodfence-test-skip-exempt")
            && d.end_line != 0
    });
    if !has_skip {
        return;
    }
    let text = super::decode::decode_cookie(raw)
        .map(|(_, s)| s)
        .unwrap_or_else(|| String::from_utf8_lossy(raw));
    let src = text
        .strip_prefix('\u{feff}')
        .unwrap_or(&text)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let tokens = pieces(&src);
    let (targets, ends) = index_python(&tokens);
    let mut cursor = 0;
    for d in &mut facts.directives {
        if !matches!(d.rule.as_str(), "goodfence-test-skip-added" | "goodfence-test-skip-exempt")
            || d.end_line == 0
        {
            continue;
        }
        let exempt = d.rule == "goodfence-test-skip-exempt";
        let found = locate_python_skip(&tokens, &ends, &mut cursor, d);
        let mut record = DirectiveFact {
            reproducer: true,
            ..Default::default()
        };
        if let Some((i, span, call_rel)) = found {
            let mode = python_skip_mode(&targets, i, span, call_rel);
            let words: Vec<Cow<'_, str>> = span
                .iter()
                .map(|t| {
                    if t.is_ident {
                        canon_ident(t.raw, Python2)
                    } else {
                        Cow::Borrowed(t.raw)
                    }
                })
                .collect();
            record.lines = span.iter().flat_map(|t| t.line..=t.end).collect();
            record.lines.dedup();
            let words = words.iter().map(Cow::as_ref);
            record.identity = if exempt { targets.exempt_group_identity(i, mode, words) } else { targets.identity(i, mode, words) };
        } else {
            // An incomplete token stream must never grant credit on changed content.
            record.identity = vec![facts.content_sha256.clone()];
        }
        record.attach(d);
    }
}

pub(crate) fn python_active_signatures(raw: &[u8], path: &str, role: FileRole) -> Vec<String> {
    let mut buf = raw.to_vec();
    let source = PaddedSource::from_vec(path, Python2, role, &mut buf);
    let Ok(facts) = super::extract_python_v2(&source) else {
        return vec![];
    };
    let text = super::decode::decode_cookie(raw)
        .map(|(_, s)| s)
        .unwrap_or_else(|| String::from_utf8_lossy(raw));
    let src = text
        .strip_prefix('\u{feff}')
        .unwrap_or(&text)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let tokens = pieces(&src);
    let (targets, ends) = index_python(&tokens);
    let mut cursor = 0;
    let mut covered = vec![];
    for d in &facts.directives {
        if !matches!(d.rule.as_str(), "goodfence-test-skip-added" | "goodfence-test-skip-exempt")
            || d.end_line == 0
        {
            continue;
        }
        if let Some((i, span, call_rel)) = locate_python_skip(&tokens, &ends, &mut cursor, d) {
            covered.push((i, python_skip_mode(&targets, i, span, call_rel)));
        }
    }
    targets.active_signatures(&covered)
}
