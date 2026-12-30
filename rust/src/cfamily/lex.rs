#![forbid(unsafe_code)]

//! `memchr3`-accelerated C-family lexer (`_cfamily_lex.py`) with JS/JSX lookahead.

pub use crate::cfamily::tokens::{
    JsRole, PaddedText, Tok, TokKind, block_comment_end, block_comment_span, count_newlines,
    has_wgsl_break,
};
pub use crate::cfamily::lex_rust::lex_rust;

use crate::cfamily::lang_rules::{
    JsGroup, JsGroupKind, JsParenKind, JsPosition, LexOpts, can_start_js_regex, can_start_jsx,
    js_group_role, match_default_multi_op, tok_is, update_js_parens,
};
use crate::cfamily::lex_literals::{
    LineBreakMode, OpenRegexes, TmplBody, csharp_body, ident_end, js_escaped_ident_end, js_ident_continue_end,
    js_regex_span, kotlin_ident_end, line_end, probe_template_end, scan_cpp_raw_string,
    scan_kotlin_string, scan_number, scan_preproc_line, scan_quoted, scan_swift_regex, swift_body,
};
use crate::cfamily::tokens::{
    is_js_ws, is_line_sep_u2028_u2029, is_nel_u0085, is_unicode_zs, js_ident_start, next_char,
    py_is_alnum, py_is_alpha, py_is_digit,
};
use memchr::{memchr, memchr2};
use rustc_hash::FxHashMap;

// ---------------------------------------------------------------------------
// JS/TS group & JSX lookahead state machine (mirrors _cfamily_lex.py:101-503)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum CtxKind {
    Children,
    Tag,
    Expr,
    Tmpl,
}

struct LexCtx {
    kind: CtxKind,
    depth: usize,
    close_ch: u8,
    close_len: usize,
    paren_depth: usize,
    cs_group_depth: usize,
    js_group_depth: usize,
}

fn tag_name_end(src: &str, pad: &[u8], n: usize, mut j: usize) -> usize {
    while j < n {
        let b = pad[j];
        if b < 0x80 {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.' | b':' | b'-') {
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

fn jsx_attr_end(pad: &[u8], n: usize, i: usize) -> usize {
    let q = pad[i];
    if let Some(rel) = memchr(q, &pad[i + 1..n]) {
        i + 1 + rel + 1
    } else {
        line_end(pad, n, i + 1, false, LineBreakMode::LfOnly)
    }
}

/// Behind the comment at `j`, if there is one.
fn js_comment_end(pad: &[u8], n: usize, j: usize) -> Option<usize> {
    match (pad[j], pad[j + 1]) {
        (b'/', b'/') => Some(line_end(pad, n, j + 2, false, LineBreakMode::LineComment)),
        (b'/', b'*') => Some(block_comment_end(pad, n, j, false)),
        _ => None,
    }
}

fn skip_ws_comments(src: &str, pad: &[u8], n: usize, mut j: usize, fuel: &mut i64) -> Option<usize> {
    while j < n {
        let start = j;
        let (c, width) = next_char(src, j);
        if is_js_ws(c) {
            j += width;
        } else if let Some(end) = js_comment_end(pad, n, j) {
            j = end;
        } else {
            break;
        }
        *fuel -= (j - start) as i64;
        if *fuel < 0 {
            return None;
        }
    }
    Some(j)
}

/// The comments and spaces behind the names of tags. In the text of an element `//` is no comment, so a line can hold
/// many names whose comments would all end together.
#[derive(Default)]
struct Gaps {
    line: std::ops::Range<usize>,
    block: std::ops::Range<usize>,
    /// From the end of a comment to the end of the gap.
    rest: FxHashMap<usize, usize>,
}

impl Gaps {
    fn end(&mut self, src: &str, pad: &[u8], n: usize, mut j: usize) -> usize {
        let mut passed = Vec::new();
        while j < n {
            let (c, width) = next_char(src, j);
            if is_js_ws(c) {
                j += width;
                continue;
            }
            // `/*/` does not close itself.
            let (last, own) = if pad[j + 1] == b'/' { (&mut self.line, 2) } else { (&mut self.block, 4) };
            if pad[j] == b'/' && last.contains(&j) && j + own <= last.end {
                j = last.end;
            } else if let Some(end) = js_comment_end(pad, n, j) {
                *last = j..end;
                j = end;
            } else {
                break;
            }
            if let Some(&end) = self.rest.get(&j) {
                j = end;
                break;
            }
            passed.push(j);
        }
        self.rest.extend(passed.into_iter().map(|at| (at, j)));
        j
    }
}

fn after_ts_group(src: &str, pad: &[u8], n: usize, mut j: usize, fuel: &mut i64) -> Option<usize> {
    let close_for = |b: u8| match b {
        b'(' => b')',
        b'{' => b'}',
        b'[' => b']',
        _ => 0,
    };
    let mut stack = vec![close_for(pad[j])];
    j += 1;
    *fuel -= 1;
    while !stack.is_empty() && j < n && *fuel >= 0 {
        let start = j;
        let b = pad[j];
        if b == b'`' {
            j = probe_template_end(src, pad, n, j, fuel)?;
            continue;
        }
        if b == b'\'' || b == b'"' {
            let (end, _) = scan_quoted(pad, n, j, b, 1);
            j = end;
        } else if b == b'/' && (pad[j + 1] == b'/' || pad[j + 1] == b'*') {
            j = skip_ws_comments(src, pad, n, j, fuel)?;
            continue;
        } else {
            if matches!(b, b'(' | b'{' | b'[') {
                stack.push(close_for(b));
            } else if matches!(b, b')' | b'}' | b']') {
                if stack.pop() != Some(b) {
                    return None;
                }
            } else if b == b'<' && pad[j + 1] == b'/' {
                return None;
            }
            let (_, w) = next_char(src, j);
            j += w;
        }
        *fuel -= (j - start) as i64;
    }
    if !stack.is_empty() || *fuel < 0 { None } else { Some(j) }
}

fn has_closing_jsx_tag_in_scope(
    text: &PaddedText,
    mut j: usize,
    tag_name: &str,
    fuel: &mut i64,
    js_regex_literals: bool,
    typescript: bool,
) -> bool {
    let src = text.as_str();
    let pad = text.padded();
    let n = text.len();
    let close_tag = format!("</{tag_name}");
    let hit = src[j..].find(&close_tag).map(|r| j + r);
    *fuel -= ((hit.unwrap_or(n) - j) >> 6) as i64;
    if hit.is_none() {
        return false;
    }
    let mut depth: usize = 0;
    let mut parens: Vec<JsParenKind> = Vec::new();
    let mut groups: Vec<JsGroup> = vec![JsGroup::new(0, JsGroupKind::Plain)];
    let mut control_close = false;
    let (mut prev, mut prev2, mut prev3): (Option<Tok>, Option<Tok>, Option<Tok>) = (None, None, None);
    while j < n && *fuel >= 0 {
        let b = pad[j];
        if depth == 0 {
            if b == b'}' {
                return false;
            }
            if src[j..].starts_with(&close_tag) {
                let Some(k) = skip_ws_comments(src, pad, n, j + close_tag.len(), fuel) else {
                    return false;
                };
                *fuel -= close_tag.len() as i64;
                if k < n && pad[k] == b'>' {
                    return *fuel >= 0;
                }
                j = k;
                continue;
            }
            if b == b'{' {
                depth = 1;
                parens.clear();
                groups.clear();
                groups.push(JsGroup::new(0, JsGroupKind::Plain));
                control_close = false;
                prev = None;
                prev2 = None;
                prev3 = None;
            }
            let (_, w) = next_char(src, j);
            *fuel -= w as i64;
            j += w;
            continue;
        }
        if b == b'/' && (pad[j + 1] == b'/' || pad[j + 1] == b'*') {
            let Some(end) = skip_ws_comments(src, pad, n, j, fuel) else {
                return false;
            };
            j = end;
            continue;
        }
        let (ch, w) = next_char(src, j);
        if is_js_ws(ch) {
            *fuel -= w as i64;
            j += w;
            continue;
        }
        let mut end = j + w;
        let mut kind = TokKind::Op;
        if b == b'`' {
            let Some(e) = probe_template_end(src, pad, n, j, fuel) else {
                return false;
            };
            end = e;
            kind = TokKind::Str;
        } else {
            if b == b'\'' || b == b'"' {
                end = scan_quoted(pad, n, j, b, 1).0;
                kind = TokKind::Str;
            } else if b == b'/'
                && js_regex_literals
                && can_start_js_regex(
                    JsPosition {
                        src, pad, prev, prev2, start: j, control_close,
                        for_head: parens.last() == Some(&JsParenKind::For),
                    },
                    true,
                )
            {
                let (span_end, closed) = js_regex_span(src, pad, n, j);
                if closed {
                    end = span_end;
                    kind = TokKind::Regex;
                } else {
                    *fuel -= (span_end - end) as i64;
                }
            } else if py_is_alpha(ch) || matches!(ch, '_' | '$') {
                end = ident_end(src, pad, n, end, 0);
                kind = TokKind::Ident;
            } else if py_is_digit(ch) {
                end = scan_number(src, pad, n, j, false, false);
                kind = TokKind::Num;
            } else if (b == b'?' && pad[j + 1] == b'.')
                || (b == b'+' && pad[j + 1] == b'+')
                || (b == b'-' && pad[j + 1] == b'-')
            {
                end = j + 2;
            } else if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
            }
            *fuel -= (end - j) as i64;
        }
        control_close = kind == TokKind::Op
            && matches!(b, b'(' | b')' | b';')
            && update_js_parens(src, &src[j..end], prev, prev2, &mut parens);
        let raw_arg = if matches!(kind, TokKind::Op | TokKind::Ident) { &src[j..end] } else { "" };
        let role = js_group_role(
            JsPosition {
                src, pad, prev, prev2, start: j, control_close,
                for_head: parens.last() == Some(&JsParenKind::For),
            },
            raw_arg, kind, prev3, &mut groups, typescript, false,
        );
        prev3 = prev2;
        prev2 = prev;
        prev = Some(Tok { kind, start: j, end, line: 0, js_role: role, hidden_raw: true });
        j = end;
    }
    false
}

fn looks_like_ts_generic_sig_after_gt(
    text: &PaddedText,
    gt_idx: usize,
    tag_name: &str,
    fuel: &mut i64,
    js_regex_literals: bool,
    typescript: bool,
) -> bool {
    let src = text.as_str();
    let pad = text.padded();
    let n = text.len();
    let mut j = gt_idx + 1;
    while j < n && is_js_ws(next_char(src, j).0) {
        j += next_char(src, j).1;
    }
    *fuel -= (j - gt_idx - 1) as i64;
    if *fuel >= 0 && j < n && pad[j] == b'/' && (pad[j + 1] == b'/' || pad[j + 1] == b'*') {
        let Some(nj) = skip_ws_comments(src, pad, n, j, fuel) else {
            return false;
        };
        j = nj;
    }
    if j >= n || pad[j] != b'(' {
        return false;
    }
    let Some(end) = after_ts_group(src, pad, n, j, fuel) else {
        return *fuel < 0;
    };
    let Some(q) = skip_ws_comments(src, pad, n, end, fuel) else {
        return true;
    };
    if q + 1 < n && pad[q] == b'=' && pad[q + 1] == b'>' {
        return true;
    }
    (q < n && matches!(pad[q], b':' | b';'))
        && !has_closing_jsx_tag_in_scope(text, q + 1, tag_name, fuel, js_regex_literals, typescript)
}

fn is_jsx_open_tag(
    text: &PaddedText,
    lt_idx: usize,
    fuel: &mut i64,
    gaps: &mut Gaps,
    in_children: bool,
    js_regex_literals: bool,
    typescript: bool,
) -> bool {
    let src = text.as_str();
    let pad = text.padded();
    let n = text.len();
    let start = lt_idx + 1;
    if start < n && pad[start] == b'>' {
        return true;
    }
    if start >= n {
        return false;
    }
    let (sc, _) = next_char(src, start);
    if !(py_is_alpha(sc) || matches!(sc, '_' | '$')) {
        return false;
    }
    let name_end = tag_name_end(src, pad, n, start);
    let mut j = gaps.end(src, pad, n, name_end);
    if in_children && j < n && pad[j] == b'>' {
        return true;
    }
    if name_end - start == 5 && &src[start..name_end] == "const" && j < n {
        let (jc, _) = next_char(src, j);
        if py_is_alpha(jc) || matches!(jc, '_' | '$') {
            j = gaps.end(src, pad, n, ident_end(src, pad, n, j, 0));
            if j < n && matches!(pad[j], b'-' | b':') {
                return true;
            }
            if j < n && pad[j] == b'=' {
                let value = gaps.end(src, pad, n, j + 1);
                if in_children {
                    return value < n && matches!(pad[value], b'\'' | b'"' | b'{' | b'<');
                }
                let end = if value < n && matches!(pad[value], b'\'' | b'"') {
                    jsx_attr_end(pad, n, value)
                } else if value < n && pad[value] == b'{' {
                    match after_ts_group(src, pad, n, value, fuel) {
                        Some(e) => e,
                        None => return *fuel >= 0,
                    }
                } else {
                    return value < n && pad[value] == b'<';
                };
                j = gaps.end(src, pad, n, end);
            }
        }
    }
    if j >= n {
        return false;
    }
    let (c, _) = next_char(src, j);
    if c == '>' {
        return in_children
            || !looks_like_ts_generic_sig_after_gt(
                text,
                j,
                &src[start..name_end],
                fuel,
                js_regex_literals,
                typescript,
            );
    }
    if src[j..].starts_with("extends") && ident_end(src, pad, n, j, 0) == j + 7 {
        let k = gaps.end(src, pad, n, j + 7);
        if k < n && !matches!(pad[k], b'=' | b'/' | b'>') {
            return false;
        }
    }
    py_is_alpha(c) || matches!(c, '_' | '$' | '{' | '<') || (pad[j] == b'/' && pad[j + 1] == b'>')
}

/// Lex C/C++, C#, Swift, Kotlin, WGSL, JS/JSX/TS/TSX into tokens + optional template holes.
pub fn lex_cfamily(text: &PaddedText, opts: &LexOpts, capture_holes: bool) -> (Vec<Tok>, Vec<Vec<Tok>>) {
    let src = text.as_str();
    let pad = text.padded();
    let n = text.len();
    let mut fuel: i64 = (8 * n + 4096) as i64;
    let mut gaps = Gaps::default();
    let mut open_regexes = OpenRegexes::default();
    let mut hashes_end = 0;
    let mut toks: Vec<Tok> = Vec::with_capacity(n / 4 + 8);
    let mut prev: Option<Tok> = None;
    let mut prev2: Option<Tok> = None;
    let mut prev3: Option<Tok> = None;
    let mut ctx_stack: Vec<LexCtx> = Vec::new();
    let mut tmpl_starts: Vec<(usize, u32, TmplBody, bool)> = Vec::new();
    let mut template_expressions: Vec<Vec<Tok>> = Vec::new();
    let mut hole_indices: Vec<usize> = Vec::new();
    let mut js_parens: Vec<JsParenKind> = Vec::new();
    let mut js_groups: Vec<JsGroup> = vec![JsGroup::new(0, JsGroupKind::Plain)];
    let mut js_control_close = false;
    let mut failed_regex_end: usize = 0;
    let strict_dot = opts.strict_dot();
    let dollar_mode: u8 = if opts.csharp_strings { 1 } else if opts.kotlin_strings { 2 } else { 0 };
    let mut i: usize = 0;
    let mut line: u32 = 1;
    // The end of the line on which the last quote of WGSL stood.
    let mut quote_limit = 0;
    let mut at_line_start = true;

    macro_rules! emit {
        ($kind:expr, $start:expr, $end:expr, $sline:expr, $capture:expr, $jsx_end:expr, $interp:expr, $jsx_tag:expr, $hole:expr) => {{
            let kind = $kind;
            let start = $start;
            let end = $end;
            let sline = $sline;
            if matches!(kind, TokKind::Comment | TokKind::Preproc) {
                toks.push(Tok { kind, start, end, line: sline, js_role: JsRole::None, hidden_raw: false });
            } else {
                let keep_raw = tmpl_starts.is_empty() || (!hole_indices.is_empty() && $capture && !$interp);
                let mut role = if $jsx_tag && kind == TokKind::Str { JsRole::JsxAttr } else { JsRole::None };
                if $jsx_end {
                    role = JsRole::JsxClose;
                }
                if opts.js_regex_literals {
                    js_control_close = false;
                    if !($jsx_tag || $jsx_end) {
                        let group_raw = if keep_raw || kind == TokKind::Op {
                            &src[start..end]
                        } else if kind == TokKind::Ident {
                            let sl = &src[start..end];
                            if matches!(sl, "class" | "function" | "void") { sl } else { "" }
                        } else {
                            ""
                        };
                        if kind == TokKind::Op && matches!(group_raw, "(" | ")" | ";") {
                            js_control_close = update_js_parens(src, group_raw, prev, prev2, &mut js_parens);
                        }
                        role = js_group_role(
                            JsPosition {
                                src, pad, prev, prev2, start, control_close: js_control_close,
                                for_head: js_parens.last() == Some(&JsParenKind::For),
                            },
                            group_raw, kind, prev3, &mut js_groups, opts.typescript, $hole,
                        );
                    }
                }
                let tok = if !tmpl_starts.is_empty() {
                    let hidden = Tok { kind, start, end, line: sline, js_role: role, hidden_raw: true };
                    if let Some(&h_idx) = hole_indices.last() {
                        if $capture {
                            let htok = if $interp {
                                hidden
                            } else {
                                Tok { kind, start, end, line: sline, js_role: role, hidden_raw: false }
                            };
                            template_expressions[h_idx].push(htok);
                        }
                    }
                    hidden
                } else {
                    let visible = Tok { kind, start, end, line: sline, js_role: role, hidden_raw: false };
                    toks.push(visible);
                    visible
                };
                prev3 = prev2;
                prev2 = prev;
                prev = Some(tok);
            }
        }};
    }

    if (opts.js_regex_literals || opts.template_strings || opts.jsx) && pad[0] == b'#' && pad[1] == b'!' {
        i = line_end(pad, n, 2, false, LineBreakMode::LfOnly);
    }

    while i < n {
        let b = pad[i];
        let top_kind = ctx_stack.last().map(|c| c.kind);
        if b == b'\n' {
            while tmpl_starts.last().is_some_and(|t| t.3) {
                while let Some(ctx) = ctx_stack.pop() {
                    if ctx.kind == CtxKind::Tmpl {
                        js_parens.truncate(ctx.paren_depth);
                        js_groups.truncate(ctx.js_group_depth);
                        break;
                    }
                }
                hole_indices.pop();
                let (lit_start, lit_line, _, _) = tmpl_starts.pop().unwrap();
                emit!(TokKind::Str, lit_start, i, lit_line, true, false, true, false, false);
            }
            line += 1;
            i += 1;
            at_line_start = true;
            continue;
        }

        let in_children = top_kind == Some(CtxKind::Children);
        if in_children && b == b'<' && pad[i + 1] == b'/' {
            emit!(TokKind::Op, i, i + 1, line, true, false, false, true, false);
            emit!(TokKind::Op, i + 1, i + 2, line, true, false, false, true, false);
            let mut j = i + 2;
            while j < n && matches!(pad[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            line += count_newlines(&pad[i..j]);
            let end = tag_name_end(src, pad, n, j);
            if end > j {
                emit!(TokKind::Ident, j, end, line, true, false, false, true, false);
            }
            j = end;
            while j < n && matches!(pad[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            line += count_newlines(&pad[end..j]);
            if j < n && pad[j] == b'>' {
                emit!(TokKind::Op, j, j + 1, line, true, true, false, false, false);
                j += 1;
            }
            ctx_stack.pop();
            i = j;
            at_line_start = false;
            continue;
        }

        let in_jsx_tag = top_kind == Some(CtxKind::Tag);
        if opts.jsx
            && !in_jsx_tag
            && b == b'<'
            && (in_children || can_start_jsx(src, prev, prev2))
            && is_jsx_open_tag(text, i, &mut fuel, &mut gaps, in_children, opts.js_regex_literals, opts.typescript)
        {
            emit!(TokKind::Op, i, i + 1, line, true, false, false, true, false);
            i += 1;
            if i < n && pad[i] == b'>' {
                emit!(TokKind::Op, i, i + 1, line, true, false, false, true, false);
                ctx_stack.push(LexCtx {
                    kind: CtxKind::Children,
                    depth: 0,
                    close_ch: b'}',
                    close_len: 1,
                    paren_depth: 0,
                    cs_group_depth: 0,
                    js_group_depth: 0,
                });
                i += 1;
            } else {
                ctx_stack.push(LexCtx {
                    kind: CtxKind::Tag,
                    depth: 0,
                    close_ch: b'}',
                    close_len: 1,
                    paren_depth: 0,
                    cs_group_depth: 0,
                    js_group_depth: 0,
                });
            }
            at_line_start = false;
            continue;
        }

        if in_children {
            if b == b'{' {
                emit!(TokKind::Op, i, i + 1, line, true, false, false, false, true);
                ctx_stack.push(LexCtx {
                    kind: CtxKind::Expr,
                    depth: 1,
                    close_ch: b'}',
                    close_len: 1,
                    paren_depth: js_parens.len(),
                    cs_group_depth: 0,
                    js_group_depth: 0,
                });
                i += 1;
            } else {
                let j = memchr2(b'<', b'{', &pad[i + 1..n]).map_or(n, |r| i + 1 + r);
                line += count_newlines(&pad[i..j]);
                i = j;
            }
            at_line_start = false;
            continue;
        }

        if opts.wgsl
            && (matches!(b, b'\r' | 0x0b | 0x0c) || is_nel_u0085(pad, i) || is_line_sep_u2028_u2029(pad, i))
        {
            at_line_start = true;
            i += next_char(src, i).1;
            continue;
        }
        let extra_ws = if opts.js_regex_literals {
            matches!(b, 0x0b | 0x0c)
                || (b >= 0x80 && {
                    let c = next_char(src, i).0;
                    c == '\u{FEFF}' || is_unicode_zs(c)
                })
        } else if opts.csharp_strings {
            matches!(b, 0x0b | 0x0c)
                || (b >= 0x80 && {
                    let c = next_char(src, i).0;
                    c == '\u{0085}' || is_unicode_zs(c)
                })
        } else if opts.swift_strings {
            matches!(b, 0 | 0x0b | 0x0c)
        } else if opts.cpp_raw_strings || opts.preproc_lines {
            matches!(b, 0x0b | 0x0c)
        } else {
            false
        };
        if matches!(b, b' ' | b'\t' | b'\r') || is_line_sep_u2028_u2029(pad, i) || extra_ws {
            i += next_char(src, i).1;
            continue;
        }

        let start = i;
        let start_line = line;

        if opts.preproc_lines && at_line_start && b == b'#' {
            let (end, nline) = scan_preproc_line(src, pad, n, i, line, !opts.csharp_strings, opts.cpp_raw_strings);
            i = end;
            line = nline;
            emit!(TokKind::Preproc, start, i, start_line, true, false, false, false, false);
            at_line_start = false;
            continue;
        }
        if b == b'/' && pad[i + 1] == b'*' {
            i = block_comment_end(pad, n, i, opts.wgsl || opts.nested_block_comments);
            line += count_newlines(&pad[start..i]);
            at_line_start |= line != start_line || (opts.wgsl && has_wgsl_break(src, start, i));
            emit!(TokKind::Comment, start, i, start_line, true, false, false, false, false);
            continue;
        }

        let html_comment = opts.html_comments
            && !in_jsx_tag
            && (pad[i..].starts_with(b"<!--") || at_line_start && pad[i..].starts_with(b"-->"));
        at_line_start = false;
        if html_comment || b == b'/' && pad[i + 1] == b'/' {
            let mode = if opts.wgsl {
                LineBreakMode::Wgsl
            } else if opts.csharp_strings {
                LineBreakMode::CsLineComment
            } else {
                LineBreakMode::LineComment
            };
            i = line_end(pad, n, i + 2, opts.preproc_lines && !opts.csharp_strings, mode);
            line += count_newlines(&pad[start..i]);
            emit!(TokKind::Comment, start, i, start_line, true, false, false, false, false);
            continue;
        }

        if in_jsx_tag {
            let angle_depth = ctx_stack.last().unwrap().depth;
            if angle_depth == 0 && matches!(b, b'\'' | b'"') && tok_is(src, prev, "=") {
                i = jsx_attr_end(pad, n, i);
                line += count_newlines(&pad[start..i]);
                emit!(TokKind::Str, start, i, start_line, true, false, false, true, false);
                continue;
            }
            if b == b'{' {
                ctx_stack.push(LexCtx {
                    kind: CtxKind::Expr,
                    depth: 1,
                    close_ch: b'}',
                    close_len: 1,
                    paren_depth: js_parens.len(),
                    cs_group_depth: 0,
                    js_group_depth: 0,
                });
            } else if b == b'/' && angle_depth == 0 && pad[i + 1] == b'>' {
                emit!(TokKind::Op, i, i + 1, line, true, false, false, true, false);
                emit!(TokKind::Op, i + 1, i + 2, line, true, true, false, false, false);
                ctx_stack.pop();
                i += 2;
                continue;
            } else if b == b'<' {
                ctx_stack.last_mut().unwrap().depth = angle_depth + 1;
            } else if b == b'>' {
                if angle_depth > 0 {
                    ctx_stack.last_mut().unwrap().depth = angle_depth - 1;
                } else {
                    ctx_stack.last_mut().unwrap().kind = CtxKind::Children;
                }
            } else if b == b';' && angle_depth == 0 {
                ctx_stack.pop();
            }
            if matches!(b, b'{' | b'<' | b'>' | b';') {
                emit!(TokKind::Op, start, i + 1, line, true, false, false, b != b'{', b == b'{');
                i += 1;
                continue;
            }
        }

        if opts.js_regex_literals
            && b == b'/'
            && i >= failed_regex_end
            && !in_jsx_tag
            && can_start_js_regex(
                JsPosition {
                    src, pad, prev, prev2, start: i, control_close: js_control_close,
                    for_head: js_parens.last() == Some(&JsParenKind::For),
                },
                opts.jsx,
            )
        {
            let (end, closed) = js_regex_span(src, pad, n, i);
            if closed {
                emit!(TokKind::Regex, start, end, start_line, true, false, false, false, false);
                i = end;
                continue;
            }
            failed_regex_end = end;
        }

        // C# format specifier `:` inside interpolation hole
        if opts.csharp_strings
            && b == b':'
            && pad[i + 1] != b':'
            && ctx_stack
                .last()
                .is_some_and(|c| c.kind == CtxKind::Tmpl && c.depth == 1 && c.cs_group_depth == 0)
        {
            let top = ctx_stack.last().unwrap();
            let mut p = i + 1;
            let mut found = n;
            while p < n {
                let Some(rel) = memchr(top.close_ch, &pad[p..n]) else {
                    break;
                };
                let pos = p + rel;
                if pos + top.close_len <= n && pad[pos..pos + top.close_len].iter().all(|&c| c == top.close_ch) {
                    found = pos;
                    break;
                }
                p = pos + 1;
            }
            line += count_newlines(&pad[i..found]);
            i = found;
            continue;
        }

        let mut body_opt: Option<(usize, u32, TmplBody, bool, usize, bool)> = None;
        if matches!(b, b')' | b'}')
            && ctx_stack.last().is_some_and(|c| {
                c.kind == CtxKind::Tmpl
                    && c.depth == 1
                    && c.close_ch == b
                    && i + c.close_len <= n
                    && pad[i..i + c.close_len].iter().all(|&x| x == c.close_ch)
            })
        {
            let top = ctx_stack.pop().unwrap();
            js_parens.truncate(top.paren_depth);
            js_groups.truncate(top.js_group_depth);
            hole_indices.pop();
            let (s_start, s_line, body, one_line) = tmpl_starts.pop().unwrap();
            body_opt = Some((s_start, s_line, body, one_line, i + top.close_len, true));
        } else if opts.template_strings && b == b'`' {
            body_opt = Some((start, start_line, TmplBody::Js, false, i + 1, false));
        } else if opts.swift_strings && matches!(b, b'"' | b'#') {
            if b == b'#' && i >= hashes_end {
                hashes_end = i + pad[i..n].iter().take_while(|&&c| c == b'#').count();
            }
            if b == b'#' && !matches!(pad[hashes_end], b'"' | b'/') {
                // No literal starts in this run, whichever of its signs is asked.
            } else if (b == b'"' || pad[hashes_end] == b'"') && let Some((body, j, one_line)) = swift_body(pad, n, i) {
                body_opt = Some((start, start_line, body, one_line, j, false));
            } else if b == b'#'
                && let Some(end) = scan_swift_regex(pad, n, i, hashes_end, &mut open_regexes) {
                    line += count_newlines(&pad[i..end]);
                    emit!(TokKind::Regex, start, end, start_line, true, false, false, false, false);
                    i = end;
                    continue;
                }
        } else if opts.csharp_strings && matches!(b, b'@' | b'$' | b'"')
            && let Some((body, j)) = csharp_body(pad, n, i) {
                body_opt = Some((start, start_line, body, false, j, false));
            }

        if let Some((lit_start, lit_line, body, one_line, body_j, resumed)) = body_opt {
            let (end_i, nline, close_opt) = body.scan(pad, n, body_j, line);
            i = end_i;
            line = nline;
            if let Some((close_ch, close_len)) = close_opt {
                tmpl_starts.push((lit_start, lit_line, body, one_line));
                ctx_stack.push(LexCtx {
                    kind: CtxKind::Tmpl,
                    depth: 1,
                    close_ch,
                    close_len,
                    paren_depth: js_parens.len(),
                    cs_group_depth: 0,
                    js_group_depth: js_groups.len(),
                });
                emit!(TokKind::Op, i - 1, i, line, false, false, false, false, true);
                if capture_holes {
                    let h_idx = template_expressions.len();
                    template_expressions.push(Vec::new());
                    hole_indices.push(h_idx);
                }
            } else {
                emit!(TokKind::Str, lit_start, i, lit_line, true, false, resumed, false, false);
            }
            continue;
        }

        if opts.cpp_raw_strings && matches!(b, b'R' | b'u' | b'U' | b'L')
            && let Some(end) = scan_cpp_raw_string(pad, n, i) {
                line += count_newlines(&pad[i..end]);
                emit!(TokKind::Str, start, end, start_line, true, false, false, false, false);
                i = end;
                continue;
            }

        if opts.kotlin_strings || opts.swift_strings {
            if b == b'`' {
                i = kotlin_ident_end(pad, n, i);
                emit!(TokKind::Ident, start, i, start_line, true, false, false, false, false);
                continue;
            }
            if opts.kotlin_strings && (b == b'"' || b == b'$') {
                let (end, end_line) = scan_kotlin_string(pad, n, i, line, |cs, ce, cl| {
                    toks.push(Tok { kind: TokKind::Comment, start: cs, end: ce, line: cl, js_role: JsRole::None, hidden_raw: false });
                });
                if end != i {
                    i = end;
                    line = end_line;
                    emit!(TokKind::Str, start, i, start_line, true, false, false, false, false);
                    continue;
                }
            }
        }

        if b == b'"' || b == b'\'' {
            if opts.wgsl && quote_limit <= i {
                quote_limit = line_end(pad, n, i + 1, false, LineBreakMode::Wgsl);
            }
            let (end, nline) = scan_quoted(pad, if opts.wgsl { quote_limit } else { n }, i, b, line);
            if opts.wgsl {
                // WGSL has no strings and joins no lines. A quote that stays open must not hide the import below it.
                i = end;
            } else {
                i = end;
                line = nline;
            }
            let k = if b == b'"' || opts.single_quote_string { TokKind::Str } else { TokKind::Char };
            emit!(k, start, i, start_line, true, false, false, false, false);
            continue;
        }

        let (ch, ch_w) = next_char(src, i);
        if py_is_alpha(ch) || matches!(ch, '_' | '$') || (opts.js_regex_literals && !ch.is_ascii() && js_ident_start(ch)) {
            i = if opts.js_regex_literals {
                js_ident_continue_end(src, pad, n, i + ch_w)
            } else {
                ident_end(src, pad, n, i + ch_w, dollar_mode)
            };
            emit!(TokKind::Ident, start, i, start_line, true, false, false, in_jsx_tag, false);
            continue;
        }
        if opts.csharp_strings && matches!(b, b'@' | b'\\')
            && let Some(end) = super::lex_literals::cs_ident_end(src, pad, n, i) {
            i = end;
            emit!(TokKind::Ident, start, i, start_line, true, false, false, false, false);
            continue;
        }
        if opts.js_regex_literals && b == b'\\' {
            let end = js_escaped_ident_end(src, pad, n, i);
            if end > i {
                i = end;
                emit!(TokKind::Ident, start, i, start_line, true, false, false, in_jsx_tag, false);
                continue;
            }
        }
        if py_is_digit(ch) || (opts.shader_numbers && b == b'.' && i + 1 < n && py_is_digit(next_char(src, i + 1).0)) {
            i = scan_number(src, pad, n, i, strict_dot, opts.cpp_raw_strings);
            emit!(TokKind::Num, start, i, start_line, true, false, false, false, false);
            continue;
        }

        if matches!(b, b'{' | b'}' | b'(' | b')' | b'[' | b']')
            && let Some(top) = ctx_stack.last_mut()
                && matches!(top.kind, CtxKind::Expr | CtxKind::Tmpl) {
                    if opts.csharp_strings {
                        if matches!(b, b'(' | b'[') {
                            top.cs_group_depth += 1;
                        } else if matches!(b, b')' | b']') && top.cs_group_depth > 0 {
                            top.cs_group_depth -= 1;
                        }
                    }
                    let open_ch = if top.close_ch == b')' { b'(' } else { b'{' };
                    if b == open_ch {
                        top.depth += 1;
                    } else if b == top.close_ch {
                        if top.depth > 1 {
                            top.depth -= 1;
                        } else if top.kind == CtxKind::Expr {
                            let pdepth = top.paren_depth;
                            ctx_stack.pop();
                            js_parens.truncate(pdepth);
                        }
                    }
                }

        let op_len = if b < 0x80 { match_default_multi_op(&pad[i..]) } else { ch_w };
        i += op_len.min(n - i);
        emit!(TokKind::Op, start, i, start_line, true, false, false, in_jsx_tag, false);
    }

    if let Some(&(lit_start, lit_line, _, _)) = tmpl_starts.first() {
        toks.push(Tok { kind: TokKind::Str, start: lit_start, end: n, line: lit_line, js_role: JsRole::None, hidden_raw: false });
    }
    (toks, template_expressions)
}


// ---------------------------------------------------------------------------
// WGSL shader_tokens (mirrors src/goodfence/langs/shaders.py:18-77)
// ---------------------------------------------------------------------------

pub fn lex_wgsl_shader_tokens(text: &PaddedText) -> Result<Vec<Tok>, &'static str> {
    let src = text.as_str();
    let pad = text.padded();
    let n = text.len();
    let opts = LexOpts { wgsl: true, shader_numbers: true, ..LexOpts::default_opts() };
    let (tokens, _) = lex_cfamily(text, &opts, false);
    for tok in &tokens {
        if tok.kind == TokKind::Comment && src[tok.start..tok.end].starts_with("/*")
            && !block_comment_span(pad, n, tok.start, true).1 {
                return Err("unterminated block comment");
            }
    }
    let mut result = Vec::with_capacity(tokens.len());
    let mut index = 0usize;
    let mut prev_end = 0usize;
    let mut logical_start = true;
    while index < tokens.len() {
        let mut tok = tokens[index];
        if has_wgsl_break(src, prev_end, tok.start) {
            logical_start = true;
        }
        if logical_start && tok.raw(src) == "#" {
            let (dir_tok, next_idx) = crate::cfamily::lex_literals::merge_wgsl_directive(src, &tokens, index)?;
            tok = dir_tok;
            index = next_idx;
        } else {
            index += 1;
        }
        if tok.kind == TokKind::Comment {
            logical_start |= has_wgsl_break(src, tok.start, tok.end);
        } else {
            logical_start = false;
        }
        prev_end = tok.end;
        result.push(tok);
    }
    Ok(result)
}
