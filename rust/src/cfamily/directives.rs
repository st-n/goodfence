#![forbid(unsafe_code)]

//! Per-language suppressions, raw imports, bare-CR check, and 7-language test-skip detector.

use crate::cfamily::tokens::{delim_ends, match_delim, slice_safe, strip_directive_comments};
use super::lex_literals::{cs_identifier, js_identifier, splice_end};
use std::borrow::Cow;
use crate::cfamily::lang_rules::LexOpts;
use crate::cfamily::lex::{
    PaddedText, Tok, TokKind, block_comment_end, count_newlines, lex_cfamily, lex_rust,
};
use crate::facts_types::{DirectiveFact, ImportFact, LangDialect};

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
        let mut pos = 0;
        while pos < raw.len() {
            let mut best: Option<(usize, &str)> = None;
            for &needle in NEEDLES {
                if let Some(rel) = raw[pos..].find(needle) {
                    let abs = pos + rel;
                    if best.is_none_or(|(b, bn)| abs < b || (abs == b && needle.len() > bn.len())) {
                        best = Some((abs, needle));
                    }
                }
            }
            let Some((mstart, kw)) = best else {
                break;
            };
            let after = mstart + kw.len();
            let tail_end = raw[after..].find(['\r', '\n', '*']).map_or(raw.len(), |r| after + r);
            let line = tok.line + count_newlines(&raw.as_bytes()[..mstart]);
            let detail = raw[after..tail_end].trim();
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

fn scan_nolint_in_comment(raw: &str, base_line: u32, out: &mut Vec<DirectiveFact>) {
    let b = raw.as_bytes();
    let n = b.len();
    let mut pos = 0;
    while let Some(rel) = raw[pos..].find("NOLINT") {
        let start = pos + rel;
        let word_boundary = start == 0 || {
            let prev = raw[..start].chars().next_back().unwrap();
            !(prev.is_alphanumeric() || prev == '_')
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
            && let Some(close_rel) = raw[end + 1..].find(')') {
                detail = raw[end + 1..end + 1 + close_rel].trim();
                end = end + 2 + close_rel;
            }
        let line = base_line + count_newlines(&b[..start]);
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

fn splice_directive(raw: &str) -> Cow<'_, str> {
    let mut result = String::new();
    let mut start = 0;
    for (i, _) in raw.match_indices('\\') {
        if let Some(next) = splice_end(raw.as_bytes(), i, true) {
            result.push_str(&raw[start..i]);
            start = next;
        }
    }
    if start == 0 {
        return Cow::Borrowed(raw);
    }
    result.push_str(&raw[start..]);
    Cow::Owned(result)
}

pub(crate) fn extract_cpp_suppressions_and_imports(
    toks: &[Tok],
    src: &str,
    cpp_raw_strings: bool,
) -> (Vec<DirectiveFact>, Vec<ImportFact>) {
    let mut supps = Vec::new();
    let mut imports = Vec::new();
    for &tok in toks {
        let raw = tok.raw(src);
        if matches!(tok.kind, TokKind::Comment | TokKind::Preproc) && raw.contains("NOLINT") {
            if tok.kind == TokKind::Comment {
                scan_nolint_in_comment(raw, tok.line, &mut supps);
            } else if raw.len() > 1 {
                let pt = PaddedText::from_string(raw[1..].to_string());
                let opts = LexOpts { cpp_raw_strings, ..LexOpts::default_opts() };
                let (subs, _) = lex_cfamily(&pt, &opts, false);
                for sub in subs {
                    if sub.kind == TokKind::Comment {
                        scan_nolint_in_comment(sub.raw(pt.as_str()), tok.line + sub.line - 1, &mut supps);
                    }
                }
            }
        }
        if tok.kind != TokKind::Preproc {
            continue;
        }
        let raw = splice_directive(raw);
        let Some(after_hash) = raw.strip_prefix('#') else { continue };
        let stripped = strip_directive_comments(after_hash);
        let trimmed = stripped.trim_start();
        let wend = trimmed.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(trimmed.len());
        let kw = &trimmed[..wend];
        let rest = &trimmed[wend..];
        if kw == "include" {
            let r = rest.trim_start();
            if let Some(q) = r.strip_prefix('"')
                && let Some(endq) = q.find('"')
                    && endq > 0 {
                        imports.push(ImportFact {
                            raw_spec: q[..endq].to_string(),
                            kind: "include".into(),
                            line: tok.line,
                            is_type_only: false,
                        });
                    }
        } else if kw == "pragma" {
            let r = rest.trim_start();
            if let Some(w) = r.strip_prefix("warning") {
                let w = w.trim_start();
                if let Some(inner) = w.strip_prefix('(') {
                    let inner = inner.trim_start();
                    if let Some(after_dis) = inner.strip_prefix("disable")
                        && !after_dis.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                            && let Some(cp) = after_dis.find(')') {
                                let lint = after_dis[..cp].trim();
                                supps.push(DirectiveFact {
                                    kind: "suppression".to_string(),
                                    rule: "#pragma".to_string(),
                                    line: tok.line,
                                    end_line: 0,
                                    detail: if lint.is_empty() { "pragma".to_string() } else { lint.to_string() },
                                });
                            }
                }
            } else if let Some(after_cc) = r.strip_prefix("GCC").or_else(|| r.strip_prefix("clang"))
                && after_cc.starts_with(char::is_whitespace) {
                    let after_cc = after_cc.trim_start();
                    if let Some(after_diag) = after_cc.strip_prefix("diagnostic")
                        && after_diag.starts_with(char::is_whitespace) {
                            let after_diag = after_diag.trim_start();
                            if let Some(after_ign) = after_diag.strip_prefix("ignored")
                                && after_ign.starts_with(char::is_whitespace) {
                                    let tail = after_ign.trim_start();
                                    let lend = tail.find(['\r', '\n']).unwrap_or(tail.len());
                                    let lint = tail[..lend].trim();
                                    if !lint.is_empty() {
                                        supps.push(DirectiveFact {
                                            kind: "suppression".to_string(),
                                            rule: "#pragma".to_string(),
                                            line: tok.line,
                                            end_line: 0,
                                            detail: lint.to_string(),
                                        });
                                    }
                                }
                        }
                }
        }
    }
    (supps, imports)
}

fn cs_qualified_name(toks: &[Tok], mut i: usize, src: &str) -> (String, usize) {
    if i + 1 < toks.len() && cs_identifier(toks[i].raw(src)) == "global" && toks[i + 1].raw(src) == "::" {
        i += 2;
    }
    if i >= toks.len() || toks[i].kind != TokKind::Ident {
        return (String::new(), i);
    }
    let mut name = cs_identifier(toks[i].raw(src)).into_owned();
    i += 1;
    while i + 1 < toks.len() && toks[i].raw(src) == "." && toks[i + 1].kind == TokKind::Ident {
        name.push('.');
        name.push_str(&cs_identifier(toks[i + 1].raw(src)));
        i += 2;
    }
    (name, i)
}

fn cs_attr_name_start(code: &[Tok], start: usize, end: usize, src: &str) -> usize {
    if start + 1 < end && code[start].kind == TokKind::Ident && code[start + 1].raw(src) == ":" {
        start + 2
    } else {
        start
    }
}

pub(crate) fn extract_csharp_suppressions_and_imports(
    toks: &[Tok],
    all_code: &[Tok],
    src: &str,
) -> (Vec<DirectiveFact>, Vec<ImportFact>) {
    let mut supps = Vec::new();
    let mut imports = Vec::new();
    for &tok in toks {
        if tok.kind == TokKind::Preproc {
            let raw = tok.raw(src);
            if let Some(after) = raw.strip_prefix('#') {
                let a = after.trim_start();
                if let Some(a) = a.strip_prefix("pragma")
                    && a.starts_with(char::is_whitespace) {
                        let a = a.trim_start();
                        if let Some(a) = a.strip_prefix("warning")
                            && a.starts_with(char::is_whitespace) {
                                let a = a.trim_start();
                                if let Some(a) = a.strip_prefix("disable")
                                    && !a.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                                        let end = a.find(['\r', '\n']).unwrap_or(a.len());
                                        let detail = a[..end].trim();
                                        supps.push(DirectiveFact {
                                            kind: "suppression".to_string(),
                                            rule: "#pragma warning disable".to_string(),
                                            line: tok.line,
                                            end_line: 0,
                                            detail: if detail.is_empty() { "all".to_string() } else { detail.to_string() },
                                        });
                                    }
                            }
                    }
            }
        }
    }
    let mut ends_opt: Option<Vec<isize>> = None;
    for i in 0..all_code.len().saturating_sub(1) {
        let tok = all_code[i];
        let mut j = i + 1;
        if tok.raw(src) == "[" {
            let ends = ends_opt.get_or_insert_with(|| delim_ends(all_code, src));
            let close = ends[i];
            if close < 0 {
                continue;
            }
            let cu = close as usize;
            let first = cs_attr_name_start(all_code, j, cu, src);
            j = first;
            while j < cu {
                let line = if j == first { tok.line } else { all_code[j].line };
                let (name, nj) = cs_qualified_name(all_code, j, src);
                j = nj;
                if name.is_empty() {
                    break;
                }
                if j < all_code.len() && all_code[j].raw(src) == "(" {
                    let ae = ends[j];
                    if !(ae > j as isize && (ae as usize) < cu) {
                        break;
                    }
                    let aeu = ae as usize;
                    let base = name.strip_suffix("Attribute").unwrap_or(&name);
                    if matches!(base, "SuppressMessage" | "System.Diagnostics.CodeAnalysis.SuppressMessage") {
                        let lint: String = src[all_code[j].end..all_code[aeu].start].trim().chars().take(48).collect();
                        supps.push(DirectiveFact {
                            kind: "suppression".to_string(),
                            rule: "[SuppressMessage]".to_string(),
                            line,
                            end_line: 0,
                            detail: lint,
                        });
                    }
                    j = aeu + 1;
                }
                if j >= all_code.len() || all_code[j].raw(src) != "," {
                    break;
                }
                j += 1;
            }
        } else if tok.raw(src) == "using" {
            if all_code[j].raw(src) == "static" {
                j += 1;
            } else if j + 1 < all_code.len() && all_code[j].kind == TokKind::Ident && all_code[j + 1].raw(src) == "=" {
                j += 2;
            }
            let (name, end) = cs_qualified_name(all_code, j, src);
            if !name.is_empty() && end < all_code.len() && all_code[end].raw(src) == ";" {
                imports.push(ImportFact { raw_spec: name, kind: "using".into(), line: tok.line, is_type_only: false });
            }
        }
    }
    (supps, imports)
}

fn mobile_first_on_line(code: &[Tok], i: usize, src: &str) -> bool {
    i == 0 || code[i - 1].line + count_newlines(code[i - 1].raw(src).as_bytes()) < code[i].line
}

fn mobile_same_decl_line(src: &str, pad: &[u8], left: Tok, right: Tok) -> bool {
    if left.line == right.line {
        return true;
    }
    let mut j = left.end;
    while j < right.start {
        if matches!(pad[j], b' ' | b'\t' | b'\r') {
            j += 1;
        } else if pad[j] == b'/' && j + 1 < src.len() && pad[j + 1] == b'*' {
            j = block_comment_end(pad, src.len(), j, true);
        } else {
            return false;
        }
    }
    true
}

fn kotlin_path(src: &str, pad: &[u8], code: &[Tok], i: usize, wildcard: bool) -> String {
    if i + 1 >= code.len() || !mobile_same_decl_line(src, pad, code[i], code[i + 1]) {
        return String::new();
    }
    let mut j = i + 1;
    let line = code[j].line;
    let mut parts: Vec<&str> = Vec::new();
    while j < code.len() && code[j].line == line && code[j].kind == TokKind::Ident && code[j].raw(src) != "as" {
        parts.push(code[j].raw(src).trim_matches('`'));
        if j + 2 >= code.len() || code[j + 1].line != line || code[j + 1].raw(src) != "." {
            break;
        }
        j += 2;
        if wildcard && code[j].line == line && code[j].raw(src) == "*" {
            parts.push("*");
            break;
        }
    }
    parts.join(".")
}

pub(crate) fn extract_mobile_suppressions_and_imports(
    toks: &[Tok],
    code: &[Tok],
    src: &str,
    pad: &[u8],
    is_swift: bool,
) -> (Vec<DirectiveFact>, Vec<ImportFact>) {
    let mut supps = Vec::new();
    let mut imports = Vec::new();
    if is_swift {
        for &tok in toks {
            if tok.kind != TokKind::Comment {
                continue;
            }
            let raw = tok.raw(src);
            let mut pos = 0;
            while let Some(rel) = raw[pos..].find("swiftlint:disable") {
                let start = pos + rel;
                let mut k = start + "swiftlint:disable".len();
                for sub in &[":next", ":this", ":previous"] {
                    if raw[k..].starts_with(sub) {
                        k += sub.len();
                        break;
                    }
                }
                let ws_start = k;
                while k < raw.len() && raw.as_bytes()[k].is_ascii_whitespace() && !matches!(raw.as_bytes()[k], b'\r' | b'\n') {
                    k += 1;
                }
                if k == ws_start {
                    pos = start + 1;
                    continue;
                }
                let end = raw[k..].find(['\r', '\n', '*']).map_or(raw.len(), |r| k + r);
                if end > k {
                    let line = tok.line + count_newlines(&raw.as_bytes()[..start]);
                    supps.push(DirectiveFact {
                        kind: "suppression".to_string(),
                        rule: "swiftlint:disable".to_string(),
                        line,
                        end_line: 0,
                        detail: raw[k..end].trim().to_string(),
                    });
                }
                pos = end;
            }
        }
    } else {
        for (i, &tok) in code.iter().enumerate() {
            if tok.raw(src) != "@" {
                continue;
            }
            let mut j = i + 1;
            if j + 1 < code.len() && code[j].raw(src).trim_matches('`') == "file" && code[j + 1].raw(src) == ":" {
                j += 2;
            }
            if j + 1 >= code.len() || code[j].raw(src).trim_matches('`') != "Suppress" || code[j + 1].raw(src) != "(" {
                continue;
            }
            let close = match_delim(code, j + 1, src);
            if code[close].raw(src) != ")" {
                continue;
            }
            if close == code.len() - 1 {
                let mut bal = 0isize;
                for t in &code[j + 1..=close] {
                    match t.raw(src) {
                        "(" => bal += 1,
                        ")" => bal -= 1,
                        _ => {}
                    }
                }
                if bal != 0 {
                    continue;
                }
            }
            let detail: String = src[code[j + 1].end..code[close].start].trim().chars().take(48).collect();
            supps.push(DirectiveFact {
                kind: "suppression".to_string(),
                rule: "@Suppress".to_string(),
                line: tok.line,
                end_line: 0,
                detail,
            });
        }
    }
    for (i, &tok) in code.iter().enumerate() {
        if tok.raw(src) != "import" || i + 1 >= code.len() {
            continue;
        }
        let testable = is_swift
            && i >= 2
            && code[i - 2].raw(src) == "@"
            && code[i - 1].raw(src) == "testable"
            && code[i - 2].line == tok.line
            && code[i - 1].line == tok.line;
        if !testable && !mobile_first_on_line(code, i, src) {
            continue;
        }
        if is_swift {
            let mut j = i + 1;
            if !mobile_same_decl_line(src, pad, tok, code[j]) {
                continue;
            }
            if matches!(code[j].raw(src), "struct" | "class" | "enum" | "protocol" | "func" | "typealias" | "var" | "let") {
                j += 1;
                if j == code.len() || !mobile_same_decl_line(src, pad, code[j - 1], code[j]) {
                    continue;
                }
            }
            if code[j].kind == TokKind::Ident {
                imports.push(ImportFact {
                    raw_spec: code[j].raw(src).trim_matches('`').to_string(),
                    kind: "import".into(),
                    line: tok.line,
                    is_type_only: false,
                });
            }
        } else {
            let path = kotlin_path(src, pad, code, i, true);
            if !path.is_empty() {
                imports.push(ImportFact { raw_spec: path, kind: "import".into(), line: tok.line, is_type_only: false });
            }
        }
    }
    (supps, imports)
}

pub(crate) fn extract_wgsl_suppressions_and_imports(toks: &[Tok], src: &str) -> (Vec<DirectiveFact>, Vec<ImportFact>) {
    let mut supps = Vec::new();
    let mut imports = Vec::new();
    let code: Vec<Tok> = toks.iter().copied().filter(|t| t.kind != TokKind::Comment).collect();
    for (i, &tok) in code.iter().enumerate() {
        if tok.raw(src) == "diagnostic" && i + 5 < code.len() {
            let prev = if i > 0 { Some(code[i - 1]) } else { None };
            let attr = prev.is_some_and(|p| p.raw(src) == "@");
            let prev_ok = prev.is_none()
                || attr
                || prev.is_some_and(|p| p.kind == TokKind::Preproc || matches!(p.raw(src), ";" | "{" | "}"));
            if prev_ok
                && code[i + 1].raw(src) == "("
                && code[i + 2].raw(src) == "off"
                && code[i + 3].raw(src) == ","
                && code[i + 4].kind == TokKind::Ident
            {
                let mut j = i + 5;
                while j + 1 < code.len() && code[j].raw(src) == "." && code[j + 1].kind == TokKind::Ident {
                    j += 2;
                }
                let detail: String = code[i + 4..j].iter().map(|t| t.raw(src)).collect();
                if j < code.len() && code[j].raw(src) == "," {
                    j += 1;
                }
                if j < code.len() && code[j].raw(src) == ")" {
                    supps.push(DirectiveFact {
                        kind: "suppression".to_string(),
                        rule: if attr { "@diagnostic".to_string() } else { "diagnostic".to_string() },
                        line: if attr { prev.unwrap().line } else { tok.line },
                        end_line: 0,
                        detail,
                    });
                }
            }
        }
        if tok.kind == TokKind::Preproc {
            let pt = PaddedText::from_string(tok.raw(src).to_string());
            let opts = LexOpts { wgsl: true, shader_numbers: true, ..LexOpts::default_opts() };
            let (body, _) = lex_cfamily(&pt, &opts, false);
            let bcode: Vec<Tok> = body.into_iter().filter(|t| t.kind != TokKind::Comment).collect();
            if bcode.len() >= 3 && bcode[1].raw(pt.as_str()) == "import" {
                let spec: String = bcode[2..].iter().map(|t| t.raw(pt.as_str())).collect();
                imports.push(ImportFact { raw_spec: spec, kind: "oil-import".into(), line: tok.line, is_type_only: false });
            }
        } else if tok.raw(src) == "import" && i + 1 < code.len() {
            let mut j = i + 1;
            let mut spec = String::new();
            while j < code.len() && code[j].raw(src) != ";" {
                spec.push_str(code[j].raw(src));
                j += 1;
            }
            if !spec.is_empty() {
                imports.push(ImportFact { raw_spec: spec, kind: "wesl-import".into(), line: tok.line, is_type_only: false });
            }
        }
    }
    (supps, imports)
}

// ---------------------------------------------------------------------------
// Test skip & bare CR scanner (ratchet.py:359-764)
// ---------------------------------------------------------------------------

fn contains_reproducer_ci(s: &str) -> bool {
    let b = s.as_bytes();
    let needle = b"reproducer";
    if b.len() < needle.len() + 1 {
        return false;
    }
    for i in 0..=b.len() - needle.len() - 1 {
        if b[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            let mut j = i + needle.len();
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < b.len() && b[j] == b':' {
                return true;
            }
        }
    }
    false
}

fn has_reproducer_in_str_tokens(toks: &[Tok], src: &str) -> bool {
    toks.iter().any(|t| t.kind == TokKind::Str && contains_reproducer_ci(t.raw(src)))
}

fn snippet_from_tokens(toks: &[Tok], src: &str) -> String {
    let mut s = String::new();
    for (i, t) in toks.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(t.raw(src));
    }
    s.chars().take(80).collect()
}

fn token_line_bounds(toks: &[Tok], src: &str) -> (u32, u32) {
    let mut lo = u32::MAX;
    let mut hi = 0u32;
    for t in toks {
        lo = lo.min(t.line);
        hi = hi.max(t.line + count_newlines(t.raw(src).as_bytes()));
    }
    if lo == u32::MAX { (1, 1) } else { (lo, hi.max(lo)) }
}

fn split_top_level_commas<'a>(toks: &'a [Tok], src: &str) -> Vec<&'a [Tok]> {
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

fn read_dotted_ident<'a>(toks: &[Tok], start: usize, src: &'a str) -> (Vec<&'a str>, usize) {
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

fn rust_attr_ignore_args<'a>(inner: &'a [Tok], src: &str) -> Option<&'a [Tok]> {
    super::extract_rust::attributes(inner, src).into_iter()
        .find(|item| super::statements::rust_ident(item[0], src) == "ignore")
        .map(|item| &item[1..])
}

fn push_skip(out: &mut Vec<DirectiveFact>, span: &[Tok], src: &str, label: &str, snippet: String) {
    let (line, end_line) = token_line_bounds(span, src);
    out.push(DirectiveFact {
        kind: "skip".to_string(),
        rule: "goodfence-test-skip-added".to_string(),
        line,
        end_line,
        detail: format!("{label}\t{snippet}"),
    });
}

fn jsts_header_toks(toks: &[Tok], src: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut bd = 0usize;
    for &t in toks {
        match t.raw(src) {
            "{" => bd += 1,
            "}" => bd = bd.saturating_sub(1),
            _ if bd == 0 => out.push(t),
            _ => {}
        }
    }
    out
}

// None denotes a dynamic key. An invalid literal or exhausted budget is
// uncertain and must not silently turn a possible skip into a clean result.
fn key_literal(t: Tok, src: &str) -> Result<Option<String>, ()> {
    if t.kind != TokKind::Str {
        return Ok(None);
    }
    let raw = t.slice(src);
    if raw.starts_with('`')
        && raw.ends_with('`')
        && raw.len() >= 2
        && super::brace_replay::has_unescaped_template_hole(&raw[1..raw.len() - 1])
    {
        return Ok(None);
    }
    super::brace_replay::js_literal(t, src).map(Some).ok_or(())
}

fn fold_key(mut toks: &[Tok], src: &str, limit: u8) -> Result<Option<String>, ()> {
    if limit == 0 {
        return Err(());
    }
    while toks.len() >= 2
        && toks[0].raw(src) == "("
        && toks.last().unwrap().raw(src) == ")"
        && match_delim(toks, 0, src) == toks.len() - 1
    {
        toks = &toks[1..toks.len() - 1];
    }
    if let [literal] = toks {
        return key_literal(*literal, src);
    }
    let mut value = Some(String::new());
    let mut start = 0;
    let mut depth = 0usize;
    for i in 0..=toks.len() {
        match toks.get(i).map(|t| t.raw(src)) {
            Some("(" | "[" | "{") => depth += 1,
            Some(")" | "]" | "}") => depth = depth.saturating_sub(1),
            Some("+") | None if depth == 0 => {
                if start == 0 && i == toks.len() {
                    return Ok(None);
                }
                match (&mut value, fold_key(&toks[start..i], src, limit - 1)?) {
                    (Some(s), Some(part)) => s.push_str(&part),
                    _ => value = None,
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    Ok(value)
}

#[derive(Default)]
struct Members {
    skip: bool,
    only: bool,
    todo: bool,
}

impl Members {
    fn add(&mut self, name: &str, this: bool) {
        match name {
            "skip" => self.skip = true,
            "skipIf" if !this => self.skip = true,
            "only" if !this => self.only = true,
            "todo" if !this => self.todo = true,
            _ => {}
        }
    }

    fn computed(&mut self, key: &[Tok], holes: &[Vec<Tok>], src: &str, this: bool) {
        let mut visit = |seq: &[Tok], fold: bool| {
            if fold {
                match fold_key(seq, src, 64) {
                    Ok(Some(value)) => return self.add(&value, this),
                    Err(()) => return self.skip = true,
                    Ok(None) => {}
                }
            }
            for tok in seq {
                match key_literal(*tok, src) {
                    Ok(Some(value)) => self.add(&value, this),
                    Err(()) => self.skip = true,
                    _ => {}
                }
            }
        };
        let Some((open, rest)) = key.split_first() else { return };
        let Some((close, inner)) = rest.split_last() else {
            return;
        };
        match fold_key(inner, src, 64) {
            Ok(Some(value)) => return self.add(&value, this),
            Err(()) => return self.skip = true,
            Ok(None) => visit(inner, false),
        }
        for hole in holes {
            if let [first, ..] = hole.as_slice()
                && first.start > open.start
                && hole.last().unwrap().end <= close.end
            {
                visit(hole, true);
            }
        }
    }
}

fn direct_reproducer(args: &[Tok], src: &str) -> bool {
    split_top_level_commas(args, src).into_iter().any(|arg| {
        matches!(arg, [t] if super::brace_replay::js_literal(*t, src).is_some_and(|s| contains_reproducer_ci(&s)))
    })
}

const JS_CALLS: [&str; 5] = ["xit", "xtest", "xdescribe", "fit", "fdescribe"];
const JS_ROOTS: [&str; 4] = ["test", "it", "describe", "this"];

fn js_skip_hint(src: &str) -> bool {
    JS_CALLS
        .into_iter()
        .chain(["skip", "todo", "only", "\\u", "\\x"])
        .any(|s| src.contains(s))
        || src.contains('[') && JS_ROOTS.iter().any(|s| src.contains(s))
}

fn scan_jsts_skip_tokens(code: &[Tok], holes: &[Vec<Tok>], src: &str, out: &mut Vec<DirectiveFact>) {
    let raw = |k: usize| code.get(k).map_or("", |t| t.raw(src));
    let mut i = 0;
    while i < code.len() {
        let start = i;
        i += 1;
        if code[start].kind != TokKind::Ident || start > 0 && matches!(raw(start - 1), "." | "?.") {
            continue;
        }
        let ident = js_identifier(raw(start));
        let this = ident == "this";
        let simple = JS_CALLS.contains(&ident.as_ref());
        if !simple && !JS_ROOTS.contains(&ident.as_ref()) {
            continue;
        }
        let mut members = Members::default();
        let mut calls = Vec::new();
        let mut j = i;
        while j < code.len() {
            let optional = raw(j) == "?.";
            let op = j + usize::from(optional);
            if raw(op) == "(" {
                let end = match_delim(code, op, src);
                calls.push((op, end));
                j = end + 1;
                if simple || this {
                    break;
                }
            } else if simple || this && j != i {
                break;
            } else if matches!(raw(j), "." | "?.") && code.get(j + 1).is_some_and(|t| t.kind == TokKind::Ident) {
                members.add(&js_identifier(raw(j + 1)), this);
                j += 2;
            } else if raw(op) == "[" {
                let end = match_delim(code, op, src);
                members.computed(&code[op..=end], holes, src, this);
                j = end + 1;
            } else {
                break;
            }
        }
        if !members.todo && (calls.is_empty() || !(simple || members.skip || members.only)) {
            continue;
        }
        let focused = members.only || simple && !ident.starts_with('x');
        if focused
            || !calls
                .iter()
                .any(|&(lo, hi)| direct_reproducer(slice_safe(code, lo + 1, hi), src))
        {
            let span = jsts_header_toks(&code[start..j], src);
            let label = if this {
                "JS/TS this.skip()"
            } else {
                "JS/TS test.skip/.only/xit"
            };
            push_skip(out, &span, src, label, snippet_from_tokens(&span, src));
        }
        let args = calls.first().map_or(j, |&(open, _)| open + 1);
        i = (args..j).find(|&k| matches!(raw(k), "{" | "=>")).map_or(j, |k| k + 1);
    }
}

pub(crate) fn scan_skips(raw_bytes: &[u8], dialect: LangDialect) -> Vec<DirectiveFact> {
    let mut out = Vec::new();
    let is_wgsl = dialect == LangDialect::Wgsl;
    if is_wgsl {
        if raw_bytes.contains(&b'\r') && !raw_bytes.contains(&0)
            && let Ok(s) = std::str::from_utf8(raw_bytes)
                && has_bare_cr(s.as_bytes()) {
                    out.push(DirectiveFact {
                        kind: "skip".to_string(),
                        rule: "goodfence-bare-cr".to_string(),
                        line: 1,
                        end_line: 0,
                        detail: "bare carriage return".to_string(),
                    });
                }
        return out;
    }

    let raw_str = String::from_utf8_lossy(raw_bytes).into_owned();
    if has_bare_cr(raw_str.as_bytes()) {
        out.push(DirectiveFact {
            kind: "skip".to_string(),
            rule: "goodfence-bare-cr".to_string(),
            line: 1,
            end_line: 0,
            detail: "bare carriage return".to_string(),
        });
    }
    let pt = PaddedText::from_string(raw_str);
    let src = pt.as_str();
    match dialect {
        LangDialect::Rust => {
            let code: Vec<Tok> = lex_rust(&pt).into_iter().filter(|t| t.kind != TokKind::Comment).collect();
            let mut i = 0;
            while i < code.len() {
                if code[i].raw(src) == "#" && i + 1 < code.len() && code[i + 1].raw(src) == "[" {
                    let cb = match_delim(&code, i + 1, src);
                    if let Some(args) = rust_attr_ignore_args(slice_safe(&code, i + 2, cb), src)
                        && !has_reproducer_in_str_tokens(args, src) {
                            let span = &code[i..=cb];
                            push_skip(&mut out, span, src, "Rust #[ignore]", snippet_from_tokens(span, src));
                        }
                    i = cb + 1;
                    continue;
                }
                i += 1;
            }
        }
        LangDialect::JavaScript | LangDialect::Jsx | LangDialect::TypeScript | LangDialect::Tsx => {
            if !js_skip_hint(src) { return out; }
            let opts = LexOpts::for_dialect(dialect).unwrap();
            let (toks, holes) = lex_cfamily(&pt, &opts, true);
            let code: Vec<Tok> = toks.into_iter().filter(|t| t.kind != TokKind::Comment).collect();
            scan_jsts_skip_tokens(&code, &holes, src, &mut out);
            for h in &holes {
                scan_jsts_skip_tokens(h, &holes, src, &mut out);
            }
        }
        LangDialect::CSharp => {
            if !["Ignore", "Explicit", "Inconclusive", "Skip", "\\u", "\\U"].iter().any(|s| src.contains(s)) {
                return out;
            }
            let opts = LexOpts::for_dialect(dialect).unwrap();
            let (toks, _) = lex_cfamily(&pt, &opts, false);
            let code: Vec<Tok> = toks.into_iter().filter(|t| !matches!(t.kind, TokKind::Comment | TokKind::Preproc)).collect();
            let mut i = 0;
            while i < code.len() {
                if code[i].raw(src) == "[" {
                    let cb = match_delim(&code, i, src);
                    let start = cs_attr_name_start(&code, i + 1, cb, src);
                    for attr in split_top_level_commas(slice_safe(&code, start, cb), src) {
                        let (name, arg_pos) = cs_qualified_name(attr, 0, src);
                        if name.is_empty() {
                            continue;
                        }
                        let tail = name.rsplit('.').next().unwrap_or(&name);
                        let head = tail.strip_suffix("Attribute").unwrap_or(tail);
                        if matches!(head, "Ignore" | "Explicit") {
                            let arg_toks = if arg_pos < attr.len() && attr[arg_pos].raw(src) == "(" {
                                let cp = match_delim(attr, arg_pos, src);
                                slice_safe(attr, arg_pos + 1, cp)
                            } else {
                                &[]
                            };
                            if !has_reproducer_in_str_tokens(arg_toks, src) {
                                let mut span = Vec::with_capacity(attr.len() + 2);
                                span.push(code[i]);
                                span.extend_from_slice(attr);
                                span.push(code[cb]);
                                push_skip(
                                    &mut out,
                                    &span,
                                    src,
                                    "C# [Ignore] / [Explicit] / [Fact(Skip=...)]",
                                    snippet_from_tokens(attr, src),
                                );
                            }
                        } else if matches!(head, "Fact" | "Theory" | "InlineData" | "MemberData" | "ClassData")
                            && arg_pos < attr.len()
                            && attr[arg_pos].raw(src) == "("
                        {
                            let cp = match_delim(attr, arg_pos, src);
                            let arg_toks = slice_safe(attr, arg_pos + 1, cp);
                            let has_skip = arg_toks
                                .windows(2)
                                .any(|w| w[0].kind == TokKind::Ident && cs_identifier(w[0].raw(src)) == "Skip" && w[1].raw(src) == "=");
                            if has_skip && !has_reproducer_in_str_tokens(arg_toks, src) {
                                let mut span = Vec::with_capacity(attr.len() + 2);
                                span.push(code[i]);
                                span.extend_from_slice(attr);
                                span.push(code[cb]);
                                push_skip(
                                    &mut out,
                                    &span,
                                    src,
                                    "C# [Ignore] / [Explicit] / [Fact(Skip=...)]",
                                    snippet_from_tokens(attr, src),
                                );
                            }
                        }
                    }
                    i = cb + 1;
                    continue;
                }
                if code[i].kind == TokKind::Ident && (i == 0 || code[i - 1].raw(src) != ".") {
                    let (chain, j) = read_dotted_ident(&code, i, src);
                    if chain.len() >= 2
                        && cs_identifier(chain[chain.len() - 2]) == "Assert"
                        && matches!(cs_identifier(chain[chain.len() - 1]).as_ref(), "Ignore" | "Inconclusive")
                        && j < code.len()
                        && code[j].raw(src) == "("
                    {
                        let cp = match_delim(&code, j, src);
                        if !has_reproducer_in_str_tokens(slice_safe(&code, j + 1, cp), src) {
                            let span = &code[i..=cp];
                            push_skip(&mut out, span, src, "C# Assert.Ignore/Inconclusive", snippet_from_tokens(span, src));
                        }
                        i = cp + 1;
                        continue;
                    }
                }
                i += 1;
            }
        }
        LangDialect::C | LangDialect::Cpp => {
            let opts = LexOpts::for_dialect(dialect).unwrap();
            let (toks, _) = lex_cfamily(&pt, &opts, false);
            let code: Vec<Tok> = toks.into_iter().filter(|t| !matches!(t.kind, TokKind::Comment | TokKind::Preproc)).collect();
            let mut i = 0;
            while i < code.len() {
                if code[i].kind == TokKind::Ident && code[i].raw(src) == "GTEST_SKIP" && i + 1 < code.len() && code[i + 1].raw(src) == "(" {
                    let cp = match_delim(&code, i + 1, src);
                    let mut end = cp + 1;
                    if end < code.len() && code[end].raw(src) == "<<" {
                        while end < code.len() && !matches!(code[end].raw(src), ";" | "}" | ")" | "]") {
                            if matches!(code[end].raw(src), "(" | "{" | "[") {
                                end = match_delim(&code, end, src);
                            }
                            end += 1;
                        }
                        if end < code.len() && code[end].raw(src) == ";" {
                            end += 1;
                        }
                    }
                    let span = &code[i..end];
                    if !has_reproducer_in_str_tokens(span, src) {
                        push_skip(&mut out, span, src, "C/C++ DISABLED_ / GTEST_SKIP", snippet_from_tokens(span, src));
                    }
                    i = cp + 1;
                    continue;
                }
                if code[i].kind == TokKind::Ident
                    && matches!(code[i].raw(src), "TEST" | "TEST_F" | "TEST_P" | "TYPED_TEST" | "TYPED_TEST_P")
                    && i + 1 < code.len()
                    && code[i + 1].raw(src) == "("
                {
                    let cp = match_delim(&code, i + 1, src);
                    let parts = split_top_level_commas(slice_safe(&code, i + 2, cp), src);
                    let has_dis = parts
                        .iter()
                        .take(2)
                        .any(|p| !p.is_empty() && p[0].kind == TokKind::Ident && p[0].raw(src).starts_with("DISABLED_"));
                    if has_dis {
                        let span = &code[i..=cp];
                        push_skip(&mut out, span, src, "C/C++ DISABLED_ / GTEST_SKIP", snippet_from_tokens(span, src));
                    }
                    i = cp + 1;
                    continue;
                }
                i += 1;
            }
        }
        LangDialect::Swift | LangDialect::Kotlin => {
            let is_swift = dialect == LangDialect::Swift;
            let opts = LexOpts::for_dialect(dialect).unwrap();
            let (toks, _) = lex_cfamily(&pt, &opts, false);
            let code: Vec<Tok> = toks.into_iter().filter(|t| t.kind != TokKind::Comment).collect();
            let mut i = 0;
            while i < code.len() {
                if code[i].raw(src) == "@" && i + 1 < code.len() && code[i + 1].kind == TokKind::Ident {
                    let (chain, j) = read_dotted_ident(&code, i + 1, src);
                    let head = chain.last().copied().unwrap_or("").trim_matches('`');
                    if matches!(head, "Ignore" | "Disabled") {
                        let (end_idx, args) = if j < code.len() && code[j].raw(src) == "(" {
                            let cp = match_delim(&code, j, src);
                            (cp, slice_safe(&code, j + 1, cp))
                        } else {
                            (j - 1, &[][..])
                        };
                        if !has_reproducer_in_str_tokens(args, src) {
                            let span = &code[i..=end_idx];
                            push_skip(&mut out, span, src, "Swift/Kotlin test skip", snippet_from_tokens(span, src));
                        }
                        i = end_idx + 1;
                        continue;
                    }
                    if is_swift && matches!(head, "Test" | "Suite") && j < code.len() && code[j].raw(src) == "(" {
                        let cp = match_delim(&code, j, src);
                        let args = slice_safe(&code, j + 1, cp);
                        for k in 0..args.len().saturating_sub(1) {
                            if args[k].raw(src) == "." && args[k + 1].kind == TokKind::Ident && args[k + 1].raw(src).trim_matches('`') == "disabled" {
                                let dis_args = if k + 2 < args.len() && args[k + 2].raw(src) == "(" {
                                    let dcp = match_delim(args, k + 2, src);
                                    slice_safe(args, k + 3, dcp)
                                } else {
                                    &[]
                                };
                                if !has_reproducer_in_str_tokens(dis_args, src) {
                                    let span = &code[i..=cp];
                                    push_skip(&mut out, span, src, "Swift @Test(.disabled)", snippet_from_tokens(span, src));
                                }
                                break;
                            }
                        }
                        i = cp + 1;
                        continue;
                    }
                }
                if is_swift
                    && code[i].kind == TokKind::Ident
                    && matches!(code[i].raw(src).trim_matches('`'), "XCTSkip" | "XCTSkipIf" | "XCTSkipUnless")
                    && i + 1 < code.len()
                    && code[i + 1].raw(src) == "("
                {
                    let cp = match_delim(&code, i + 1, src);
                    if !has_reproducer_in_str_tokens(slice_safe(&code, i + 2, cp), src) {
                        let span = &code[i..=cp];
                        push_skip(&mut out, span, src, "Swift/Kotlin test skip", snippet_from_tokens(span, src));
                    }
                    i = cp + 1;
                    continue;
                }
                i += 1;
            }
        }
        LangDialect::Python2 | LangDialect::Wgsl => {}
    }
    out
}

fn has_bare_cr(b: &[u8]) -> bool {
    for i in 0..b.len() {
        if b[i] == b'\r' && (i + 1 == b.len() || b[i + 1] != b'\n') {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// End-line calculation matching facts.py:118-144 and top-level extractor
// ---------------------------------------------------------------------------

