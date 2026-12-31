#![forbid(unsafe_code)]

//! Rust `#[cfg(test)]` filtering, function extraction, `allow` and `expect` attributes, and imports (`rust.py`).

use crate::cfamily::statements::{RawFunc, rust_ident, split_rust_stmts, statement_fact};
use crate::cfamily::tokens::{delim_ends, match_delim, slice_safe, split_top_level_commas};
use crate::cfamily::lang_rules::{FamilyKind, StmtFact};
use crate::cfamily::lex::{Tok, TokKind};
use crate::facts_types::{DirectiveFact, ImportFact, ImportKind, ImportScope, Meaning, ModulePath, RustNames};
use rustc_hash::{FxHashMap, FxHashSet};

fn is_cfg_test(inner: &[Tok], src: &str) -> bool {
    if inner.len() == 4
        && rust_ident(inner[0], src) == "cfg"
        && inner[1].raw(src) == "("
        && rust_ident(inner[2], src) == "test"
        && inner[3].raw(src) == ")"
    {
        return true;
    }
    if inner.len() >= 7
        && rust_ident(inner[0], src) == "cfg"
        && inner[1].raw(src) == "("
        && rust_ident(inner[2], src) == "all"
        && inner[3].raw(src) == "("
        && inner[inner.len() - 2].raw(src) == ")"
        && inner[inner.len() - 1].raw(src) == ")"
    {
        let mut depth = 0isize;
        let mut part: Vec<&str> = Vec::new();
        for tok in &inner[4..inner.len() - 2] {
            let r = rust_ident(*tok, src);
            if r == "," && depth == 0 {
                if part.as_slice() == ["test"] {
                    return true;
                }
                part.clear();
            } else {
                if r == "(" {
                    depth += 1;
                } else if r == ")" {
                    depth -= 1;
                }
                part.push(r);
            }
        }
        return part.as_slice() == ["test"];
    }
    false
}

fn macro_brace(before: &[Tok], src: &str) -> bool {
    let ident = |t: &Tok| matches!(t.kind, TokKind::Ident | TokKind::RawIdent);
    match before {
        [.., name, bang] if bang.raw(src) == "!" && ident(name) =>
            !matches!(name.raw(src), "return" | "break" | "if" | "while" | "match" | "else" | "in" | "yield"),
        [.., rules, bang, name] =>
            rust_ident(*rules, src) == "macro_rules" && bang.raw(src) == "!" && ident(name),
        _ => false,
    }
}

pub(crate) fn rust_production_tokens(code: &[Tok], src: &str) -> Vec<Tok> {
    if !src.contains("cfg") || !src.contains("test") || !code.iter().any(|t| rust_ident(*t, src) == "test") {
        return code.to_vec();
    }
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let n = code.len();
    let mut i = 0;
    let mut p_depth = 0usize;
    while i < n {
        let r = code[i].raw(src);
        match r {
            "{" if p_depth == 0 && macro_brace(&code[..i], src) => {
                i = match_delim(code, i, src) + 1;
            }
            "(" | "[" => {
                p_depth += 1;
                i += 1;
            }
            ")" | "]" => {
                p_depth = p_depth.saturating_sub(1);
                i += 1;
            }
            "#" if p_depth == 0 && i + 1 < n && code[i + 1].raw(src) == "[" => {
                let attr_start = code[i].start;
                let mut has_cfg = false;
                let mut cur = i;
                while cur + 1 < n && code[cur].raw(src) == "#" && code[cur + 1].raw(src) == "[" {
                    let cb = match_delim(code, cur + 1, src);
                    if is_cfg_test(slice_safe(code, cur + 2, cb), src) {
                        has_cfg = true;
                    }
                    cur = cb + 1;
                }
                if !has_cfg {
                    i = cur;
                    continue;
                }
                let mut k = cur;
                let mut pd = 0usize;
                let mut bd = 0usize;
                let mut end_off = src.len();
                while k < n {
                    let tr = code[k].raw(src);
                    match tr {
                        "(" | "[" => pd += 1,
                        ")" | "]" => pd = pd.saturating_sub(1),
                        "{" => {
                            if pd == 0 && bd == 0 {
                                let cc = match_delim(code, k, src);
                                end_off = code[cc].end;
                                k = cc + 1;
                                break;
                            }
                            bd += 1;
                        }
                        "}" => {
                            if pd == 0 && bd == 0 {
                                end_off = code[k].start;
                                break;
                            }
                            bd = bd.saturating_sub(1);
                        }
                        ";" if pd == 0 && bd == 0 => {
                            end_off = code[k].end;
                            k += 1;
                            break;
                        }
                        _ => {}
                    }
                    k += 1;
                }
                spans.push((attr_start, end_off));
                i = k;
            }
            _ => i += 1,
        }
    }
    if spans.is_empty() {
        return code.to_vec();
    }
    let mut res = Vec::with_capacity(code.len());
    let mut pos = 0usize;
    for (s, e) in spans {
        let lo = pos + code[pos..].partition_point(|t| t.start < s);
        res.extend_from_slice(&code[pos..lo]);
        pos = lo + code[lo..].partition_point(|t| t.start < e);
    }
    res.extend_from_slice(&code[pos..]);
    res
}

pub(crate) fn extract_rust_functions(toks: &[Tok], src: &str) -> Vec<RawFunc> {
    let mut out = Vec::new();
    let mut seen: FxHashMap<String, u32> = FxHashMap::default();
    let ends = delim_ends(toks, src);
    let header_end = |mut j: usize, hi: usize| -> usize {
        let mut pd = 0usize;
        while j < hi {
            match toks[j].raw(src) {
                "(" | "[" => pd += 1,
                ")" | "]" => pd = pd.saturating_sub(1),
                "{" | ";" if pd == 0 => break,
                _ => {}
            }
            j += 1;
        }
        j
    };

    let mut scope: Vec<String> = Vec::new();
    let mut stack: Vec<(usize, usize, usize)> = vec![(0, toks.len(), 0)];
    while let Some((mut i, hi, depth)) = stack.pop() {
        scope.truncate(depth);
        while i < hi {
            let r = toks[i].raw(src);
            if r == "macro_rules" && i + 3 < hi && toks[i + 1].raw(src) == "!" && matches!(toks[i + 3].raw(src), "{" | "(" | "[") {
                i = if ends[i + 3] >= 0 { ends[i + 3] as usize + 1 } else { hi };
                continue;
            }
            let mut scope_name: Option<(String, usize)> = None;
            if r == "mod"
                && i + 2 < hi
                && matches!(toks[i + 1].kind, TokKind::Ident | TokKind::RawIdent)
                && toks[i + 2].raw(src) == "{"
            {
                scope_name = Some((format!("mod:{}", rust_ident(toks[i + 1], src)), i + 2));
            } else if r == "impl" {
                let j = header_end(i + 1, hi);
                if j < hi && toks[j].raw(src) == "{" {
                    let hdr_full: String = toks[i + 1..j].iter().map(|t| t.raw(src)).collect();
                    let hdr: String = hdr_full.chars().take(48).collect();
                    scope_name = Some((format!("impl:{hdr}"), j));
                } else {
                    i = j + 1;
                    continue;
                }
            }
            if let Some((sname, j)) = scope_name {
                let cc = if ends[j] >= 0 { (ends[j] as usize).min(hi) } else { hi };
                stack.push((cc + 1, hi, depth));
                stack.push((j + 1, cc, depth + 1));
                scope.push(sname);
                break;
            }
            if r == "fn" && i + 1 < hi && matches!(toks[i + 1].kind, TokKind::Ident | TokKind::RawIdent) {
                let fn_name = rust_ident(toks[i + 1], src);
                let j = header_end(i + 2, hi);
                if j < hi && toks[j].raw(src) == "{" {
                    let cc = if ends[j] >= 0 { ends[j] as usize } else { toks.len() - 1 };
                    let body = slice_safe(toks, j + 1, cc.min(hi));
                    let base = if scope.is_empty() {
                        format!("::{fn_name}")
                    } else {
                        format!("::{}::{fn_name}", scope.join("::"))
                    };
                    let cnt = seen.entry(base.clone()).or_insert(0);
                    *cnt += 1;
                    let sym = if *cnt > 1 { format!("{base}#{cnt}") } else { base };
                    let stmts: Vec<StmtFact> = split_rust_stmts(body, src)
                        .map(|seg| statement_fact(seg, FamilyKind::Rust, src))
                        .collect();
                    out.push(RawFunc { symbol: sym, line: toks[i].line, body_tokens: body.len() as u32, stmts });
                    i = cc + 1;
                    continue;
                }
                i = j + 1;
                continue;
            }
            i += 1;
        }
    }
    out
}

/// What a predicate of `cfg` is in every build where `test` has this value. `None` if that depends on the build.
pub(crate) fn cfg_value(predicate: &[Tok], src: &str, test: Option<bool>, depth: usize) -> Option<bool> {
    let name = rust_ident(*predicate.first()?, src);
    let [_, open, args @ .., close] = predicate else {
        return match name {
            "true" if predicate.len() == 1 => Some(true),
            "test" if predicate.len() == 1 => test,
            "false" if predicate.len() == 1 => Some(false),
            _ => None,
        };
    };
    if depth > 8 || open.raw(src) != "(" || close.raw(src) != ")" {
        return None;
    }
    let parts = split_top_level_commas(args, src);
    let values: Vec<_> = parts.iter().filter(|part| !part.is_empty()).map(|part| cfg_value(part, src, test, depth + 1)).collect();
    let decides = match (name, &values[..]) {
        ("not", [value]) => return value.map(|value| !value),
        ("all", _) => false,
        ("any", _) => true,
        _ => return None,
    };
    if values.contains(&Some(decides)) {
        return Some(decides);
    }
    values.iter().all(Option::is_some).then_some(!decides)
}

/// Expand only the attribute positions of cfg_attr, preserving source order, where `holds` says so of its predicate.
/// Jump over nested groups when splitting arguments, even in the predicate.
pub(super) fn attributes<'a>(inner: &'a [Tok], src: &str, holds: impl Fn(&[Tok]) -> bool) -> Vec<&'a [Tok]> {
    let mut items = Vec::new();
    let ends = delim_ends(inner, src);
    let mut pending = vec![(0, inner.len())];
    while let Some((lo, hi)) = pending.pop() {
        if lo >= hi || !matches!(inner[lo].kind, TokKind::Ident | TokKind::RawIdent) {
            continue;
        }
        if rust_ident(inner[lo], src) != "cfg_attr" {
            items.push(&inner[lo..hi]);
            continue;
        }
        if lo + 2 >= hi || inner[lo + 1].raw(src) != "(" {
            continue;
        }
        let end = hi.min(ends[lo + 1] as usize);
        let mut start: Option<usize> = None;
        let mut i = lo + 2;
        let first = pending.len();
        while i < end {
            if inner[i].raw(src) == "," {
                if let Some(begin) = start {
                    pending.push((begin, i));
                } else if !holds(&inner[lo + 2..i]) {
                    break;
                }
                start = Some(i + 1);
            }
            i = ends[i].max(i as isize) as usize + 1;
        }
        if let Some(begin) = start {
            pending.push((begin, end));
        }
        pending[first..].reverse();
    }
    items
}

/// Whether a `cfg_attr` can hold where no tests are built. An `allow` for tests alone silences no other build.
pub(super) fn holds_in_code(predicate: &[Tok], src: &str) -> bool {
    cfg_value(predicate, src, Some(false), 0) != Some(false)
}

pub(crate) fn extract_rust_allows(toks: &[Tok], src: &str) -> Vec<DirectiveFact> {
    let mut hits = Vec::new();
    let quoted = matcher_tokens(toks, &delim_ends(toks, src), src);
    let n = toks.len();
    let mut i = 0;
    while i < n {
        if toks[i].raw(src) == "#" && !quoted[i] {
            let is_inner = i + 1 < n && toks[i + 1].raw(src) == "!";
            let b_idx = if is_inner { i + 2 } else { i + 1 };
            if b_idx < n && toks[b_idx].raw(src) == "[" {
                let cb = match_delim(toks, b_idx, src);
                let inner = slice_safe(toks, b_idx + 1, cb);
                for item in attributes(inner, src, |predicate| holds_in_code(predicate, src)) {
                    let attr = rust_ident(item[0], src);
                    if !matches!(attr, "allow" | "expect") || item.len() < 3 || item[1].raw(src) != "(" {
                        continue;
                    }
                    let close = usize::try_from(delim_ends(item, src)[1]).unwrap_or(item.len());
                    let args = slice_safe(item, 2, close);
                    let rule = if is_inner { format!("#![{attr}]") } else { format!("#[{attr}]") };
                    let mut start = 0;
                    for end in 0..=args.len() {
                        if end < args.len() && args[end].raw(src) != "," {
                            continue;
                        }
                        let lint = &args[start..end];
                        if !lint.is_empty() && lint.iter().all(|t| t.raw(src) != "=") {
                            let detail: String = lint.iter().map(|t| t.raw(src)).collect();
                            hits.push(DirectiveFact {
                                kind: "suppression".to_string(),
                                rule: rule.clone(),
                                line: lint[0].line,
                                end_line: 0,
                                detail,
                            });
                        }
                        start = end + 1;
                    }
                }
                i = cb + 1;
                continue;
            }
        }
        i += 1;
    }
    hits
}

// The graph ignores absolute qualifiers and globs. Keep them on layer operands.
/// A path with so many names has more bytes than an import may have. It bounds groups that are nested without end.
const LONGEST_OPERAND: usize = 8192 / 3 + 2;
/// The graph takes no more names than fit behind `crate`. Only a rule that reads the file refuses a longer import.
const LONGEST_PATH: usize = (8192 - "crate".len()) / 3;

struct UsedName {
    graph: String,
    /// For the layers, if it is not the same. It ends before the first variable of a macro, and is `None` if that is the head.
    operand: Option<String>,
    /// The new name after `as`.
    alias: String,
    has_variable: bool,
}

fn expand_rust_use(toks: &[Tok], lo: usize, hi: usize, src: &str) -> Vec<UsedName> {
    let mut out = Vec::new();
    let mut path: Vec<&str> = Vec::new();
    let mut lengths: Vec<usize> = vec![0];
    let mut alias = false;
    let mut new_name = "";
    let mut has_seg = false;
    for i in lo..=hi {
        let tok_opt = toks.get(i).copied().filter(|_| i < hi);
        let raw = tok_opt.map_or(",", |t| t.raw(src));
        if raw == "{" {
            lengths.push(path.len());
            alias = false;
            has_seg = false;
        } else if matches!(raw, "," | "}") {
            if has_seg {
                let last_len = *lengths.last().unwrap();
                let end = path.len() - usize::from(path.len() > last_len && path.last() == Some(&"self"));
                let variable = path.iter().position(|name| *name == "$");
                let relative = path[..end].strip_prefix(&[""]).unwrap_or(&path[..end]);
                // The graph has the name of a lone star too, as nothing else tells of such an import.
                let named = relative.strip_suffix(&["*"]).filter(|named| !named.is_empty()).unwrap_or(relative);
                let graph: Vec<&str> = named.iter().copied().filter(|name| *name != "$").take(LONGEST_PATH).collect();
                if !graph.is_empty() {
                    let layers = &path[..variable.unwrap_or(end)];
                    let operand = if layers == graph { String::new() } else { layers.join("::") };
                    let is_named = !matches!(layers, [] | [""]);
                    out.push(UsedName {
                        graph: graph.join("::"),
                        operand: is_named.then_some(operand),
                        alias: new_name.to_owned(),
                        has_variable: variable.is_some(),
                    });
                }
            }
            if raw == "}" && lengths.len() > 1 {
                lengths.pop();
            }
            path.truncate(*lengths.last().unwrap());
            alias = false;
            new_name = "";
            has_seg = false;
        } else {
            has_seg = true;
            if raw == "as" {
                alias = true;
                new_name = tok_opt.and(toks.get(i + 1)).map_or("", |tok| rust_ident(*tok, src));
            } else if !alias && raw == "$" && i + 1 < hi && rust_ident(toks[i + 1], src) != "crate" {
                path.push("$");
            } else if !alias && let Some(tok) = tok_opt && matches!(tok.kind, TokKind::Ident | TokKind::RawIdent) {
                if path.len() < LONGEST_OPERAND {
                    path.push(rust_ident(tok, src));
                }
            } else if !alias && raw == "::" && path.is_empty() {
                path.push("");
            } else if !alias && raw == "*" {
                path.push("*");
            }
        }
    }
    out
}

// Layer imports must terminate in the same token tree. A bound such as `use<T>` imports nothing.
fn use_end(toks: &[Tok], ends: &[isize], src: &str, mut i: usize, graph: bool) -> usize {
    if i < toks.len() && toks[i].raw(src) == "<" {
        return i;
    }
    while i < toks.len() {
        match toks[i].raw(src) {
            ";" => break,
            ")" | "]" | "}" if !graph => break,
            "{" if ends[i] >= 0 => i = ends[i] as usize,
            "(" | "[" if !graph && ends[i] >= 0 => i = ends[i] as usize,
            _ => {}
        }
        i += 1;
    }
    i
}

fn rust_string(t: Tok, src: &str) -> Option<String> {
    if t.kind != TokKind::Str {
        return None;
    }
    let raw = t.raw(src);
    if let Some(rest) = raw.strip_prefix('r') {
        let (hashes, body) = rest.split_once('"')?;
        return Some(body.strip_suffix(hashes)?.strip_suffix('"')?.into());
    }
    let body = raw.strip_prefix('"')?.strip_suffix('"')?;
    let mut chars = body.chars().peekable();
    let mut value = String::new();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            value.push(ch);
            continue;
        }
        value.push(match chars.next()? {
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            '0' => '\0',
            c @ ('\\' | '"' | '\'') => c,
            'x' => char::from_u32(chars.next()?.to_digit(16)? * 16 + chars.next()?.to_digit(16)?)?,
            'u' if chars.next()? == '{' => {
                let mut code = 0u32;
                let mut digits = false;
                loop {
                    match chars.next()? {
                        '}' if digits => break,
                        '_' => continue,
                        c => {
                            digits = true;
                            code = code.checked_mul(16)?.checked_add(c.to_digit(16)?)?;
                        }
                    }
                }
                char::from_u32(code)?
            }
            '\n' => {
                while chars.next_if(|c| matches!(c, ' ' | '\t' | '\n')).is_some() {}
                continue;
            }
            _ => return None,
        });
    }
    Some(value)
}

fn include_operand(mut args: &[Tok], src: &str) -> Option<(String, ImportScope)> {
    if args.first().is_some_and(|t| t.raw(src) == "$") {
        return None;
    }
    if args.last().is_some_and(|t| t.raw(src) == ",") {
        args = &args[..args.len() - 1];
    }
    if let [arg] = args
        && let Some(name) = rust_string(*arg, src)
    {
        return Some((name, ImportScope::Include));
    }
    let tokens: Vec<_> = args
        .iter()
        .map(|t| {
            let kind = match t.kind {
                TokKind::Ident => "IDENT",
                TokKind::RawIdent => "RAW_IDENT",
                TokKind::Str => "STR",
                TokKind::Num => "NUM",
                TokKind::Char => "CHAR",
                _ => "OP",
            };
            (kind, t.raw(src))
        })
        .collect();
    Some((
        crate::graph::ascii(&serde_json::json!(tokens).to_string()),
        ImportScope::Computed,
    ))
}

fn path_overrides(inner: &[Tok], paths: &mut Vec<ModulePath>, src: &str) {
    if inner.is_empty() || paths.last().is_some_and(|p| !p.conditional) {
        return;
    }
    let conditional = rust_ident(inner[0], src) == "cfg_attr";
    for attr in attributes(inner, src, |_| true) {
        if let [name, eq, literal, ..] = attr
            && rust_ident(*name, src) == "path"
            && eq.raw(src) == "="
            && let Some(path) = rust_string(*literal, src)
        {
            paths.push(ModulePath { path, conditional });
        }
    }
}

#[derive(Default)]
struct BlockItems<'a> {
    types: FxHashSet<&'a str>,
    aliases: FxHashMap<&'a str, Alias>,
}

/// A name that a declaration gives to something else.
struct Alias {
    /// The token that begins the declaration.
    at: usize,
    spec: String,
    /// Behind a `cfg`, so the name can also keep its meaning.
    conditional: bool,
}

/// Whether one of the attributes in front of the declaration at `at` is a `cfg`.
fn is_conditional(toks: &[Tok], ends: &[isize], at: usize, src: &str) -> bool {
    let opening = |close: usize| (0..close).rev().find(|&open| ends[open] == close as isize);
    let mut end = at;
    while end > 0 {
        let last = end - 1;
        match toks[last].raw(src) {
            "pub" => end = last,
            ")" => match opening(last) {
                Some(open) if open > 0 && toks[open - 1].raw(src) == "pub" => end = open - 1,
                _ => return false,
            },
            "]" => match opening(last) {
                Some(open) if open > 0 && toks[open - 1].raw(src) == "#" => {
                    let inner = attributes(&toks[open + 1..last], src, |_| true);
                    if inner.iter().any(|attr| rust_ident(attr[0], src) == "cfg") {
                        return true;
                    }
                    end = open - 1;
                }
                _ => return false,
            },
            _ => return false,
        }
    }
    false
}

#[derive(Clone, Copy)]
struct Scope<'a> {
    end: usize,
    region: u32,
    /// First stack frame visible to layer lookups in this module.
    layer_start: usize,
    items: Option<&'a BlockItems<'a>>,
}

/// What stands in the matchers of macros, which is no code. In the arguments of a macro anything can become code, as also
/// `stringify!` can be a macro of the project.
pub(crate) fn matcher_tokens(toks: &[Tok], ends: &[isize], src: &str) -> Vec<bool> {
    let mut quoted = vec![false; toks.len()];
    if !src.contains("macro_rules") {
        return quoted;
    }
    let mut called_until = 0;
    for (i, &end) in ends.iter().enumerate() {
        if end < 0 || quoted[i] || i < called_until {
            continue;
        }
        if i >= 3 && toks[i - 3].raw(src) == "macro_rules" && toks[i - 2].raw(src) == "!" {
            quote_matchers(toks, ends, src, i, &mut quoted, None);
        } else if i >= 1 && toks[i - 1].raw(src) == "!" {
            called_until = end as usize;
        }
    }
    quoted
}

fn quote_matchers(
    toks: &[Tok],
    ends: &[isize],
    src: &str,
    open: usize,
    quoted: &mut [bool],
    mut expansions: Option<&mut [bool]>,
) {
    let (mut j, end) = (open + 1, ends[open] as usize);
    while j < end {
        let close = ends[j].max(j as isize) as usize;
        if close > j && close + 1 < end && toks[close + 1].raw(src) == "=>" {
            quoted[j..=close].fill(true);
            if let Some(expansions) = expansions.as_deref_mut() && close + 2 < end {
                let body = close + 2;
                let body_end = ends[body].max(body as isize) as usize;
                if body_end > body {
                    expansions[body..=body_end].fill(true);
                }
            }
        }
        j = close + 1;
    }
}

// Matchers and stringify! arguments are data, unless the file gives that name to a macro of its own. Expansion bodies can
// still contain imports.
fn macro_regions(toks: &[Tok], ends: &[isize], src: &str) -> (Vec<bool>, Vec<bool>) {
    let mut quoted = vec![false; toks.len()];
    let mut expanded = vec![false; toks.len()];
    if !src.contains("stringify") && !src.contains("macro_rules") {
        return (quoted, expanded);
    }
    let is_renamed = toks.windows(2).any(|pair| rust_ident(pair[0], src) == "stringify" && pair[1].raw(src) != "!");
    for (i, &end) in ends.iter().enumerate() {
        if end < 0 || quoted[i] {
            continue;
        }
        let end = end as usize;
        if i >= 2 && toks[i - 1].raw(src) == "!" && rust_ident(toks[i - 2], src) == "stringify" && !is_renamed {
            quoted[i..=end].fill(true);
        } else if i >= 3 && toks[i - 3].raw(src) == "macro_rules" && toks[i - 2].raw(src) == "!" {
            quote_matchers(toks, ends, src, i, &mut quoted, Some(&mut expanded));
        }
    }
    (quoted, expanded)
}

/// The tokens that say nothing to the layer rules: also the arguments of a `stringify!` that is a macro of the file.
fn hidden_from_layers(toks: &[Tok], ends: &[isize], quoted: &[bool], src: &str) -> Vec<bool> {
    let mut hidden = quoted.to_vec();
    if !src.contains("stringify") {
        return hidden;
    }
    for (i, call) in toks.windows(3).enumerate() {
        if ends[i + 2] >= 0 && call[1].raw(src) == "!" && rust_ident(call[0], src) == "stringify" {
            hidden[i + 2..=ends[i + 2] as usize].fill(true);
        }
    }
    hidden
}

pub(crate) fn quoted_tokens(toks: &[Tok], ends: &[isize], src: &str) -> Vec<bool> {
    macro_regions(toks, ends, src).0
}

// Index by the first token of each block. Items are visible even before their declaration.
fn block_items<'a>(toks: &[Tok], ends: &[isize], quoted: &[bool], src: &'a str) -> FxHashMap<usize, BlockItems<'a>> {
    let mut items = FxHashMap::<usize, BlockItems>::default();
    let mut blocks = Vec::new();
    for (i, pair) in toks.windows(2).enumerate() {
        if quoted[i] {
            continue;
        }
        let start = blocks.last().copied().unwrap_or(0);
        match pair[0].raw(src) {
            "{" if ends[i] >= 0 => blocks.push(i + 1),
            "}" => { blocks.pop(); }
            "enum" | "struct" | "type" | "union" | "trait" | "mod"
                if matches!(pair[1].kind, TokKind::Ident | TokKind::RawIdent) =>
            {
                items.entry(start).or_default().types.insert(rust_ident(pair[1], src));
            }
            "extern" if i + 4 < toks.len() && pair[1].raw(src) == "crate"
                && toks[i + 2].raw(src) == "self" && toks[i + 3].raw(src) == "as" =>
            {
                let alias = Alias { at: i, spec: "crate".into(), conditional: is_conditional(toks, ends, i, src) };
                items.entry(start).or_default().aliases.insert(rust_ident(toks[i + 4], src), alias);
            }
            "use" => {
                let end = use_end(toks, ends, src, i + 1, false);
                if end == toks.len() || toks[end].raw(src) != ";" {
                    continue;
                }
                for name in ["std", "core", "alloc", "proc_macro"] {
                    if !toks[i + 1..end].iter().any(|tok| rust_ident(*tok, src) == name) {
                        continue;
                    }
                    for used in expand_rust_use(toks, i + 1, end, src) {
                        let Some(operand) = used.operand else { continue };
                        let spec = if operand.is_empty() { used.graph } else { operand };
                        let own = spec.rsplit("::").next().filter(|_| !used.has_variable);
                        if if used.alias.is_empty() { own == Some(name) } else { used.alias == name } {
                            let alias = Alias { at: i, spec, conditional: is_conditional(toks, ends, i, src) };
                            items.entry(start).or_default().aliases.insert(name, alias);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    items
}

/// The names of the item that begins with the token `at`.
fn item_names(toks: &[Tok], at: usize, ends: &[isize], src: &str) -> Vec<String> {
    let raw = |i: usize| toks.get(i).map_or("", |t| t.raw(src));
    let behind = match raw(at) {
        "fn" | "struct" | "enum" | "union" | "trait" | "type" | "const" => 1,
        "static" => 1 + usize::from(raw(at + 1) == "mut"),
        "macro_rules" => 2,
        "#" | "impl" => return Vec::new(),
        _ => {
            let last = (at..toks.len()).step_by(2).find(|&i| raw(i + 1) != "::").unwrap_or(at);
            return if raw(last + 1) == "!" { vec!["!".into()] } else { Vec::new() };
        }
    };
    let Some(name) = toks.get(at + behind).filter(|t| matches!(t.kind, TokKind::Ident | TokKind::RawIdent)) else { return Vec::new() };
    let name = rust_ident(*name, src);
    let mut names = vec![name.to_owned()];
    // A brace in brackets or before `,` and `>` is a constant in the head.
    let close = |i: usize| ends[i].max(i as isize) as usize;
    let in_head = |i: usize| matches!(raw(i), "[" | "(") || raw(i) == "{" && (raw(close(i) + 1) == "," || raw(close(i) + 1).starts_with('>'));
    let mut open = if raw(at) == "trait" { at } else { toks.len() };
    while open < toks.len() && (in_head(open) || !matches!(raw(open), "{" | ";")) {
        open = if in_head(open) { close(open) + 1 } else { open + 1 };
    }
    if open < toks.len() {
        for pair in toks[open..(ends[open].max(open as isize)) as usize].windows(2) {
            match (pair[0].raw(src), pair[1].raw(src)) {
                ("fn" | "const", _) => names.push(format!("{name}::{}", rust_ident(pair[1], src))),
                (_, "!") if pair[0].kind == TokKind::Ident => names.push(format!("{name}::!")),
                _ => {}
            }
        }
    }
    names
}

/// Macros of the language and of well-known crates that a module can call and that take no file in as code.
const MAKES_NO_MODULE: &[&str] = &[
    "thread_local", "lazy_static", "bitflags", "compile_error", "criterion_group", "criterion_main",
    "concat", "env", "format", "include_bytes", "include_str", "matches", "option_env", "vec",
];

/// Whether the code can take in a file beside its plain `mod` lines: with `include!`, or with a macro that makes a module.
fn takes_files_in(toks: &[Tok], ends: &[isize], src: &str) -> bool {
    let is_mod = |tok: &Tok| rust_ident(*tok, src) == "mod";
    toks.iter().enumerate().any(|(i, tok)| match rust_ident(*tok, src) {
        "include" => true,
        "macro_rules" => ends.get(i + 3).is_some_and(|&end| toks[i..end.max(i as isize) as usize].iter().any(is_mod)),
        "macro" => toks.get(i + 1).is_some_and(|next| next.kind == TokKind::Ident),
        _ => false,
    })
}

/// The names that a format text takes from the code around it: `{NAME}`, and `NAME$` for a width.
fn captured(text: &str) -> impl Iterator<Item = &str> {
    let is_part = |c: char| c.is_alphanumeric() || c == '_';
    let behind = text.split('{').skip(1).filter_map(move |rest| rest.trim_start().split(|c| !is_part(c)).next());
    behind.chain(text.split_inclusive('$').filter_map(move |rest| rest.strip_suffix('$')?.rsplit(|c| !is_part(c)).next()))
}

/// The macros of the language that read names out of a text.
const FORMATS: &[&str] = &[
    "assert", "assert_eq", "assert_ne", "debug_assert", "debug_assert_eq", "debug_assert_ne", "eprint", "eprintln", "format",
    "format_args", "panic", "print", "println", "todo", "unimplemented", "unreachable", "write", "writeln",
];

/// Every word outside of `passing`, the places of `mod` and `pub use`.
fn said(code: &[Tok], passing: &[(usize, usize)], src: &str) -> Vec<String> {
    let mut passing = passing.iter().peekable();
    let mut words = FxHashSet::default();
    // How deep the place is inside of a format macro.
    let mut depth = 0usize;
    for (i, tok) in code.iter().enumerate() {
        if depth > 0 || i > 1 && code[i - 1].raw(src) == "!" && FORMATS.contains(&code[i - 2].raw(src)) {
            match tok.raw(src) {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        while passing.next_if(|(_, end)| *end <= tok.start).is_some() {}
        if passing.peek().is_some_and(|(start, _)| tok.start >= *start) {
            continue;
        }
        match tok.kind {
            TokKind::Ident | TokKind::RawIdent => _ = words.insert(rust_ident(*tok, src)),
            TokKind::Str if depth > 0 => words.extend(captured(tok.raw(src))),
            _ => {}
        }
    }
    let mut words: Vec<String> = words.into_iter().map(String::from).collect();
    words.sort_unstable();
    words
}

/// Preserve the graph and layer projections of the full token stream.
/// Inline module regions are local to this file.
pub(crate) fn extract_rust_imports(toks: &[Tok], prod: &[Tok], src: &str) -> (Vec<ImportFact>, RustNames) {
    let mut out = Vec::new();
    let mut names = RustNames::default();
    let mut passing = Vec::new();
    let n = toks.len();
    let ends = delim_ends(toks, src);
    let (quoted, expanded) = macro_regions(toks, &ends, src);
    let hidden = hidden_from_layers(toks, &ends, &quoted, src);
    let items = block_items(toks, &ends, &hidden, src);
    let mut scopes = vec![Scope { end: n, region: 0, layer_start: 0, items: items.get(&0) }];
    let mut block_end = 0;
    let mut overrides = Vec::new();
    let mut attr_end = 0;
    let mut include_end = 0;
    // The `include` behind the path of another crate than `std` and `core`. It is a macro of its own.
    let mut other_include = None;
    let mut graph_resume = 0;
    let mut i = 0;
    let mut live = prod.iter().peekable();
    while i < n {
        while scopes.last().is_some_and(|s| s.end <= i) {
            scopes.pop();
        }
        if quoted[i] {
            i += 1;
            continue;
        }
        let tok = toks[i];
        let raw = tok.raw(src);
        while live.peek().is_some_and(|t| t.start < tok.start) {
            live.next();
        }
        let scope = if live.peek().is_some_and(|t| t.start == tok.start) {
            ImportScope::Module
        } else {
            ImportScope::Test
        };
        let current = *scopes.last().unwrap();
        // layer_code jumps over balanced token trees except module bodies, whose
        // opening braces are consumed with their declarations below.
        if i >= block_end && ends[i] >= 0 {
            block_end = ends[i] as usize;
        }
        if raw == "{" && ends[i] >= 0 && let Some(block) = items.get(&(i + 1)) {
            scopes.push(Scope { end: ends[i] as usize, items: Some(block), ..current });
        }
        if raw == "#" && i + 1 < n {
            let inner = toks[i + 1].raw(src) == "!";
            let bracket = i + 1 + usize::from(inner);
            if bracket < n && toks[bracket].raw(src) == "[" && ends[bracket] >= 0 {
                // Attributes can contain paths, but no extern crate declarations.
                attr_end = ends[bracket] as usize;
                if !inner {
                    path_overrides(&toks[bracket + 1..attr_end], &mut overrides, src);
                }
            }
        }
        // The layer scan consumes include! arguments as one operand, after indexing block items.
        let graph_only = i < include_end || hidden[i];
        let request = |name: &str, raw_spec: String| ImportFact {
            kind: ImportKind {
                scope,
                region: current.region,
                graph_only,
                position: Some(tok.start as u32),
                ..name.into()
            },
            raw_spec,
            line: tok.line,
            is_type_only: false,
        };
        // In an attribute the layer rules read only paths.
        let declaration = |name: &str, raw_spec: String| {
            let mut fact = request(name, raw_spec);
            fact.kind.graph_only |= i < attr_end;
            fact
        };
        let reference = |name, spec: String, operand: String| {
            let mut fact = request(name, spec);
            if i < graph_resume {
                fact.kind.scope = ImportScope::LayerOnly;
            }
            let head = fact.raw_spec.split("::").next().unwrap_or_default();
            if !operand.starts_with("::") {
                let said = if operand.is_empty() { &fact.raw_spec } else { &operand };
                let look_up = |first: usize| {
                    let blocks = || scopes[first..].iter().rev().filter_map(|scope| scope.items);
                    let is_local = |spec: &str| {
                        let head = spec.split("::").next().unwrap_or_default();
                        blocks().any(|block| block.types.contains(head))
                    };
                    let is_local_type = is_local(head);
                    let alias = blocks().find_map(|block| block.aliases.get(head).filter(|alias| alias.at != i));
                    let meanings = alias.into_iter().flat_map(|alias| {
                        let spec = format!("{}{}", alias.spec, &said[head.len()..]);
                        let own = alias.conditional.then(|| Meaning { spec: said.clone(), is_local: is_local_type });
                        [Meaning { is_local: is_local(&spec), spec }].into_iter().chain(own)
                    });
                    (is_local_type, meanings.collect())
                };
                let ((is_local, meanings), in_file) = (look_up(current.layer_start), look_up(0));
                (fact.kind.local_type, fact.kind.meanings) = (is_local, meanings);
                (fact.kind.local_in_file, fact.kind.meanings_in_file) = in_file;
            }
            fact.kind.argument = operand;
            fact
        };
        if raw == "pub" {
            let open = i + 1;
            if open < n && toks[open].raw(src) == "(" && ends[open] > 0 {
                let close = ends[open] as usize;
                if let [word, place @ ..] = &toks[open + 1..close] && word.raw(src) == "in" && place.len() > 1 {
                    let names: Vec<&str> = place.iter().step_by(2).map(|name| rust_ident(*name, src)).collect();
                    let mut fact = reference("path", names.join("::"), String::new());
                    fact.kind.scope = ImportScope::LayerOnly;
                    (fact.line, fact.kind.position) = (place[0].line, Some(place[0].start as u32));
                    out.push(fact);
                }
                i = close + 1;
            } else {
                i = open;
            }
            continue;
        }
        if raw == "mod"
            && i + 2 < n
            && matches!(toks[i + 1].kind, TokKind::Ident | TokKind::RawIdent)
            && matches!(toks[i + 2].raw(src), ";" | "{")
        {
            let inline = toks[i + 2].raw(src) == "{";
            passing.extend((!inline).then_some((toks[i].start, toks[i + 2].end)));
            let mut decl = declaration(
                if inline { "inline" } else { "mod" },
                rust_ident(toks[i + 1], src).into(),
            );
            decl.kind.in_expansion = !inline && expanded[i];
            decl.kind.in_block = i < block_end;
            decl.kind.paths = std::mem::take(&mut overrides);
            let is_pub = i > 0 && match toks[i - 1].raw(src) {
                "pub" => true,
                ")" => i < 2 || toks[i - 2].raw(src) != "self",
                _ => false,
            };
            if i >= block_end && scope == ImportScope::Module && is_pub {
                names.items.push((decl.raw_spec.clone(), current.region));
            }
            if inline {
                // The production graph also indexes modules declared inside blocks.
                decl.kind.graph_only |= i < block_end || ends[i + 2] < 0;
                scopes.push(Scope {
                    end: ends[i + 2] as usize,
                    region: out.len() as u32 + 1,
                    layer_start: if decl.kind.graph_only { current.layer_start } else { scopes.len() },
                    items: items.get(&(i + 3)),
                });
            }
            out.push(decl);
            i += 3;
            continue;
        }
        if i > attr_end {
            overrides.clear();
        }
        if i >= block_end && scope == ImportScope::Module {
            let items = item_names(toks, i, &ends, src);
            names.is_open |= !MAKES_NO_MODULE.contains(&raw) && items.first().is_some_and(|name| name == "!");
            names.items.extend(items.into_iter().map(|name| (name, current.region)));
        }
        if raw == "extern" && i >= attr_end && !graph_only
            && let [krate, name, ..] = &toks[i + 1..]
            && krate.raw(src) == "crate"
        {
            let mut fact = request("extern", rust_ident(*name, src).into());
            fact.kind.scope = ImportScope::LayerOnly;
            if let [_, _, word, alias, ..] = &toks[i + 1..] && word.raw(src) == "as" {
                fact.kind.alias = rust_ident(*alias, src).into();
            }
            out.push(fact);
        }
        if raw == "use" {
            let k = use_end(toks, &ends, src, i + 1, false);
            if k < n && toks[k].raw(src) == ";" {
                // `pub(self)` says that nobody else can take it.
                let is_public = i > 0 && match toks[i - 1].raw(src) {
                    "pub" => true,
                    ")" => i < 2 || toks[i - 2].raw(src) != "self",
                    _ => false,
                };
                passing.extend(is_public.then_some((toks[i].start, toks[k].end)));
                for used in expand_rust_use(toks, i + 1, k, src) {
                    let graph_only = used.operand.is_none();
                    let mut fact = reference("use", used.graph, used.operand.unwrap_or_default());
                    fact.kind.graph_only |= graph_only || i < attr_end;
                    fact.kind.in_block = i < block_end;
                    fact.kind.is_public = is_public;
                    fact.kind.alias = used.alias;
                    out.push(fact);
                }
                if i < attr_end {
                    graph_resume = graph_resume.max(k + 1);
                    i += 1;
                    continue;
                }
                i = k + 1;
            } else {
                if i >= graph_resume && scope == ImportScope::Module {
                    let end = use_end(toks, &ends, src, i + 1, true);
                    for used in expand_rust_use(toks, i + 1, end, src) {
                        let mut fact = request("use", used.graph);
                        fact.kind.graph_only = true;
                        out.push(fact);
                    }
                    graph_resume = end + 1;
                }
                // A macro can add the semicolon. The layer rules read the names as paths in the code.
                i += 1;
            }
            continue;
        }
        if rust_ident(tok, src) == "include" && i + 2 < n && toks[i + 1].raw(src) == "!" && ends[i + 2] > 0 {
            let end = ends[i + 2] as usize;
            if other_include != Some(i) && i >= attr_end {
                include_end = include_end.max(end);
            }
            if let Some((operand, scope)) = include_operand(&toks[i + 3..end], src) {
                let mut inc = declaration("include", operand);
                inc.kind.scope = scope;
                inc.kind.graph_only |= other_include == Some(i);
                out.push(inc);
            }
        }
        if matches!(tok.kind, TokKind::Ident | TokKind::RawIdent) && i + 2 < n && toks[i + 1].raw(src) == "::" {
            let mut segs = vec![rust_ident(tok, src)];
            let mut k = i + 1;
            while k + 1 < n
                && toks[k].raw(src) == "::"
                && matches!(toks[k + 1].kind, TokKind::Ident | TokKind::RawIdent)
            {
                segs.push(rust_ident(toks[k + 1], src));
                k += 2;
            }
            let spec = segs.join("::");
            let absolute = i > 0 && toks[i - 1].raw(src) == "::";
            let operand = if absolute { format!("::{spec}") } else { String::new() };
            let mut fact = reference("path", spec, operand);
            if absolute {
                fact.kind.position = Some(toks[i - 1].start as u32);
            }
            // The value of a macro variable is not known.
            fact.kind.graph_only |= i > 0 && toks[i - 1].raw(src) == "$" && segs[0] != "crate";
            if segs.len() == 1 {
                fact.kind.scope = ImportScope::LayerOnly;
            } else if segs.last() == Some(&"include") && k < n && toks[k].raw(src) == "!" {
                k -= 1;
                let is_standard = matches!(segs[..], ["std" | "core", _] | ["std" | "core", "prelude", _, _]);
                other_include = (!is_standard).then_some(k);
            }
            out.push(fact);
            i = k;
            continue;
        }
        // Behind the brackets of a type stands an item of it, which the layer rules read like the name of a crate.
        if matches!(tok.kind, TokKind::Ident | TokKind::RawIdent) && i > 0 && toks[i - 1].raw(src) == "::" {
            let name = rust_ident(tok, src);
            let mut fact = reference("path", name.into(), format!("::{name}"));
            fact.kind.scope = ImportScope::LayerOnly;
            fact.kind.position = Some(toks[i - 1].start as u32);
            out.push(fact);
        }
        i += 1;
    }
    if out.iter().any(|fact| fact.kind.is_public) {
        names.said = said(prod, &passing, src);
    }
    // Under some conditions such a path can lead to a file that nobody has read.
    names.is_open |= out.iter().any(|fact| fact.kind == "mod" && fact.kind.paths.iter().any(|path| path.conditional));
    names.is_open |= takes_files_in(toks, &ends, src);
    (out, names)
}
