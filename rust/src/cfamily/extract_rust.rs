#![forbid(unsafe_code)]

//! Rust `#[cfg(test)]` filtering, function extraction, `allow` and `expect` attributes, and imports (`rust.py`).

use crate::cfamily::statements::{RawFunc, rust_ident, split_rust_stmts, statement_fact};
use crate::cfamily::tokens::{delim_ends, match_delim, slice_safe};
use crate::cfamily::lang_rules::{FamilyKind, StmtFact};
use crate::cfamily::lex::{Tok, TokKind};
use crate::facts_types::{DirectiveFact, ImportFact, ImportKind, ImportScope, ModulePath};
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
                        .into_iter()
                        .map(|seg| statement_fact(&seg, FamilyKind::Rust, src))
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

/// Expand only the attribute positions of cfg_attr, preserving source order.
/// Jump over nested groups when splitting arguments, even in the predicate.
pub(super) fn attributes<'a>(inner: &'a [Tok], src: &str) -> Vec<&'a [Tok]> {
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
        let mut start = None;
        let mut i = lo + 2;
        let first = pending.len();
        while i < end {
            if inner[i].raw(src) == "," {
                if let Some(begin) = start {
                    pending.push((begin, i));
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

pub(crate) fn extract_rust_allows(toks: &[Tok], src: &str) -> Vec<DirectiveFact> {
    let mut hits = Vec::new();
    let n = toks.len();
    let mut i = 0;
    while i < n {
        if toks[i].raw(src) == "#" {
            let is_inner = i + 1 < n && toks[i + 1].raw(src) == "!";
            let b_idx = if is_inner { i + 2 } else { i + 1 };
            if b_idx < n && toks[b_idx].raw(src) == "[" {
                let cb = match_delim(toks, b_idx, src);
                let inner = slice_safe(toks, b_idx + 1, cb);
                for item in attributes(inner, src) {
                    let attr = rust_ident(item[0], src);
                    if !matches!(attr, "allow" | "expect") || item.len() < 3 || item[1].raw(src) != "(" {
                        continue;
                    }
                    let args = slice_safe(item, 2, match_delim(item, 1, src));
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
// A macro metavariable in head position has no concrete layer operand.
fn expand_rust_use(toks: &[Tok], lo: usize, hi: usize, src: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let mut path: Vec<&str> = Vec::new();
    let mut lengths: Vec<usize> = vec![0];
    let mut alias = false;
    let mut has_seg = false;
    let mut variable_head = false;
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
                let full = &path[..end];
                let relative = full.strip_prefix(&[""]).unwrap_or(full);
                let graph = relative.strip_suffix(&["*"]).unwrap_or(relative);
                if !graph.is_empty() {
                    let operand = if graph.len() == end { String::new() } else { full.join("::") };
                    out.push((graph.join("::"), (!variable_head).then_some(operand)));
                }
            }
            if raw == "}" && lengths.len() > 1 {
                lengths.pop();
            }
            path.truncate(*lengths.last().unwrap());
            if path.is_empty() || path == [""] {
                variable_head = false;
            }
            alias = false;
            has_seg = false;
        } else {
            has_seg = true;
            if raw == "as" {
                alias = true;
            } else if !alias && raw == "$" && (path.is_empty() || path == [""]) {
                variable_head = i + 1 < hi && rust_ident(toks[i + 1], src) != "crate";
            } else if !alias && let Some(tok) = tok_opt && matches!(tok.kind, TokKind::Ident | TokKind::RawIdent) {
                path.push(rust_ident(tok, src));
            } else if !alias && raw == "::" && path.is_empty() {
                path.push("");
            } else if !alias && raw == "*" {
                path.push("*");
            }
        }
    }
    out
}

// Layer imports must terminate in the same token tree. The graph's _graph_requests
// also consumes non-imports such as precise capture bounds (use<T>) up to a semicolon.
fn use_end(toks: &[Tok], ends: &[isize], src: &str, mut i: usize, graph: bool) -> usize {
    if !graph && i < toks.len() && toks[i].raw(src) == "<" {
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
    for attr in attributes(inner, src) {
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
    self_aliases: FxHashSet<&'a str>,
}

#[derive(Clone, Copy)]
struct Scope<'a> {
    end: usize,
    region: u32,
    /// First stack frame visible to layer lookups in this module.
    layer_start: usize,
    items: Option<&'a BlockItems<'a>>,
}

// Matchers and stringify! arguments are data. Expansion bodies can still contain imports.
fn quoted_tokens(toks: &[Tok], ends: &[isize], src: &str) -> Vec<bool> {
    let mut quoted = vec![false; toks.len()];
    for (i, &end) in ends.iter().enumerate() {
        if end < 0 || quoted[i] {
            continue;
        }
        let end = end as usize;
        if i >= 2 && toks[i - 1].raw(src) == "!" && rust_ident(toks[i - 2], src) == "stringify" {
            quoted[i..=end].fill(true);
        } else if i >= 3 && toks[i - 3].raw(src) == "macro_rules" && toks[i - 2].raw(src) == "!" {
            let mut j = i + 1;
            while j < end {
                let close = ends[j].max(j as isize) as usize;
                if close > j && close + 1 < end && toks[close + 1].raw(src) == "=>" {
                    quoted[j..=close].fill(true);
                }
                j = close + 1;
            }
        }
    }
    quoted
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
                items.entry(start).or_default().self_aliases.insert(rust_ident(toks[i + 4], src));
            }
            _ => {}
        }
    }
    items
}

/// Preserve the graph and layer projections of the full token stream.
/// Inline module regions are local to this file.
pub(crate) fn extract_rust_imports(toks: &[Tok], prod: &[Tok], src: &str) -> Vec<ImportFact> {
    let mut out = Vec::new();
    let n = toks.len();
    let ends = delim_ends(toks, src);
    let quoted = quoted_tokens(toks, &ends, src);
    let items = block_items(toks, &ends, &quoted, src);
    let mut scopes = vec![Scope { end: n, region: 0, layer_start: 0, items: items.get(&0) }];
    let mut block_end = 0;
    let mut overrides = Vec::new();
    let mut attr_end = 0;
    let mut include_end = 0;
    let mut graph_resume = 0;
    let mut i = 0;
    let mut live = prod.iter().peekable();
    while i < n {
        while scopes.last().is_some_and(|s| s.end <= i) {
            scopes.pop();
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
        // The layer scan consumes include! arguments as one operand, after indexing block items.
        let graph_only = quoted[i] || i < include_end;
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
        let reference = |name, spec: String, operand: String| {
            let mut fact = request(name, spec);
            if i < graph_resume {
                fact.kind.scope = ImportScope::LayerOnly;
            }
            let head = fact.raw_spec.split("::").next().unwrap_or_default();
            if !operand.starts_with("::") {
                for block in scopes[current.layer_start..].iter().filter_map(|s| s.items) {
                    fact.kind.self_alias |= block.self_aliases.contains(head);
                    fact.kind.local_type |= block.types.contains(head);
                }
            }
            fact.kind.argument = operand;
            fact
        };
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
        if raw == "pub" {
            i += 1;
            if i < n && toks[i].raw(src) == "(" && ends[i] > 0 {
                i = ends[i] as usize + 1;
            }
            continue;
        }
        if raw == "mod"
            && i + 2 < n
            && matches!(toks[i + 1].kind, TokKind::Ident | TokKind::RawIdent)
            && matches!(toks[i + 2].raw(src), ";" | "{")
        {
            let inline = toks[i + 2].raw(src) == "{";
            let mut decl = request(
                if inline { "inline" } else { "mod" },
                rust_ident(toks[i + 1], src).into(),
            );
            decl.kind.paths = std::mem::take(&mut overrides);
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
        if raw == "extern" && i >= attr_end && !graph_only
            && let [krate, name, ..] = &toks[i + 1..]
            && krate.raw(src) == "crate" && rust_ident(*name, src) != "self"
        {
            let mut fact = request("extern", rust_ident(*name, src).into());
            fact.kind.scope = ImportScope::LayerOnly;
            out.push(fact);
        }
        if raw == "use" {
            let k = use_end(toks, &ends, src, i + 1, false);
            if k < n && toks[k].raw(src) == ";" {
                for (full, operand) in expand_rust_use(toks, i + 1, k, src) {
                    let graph_only = operand.is_none();
                    let mut fact = reference("use", full, operand.unwrap_or_default());
                    fact.kind.graph_only |= graph_only;
                    out.push(fact);
                }
                i = k + 1;
            } else {
                if i >= graph_resume && scope == ImportScope::Module {
                    let end = use_end(toks, &ends, src, i + 1, true);
                    for (full, _) in expand_rust_use(toks, i + 1, end, src) {
                        let mut fact = request("use", full);
                        fact.kind.graph_only = true;
                        out.push(fact);
                    }
                    graph_resume = end + 1;
                }
                i = k;
            }
            continue;
        }
        if rust_ident(tok, src) == "include" && i + 2 < n && toks[i + 1].raw(src) == "!" && ends[i + 2] > 0 {
            let end = ends[i + 2] as usize;
            include_end = include_end.max(end);
            if let Some((operand, scope)) = include_operand(&toks[i + 3..end], src) {
                let mut inc = request("include", operand);
                inc.kind.scope = scope;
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
            if segs.len() >= 2 {
                let spec = segs.join("::");
                let absolute = i > 0 && toks[i - 1].raw(src) == "::";
                let operand = if absolute { format!("::{spec}") } else { String::new() };
                let mut fact = reference("path", spec, operand);
                if absolute {
                    fact.kind.position = Some(toks[i - 1].start as u32);
                }
                out.push(fact);
                if segs.last() == Some(&"include") && k < n && toks[k].raw(src) == "!" {
                    k -= 1;
                }
            }
            i = k;
            continue;
        }
        i += 1;
    }
    out
}
