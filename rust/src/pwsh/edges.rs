#![forbid(unsafe_code)]
//! PowerShell suppression and dot-source / Import-Module edge extraction (v0.13.0 Shard B).

use std::collections::{HashMap, HashSet};

use crate::authority::script::{EdgeStatus, ImportEdge, Match, SuppressionHit};
use crate::pwsh::lex::{TokKind, Token, is_ws, lex_pwsh};
use crate::pwsh::literal::{Lit, consume_comma_list, eval_literal};
use crate::pwsh::util::{PIPE_OPS, cmd_head, cmd_name, iter_stmts, split_tokens, token_lists};

const COMMA_OP: &[&str] = &[","];

struct RawEdge {
    line: u32,
    kind: &'static str,
    target_expr: Option<String>,
    raw: String,
}

fn is_supp_attr(nm_lower: &str) -> bool {
    let rest = nm_lower.strip_prefix("system.").unwrap_or(nm_lower);
    let rest = rest.strip_prefix("diagnostics.codeanalysis.").unwrap_or(rest);
    matches!(rest, "suppressmessage" | "suppressmessageattribute")
}

fn is_anchored_fn_target(tgt: &str) -> bool {
    tgt.strip_prefix('^')
        .and_then(|s| s.strip_suffix('$'))
        .is_some_and(|inner| {
            !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

fn is_import_switch(par: &str) -> bool {
    matches!(
        par,
        "ascustomobject"
            | "cf"
            | "confirm"
            | "db"
            | "debug"
            | "disablenamechecking"
            | "force"
            | "global"
            | "noclobber"
            | "passthru"
            | "skipeditioncheck"
            | "usewindowspowershell"
            | "vb"
            | "verbose"
            | "whatif"
            | "wi"
    )
}

fn manifest_key_kind(key_lower: &str) -> Option<&'static str> {
    match key_lower {
        "rootmodule" | "moduletoprocess" | "nestedmodules" | "requiredmodules" => Some("import"),
        "scriptstoprocess" => Some("dot"),
        _ => None,
    }
}

fn norm_join_path_tokens(kids: &[&Token]) -> Option<String> {
    if kids.len() == 3
        && kids[0].v.eq_ignore_ascii_case("join-path")
        && kids[1].k == TokKind::Var
        && kids[1].v == "psscriptroot"
        && matches!(kids[2].k, TokKind::Str | TokKind::Word)
        && !kids[2].dyn_val
    {
        return Some(format!("<here>/{}", kids[2].v.replace('\\', "/")));
    }
    None
}

fn norm_path_expr(tok: Option<&Token>) -> Option<String> {
    let t = tok?;
    if matches!(t.k, TokKind::Word | TokKind::Str) && !t.dyn_val {
        return Some(t.v.replace('\\', "/"));
    }
    if matches!(t.k, TokKind::Word | TokKind::Str)
        && t.names.len() == 1
        && t.names[0] == "psscriptroot"
        && t.v.starts_with('\0')
        && t.subs.is_empty()
    {
        return Some(format!("<here>{}", t.v[1..].replace('\\', "/")));
    }
    if t.k == TokKind::Grp && t.op == "(" {
        let kids: Vec<&Token> = t.kids.as_deref().unwrap_or(&[]).iter().filter(|x| x.k != TokKind::Nl).collect();
        return norm_join_path_tokens(&kids);
    }
    None
}

fn raw_dynamic(tok: Option<&Token>) -> String {
    match tok {
        None => String::new(),
        Some(t) if t.k == TokKind::Var => format!("${}", t.v),
        Some(_) => "<dynamic>".to_owned(),
    }
}

fn hashtable_entries(kids: &[Token]) -> Vec<(String, u32, Vec<&Token>)> {
    let mut entries = Vec::new();
    let (mut i, n) = (0, kids.len());
    while i < n {
        while i < n && (kids[i].k == TokKind::Nl || (kids[i].k == TokKind::Op && kids[i].v == ";")) {
            i += 1;
        }
        if i >= n { break; }
        let kt = &kids[i];
        if matches!(kt.k, TokKind::Id | TokKind::Word | TokKind::Str) && !kt.dyn_val {
            let mut j = i + 1;
            while j < n && kids[j].k == TokKind::Nl { j += 1; }
            if j < n && kids[j].k == TokKind::Op && kids[j].v == "=" {
                j += 1;
                while j < n && kids[j].k == TokKind::Nl { j += 1; }
                let mut vals: Vec<&Token> = Vec::new();
                while j < n {
                    let t = &kids[j];
                    if t.k == TokKind::Op && t.v == ";" { j += 1; break; }
                    if t.k == TokKind::Nl {
                        j += 1;
                        if vals.last().is_some_and(|p| p.k == TokKind::Op && p.v == ",") { continue; }
                        break;
                    }
                    vals.push(t);
                    j += 1;
                }
                entries.push((kt.v.to_lowercase(), kt.line, vals));
                i = j;
                continue;
            }
        }
        i += 1;
    }
    entries
}

fn expand_module_tok(tok: &Token, depth: usize, manifest: bool) -> Vec<(Option<String>, String, u32)> {
    if depth > 16 { return vec![(None, "<dynamic>".to_owned(), tok.line)]; }
    if tok.k == TokKind::Grp && matches!(tok.op.as_str(), "@(" | "(") {
        if tok.op == "(" && let Some(jp) = norm_path_expr(Some(tok)) {
            return vec![(Some(jp.clone()), jp, tok.line)];
        }
        let mut out = Vec::new();
        for stmt in iter_stmts(tok.kids.as_deref().unwrap_or(&[])) {
            for sub in split_tokens(&stmt, COMMA_OP).0 {
                out.extend(expand_module_chunk(&sub, depth + 1, manifest));
            }
        }
        return out;
    }
    if tok.k == TokKind::Grp && tok.op == "@{" {
        for (key, _, vals) in hashtable_entries(tok.kids.as_deref().unwrap_or(&[])) {
            if key == "modulename" {
                if vals.is_empty() {
                    return if manifest { Vec::new() } else { vec![(None, "<dynamic>".to_owned(), tok.line)] };
                }
                let mut out = Vec::new();
                for sub in split_tokens(&vals, COMMA_OP).0 {
                    out.extend(expand_module_chunk(&sub, depth + 1, manifest));
                }
                return out;
            }
        }
        return vec![(None, "<dynamic>".to_owned(), tok.line)];
    }
    if let Some(expr) = norm_path_expr(Some(tok)) {
        if manifest && expr.trim_matches(is_ws).is_empty() { return Vec::new(); }
        return vec![(Some(expr.clone()), expr, tok.line)];
    }
    vec![(None, raw_dynamic(Some(tok)), tok.line)]
}

fn expand_module_chunk(chunk: &[&Token], depth: usize, manifest: bool) -> Vec<(Option<String>, String, u32)> {
    let clean: Vec<&Token> = chunk.iter().copied().filter(|t| t.k != TokKind::Nl).collect();
    if clean.is_empty() { return Vec::new(); }
    if clean.len() == 1 { return expand_module_tok(clean[0], depth, manifest); }
    if let Some(jp) = norm_join_path_tokens(&clean) {
        return vec![(Some(jp.clone()), jp, clean[0].line)];
    }
    if let Lit::Str(sv) = eval_literal(&clean, 0) {
        let expr = sv.replace('\\', "/");
        if manifest && expr.trim_matches(is_ws).is_empty() { return Vec::new(); }
        return vec![(Some(expr.clone()), expr, clean[0].line)];
    }
    vec![(None, "<dynamic>".to_owned(), clean[0].line)]
}

pub fn extract_suppressions(root: &[Token]) -> Vec<SuppressionHit> {
    let mut hits = Vec::new();
    let mut stack: Vec<(bool, &[Token])> = vec![(true, root)];
    while let Some((is_root, seq)) = stack.pop() {
        for (i, tok) in seq.iter().enumerate() {
            if tok.k == TokKind::Op && tok.v == "[" {
                let mut j = i + 1;
                let mut nm = String::new();
                while j < seq.len() {
                    if seq[j].k == TokKind::Nl {
                        j += 1;
                        continue;
                    }
                    if seq[j].k == TokKind::Id || (seq[j].k == TokKind::Op && seq[j].v == ".") {
                        nm.push_str(&seq[j].v);
                        j += 1;
                    } else {
                        break;
                    }
                }
                if is_supp_attr(&nm.to_lowercase())
                    && j < seq.len()
                    && seq[j].k == TokKind::Grp
                    && seq[j].op == "("
                {
                    let kids: Vec<&Token> = seq[j]
                        .kids
                        .as_deref()
                        .unwrap_or(&[])
                        .iter()
                        .filter(|x| x.k != TokKind::Nl)
                        .collect();
                    let (parts, _) = split_tokens(&kids, COMMA_OP);
                    let mut lint = parts
                        .first()
                        .filter(|f| f.len() == 1 && f[0].k == TokKind::Str && !f[0].dyn_val)
                        .map(|f| f[0].v.clone());
                    let mut named: HashMap<String, String> = HashMap::new();
                    for part in &parts {
                        if part.len() == 3
                            && part[0].k == TokKind::Id
                            && part[1].k == TokKind::Op
                            && part[1].v == "="
                            && matches!(part[2].k, TokKind::Str | TokKind::Id | TokKind::Word)
                            && !part[2].dyn_val
                        {
                            named.insert(part[0].v.to_lowercase(), part[2].v.clone());
                        }
                    }
                    if lint.is_none()
                        && let Some(cat) = named.get("category")
                    {
                        lint = Some(cat.clone());
                    }
                    let tgt = named.get("target").cloned().unwrap_or_default();
                    let scope_is_fn = named
                        .get("scope")
                        .is_some_and(|s| s.eq_ignore_ascii_case("function"));
                    let narrow_top = scope_is_fn && is_anchored_fn_target(&tgt);
                    let wide = is_root && !narrow_top;
                    hits.push(SuppressionHit {
                        line: tok.line,
                        kind: if wide { "pssa-wide" } else { "pssa" }.to_owned(),
                        lint: lint.unwrap_or_else(|| "*dynamic*".to_owned()),
                        target: tgt,
                        end: 0,
                    });
                }
            }
            if let Some(kids) = tok.kids.as_deref() {
                stack.push((false, kids));
            }
            for sub in &tok.subs {
                if let Some(kids) = sub.kids.as_deref() {
                    stack.push((false, kids));
                }
            }
        }
    }
    hits.sort_by(|a, b| {
        (a.line, &a.kind, &a.lint, &a.target).cmp(&(b.line, &b.kind, &b.lint, &b.target))
    });
    hits
}

fn collect_comma_items<'a>(args: &[&'a Token], start: usize) -> Vec<&'a Token> {
    let mut items = Vec::new();
    let mut j = start;
    while j < args.len() && args[j].k == TokKind::Op && args[j].v == "," {
        j += 1;
    }
    if j < args.len() && args[j].k != TokKind::Par {
        items.push(args[j]);
        j += 1;
        while j < args.len() && args[j].k == TokKind::Op && args[j].v == "," {
            while j < args.len() && args[j].k == TokKind::Op && args[j].v == "," {
                j += 1;
            }
            if j < args.len() && args[j].k != TokKind::Par {
                items.push(args[j]);
                j += 1;
            } else {
                break;
            }
        }
    }
    items
}

fn extract_raw_edges(root: &[Token], comments: &[(u32, String)]) -> Vec<RawEdge> {
    let mut edges = Vec::new();
    let mut tok_lines: HashSet<u32> = HashSet::new();
    for seq in token_lists(root) {
        for tok in seq {
            if tok.k != TokKind::Nl {
                tok_lines.insert(tok.line);
            }
        }
        for stmt in iter_stmts(seq) {
            for part in split_tokens(&stmt, PIPE_OPS).0 {
                if part.len() > 1
                    && part[0].k == TokKind::Kw
                    && part[0].v == "using"
                    && part[1].v.eq_ignore_ascii_case("module")
                {
                    let tail = &part[2..];
                    if tail.is_empty() {
                        edges.push(RawEdge { line: part[0].line, kind: "using", target_expr: None, raw: String::new() });
                    } else {
                        for chunk in split_tokens(tail, COMMA_OP).0 {
                            for (expr, raw, _) in expand_module_chunk(&chunk, 0, false) {
                                edges.push(RawEdge { line: part[0].line, kind: "using", target_expr: expr, raw });
                            }
                        }
                    }
                    continue;
                }
                let (head_tok, args, inv) = cmd_head(&part);
                let n = cmd_name(head_tok);
                if inv == "."
                    && let Some(h) = head_tok
                {
                    if h.k == TokKind::Grp && h.op == "{" {
                        continue;
                    }
                    let expr = norm_path_expr(Some(h));
                    let raw = expr.clone().unwrap_or_else(|| raw_dynamic(Some(h)));
                    edges.push(RawEdge { line: h.line, kind: "dot", target_expr: expr, raw });
                    continue;
                }
                if (n == "import-module" || n == "ipmo")
                    && let Some(h) = head_tok
                {
                    let mut start: Option<usize> = None;
                    let mut k = 0;
                    while k < args.len() {
                        if args[k].k == TokKind::Par {
                            let pv = args[k].v.as_str();
                            if matches!(pv, "n" | "na" | "nam" | "name")
                                || (pv.len() >= 2 && "fullyqualifiedname".starts_with(pv))
                            {
                                start = Some(k + 1);
                                break;
                            }
                            k = if args[k].op != ":" && is_import_switch(pv) {
                                k + 1
                            } else {
                                consume_comma_list(&args, k + 1)
                            };
                            continue;
                        }
                        start = Some(k);
                        break;
                    }
                    let items = start.map_or_else(Vec::new, |st| collect_comma_items(&args, st));
                    if items.is_empty() {
                        edges.push(RawEdge { line: h.line, kind: "import", target_expr: None, raw: String::new() });
                    } else {
                        for it in items {
                            for (expr, raw, _) in expand_module_tok(it, 0, false) {
                                edges.push(RawEdge { line: h.line, kind: "import", target_expr: expr, raw });
                            }
                        }
                    }
                }
            }
        }
    }
    for (cline, ctext) in comments {
        if tok_lines.contains(cline) || ctext.len() < 10 {
            continue;
        }
        let Some(head) = ctext.get(..9) else { continue };
        if !head.eq_ignore_ascii_case("#requires") {
            continue;
        }
        let rest = &ctext[9..];
        if !rest.chars().next().is_some_and(is_ws) {
            continue;
        }
        let Ok(lexed) = lex_pwsh(&format!("requires{rest}")) else { continue };
        let rargs: Vec<&Token> = lexed.tokens.iter().skip(1).collect();
        let mut k = 0;
        while k < rargs.len() {
            if rargs[k].k == TokKind::Par {
                let pv = rargs[k].v.as_str();
                if matches!(pv, "modules" | "module") {
                    for it in collect_comma_items(&rargs, k + 1) {
                        for (expr, raw, _) in expand_module_tok(it, 0, false) {
                            edges.push(RawEdge { line: *cline, kind: "import", target_expr: expr, raw });
                        }
                    }
                    k = consume_comma_list(&rargs, k + 1);
                } else {
                    k = if rargs[k].op != ":" && pv == "runasadministrator" {
                        k + 1
                    } else {
                        consume_comma_list(&rargs, k + 1)
                    };
                }
            } else {
                k += 1;
            }
        }
    }
    edges.sort_by(|a, b| (a.line, a.kind, &a.raw).cmp(&(b.line, b.kind, &b.raw)));
    edges
}

fn extract_manifest_edges(root: &[Token]) -> Vec<RawEdge> {
    let mut edges = Vec::new();
    for stmt in iter_stmts(root) {
        let mut cur = stmt;
        while cur.len() == 1 && cur[0].k == TokKind::Grp && cur[0].op == "(" {
            cur = cur[0].kids.as_deref().unwrap_or(&[]).iter().filter(|t| t.k != TokKind::Nl).collect();
        }
        if cur.len() == 1 && cur[0].k == TokKind::Grp && cur[0].op == "@{" {
            for (key, kline, vals) in hashtable_entries(cur[0].kids.as_deref().unwrap_or(&[])) {
                let Some(kind) = manifest_key_kind(&key) else { continue };
                if vals.is_empty() { continue; }
                for chunk in split_tokens(&vals, COMMA_OP).0 {
                    for (expr, raw, tline) in expand_module_chunk(&chunk, 0, true) {
                        edges.push(RawEdge { line: if tline != 0 { tline } else { kline }, kind, target_expr: expr, raw });
                    }
                }
            }
        }
    }
    edges.sort_by(|a, b| (a.line, a.kind, &a.raw).cmp(&(b.line, b.kind, &b.raw)));
    edges
}

fn script_dir(path: &str) -> String {
    let norm = path.replace('\\', "/");
    match norm.rsplit_once('/') {
        Some((dir, _)) => dir.to_owned(),
        None => String::new(),
    }
}

pub(crate) fn is_absolute_path(expr: &str) -> bool {
    let b = expr.as_bytes();
    expr.starts_with('/')
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

fn has_explicit_module_ext(s: &str) -> bool {
    let lower = s.to_lowercase();
    lower.ends_with(".psd1") || lower.ends_with(".psm1") || lower.ends_with(".ps1")
}

fn posix_join_norm(root: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for base in [root, rel] {
        if base.is_empty() {
            continue;
        }
        for seg in base.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                parts.pop()?;
            } else {
                parts.push(seg);
            }
        }
    }
    if parts.is_empty() { None } else { Some(parts.join("/")) }
}

fn expand_candidates(clean: &str, kind: &str) -> Vec<String> {
    if kind == "dot" || has_explicit_module_ext(clean) {
        return vec![clean.to_owned()];
    }
    let base = clean.rsplit('/').next().unwrap_or(clean);
    vec![
        format!("{clean}/{base}.psd1"),
        format!("{clean}/{base}.psm1"),
        format!("{clean}.psd1"),
        format!("{clean}.psm1"),
    ]
}

fn resolve_one<F>(
    raw_edge: &RawEdge,
    sdir: &str,
    source_roots: &[String],
    from_manifest: bool,
    lookup: &mut F,
) -> ImportEdge
where
    F: FnMut(&str) -> Match,
{
    let Some(ref target_expr) = raw_edge.target_expr else {
        return ImportEdge {
            line: raw_edge.line,
            raw: raw_edge.raw.clone(),
            kind: raw_edge.kind.to_owned(),
            target: None,
            status: EdgeStatus::Unresolved,
        };
    };
    let expr = target_expr.trim_matches(is_ws);
    if expr.is_empty() {
        return ImportEdge {
            line: raw_edge.line,
            raw: raw_edge.raw.clone(),
            kind: raw_edge.kind.to_owned(),
            target: None,
            status: EdgeStatus::Unresolved,
        };
    }
    if is_absolute_path(expr) {
        return ImportEdge {
            line: raw_edge.line,
            raw: raw_edge.raw.clone(),
            kind: raw_edge.kind.to_owned(),
            target: None,
            status: EdgeStatus::External,
        };
    }
    let (tail, roots, is_bare_module) = if let Some(rest) = expr.strip_prefix("<here>") {
        (rest.trim_start_matches('/'), vec![sdir.to_owned()], false)
    } else {
        let bare = matches!(raw_edge.kind, "import" | "using")
            && !expr.contains('/')
            && !expr.starts_with('.')
            && !has_explicit_module_ext(expr);
        let mut r = if !bare || from_manifest { vec![sdir.to_owned()] } else { Vec::new() };
        for sr in source_roots {
            let cleaned = sr.replace('\\', "/").trim_matches('/').to_owned();
            if !r.contains(&cleaned) {
                r.push(cleaned);
            }
        }
        (expr, r, bare)
    };
    for root in &roots {
        let Some(clean) = posix_join_norm(root, tail) else { continue };
        for cand in expand_candidates(&clean, raw_edge.kind) {
            match lookup(&cand) {
                Match::One(path) => {
                    return ImportEdge {
                        line: raw_edge.line,
                        raw: raw_edge.raw.clone(),
                        kind: raw_edge.kind.to_owned(),
                        target: Some(path),
                        status: EdgeStatus::Resolved,
                    };
                }
                Match::Many => {
                    return ImportEdge {
                        line: raw_edge.line,
                        raw: raw_edge.raw.clone(),
                        kind: raw_edge.kind.to_owned(),
                        target: None,
                        status: EdgeStatus::Unresolved,
                    };
                }
                Match::None => {}
            }
        }
    }
    ImportEdge {
        line: raw_edge.line,
        raw: raw_edge.raw.clone(),
        kind: raw_edge.kind.to_owned(),
        target: None,
        status: if is_bare_module { EdgeStatus::External } else { EdgeStatus::Unresolved },
    }
}

pub fn extract_and_resolve_edges<F>(
    root: &[Token],
    comments: &[(u32, String)],
    path: &str,
    source_roots: &[String],
    lookup: &mut F,
) -> Vec<ImportEdge>
where
    F: FnMut(&str) -> Match,
{
    let raw_edges = extract_raw_edges(root, comments);
    let sdir = script_dir(path);
    raw_edges.iter().map(|edge| resolve_one(edge, &sdir, source_roots, false, lookup)).collect()
}

pub fn extract_and_resolve_manifest_edges<F>(
    root: &[Token],
    path: &str,
    source_roots: &[String],
    lookup: &mut F,
) -> Vec<ImportEdge>
where
    F: FnMut(&str) -> Match,
{
    let raw_edges = extract_manifest_edges(root);
    let sdir = script_dir(path);
    raw_edges.iter().map(|edge| resolve_one(edge, &sdir, source_roots, true, lookup)).collect()
}
