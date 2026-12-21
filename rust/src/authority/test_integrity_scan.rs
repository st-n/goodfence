#![forbid(unsafe_code)]
//! Single-pass 6-language test-integrity token scanner (parity with `test_integrity.py`).

use super::{
    test_integrity_cfamily::{analyze_cpp, analyze_csharp, analyze_mobile},
    test_integrity_expr::{
        Acc, AssertSpec, BodyInput, HitSink, TView, check_assert_args, close_of, const_literal,
        eval_const_bool, is_brace_empty, is_falsy_const, is_strict_bool_true, is_tautology_cond,
        is_truthy_const, make_hit, prepare_body, py_delim_closes, py_views, safe_slice, same_pure,
        split_commas_views, strip_ts_wrappers, to_views, truncate_brace_return,
    },
};
use crate::{
    cfamily::{
        lang_rules::LexOpts,
        lex::{PaddedText, Tok, TokKind, lex_cfamily, lex_rust},
        statements::{JsCalleeCache, canon_ident, parse_jsts_callee},
        tokens::{delim_ends, js_literal, match_delim, split_top_level_commas},
    },
    facts_types::{GuttedHit, LangDialect, TestIntegrityFacts},
    python::active::{Piece, decode_python_text, python_pieces},
};

const RUST_TEST_ATTRS: &[&str] = &["test", "rstest", "wasm_bindgen_test", "test_case"];
const RUST_ASSERTS: &[&str] = &[
    "assert", "assert_eq", "assert_ne", "debug_assert", "debug_assert_eq", "debug_assert_ne",
    "assert_matches", "panic", "unreachable",
];
const PY_SKIP_DECS: &[&str] = &["skip", "skipif", "skipIf", "skipUnless", "xfail", "expectedFailure"];
const PY_STUB_DECS: &[&str] = &["abstractmethod", "overload"];
const PY_BLOCK_HDRS: &[&str] = &[
    "if", "elif", "else", "for", "while", "try", "except", "finally", "with", "def", "async", "class", "match", "case",
];
const JS_EQ_MATCHERS: &[&str] = &["toBe", "toEqual", "toStrictEqual", "eql", "equal"];
const JS_ASSERT_EQ: &[&str] = &["equal", "strictEqual", "deepEqual", "deepStrictEqual"];

fn is_test_py(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').collect();
    let file_name = parts.last().copied().unwrap_or("");
    let stem = file_name.rsplit_once('.').map_or(file_name, |(s, _)| s);
    parts[..parts.len().saturating_sub(1)].iter().any(|p| matches!(*p, "tests" | "test"))
        || stem.starts_with("test_")
        || stem.ends_with("_test")
        || stem == "conftest"
}

fn is_test_jsts(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').collect();
    if parts[..parts.len().saturating_sub(1)].iter().any(|p| {
        matches!(p.to_ascii_lowercase().as_str(), "tests" | "test" | "__tests__" | "spec" | "specs" | "e2e")
    }) {
        return true;
    }
    let file_name = parts.last().copied().unwrap_or("");
    let stem = file_name.rsplit_once('.').map_or(file_name, |(s, _)| s).to_ascii_lowercase();
    matches!(stem.as_str(), "test" | "spec")
        || stem.starts_with("test_")
        || stem.starts_with("test.")
        || stem.starts_with("spec_")
        || stem.starts_with("spec.")
        || stem.ends_with(".test")
        || stem.ends_with(".spec")
        || stem.ends_with("_test")
        || stem.ends_with("_spec")
        || stem.ends_with("-test")
        || stem.ends_with("-spec")
        || stem.contains(".test.")
        || stem.contains(".spec.")
}

// ---------------------------------------------------------------------------
// Python analyzer (reuses `python::active::python_pieces`)
// ---------------------------------------------------------------------------

fn py_dec_info(toks: &[Piece<'_>], views: &[TView<'_>], start: usize, end: usize, closes: &[usize]) -> (String, bool) {
    let mut last_id = String::new();
    let mut args_range: Option<(usize, usize)> = None;
    let mut j = start;
    while j < end {
        if toks[j].is_ident {
            last_id = canon_ident(toks[j].raw, LangDialect::Python2).into_owned();
        } else if toks[j].raw == "(" {
            let cp = closes[j];
            if cp > j {
                args_range = Some((j + 1, cp));
            }
            j = cp;
        }
        j += 1;
    }
    if !PY_SKIP_DECS.contains(&last_id.as_str()) {
        return (last_id, false);
    }
    if let Some((lo, hi)) = args_range {
        let args = split_commas_views(safe_slice(views, lo, hi));
        if let Some(a0) = args.first() {
            let cond = eval_const_bool(a0, LangDialect::Python2, 0);
            if (matches!(last_id.as_str(), "skipif" | "skipIf") && cond == Some(false))
                || (last_id == "skipUnless" && cond == Some(true))
            {
                return (last_id, false);
            }
        }
    }
    (last_id, true)
}

fn analyze_python(rel: &str, raw: &[u8]) -> TestIntegrityFacts {
    if rel.to_ascii_lowercase().ends_with(".pyi") || !is_test_py(rel) {
        return TestIntegrityFacts::default();
    }
    let mut src = decode_python_text(raw);
    if std::str::from_utf8(raw).is_err() && src.contains('\u{fffd}') {
        src = src.replace('\u{fffd}', "");
    }
    let toks = python_pieces(&src);
    let n = toks.len();
    let closes = py_delim_closes(&toks);
    let views = py_views(&toks);
    let mut acc = Acc::default();
    let mut class_stack: Vec<(usize, String, bool)> = Vec::new();
    let mut pending_decs: Vec<(usize, String, bool)> = Vec::new();

    let mut i = 0usize;
    while i < n {
        let tok = &toks[i];
        if tok.logical_start {
            while class_stack.last().is_some_and(|&(c, _, _)| tok.column <= c) {
                class_stack.pop();
            }
            if tok.raw != "@" && !(tok.is_ident && matches!(tok.raw, "def" | "async" | "class")) {
                pending_decs.clear();
            }
        }
        if tok.logical_start && tok.raw == "@" {
            let dec_col = tok.column;
            let mut j = i + 1;
            while j < n && (!toks[j].logical_start || j == i + 1) {
                if toks[j].raw == "(" {
                    j = closes[j];
                }
                j += 1;
            }
            let (d_name, d_skip) = py_dec_info(&toks, &views, i + 1, j, &closes);
            pending_decs.push((dec_col, d_name, d_skip));
            i = j;
            continue;
        }
        if tok.logical_start && tok.is_ident && tok.raw == "class" && i + 1 < n {
            let parent_skip = class_stack.iter().any(|&(_, _, sk)| sk);
            let cls_skip = parent_skip || pending_decs.iter().any(|&(c, _, sk)| c == tok.column && sk);
            let cls_name = if toks[i + 1].is_ident {
                canon_ident(toks[i + 1].raw, LangDialect::Python2).into_owned()
            } else {
                String::new()
            };
            class_stack.push((tok.column, cls_name, cls_skip));
            pending_decs.clear();
            i += 1;
            continue;
        }
        let is_def = tok.logical_start
            && ((tok.is_ident && tok.raw == "def")
                || (tok.is_ident && tok.raw == "async" && i + 1 < n && toks[i + 1].raw == "def"));
        if !is_def {
            i += 1;
            continue;
        }
        let def_col = tok.column;
        let def_idx = if tok.raw == "async" { i + 1 } else { i };
        if def_idx + 1 >= n || !toks[def_idx + 1].is_ident {
            pending_decs.clear();
            i += 1;
            continue;
        }
        let fn_name = canon_ident(toks[def_idx + 1].raw, LangDialect::Python2).into_owned();
        let fn_line = toks[def_idx].line;
        let decs: Vec<(String, bool)> = pending_decs
            .iter()
            .filter(|(c, _, _)| *c == def_col)
            .map(|(_, d, sk)| (d.clone(), *sk))
            .collect();
        pending_decs.clear();

        let (mut k, mut depth, mut colon) = (def_idx + 2, 0usize, None);
        while k < n {
            match toks[k].raw {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth = depth.saturating_sub(1),
                ":" if depth == 0 => { colon = Some(k); break; }
                _ => {}
            }
            k += 1;
        }
        let Some(colon) = colon else { i += 1; continue; };
        let body_lo = colon + 1;
        let body_hi = if body_lo < n && !toks[body_lo].logical_start {
            let mut hi = body_lo;
            while hi < n && !toks[hi].logical_start { hi += 1; }
            hi
        } else {
            let mut hi = body_lo;
            while hi < n && !(toks[hi].logical_start && toks[hi].column <= def_col) { hi += 1; }
            hi
        };
        let in_skipped_class = class_stack.iter().any(|&(c, _, sk)| def_col > c && sk);
        let is_skipped = in_skipped_class || decs.iter().any(|&(_, sk)| sk);
        let is_stub = decs.iter().any(|(d, _)| PY_STUB_DECS.contains(&d.as_str()));
        if fn_name.starts_with("test") && !is_stub {
            let (a_cnt, hits) = inspect_python_body(
                &fn_name,
                fn_line,
                safe_slice(&toks, body_lo, body_hi),
                safe_slice(&views, body_lo, body_hi),
                body_lo,
                &closes,
            );
            let mut parts: Vec<&str> = class_stack
                .iter()
                .filter(|(c, nm, _)| def_col > *c && !nm.is_empty())
                .map(|(_, nm, _)| nm.as_str())
                .collect();
            parts.push(&fn_name);
            let qual_name = parts.join(".");
            acc.record_qualified(qual_name, fn_line, a_cnt, hits, is_skipped);
        }
        i = def_idx + 1;
    }
    acc.finish()
}

fn py_ellipsis(body: &[Piece<'_>], idx: usize) -> usize {
    if body[idx].raw == "..." {
        1
    } else if idx + 2 < body.len() && body[idx].raw == "." && body[idx + 1].raw == "." && body[idx + 2].raw == "." {
        3
    } else {
        0
    }
}

fn py_skip_nested(body: &[Piece<'_>], k: usize) -> usize {
    let col = body[k].column;
    let mut j = k + 1;
    while j < body.len() && !(body[j].logical_start && body[j].column <= col) {
        j += 1;
    }
    j
}

fn py_truncate_return(body: &[Piece<'_>]) -> usize {
    let m = body.len();
    if m == 0 {
        return 0;
    }
    let inline = !body[0].logical_start;
    let base_col = if inline { None } else { Some(body[0].column) };
    let mut line_outer = inline;
    let mut depth = 0usize;
    let mut k = 0usize;
    while k < m {
        let t = &body[k];
        if depth == 0 && t.logical_start {
            if t.is_ident
                && (matches!(t.raw, "def" | "class")
                    || (t.raw == "async" && k + 1 < m && body[k + 1].raw == "def"))
            {
                k = py_skip_nested(body, k);
                continue;
            }
            line_outer = Some(t.column) == base_col && !(t.is_ident && PY_BLOCK_HDRS.contains(&t.raw));
        }
        let at_stmt = depth == 0
            && ((t.logical_start && line_outer)
                || (k == 0 && inline && !(t.is_ident && PY_BLOCK_HDRS.contains(&t.raw)))
                || (k > 0 && body[k - 1].raw == ";" && line_outer));
        if at_stmt && t.is_ident && t.raw == "return" {
            let mut j = k + 1;
            let mut rdepth = 0usize;
            while j < m {
                if rdepth == 0 && (body[j].logical_start || body[j].raw == ";") {
                    return if body[j].raw == ";" { j + 1 } else { j };
                }
                match body[j].raw {
                    "(" | "[" | "{" => rdepth += 1,
                    ")" | "]" | "}" => rdepth = rdepth.saturating_sub(1),
                    _ => {}
                }
                j += 1;
            }
            return m;
        }
        match t.raw {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            _ => {}
        }
        k += 1;
    }
    m
}

fn py_strip_kwargs<'a>(args: &[&'a [TView<'a>]]) -> Vec<&'a [TView<'a>]> {
    let mut out = Vec::with_capacity(args.len());
    for &arg in args {
        if arg.len() >= 2 && arg[0].is_ident && arg[1].raw == "=" {
            if canon_ident(arg[0].raw, LangDialect::Python2) != "msg" {
                out.push(&arg[2..]);
            }
        } else {
            out.push(arg);
        }
    }
    out
}

fn inspect_python_body(
    fn_name: &str,
    fn_line: u32,
    full_body: &[Piece<'_>],
    full_bviews: &[TView<'_>],
    base_offset: usize,
    closes: &[usize],
) -> (usize, Vec<GuttedHit>) {
    let m = py_truncate_return(full_body);
    let body = &full_body[..m];
    let bviews = &full_bviews[..m];
    let (mut idx, mut meaningful) = (0usize, false);
    while idx < m {
        if matches!(body[idx].raw, ";" | "pass") {
            idx += 1;
            continue;
        }
        let ell = py_ellipsis(body, idx);
        if ell > 0 {
            idx += ell;
            continue;
        }
        if body[idx].is_str {
            let mut nxt = idx + 1;
            while nxt < m && body[nxt].is_str {
                nxt += 1;
            }
            if nxt >= m || body[nxt].logical_start || body[nxt].raw == ";" {
                idx = nxt;
                continue;
            }
        }
        if body[idx].is_ident && body[idx].raw == "return" {
            let mut nxt = idx + 1;
            if nxt < m && body[nxt].raw == "None" {
                nxt += 1;
            } else if nxt + 1 < m && body[nxt].raw == "(" && body[nxt + 1].raw == ")" {
                nxt += 2;
            }
            if nxt >= m || body[nxt].logical_start || body[nxt].raw == ";" {
                idx = nxt;
                continue;
            }
        }
        meaningful = true;
        break;
    }
    if !meaningful {
        return (0, vec![make_hit(fn_name, "empty", fn_line, "empty body")]);
    }

    let py_spec = AssertSpec {
        truthy: &["assertTrue", "assert_true"],
        falsy: &["assertFalse", "assert_false"],
        eq: &["assertEqual", "assertEquals", "assertIs", "assert_equal"],
    };
    let (mut assert_calls, mut hits, mut k) = (0usize, Vec::new(), 0usize);
    let mut sink = HitSink { fn_name, dialect: LangDialect::Python2, hits: &mut hits };
    while k < m {
        let t = &body[k];
        if t.logical_start
            && t.is_ident
            && (matches!(t.raw, "def" | "class")
                || (t.raw == "async" && k + 1 < m && body[k + 1].raw == "def"))
        {
            k = py_skip_nested(body, k);
            continue;
        }
        if t.is_ident && t.raw == "assert" {
            assert_calls += 1;
            let (mut stmt_end, mut depth, mut comma) = (k + 1, 0usize, None);
            while stmt_end < m {
                if depth == 0 && (body[stmt_end].logical_start || body[stmt_end].raw == ";") {
                    break;
                }
                match body[stmt_end].raw {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth = depth.saturating_sub(1),
                    "," if depth == 0 && comma.is_none() => comma = Some(stmt_end),
                    _ => {}
                }
                stmt_end += 1;
            }
            if is_tautology_cond(safe_slice(bviews, k + 1, comma.unwrap_or(stmt_end)), LangDialect::Python2) {
                sink.hits.push(make_hit(fn_name, "tautology", t.line, "assert ..."));
            }
            k = stmt_end;
            continue;
        }
        if t.is_ident && matches!(t.raw, "if" | "elif") && (t.logical_start || (k > 0 && body[k - 1].raw == ";")) {
            let (mut c_end, mut depth) = (k + 1, 0usize);
            while c_end < m {
                match body[c_end].raw {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth = depth.saturating_sub(1),
                    ":" if depth == 0 => break,
                    _ => {}
                }
                c_end += 1;
            }
            if c_end < m && body[c_end].raw == ":" {
                if is_falsy_const(safe_slice(bviews, k + 1, c_end), LangDialect::Python2) {
                    sink.hits.push(make_hit(fn_name, "dead-guard", t.line, format!("{} ...", t.raw)));
                }
                k = c_end + 1;
                continue;
            }
        }
        if t.is_ident && k + 1 < m && body[k + 1].raw == "(" {
            let name = canon_ident(t.raw, LangDialect::Python2);
            let is_dotted = k > 0 && body[k - 1].raw == ".";
            let prev_obj = if is_dotted && k >= 2 && body[k - 2].is_ident {
                canon_ident(body[k - 2].raw, LangDialect::Python2)
            } else {
                std::borrow::Cow::Borrowed("")
            };
            let is_assert_fn = name.to_ascii_lowercase().starts_with("assert")
                || (is_dotted && matches!(name.as_ref(), "raises" | "warns" | "fail")
                    && matches!(prev_obj.as_ref(), "pytest" | "unittest" | "self"));
            if is_assert_fn {
                assert_calls += 1;
                let cp = closes[base_offset + k + 1].saturating_sub(base_offset).min(m - 1);
                if cp > k + 1 {
                    let raw_args = split_commas_views(safe_slice(bviews, k + 2, cp));
                    let args = py_strip_kwargs(&raw_args);
                    check_assert_args(&mut sink, t.line, &name, &name, &args, &py_spec);
                }
            }
        }
        k += 1;
    }
    (assert_calls, hits)
}

// ---------------------------------------------------------------------------
// Rust analyzer
// ---------------------------------------------------------------------------

fn is_cfg_any_attr(inner: &[Tok], src: &str) -> bool {
    inner.len() == 6
        && canon_ident(inner[0].raw(src), LangDialect::Rust) == "cfg"
        && inner[1].raw(src) == "("
        && canon_ident(inner[2].raw(src), LangDialect::Rust) == "any"
        && inner[3].raw(src) == "("
        && inner[4].raw(src) == ")"
        && inner[5].raw(src) == ")"
}

fn rust_attr_info(inner: &[Tok], src: &str) -> (bool, bool, bool, bool) {
    let (mut is_test, mut is_ignore, mut is_panic, mut is_dead_cfg) = (false, false, false, false);
    let mut pending: Vec<Vec<Tok>> = vec![inner.to_vec()];
    while let Some(cur) = pending.pop() {
        if cur.is_empty() || !matches!(cur[0].kind, TokKind::Ident | TokKind::RawIdent) {
            continue;
        }
        if is_cfg_any_attr(&cur, src) {
            is_dead_cfg = true;
            continue;
        }
        let (mut j, mut last) = (0usize, canon_ident(cur[0].raw(src), LangDialect::Rust).into_owned());
        while j + 2 < cur.len() && cur[j + 1].raw(src) == "::" && matches!(cur[j + 2].kind, TokKind::Ident | TokKind::RawIdent) {
            j += 2;
            last = canon_ident(cur[j].raw(src), LangDialect::Rust).into_owned();
        }
        if RUST_TEST_ATTRS.contains(&last.as_str()) {
            is_test = true;
        } else if last == "ignore" {
            is_ignore = true;
        } else if last == "should_panic" {
            is_panic = true;
        } else if last == "cfg_attr" && j + 2 < cur.len() && cur[j + 1].raw(src) == "(" {
            let cp = match_delim(&cur, j + 1, src);
            for p in split_top_level_commas(safe_slice(&cur, j + 2, cp), src).into_iter().skip(1).rev() {
                pending.push(p.to_vec());
            }
        }
    }
    (is_test, is_ignore, is_panic, is_dead_cfg)
}

fn analyze_rust(raw: &[u8]) -> TestIntegrityFacts {
    let pt = PaddedText::from_string(String::from_utf8_lossy(raw).into_owned());
    let src = pt.as_str();
    let toks: Vec<Tok> = lex_rust(&pt).into_iter().filter(|t| t.kind != TokKind::Comment && t.kind != TokKind::Eof).collect();
    let views = to_views(&toks, src);
    let n = toks.len();
    let mut acc = Acc::default();
    let (mut pending_test, mut pending_ignore, mut pending_panic, mut pending_dead_cfg, mut i) =
        (false, false, false, false, 0usize);
    while i < n {
        if toks[i].raw(src) == "#" && i + 1 < n && toks[i + 1].raw(src) == "[" {
            let cb = match_delim(&toks, i + 1, src);
            let (t, ig, sp, dc) = rust_attr_info(safe_slice(&toks, i + 2, cb), src);
            pending_test |= t;
            pending_ignore |= ig;
            pending_panic |= sp;
            pending_dead_cfg |= dc;
            i = cb.saturating_add(1);
            continue;
        }
        if pending_test
            && matches!(toks[i].kind, TokKind::Ident | TokKind::RawIdent)
            && matches!(canon_ident(toks[i].raw(src), LangDialect::Rust).as_ref(), "pub" | "async" | "unsafe" | "const" | "extern")
        {
            i = if toks[i].raw(src) == "pub" && i + 1 < n && toks[i + 1].raw(src) == "(" {
                match_delim(&toks, i + 1, src).saturating_add(1)
            } else {
                i + 1
            };
            continue;
        }
        if pending_test
            && matches!(toks[i].kind, TokKind::Ident | TokKind::RawIdent)
            && canon_ident(toks[i].raw(src), LangDialect::Rust) == "fn"
            && i + 1 < n
        {
            let fn_name = canon_ident(toks[i + 1].raw(src), LangDialect::Rust).into_owned();
            let fn_line = toks[i].line;
            let mut j = i + 2;
            while j < n && !matches!(toks[j].raw(src), "{" | ";") {
                if matches!(toks[j].raw(src), "(" | "[") {
                    j = match_delim(&toks, j, src);
                }
                j = j.saturating_add(1);
            }
            if j < n && toks[j].raw(src) == "{" {
                let cb = match_delim(&toks, j, src);
                if pending_dead_cfg {
                    acc.record(
                        fn_name.clone(),
                        fn_line,
                        0,
                        vec![make_hit(&fn_name, "dead-guard", fn_line, "#[cfg(any())]")],
                        pending_ignore,
                    );
                } else {
                    let (a_cnt, hits) = inspect_rust_body(
                        &fn_name,
                        fn_line,
                        safe_slice(&toks, j + 1, cb),
                        safe_slice(&views, j + 1, cb),
                        src,
                        pending_panic,
                    );
                    acc.record(fn_name, fn_line, a_cnt, hits, pending_ignore);
                }
                (pending_test, pending_ignore, pending_panic, pending_dead_cfg) = (false, false, false, false);
                i = cb.saturating_add(1);
                continue;
            }
        }
        if toks[i].raw(src) != "#" {
            (pending_test, pending_ignore, pending_panic, pending_dead_cfg) = (false, false, false, false);
        }
        i += 1;
    }
    acc.finish()
}

fn inspect_rust_body(
    fn_name: &str,
    fn_line: u32,
    full_body: &[Tok],
    full_bviews: &[TView<'_>],
    src: &str,
    should_panic: bool,
) -> (usize, Vec<GuttedHit>) {
    let m = truncate_brace_return(full_body, src, LangDialect::Rust);
    let body = &full_body[..m];
    let bviews = &full_bviews[..m];
    if is_brace_empty(bviews, LangDialect::Rust) {
        return (0, vec![make_hit(fn_name, "empty", fn_line, "{}")]);
    }
    let rs_spec = AssertSpec { truthy: &["assert", "debug_assert"], falsy: &[], eq: &["assert_eq", "debug_assert_eq"] };
    let (mut assert_calls, mut hits, mut k) = (usize::from(should_panic), Vec::new(), 0usize);
    let mut sink = HitSink { fn_name, dialect: LangDialect::Rust, hits: &mut hits };
    while k < m {
        let r = body[k].raw(src);
        if r == "#" && k + 1 < m && body[k + 1].raw(src) == "[" {
            let cb = match_delim(body, k + 1, src);
            if is_cfg_any_attr(safe_slice(body, k + 2, cb), src) {
                sink.hits.push(make_hit(fn_name, "dead-guard", body[k].line, "#[cfg(any())]"));
            }
            k = cb.saturating_add(1);
            continue;
        }
        if matches!(body[k].kind, TokKind::Ident | TokKind::RawIdent) && canon_ident(r, LangDialect::Rust) == "if" {
            let (mut j, mut depth) = (k + 1, 0usize);
            while j < m {
                match body[j].raw(src) {
                    "(" | "[" => depth += 1,
                    ")" | "]" => depth = depth.saturating_sub(1),
                    "{" if depth == 0 => break,
                    _ => {}
                }
                j += 1;
            }
            if j < m && body[j].raw(src) == "{" && is_falsy_const(safe_slice(bviews, k + 1, j), LangDialect::Rust) {
                sink.hits.push(make_hit(fn_name, "dead-guard", body[k].line, "if false"));
            }
        } else if matches!(body[k].kind, TokKind::Ident | TokKind::RawIdent)
            && k + 2 < m && body[k + 1].raw(src) == "!" && matches!(body[k + 2].raw(src), "(" | "[" | "{")
        {
            let name = canon_ident(r, LangDialect::Rust);
            if RUST_ASSERTS.contains(&name.as_ref()) {
                assert_calls += 1;
                let cp = match_delim(body, k + 2, src);
                let args = split_commas_views(safe_slice(bviews, k + 3, cp));
                check_assert_args(&mut sink, body[k].line, &format!("{name}!"), &name, &args, &rs_spec);
                k = cp.saturating_add(1);
                continue;
            }
        }
        k += 1;
    }
    (assert_calls, hits)
}

// ---------------------------------------------------------------------------
// JS / TS analyzer
// ---------------------------------------------------------------------------

fn js_opts_has_skip(arg: &[Tok], src: &str, dialect: LangDialect) -> bool {
    if arg.len() < 4 || arg[0].raw(src) != "{" {
        return false;
    }
    let mut depth = 0usize;
    for (k, t) in arg.iter().enumerate() {
        match t.raw(src) {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            _ if depth == 1
                && t.kind == TokKind::Ident
                && canon_ident(t.raw(src), dialect) == "skip"
                && k + 2 < arg.len()
                && arg[k + 1].raw(src) == ":"
                && arg[k + 2].raw(src) == "true" =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn analyze_jsts(path: &str, raw: &[u8], dialect: LangDialect) -> TestIntegrityFacts {
    if !is_test_jsts(path) {
        return TestIntegrityFacts::default();
    }
    let pt = PaddedText::from_string(String::from_utf8_lossy(raw).into_owned());
    let src = pt.as_str();
    let opts = LexOpts {
        template_strings: true,
        single_quote_string: true,
        js_regex_literals: true,
        jsx: matches!(dialect, LangDialect::Jsx | LangDialect::Tsx),
        typescript: matches!(dialect, LangDialect::TypeScript | LangDialect::Tsx),
        ..LexOpts::default_opts()
    };
    let (all_toks, holes) = lex_cfamily(&pt, &opts, true);
    let code: Vec<Tok> = all_toks.into_iter().filter(|t| t.kind != TokKind::Comment && t.kind != TokKind::Eof).collect();
    let ends = delim_ends(&code, src);
    let mut cache = JsCalleeCache::default();
    let mut acc = Acc::default();
    let mut i = 0usize;
    while i < code.len() {
        let Some(parsed) = parse_jsts_callee(&code, i, &ends, &holes, src, dialect, &mut cache) else {
            i += 1;
            continue;
        };
        let is_desc = parsed.root.ends_with("describe") || parsed.members.describe;
        let has_skip = parsed.members.skip
            || parsed.members.todo
            || matches!(parsed.root.as_str(), "xdescribe" | "xit" | "xtest");
        if is_desc {
            if has_skip {
                i = parsed.end;
                continue;
            }
            if let Some(&(op, cp)) = parsed.calls.last() {
                let dargs = split_top_level_commas(safe_slice(&code, op + 1, cp), src);
                if dargs.len() >= 3 && js_opts_has_skip(dargs[1], src, dialect) {
                    i = parsed.end;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if parsed.this
            || parsed.simple
            || has_skip
            || parsed.members.only
            || parsed.calls.is_empty()
            || !matches!(parsed.root.as_str(), "test" | "it")
        {
            i += 1;
            continue;
        }
        let &(op, cp) = parsed.calls.last().unwrap();
        let args = split_top_level_commas(safe_slice(&code, op + 1, cp), src);
        if args.len() < 2 {
            i = parsed.end;
            continue;
        }
        let fn_line = code[i].line;
        let fn_name = args[0]
            .iter()
            .find_map(|t| js_literal(*t, src))
            .unwrap_or_else(|| format!("{}@L{fn_line}", parsed.root));
        let (cb_arg, opts_skip) = if args.len() >= 3 && args[1].first().is_some_and(|t| t.raw(src) == "{") {
            (args[2], js_opts_has_skip(args[1], src, dialect))
        } else {
            (args[1], false)
        };
        if let Some((bt, is_expr)) = extract_js_callback_body(cb_arg, src) {
            let (a_cnt, hits) = inspect_jsts_body(&fn_name, fn_line, bt, &to_views(bt, src), src, dialect, is_expr);
            acc.record(fn_name, fn_line, a_cnt, hits, opts_skip);
        }
        i = parsed.end;
    }
    acc.finish()
}

fn extract_js_callback_body<'a>(cb: &'a [Tok], src: &str) -> Option<(&'a [Tok], bool)> {
    let mut depth = 0usize;
    for (k, t) in cb.iter().enumerate() {
        match t.raw(src) {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            "=>" if depth == 0 => {
                let rest = &cb[k + 1..];
                if rest.first().is_some_and(|x| x.raw(src) == "{") {
                    return Some((safe_slice(rest, 1, match_delim(rest, 0, src)), false));
                }
                return Some((rest, true));
            }
            _ => {}
        }
    }
    let mut last_brace = None;
    let mut k = 0usize;
    while k < cb.len() {
        let r = cb[k].raw(src);
        if matches!(r, "(" | "[") {
            k = match_delim(cb, k, src).saturating_add(1);
        } else if r == "{" {
            last_brace = Some(k);
            k = match_delim(cb, k, src).saturating_add(1);
        } else {
            k += 1;
        }
    }
    last_brace.map(|b| (safe_slice(cb, b + 1, match_delim(cb, b, src)), false))
}

fn inspect_jsts_body(
    fn_name: &str,
    fn_line: u32,
    full_body: &[Tok],
    full_bviews: &[TView<'_>],
    src: &str,
    dialect: LangDialect,
    is_expr: bool,
) -> (usize, Vec<GuttedHit>) {
    let expr_empty = if is_expr {
        let stripped = strip_ts_wrappers(full_bviews);
        (stripped.is_empty()
            || (stripped.len() == 1 && matches!(stripped[0].raw, "undefined" | "null" | "true" | "false" | "0" | "1")))
            .then_some("empty arrow test")
    } else {
        None
    };
    let input = BodyInput { fn_name, fn_line, toks: full_body, views: full_bviews, src, dialect };
    let ctx = match prepare_body(input, is_expr, expr_empty) {
        Ok(ctx) => ctx,
        Err(res) => return res,
    };
    let direct_spec = AssertSpec { truthy: &["assert"], falsy: &[], eq: &["assertEquals"] };
    let mem_spec = AssertSpec { truthy: &["ok"], falsy: &[], eq: JS_ASSERT_EQ };
    let (body, bviews, m) = (ctx.body, ctx.bviews, ctx.body.len());
    ctx.walk_mode(is_expr, |k, sink, asserts| {
        let r = body[k].raw(src);
        if body[k].kind == TokKind::Ident && canon_ident(r, dialect) == "expect" && k + 1 < m && body[k + 1].raw(src) == "(" {
            *asserts += 1;
            let cp = close_of(&ctx.ends, k + 1);
            let actual = if cp > k + 1 { safe_slice(bviews, k + 2, cp) } else { &[] };
            let (mut j, mut negated) = (cp + 1, false);
            while j + 1 < m && body[j].raw(src) == "." && body[j + 1].kind == TokKind::Ident {
                let mem = canon_ident(body[j + 1].raw(src), dialect);
                if matches!(mem.as_ref(), "not" | "resolves" | "rejects") {
                    if mem == "not" { negated = !negated; }
                    j += 2;
                    continue;
                }
                if !negated && j + 2 < m && body[j + 2].raw(src) == "(" {
                    let mcp = close_of(&ctx.ends, j + 2);
                    let margs = if mcp > j + 2 { split_commas_views(safe_slice(bviews, j + 3, mcp)) } else { vec![] };
                    if mem == "toBeTruthy" && is_truthy_const(actual, dialect) {
                        sink.hits.push(make_hit(fn_name, "tautology", body[k].line, "expect(true).toBeTruthy()"));
                    } else if mem == "toBeFalsy" && is_falsy_const(actual, dialect) {
                        sink.hits.push(make_hit(fn_name, "tautology", body[k].line, "expect(false).toBeFalsy()"));
                    } else if JS_EQ_MATCHERS.contains(&mem.as_ref())
                        && let Some(m0) = margs.first()
                    {
                        let bool_taut = is_strict_bool_true(m0, dialect)
                            && (is_strict_bool_true(actual, dialect)
                                || (const_literal(actual, dialect).is_none() && is_tautology_cond(actual, dialect)));
                        if same_pure(actual, m0, dialect) || bool_taut {
                            sink.hits.push(make_hit(fn_name, "tautology", body[k].line, format!("expect(x).{mem}(x)")));
                        }
                    }
                }
                break;
            }
        } else if body[k].kind == TokKind::Ident && (k == 0 || body[k - 1].raw(src) != ".") {
            let cname = canon_ident(r, dialect);
            if matches!(cname.as_ref(), "assert" | "assertEquals" | "assertThrows" | "assertMatch")
                && k + 1 < m && body[k + 1].raw(src) == "("
            {
                *asserts += 1;
                ctx.check_call(sink, k + 1, body[k].line, &cname, &cname, &direct_spec);
            } else if cname == "assert" && k + 3 < m && body[k + 1].raw(src) == "."
                && body[k + 2].kind == TokKind::Ident && body[k + 3].raw(src) == "("
            {
                *asserts += 1;
                let mem = canon_ident(body[k + 2].raw(src), dialect);
                ctx.check_call(sink, k + 3, body[k].line, &format!("assert.{mem}"), &mem, &mem_spec);
            }
        }
        None
    })
}

pub(crate) fn analyze_bytes(path: &str, raw: &[u8], dialect: LangDialect) -> TestIntegrityFacts {
    if dialect == LangDialect::Wgsl || path.ends_with("/Cargo.toml") || path == "Cargo.toml" {
        return TestIntegrityFacts::default();
    }
    match dialect {
        LangDialect::Python2 => analyze_python(path, raw),
        LangDialect::Rust => analyze_rust(raw),
        LangDialect::JavaScript | LangDialect::TypeScript | LangDialect::Jsx | LangDialect::Tsx => analyze_jsts(path, raw, dialect),
        LangDialect::CSharp => analyze_csharp(raw),
        LangDialect::C | LangDialect::Cpp => analyze_cpp(raw, dialect),
        LangDialect::Kotlin | LangDialect::Swift => analyze_mobile(path, raw, dialect),
        LangDialect::Wgsl => TestIntegrityFacts::default(),
    }
}
