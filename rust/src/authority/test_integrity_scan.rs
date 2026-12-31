#![forbid(unsafe_code)]
//! Single-pass 6-language test-integrity token scanner (parity with `test_integrity.py`).

use super::{
    test_integrity_cfamily::{analyze_cpp, analyze_csharp, analyze_mobile},
    test_integrity_expr::{
        Acc, AssertSpec, BodyInput, HitSink, Skip, TView, check_assert_args, close_of, const_literal,
        eval_const_bool, is_brace_empty, is_falsy_const, is_strict_bool_true, is_tautology_cond,
        is_truthy_const, make_hit, prepare_body, py_delim_closes, py_views, safe_slice, same_pure,
        split_commas_views, strip_ts_wrappers, to_views, truncate_brace_return,
    },
};
use crate::{
    borders::bracket_closes,
    cfamily::{
        extract_rust::{cfg_value, quoted_tokens},
        jsts_condition::{has_real_process, leaves_one_system_out},
        jsts_options::call_switches,
        lang_rules::LexOpts,
        lex::{PaddedText, Tok, TokKind, lex_cfamily, lex_rust},
        statements::{JsCalleeCache, canon_ident, parse_jsts_callee},
        tokens::{Step, Walks, delim_close, delim_ends, gives_reproducer, is_reproducer, js_literal, match_delim, split_top_level_commas},
    },
    facts_types::{GuttedHit, LangDialect, TestIntegrityFacts},
    python::active::{Piece, bound_places, decode_python_text, readable_pieces},
};
use std::collections::BTreeSet;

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
    let mut parts = rel.split(['/', '\\']);
    let file_name = parts.next_back().unwrap_or("");
    let stem = file_name.rsplit_once('.').map_or(file_name, |(s, _)| s);
    parts.any(|p| matches!(p, "tests" | "test"))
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
// Python analyzer (reuses `python::active::readable_pieces`)
// ---------------------------------------------------------------------------

/// Whether an argument is a plain text that begins with `reproducer:`, also in brackets or in pieces that Python joins.
fn py_gives_reproducer(mut arg: &[TView<'_>]) -> bool {
    while let [open, inner @ .., close] = arg && (open.raw, close.raw) == ("(", ")") {
        arg = inner;
    }
    let quotes = ['"', '\''];
    let piece = |text: &TView<'_>| text.raw.trim_start_matches(['r', 'R', 'u', 'U']).strip_prefix(quotes).map(|text| text.trim_matches(quotes).to_owned());
    arg.iter().map(piece).collect::<Option<String>>().is_some_and(|text| gives_reproducer(&format!("'{text}'")))
}

fn py_dec_info(toks: &[Piece<'_>], views: &[TView<'_>], start: usize, end: usize, closes: &[usize]) -> (String, Skip) {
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
        return (last_id, Skip::No);
    }
    if let Some((lo, hi)) = args_range {
        let args = split_commas_views(safe_slice(views, lo, hi));
        if let Some(a0) = args.first() {
            let cond = eval_const_bool(a0, LangDialect::Python2, 0);
            if (matches!(last_id.as_str(), "skipif" | "skipIf") && cond == Some(false))
                || (last_id == "skipUnless" && cond == Some(true))
            {
                return (last_id, Skip::No);
            }
        }
    }
    if last_id == "expectedFailure" {
        return (last_id, Skip::Mute);
    }
    let args = args_range.map(|(lo, hi)| split_commas_views(safe_slice(views, lo, hi))).unwrap_or_default();
    // In unittest the reason stands behind the condition. For pytest it needs its name there.
    let place = match last_id.as_str() {
        "skip" => Some(0),
        "skipIf" | "skipUnless" => Some(1),
        _ => None,
    };
    let is_reason = |(at, arg): (usize, &&[TView<'_>])| match arg {
        [name, is, text @ ..] if (name.raw, is.raw) == ("reason", "=") => py_gives_reproducer(text),
        text => Some(at) == place && py_gives_reproducer(text),
    };
    let is_explained = args.iter().enumerate().any(is_reason);
    (last_id, Skip::with_reason(is_explained))
}

fn analyze_python(rel: &str, raw: &[u8]) -> TestIntegrityFacts {
    if rel.to_ascii_lowercase().ends_with(".pyi") || !is_test_py(rel) {
        return TestIntegrityFacts::default();
    }
    let mut src = decode_python_text(raw);
    if std::str::from_utf8(raw).is_err() && src.contains('\u{fffd}') {
        src = src.replace('\u{fffd}', "");
    }
    let toks = readable_pieces(&src);
    let n = toks.len();
    let closes = py_delim_closes(&toks);
    let views = py_views(&toks);
    let names = PytestNames::of(&toks);
    let mut acc = Acc::default();
    let mut class_stack: Vec<(usize, String, Skip)> = Vec::new();
    let mut pending_decs: Vec<(usize, String, Skip)> = Vec::new();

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
            let (mut d_name, d_skip) = py_dec_info(&toks, &views, i + 1, j, &closes);
            // Only `pytest.fixture` makes one, alone or with arguments. Whatever else has that name can still leave a test.
            let after = if i + 4 < j && toks[i + 4].raw == "(" { closes[i + 4] + 1 } else { i + 4 };
            if d_name == "fixture" && !(after == j && toks[i + 2].raw == "." && names.modules.contains(toks[i + 1].raw)) {
                d_name.clear();
            }
            let before = pending_decs.iter().filter(|dec| dec.0 == dec_col).map(|dec| dec.2).max().unwrap_or_default();
            acc.mark(before, d_skip, tok.line);
            pending_decs.push((dec_col, d_name, d_skip));
            i = j;
            continue;
        }
        if tok.logical_start && tok.is_ident && tok.raw == "class" && i + 1 < n {
            let own = pending_decs.iter().filter(|dec| dec.0 == tok.column).map(|dec| dec.2);
            let cls_skip = class_stack.iter().map(|class| class.2).chain(own).max().unwrap_or_default().inside();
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
        let decs: Vec<(String, Skip)> = pending_decs
            .iter()
            .filter(|(c, _, _)| *c == def_col)
            .map(|(_, d, sk)| (d.clone(), *sk))
            .collect();
        pending_decs.clear();

        let (mut k, mut depth, mut colon) = (def_idx + 2, 0usize, None);
        // A head ends with its logical line.
        while k < n && !toks[k].logical_start {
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
        let of_classes = class_stack.iter().filter(|class| def_col > class.0).map(|class| class.2);
        let skip = of_classes.chain(decs.iter().map(|dec| dec.1)).max().unwrap_or_default();
        let is_stub = decs.iter().any(|(d, _)| PY_STUB_DECS.contains(&d.as_str()));
        let is_test = fn_name.starts_with("test") && !is_stub;
        if !is_test && body_hi - body_lo > 4096 {
            i = def_idx + 1;
            continue;
        }
        let body = safe_slice(&views, body_lo, body_hi);
        let own = names.within(&toks, (def_idx, body_hi), false);
        let inspected = inspect_python_body(&fn_name, fn_line, safe_slice(&toks, body_lo, body_hi), body, body_lo, &closes, &own);
        if is_test {
            let mut parts: Vec<&str> = class_stack
                .iter()
                .filter(|(c, nm, _)| def_col > *c && !nm.is_empty())
                .map(|(_, nm, _)| nm.as_str())
                .collect();
            parts.push(&fn_name);
            let qual_name = parts.join(".");
            if matches!(&decs[..], [(name, _)] if name == "fixture") {
                // It is no test and needs no assert, but a test that turns into one runs none of its own any more.
                acc.list(&qual_name, fn_line, body, &(0, inspected.1), skip);
            } else {
                acc.record(qual_name, fn_line, body, inspected, skip);
            }
        } else if inspected.0 > 0 {
            acc.helpers.push(fn_name);
        }
        i = def_idx + 1;
    }
    acc.finish()
}

/// What a file calls the checks of pytest, and pytest itself.
struct PytestNames<'a> {
    checks: BTreeSet<&'a str>,
    modules: BTreeSet<&'a str>,
    /// The places of the imports that give these names.
    given: BTreeSet<usize>,
}

impl<'a> PytestNames<'a> {
    /// The names that an import at the left edge gives to the file, without those that it gives to something else as well.
    fn of(toks: &[Piece<'a>]) -> Self {
        let raw = |i: usize| toks.get(i).map_or("", |t| t.raw);
        let mut names = Self { checks: BTreeSet::new(), modules: BTreeSet::new(), given: BTreeSet::new() };
        let of_others = |i: &usize| raw(*i) == "import" && raw(i + 1) == "*" && raw(i - 1) != "pytest";
        let star = (1..toks.len()).rev().find(of_others).unwrap_or(0);
        for i in (0..toks.len()).filter(|&i| toks[i].logical_start) {
            let of_module = raw(i) == "import";
            if !of_module && (raw(i), raw(i + 1), raw(i + 2)) != ("from", "pytest", "import") {
                continue;
            }
            for j in (i + 1..toks.len()).take_while(|&j| !toks[j].logical_start && raw(j) != ";") {
                let is_wanted = if of_module { raw(j) == "pytest" && raw(j + 1) != "." } else { matches!(raw(j), "raises" | "warns" | "fail") };
                if !is_wanted || !matches!(raw(j - 1), "import" | "(" | ",") {
                    continue;
                }
                let at = if raw(j + 1) == "as" { j + 2 } else { j };
                names.given.insert(at);
                if toks[i].column == 0 && at >= star {
                    if of_module { &mut names.modules } else { &mut names.checks }.insert(raw(at));
                }
            }
        }
        // `global` lets a function bind the name of the file.
        for i in (0..toks.len()).filter(|&i| raw(i) == "global") {
            for j in (i + 1..toks.len()).take_while(|&j| !toks[j].logical_start && raw(j) != ";") {
                names.checks.remove(raw(j));
                names.modules.remove(raw(j));
            }
        }
        let is_first = |i: usize| i == 0 || raw(i - 1) != ".";
        for i in (0..toks.len()).filter(|&i| is_first(i) && raw(i + 1) == "." && matches!(raw(i + 2), "raises" | "warns" | "fail" | "fixture") && raw(i + 3) == "=") {
            names.modules.remove(raw(i));
        }
        names.within(toks, (0, toks.len()), true)
    }

    /// The names that these places leave as they are. A name that a function binds is another one there, and only there.
    fn within(&self, toks: &[Piece<'_>], range: (usize, usize), own: bool) -> Self {
        let bound = bound_places(toks, range, own, &|name| self.checks.contains(name) || self.modules.contains(name));
        let left = |names: &BTreeSet<&'a str>| {
            let is_bound = |name: &str| bound.iter().any(|(at, other)| other == name && !self.given.contains(at));
            names.iter().copied().filter(|name| !is_bound(name)).collect()
        };
        Self { checks: left(&self.checks), modules: left(&self.modules), given: self.given.clone() }
    }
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
    names: &PytestNames<'_>,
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
                    && (matches!(prev_obj.as_ref(), "pytest" | "unittest" | "self")
                        || names.modules.contains(prev_obj.as_ref()) && (k < 3 || body[k - 3].raw != ".")))
                || (!is_dotted && names.checks.contains(name.as_ref()));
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

/// Whether the attribute is a `cfg` that never holds where tests run.
fn is_never_cfg(inner: &[Tok], src: &str) -> bool {
    matches!(inner, [cfg, open, predicate @ .., close]
        if canon_ident(cfg.raw(src), LangDialect::Rust) == "cfg" && open.raw(src) == "(" && close.raw(src) == ")"
            && cfg_value(predicate, src, Some(true), 0) == Some(false))
}

fn rust_attr_info(inner: &[Tok], src: &str) -> (bool, Skip, bool, bool) {
    let (mut is_test, mut skip, mut is_panic, mut is_dead_cfg) = (false, Skip::No, false, false);
    // Behind a predicate that depends on the build an attribute is not always there.
    let mut pending: Vec<(Vec<Tok>, bool)> = vec![(inner.to_vec(), true)];
    while let Some((cur, is_sure)) = pending.pop() {
        if cur.is_empty() || !matches!(cur[0].kind, TokKind::Ident | TokKind::RawIdent) {
            continue;
        }
        if is_never_cfg(&cur, src) {
            is_dead_cfg |= is_sure;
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
            let is_explained = matches!(&cur[..], [_, is, text @ ..] if is.raw(src) == "=" && is_reproducer(text, src));
            skip = skip.max(Skip::with_reason(is_explained));
        } else if last == "should_panic" {
            is_panic = true;
        } else if last == "cfg_attr" && j + 2 < cur.len() && cur[j + 1].raw(src) == "(" {
            let cp = match_delim(&cur, j + 1, src);
            let parts = split_top_level_commas(safe_slice(&cur, j + 2, cp), src);
            let holds = parts.first().and_then(|predicate| cfg_value(predicate, src, Some(true), 0));
            if holds != Some(false) {
                let is_sure = is_sure && holds == Some(true);
                pending.extend(parts.into_iter().skip(1).rev().map(|part| (part.to_vec(), is_sure)));
            }
        }
    }
    (is_test, skip, is_panic, is_dead_cfg)
}

fn analyze_rust(raw: &[u8]) -> TestIntegrityFacts {
    let pt = PaddedText::from_string(String::from_utf8_lossy(raw).into_owned());
    let src = pt.as_str();
    let toks: Vec<Tok> = lex_rust(&pt).into_iter().filter(|t| t.kind != TokKind::Comment && t.kind != TokKind::Eof).collect();
    rust_tests(&toks, src)
}

pub(crate) fn rust_tests(toks: &[Tok], src: &str) -> TestIntegrityFacts {
    // Every test attribute contains this literal, including raw and qualified names.
    if !src.contains("test") {
        return TestIntegrityFacts::default();
    }
    let views = to_views(toks, src);
    let ends = delim_ends(toks, src);
    let mut heads = Walks::default();
    let n = toks.len();
    let quoted = quoted_tokens(toks, &ends, src);
    let mut acc = Acc::default();
    let (mut pending_test, mut pending_ignore, mut pending_panic, mut pending_dead_cfg, mut i) =
        (false, Skip::No, false, false, 0usize);
    // Up to here nothing is compiled. The tests are listed, or they would look removed.
    let mut dead_until = 0usize;
    // An inner attribute at the top holds for the whole file.
    let mut top = 0;
    while top + 2 < n && toks[top].raw(src) == "#" && toks[top + 1].raw(src) == "!" && toks[top + 2].raw(src) == "[" {
        let close = match_delim(toks, top + 2, src);
        if is_never_cfg(safe_slice(toks, top + 3, close), src) {
            dead_until = n;
        }
        top = close.saturating_add(1);
    }
    while i < n {
        if quoted[i] {
            (pending_test, pending_ignore, pending_panic, pending_dead_cfg) = (false, Skip::No, false, false);
            i += 1;
            continue;
        }
        if toks[i].raw(src) == "#" && i + 1 < n && toks[i + 1].raw(src) == "[" {
            let cb = delim_close(toks, i + 1, &ends);
            let (t, ig, sp, dc) = rust_attr_info(safe_slice(toks, i + 2, cb), src);
            pending_test |= t;
            pending_ignore = acc.mark(pending_ignore, ig, toks[i].line);
            pending_panic |= sp;
            pending_dead_cfg |= dc;
            i = cb.saturating_add(1);
            continue;
        }
        if pending_dead_cfg && i + 2 < n && toks[i].raw(src) == "mod" && toks[i + 2].raw(src) == "{" {
            (pending_test, pending_ignore, pending_panic, pending_dead_cfg) = (false, Skip::No, false, false);
            dead_until = dead_until.max(delim_close(toks, i + 2, &ends));
            i += 3;
            continue;
        }
        if (pending_test || pending_dead_cfg)
            && matches!(toks[i].kind, TokKind::Ident | TokKind::RawIdent)
            && matches!(canon_ident(toks[i].raw(src), LangDialect::Rust).as_ref(), "pub" | "async" | "unsafe" | "const" | "extern")
        {
            i = if toks[i].raw(src) == "pub" && i + 1 < n && toks[i + 1].raw(src) == "(" {
                delim_close(toks, i + 1, &ends) + 1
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
            let (j, _) = heads.end(i + 2, n, |j| match toks[j].raw(src) {
                "{" | ";" => Step::Stop,
                "(" | "[" => Step::Next(delim_close(toks, j, &ends) + 1),
                _ => Step::Next(j + 1),
            });
            if j < n && toks[j].raw(src) == "{" {
                let cb = delim_close(toks, j, &ends);
                let body = safe_slice(&views, j + 1, cb);
                let inspected = if pending_dead_cfg {
                    (0, vec![make_hit(&fn_name, "dead-guard", fn_line, "#[cfg(any())]")])
                } else {
                    inspect_rust_body(&fn_name, fn_line, safe_slice(toks, j + 1, cb), body, src, pending_panic)
                };
                if i < dead_until {
                    acc.list(&fn_name, fn_line, body, &inspected, Skip::Mute);
                } else {
                    acc.record(fn_name, fn_line, body, inspected, pending_ignore);
                }
                (pending_test, pending_ignore, pending_panic, pending_dead_cfg) = (false, Skip::No, false, false);
                i = cb.saturating_add(1);
                continue;
            }
        }
        if toks[i].raw(src) != "#" {
            (pending_test, pending_ignore, pending_panic, pending_dead_cfg) = (false, Skip::No, false, false);
        }
        i += 1;
    }
    acc.name_helpers(toks, &ends, src, |body| inspect_rust_body("", 0, body, &to_views(body, src), src, false).0);
    acc.finish()
}

/// For each opening parenthesis or bracket the token that ends the group, whatever its kind; an
/// open group takes the rest, any other token only itself.
fn rust_groups(body: &[Tok], src: &str) -> Vec<usize> {
    let mut closes: Vec<usize> = (0..body.len()).collect();
    let mut open = Vec::new();
    for (idx, tok) in body.iter().enumerate() {
        match tok.raw(src) {
            "(" | "[" => open.push(idx),
            ")" | "]" => {
                if let Some(start) = open.pop() {
                    closes[start] = idx;
                }
            }
            _ => {}
        }
    }
    for start in open {
        closes[start] = body.len();
    }
    closes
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
    let ends = delim_ends(body, src);
    let groups = rust_groups(body, src);
    let mut conditions = Walks::default();
    while k < m {
        let r = body[k].raw(src);
        if r == "#" && k + 1 < m && body[k + 1].raw(src) == "[" {
            let cb = delim_close(body, k + 1, &ends);
            let cfg = safe_slice(body, k + 2, cb);
            let line = body[k].line;
            k = cb.saturating_add(1);
            // How far it reaches is hard to read, and no test has a reason to write it. So it is told, whatever stands behind it.
            if rust_attr_info(cfg, src).3 {
                sink.hits.push(make_hit(fn_name, "dead-guard", line, "#[cfg(any())]"));
            }
            continue;
        }
        if matches!(body[k].kind, TokKind::Ident | TokKind::RawIdent) && canon_ident(r, LangDialect::Rust) == "if" {
            let (j, inner_if) = conditions.end(k + 1, m, |j| match body[j].raw(src) {
                "{" => Step::Stop,
                "if" => Step::Mark(j + 1),
                _ => Step::Next(groups[j] + 1),
            });
            // Conditions that contain each other are read again only while they are short.
            let read = inner_if.is_none() || j - k <= 64;
            if read && j < m && body[j].raw(src) == "{" {
                match eval_const_bool(safe_slice(bviews, k + 1, j), LangDialect::Rust, 0) {
                    Some(false) => sink.hits.push(make_hit(fn_name, "dead-guard", body[k].line, "if false")),
                    // The body was cut behind the return, so more stands there that never runs.
                    Some(true) if assert_calls == 0 && m < full_body.len() && j + 1 < m && body[j + 1].raw(src) == "return" => {
                        sink.hits.push(make_hit(fn_name, "dead-guard", body[k].line, "if true { return }"));
                    }
                    _ => {}
                }
            }
        } else if matches!(body[k].kind, TokKind::Ident | TokKind::RawIdent)
            && k + 2 < m && body[k + 1].raw(src) == "!" && matches!(body[k + 2].raw(src), "(" | "[" | "{")
        {
            let name = canon_ident(r, LangDialect::Rust);
            if RUST_ASSERTS.contains(&name.as_ref()) {
                assert_calls += 1;
                let close = delim_close(body, k + 2, &ends);
                let args = split_commas_views(safe_slice(bviews, k + 3, close));
                check_assert_args(&mut sink, body[k].line, &format!("{name}!"), &name, &args, &rs_spec);
                k = close.saturating_add(1);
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
    let ends = bracket_closes(code.iter().map(|t| t.raw(src)));
    let mut cache = JsCalleeCache::default();
    let mut acc = Acc::default();
    // Up to here a skipped `describe` holds. Its tests are listed, or they would look removed.
    let mut skipped_until = 0usize;
    let mut real_process = None;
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
                skipped_until = skipped_until.max(parsed.end);
                i += 1;
                continue;
            }
            if let Some(&(op, cp)) = parsed.calls.last() {
                let dargs = split_top_level_commas(safe_slice(&code, op + 1, cp), src);
                if dargs.len() >= 3 && call_switches(&code, &ends, (op, cp), src).surely_off {
                    skipped_until = skipped_until.max(parsed.end);
                }
            }
            i += 1;
            continue;
        }
        let root = parsed.root.as_str();
        if parsed.this || parsed.calls.is_empty() || !matches!(root.strip_prefix(['x', 'f']).unwrap_or(root), "test" | "it") {
            i += 1;
            continue;
        }
        // A test that is switched off, or that switches off all others.
        let marked = parsed.simple || has_skip || parsed.members.only;
        let next = if marked { i + 1 } else { parsed.end };
        let &(op, cp) = parsed.calls.last().unwrap();
        let args = split_top_level_commas(safe_slice(&code, op + 1, cp), src);
        if args.is_empty() || args.len() < 2 && !has_skip {
            i = next;
            continue;
        }
        let fn_line = code[i].line;
        let fn_name = args[0]
            .iter()
            .find_map(|t| js_literal(*t, src))
            .unwrap_or_else(|| format!("{}@L{fn_line}", parsed.root));
        let (cb_arg, opts_skip) = if args.len() >= 3 && args[1].first().is_some_and(|t| t.raw(src) == "{") {
            (args[2], call_switches(&code, &ends, (op, cp), src).surely_off)
        } else {
            (args.get(1).copied().unwrap_or(&[]), false)
        };
        let listed = marked || i < skipped_until;
        // Whatever reason stands beside it, only the owner lets a skipped script test pass.
        let skip = if has_skip || opts_skip || i < skipped_until { Skip::Mute } else { Skip::No };
        if let Some((bt, is_expr)) = extract_js_callback_body(cb_arg, src) {
            let body = to_views(bt, src);
            let inspected = inspect_jsts_body(&fn_name, fn_line, bt, &body, src, dialect, is_expr);
            if listed {
                acc.list(&fn_name, fn_line, &body, &inspected, skip);
            } else {
                acc.record(fn_name, fn_line, &body, inspected, skip);
            }
            // `fit` and `xit` say more than their options.
            if parsed.end == cp + 1
                && matches!(code[i].raw(src), "it" | "test")
                && leaves_one_system_out(&code[i + 1..op], &args, src)
                && *real_process.get_or_insert_with(|| has_real_process(&code, src))
            {
                acc.guard_last();
            }
        } else if has_skip {
            // `it.todo("title")` has no body.
            acc.list(&fn_name, fn_line, &[], &(0, vec![]), skip);
        } else {
            acc.unread(code[i..parsed.end.min(code.len())].iter().map(|t| t.raw(src)));
        }
        i = next;
    }
    acc.name_helpers(&code, &ends, src, |body| inspect_jsts_body("", 0, body, &to_views(body, src), src, dialect, true).0);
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

pub(crate) fn path_is_test(path: &str, dialect: impl Into<crate::facts_types::snapshot::LangDialect>) -> bool {
    match dialect.into() {
        crate::facts_types::snapshot::LangDialect::Source(LangDialect::Python2) => {
            path.rsplit_once('.').is_none_or(|(_, ext)| !ext.eq_ignore_ascii_case("pyi")) && is_test_py(path)
        }
        crate::facts_types::snapshot::LangDialect::Source(
            LangDialect::JavaScript | LangDialect::TypeScript | LangDialect::Jsx | LangDialect::Tsx,
        ) => is_test_jsts(path),
        crate::facts_types::snapshot::LangDialect::Source(LangDialect::Swift) => {
            super::test_integrity_cfamily::is_test_swift(path)
        }
        _ => false,
    }
}

pub(crate) fn analyze_bytes(path: &str, raw: &[u8], dialect: LangDialect) -> TestIntegrityFacts {
    analyze_without(path, raw, dialect, &BTreeSet::new())
}

/// The same, but tests that need one of the names in `undefined` are gone.
pub(crate) fn analyze_without(path: &str, raw: &[u8], dialect: LangDialect, undefined: &BTreeSet<String>) -> TestIntegrityFacts {
    if dialect.is_shader() || path.ends_with("/Cargo.toml") || path == "Cargo.toml" {
        return TestIntegrityFacts::default();
    }
    // A string over several lines names the same test with either line end.
    let text = raw.contains(&b'\r').then(|| std::str::from_utf8(raw).ok()).flatten().map(|text| text.replace("\r\n", "\n"));
    let raw = text.as_deref().map_or(raw, str::as_bytes);
    match dialect {
        LangDialect::Python2 => analyze_python(path, raw),
        LangDialect::Rust => analyze_rust(raw),
        LangDialect::JavaScript | LangDialect::TypeScript | LangDialect::Jsx | LangDialect::Tsx => analyze_jsts(path, raw, dialect),
        LangDialect::CSharp => analyze_csharp(raw, undefined),
        LangDialect::C | LangDialect::Cpp => analyze_cpp(raw, dialect, undefined),
        LangDialect::Kotlin | LangDialect::Swift => analyze_mobile(path, raw, dialect),
        LangDialect::Wgsl | LangDialect::Hlsl | LangDialect::Gdshader => TestIntegrityFacts::default(),
    }
}
