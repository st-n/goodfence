#![forbid(unsafe_code)]
//! Shared expression, tautology, dead-guard, and body-walking primitives for test-integrity scanning.

use std::{collections::BTreeSet, hash::BuildHasher};

use crate::{
    borders::bracket_closes,
    cfamily::{
        branches::live_tokens,
        lang_rules::LexOpts,
        lex::{PaddedText, Tok, TokKind, lex_cfamily},
        statements::canon_ident,
        tokens::join_cpp_splices,
    },
    facts_types::{GuttedHit, LangDialect, TestFact, TestIntegrityFacts},
    python::active::Piece,
};

const SIDE_EFFECT_TOKS: &[&str] = &["++", "--", "await", "yield", "new", "=", "+=", "-=", "*=", "/="];
const REFLEXIVE_OPS: &[&str] = &["==", "===", "is", "<=", ">="];
const CMP_OPS: &[&str] = &["==", "===", "!=", "!==", "<", "<=", ">", ">=", "is", "is not"];
const PURE_OPS: &[&str] = &["::", "[", "]", "-", "+", "~", "!", "(", ")"];
const TS_VALUE_OPS: &[&str] = &[
    "+", "-", "*", "/", "%", "**", "&&", "||", "??",
    "==", "===", "!=", "!==", "<=", ">=", "=", "+=", "-=", "*=", "/=", "?",
];
const TS_LOW_PREC_OPS: &[&str] = &[
    "+", "-", "*", "/", "%", "**", "&&", "||", "??",
    "==", "===", "!=", "!==", "<", "<=", ">", ">=", "=", "+=", "-=", "*=", "/=", "?",
];
const BRACE_CTRL: &[&str] = &[
    "if", "else", "for", "while", "switch", "catch", "try", "do", "guard", "when", "match", "loop",
];
const ASI_CONT_OPS: &[&str] = &[
    ".", "?.", "::", "=", "+", "-", "*", "/", "&&", "||", ",", "?", ":", "=>", "->", "(",
];

/// Whether a test is skipped. Of several skips the last one of these counts.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Skip {
    #[default]
    No,
    /// Its reason names a reproducer.
    Explained,
    Bare,
    /// A mark on its class names a reproducer.
    OnClass,
    /// No reason can stand in it.
    Mute,
}

impl Skip {
    pub(super) fn with_reason(is_explained: bool) -> Self {
        if is_explained { Self::Explained } else { Self::Bare }
    }

    /// What a mark on a class says about each test inside. No reason counts there, because a class can have tests from elsewhere.
    pub(super) fn inside(self) -> Self {
        match self {
            Self::No => Self::No,
            Self::Explained | Self::OnClass => Self::OnClass,
            Self::Bare | Self::Mute => Self::Mute,
        }
    }
}

#[derive(Default)]
pub(super) struct Acc {
    active_tests: usize,
    assert_calls: usize,
    gutted: Vec<GuttedHit>,
    active_names: Vec<(String, u32)>,
    tests: Vec<TestFact>,
    unread: Vec<u64>,
    pub(super) helpers: Vec<String>,
    /// The lines of the explained marks in front of what comes next.
    above: Vec<u32>,
    marks: Vec<u32>,
}

/// Words that have a bracket and a body behind them like a function, but are none.
const HEADS: &[&str] = &[
    "if", "for", "foreach", "while", "when", "switch", "catch", "guard", "match", "with", "using", "lock", "fixed", "synchronized",
    "constexpr", "function", "fun", "func", "fn",
];

impl Acc {
    /// Takes a mark on this line that follows those of `before`, and says what all of them say together.
    pub(super) fn mark(&mut self, before: Skip, own: Skip, line: u32) -> Skip {
        if before == Skip::No {
            self.above.clear();
        }
        if own == Skip::Explained {
            self.above.push(line);
        }
        before.max(own)
    }

    /// Names a test and counts nothing, for one that does not run or that no count knows.
    pub(super) fn list(&mut self, fn_name: &str, fn_line: u32, body: &[TView<'_>], inspected: &(usize, Vec<GuttedHit>), skip: Skip) {
        let (asserts, hits) = inspected;
        let empty = hits.iter().any(|h| h.kind == "empty");
        let body = if empty { &[] } else { body };
        let margin = body.iter().find_map(|t| t.indent).unwrap_or_default();
        let mut exact = Vec::new();
        for t in body {
            // A line that stands further left than the first one is no body, but nothing here may depend on that.
            let indent = t.indent.map_or(-1, |column| column as i64 - margin as i64);
            exact.extend(indent.to_le_bytes());
            exact.extend((t.raw.len() as u64).to_le_bytes());
            exact.extend(t.raw.as_bytes());
        }
        if skip == Skip::Explained {
            self.marks.append(&mut self.above);
        }
        self.tests.push(TestFact {
            name: fn_name.into(),
            line: fn_line,
            asserts: *asserts as u32,
            skipped: skip != Skip::No,
            explained: matches!(skip, Skip::Explained | Skip::OnClass),
            no_reason: matches!(skip, Skip::OnClass | Skip::Mute),
            guarded: false,
            tokens: body.iter().map(|t| rustc_hash::FxBuildHasher.hash_one(t.raw)).collect(),
            body: blake3::hash(&exact).to_hex().to_string(),
        });
    }

    /// A test whose body stands in another place.
    pub(super) fn unread<'a>(&mut self, call: impl Iterator<Item = &'a str>) {
        self.unread.push(rustc_hash::FxBuildHasher.hash_one(call.collect::<Vec<_>>()));
    }

    /// One other system alone leaves out the test that came last.
    pub(super) fn guard_last(&mut self) {
        if let Some(test) = self.tests.last_mut() {
            test.guarded = true;
        }
    }

    pub(super) fn record(
        &mut self,
        fn_name: String,
        fn_line: u32,
        body: &[TView<'_>],
        inspected: (usize, Vec<GuttedHit>),
        skip: Skip,
    ) {
        self.list(&fn_name, fn_line, body, &inspected, skip);
        let (asserts, mut hits) = inspected;
        if skip != Skip::No {
            for h in &mut hits {
                h.skipped = true;
            }
            self.gutted.extend(hits);
            return;
        }
        let clean = hits.is_empty();
        self.gutted.extend(hits);
        self.active_names.push((fn_name, fn_line));
        if clean {
            self.active_tests += 1;
            self.assert_calls += asserts;
        }
    }

    /// Looks for functions beside the tests that have asserts. This is for the text of a finding and decides nothing, so it
    /// goes by the look of a declaration.
    pub(super) fn name_helpers(&mut self, code: &[Tok], ends: &[isize], src: &str, asserts: impl Fn(&[Tok]) -> usize) {
        let raw = |at: usize| code.get(at).map_or("", |tok| tok.raw(src));
        let is_word = |at: usize| matches!(code[at].kind, TokKind::Ident | TokKind::RawIdent);
        let tests: BTreeSet<&str> = self.tests.iter().map(|test| test.name.as_str()).collect();
        for at in (1..if tests.is_empty() { 0 } else { code.len() }).filter(|&at| is_word(at) && !tests.contains(raw(at))) {
            let is_value = matches!(raw(at - 1), "const" | "let" | "var") && raw(at + 1) == "=";
            let is_function = raw(at + 1) == "(" && !HEADS.contains(&raw(at)) && (is_word(at - 1) || raw(at - 1) == ">") && !matches!(raw(at - 1), "return" | "await" | "new" | "throw" | "else" | "try");
            if !is_value && !is_function {
                continue;
            }
            let mut open = if is_value { at + 2 } else { close_of(ends, at + 1) + 1 };
            while open < at + 32 && !matches!(raw(open), "" | "{" | "=>" | "=" | ";" | "}") {
                open = close_of(ends, open) + 1;
            }
            let begin = if matches!(raw(open), "=>" | "=") { open + 1 } else { open };
            let end = match raw(begin) {
                "{" => close_of(ends, begin),
                _ if begin > open => (begin..code.len()).find(|&end| raw(end) == ";" || code[end].line > code[begin].line).unwrap_or(code.len()),
                _ => continue,
            };
            // The limit keeps the work linear.
            if end - begin < 4096 && asserts(safe_slice(code, begin, end)) > 0 {
                self.helpers.push(raw(at).to_owned());
            }
        }
    }

    pub(super) fn finish(mut self) -> TestIntegrityFacts {
        self.unread.sort_unstable();
        TestIntegrityFacts {
            active_tests: self.active_tests as u32,
            assert_calls: self.assert_calls as u32,
            gutted: self.gutted,
            active_names: self.active_names,
            tests: self.tests,
            unread: self.unread,
            marks: self.marks,
            helpers: self.helpers,
        }
    }
}

pub(super) fn make_hit(fn_name: &str, kind: &str, line: u32, snippet: impl Into<String>) -> GuttedHit {
    GuttedHit {
        fn_name: fn_name.into(),
        kind: kind.into(),
        line,
        snippet: snippet.into(),
        skipped: false,
    }
}

pub(super) fn close_of(ends: &[isize], idx: usize) -> usize {
    if idx < ends.len() && ends[idx] >= 0 { ends[idx] as usize } else { idx }
}

pub(super) fn safe_slice<T>(s: &[T], lo: usize, hi: usize) -> &[T] {
    let lo = lo.min(s.len());
    let hi = hi.min(s.len());
    if lo <= hi { &s[lo..hi] } else { &[] }
}

#[derive(Clone, Copy)]
pub(super) struct TView<'a> {
    pub(super) raw: &'a str,
    pub(super) is_ident: bool,
    pub(super) is_lit: bool,
    /// The column of a token that starts a line of Python.
    pub(super) indent: Option<usize>,
}

fn tview_text<'a>(t: TView<'a>, dialect: LangDialect) -> std::borrow::Cow<'a, str> {
    if t.is_ident { canon_ident(t.raw, dialect) } else { std::borrow::Cow::Borrowed(t.raw) }
}

fn step_depth(raw: &str, depth: usize) -> usize {
    match raw {
        "(" | "[" | "{" => depth + 1,
        ")" | "]" | "}" => depth.saturating_sub(1),
        _ => depth,
    }
}

#[cfg(test)]
thread_local! {
    static PAREN_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn paren_token<'a>(t: &TView<'a>) -> &'a str {
    #[cfg(test)]
    PAREN_READS.with(|reads| reads.set(reads.get() + 1));
    t.raw
}

pub(super) fn strip_outer_parens<'b, 'a>(s: &'b [TView<'a>]) -> &'b [TView<'a>] {
    let mut middle = s;
    while let [first, inner @ .., last] = middle
        && paren_token(first) == "("
        && paren_token(last) == ")"
    {
        middle = inner;
    }
    let pairs = (s.len() - middle.len()) / 2;
    if pairs == 0 {
        return s;
    }

    // A layer encloses the expression only if the depth never falls below it
    // in the middle. For example, the middle of ((a)+(b)) dips to one.
    let mut depth = pairs;
    let mut layers = pairs;
    for token in middle {
        depth = step_depth(paren_token(token), depth);
        if depth == 0 {
            return s;
        }
        layers = layers.min(depth);
    }
    // Extra closes would reach zero before the final token. Extra opens are
    // tolerated because we only test for an early close.
    if depth < pairs {
        return s;
    }
    &s[layers..s.len() - layers]
}

fn has_top_op(toks: &[TView<'_>], ops: &[&str], track_angles: bool) -> bool {
    let mut depth = 0usize;
    let mut angles = 0usize;
    for t in toks {
        match t.raw {
            "(" | "[" | "{" | ")" | "]" | "}" => depth = step_depth(t.raw, depth),
            "<" if track_angles && depth == 0 => angles += 1,
            ">" if track_angles && depth == 0 && angles > 0 => angles -= 1,
            r if depth == 0 && angles == 0 && ops.contains(&r) => return true,
            _ => {}
        }
    }
    false
}

pub(super) fn strip_ts_wrappers<'a>(toks: &[TView<'a>]) -> Vec<TView<'a>> {
    let mut cur: Vec<TView<'a>> = strip_outer_parens(toks).to_vec();
    while !cur.is_empty() {
        if cur.last().is_some_and(|t| t.raw == "!") && !has_top_op(&cur[..cur.len() - 1], TS_LOW_PREC_OPS, false) {
            cur.pop();
            cur = strip_outer_parens(&cur).to_vec();
            continue;
        }
        let mut depth = 0usize;
        let mut cut = None;
        for (k, t) in cur.iter().enumerate() {
            depth = step_depth(t.raw, depth);
            if depth == 0 && t.is_ident && matches!(t.raw, "as" | "satisfies") {
                cut = Some(k);
            }
        }
        if let Some(c) = cut
            && c > 0
            && c + 1 < cur.len()
            && !has_top_op(&cur[..c], TS_LOW_PREC_OPS, false)
            && !has_top_op(&cur[c + 1..], TS_VALUE_OPS, true)
        {
            cur.truncate(c);
            cur = strip_outer_parens(&cur).to_vec();
            continue;
        }
        break;
    }
    cur
}

fn is_jsts(d: LangDialect) -> bool {
    matches!(d, LangDialect::JavaScript | LangDialect::TypeScript | LangDialect::Jsx | LangDialect::Tsx)
}

fn norm_expr(toks: &[TView<'_>], dialect: LangDialect) -> Option<Vec<String>> {
    let owned;
    let expr: &[TView<'_>] = if is_jsts(dialect) {
        owned = strip_ts_wrappers(toks);
        &owned
    } else {
        strip_outer_parens(toks)
    };
    if expr.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(expr.len());
    for (idx, &t) in expr.iter().enumerate() {
        let r = tview_text(t, dialect);
        if SIDE_EFFECT_TOKS.contains(&r.as_ref()) {
            return None;
        }
        if r == "(" && idx > 0 && (expr[idx - 1].is_ident || matches!(expr[idx - 1].raw, ")" | "]")) {
            return None;
        }
        if t.is_ident
            || t.is_lit
            || r.as_bytes().first().is_some_and(u8::is_ascii_digit)
            || PURE_OPS.contains(&r.as_ref())
        {
            out.push(r.into_owned());
        } else {
            return None;
        }
    }
    Some(out)
}

fn split_top_chain<'a>(toks: &'a [TView<'a>], op: &str) -> Option<Vec<&'a [TView<'a>]>> {
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut parts = Vec::new();
    for (k, t) in toks.iter().enumerate() {
        depth = step_depth(t.raw, depth);
        if depth == 0 && t.raw == op {
            if k == start {
                return None;
            }
            parts.push(&toks[start..k]);
            start = k + 1;
        }
    }
    if parts.is_empty() || start >= toks.len() {
        return None;
    }
    parts.push(&toks[start..]);
    Some(parts)
}

fn split_top_binary<'a>(
    toks: &'a [TView<'a>],
    ops: &[&'static str],
    dialect: LangDialect,
) -> Option<(&'a [TView<'a>], &'static str, &'a [TView<'a>])> {
    let mut depth = 0usize;
    let mut found: Option<(usize, usize, &'static str)> = None;
    let mut k = 0usize;
    let n = toks.len();
    while k < n {
        let r = toks[k].raw;
        if matches!(r, "(" | "[" | "{" | ")" | "]" | "}") {
            depth = step_depth(r, depth);
        } else if depth == 0 {
            if matches!(r, "&&" | "||" | "and" | "or" | "?") {
                return None;
            }
            if dialect == LangDialect::Python2
                && r == "is"
                && k + 1 < n
                && toks[k + 1].raw == "not"
                && ops.contains(&"is not")
            {
                if found.is_some() { return None; }
                found = Some((k, k + 2, "is not"));
                k += 2;
                continue;
            }
            if let Some(&op_static) = ops.iter().find(|&&o| o == r) {
                if found.is_some() { return None; }
                found = Some((k, k + 1, op_static));
            }
        }
        k += 1;
    }
    let (lhs_end, rhs_start, op) = found?;
    if lhs_end == 0 || rhs_start >= n { return None; }
    Some((&toks[..lhs_end], op, &toks[rhs_start..]))
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum ConstLit {
    Bool(bool),
    Int(i128),
    Str(String),
    Null,
}

fn is_py_empty_str(raw: &str) -> bool {
    let b = raw.as_bytes();
    let mut p = 0usize;
    while p < b.len() && p < 2 && matches!(b[p], b'r' | b'R' | b'b' | b'B' | b'u' | b'U' | b'f' | b'F') {
        p += 1;
    }
    matches!(&raw[p..], "\"\"" | "''" | "\"\"\"\"\"\"" | "''''''")
}

fn simple_str_inner(raw: &str) -> Option<&str> {
    let b = raw.as_bytes();
    if b.len() < 2 {
        return None;
    }
    let q = b[0];
    if (q == b'"' || q == b'\'') && b[b.len() - 1] == q {
        let inner = &raw[1..raw.len() - 1];
        if !inner.bytes().any(|c| c == q || c == b'\\' || c == b'\n') {
            return Some(inner);
        }
    }
    None
}

fn parse_dec_int(raw: &str) -> Option<i128> {
    let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
    if !cleaned.is_empty() && cleaned.bytes().all(|b| b.is_ascii_digit()) {
        cleaned.parse::<i128>().ok()
    } else {
        None
    }
}

pub(super) fn const_literal(toks: &[TView<'_>], dialect: LangDialect) -> Option<ConstLit> {
    let owned;
    let expr: &[TView<'_>] = if is_jsts(dialect) {
        owned = strip_ts_wrappers(toks);
        &owned
    } else {
        strip_outer_parens(toks)
    };
    if expr.len() == 1 {
        let r = tview_text(expr[0], dialect);
        if dialect == LangDialect::Python2 {
            match r.as_ref() {
                "True" => return Some(ConstLit::Bool(true)),
                "False" => return Some(ConstLit::Bool(false)),
                "None" => return Some(ConstLit::Null),
                s if is_py_empty_str(s) => return Some(ConstLit::Str(String::new())),
                _ => {}
            }
        } else {
            match r.as_ref() {
                "true" => return Some(ConstLit::Bool(true)),
                "false" => return Some(ConstLit::Bool(false)),
                "null" | "nullptr" | "nil" => return Some(ConstLit::Null),
                _ => {}
            }
        }
        if let Some(inner) = simple_str_inner(r.as_ref()) {
            return Some(ConstLit::Str(inner.to_string()));
        }
        return parse_dec_int(r.as_ref()).map(ConstLit::Int);
    }
    if expr.len() == 2 && matches!(expr[0].raw, "-" | "+")
        && let Some(v) = parse_dec_int(expr[1].raw)
    {
        return Some(ConstLit::Int(if expr[0].raw == "-" { -v } else { v }));
    }
    None
}

fn is_rust_cfg_any_expr(expr: &[TView<'_>]) -> bool {
    expr.len() == 7
        && tview_text(expr[0], LangDialect::Rust) == "cfg"
        && expr[1].raw == "!"
        && matches!((expr[2].raw, expr[6].raw), ("(", ")") | ("[", "]") | ("{", "}"))
        && tview_text(expr[3], LangDialect::Rust) == "any"
        && expr[4].raw == "("
        && expr[5].raw == ")"
}

pub(super) fn eval_const_bool(toks: &[TView<'_>], dialect: LangDialect, depth: usize) -> Option<bool> {
    if depth > 8 {
        return None;
    }
    let owned;
    let expr: &[TView<'_>] = if is_jsts(dialect) {
        owned = strip_ts_wrappers(toks);
        &owned
    } else {
        strip_outer_parens(toks)
    };
    if expr.is_empty() {
        return None;
    }
    if dialect == LangDialect::Rust && is_rust_cfg_any_expr(expr) {
        return Some(false);
    }
    let or_op = if dialect == LangDialect::Python2 { "or" } else { "||" };
    if let Some(parts) = split_top_chain(expr, or_op) {
        let vals: Vec<Option<bool>> = parts.iter().map(|p| eval_const_bool(p, dialect, depth + 1)).collect();
        if vals.contains(&Some(true)) {
            return Some(true);
        }
        return if vals.iter().all(|&v| v == Some(false)) { Some(false) } else { None };
    }
    let and_op = if dialect == LangDialect::Python2 { "and" } else { "&&" };
    if let Some(parts) = split_top_chain(expr, and_op) {
        let vals: Vec<Option<bool>> = parts.iter().map(|p| eval_const_bool(p, dialect, depth + 1)).collect();
        if vals.contains(&Some(false)) {
            return Some(false);
        }
        return if vals.iter().all(|&v| v == Some(true)) { Some(true) } else { None };
    }
    let neg_op = if dialect == LangDialect::Python2 { "not" } else { "!" };
    if expr.len() >= 2 && tview_text(expr[0], dialect) == neg_op {
        return eval_const_bool(&expr[1..], dialect, depth + 1).map(|v| !v);
    }
    if let Some(lit) = const_literal(expr, dialect) {
        return match lit {
            ConstLit::Bool(v) => Some(v),
            ConstLit::Int(1) => Some(true),
            ConstLit::Int(0) => Some(false),
            ConstLit::Null if dialect == LangDialect::Python2 => Some(false),
            ConstLit::Str(ref s) if dialect == LangDialect::Python2 && s.is_empty() => Some(false),
            _ => None,
        };
    }
    if let Some((lhs, op, rhs)) = split_top_binary(expr, CMP_OPS, dialect)
        && let (Some(la), Some(rb)) = (const_literal(lhs, dialect), const_literal(rhs, dialect))
    {
        return match (la, rb) {
            (ConstLit::Bool(a), ConstLit::Bool(b)) => match op {
                "==" | "===" | "is" => Some(a == b),
                "!=" | "!==" | "is not" => Some(a != b),
                _ => None,
            },
            (ConstLit::Null, ConstLit::Null) => match op {
                "==" | "===" | "is" => Some(true),
                "!=" | "!==" | "is not" => Some(false),
                _ => None,
            },
            (ConstLit::Str(a), ConstLit::Str(b)) => match op {
                "==" | "===" | "is" => Some(a == b),
                "!=" | "!==" | "is not" => Some(a != b),
                _ => None,
            },
            (ConstLit::Int(a), ConstLit::Int(b)) => match op {
                "==" | "===" | "is" => Some(a == b),
                "!=" | "!==" | "is not" => Some(a != b),
                "<" => Some(a < b),
                "<=" => Some(a <= b),
                ">" => Some(a > b),
                ">=" => Some(a >= b),
                _ => None,
            },
            _ => None,
        };
    }
    None
}

pub(super) fn is_truthy_const(toks: &[TView<'_>], dialect: LangDialect) -> bool {
    eval_const_bool(toks, dialect, 0) == Some(true)
}

pub(super) fn is_falsy_const(toks: &[TView<'_>], dialect: LangDialect) -> bool {
    eval_const_bool(toks, dialect, 0) == Some(false)
}

pub(super) fn is_strict_bool_true(toks: &[TView<'_>], dialect: LangDialect) -> bool {
    let owned;
    let expr: &[TView<'_>] = if is_jsts(dialect) {
        owned = strip_ts_wrappers(toks);
        &owned
    } else {
        strip_outer_parens(toks)
    };
    if const_literal(expr, dialect) == Some(ConstLit::Bool(true)) {
        return true;
    }
    let neg = if dialect == LangDialect::Python2 { "not" } else { "!" };
    expr.len() >= 2
        && tview_text(expr[0], dialect) == neg
        && const_literal(&expr[1..], dialect) == Some(ConstLit::Bool(false))
}

pub(super) fn is_tautology_cond(toks: &[TView<'_>], dialect: LangDialect) -> bool {
    let owned;
    let expr: &[TView<'_>] = if is_jsts(dialect) {
        owned = strip_ts_wrappers(toks);
        &owned
    } else {
        strip_outer_parens(toks)
    };
    if is_truthy_const(expr, dialect) {
        return true;
    }
    if let Some((lhs, _, rhs)) = split_top_binary(expr, REFLEXIVE_OPS, dialect)
        && same_pure(lhs, rhs, dialect)
    {
        return true;
    }
    false
}

pub(super) fn same_pure(a: &[TView<'_>], b: &[TView<'_>], dialect: LangDialect) -> bool {
    match (norm_expr(a, dialect), norm_expr(b, dialect)) {
        (Some(na), Some(nb)) => na == nb,
        _ => false,
    }
}

pub(super) fn split_commas_views<'a>(toks: &'a [TView<'a>]) -> Vec<&'a [TView<'a>]> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    for (i, t) in toks.iter().enumerate() {
        match t.raw {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            "," if depth == 0 => {
                if i > start { parts.push(&toks[start..i]); }
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < toks.len() { parts.push(&toks[start..]); }
    parts
}

pub(super) struct AssertSpec<'a> {
    pub(super) truthy: &'a [&'a str],
    pub(super) falsy: &'a [&'a str],
    pub(super) eq: &'a [&'a str],
}

pub(super) struct HitSink<'a> {
    pub(super) fn_name: &'a str,
    pub(super) dialect: LangDialect,
    pub(super) hits: &'a mut Vec<GuttedHit>,
}

pub(super) fn check_assert_args(
    sink: &mut HitSink<'_>,
    line: u32,
    label: &str,
    name: &str,
    args: &[&[TView<'_>]],
    spec: &AssertSpec<'_>,
) {
    if spec.truthy.contains(&name) && args.first().is_some_and(|a0| is_tautology_cond(a0, sink.dialect)) {
        sink.hits.push(make_hit(sink.fn_name, "tautology", line, format!("{label}(...)")));
    } else if spec.falsy.contains(&name) && args.first().is_some_and(|a0| is_falsy_const(a0, sink.dialect)) {
        sink.hits.push(make_hit(sink.fn_name, "tautology", line, format!("{label}(false)")));
    } else if spec.eq.contains(&name) && args.len() >= 2 && same_pure(args[0], args[1], sink.dialect) {
        sink.hits.push(make_hit(sink.fn_name, "tautology", line, format!("{label}(...)")));
    }
}

pub(super) fn truncate_brace_return(body: &[Tok], src: &str, dialect: LangDialect) -> usize {
    let ends = bracket_closes(body.iter().map(|t| t.raw(src)));
    let m = body.len();
    let mut k = 0usize;
    let mut at_stmt = true;
    let asi = is_jsts(dialect) || matches!(dialect, LangDialect::Kotlin | LangDialect::Swift);
    // Up to here a block of Rust is read whose condition always holds, so a return in it ends the body.
    let mut sure_end = 0usize;
    while k < m {
        let r = body[k].raw(src);
        if r == ";" || r == "}" && k < sure_end {
            at_stmt = true;
            k += 1;
            continue;
        }
        if matches!(r, "{" | "(" | "[") {
            if r == "{" { at_stmt = true; }
            k = close_of(&ends, k) + 1;
            continue;
        }
        if at_stmt && matches!(body[k].kind, TokKind::Ident | TokKind::RawIdent) {
            let txt = canon_ident(r, dialect);
            if txt == "return" {
                if k < sure_end {
                    return sure_end;
                }
                if asi
                    && (k + 1 >= m
                        || matches!(body[k + 1].raw(src), ";" | "}")
                        || body[k + 1].line > body[k].line)
                {
                    return if k + 1 < m && body[k + 1].raw(src) == ";" { k + 2 } else { k + 1 };
                }
                let mut j = k + 1;
                while j < m {
                    let rj = body[j].raw(src);
                    if matches!(rj, "(" | "[" | "{") {
                        j = close_of(&ends, j) + 1;
                    } else if rj == ";" {
                        return j + 1;
                    } else if rj == "}"
                        || (asi
                            && body[j].line > body[j - 1].line
                            && !ASI_CONT_OPS.contains(&body[j - 1].raw(src)))
                    {
                        return j;
                    } else {
                        j += 1;
                    }
                }
                return m;
            }
            if BRACE_CTRL.contains(&txt.as_ref()) {
                let is_cpp_constexpr = txt == "if"
                    && matches!(dialect, LangDialect::C | LangDialect::Cpp)
                    && k + 1 < m
                    && body[k + 1].raw(src) == "constexpr";
                k += if is_cpp_constexpr { 2 } else { 1 };
                if txt == "guard" {
                    while k < m && body[k].raw(src) != "else" {
                        k = if matches!(body[k].raw(src), "(" | "[" | "{") { close_of(&ends, k) + 1 } else { k + 1 };
                    }
                    if k < m { k += 1; }
                } else if matches!(txt.as_ref(), "if" | "for" | "while" | "switch" | "catch" | "when") {
                    let condition = k;
                    if k < m && body[k].raw(src) == "(" {
                        k = close_of(&ends, k) + 1;
                    } else if matches!(dialect, LangDialect::Rust | LangDialect::Swift) {
                        while k < m && body[k].raw(src) != "{" {
                            k = if matches!(body[k].raw(src), "(" | "[") { close_of(&ends, k) + 1 } else { k + 1 };
                        }
                    }
                    if dialect == LangDialect::Rust && txt == "if" && k < m && body[k].raw(src) == "{"
                        && is_truthy_const(&to_views(&body[condition..k], src), dialect)
                    {
                        sure_end = sure_end.max(close_of(&ends, k) + 1);
                        at_stmt = true;
                        k += 1;
                        continue;
                    }
                }
                if k < m && body[k].raw(src) == "{" {
                    k = close_of(&ends, k) + 1;
                } else {
                    while k < m {
                        if matches!(body[k].raw(src), "(" | "[" | "{") {
                            k = close_of(&ends, k) + 1;
                        } else if body[k].raw(src) == ";"
                            || (asi
                                && k + 1 < m
                                && body[k + 1].line > body[k].line
                                && !ASI_CONT_OPS.contains(&body[k].raw(src)))
                        {
                            k += 1;
                            break;
                        } else {
                            k += 1;
                        }
                    }
                }
                at_stmt = true;
                continue;
            }
        }
        let prev = k;
        k += 1;
        at_stmt = asi
            && k < m
            && body[k].line > body[prev].line
            && !ASI_CONT_OPS.contains(&body[prev].raw(src));
    }
    m
}

pub(super) struct BraceBody<'a> {
    pub(super) fn_name: &'a str,
    pub(super) body: &'a [Tok],
    pub(super) bviews: &'a [TView<'a>],
    pub(super) ends: Vec<isize>,
    pub(super) src: &'a str,
    pub(super) dialect: LangDialect,
}

impl<'a> BraceBody<'a> {
    pub(super) fn new(fn_name: &'a str, body: &'a [Tok], bviews: &'a [TView<'a>], src: &'a str, dialect: LangDialect) -> Self {
        let ends = bracket_closes(body.iter().map(|t| t.raw(src)));
        Self { fn_name, body, bviews, ends, src, dialect }
    }

    pub(super) fn check_call(
        &self,
        sink: &mut HitSink<'_>,
        open_idx: usize,
        line: u32,
        label: &str,
        name: &str,
        spec: &AssertSpec<'_>,
    ) {
        let cp = close_of(&self.ends, open_idx);
        if cp > open_idx {
            let args = split_commas_views(safe_slice(self.bviews, open_idx + 1, cp));
            check_assert_args(sink, line, label, name, &args, spec);
        }
    }

    pub(super) fn walk<F>(&self, mut on_tok: F) -> (usize, Vec<GuttedHit>)
    where
        F: FnMut(usize, &mut HitSink<'_>, &mut usize) -> Option<usize>,
    {
        let mut assert_calls = 0usize;
        let mut hits = Vec::new();
        let mut sink = HitSink { fn_name: self.fn_name, dialect: self.dialect, hits: &mut hits };
        let mut k = 0usize;
        let m = self.body.len();
        while k < m {
            if self.body[k].kind == TokKind::Ident && self.body[k].raw(self.src) == "if" {
                let p = if matches!(self.dialect, LangDialect::C | LangDialect::Cpp)
                    && k + 1 < m
                    && self.body[k + 1].raw(self.src) == "constexpr"
                {
                    k + 2
                } else {
                    k + 1
                };
                if p < m && self.body[p].raw(self.src) == "(" {
                    let cp = close_of(&self.ends, p);
                    if cp > p && is_falsy_const(safe_slice(self.bviews, p + 1, cp), self.dialect) {
                        sink.hits.push(make_hit(self.fn_name, "dead-guard", self.body[k].line, "if (false)"));
                    }
                    k += 1;
                    continue;
                }
            }
            if let Some(next_k) = on_tok(k, &mut sink, &mut assert_calls) {
                k = next_k;
            } else {
                k += 1;
            }
        }
        (assert_calls, hits)
    }

    pub(super) fn walk_mode<F>(&self, is_expr: bool, mut on_tok: F) -> (usize, Vec<GuttedHit>)
    where
        F: FnMut(usize, &mut HitSink<'_>, &mut usize) -> Option<usize>,
    {
        if !is_expr {
            return self.walk(on_tok);
        }
        let mut assert_calls = 0usize;
        let mut hits = Vec::new();
        let mut sink = HitSink { fn_name: self.fn_name, dialect: self.dialect, hits: &mut hits };
        for k in 0..self.body.len() {
            on_tok(k, &mut sink, &mut assert_calls);
        }
        (assert_calls, hits)
    }
}

pub(super) struct BodyInput<'a> {
    pub(super) fn_name: &'a str,
    pub(super) fn_line: u32,
    pub(super) toks: &'a [Tok],
    pub(super) views: &'a [TView<'a>],
    pub(super) src: &'a str,
    pub(super) dialect: LangDialect,
}

pub(super) fn prepare_body<'a>(
    input: BodyInput<'a>,
    is_expr: bool,
    expr_empty: Option<&'static str>,
) -> Result<BraceBody<'a>, (usize, Vec<GuttedHit>)> {
    if is_expr {
        if let Some(msg) = expr_empty {
            return Err((0, vec![make_hit(input.fn_name, "empty", input.fn_line, msg)]));
        }
        Ok(BraceBody::new(input.fn_name, input.toks, input.views, input.src, input.dialect))
    } else {
        let m = truncate_brace_return(input.toks, input.src, input.dialect);
        if is_brace_empty(&input.views[..m], input.dialect) {
            return Err((0, vec![make_hit(input.fn_name, "empty", input.fn_line, "{}")]));
        }
        Ok(BraceBody::new(input.fn_name, &input.toks[..m], &input.views[..m], input.src, input.dialect))
    }
}

pub(super) fn is_brace_empty(body: &[TView<'_>], dialect: LangDialect) -> bool {
    let m = body.len();
    let mut k = 0usize;
    let is_ok_unit = |idx: usize| -> bool {
        idx + 4 < m
            && body[idx].raw == "Ok"
            && body[idx + 1].raw == "("
            && body[idx + 2].raw == "("
            && body[idx + 3].raw == ")"
            && body[idx + 4].raw == ")"
    };
    while k < m {
        let r = body[k].raw;
        if r == ";" {
            k += 1;
        } else if r == "return" {
            k += 1;
            if k < m && body[k].raw == ";" {
                k += 1;
            } else if k + 1 < m && body[k].raw == "(" && body[k + 1].raw == ")" {
                k += 2;
            } else if dialect == LangDialect::Rust && is_ok_unit(k) {
                k += 5;
            } else if (is_jsts(dialect) && k < m && matches!(body[k].raw, "undefined" | "null"))
                || (dialect == LangDialect::Kotlin && k < m && body[k].raw == "Unit")
            {
                k += 1;
            } else if k < m {
                return false;
            }
        } else if matches!(dialect, LangDialect::Rust | LangDialect::Kotlin | LangDialect::Swift)
            && r == "("
            && k + 1 < m
            && body[k + 1].raw == ")"
        {
            k += 2;
        } else if dialect == LangDialect::Rust && is_ok_unit(k) {
            k += 5;
        } else if matches!(dialect, LangDialect::C | LangDialect::Cpp)
            && r == "("
            && k + 3 < m
            && body[k + 1].raw == "void"
            && body[k + 2].raw == ")"
        {
            let mut j = k + 3;
            while j < m && body[j].raw != ";" {
                if body[j].raw == "," {
                    if j + 3 < m
                        && body[j + 1].raw == "("
                        && body[j + 2].raw == "void"
                        && body[j + 3].raw == ")"
                    {
                        j += 4;
                        continue;
                    }
                    return false;
                }
                if matches!(body[j].raw, "(" | "{") {
                    return false;
                }
                j += 1;
            }
            k = j + 1;
        } else {
            return false;
        }
    }
    true
}

pub(super) fn to_views<'a>(toks: &[Tok], src: &'a str) -> Vec<TView<'a>> {
    toks.iter()
        .map(|t| TView {
            raw: t.raw(src),
            is_ident: matches!(t.kind, TokKind::Ident | TokKind::RawIdent),
            is_lit: matches!(t.kind, TokKind::Num | TokKind::Str | TokKind::Char),
            indent: None,
        })
        .collect()
}

pub(super) fn py_views<'a>(pieces: &[Piece<'a>]) -> Vec<TView<'a>> {
    pieces
        .iter()
        .map(|p| TView {
            raw: p.raw,
            is_ident: p.is_ident,
            is_lit: p.is_str || p.raw.as_bytes().first().is_some_and(u8::is_ascii_digit),
            indent: p.logical_start.then_some(p.column),
        })
        .collect()
}

pub(super) fn py_delim_closes(pieces: &[Piece<'_>]) -> Vec<usize> {
    let closes = bracket_closes(pieces.iter().map(|p| p.raw));
    (0..closes.len()).map(|i| close_of(&closes, i)).collect()
}

/// The tokens to look for tests in. Whoever keeps the directives leaves out dead branches on their own.
pub(super) fn filter_cfamily_code(
    pt: &PaddedText,
    opts: &LexOpts,
    drop_preproc: bool,
    join_splices: bool,
    undefined: &BTreeSet<String>,
) -> (Vec<Tok>, Vec<isize>) {
    let (all_toks, _) = lex_cfamily(pt, opts, false);
    let live = if drop_preproc || opts.swift_strings {
        live_tokens(&all_toks, pt.as_str(), opts.swift_strings, undefined)
    } else {
        vec![true; all_toks.len()]
    };
    let filtered: Vec<Tok> = all_toks
        .into_iter()
        .zip(live)
        .filter_map(|(t, live)| live.then_some(t))
        .filter(|t| t.kind != TokKind::Comment && t.kind != TokKind::Eof && (!drop_preproc || t.kind != TokKind::Preproc))
        .collect();
    let code = if join_splices { join_cpp_splices(&filtered, pt.as_str()) } else { filtered };
    // `as_str` reads the whole text, so not once for each token.
    let src = pt.as_str();
    let ends = bracket_closes(code.iter().map(|t| t.raw(src)));
    (code, ends)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_rust_assertions_take_linear_token_reads() {
        let reads = [500, 2000, 8000].map(|depth| {
            let arg = format!("{}x{}", "(".repeat(depth), ")".repeat(depth));
            let src = format!("#[test] fn t(){{ assert!(x == 1); assert!({arg}); }}");
            PAREN_READS.set(0);
            let facts = crate::authority::test_integrity::analyze_bytes("tests/test_f.rs", src.as_bytes(), LangDialect::Rust);
            assert_eq!(facts.assert_calls, 2);
            assert!(facts.gutted.is_empty());
            PAREN_READS.get()
        });
        assert!(reads[0] >= 1000 && reads.windows(2).all(|w| w[1] <= 4 * w[0]), "{reads:?}");
    }

    #[test]
    fn only_pairs_enclosing_the_whole_expression_are_removed() {
        for (expr, expected) in [
            ("()", ""),
            ("(((a)+(b)))", "(a)+(b)"),
            ("([a]{b})", "[a]{b}"),
            ("((a]x(b))", "(a]x(b)"),
            ("((x)))", "((x)))"),
            ("(((x))", "(x"),
        ] {
            let tokens: Vec<_> = expr.as_bytes().chunks(1).map(|byte| TView {
                raw: std::str::from_utf8(byte).unwrap(),
                is_ident: false,
                is_lit: false,
                indent: None,
            }).collect();
            let actual: String = strip_outer_parens(&tokens).iter().map(|t| t.raw).collect();
            assert_eq!(actual, expected, "{expr}");
        }
    }
}
