#![forbid(unsafe_code)]

//! Per-language suppressions, raw imports, bare-CR check, and 7-language test-skip detector.

use super::extract_rust::{cfg_value, matcher_tokens};
use super::jsts_options::call_switches;
use super::pragmas::{Operator, operators, operators_of_macro};
use super::lex_literals::cs_identifier;
use super::statements::{
    HoleKeys, JS_CALLS, JS_ROOTS, JsCalleeCache, Targets, canon_ident, cs_gives_skip, jsts_header_end, parse_jsts_callee,
};
use crate::cfamily::lang_rules::LexOpts;
use crate::cfamily::lex::{PaddedText, Tok, TokKind, count_newlines, lex_cfamily, lex_rust};
use crate::cfamily::tokens::{
    contains_reproducer_ci, delim_ends, has_reproducer_in_str_tokens,
    join_cpp_splices, js_literal, match_delim, read_dotted_ident, scan_nolint_in_comment,
    slice_safe, snippet_from_tokens, splice_cpp_raw, split_top_level_commas,
    strip_directive_comments, swift_traits_off, token_line_bounds,
};
pub(crate) use crate::cfamily::tokens::extract_jsts_suppressions;
use crate::borders::{PyText, is_format, is_space};
use crate::facts_types::{DirectiveFact, ImportFact, LangDialect, snapshot::BindMode};
use crate::git::raw::{BareCr, has_bare_cr};
use std::cell::{LazyCell, OnceCell};
use std::rc::Rc;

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
        let raw = splice_cpp_raw(raw);
        let Some(after_hash) = raw.strip_prefix('#') else { continue };
        let stripped = strip_directive_comments(after_hash);
        let trimmed = stripped.py_trim_start();
        let wend = trimmed.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(trimmed.len());
        let kw = &trimmed[..wend];
        let rest = &trimmed[wend..];
        if kw == "include" {
            let r = rest.py_trim_start();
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
            supps.extend(pragma_suppression(rest, tok.line));
        } else if kw == "define" {
            supps.extend(operators_of_macro(tok.raw(src), tok.line).iter().filter_map(suppression_of));
        }
    }
    supps.extend(operators(toks, src).iter().filter_map(suppression_of));
    supps.sort_by_key(|suppression| suppression.line);
    (supps, imports)
}

fn suppression_of(operator: &Operator) -> Option<DirectiveFact> {
    let text = strip_directive_comments(&operator.directive);
    pragma_suppression(text.strip_prefix("#pragma")?, operator.line)
}

/// What `#pragma` with this text behind it switches off.
fn pragma_suppression(text: &str, line: u32) -> Option<DirectiveFact> {
    let fact = |detail: &str| DirectiveFact { kind: "suppression".into(), rule: "#pragma".into(), line, end_line: 0, detail: detail.into() };
    let text = text.py_trim_start();
    if let Some(call) = text.strip_prefix("warning") {
        let order = call.py_trim_start().strip_prefix('(')?.py_trim_start();
        let codes = order.strip_prefix("disable").filter(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))?;
        let codes = codes[..codes.find(')')?].py_trim();
        return Some(fact(if codes.is_empty() { "pragma" } else { codes }));
    }
    let word = |text: &str, word: &str| text.strip_prefix(word).filter(|rest| rest.starts_with(is_space)).map(|rest| rest.py_trim_start().to_owned());
    let text = word(text, "GCC").or_else(|| word(text, "clang"))?;
    let codes = word(&word(&text, "diagnostic")?, "ignored")?;
    let codes = codes[..codes.find(['\r', '\n']).unwrap_or(codes.len())].py_trim();
    (!codes.is_empty()).then(|| fact(codes))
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
    live_code: &[Tok],
    src: &str,
) -> (Vec<DirectiveFact>, Vec<ImportFact>) {
    let mut supps = Vec::new();
    let mut imports = Vec::new();
    for &tok in toks {
        if tok.kind == TokKind::Preproc {
            let raw = tok.raw(src);
            if let Some(after) = raw.strip_prefix('#') {
                let a = after.py_trim_start();
                if let Some(a) = a.strip_prefix("pragma")
                    && a.starts_with(is_space) {
                        let a = a.py_trim_start();
                        if let Some(a) = a.strip_prefix("warning")
                            && a.starts_with(is_space) {
                                let a = a.py_trim_start();
                                if let Some(a) = a.strip_prefix("disable")
                                    && !a.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                                        let end = a.find(['\r', '\n']).unwrap_or(a.len());
                                        let detail = a[..end].py_trim();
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
                        let lint: String = src[all_code[j].end..all_code[aeu].start].py_trim().chars().take(48).collect();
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
    let namespace = live_code.iter().enumerate().find_map(|(i, tok)| {
        if tok.kind != TokKind::Ident || tok.raw(src) != "namespace" {
            return None;
        }
        let (name, end) = cs_qualified_name(live_code, i + 1, src);
        let opens = live_code.get(end).is_some_and(|t| matches!(t.raw(src), "{" | ";"));
        (opens && !name.is_empty()).then_some((name, tok.line))
    });
    if let Some((raw_spec, line)) = namespace {
        imports.push(ImportFact { raw_spec, kind: "namespace".into(), line, is_type_only: false });
    }
    (supps, imports)
}

// ---------------------------------------------------------------------------
// Test skip & bare CR scanner (ratchet.py:359-764)
// ---------------------------------------------------------------------------

fn rust_attr_ignore_args<'a>(inner: &'a [Tok], src: &str) -> Option<&'a [Tok]> {
    super::extract_rust::attributes(inner, src, |predicate| cfg_value(predicate, src, Some(true), 0) != Some(false)).into_iter()
        .find(|item| super::statements::rust_ident(item[0], src) == "ignore")
        .map(|item| &item[1..])
}

struct HitCtx<'a> {
    targets: &'a Targets<'a>,
    start: usize,
    mode: BindMode,
    reproducer: bool,
    exempt: bool,
}

struct Header<'a> {
    text: &'a [Tok],
    /// What makes it the same skip as one of the target.
    named: &'a [Tok],
    /// The lines that it shares with what stands inside it. An edit there makes no new skip.
    shared: Vec<u32>,
}

fn push_skip(
    out: &mut Vec<DirectiveFact>,
    span: &[Tok],
    src: &str,
    label: &str,
    snippet: String,
    ctx: HitCtx<'_>,
) {
    let shared = ctx.targets.shared_line(span[span.len() - 1]).into_iter().collect();
    push_directive(out, span, Header { text: span, named: span, shared }, src, label, snippet, ctx);
}

fn push_directive(
    out: &mut Vec<DirectiveFact>,
    span: &[Tok],
    header: Header<'_>,
    src: &str,
    label: &str,
    snippet: String,
    ctx: HitCtx<'_>,
) {
    let (rule, identity, reproducer) = if ctx.exempt {
        ("goodfence-test-skip-exempt", ctx.targets.exempt_group_identity(ctx.start, ctx.mode, header.named), true)
    } else {
        (
            "goodfence-test-skip-added",
            ctx.targets.identity(ctx.start, ctx.mode, header.named),
            ctx.reproducer,
        )
    };
    let (line, end_line) = token_line_bounds(span, src);
    let mut directive = DirectiveFact {
        kind: "skip".to_string(),
        rule: rule.to_string(),
        line,
        end_line,
        detail: format!("{label}\t{snippet}"),
    };
    let mut lines = vec![];
    for t in header.text {
        for ln in t.line..=t.line + count_newlines(t.raw(src).as_bytes()) {
            if lines.last() != Some(&ln) {
                lines.push(ln);
            }
        }
    }
    let mut fact = crate::facts_types::snapshot::DirectiveFact { identity, lines, reproducer, shared: header.shared };
    // With settings of version 1 an edit on any line keeps an explained one.
    if !ctx.exempt {
        fact.leave_shared_lines();
    }
    fact.attach(&mut directive);
    out.push(directive);
}

/// Whether one of the arguments in `lo..hi` is a text that names a reproducer. Steps over brackets, because the calls
/// of a file can be nested.
fn direct_reproducer(code: &[Tok], ends: &[isize], lo: usize, hi: usize, src: &str) -> bool {
    let (mut i, mut first) = (lo, true);
    while i < hi {
        let is_last = i + 1 == hi || code[i + 1].raw(src) == ",";
        if first && is_last && js_literal(code[i], src).is_some_and(|s| contains_reproducer_ci(&s)) {
            return true;
        }
        first = code[i].raw(src) == ",";
        i = match ends[i] {
            _ if !matches!(code[i].raw(src), "(" | "[" | "{") => i + 1,
            end if end < 0 => return false,
            end => end as usize + 1,
        };
    }
    false
}

/// A skip in JavaScript or TypeScript.
struct JsSkip {
    start: usize,
    /// Where the arguments of its first call begin.
    args: usize,
    header_end: usize,
    end: usize,
    this: bool,
    reproducer: bool,
    exempt: bool,
}

/// The header of a skip without the skips inside it. Each of those is reported with its own text, so together they
/// hold every token once, however deep the calls are nested.
fn own_text(code: &[Tok], skips: &[JsSkip], n: usize) -> Vec<Tok> {
    let skip = &skips[n];
    let (mut text, mut at, mut next) = (Vec::new(), skip.start, n + 1);
    while let Some(inner) = skips.get(next).filter(|inner| inner.start < skip.header_end) {
        text.extend_from_slice(&code[at..inner.start]);
        at = inner.end.min(skip.header_end);
        next += skips[next..].partition_point(|other| other.start < at);
    }
    text.extend_from_slice(&code[at..skip.header_end]);
    text
}

fn js_skip_hint(src: &str) -> bool {
    JS_CALLS
        .into_iter()
        .chain(["skip", "todo", "only", "fixme", "runIf", "\\u", "\\x"])
        .any(|s| src.contains(s))
        || src.contains('[')
            && JS_ROOTS
                .iter()
                .chain(&["globalThis", "window", "self", "global"])
                .any(|s| src.contains(s))
}

fn scan_jsts_skip_tokens(
    code: &[Tok],
    holes: &[Vec<Tok>],
    src: &str,
    dialect: LangDialect,
    out: &mut Vec<DirectiveFact>,
    mut covered: Option<&mut Vec<(usize, BindMode)>>,
    hole_keys: &Rc<OnceCell<HoleKeys>>,
) {
    let targets = Targets::new(code, holes, src, dialect).sharing(hole_keys);
    let ends = delim_ends(code, src);
    let mut js_cache = JsCalleeCache::sharing(hole_keys);
    let raw = |k: usize| code.get(k).map_or("", |t| t.raw(src));
    let mut skips = Vec::new();
    let mut i = 0;
    while i < code.len() {
        let start = i;
        i += 1;
        let Some(callee) = parse_jsts_callee(code, start, &ends, holes, src, dialect, &mut js_cache) else {
            continue;
        };
        let has_call = !callee.calls.is_empty() || callee.tagged_tok.is_some();
        let last = callee.calls.last().filter(|_| !callee.this);
        let switches = last.map(|&(open, close)| call_switches(code, &ends, (open, close), src)).unwrap_or_default();
        let by_member = callee.members.skip || callee.members.run_if || callee.members.only;
        if !callee.members.todo
            && (!has_call || !(callee.simple || by_member || switches.off || switches.only))
        {
            continue;
        }
        if callee.this && !has_call {
            continue;
        }
        let focused = callee.members.only || switches.only || (callee.simple && !callee.root.starts_with('x'));
        let exempt = !focused
            && callee
                .calls
                .iter()
                .any(|&(lo, hi)| direct_reproducer(code, &ends, lo + 1, hi, src));
        if let Some(cov) = covered.as_deref_mut() {
            cov.push((start, BindMode::Enclosing));
        } else {
            let header_end = jsts_header_end(code, &ends, &callee.calls, callee.end, src);
            skips.push(JsSkip { start, args: callee.calls.first().map_or(header_end, |call| call.0 + 1), header_end, end: callee.end, this: callee.this, reproducer: !focused, exempt });
        }
        let args = callee.calls.first().map_or(callee.end, |&(open, _)| open + 1);
        i = (args..callee.end)
            .find(|&k| matches!(raw(k), "{" | "=>"))
            .map_or(callee.end, |k| k + 1);
    }
    for (n, skip) in skips.iter().enumerate() {
        let text = own_text(code, &skips, n);
        let label = if skip.this { "JS/TS this.skip()" } else { "JS/TS test.skip/.only/xit" };
        let hit = HitCtx { targets: &targets, start: skip.start, mode: BindMode::Enclosing, reproducer: skip.reproducer, exempt: skip.exempt };
        // The container keeps its closing line. Only the header participates in edit attribution.
        let span = [code[skip.start], code[skip.end - 1]];
        // A test inside has a name of its own. The skip around it stays the same one when that test is switched on or off.
        let (mut named, mut at, mut shared) = (code[skip.start..skip.args.min(skip.header_end)].to_vec(), skip.args, Vec::new());
        let mut next = n + 1;
        while at < skip.header_end {
            next += skips[next..].partition_point(|other| other.start < at);
            // Each skip inside reads its own text, so together they read every token once.
            let end = skips.get(next).filter(|inner| inner.start == at).map(|inner| inner.end).or_else(|| {
                let test = parse_jsts_callee(code, at, &ends, holes, src, dialect, &mut js_cache)?;
                (!test.this && !test.calls.is_empty()).then_some(test.end)
            });
            if let Some(end) = end {
                shared.extend([code[at].line, code[end - 1].line]);
                at = end;
            } else {
                named.push(code[at]);
                at += 1;
            }
        }
        push_directive(out, &span, Header { text: &text, named: &named, shared }, src, label, snippet_from_tokens(&text, src), hit);
    }
}

const CATCH_SKIP: &str = "C++ Catch2 SKIP";
/// The macros of Catch2 that begin a test. A function of the project can be called `TEST_CASE_LOG`.
const CATCH_TESTS: [&str; 16] = [
    "TEST_CASE", "TEST_CASE_METHOD", "TEST_CASE_PERSISTENT_FIXTURE", "METHOD_AS_TEST_CASE", "SCENARIO", "SCENARIO_METHOD",
    "TEMPLATE_TEST_CASE", "TEMPLATE_TEST_CASE_SIG", "TEMPLATE_TEST_CASE_METHOD", "TEMPLATE_TEST_CASE_METHOD_SIG",
    "TEMPLATE_PRODUCT_TEST_CASE", "TEMPLATE_PRODUCT_TEST_CASE_SIG", "TEMPLATE_PRODUCT_TEST_CASE_METHOD",
    "TEMPLATE_PRODUCT_TEST_CASE_METHOD_SIG", "TEMPLATE_LIST_TEST_CASE", "TEMPLATE_LIST_TEST_CASE_METHOD",
];

/// Only next to a test of Catch2 is `SKIP` its macro. Elsewhere it can be any function of the product.
fn has_catch_test(code: &[Tok], src: &str, dialect: LangDialect) -> bool {
    code.windows(2).any(|pair| {
        let name = canon_ident(pair[0].raw(src), dialect);
        pair[0].kind == TokKind::Ident
            && pair[1].raw(src) == "("
            && CATCH_TESTS.contains(&name.as_ref())
    })
}

/// The macro stands for a whole statement. A declaration has a type in front of the name, and a method its object.
fn begins_statement(code: &[Tok], i: usize, src: &str) -> bool {
    i > 0 && matches!(code[i - 1].raw(src), "{" | "}" | ";" | ")" | "]" | ":" | "else" | "do")
}

pub(crate) fn scan_skips(raw_bytes: &[u8], dialect: LangDialect) -> Vec<DirectiveFact> {
    scan_dialect(raw_bytes, dialect, false).0
}

pub(crate) fn cfamily_active_signatures(raw_bytes: &[u8], dialect: LangDialect) -> Vec<String> {
    scan_dialect(raw_bytes, dialect, true).1
}

/// Open parentheses in front of an `XCTSkip` name and the closing ones behind it, kept from one
/// token of the run to the next, so that nested parentheses are read once.
#[derive(Default)]
struct ParenRun {
    name: usize,
    closes: usize,
}

fn match_swift_xctskip(
    code: &[Tok],
    i: usize,
    closes: &[usize],
    src: &str,
    dialect: LangDialect,
    run: &mut ParenRun,
) -> Option<(usize, usize)> {
    let n = code.len();
    let is_xct = |idx: usize| -> bool {
        code.get(idx).is_some_and(|t| {
            t.kind == TokKind::Ident
                && matches!(
                    canon_ident(t.raw(src), dialect).as_ref(),
                    "XCTSkip" | "XCTSkipIf" | "XCTSkipUnless"
                )
        })
    };
    let is_init = |idx: usize| -> bool {
        code.get(idx).is_some_and(|t| t.raw(src) == ".")
            && code.get(idx + 1).is_some_and(|t| {
                t.kind == TokKind::Ident && canon_ident(t.raw(src), dialect) == "init"
            })
    };
    let after_name = |idx: usize| if is_init(idx + 1) { idx + 3 } else { idx + 1 };
    let count = |from: usize, paren: &str| code[from..].iter().take_while(|t| t.raw(src) == paren).count();
    let mut call_pos = if code[i].raw(src) == "(" {
        if run.name <= i {
            let name = i + count(i, "(");
            let closes = if is_xct(name) { count(after_name(name), ")") } else { 0 };
            *run = ParenRun { name, closes };
        }
        let opens = run.name - i;
        if opens > run.closes {
            return None;
        }
        after_name(run.name) + opens
    } else if is_xct(i) {
        after_name(i)
    } else {
        return None;
    };
    if call_pos + 1 < n && is_init(call_pos) {
        call_pos += 2;
    }
    if call_pos < n && code[call_pos].raw(src) == "(" {
        Some((call_pos + 1, closes[call_pos]))
    } else {
        None
    }
}

fn scan_dialect(raw_bytes: &[u8], dialect: LangDialect, active_only: bool) -> (Vec<DirectiveFact>, Vec<String>) {
    let mut out = Vec::new();
    if dialect.is_shader() {
        if !active_only && BareCr::of(raw_bytes).is_in_text(true) {
            out.push(DirectiveFact {
                kind: "skip".to_string(),
                rule: "goodfence-bare-cr".to_string(),
                line: 1,
                end_line: 0,
                detail: "bare carriage return".to_string(),
            });
        }
        return (out, Vec::new());
    }

    let raw_str = String::from_utf8_lossy(raw_bytes).into_owned();
    if !active_only && has_bare_cr(raw_str.as_bytes()) {
        out.push(DirectiveFact {
            kind: "skip".to_string(),
            rule: "goodfence-bare-cr".to_string(),
            line: 1,
            end_line: 0,
            detail: "bare carriage return".to_string(),
        });
    }
    // A string over several lines names the same test with either line end.
    let raw_str = if raw_str.contains('\r') { raw_str.replace("\r\n", "\n") } else { raw_str };
    let pt = PaddedText::from_string(raw_str);
    let src = pt.as_str();
    let mut active = Vec::new();
    match dialect {
        LangDialect::Rust => {
            let code: Vec<Tok> = lex_rust(&pt).into_iter().filter(|t| t.kind != TokKind::Comment).collect();
            let quoted = matcher_tokens(&code, &delim_ends(&code, src), src);
            let targets = Targets::new(&code, &[], src, dialect);
            let mut covered = Vec::new();
            let mut i = 0;
            while i < code.len() {
                if code[i].raw(src) == "#" && !quoted[i] {
                    let inner_attr = i + 2 < code.len()
                        && code[i + 1].raw(src) == "!"
                        && code[i + 2].raw(src) == "[";
                    let br = if inner_attr {
                        i + 2
                    } else if i + 1 < code.len() && code[i + 1].raw(src) == "[" {
                        i + 1
                    } else {
                        i += 1;
                        continue;
                    };
                    let cb = match_delim(&code, br, src);
                    if let Some(args) = rust_attr_ignore_args(slice_safe(&code, br + 1, cb), src) {
                        let mode = if inner_attr { BindMode::EnclosingAttr } else { BindMode::NextDecl };
                        if active_only {
                            covered.push((i, mode));
                        } else {
                            let span = &code[i..=cb];
                            let exempt = has_reproducer_in_str_tokens(args, src);
                            push_skip(
                                &mut out,
                                span,
                                src,
                                "Rust #[ignore]",
                                snippet_from_tokens(span, src),
                                HitCtx { targets: &targets, start: i, mode, reproducer: true, exempt },
                            );
                        }
                    }
                    i = cb + 1;
                    continue;
                }
                i += 1;
            }
            if active_only {
                active = targets.active_signatures(&covered);
            }
        }
        LangDialect::JavaScript | LangDialect::Jsx | LangDialect::TypeScript | LangDialect::Tsx => {
            if !active_only && !js_skip_hint(src) {
                return (out, active);
            }
            let opts = LexOpts::for_dialect(dialect).unwrap();
            let (toks, holes) = lex_cfamily(&pt, &opts, true);
            let hole_keys = Rc::default();
            let code: Vec<Tok> = toks.into_iter().filter(|t| t.kind != TokKind::Comment).collect();
            if active_only {
                let mut covered = Vec::new();
                scan_jsts_skip_tokens(&code, &holes, src, dialect, &mut out, Some(&mut covered), &hole_keys);
                let targets = Targets::new(&code, &holes, src, dialect);
                active = targets.active_signatures(&covered);
            } else {
                scan_jsts_skip_tokens(&code, &holes, src, dialect, &mut out, None, &hole_keys);
                for h in &holes {
                    scan_jsts_skip_tokens(h, &holes, src, dialect, &mut out, None, &hole_keys);
                }
            }
        }
        LangDialect::CSharp => {
            if !active_only
                && !["Ignore", "Explicit", "Inconclusive", "Skip", "\\u", "\\U"]
                    .iter()
                    .any(|s| src.contains(s))
                && !src.contains(is_format)
            {
                return (out, active);
            }
            let opts = LexOpts::for_dialect(dialect).unwrap();
            let (toks, _) = lex_cfamily(&pt, &opts, false);
            let code: Vec<Tok> = toks
                .into_iter()
                .filter(|t| !matches!(t.kind, TokKind::Comment | TokKind::Preproc))
                .collect();
            let targets = Targets::new(&code, &[], src, dialect);
            let mut covered = Vec::new();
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
                        let has_args = arg_pos < attr.len() && attr[arg_pos].raw(src) == "(";
                        let arg_toks = if has_args {
                            let cp = match_delim(attr, arg_pos, src);
                            slice_safe(attr, arg_pos + 1, cp)
                        } else {
                            &[]
                        };
                        let is_skip = matches!(head, "Ignore" | "Explicit")
                            || (matches!(head, "Fact" | "SkippableFact" | "Theory" | "InlineData" | "MemberData" | "ClassData")
                                && cs_gives_skip(arg_toks, src));
                        if is_skip {
                            if active_only {
                                covered.push((i, BindMode::NextDecl));
                            } else {
                                let exempt = has_reproducer_in_str_tokens(arg_toks, src);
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
                                    HitCtx {
                                        targets: &targets,
                                        start: i,
                                        mode: BindMode::NextDecl,
                                        reproducer: true,
                                        exempt,
                                    },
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
                        if active_only {
                            covered.push((i, BindMode::Enclosing));
                        } else {
                            let exempt = has_reproducer_in_str_tokens(slice_safe(&code, j + 1, cp), src);
                            let span = &code[i..=cp];
                            push_skip(
                                &mut out,
                                span,
                                src,
                                "C# Assert.Ignore/Inconclusive",
                                snippet_from_tokens(span, src),
                                HitCtx {
                                    targets: &targets,
                                    start: i,
                                    mode: BindMode::Enclosing,
                                    reproducer: true,
                                    exempt,
                                },
                            );
                        }
                        i = cp + 1;
                        continue;
                    }
                }
                i += 1;
            }
            if active_only {
                active = targets.active_signatures(&covered);
            }
        }
        LangDialect::C | LangDialect::Cpp => {
            let opts = LexOpts::for_dialect(dialect).unwrap();
            let (toks, _) = lex_cfamily(&pt, &opts, false);
            let raw_code: Vec<Tok> = toks
                .into_iter()
                .filter(|t| !matches!(t.kind, TokKind::Comment | TokKind::Preproc))
                .collect();
            let code = join_cpp_splices(&raw_code, src);
            let ends = delim_ends(&code, src);
            let targets = Targets::new(&code, &[], src, dialect);
            let has_catch_test = LazyCell::new(|| has_catch_test(&code, src, dialect));
            let mut covered = Vec::new();
            let mut i = 0;
            while i < code.len() {
                if code[i].kind == TokKind::Ident
                    && let Some(label) = match canon_ident(code[i].raw(src), dialect).as_ref() {
                        "GTEST_SKIP" => Some("C/C++ DISABLED_ / GTEST_SKIP"),
                        "CATCH_SKIP" => Some(CATCH_SKIP),
                        "SKIP" if begins_statement(&code, i, src) && *has_catch_test => Some(CATCH_SKIP),
                        _ => None,
                    }
                    && i + 1 < code.len()
                    && code[i + 1].raw(src) == "("
                {
                    let cp = match_delim(&code, i + 1, src);
                    let mut end = cp + 1;
                    if end < code.len() && code[end].raw(src) == "<<" {
                        // Without its semicolon the statement ends before the next skip.
                        while end < code.len() && !matches!(code[end].raw(src), ";" | "}" | ")" | "]" | "GTEST_SKIP") {
                            if matches!(code[end].raw(src), "(" | "{" | "[") {
                                // A bracket that stays open would take the rest of the file for each skip.
                                let Ok(close) = usize::try_from(ends[end]) else { break };
                                end = close;
                            }
                            end += 1;
                        }
                        if end < code.len() && code[end].raw(src) == ";" {
                            end += 1;
                        }
                    }
                    if active_only {
                        covered.push((i, BindMode::Enclosing));
                    } else {
                        let span = &code[i..end];
                        let exempt = has_reproducer_in_str_tokens(span, src);
                        push_skip(
                            &mut out,
                            span,
                            src,
                            label,
                            snippet_from_tokens(span, src),
                            HitCtx {
                                targets: &targets,
                                start: i,
                                mode: BindMode::Enclosing,
                                reproducer: true,
                                exempt,
                            },
                        );
                    }
                    i = cp + 1;
                    continue;
                }
                if code[i].kind == TokKind::Ident
                    && matches!(
                        canon_ident(code[i].raw(src), dialect).as_ref(),
                        "TEST" | "TEST_F" | "TEST_P" | "TYPED_TEST" | "TYPED_TEST_P"
                    )
                    && i + 1 < code.len()
                    && code[i + 1].raw(src) == "("
                {
                    let cp = match_delim(&code, i + 1, src);
                    let parts = split_top_level_commas(slice_safe(&code, i + 2, cp), src);
                    let has_dis = parts.iter().take(2).any(|p| {
                        !p.is_empty()
                            && p[0].kind == TokKind::Ident
                            && canon_ident(p[0].raw(src), dialect).starts_with("DISABLED_")
                    });
                    if has_dis {
                        if active_only {
                            covered.push((i, BindMode::Enclosing));
                        } else {
                            let span = &code[i..=cp];
                            push_skip(
                                &mut out,
                                span,
                                src,
                                "C/C++ DISABLED_ / GTEST_SKIP",
                                snippet_from_tokens(span, src),
                                HitCtx {
                                    targets: &targets,
                                    start: i,
                                    mode: BindMode::Enclosing,
                                    reproducer: false,
                                    exempt: false,
                                },
                            );
                        }
                    }
                    i = cp + 1;
                    continue;
                }
                i += 1;
            }
            if active_only {
                active = targets.active_signatures(&covered);
            }
        }
        LangDialect::Swift | LangDialect::Kotlin => {
            let is_swift = dialect == LangDialect::Swift;
            let opts = LexOpts::for_dialect(dialect).unwrap();
            let (toks, _) = lex_cfamily(&pt, &opts, false);
            let code: Vec<Tok> = toks.into_iter().filter(|t| t.kind != TokKind::Comment).collect();
            let targets = Targets::new(&code, &[], src, dialect);
            // Partner of each bracket, the last token without one, as `match_delim` answers.
            let last = code.len().saturating_sub(1);
            let closes: Vec<usize> = delim_ends(&code, src).into_iter().map(|e| usize::try_from(e).unwrap_or(last)).collect();
            let mut covered = Vec::new();
            let mut run = ParenRun::default();
            let mut i = 0;
            while i < code.len() {
                if code[i].raw(src) == "@" {
                    let mut pos = i + 1;
                    if !is_swift
                        && pos + 1 < code.len()
                        && code[pos].kind == TokKind::Ident
                        && code[pos + 1].raw(src) == ":"
                    {
                        pos += 2;
                    }
                    if !is_swift && pos < code.len() && code[pos].raw(src) == "[" {
                        let cb = closes[pos];
                        let mut k = pos + 1;
                        while k < cb {
                            if code[k].kind != TokKind::Ident {
                                k = if matches!(code[k].raw(src), "(" | "[" | "{") {
                                    closes[k].min(cb) + 1
                                } else {
                                    k + 1
                                };
                                continue;
                            }
                            let (chain, j) = read_dotted_ident(&code, k, src);
                            let head = canon_ident(chain.last().copied().unwrap_or(""), dialect);
                            let (item_end, args) = if j < cb && code[j].raw(src) == "(" {
                                let cp = closes[j].min(cb);
                                (cp, slice_safe(&code, j + 1, cp))
                            } else {
                                (j - 1, &[][..])
                            };
                            if matches!(head.as_ref(), "Ignore" | "Disabled") {
                                if active_only {
                                    covered.push((i, BindMode::NextDecl));
                                } else {
                                    let exempt = has_reproducer_in_str_tokens(args, src);
                                    let mut span = Vec::with_capacity(item_end - k + 4);
                                    span.push(code[i]);
                                    span.push(code[pos]);
                                    span.extend_from_slice(&code[k..=item_end]);
                                    span.push(code[cb]);
                                    push_skip(
                                        &mut out,
                                        &span,
                                        src,
                                        "Swift/Kotlin test skip",
                                        snippet_from_tokens(&span, src),
                                        HitCtx {
                                            targets: &targets,
                                            start: i,
                                            mode: BindMode::NextDecl,
                                            reproducer: true,
                                            exempt,
                                        },
                                    );
                                }
                            }
                            k = item_end + 1;
                        }
                        i = cb + 1;
                        continue;
                    }
                    if pos < code.len() && code[pos].kind == TokKind::Ident {
                        let (chain, j) = read_dotted_ident(&code, pos, src);
                        let head = canon_ident(chain.last().copied().unwrap_or(""), dialect);
                        if matches!(head.as_ref(), "Ignore" | "Disabled") {
                            let (end_idx, args) = if j < code.len() && code[j].raw(src) == "(" {
                                let cp = closes[j];
                                (cp, slice_safe(&code, j + 1, cp))
                            } else {
                                (j - 1, &[][..])
                            };
                            if active_only {
                                covered.push((i, BindMode::NextDecl));
                            } else {
                                let exempt = has_reproducer_in_str_tokens(args, src);
                                let span = &code[i..=end_idx];
                                push_skip(
                                    &mut out,
                                    span,
                                    src,
                                    "Swift/Kotlin test skip",
                                    snippet_from_tokens(span, src),
                                    HitCtx {
                                        targets: &targets,
                                        start: i,
                                        mode: BindMode::NextDecl,
                                        reproducer: true,
                                        exempt,
                                    },
                                );
                            }
                            i = end_idx + 1;
                            continue;
                        }
                        if is_swift
                            && matches!(head.as_ref(), "Test" | "Suite")
                            && j < code.len()
                            && code[j].raw(src) == "("
                        {
                            let cp = closes[j];
                            let args = slice_safe(&code, j + 1, cp);
                            let traits = swift_traits_off(args, src);
                            if !traits.is_empty() {
                                if active_only {
                                    covered.push((i, BindMode::NextDecl));
                                } else {
                                    let exempt = traits.iter().all(|k| {
                                        args.get(k + 2).is_some_and(|open| open.raw(src) == "(")
                                            && has_reproducer_in_str_tokens(slice_safe(args, k + 3, match_delim(args, k + 2, src)), src)
                                    });
                                    let span = &code[i..=cp];
                                    push_skip(
                                        &mut out,
                                        span,
                                        src,
                                        "Swift @Test(.disabled)",
                                        snippet_from_tokens(span, src),
                                        HitCtx {
                                            targets: &targets,
                                            start: i,
                                            mode: BindMode::NextDecl,
                                            reproducer: true,
                                            exempt,
                                        },
                                    );
                                }
                            }
                            i = cp + 1;
                            continue;
                        }
                    }
                }
                if is_swift
                    && let Some((arg_lo, cp)) = match_swift_xctskip(&code, i, &closes, src, dialect, &mut run)
                {
                    if active_only {
                        covered.push((i, BindMode::Enclosing));
                    } else {
                        let exempt = has_reproducer_in_str_tokens(slice_safe(&code, arg_lo, cp), src);
                        let span = &code[i..=cp];
                        push_skip(
                            &mut out,
                            span,
                            src,
                            "Swift/Kotlin test skip",
                            snippet_from_tokens(span, src),
                            HitCtx {
                                targets: &targets,
                                start: i,
                                mode: BindMode::Enclosing,
                                reproducer: true,
                                exempt,
                            },
                        );
                    }
                    i = cp + 1;
                    continue;
                }
                i += 1;
            }
            if active_only {
                active = targets.active_signatures(&covered);
            }
        }
        LangDialect::Python2 | LangDialect::Wgsl | LangDialect::Hlsl | LangDialect::Gdshader => {}
    }
    (out, active)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_skip_inside_another_is_told_by_its_own_text_alone() {
        let texts = |src: &str| -> Vec<String> {
            let skips = scan_skips(src.as_bytes(), LangDialect::TypeScript);
            // The identity stands in front of the text.
            skips.iter().map(|skip| format!("{} {}", skip.end_line, skip.detail.rsplit('\0').next().unwrap_or(""))).collect()
        };
        let label = "JS/TS test.skip/.only/xit\t";
        // What stands behind the inner call still belongs to the outer one.
        assert_eq!(
            texts("it.skip('a', () => it.skip('b', () =>\n it.skip('c', f), 1), 2)\n"),
            [format!("2 {label}it . skip ( 'a' , ( ) => , 2 )"), format!("2 {label}it . skip ( 'b' , ( ) => , 1 )"), format!("2 {label}it . skip ( 'c' , f )")]
        );
        assert_eq!(
            texts("it.skip('a', () => { it.skip('b', f) }, 2)\n"),
            [format!("1 {label}it . skip ( 'a' , ( ) => {{"), format!("1 {label}it . skip ( 'b' , f )")]
        );
    }

    #[test]
    fn a_reproducer_counts_as_an_argument_of_its_own() {
        let skips = |src: &str| skips_added(src, LangDialect::TypeScript);
        let explained = "it.skip('a', f, 'reproducer: x')\n";
        assert_eq!(skips(explained), 0);
        // It is still told of, because not every reader lets a reason count.
        assert_eq!(scan_skips(explained.as_bytes(), LangDialect::TypeScript).len(), 1);
        assert_eq!(skips("it.skip('a', g(h, 'reproducer: x'), f)\n"), 1);
        assert_eq!(skips("it.skip('a', 1 + 'reproducer: x', f)\n"), 1);
        assert_eq!(skips("it.skip('a', 'reproducer: x' + 1, f)\n"), 1);
    }

    fn skips_added(src: &str, dialect: LangDialect) -> usize {
        scan_skips(src.as_bytes(), dialect).iter().filter(|skip| skip.rule == "goodfence-test-skip-added").count()
    }

    #[test]
    fn a_csharp_skip_counts_in_each_spelling_that_the_compiler_reads_the_same() {
        for (attribute, count) in [
            ("Ignore", 1), ("Ig\u{200c}nore", 1), ("Ignore\u{2060}", 1), ("Ig\\u200Cnore", 1), ("Fact(Sk\u{200d}ip = \"x\")", 1),
            ("Fact", 0), ("Fact(DisplayName = \"Ig\u{200c}nore\")", 0), ("Ig\u{200c}nored", 0),
        ] {
            assert_eq!(skips_added(&format!("\u{feff}class T {{ [{attribute}] void A() {{ }} }}"), LangDialect::CSharp), count, "{attribute}");
        }
    }

    #[test]
    fn a_swift_trait_that_is_constant_skips_a_test_or_a_suite() {
        for (traits, count) in [
            (".disabled()", 1), (".enabled(if: false)", 1), (".tags(.slow), .enabled(if: false, \"later\")", 1),
            (".enabled(if: false, \"reproducer: a.swift\")", 0), (".enabled(if: isFast)", 0), (".enabled(if: true)", 0), (".enabled(if: false || isFast)", 0),
            (".enabled(if: (false))", 1), ("Trait.enabled(if: false)", 1), ("arguments: [C.enabled(if: false)]", 0), ("arguments: C.enabled(if: false)", 0),
            // Each trait needs its own reason.
            (".enabled(if: false, \"reproducer: x\"), .disabled(\"later\")", 1), (".disabled(\"later\"), .enabled(if: false, \"reproducer: x\")", 1),
            (".disabled(\"reproducer: x\"), .enabled(if: false)", 1), (".disabled(\"reproducer: x\"), .bug(\"a\"), Trait.disabled()", 1),
            (".enabled(if: false, \"reproducer: x\"), .disabled(\"reproducer: y\")", 0), (".disabled(\"reproducer: x\"), .disabled(if: false)", 0),
            (".disabled(\"reproducer: x\"), ((.disabled(\"later\")))", 1), ("(.enabled(if: false))", 1),
            // A condition can stand behind the trait.
            (".disabled() { false }", 0), (".disabled(\"later\") { false }", 0), (".disabled { false }", 0), (".disabled() { true }", 1),
            (".disabled() { isSlow() }", 1), (".disabled() { false || isSlow }", 1), (".disabled(\"reproducer: x\"), .disabled() { false }", 0),
            (".disabled() { false }, .disabled()", 1),
            // A value that a trait or the test gets is no trait.
            (".disabled(if: Item.disabled, \"reproducer: x\")", 0), (".disabled(\"reproducer: x\"), arguments: [Item.disabled]", 0),
            (".disabled(\"reproducer: x\"), arguments: (Item.disabled)", 0),
        ] {
            for (head, tail) in [("@Test(", ") func a() { }"), ("@Suite(", ") struct S { @Test func a() { } }")] {
                assert_eq!(skips_added(&format!("{head}{traits}{tail}"), LangDialect::Swift), count, "{head}{traits}");
            }
        }
    }
}
