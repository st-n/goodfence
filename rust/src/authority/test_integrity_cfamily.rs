#![forbid(unsafe_code)]
//! C#, C/C++, Kotlin, and Swift test-integrity analyzers (parity with `langs/{csharp,cpp,mobile}.py`).

use crate::borders::PyText;
use super::test_integrity_expr::{
    Acc, AssertSpec, BodyInput, HitSink, Skip, TView, close_of, filter_cfamily_code, is_falsy_const,
    is_tautology_cond, make_hit, prepare_body, safe_slice, same_pure, split_commas_views, to_views,
};
use crate::{
    cfamily::{
        branches::live_tokens,
        lang_rules::LexOpts,
        lex::{PaddedText, Tok, TokKind, lex_cfamily},
        statements::{canon_ident, cs_gives_skip},
        tokens::{Step, Walks, is_reproducer, match_delim, py_is_alnum, split_top_level_commas, swift_traits_off},
    },
    facts_types::{GuttedHit, LangDialect, TestIntegrityFacts},
};
use std::collections::BTreeSet;

const CS_TEST_ATTRS: &[&str] = &[
    "Fact", "Theory", "Test", "TestCase", "TestCaseSource", "TestMethod", "DataTestMethod", "SkippableFact",
];
const CS_SKIP_ATTRS: &[&str] = &["Ignore", "Explicit"];
const CS_DATA_ATTRS: &[&str] = &["InlineData", "MemberData", "ClassData"];
const CS_METHOD_SKIP_PARAM_ATTRS: &[&str] = &[
    "Fact", "Theory", "Test", "TestMethod", "DataTestMethod", "SkippableFact",
];
const CPP_TEST_MACROS: &[&str] = &[
    "TEST", "TEST_F", "TEST_P", "TYPED_TEST", "TYPED_TEST_P", "TEST_CASE", "SCENARIO", "TEMPLATE_TEST_CASE",
];
const KT_TEST_ATTRS: &[&str] = &["Test", "ParameterizedTest", "RepeatedTest"];
const KT_MEMBER_STARTS: &[&str] = &[
    "@", "fun", "val", "var", "class", "object", "interface", "override", "private", "public",
    "internal", "protected", "suspend", "inline", "companion", "init", "constructor", "open",
    "abstract", "final", "sealed", "data", "enum", "annotation",
];

pub(super) fn is_test_swift(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').collect();
    if parts[..parts.len().saturating_sub(1)].iter().any(|p| {
        matches!(p.to_ascii_lowercase().as_str(), "tests" | "test" | "spec" | "specs")
            || p.ends_with("Tests")
            || p.ends_with("Test")
    }) {
        return true;
    }
    let file_name = parts.last().copied().unwrap_or("");
    let stem = file_name.rsplit_once('.').map_or(file_name, |(s, _)| s);
    stem.ends_with("Tests")
        || stem.ends_with("Test")
        || stem.ends_with("Spec")
        || stem.ends_with("Specs")
        || stem.starts_with("Test")
        || stem.starts_with("test_")
}

fn cs_qualified_name(toks: &[Tok], mut i: usize, src: &str) -> (String, usize) {
    if i + 1 < toks.len() && canon_ident(toks[i].raw(src), LangDialect::CSharp) == "global" && toks[i + 1].raw(src) == "::" {
        i += 2;
    }
    if i >= toks.len() || toks[i].kind != TokKind::Ident { return (String::new(), i); }
    let mut name = canon_ident(toks[i].raw(src), LangDialect::CSharp).into_owned();
    i += 1;
    while i + 1 < toks.len() && toks[i].raw(src) == "." && toks[i + 1].kind == TokKind::Ident {
        name.push('.');
        name.push_str(&canon_ident(toks[i + 1].raw(src), LangDialect::CSharp));
        i += 2;
    }
    (name, i)
}

pub(super) fn analyze_csharp(raw: &[u8], undefined: &BTreeSet<String>) -> TestIntegrityFacts {
    let pt = PaddedText::from_string(String::from_utf8_lossy(raw).into_owned());
    let src = pt.as_str();
    let opts = LexOpts { csharp_strings: true, preproc_lines: true, ..LexOpts::default_opts() };
    let (code, ends) = filter_cfamily_code(&pt, &opts, true, false, undefined);
    let views = to_views(&code, src);
    let n = code.len();
    let mut acc = Acc::default();
    let (mut pending_test, mut pending_skip, mut data_total, mut data_skipped, mut i) =
        (false, Skip::No, 0usize, 0usize, 0usize);
    let (mut type_heads, mut method_heads) = (Walks::default(), Walks::default());
    let mut skipped_scopes: Vec<(usize, Skip)> = Vec::new();
    while i < n {
        while skipped_scopes.last().is_some_and(|&(end, _)| i > end) {
            skipped_scopes.pop();
        }
        if code[i].raw(src) == "[" {
            let cb = close_of(&ends, i);
            let mut lo = i + 1;
            if cb > i && lo + 1 < cb && code[lo].kind == TokKind::Ident && code[lo + 1].raw(src) == ":" {
                lo += 2;
            }
            for attr in split_top_level_commas(safe_slice(&code, lo, cb), src) {
                let (name, pos) = cs_qualified_name(attr, 0, src);
                let head = name.rsplit('.').next().unwrap_or("").trim_end_matches("Attribute");
                pending_test |= CS_TEST_ATTRS.contains(&head);
                let given = if pos < attr.len() && attr[pos].raw(src) == "(" { safe_slice(attr, pos + 1, match_delim(attr, pos, src)) } else { &[] };
                let has_skip = cs_gives_skip(given, src);
                let args = split_top_level_commas(given, src);
                let is_own = CS_SKIP_ATTRS.contains(&head);
                let is_reason = |arg: &&[Tok]| {
                    matches!(arg, [name, is, text @ ..] if is.raw(src) == "=" && canon_ident(name.raw(src), LangDialect::CSharp) == if is_own { "Reason" } else { "Skip" } && is_reproducer(text, src))
                };
                // Of the others `directives` knows no skip, so nothing would tell this one from another on its line.
                let is_explained = (is_own || matches!(head, "Fact" | "Theory" | "SkippableFact")) && args.iter().any(is_reason) || is_own && args.first().is_some_and(|arg| is_reproducer(arg, src));
                if is_own || (CS_METHOD_SKIP_PARAM_ATTRS.contains(&head) && has_skip) {
                    pending_skip = acc.mark(pending_skip, Skip::with_reason(is_explained), code[i].line);
                } else if CS_DATA_ATTRS.contains(&head) {
                    data_total += 1;
                    data_skipped += usize::from(has_skip);
                }
            }
            i = cb + 1;
            continue;
        }
        if code[i].kind == TokKind::Ident && matches!(code[i].raw(src), "class" | "struct" | "record") {
            if pending_skip != Skip::No {
                let (j, _) = type_heads.end(i + 1, n, |j| match code[j].raw(src) {
                    "{" | ";" => Step::Stop,
                    _ => Step::Next(close_of(&ends, j) + 1),
                });
                if j < n && code[j].raw(src) == "{" {
                    let cb = close_of(&ends, j);
                    if cb > j { skipped_scopes.push((cb, pending_skip.inside())); }
                }
            }
            (pending_test, pending_skip, data_total, data_skipped) = (false, Skip::No, 0, 0);
            i += 1;
            continue;
        }
        if pending_test && code[i].kind == TokKind::Ident {
            let (j, params) = method_heads.end(i, n, |j| match code[j].raw(src) {
                "{" | "=>" | ";" | "}" => Step::Stop,
                "(" if j > 0 && code[j - 1].kind == TokKind::Ident => Step::Mark(close_of(&ends, j) + 1),
                _ => Step::Next(j + 1),
            });
            let (fn_name, fn_line) = params.map_or((String::new(), code[i].line), |open| {
                let name = &code[open - 1];
                (canon_ident(name.raw(src), LangDialect::CSharp).into_owned(), name.line)
            });
            if !fn_name.is_empty() && j < n && matches!(code[j].raw(src), "{" | "=>") {
                let is_expr = code[j].raw(src) == "=>";
                let (blo, bhi, nxt) = if !is_expr {
                    let cb = close_of(&ends, j);
                    (j + 1, cb, cb + 1)
                } else {
                    let mut end = j + 1;
                    while end < n && !matches!(code[end].raw(src), ";" | "}") {
                        end = close_of(&ends, end) + 1;
                    }
                    (j + 1, end, end + 1)
                };
                let of_rows = if data_total > 0 && data_skipped == data_total { Skip::Mute } else { Skip::No };
                let skip = skipped_scopes.iter().map(|scope| scope.1).fold(pending_skip.max(of_rows), Skip::max);
                let body = safe_slice(&views, blo, bhi);
                let inspected = inspect_csharp_body(
                    &fn_name,
                    fn_line,
                    safe_slice(&code, blo, bhi),
                    body,
                    src,
                    is_expr,
                );
                acc.record(fn_name, fn_line, body, inspected, skip);
                (pending_test, pending_skip, data_total, data_skipped) = (false, Skip::No, 0, 0);
                i = nxt;
                continue;
            }
            (pending_test, pending_skip, data_total, data_skipped) = (false, Skip::No, 0, 0);
        }
        i += 1;
    }
    acc.name_helpers(&code, &ends, src, |body| inspect_csharp_body("", 0, body, &to_views(body, src), src, true).0);
    acc.finish()
}

fn check_cs_assert_that(sink: &mut HitSink<'_>, line: u32, args: &[&[TView<'_>]]) {
    if args.len() < 2 {
        return;
    }
    let (a0, a1) = (args[0], args[1]);
    if a1.len() >= 3 && a1[0].is_ident && canon_ident(a1[0].raw, LangDialect::CSharp) == "Is" && a1[1].raw == "." {
        let prop = canon_ident(a1[2].raw, LangDialect::CSharp);
        if prop == "True" && is_tautology_cond(a0, LangDialect::CSharp) {
            sink.hits.push(make_hit(sink.fn_name, "tautology", line, "Assert.That(..., Is.True)"));
        } else if prop == "False" && is_falsy_const(a0, LangDialect::CSharp) {
            sink.hits.push(make_hit(sink.fn_name, "tautology", line, "Assert.That(..., Is.False)"));
        } else if matches!(prop.as_ref(), "EqualTo" | "SameAs") && a1.len() >= 5 && a1[3].raw == "(" {
            let mut depth = 0usize;
            let mut cp = a1.len();
            for (idx, t) in a1.iter().enumerate().skip(3) {
                match t.raw {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 { cp = idx; break; }
                    }
                    _ => {}
                }
            }
            let rhs = safe_slice(a1, 4, cp);
            if !rhs.is_empty() && same_pure(a0, rhs, LangDialect::CSharp) {
                sink.hits.push(make_hit(sink.fn_name, "tautology", line, format!("Assert.That(x, Is.{prop}(x))")));
            }
        }
    }
}

fn inspect_csharp_body(
    fn_name: &str,
    fn_line: u32,
    full_body: &[Tok],
    full_bviews: &[TView<'_>],
    src: &str,
    is_expr: bool,
) -> (usize, Vec<GuttedHit>) {
    let expr_empty = full_body.is_empty().then_some("{}");
    let input = BodyInput { fn_name, fn_line, toks: full_body, views: full_bviews, src, dialect: LangDialect::CSharp };
    let ctx = match prepare_body(input, is_expr, expr_empty) {
        Ok(ctx) => ctx,
        Err(res) => return res,
    };
    let cs_spec = AssertSpec {
        truthy: &["True", "IsTrue", "Assert"],
        falsy: &["False", "IsFalse"],
        eq: &["Equal", "AreEqual", "Same", "AreSame"],
    };
    let (body, bviews, m) = (ctx.body, ctx.bviews, ctx.body.len());
    ctx.walk_mode(is_expr, |k, sink, asserts| {
        let r = body[k].raw(src);
        if body[k].kind == TokKind::Ident && k + 3 < m && body[k + 1].raw(src) == "."
            && body[k + 2].kind == TokKind::Ident && body[k + 3].raw(src) == "("
        {
            let obj = canon_ident(r, LangDialect::CSharp);
            let mem = canon_ident(body[k + 2].raw(src), LangDialect::CSharp);
            if matches!(obj.as_ref(), "Assert" | "CollectionAssert" | "StringAssert") || (obj == "Debug" && mem == "Assert") {
                *asserts += 1;
                if obj == "Assert" && mem == "That" {
                    let cp = close_of(&ctx.ends, k + 3);
                    if cp > k + 3 {
                        let args = split_commas_views(safe_slice(bviews, k + 4, cp));
                        check_cs_assert_that(sink, body[k].line, &args);
                    }
                } else {
                    ctx.check_call(sink, k + 3, body[k].line, &format!("{obj}.{mem}"), &mem, &cs_spec);
                }
            }
        } else if body[k].kind == TokKind::Ident && canon_ident(r, LangDialect::CSharp) == "Should"
            && k > 0 && body[k - 1].raw(src) == "." && k + 1 < m && body[k + 1].raw(src) == "("
        {
            *asserts += 1;
        }
        None
    })
}

fn cpp_preproc_kind(raw: &str) -> (&str, &str) {
    let s = raw.py_trim_start();
    let Some(s) = s.strip_prefix('#') else { return ("", ""); };
    let s = s.py_trim_start();
    for kw in ["ifdef", "ifndef", "endif", "elif", "else", "if"] {
        if let Some(rest) = s.strip_prefix(kw)
            && rest.chars().next().is_none_or(|c| !(py_is_alnum(c) || c == '_'))
        {
            return (kw, rest.py_trim());
        }
    }
    ("", "")
}

fn cpp_preproc_is_false(cond_text: &str) -> bool {
    if cond_text.is_empty() {
        return false;
    }
    let pt = PaddedText::from_string(cond_text.to_string());
    let opts = LexOpts { cpp_raw_strings: true, ..LexOpts::default_opts() };
    let (toks, _) = lex_cfamily(&pt, &opts, false);
    let code: Vec<Tok> = toks
        .into_iter()
        .filter(|t| t.kind != TokKind::Comment && t.kind != TokKind::Eof)
        .collect();
    let views = to_views(&code, pt.as_str());
    is_falsy_const(&views, LangDialect::Cpp)
}

pub(super) fn analyze_cpp(raw: &[u8], dialect: LangDialect, undefined: &BTreeSet<String>) -> TestIntegrityFacts {
    let pt = PaddedText::from_string(String::from_utf8_lossy(raw).into_owned());
    let src = pt.as_str();
    let opts = LexOpts { cpp_raw_strings: dialect != LangDialect::C, preproc_lines: true, ..LexOpts::default_opts() };
    let (code, ends) = filter_cfamily_code(&pt, &opts, false, true, undefined);
    let live = live_tokens(&code, src, false, undefined);
    let views = to_views(&code, src);
    let n = code.len();
    let mut acc = Acc::default();
    let mut i = 0usize;
    while i < n {
        if live[i] && code[i].kind == TokKind::Ident && i + 1 < n && code[i + 1].raw(src) == "(" {
            let mname = canon_ident(code[i].raw(src), LangDialect::Cpp);
            if CPP_TEST_MACROS.contains(&mname.as_ref()) {
                let cp = close_of(&ends, i + 1);
                if cp > i + 1 && cp + 1 < n && code[cp + 1].raw(src) == "{" {
                    let cb = close_of(&ends, cp + 1);
                    let args = split_top_level_commas(safe_slice(&code, i + 2, cp), src);
                    let disabled = args.iter().take(2).any(|p| {
                        p.first().is_some_and(|t| t.kind == TokKind::Ident && canon_ident(t.raw(src), LangDialect::Cpp).starts_with("DISABLED_"))
                    });
                    let fn_name = if mname.starts_with("TEST_CASE") || mname.starts_with("SCENARIO") || mname.starts_with("TEMPLATE_TEST_CASE") {
                        args.first().and_then(|a| a.first()).map(|t| t.raw(src).trim_matches('"').to_string())
                            .unwrap_or_else(|| format!("{mname}@L{}", code[i].line))
                    } else {
                        // A disabled test keeps the name that it has when it runs.
                        let parts: Vec<String> = args.iter().take(2)
                            .filter_map(|p| p.first().filter(|t| t.kind == TokKind::Ident).map(|t| canon_ident(t.raw(src), LangDialect::Cpp)))
                            .map(|part| part.strip_prefix("DISABLED_").unwrap_or(&part).to_string())
                            .collect();
                        if parts.is_empty() { format!("{mname}@L{}", code[i].line) } else { parts.join(".") }
                    };
                    let body = safe_slice(&views, cp + 2, cb);
                    let inspected = inspect_cpp_body(&fn_name, code[i].line, safe_slice(&code, cp + 2, cb), body, src, dialect);
                    if disabled {
                        acc.list(&fn_name, code[i].line, body, &inspected, Skip::Mute);
                    } else {
                        acc.record(fn_name, code[i].line, body, inspected, Skip::No);
                    }
                    i = cb + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    acc.name_helpers(&code, &ends, src, |body| inspect_cpp_body("", 0, body, &to_views(body, src), src, dialect).0);
    acc.finish()
}

fn inspect_cpp_body(
    fn_name: &str,
    fn_line: u32,
    full_body: &[Tok],
    full_bviews: &[TView<'_>],
    src: &str,
    dialect: LangDialect,
) -> (usize, Vec<GuttedHit>) {
    let input = BodyInput { fn_name, fn_line, toks: full_body, views: full_bviews, src, dialect };
    let ctx = match prepare_body(input, false, None) {
        Ok(ctx) => ctx,
        Err(res) => return res,
    };
    let cpp_spec = AssertSpec {
        truthy: &["EXPECT_TRUE", "ASSERT_TRUE", "REQUIRE", "CHECK", "assert"],
        falsy: &["EXPECT_FALSE", "ASSERT_FALSE", "REQUIRE_FALSE", "CHECK_FALSE"],
        eq: &["EXPECT_EQ", "ASSERT_EQ", "EXPECT_STREQ", "ASSERT_STREQ", "REQUIRE_EQ", "CHECK_EQ"],
    };
    let (body, m) = (ctx.body, ctx.body.len());
    ctx.walk(|k, sink, asserts| {
        if body[k].kind == TokKind::Preproc {
            let (kw, rest) = cpp_preproc_kind(body[k].raw(src));
            if kw == "if" && cpp_preproc_is_false(rest) {
                sink.hits.push(make_hit(fn_name, "dead-guard", body[k].line, "#if 0"));
                let mut depth = 1usize;
                let mut j = k + 1;
                while j < m && depth > 0 {
                    if body[j].kind == TokKind::Preproc {
                        let (pkw, _) = cpp_preproc_kind(body[j].raw(src));
                        if matches!(pkw, "if" | "ifdef" | "ifndef") {
                            depth += 1;
                        } else if pkw == "endif" {
                            depth -= 1;
                        } else if depth == 1 && matches!(pkw, "else" | "elif") {
                            return Some(j);
                        }
                    }
                    j += 1;
                }
                return Some(j);
            }
            return None;
        }
        if body[k].kind == TokKind::Ident && k + 1 < m && body[k + 1].raw(src) == "(" {
            let name = canon_ident(body[k].raw(src), dialect);
            if name.starts_with("EXPECT_") || name.starts_with("ASSERT_") || name.starts_with("REQUIRE")
                || name.starts_with("CHECK") || matches!(name.as_ref(), "assert" | "FAIL" | "ADD_FAILURE")
            {
                *asserts += 1;
                ctx.check_call(sink, k + 1, body[k].line, &name, &name, &cpp_spec);
            }
        }
        None
    })
}

fn kotlin_expr_body_end(code: &[Tok], start: usize, ends: &[isize], src: &str) -> usize {
    let n = code.len();
    let mut end = start;
    while end < n {
        let r = code[end].raw(src);
        if matches!(r, ";" | "}") {
            break;
        }
        if end > start && code[end].line > code[end - 1].line {
            let pr = code[end - 1].raw(src);
            if KT_MEMBER_STARTS.contains(&r)
                || (pr == "}" && !matches!(r, "." | "?." | "?:" | ")" | "else" | "catch" | "finally"))
                || (pr == ")" && !matches!(r, "{" | "." | "?." | "?:" | "+" | "-" | "*" | "/" | "&&" | "||" | "==" | "!=" | "<" | ">" | "<=" | ">="))
            {
                break;
            }
        }
        if matches!(r, "(" | "[" | "{") {
            end = close_of(ends, end) + 1;
        } else {
            end += 1;
        }
    }
    end
}

pub(super) fn analyze_mobile(path: &str, raw: &[u8], dialect: LangDialect) -> TestIntegrityFacts {
    let pt = PaddedText::from_string(String::from_utf8_lossy(raw).into_owned());
    let src = pt.as_str();
    let is_swift = dialect == LangDialect::Swift;
    let swift_test_file = is_swift && is_test_swift(path);
    let opts = LexOpts { nested_block_comments: true, swift_strings: is_swift, kotlin_strings: !is_swift, ..LexOpts::default_opts() };
    let (code, ends) = filter_cfamily_code(&pt, &opts, false, false, &BTreeSet::new());
    let views = to_views(&code, src);
    let (n, kw) = (code.len(), if is_swift { "func" } else { "fun" });
    let mut acc = Acc::default();
    let (mut pending_test, mut pending_skip, mut i) = (false, Skip::No, 0usize);
    let mut skipped_scopes: Vec<(usize, Skip)> = Vec::new();
    let mut xctest_scopes: Vec<usize> = Vec::new();
    let (mut type_heads, mut function_heads) = (Walks::default(), Walks::default());
    while i < n {
        while skipped_scopes.last().is_some_and(|&(end, _)| i > end) {
            skipped_scopes.pop();
        }
        while xctest_scopes.last().is_some_and(|&end| i > end) {
            xctest_scopes.pop();
        }
        if code[i].raw(src) == "@" {
            let mut j = i + 1;
            while j < n && code[j].kind == TokKind::Ident {
                let head = canon_ident(code[j].raw(src), dialect);
                if j + 1 < n && code[j + 1].raw(src) == "." {
                    j += 2;
                    continue;
                }
                pending_test |= (is_swift && head == "Test") || (!is_swift && KT_TEST_ATTRS.contains(&head.as_ref()));
                j += 1;
                let close = if j < n && code[j].raw(src) == "(" { close_of(&ends, j) } else { j };
                let given = safe_slice(&code, j + 1, close);
                let is_reason = |arg: &&[Tok]| is_reproducer(arg, src);
                if matches!(head.as_ref(), "Ignore" | "Disabled") {
                    let text = match given {
                        [name, is, text @ ..] if (name.raw(src), is.raw(src)) == ("value", "=") => text,
                        _ => given,
                    };
                    pending_skip = acc.mark(pending_skip, Skip::with_reason(is_reproducer(text, src)), code[i].line);
                } else if is_swift && matches!(head.as_ref(), "Test" | "Suite") {
                    // `.disabled(if: x, "why", sourceLocation: y)`. Only the reason has no name in front.
                    let skip = |at: usize| {
                        let of_trait = safe_slice(given, at + 3, match_delim(given, at + 2, src));
                        Skip::with_reason(split_top_level_commas(of_trait, src).iter().any(is_reason))
                    };
                    if let Some(strictest) = swift_traits_off(given, src).into_iter().map(skip).max() {
                        pending_skip = acc.mark(pending_skip, strictest, code[i].line);
                    }
                }
                j = if close > j { close + 1 } else { j };
                break;
            }
            i = j;
            continue;
        }
        if code[i].kind == TokKind::Ident && matches!(code[i].raw(src), "class" | "struct" | "enum" | "object" | "interface" | "actor") {
            let (j, test_case) = type_heads.end(i + 1, n, |j| match code[j].raw(src) {
                "{" | ";" => Step::Stop,
                raw if is_swift && code[j].kind == TokKind::Ident && canon_ident(raw, dialect) == "XCTestCase" => Step::Mark(j + 1),
                _ => Step::Next(close_of(&ends, j) + 1),
            });
            let is_xc = test_case.is_some();
            if j < n && code[j].raw(src) == "{" {
                let cb = close_of(&ends, j);
                if cb > j {
                    if pending_skip != Skip::No { skipped_scopes.push((cb, pending_skip.inside())); }
                    if is_xc { xctest_scopes.push(cb); }
                }
            }
            (pending_test, pending_skip) = (false, Skip::No);
            i += 1;
            continue;
        }
        if code[i].kind == TokKind::Ident && canon_ident(code[i].raw(src), dialect) == kw && i + 1 < n && code[i + 1].kind == TokKind::Ident {
            let fn_name = canon_ident(code[i + 1].raw(src), dialect).into_owned();
            let fn_line = code[i].line;
            let is_xctest = is_swift && (swift_test_file || !xctest_scopes.is_empty())
                && fn_name.starts_with("test") && fn_name.len() > 4;
            let (j, _) = function_heads.end(i + 2, n, |j| match code[j].raw(src) {
                "{" | "=" | ";" | "}" => Step::Stop,
                _ => Step::Next(close_of(&ends, j) + 1),
            });
            if (pending_test || is_xctest) && j < n && matches!(code[j].raw(src), "{" | "=") {
                let is_expr = code[j].raw(src) == "=";
                let (blo, bhi, nxt) = if !is_expr {
                    let cb = close_of(&ends, j);
                    (j + 1, cb, cb + 1)
                } else {
                    let end = kotlin_expr_body_end(&code, j + 1, &ends, src);
                    (j + 1, end, end)
                };
                let body = safe_slice(&views, blo, bhi);
                let inspected = inspect_mobile_body(
                    &fn_name,
                    fn_line,
                    safe_slice(&code, blo, bhi),
                    body,
                    src,
                    dialect,
                    is_expr,
                );
                acc.record(fn_name, fn_line, body, inspected, skipped_scopes.iter().map(|scope| scope.1).fold(pending_skip, Skip::max));
                (pending_test, pending_skip) = (false, Skip::No);
                i = nxt;
                continue;
            }
            (pending_test, pending_skip) = (false, Skip::No);
        }
        i += 1;
    }
    acc.name_helpers(&code, &ends, src, |body| inspect_mobile_body("", 0, body, &to_views(body, src), src, dialect, true).0);
    acc.finish()
}

fn inspect_mobile_body(
    fn_name: &str,
    fn_line: u32,
    full_body: &[Tok],
    full_bviews: &[TView<'_>],
    src: &str,
    dialect: LangDialect,
    is_expr: bool,
) -> (usize, Vec<GuttedHit>) {
    let expr_empty = (full_body.is_empty() || (full_body.len() == 1 && full_body[0].raw(src) == "Unit")).then_some("= Unit");
    let input = BodyInput { fn_name, fn_line, toks: full_body, views: full_bviews, src, dialect };
    let ctx = match prepare_body(input, is_expr, expr_empty) {
        Ok(ctx) => ctx,
        Err(res) => return res,
    };
    let kt_spec = AssertSpec { truthy: &["assertTrue", "assert", "check"], falsy: &["assertFalse"], eq: &["assertEquals", "assertSame"] };
    let sw_spec = AssertSpec { truthy: &["XCTAssert", "XCTAssertTrue", "assert", "precondition"], falsy: &["XCTAssertFalse"], eq: &["XCTAssertEqual", "XCTAssertIdentical"] };
    let sw_mac = AssertSpec { truthy: &["expect", "require"], falsy: &[], eq: &[] };
    let (body, bviews, m, is_swift) = (ctx.body, ctx.bviews, ctx.body.len(), dialect == LangDialect::Swift);
    // `x.if` is a member.
    let begins_a_condition = |j: usize| {
        body[j].kind == TokKind::Ident && matches!(body[j].raw(src), "if" | "guard")
            && (j == 0 || !matches!(body[j - 1].raw(src), "." | "?."))
    };
    // For each place the next `stop` on its level. Conditions that stay open would each search the whole rest for it.
    // Swift allows no `if` and no `guard` inside a condition, so one of them means that it stays open.
    let next = |stop: &str| {
        let mut next = vec![m; m + 1];
        for j in (0..if is_swift { m } else { 0 }).rev() {
            next[j] = match body[j].raw(src) {
                raw if raw == stop => j,
                _ if begins_a_condition(j) => m,
                "(" | "[" | "{" => next[close_of(&ctx.ends, j) + 1],
                _ => next[j + 1],
            };
        }
        next
    };
    let (next_brace, next_else) = (next("{"), next("else"));
    let raw = |k: usize| body.get(k).map_or("", |t| t.raw(src));
    ctx.walk_mode(is_expr, |k, sink, asserts| {
        let r = body[k].raw(src);
        if is_swift && begins_a_condition(k) {
            let j = if r == "if" { next_brace[k + 1] } else { next_else[k + 1] };
            if j < m && is_falsy_const(safe_slice(bviews, k + 1, j), dialect) {
                sink.hits.push(make_hit(fn_name, "dead-guard", body[k].line, format!("{r} false")));
            }
        } else if is_swift && r == "#" && k + 2 < m && body[k + 1].kind == TokKind::Ident && body[k + 2].raw(src) == "(" {
            let mac = canon_ident(body[k + 1].raw(src), dialect);
            if matches!(mac.as_ref(), "expect" | "require") {
                *asserts += 1;
                ctx.check_call(sink, k + 2, body[k].line, &format!("#{mac}"), &mac, &sw_mac);
            }
        } else if body[k].kind == TokKind::Ident && k + 1 < m && body[k + 1].raw(src) == "(" {
            let name = canon_ident(r, dialect);
            let is_dotted = k > 0 && matches!(body[k - 1].raw(src), "." | "?.");
            let spec = if !is_swift
                && ((name.starts_with("assert") && !(name == "assert" && is_dotted))
                    || (!is_dotted && matches!(name.as_ref(), "check" | "fail")))
            {
                Some(&kt_spec)
            } else if is_swift
                && (name.starts_with("XCTAssert")
                    || name == "XCTFail"
                    || (!is_dotted && matches!(name.as_ref(), "assert" | "precondition")))
            {
                Some(&sw_spec)
            } else {
                None
            };
            if let Some(spec) = spec {
                *asserts += 1;
                ctx.check_call(sink, k + 1, body[k].line, &name, &name, spec);
            } else if is_swift && name == "record" && k > 1 && (raw(k - 2), raw(k - 1)) == ("Issue", ".") {
                *asserts += 1;
            }
        }
        None
    })
}
