#![forbid(unsafe_code)]

//! Per-language suppressions, raw imports, bare-CR check, and 7-language test-skip detector.

use super::lex_literals::cs_identifier;
use super::statements::{
    JS_CALLS, JS_ROOTS, JsCalleeCache, Targets, canon_ident, jsts_header_end, parse_jsts_callee,
};
use crate::cfamily::lang_rules::LexOpts;
use crate::cfamily::lex::{PaddedText, Tok, TokKind, count_newlines, lex_cfamily, lex_rust};
use crate::cfamily::tokens::{
    contains_reproducer_ci, delim_ends, has_bare_cr, has_reproducer_in_str_tokens,
    join_cpp_splices, js_literal, match_delim, read_dotted_ident, scan_nolint_in_comment,
    slice_safe, snippet_from_tokens, splice_cpp_raw, split_top_level_commas,
    strip_directive_comments, token_line_bounds,
};
pub(crate) use crate::cfamily::tokens::extract_jsts_suppressions;
use crate::facts_types::{DirectiveFact, ImportFact, LangDialect, snapshot::BindMode};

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

// ---------------------------------------------------------------------------
// Test skip & bare CR scanner (ratchet.py:359-764)
// ---------------------------------------------------------------------------

fn rust_attr_ignore_args<'a>(inner: &'a [Tok], src: &str) -> Option<&'a [Tok]> {
    super::extract_rust::attributes(inner, src).into_iter()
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

fn push_skip(
    out: &mut Vec<DirectiveFact>,
    span: &[Tok],
    src: &str,
    label: &str,
    snippet: String,
    ctx: HitCtx<'_>,
) {
    push_directive(out, span, span, src, label, snippet, ctx);
}

fn push_directive(
    out: &mut Vec<DirectiveFact>,
    span: &[Tok],
    header: &[Tok],
    src: &str,
    label: &str,
    snippet: String,
    ctx: HitCtx<'_>,
) {
    let (rule, identity, reproducer) = if ctx.exempt {
        let Some(id) = ctx.targets.exempt_group_identity(ctx.start, ctx.mode, header) else {
            return;
        };
        ("goodfence-test-skip-exempt", id, true)
    } else {
        (
            "goodfence-test-skip-added",
            ctx.targets.identity(ctx.start, ctx.mode, header),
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
    for t in header {
        for ln in t.line..=t.line + count_newlines(t.raw(src).as_bytes()) {
            if lines.last() != Some(&ln) {
                lines.push(ln);
            }
        }
    }
    crate::facts_types::snapshot::DirectiveFact {
        identity,
        lines,
        reproducer,
    }
    .attach(&mut directive);
    out.push(directive);
}

fn direct_reproducer(args: &[Tok], src: &str) -> bool {
    split_top_level_commas(args, src).into_iter().any(|arg| {
        matches!(arg, [t] if js_literal(*t, src).is_some_and(|s| contains_reproducer_ci(&s)))
    })
}

fn js_skip_hint(src: &str) -> bool {
    JS_CALLS
        .into_iter()
        .chain(["skip", "todo", "only", "\\u", "\\x"])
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
) {
    let targets = Targets::new(code, holes, src, dialect);
    let ends = delim_ends(code, src);
    let mut js_cache = JsCalleeCache::new();
    let raw = |k: usize| code.get(k).map_or("", |t| t.raw(src));
    let mut i = 0;
    while i < code.len() {
        let start = i;
        i += 1;
        let Some(callee) = parse_jsts_callee(code, start, &ends, holes, src, dialect, &mut js_cache) else {
            continue;
        };
        let has_call = !callee.calls.is_empty() || callee.tagged_tok.is_some();
        if !callee.members.todo
            && (!has_call || !(callee.simple || callee.members.skip || callee.members.only))
        {
            continue;
        }
        if callee.this && !has_call {
            continue;
        }
        let focused = callee.members.only || (callee.simple && !callee.root.starts_with('x'));
        let exempt = !focused
            && callee
                .calls
                .iter()
                .any(|&(lo, hi)| direct_reproducer(slice_safe(code, lo + 1, hi), src));
        if let Some(cov) = covered.as_deref_mut() {
            cov.push((start, BindMode::Enclosing));
        } else {
            // The container keeps its closing line. Only the header participates in edit attribution.
            let header = &code[start..jsts_header_end(code, &callee.calls, callee.end, src)];
            let label = if callee.this {
                "JS/TS this.skip()"
            } else {
                "JS/TS test.skip/.only/xit"
            };
            push_directive(
                out,
                &code[start..callee.end],
                header,
                src,
                label,
                snippet_from_tokens(header, src),
                HitCtx {
                    targets: &targets,
                    start,
                    mode: BindMode::Enclosing,
                    reproducer: !focused,
                    exempt,
                },
            );
        }
        let args = callee.calls.first().map_or(callee.end, |&(open, _)| open + 1);
        i = (args..callee.end)
            .find(|&k| matches!(raw(k), "{" | "=>"))
            .map_or(callee.end, |k| k + 1);
    }
}

pub(crate) fn scan_skips(raw_bytes: &[u8], dialect: LangDialect) -> Vec<DirectiveFact> {
    scan_dialect(raw_bytes, dialect, false).0
}

pub(crate) fn cfamily_active_signatures(raw_bytes: &[u8], dialect: LangDialect) -> Vec<String> {
    scan_dialect(raw_bytes, dialect, true).1
}

fn match_swift_xctskip(code: &[Tok], i: usize, src: &str, dialect: LangDialect) -> Option<(usize, usize)> {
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
    let mut call_pos = if code[i].raw(src) == "(" {
        let outer_cp = match_delim(code, i, src);
        if outer_cp <= i + 1 || outer_cp >= n || code[outer_cp].raw(src) != ")" {
            return None;
        }
        let (mut lo, mut hi) = (i + 1, outer_cp);
        while lo + 1 < hi && code[lo].raw(src) == "(" && match_delim(code, lo, src) == hi - 1 {
            lo += 1;
            hi -= 1;
        }
        if !is_xct(lo) {
            return None;
        }
        let end_inner = if lo + 2 < hi && is_init(lo + 1) { lo + 3 } else { lo + 1 };
        if end_inner != hi {
            return None;
        }
        outer_cp + 1
    } else if is_xct(i) {
        if i + 2 < n && is_init(i + 1) { i + 3 } else { i + 1 }
    } else {
        return None;
    };
    if call_pos + 1 < n && is_init(call_pos) {
        call_pos += 2;
    }
    if call_pos < n && code[call_pos].raw(src) == "(" {
        let cp = match_delim(code, call_pos, src);
        Some((call_pos + 1, cp))
    } else {
        None
    }
}

fn scan_dialect(raw_bytes: &[u8], dialect: LangDialect, active_only: bool) -> (Vec<DirectiveFact>, Vec<String>) {
    let mut out = Vec::new();
    if dialect == LangDialect::Wgsl {
        if !active_only
            && raw_bytes.contains(&b'\r')
            && !raw_bytes.contains(&0)
            && let Ok(s) = std::str::from_utf8(raw_bytes)
            && has_bare_cr(s.as_bytes())
        {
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
    let pt = PaddedText::from_string(raw_str);
    let src = pt.as_str();
    let mut active = Vec::new();
    match dialect {
        LangDialect::Rust => {
            let code: Vec<Tok> = lex_rust(&pt).into_iter().filter(|t| t.kind != TokKind::Comment).collect();
            let targets = Targets::new(&code, &[], src, dialect);
            let mut covered = Vec::new();
            let mut i = 0;
            while i < code.len() {
                if code[i].raw(src) == "#" {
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
            let code: Vec<Tok> = toks.into_iter().filter(|t| t.kind != TokKind::Comment).collect();
            if active_only {
                let mut covered = Vec::new();
                scan_jsts_skip_tokens(&code, &holes, src, dialect, &mut out, Some(&mut covered));
                let targets = Targets::new(&code, &holes, src, dialect);
                active = targets.active_signatures(&covered);
            } else {
                scan_jsts_skip_tokens(&code, &holes, src, dialect, &mut out, None);
                for h in &holes {
                    scan_jsts_skip_tokens(h, &holes, src, dialect, &mut out, None);
                }
            }
        }
        LangDialect::CSharp => {
            if !active_only
                && !["Ignore", "Explicit", "Inconclusive", "Skip", "\\u", "\\U"]
                    .iter()
                    .any(|s| src.contains(s))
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
                            || (matches!(head, "Fact" | "Theory" | "InlineData" | "MemberData" | "ClassData")
                                && has_args
                                && arg_toks.windows(2).any(|w| {
                                    w[0].kind == TokKind::Ident
                                        && cs_identifier(w[0].raw(src)) == "Skip"
                                        && w[1].raw(src) == "="
                                }));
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
            let targets = Targets::new(&code, &[], src, dialect);
            let mut covered = Vec::new();
            let mut i = 0;
            while i < code.len() {
                if code[i].kind == TokKind::Ident
                    && canon_ident(code[i].raw(src), dialect) == "GTEST_SKIP"
                    && i + 1 < code.len()
                    && code[i + 1].raw(src) == "("
                {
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
                    if active_only {
                        covered.push((i, BindMode::Enclosing));
                    } else {
                        let span = &code[i..end];
                        let exempt = has_reproducer_in_str_tokens(span, src);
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
            let mut covered = Vec::new();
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
                        let cb = match_delim(&code, pos, src);
                        let mut k = pos + 1;
                        while k < cb {
                            if code[k].kind != TokKind::Ident {
                                k = if matches!(code[k].raw(src), "(" | "[" | "{") {
                                    match_delim(&code, k, src).min(cb) + 1
                                } else {
                                    k + 1
                                };
                                continue;
                            }
                            let (chain, j) = read_dotted_ident(&code, k, src);
                            let head = canon_ident(chain.last().copied().unwrap_or(""), dialect);
                            let (item_end, args) = if j < cb && code[j].raw(src) == "(" {
                                let cp = match_delim(&code, j, src).min(cb);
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
                                let cp = match_delim(&code, j, src);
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
                            let cp = match_delim(&code, j, src);
                            let args = slice_safe(&code, j + 1, cp);
                            for k in 0..args.len().saturating_sub(1) {
                                if args[k].raw(src) == "."
                                    && args[k + 1].kind == TokKind::Ident
                                    && canon_ident(args[k + 1].raw(src), dialect) == "disabled"
                                {
                                    let dis_args = if k + 2 < args.len() && args[k + 2].raw(src) == "(" {
                                        let dcp = match_delim(args, k + 2, src);
                                        slice_safe(args, k + 3, dcp)
                                    } else {
                                        &[]
                                    };
                                    if active_only {
                                        covered.push((i, BindMode::NextDecl));
                                    } else {
                                        let exempt = has_reproducer_in_str_tokens(dis_args, src);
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
                                    break;
                                }
                            }
                            i = cp + 1;
                            continue;
                        }
                    }
                }
                if is_swift
                    && let Some((arg_lo, cp)) = match_swift_xctskip(&code, i, src, dialect)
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
        LangDialect::Python2 | LangDialect::Wgsl => {}
    }
    (out, active)
}
