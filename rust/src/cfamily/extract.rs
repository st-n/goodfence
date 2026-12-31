#![forbid(unsafe_code)]

//! C-family function extraction, statement normalization, suppressions, imports, skips, and recovery.

use crate::cfamily::brace_replay::{extract_jsts_imports, jsx_import};
use crate::cfamily::directives::{
    extract_cpp_suppressions_and_imports, extract_csharp_suppressions_and_imports, extract_jsts_suppressions,
    scan_skips,
};
use crate::cfamily::extract_brace::{extract_brace_functions, find_functions};
use crate::cfamily::ignores::ignores;
use crate::cfamily::extract_rust::{
    extract_rust_allows, extract_rust_functions, extract_rust_imports, rust_production_tokens,
};
use crate::cfamily::lang_rules::{FamilyKind, LexOpts, compute_body_digest, family_of, sha256_hex};
use crate::cfamily::lex::{
    PaddedText, Tok, TokKind, block_comment_end, count_newlines, lex_cfamily, lex_rust, lex_wgsl_shader_tokens,
};
use crate::cfamily::branches::{Chain, live_tokens, match_conditional_directive, swift_top_level_imports};
use crate::cfamily::callee::{JS_CALLS, JS_GLOBALS, JS_ROOTS};
use crate::cfamily::made::is_made;
use crate::cfamily::reach::Reach;
use crate::cfamily::shader;
use crate::cfamily::statements::RawFunc;
use crate::cfamily::tokens::{delim_close, delim_ends, match_delim};
use crate::borders::PyText;
use crate::facts_types::{
    BodyFact, DirectiveFact, FileFacts, FileRole, ImportFact, PaddedSource, ParseErrorFact, Statement,
};
use crate::types::{ErrorKind, FenceError, FenceResult};
use std::collections::BTreeSet;

/// One branch of an `#if` chain among the tokens that are kept.
struct Branch {
    start: usize,
    /// Open minus closed round, square and curly brackets.
    balance: [i32; 3],
    gone: bool,
}

fn filter_code_tokens(toks: &[Tok], skip_preproc: bool, src: &str, wgsl_preproc_expose: bool) -> Vec<Tok> {
    if !skip_preproc {
        return toks.iter().copied().filter(|t| t.kind != TokKind::Comment).collect();
    }
    let mut code: Vec<Tok> = Vec::with_capacity(toks.len());
    let mut groups: Vec<(Chain, Vec<Branch>)> = Vec::new();
    let undefined = BTreeSet::new();
    for &tok in toks {
        if tok.kind != TokKind::Comment && tok.kind != TokKind::Preproc {
            code.push(tok);
            if let Some(g) = groups.last_mut()
                && tok.kind == TokKind::Op
                    && let Some(Branch { balance: bal, .. }) = g.1.last_mut() {
                        match tok.raw(src) {
                            "(" => bal[0] += 1,
                            ")" => bal[0] -= 1,
                            "[" => bal[1] += 1,
                            "]" => bal[1] -= 1,
                            "{" => bal[2] += 1,
                            "}" => bal[2] -= 1,
                            _ => {}
                        }
                    }
            continue;
        }
        if tok.kind != TokKind::Preproc {
            continue;
        }
        let raw_owned;
        let raw_str = if wgsl_preproc_expose && tok.raw(src).contains("/*") {
            let pt = PaddedText::from_string(tok.raw(src).to_string());
            let opts = LexOpts { wgsl: true, ..LexOpts::default_opts() };
            let (sub, _) = lex_cfamily(&pt, &opts, false);
            raw_owned = sub
                .iter()
                .filter(|t| t.kind != TokKind::Comment)
                .map(|t| t.raw(pt.as_str()))
                .collect::<Vec<_>>()
                .join(" ");
            raw_owned.as_str()
        } else {
            tok.raw(src)
        };
        let Some((dir, tail)) = match_conditional_directive(raw_str) else {
            continue;
        };
        if dir == "endif" {
            let Some((_, mut branches)) = groups.pop() else { continue };
            let (first, total) = (branches[0].start, branches.len());
            let ends: Vec<usize> = branches.iter().skip(1).map(|b| b.start).chain([code.len()]).collect();
            let mut kept: Vec<_> = branches.drain(..).zip(ends).filter(|(b, _)| !b.gone).collect();
            // The branches that are left are alternatives. If they are no whole pieces, only the first one counts.
            if kept.len() > 1 && kept.iter().any(|(b, _)| b.balance != [0; 3]) {
                kept.truncate(1);
            }
            if kept.len() < total {
                let tail = code.split_off(first);
                for (branch, end) in &kept {
                    code.extend_from_slice(&tail[branch.start - first..end - first]);
                }
            }
            if let Some(parent) = groups.last_mut().and_then(|g| g.1.last_mut()) {
                for (branch, _) in &kept {
                    for (sum, part) in parent.balance.iter_mut().zip(branch.balance) {
                        *sum += part;
                    }
                }
            }
        } else {
            if matches!(dir, "if" | "ifdef" | "ifndef") {
                groups.push(Default::default());
            }
            if let Some((chain, branches)) = groups.last_mut() {
                let gone = chain.leaves_out(dir, tail, &undefined);
                branches.push(Branch { start: code.len(), balance: [0; 3], gone });
            }
        }
    }
    code
}

/// For each token the line on which the next block or statement ends.
fn end_lines(code: &[Tok], src: &str) -> Vec<u32> {
    let ends = delim_ends(code, src);
    let mut lines = vec![0; code.len()];
    let mut next = 0;
    for j in (0..code.len()).rev() {
        match code[j].raw(src) {
            "{" => next = code[delim_close(code, j, &ends)].line,
            ";" => next = code[j].line,
            _ => {}
        }
        lines[j] = next;
    }
    lines
}

fn compute_end_line(code: &[Tok], ends: &[u32], start_line: u32) -> u32 {
    let idx = code.partition_point(|t| t.line < start_line);
    ends.get(idx).copied().unwrap_or(0).max(start_line)
}

fn count_lines_facts(s: &str) -> u32 {
    if s.is_empty() {
        return 0;
    }
    let nls = count_newlines(s.as_bytes());
    nls + u32::from(!s.ends_with('\n'))
}

fn normalize_text(raw: &[u8], family: FamilyKind) -> Result<(String, &'static str), (&'static str, String)> {
    if matches!(family, FamilyKind::Wgsl | FamilyKind::Hlsl | FamilyKind::Gdshader) {
        if raw.contains(&0) {
            return Err(("nul-byte", String::new()));
        }
        let old = if family == FamilyKind::Wgsl { None } else { shader::old_text(raw) };
        let s = old.as_deref().map_or_else(|| std::str::from_utf8(raw), Ok).map_err(|_| ("invalid-utf8", String::new()))?;
        let had_bom = s.starts_with('\u{feff}');
        let s = s.strip_prefix('\u{feff}').unwrap_or(s);
        let had_cr = s.as_bytes().contains(&b'\r');
        let mode = match (old.is_some(), had_bom || had_cr) {
            (true, _) => "utf8-replace-lf",
            (_, true) => "utf8-sig-lf",
            _ => "utf8-lf",
        };
        let norm = if had_cr { s.replace("\r\n", "\n").replace('\r', "\n") } else { s.to_owned() };
        return Ok((norm, mode));
    }
    let decoded = std::str::from_utf8(raw);
    let valid_utf8 = decoded.is_ok();
    let had_bom = raw.starts_with(b"\xEF\xBB\xBF");
    let had_cr = raw.contains(&b'\r');
    let text = decoded.map_or_else(|_| String::from_utf8_lossy(raw), std::borrow::Cow::Borrowed);
    let mode = if valid_utf8 && !had_bom && !had_cr {
        "utf8-lf"
    } else if valid_utf8 {
        "utf8-normalized"
    } else {
        "utf8-replace-lf"
    };
    // Includes, imports and packages must stand first on their line.
    let by_line = matches!(family, FamilyKind::Cpp | FamilyKind::Kotlin | FamilyKind::Swift);
    let text = if by_line { text.strip_prefix('\u{feff}').unwrap_or(&text) } else { &text };
    let norm = if had_cr { text.replace("\r\n", "\n").replace('\r', "\n") } else { text.to_owned() };
    Ok((norm, mode))
}

/// Top-level stateless C-family extractor matching `src/goodfence/facts.py` (`facts/1`).
pub fn extract_cfamily(src: &PaddedSource<'_>) -> FenceResult<FileFacts> {
    let mut facts = extract_bound(src)?;
    for d in &mut facts.directives {
        if d.kind == "skip" {
            d.detail = crate::facts_types::snapshot::DirectiveFact::split(d).1.to_owned();
        }
    }
    Ok(facts)
}

pub(crate) fn extract_bound(src: &PaddedSource<'_>) -> FenceResult<FileFacts> {
    extract_with_rust_tokens(src, |_, _| {})
}

pub(crate) fn extract_with_rust_tokens(
    src: &PaddedSource<'_>,
    inspect: impl FnOnce(&[Tok], &str),
) -> FenceResult<FileFacts> {
    let Some(family) = family_of(src.dialect) else {
        return Err(FenceError::new(
            ErrorKind::UnsupportedOnPlatform,
            "goodfence-cfamily-dialect",
            "extract_cfamily does not accept Python2",
        ));
    };
    let content_sha256 = sha256_hex(src.data);

    if src.role == FileRole::Manifest {
        let norm = String::from_utf8_lossy(src.data).replace("\r\n", "\n").replace('\r', "\n");
        let line_count = count_lines_facts(&norm);
        return Ok(FileFacts {
            raw_path: src.raw_path.to_string(),
            content_sha256,
            dialect: src.dialect,
            role: src.role,
            decode_mode: "utf8-lf".to_string(),
            line_count,
            token_count: 0,
            bodies: Vec::new(),
            imports: Vec::new(),
            directives: Vec::new(),
            errors: Vec::new(),
            ignores: Vec::new(),
            reach: Default::default(),
            names: Default::default(),
            test_integrity: Default::default(),
        });
    }

    // Rust skips require an ignore identifier, even inside cfg_attr or as r#ignore.
    // The reader also reports bare carriage returns independently of attributes.
    let skips = if family == FamilyKind::Rust
        && !src.data.contains(&b'\r')
        && memchr::memmem::find(src.data, b"ignore").is_none()
    {
        Vec::new()
    } else {
        scan_skips(src.data, src.dialect)
    };

    let (norm_str, decode_mode) = match normalize_text(src.data, family) {
        Ok(v) => v,
        Err((cause, detail)) => {
            let fallback = String::from_utf8_lossy(src.data).replace("\r\n", "\n").replace('\r', "\n");
            return Ok(FileFacts {
                raw_path: src.raw_path.to_string(),
                content_sha256,
                dialect: src.dialect,
                role: src.role,
                decode_mode: "decode-error".to_string(),
                line_count: count_lines_facts(&fallback),
                token_count: 0,
                bodies: Vec::new(),
                imports: Vec::new(),
                directives: skips,
                errors: vec![ParseErrorFact { cause: cause.to_string(), line: 0, rule: String::new(), detail }],
                ignores: Vec::new(),
            reach: Default::default(),
            names: Default::default(),
                test_integrity: Default::default(),
            });
        }
    };

    let line_count = count_lines_facts(&norm_str);

    // Test files have no production bodies. JS and Rust still supply layer requests.
    let is_test = src.role == FileRole::Test;
    if is_test && !src.dialect.is_shader() && !matches!(family, FamilyKind::Rust | FamilyKind::JsTs) {
        let mut directives = skips;
        directives.sort_by(|a, b| (&a.rule, a.line, &a.detail).cmp(&(&b.rule, b.line, &b.detail)));
        return Ok(FileFacts {
            raw_path: src.raw_path.to_string(),
            content_sha256,
            dialect: src.dialect,
            role: src.role,
            decode_mode: decode_mode.to_string(),
            line_count,
            token_count: 0,
            bodies: Vec::new(),
            imports: Vec::new(),
            directives,
            errors: Vec::new(),
            ignores: Vec::new(),
            reach: Default::default(),
            names: Default::default(),
            test_integrity: Default::default(),
        });
    }
    let mut padded = PaddedText::from_string(norm_str);
    let is_c_shader = matches!(family, FamilyKind::Hlsl | FamilyKind::Gdshader);
    // This joins the lines of the text, so it comes before everything that looks at the text.
    let shader = if is_c_shader { shader::read(&mut padded, family) } else { Default::default() };
    let text = padded.as_str();
    let mut errors: Vec<ParseErrorFact> = Vec::new();
    let mut supps: Vec<DirectiveFact> = Vec::new();
    let mut imports: Vec<ImportFact> = Vec::new();
    let mut ignored = Default::default();
    let mut calls_tests = false;
    let raw_funcs: Vec<RawFunc>;
    let end_line_code: Vec<Tok>;
    // Shaders tell the last line themselves. The search by line finds what else ends on the first one.
    let mut last_lines: Vec<u32> = Vec::new();
    let mut names = Default::default();
    let token_count: u32;

    match family {
        FamilyKind::Rust => {
            let all_toks = lex_rust(&padded);
            let code: Vec<Tok> = all_toks.into_iter().filter(|t| t.kind != TokKind::Comment).collect();
            inspect(&code, text);
            let prod = if is_test { Vec::new() } else { rust_production_tokens(&code, text) };
            token_count = prod.len() as u32;
            raw_funcs = extract_rust_functions(&prod, text);
            supps = extract_rust_allows(&prod, text);
            ignored = ignores(family, &[], &prod, text);
            (imports, names) = extract_rust_imports(&code, &prod, text);
            end_line_code = code;
        }
        FamilyKind::Hlsl | FamilyKind::Gdshader => {
            let (toks, hits) = shader;
            let structural = filter_code_tokens(&toks, true, text, false);
            token_count = structural.len() as u32;
            if is_test {
                raw_funcs = Vec::new();
            } else {
                ignored = ignores(family, &toks, &structural, text);
                let found = find_functions(family, &structural, text);
                (raw_funcs, last_lines) = found.functions.into_iter().unzip();
                supps = hits;
                supps.extend(shader::unreadable(&found.unread, text));
            }
            end_line_code = Vec::new();
        }
        FamilyKind::Wgsl => {
            match lex_wgsl_shader_tokens(&padded) {
                Ok(toks) => {
                    let structural = filter_code_tokens(&toks, true, text, true);
                    token_count = structural.len() as u32;
                    end_line_code = toks.iter().filter(|t| !matches!(t.kind, TokKind::Comment | TokKind::Preproc)).copied().collect();
                    if is_test {
                        raw_funcs = Vec::new();
                    } else {
                        ignored = ignores(family, &[], &end_line_code, text);
                        raw_funcs = extract_brace_functions(FamilyKind::Wgsl, &structural, text);
                        let (s, imps) = extract_wgsl_suppressions_and_imports(&toks, text);
                        supps = s;
                        imports = imps;
                    }
                }
                Err(msg) => {
                    errors.push(ParseErrorFact {
                        cause: "engine-syntax".to_string(),
                        line: 0,
                        rule: String::new(),
                        detail: msg.to_string(),
                    });
                    token_count = 0;
                    raw_funcs = Vec::new();
                    end_line_code = Vec::new();
                }
            }
        }
        FamilyKind::JsTs => {
            let opts = LexOpts::for_dialect(src.dialect).unwrap();
            let (toks, holes) = lex_cfamily(&padded, &opts, true);
            let code = filter_code_tokens(&toks, false, text, false);
            calls_tests = src.role == FileRole::Production && calls_script_tests(&code, text);
            if is_test {
                token_count = 0;
                raw_funcs = Vec::new();
            } else {
                token_count = code.len() as u32;
                raw_funcs = extract_brace_functions(FamilyKind::JsTs, &code, text);
                supps = extract_jsts_suppressions(&toks, text);
                // A test that code imports is read again, as code.
                ignored = ignores(family, &toks, &code, text);
            }
            let (imps, jerrs) = extract_jsts_imports(text, &code, &holes, src.dialect);
            imports = imps;
            if text.contains("<!--") || text.contains("-->") {
                // Node reads these as comments in a script and as operators in a module, and the text does not tell
                // which of the two it is. What either reading imports counts.
                let (toks, holes) = lex_cfamily(&padded, &LexOpts { html_comments: true, ..opts }, true);
                let code = filter_code_tokens(&toks, false, text, false);
                let (script, _) = extract_jsts_imports(text, &code, &holes, src.dialect);
                let hidden: Vec<_> = script.into_iter().filter(|import| !imports.contains(import)).collect();
                imports.extend(hidden);
            }
            imports.extend(jsx_import(&toks, &code, text));
            if is_test {
                for import in &mut imports {
                    import.kind.scope = crate::facts_types::ImportScope::Test;
                }
            }
            errors.extend(jerrs);
            end_line_code = code;
        }
        FamilyKind::Cpp => {
            let opts = LexOpts::for_dialect(src.dialect).unwrap();
            let (toks, _) = lex_cfamily(&padded, &opts, false);
            let structural = filter_code_tokens(&toks, true, text, false);
            token_count = structural.len() as u32;
            raw_funcs = extract_brace_functions(FamilyKind::Cpp, &structural, text);
            ignored = ignores(family, &toks, &structural, text);
            let (s, imps) = extract_cpp_suppressions_and_imports(&toks, text, opts.cpp_raw_strings);
            supps = s;
            imports = imps;
            end_line_code = toks
                .into_iter()
                .filter(|t| !matches!(t.kind, TokKind::Comment | TokKind::Preproc))
                .collect();
        }
        FamilyKind::CSharp => {
            let opts = LexOpts::for_dialect(src.dialect).unwrap();
            let (toks, _) = lex_cfamily(&padded, &opts, false);
            let structural = filter_code_tokens(&toks, true, text, false);
            let all_code: Vec<Tok> = toks
                .iter()
                .copied()
                .filter(|t| !matches!(t.kind, TokKind::Comment | TokKind::Preproc))
                .collect();
            token_count = structural.len() as u32;
            raw_funcs = extract_brace_functions(FamilyKind::CSharp, &structural, text);
            ignored = ignores(family, &toks, &all_code, text);
            let (s, imps) = extract_csharp_suppressions_and_imports(&toks, &all_code, &structural, text);
            supps = s;
            imports = imps;
            end_line_code = all_code;
        }
        FamilyKind::Swift | FamilyKind::Kotlin => {
            let is_swift = family == FamilyKind::Swift;
            let opts = LexOpts::for_dialect(src.dialect).unwrap();
            let (toks, _) = lex_cfamily(&padded, &opts, false);
            let live = live_tokens(&toks, text, is_swift, &BTreeSet::new());
            let code: Vec<Tok> =
                toks.iter().zip(live).filter(|(t, live)| *live && t.kind != TokKind::Comment).map(|(t, _)| *t).collect();
            token_count = code.len() as u32;
            raw_funcs = extract_brace_functions(family, &code, text);
            ignored = ignores(family, &toks, &code, text);
            let (s, imps) = extract_mobile_suppressions_and_imports(&toks, &code, text, padded.padded(), is_swift);
            supps = s;
            imports = imps;
            end_line_code = code;
        }
    }

    let end_line_table = end_lines(&end_line_code, text);
    let bodies: Vec<BodyFact> = raw_funcs
        .into_iter()
        .enumerate()
        .map(|(i, rf)| {
            let own = last_lines.get(i).copied();
            let end_line = own.unwrap_or_else(|| compute_end_line(&end_line_code, &end_line_table, rf.line));
            let (clone_weight, body_digest) = compute_body_digest(&rf.stmts);
            let seed_hashes = rf.stmts.iter().map(|s| u64::from_be_bytes(s.key8)).collect();
            BodyFact {
                symbol: rf.symbol,
                start_line: rf.line,
                end_line,
                statement_count: rf.stmts.len() as u32,
                body_tokens: rf.body_tokens,
                clone_weight,
                body_digest,
                seed_hashes,
                statements: rf.stmts.into_iter().map(|s| Statement {
                    key: u64::from_be_bytes(s.key8),
                    weight: s.token_count,
                    tokens: s.norm_tokens.iter().collect(),
                }).collect(),
            }
        })
        .collect();

    supps.sort_by(|a, b| (a.line, &a.rule, &a.detail).cmp(&(b.line, &b.rule, &b.detail)));
    let mut skips_sorted = skips;
    skips_sorted.sort_by(|a, b| (&a.rule, a.line, &a.detail).cmp(&(&b.rule, b.line, &b.detail)));
    let mut directives = supps;
    directives.extend(skips_sorted);
    if calls_tests {
        directives.push(DirectiveFact { kind: CALLS_TESTS.into(), rule: String::new(), line: 0, end_line: 0, detail: String::new() });
    }

    errors.sort_by(|a, b| (&a.cause, a.line, &a.rule, &a.detail).cmp(&(&b.cause, b.line, &b.rule, &b.detail)));

    Ok(FileFacts {
        raw_path: src.raw_path.to_string(),
        content_sha256,
        dialect: src.dialect,
        role: src.role,
        decode_mode: decode_mode.to_string(),
        line_count,
        token_count,
        bodies,
        imports,
        directives,
        errors,
        ignores: ignored.0,
        reach: Reach { is_made: is_made(text, false), ..ignored.1 },
        names,
        test_integrity: Default::default(),
    })
}

/// Kind of the note that a script outside the test folders calls a test runner. The cache keeps facts by content and
/// not by path, so `settle_roles` joins this note with the file name. It takes the note out again.
pub(crate) const CALLS_TESTS: &str = "calls-tests";

/// Whether the file calls a function of a test runner, directly or as in `it.each(...)`.
fn calls_script_tests(code: &[Tok], src: &str) -> bool {
    let raw = |i: usize| code.get(i).map_or("", |t| t.raw(src));
    let runner = |i: usize| JS_CALLS.contains(&raw(i)) || JS_ROOTS.contains(&raw(i)) && raw(i) != "this";
    let own: Vec<&str> = (1..code.len()).filter(|&i| raw(i - 1) == "function" && runner(i)).map(raw).collect();
    // Almost no token is the name of a runner, so that is asked before all else.
    (0..code.len()).filter(|&i| runner(i) && !own.contains(&raw(i))).any(|i| {
        let member = matches!(raw(i + 1), "." | "?.")
            && matches!(raw(i + 2), "each" | "only" | "skip" | "skipIf" | "runIf" | "fixme" | "todo" | "concurrent" | "sequential" | "failing" | "describe" | "serial" | "beforeEach" | "beforeAll" | "afterEach" | "afterAll");
        let global = i > 1 && JS_GLOBALS.contains(&raw(i - 2));
        // `test(a) {` and `test(a: string): boolean` declare a method. `a ? test(b) : c` calls.
        let declares = |after: &str| after == "{" || after == ":" && (i == 0 || raw(i - 1) != "?");
        (i == 0 || global || !matches!(raw(i - 1), "." | "?." | "#" | "new"))
            && (member || raw(i + 1) == "[" && code.get(i + 2).is_some_and(|t| t.kind == TokKind::Str) || raw(i + 1) == "(" && !declares(raw(match_delim(code, i + 1, src) + 1)))
    })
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

/// Reads the dotted name after `package` or `import` at `i`. A line break may stand around each dot.
/// Returns the name and the index of the token after it.
fn kotlin_path(src: &str, pad: &[u8], code: &[Tok], i: usize) -> (String, usize) {
    let raw = |k: usize| code.get(k).map_or("", |t| t.raw(src));
    let mut j = i + 1;
    let mut parts: Vec<&str> = Vec::new();
    if j >= code.len() || !mobile_same_decl_line(src, pad, code[i], code[j]) {
        return (String::new(), j);
    }
    while j < code.len() && code[j].kind == TokKind::Ident {
        parts.push(raw(j).trim_matches('`'));
        j += 1;
        if raw(j) != "." {
            break;
        }
        j += 1;
        if raw(j) == "*" {
            parts.push("*");
            j += 1;
            break;
        }
    }
    (parts.join("."), j)
}

/// In Kotlin the annotations of the file, its package and its imports stand before all else. Further down
/// `import` and `package` can be names.
fn kotlin_header(code: &[Tok], src: &str, pad: &[u8]) -> Vec<ImportFact> {
    let raw = |k: usize| code.get(k).map_or("", |t| t.raw(src));
    let mut imports = Vec::new();
    let mut package = None;
    // The first line of a script may name its interpreter.
    let mut i = if src.starts_with("#!") { code.partition_point(|t| t.line == 1) } else { 0 };
    loop {
        match raw(i) {
            ";" => i += 1,
            // Gradle runs these blocks of a script on their own, and takes them out before it compiles the rest.
            "buildscript" | "initscript" | "pluginManagement" | "plugins" if raw(i + 1) == "{" => i = match_delim(code, i + 1, src) + 1,
            "@" if raw(i + 1).trim_matches('`') == "file" && raw(i + 2) == ":" => {
                i += 3;
                if raw(i) != "[" {
                    while raw(i + 1) == "." {
                        i += 2;
                    }
                    i += 1;
                }
                if matches!(raw(i), "(" | "[") {
                    i = match_delim(code, i, src) + 1;
                }
            }
            kind @ ("import" | "package") => {
                let line = code[i].line;
                let (raw_spec, end) = kotlin_path(src, pad, code, i);
                i = if raw(end) == "as" { end + 2 } else { end };
                if raw_spec.is_empty() {
                    continue;
                }
                let fact = ImportFact { raw_spec, kind: kind.into(), line, is_type_only: false };
                if kind == "import" {
                    imports.push(fact);
                } else {
                    package.get_or_insert(fact);
                }
            }
            _ => break,
        }
    }
    imports.extend(package);
    // What a small letter begins looks like a package in an import, so the file tells which of them are none.
    let named = |i: &usize| matches!(raw(i - 1), "object" | "class" | "interface" | "typealias") && raw(*i).trim_matches('`').starts_with(char::is_lowercase);
    imports.extend((1..code.len()).filter(named).map(|i| ImportFact { raw_spec: raw(i).trim_matches('`').into(), kind: "type".into(), line: code[i].line, is_type_only: false }));
    imports
}

/// `import` is a keyword in Swift. Below the top level it can only be a label or a member.
fn swift_imports(toks: &[Tok], code: &[Tok], src: &str, pad: &[u8]) -> Vec<ImportFact> {
    let mut imports = Vec::new();
    let top_level = swift_top_level_imports(toks, src);
    for (i, &tok) in code.iter().enumerate() {
        if tok.raw(src) != "import" || !top_level.contains(&tok.start) || i + 1 >= code.len() || i > 0 && code[i - 1].raw(src) == "." {
            continue;
        }
        let mut j = i + 1;
        if !mobile_same_decl_line(src, pad, tok, code[j]) {
            continue;
        }
        if matches!(
            code[j].raw(src),
            "struct" | "class" | "enum" | "protocol" | "func" | "typealias" | "var" | "let"
        ) {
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
    }
    imports
}

pub(crate) fn extract_mobile_suppressions_and_imports(
    toks: &[Tok],
    code: &[Tok],
    src: &str,
    pad: &[u8],
    is_swift: bool,
) -> (Vec<DirectiveFact>, Vec<ImportFact>) {
    let mut supps = Vec::new();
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
                while k < raw.len()
                    && raw.as_bytes()[k].is_ascii_whitespace()
                    && !matches!(raw.as_bytes()[k], b'\r' | b'\n')
                {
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
                        detail: raw[k..end].py_trim().to_string(),
                    });
                }
                pos = end;
            }
        }
    } else {
        let ends = delim_ends(code, src);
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
            let Ok(close) = usize::try_from(ends[j + 1]) else {
                continue;
            };
            let detail: String = src[code[j + 1].end..code[close].start]
                .py_trim()
                .chars()
                .take(48)
                .collect();
            supps.push(DirectiveFact {
                kind: "suppression".to_string(),
                rule: "@Suppress".to_string(),
                line: tok.line,
                end_line: 0,
                detail,
            });
        }
    }
    let imports = if is_swift { swift_imports(toks, code, src, pad) } else { kotlin_header(code, src, pad) };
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
                        rule: if attr {
                            "@diagnostic".to_string()
                        } else {
                            "diagnostic".to_string()
                        },
                        line: if attr { prev.unwrap().line } else { tok.line },
                        end_line: 0,
                        detail,
                    });
                }
            }
        }
        if tok.kind == TokKind::Preproc {
            let pt = PaddedText::from_string(tok.raw(src).to_string());
            let opts = LexOpts {
                wgsl: true,
                shader_numbers: true,
                ..LexOpts::default_opts()
            };
            let (body, _) = lex_cfamily(&pt, &opts, false);
            let bcode: Vec<Tok> = body.into_iter().filter(|t| t.kind != TokKind::Comment).collect();
            if bcode.len() >= 3 && bcode[1].raw(pt.as_str()) == "import" {
                let spec: String = bcode[2..].iter().map(|t| t.raw(pt.as_str())).collect();
                imports.push(ImportFact {
                    raw_spec: spec,
                    kind: "oil-import".into(),
                    line: tok.line,
                    is_type_only: false,
                });
            }
        } else if tok.raw(src) == "import" && i + 1 < code.len() {
            let mut j = i + 1;
            let mut spec = String::new();
            // Without its semicolon an import ends where the next one starts.
            while j < code.len() && !matches!(code[j].raw(src), ";" | "import") {
                spec.push_str(code[j].raw(src));
                j += 1;
            }
            if !spec.is_empty() {
                imports.push(ImportFact {
                    raw_spec: spec,
                    kind: "wesl-import".into(),
                    line: tok.line,
                    is_type_only: false,
                });
            }
        }
    }
    (supps, imports)
}
