#![forbid(unsafe_code)]

//! C-family function extraction, statement normalization, suppressions, imports, skips, and recovery.

use crate::cfamily::brace_replay::extract_jsts_imports;
use crate::cfamily::directives::{
    extract_cpp_suppressions_and_imports, extract_csharp_suppressions_and_imports, extract_jsts_suppressions,
    scan_skips,
};
use crate::cfamily::extract_brace::extract_brace_functions;
use crate::cfamily::extract_rust::{
    extract_rust_allows, extract_rust_functions, extract_rust_imports, rust_production_tokens,
};
use crate::cfamily::lang_rules::{FamilyKind, LexOpts, compute_body_digest, family_of, sha256_hex};
use crate::cfamily::lex::{
    PaddedText, Tok, TokKind, block_comment_end, count_newlines, lex_cfamily, lex_rust, lex_wgsl_shader_tokens,
};
use crate::cfamily::statements::RawFunc;
use crate::cfamily::tokens::{match_delim, strip_directive_comments};
use crate::facts_types::{
    BodyFact, DirectiveFact, FileFacts, FileRole, ImportFact, PaddedSource, ParseErrorFact, Statement,
};
use crate::types::{ErrorKind, FenceError, FenceResult};

fn match_conditional_directive(raw: &str) -> Option<(&str, &str)> {
    let rest = raw.strip_prefix('#')?.trim_start();
    let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(rest.len());
    let word = &rest[..end];
    if matches!(word, "if" | "ifdef" | "ifndef" | "elif" | "elifdef" | "elifndef" | "else" | "endif") {
        Some((word, &rest[end..]))
    } else {
        None
    }
}

fn filter_code_tokens(toks: &[Tok], skip_preproc: bool, src: &str, wgsl_preproc_expose: bool) -> Vec<Tok> {
    if !skip_preproc {
        return toks.iter().copied().filter(|t| t.kind != TokKind::Comment).collect();
    }
    let mut code: Vec<Tok> = Vec::with_capacity(toks.len());
    let mut groups: Vec<(Vec<usize>, Vec<[i32; 3]>, usize)> = Vec::new();
    for &tok in toks {
        if tok.kind != TokKind::Comment && tok.kind != TokKind::Preproc {
            code.push(tok);
            if let Some(g) = groups.last_mut()
                && tok.kind == TokKind::Op
                    && let Some(bal) = g.1.last_mut() {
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
        if matches!(dir, "if" | "ifdef" | "ifndef") {
            let disabled = dir == "if" && strip_directive_comments(tail).trim() == "0";
            groups.push((vec![code.len()], vec![[0; 3]], usize::from(disabled)));
        } else if dir != "endif" {
            if let Some(g) = groups.last_mut() {
                g.0.push(code.len());
                g.1.push([0; 3]);
            }
        } else if let Some((mut starts, mut balances, preferred)) = groups.pop() {
            let disabled_only = preferred != 0 && starts.len() == 1;
            let unbalanced = starts.len() > 1 && balances.iter().any(|b| b[0] != 0 || b[1] != 0 || b[2] != 0);
            if disabled_only || unbalanced {
                starts.push(code.len());
                let kept = if preferred < balances.len() {
                    code[starts[preferred]..starts[preferred + 1]].to_vec()
                } else {
                    Vec::new()
                };
                code.truncate(starts[0]);
                code.extend(kept);
                balances = if preferred < balances.len() { vec![balances[preferred]] } else { Vec::new() };
            }
            if let Some(parent) = groups.last_mut()
                && let Some(pbal) = parent.1.last_mut() {
                    for b in &balances {
                        pbal[0] += b[0];
                        pbal[1] += b[1];
                        pbal[2] += b[2];
                    }
                }
        }
    }
    code
}

fn compute_end_line(code: &[Tok], start_line: u32, src: &str) -> u32 {
    let idx = code.partition_point(|t| t.line < start_line);
    for j in idx..code.len() {
        let r = code[j].raw(src);
        if r == "{" {
            let close = match_delim(code, j, src);
            return start_line.max(code[close].line);
        }
        if r == ";" {
            return start_line.max(code[j].line);
        }
    }
    start_line
}

fn count_lines_facts(s: &str) -> u32 {
    if s.is_empty() {
        return 0;
    }
    let nls = count_newlines(s.as_bytes());
    nls + u32::from(!s.ends_with('\n'))
}

fn normalize_text(raw: &[u8], is_wgsl: bool) -> Result<(String, &'static str), (&'static str, String)> {
    if is_wgsl {
        if raw.contains(&0) {
            return Err(("nul-byte", String::new()));
        }
        let s = std::str::from_utf8(raw).map_err(|_| ("invalid-utf8", String::new()))?;
        let had_bom = s.starts_with('\u{feff}');
        let s = s.strip_prefix('\u{feff}').unwrap_or(s);
        let had_cr = s.as_bytes().contains(&b'\r');
        if !had_bom && !had_cr {
            return Ok((s.to_string(), "utf8-lf"));
        }
        let norm = s.replace("\r\n", "\n").replace('\r', "\n");
        return Ok((norm, "utf8-sig-lf"));
    }
    let valid_utf8 = std::str::from_utf8(raw).is_ok();
    let had_bom = raw.starts_with(b"\xEF\xBB\xBF");
    let had_cr = raw.contains(&b'\r');
    let text = String::from_utf8_lossy(raw);
    let mode = if valid_utf8 && !had_bom && !had_cr {
        "utf8-lf"
    } else if valid_utf8 {
        "utf8-normalized"
    } else {
        "utf8-replace-lf"
    };
    let norm = if had_cr { text.replace("\r\n", "\n").replace('\r', "\n") } else { text.into_owned() };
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
            test_integrity: Default::default(),
        });
    }

    let is_wgsl = family == FamilyKind::Wgsl;
    let skips = scan_skips(src.data, src.dialect);

    let (norm_str, decode_mode) = match normalize_text(src.data, is_wgsl) {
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
                test_integrity: Default::default(),
            });
        }
    };

    let line_count = count_lines_facts(&norm_str);

    // Test files have no production bodies. JS and Rust still supply layer requests.
    if src.role == FileRole::Test && !is_wgsl && !matches!(family, FamilyKind::Rust | FamilyKind::JsTs) {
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
            test_integrity: Default::default(),
        });
    }

    let padded = PaddedText::from_string(norm_str);
    let text = padded.as_str();
    let mut errors: Vec<ParseErrorFact> = Vec::new();
    let mut supps: Vec<DirectiveFact> = Vec::new();
    let mut imports: Vec<ImportFact> = Vec::new();
    let raw_funcs: Vec<RawFunc>;
    let end_line_code: Vec<Tok>;
    let token_count: u32;

    match family {
        FamilyKind::Rust => {
            let all_toks = lex_rust(&padded);
            let code: Vec<Tok> = all_toks.into_iter().filter(|t| t.kind != TokKind::Comment).collect();
            let prod = if src.role == FileRole::Test { Vec::new() } else { rust_production_tokens(&code, text) };
            token_count = prod.len() as u32;
            raw_funcs = extract_rust_functions(&prod, text);
            supps = extract_rust_allows(&prod, text);
            imports = extract_rust_imports(&code, &prod, text);
            end_line_code = code;
        }
        FamilyKind::Wgsl => {
            match lex_wgsl_shader_tokens(&padded) {
                Ok(toks) => {
                    let structural = filter_code_tokens(&toks, true, text, true);
                    token_count = structural.len() as u32;
                    if src.role == FileRole::Test {
                        raw_funcs = Vec::new();
                        end_line_code = Vec::new();
                    } else {
                        raw_funcs = extract_brace_functions(FamilyKind::Wgsl, &structural, text);
                        let (s, imps) = extract_wgsl_suppressions_and_imports(&toks, text);
                        supps = s;
                        imports = imps;
                        end_line_code = toks
                            .into_iter()
                            .filter(|t| !matches!(t.kind, TokKind::Comment | TokKind::Preproc))
                            .collect();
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
            if src.role == FileRole::Test {
                token_count = 0;
                raw_funcs = Vec::new();
            } else {
                token_count = code.len() as u32;
                raw_funcs = extract_brace_functions(FamilyKind::JsTs, &code, text);
                supps = extract_jsts_suppressions(&toks, text);
            }
            let (imps, jerrs) = extract_jsts_imports(text, &code, &holes, src.dialect);
            imports = imps;
            if src.role == FileRole::Test {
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
            let (s, imps) = extract_csharp_suppressions_and_imports(&toks, &all_code, text);
            supps = s;
            imports = imps;
            end_line_code = all_code;
        }
        FamilyKind::Swift | FamilyKind::Kotlin => {
            let is_swift = family == FamilyKind::Swift;
            let opts = LexOpts::for_dialect(src.dialect).unwrap();
            let (toks, _) = lex_cfamily(&padded, &opts, false);
            let code: Vec<Tok> = toks.iter().copied().filter(|t| t.kind != TokKind::Comment).collect();
            token_count = code.len() as u32;
            raw_funcs = extract_brace_functions(family, &code, text);
            let (s, imps) = extract_mobile_suppressions_and_imports(&toks, &code, text, padded.padded(), is_swift);
            supps = s;
            imports = imps;
            end_line_code = code;
        }
    }

    let mut bodies: Vec<BodyFact> = raw_funcs
        .into_iter()
        .map(|rf| {
            let end_line = compute_end_line(&end_line_code, rf.line, text);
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
                    tokens: s.norm_tokens,
                }).collect(),
            }
        })
        .collect();
    bodies.sort_by(|a, b| {
        (&a.symbol, a.start_line, a.end_line, &a.body_digest).cmp(&(&b.symbol, b.start_line, b.end_line, &b.body_digest))
    });

    supps.sort_by(|a, b| (a.line, &a.rule, &a.detail).cmp(&(b.line, &b.rule, &b.detail)));
    let mut skips_sorted = skips;
    skips_sorted.sort_by(|a, b| (&a.rule, a.line, &a.detail).cmp(&(&b.rule, b.line, &b.detail)));
    let mut directives = supps;
    directives.extend(skips_sorted);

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
        test_integrity: Default::default(),
    })
}

fn mobile_first_on_line(code: &[Tok], i: usize, src: &str) -> bool {
    i == 0 || code[i - 1].line + count_newlines(code[i - 1].raw(src).as_bytes()) < code[i].line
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

fn kotlin_path(src: &str, pad: &[u8], code: &[Tok], i: usize, wildcard: bool) -> String {
    if i + 1 >= code.len() || !mobile_same_decl_line(src, pad, code[i], code[i + 1]) {
        return String::new();
    }
    let mut j = i + 1;
    let line = code[j].line;
    let mut parts: Vec<&str> = Vec::new();
    while j < code.len() && code[j].line == line && code[j].kind == TokKind::Ident && code[j].raw(src) != "as" {
        parts.push(code[j].raw(src).trim_matches('`'));
        if j + 2 >= code.len() || code[j + 1].line != line || code[j + 1].raw(src) != "." {
            break;
        }
        j += 2;
        if wildcard && code[j].line == line && code[j].raw(src) == "*" {
            parts.push("*");
            break;
        }
    }
    parts.join(".")
}

pub(crate) fn extract_mobile_suppressions_and_imports(
    toks: &[Tok],
    code: &[Tok],
    src: &str,
    pad: &[u8],
    is_swift: bool,
) -> (Vec<DirectiveFact>, Vec<ImportFact>) {
    let mut supps = Vec::new();
    let mut imports = Vec::new();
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
                        detail: raw[k..end].trim().to_string(),
                    });
                }
                pos = end;
            }
        }
    } else {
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
            let close = match_delim(code, j + 1, src);
            if code[close].raw(src) != ")" {
                continue;
            }
            if close == code.len() - 1 {
                let mut bal = 0isize;
                for t in &code[j + 1..=close] {
                    match t.raw(src) {
                        "(" => bal += 1,
                        ")" => bal -= 1,
                        _ => {}
                    }
                }
                if bal != 0 {
                    continue;
                }
            }
            let detail: String = src[code[j + 1].end..code[close].start]
                .trim()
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
    for (i, &tok) in code.iter().enumerate() {
        if tok.raw(src) != "import" || i + 1 >= code.len() {
            continue;
        }
        let testable = is_swift
            && i >= 2
            && code[i - 2].raw(src) == "@"
            && code[i - 1].raw(src) == "testable"
            && code[i - 2].line == tok.line
            && code[i - 1].line == tok.line;
        if !testable && !mobile_first_on_line(code, i, src) {
            continue;
        }
        if is_swift {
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
        } else {
            let path = kotlin_path(src, pad, code, i, true);
            if !path.is_empty() {
                imports.push(ImportFact {
                    raw_spec: path,
                    kind: "import".into(),
                    line: tok.line,
                    is_type_only: false,
                });
            }
        }
    }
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
            while j < code.len() && code[j].raw(src) != ";" {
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
