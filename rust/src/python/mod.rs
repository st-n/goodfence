#![forbid(unsafe_code)]

//! Stateless Python extractor. Only the goodfence/2 detector is supported.
//!
//! Import requests hold a dotted name or "MODULE import CHILD", including
//! leading relative dots. Sites in type-checking blocks are marked separately.
//! The resolver supplies package names for suppressions and parse-skipped
//! errors (line 0 denotes no line). Skip details are symbol, NUL, snippet.
//! Each seed is a statement's eight-byte key in big-endian order.
pub(crate) mod active;
mod callee;
mod decode;
mod digest;
mod directives;
mod expression;
mod extract;
mod ignores;
mod index;
pub(crate) mod portable;
mod tokenize;
pub(crate) mod xid;

use crate::facts_types::{
    DirectiveFact, FileFacts, FileRole, LangDialect, PaddedSource, ParseErrorFact,
};
use crate::types::{ErrorKind, FenceError, FenceResult};
pub use decode::decode_cookie;
use sha2::{Digest, Sha256};
use std::borrow::Cow;

pub fn extract_python_v2(src: &PaddedSource<'_>) -> FenceResult<FileFacts> {
    extract_python(src, "goodfence/2")
}

/// The text with one kind of line end, and its encoding if the file names one.
fn decoded(data: &[u8]) -> (Option<String>, Cow<'_, str>) {
    let cookie = decode_cookie(data);
    let raw = match &cookie {
        Some((label, text)) if !label.starts_with("utf-8") => text.clone(),
        _ => String::from_utf8_lossy(data),
    };
    let text = if raw.contains('\r') { raw.replace("\r\n", "\n").replace('\r', "\n").into() } else { raw };
    (cookie.map(|cookie| cookie.0), text)
}

pub fn extract_python(src: &PaddedSource<'_>, detector: &str) -> FenceResult<FileFacts> {
    if detector != "goodfence/2" || src.dialect != LangDialect::Python2 {
        return Err(FenceError::new(
            ErrorKind::UnsupportedOnPlatform,
            "goodfence-detector-migration",
            "native Python requires goodfence/2",
        ));
    }
    let (label, text) = decoded(src.data);
    let mut facts = FileFacts {
        raw_path: src.raw_path.into(),
        content_sha256: digest::hex(&Sha256::digest(src.data)),
        dialect: src.dialect,
        role: src.role,
        decode_mode: label.unwrap_or_else(|| "utf-8-replace".into()),
        line_count: text.split_terminator('\n').count() as u32,
        token_count: 0,
        bodies: vec![],
        imports: vec![],
        directives: vec![],
        errors: vec![],
        ignores: vec![],
        reach: Default::default(),
        names: Default::default(),
        test_integrity: Default::default(),
    };
    let source = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let lex = tokenize::Lex::scan(source);
    // A test that code imports is read again, as code.
    if src.role != FileRole::Test {
        (facts.ignores, facts.reach) = ignores::ignores(&lex, source);
    }
    facts.reach.is_made = crate::cfamily::made::is_made(source, true);
    if src.role == FileRole::Production {
        facts.token_count = lex.tokens.iter().filter(|t| !t.kind.layout()).count() as u32;
        for &(line, comment) in &lex.comments {
            directives::suppressions(comment, line, &mut facts.directives);
        }
    }
    let mut parsed = false;
    if matches!(src.role, FileRole::Production | FileRole::Test) {
        let reach = extract::parse(&lex.tokens, source, &mut facts);
        parsed = !lex.invalid && reach.complete;
        if let Some(line) = portable::refused_line(&lex, &reach, facts.line_count) {
            let (cause, rule) = (portable::PYTHON_SYNTAX.into(), String::new());
            facts.errors.push(ParseErrorFact { cause, line, rule, detail: String::new() });
        }
        if !parsed {
            facts.imports.clear();
        }
        if !parsed || src.role == FileRole::Test {
            facts.bodies.clear();
        }
        if !parsed && src.role == FileRole::Production {
            facts.errors.push(ParseErrorFact {
                cause: "parse-skipped".into(),
                line: 0,
                rule: String::new(),
                detail: String::new(),
            });
        }
    }
    let has_bare_cr = src
        .data
        .windows(2)
        .any(|b| b[0] == b'\r' && b[1] != b'\n')
        || src.data.ends_with(b"\r");
    if has_bare_cr {
        facts.directives.push(DirectiveFact {
            kind: "skip".into(),
            rule: "goodfence-bare-cr".into(),
            line: 1,
            end_line: 0,
            detail: format!("{}\0bare carriage return", src.raw_path),
        });
    }
    match decode::decode_for_skips(src.data) {
        decode::SkipSource::UnsupportedCookie => {
            facts.directives.push(DirectiveFact {
                kind: "skip".into(),
                rule: "goodfence-test-skip-added".into(),
                line: 1,
                end_line: 0,
                detail: "Python unsupported coding cookie\0non-UTF-8 coding cookie cannot be verified for test skips".into(),
            });
        }
        decode::SkipSource::Text(skip_raw) => {
            let needs_scan = !skip_raw.is_ascii()
                || ["skip", "SkipTest", "xfail", "expectedFailure"]
                    .iter()
                    .any(|s| skip_raw.contains(s));
            if needs_scan {
                if !has_bare_cr && *skip_raw == *source {
                    directives::skips(&lex.tokens, &mut facts.directives);
                } else {
                    let (scan_src, line_map) = normalize_bare_cr(&skip_raw);
                    let mut skip_lex = tokenize::Lex::scan(&scan_src);
                    if let Some(map) = line_map {
                        for tok in &mut skip_lex.tokens {
                            tok.line = map[tok.line as usize];
                            tok.end = map[tok.end as usize];
                        }
                    }
                    if skip_lex.invalid && parsed {
                        push_tokenize_failed(&mut facts.directives);
                    } else {
                        directives::skips(&skip_lex.tokens, &mut facts.directives);
                    }
                }
            }
        }
    }
    Ok(facts)
}

fn push_tokenize_failed(out: &mut Vec<DirectiveFact>) {
    out.push(DirectiveFact {
        kind: "skip".into(),
        rule: "goodfence-test-skip-added".into(),
        line: 1,
        end_line: 0,
        detail: "Python tokenization failed\0valid Python source could not be scanned for test skips".into(),
    });
}

fn normalize_bare_cr(src: &str) -> (std::borrow::Cow<'_, str>, Option<Vec<u32>>) {
    let bytes = src.as_bytes();
    let has_bare = bytes
        .windows(2)
        .any(|b| b[0] == b'\r' && b[1] != b'\n')
        || bytes.ends_with(b"\r");
    if !has_bare {
        return (std::borrow::Cow::Borrowed(src), None);
    }
    let mut out = String::with_capacity(src.len());
    let mut map = vec![0u32, 1u32];
    let mut lf_line = 1u32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' if bytes.get(i + 1) == Some(&b'\n') => {
                out.push_str("\r\n");
                lf_line += 1;
                map.push(lf_line);
                i += 2;
            }
            b'\r' => {
                out.push('\n');
                map.push(lf_line);
                i += 1;
            }
            b'\n' => {
                out.push('\n');
                lf_line += 1;
                map.push(lf_line);
                i += 1;
            }
            _ => {
                let start = i;
                while i < bytes.len() && bytes[i] != b'\r' && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push_str(&src[start..i]);
            }
        }
    }
    (std::borrow::Cow::Owned(out), Some(map))
}

#[cfg(test)]
#[path = "../../../tests/ng/Y/native.rs"]
mod tests;
