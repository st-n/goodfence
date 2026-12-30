#![forbid(unsafe_code)]

//! `_Pragma("…")` and `__pragma(…)`: what `#pragma` says, in a form that a macro can hold.
use super::lang_rules::LexOpts;
use super::lex::{PaddedText, Tok, TokKind, lex_cfamily};
use super::tokens::{delim_ends, join_cpp_splices, splice_cpp_raw};
use std::borrow::Cow;

/// One of them, with the line that would say the same.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Operator {
    pub start: usize,
    pub end: usize,
    pub line: u32,
    pub directive: String,
}

/// Whether the source can hold one. A line that goes on can tear every word.
fn may_hold(src: &str) -> bool {
    src.contains('\\') || src.contains("??/") || ["_pragma", "_Pragma", " diagnostic", "warning"].iter().any(|word| src.contains(word))
}

/// The text of a string literal, without its prefix.
fn literal(raw: &str) -> Option<String> {
    let (prefix, rest) = raw.split_once('"')?;
    let rest = rest.strip_suffix('"')?;
    if prefix.ends_with('R') {
        let (delimiter, rest) = rest.split_once('(')?;
        return Some(rest.strip_suffix(delimiter)?.strip_suffix(')')?.to_owned());
    }
    Some(rest.replace("\\\"", "\"").replace("\\\\", "\\"))
}

/// The operators of the code in `toks`, in their order. The definitions of macros are not looked into.
pub(super) fn operators(toks: &[Tok], src: &str) -> Vec<Operator> {
    if !may_hold(src) {
        return Vec::new();
    }
    let mut code = join_cpp_splices(toks, src);
    code.retain(|tok| !matches!(tok.kind, TokKind::Comment | TokKind::Preproc));
    let ends = delim_ends(&code, src);
    let raw = |i: usize| code.get(i).map_or(Cow::Borrowed(""), |tok| splice_cpp_raw(tok.raw(src)));
    let mut found = Vec::new();
    for open in 1..code.len() {
        if code[open].raw(src) != "(" {
            continue;
        }
        let Ok(close) = usize::try_from(ends[open]) else { continue };
        let name = raw(open - 1);
        let is_operator = matches!(&*name, "_Pragma" | "__pragma");
        // A macro that makes the string itself gets the bare words: `DO(GCC diagnostic ignored "-Wx")`.
        let is_argument = || match &*raw(open + 1) {
            "GCC" | "clang" => raw(open + 2) == "diagnostic",
            "warning" => raw(open + 2) == "(" && (raw(open + 4) == ":" || matches!(&*raw(open + 3), "push" | "pop")),
            _ => false,
        };
        if !is_operator && !is_argument() {
            continue;
        }
        let mut directive = String::from("#pragma ");
        let is_string = |part: usize| code[part].kind == TokKind::Str;
        for part in open + 1..close {
            let text = raw(part);
            // The compiler takes no notice of what kind of string it is.
            if matches!(&*text, "L" | "u" | "U" | "u8") && is_string(part + 1) && code[part].end == code[part + 1].start {
                continue;
            }
            match literal(&text).filter(|_| name == "_Pragma" && is_string(part)) {
                Some(text) => directive.push_str(&text),
                None => directive.extend([" ", &*text, " "]),
            }
        }
        found.push(Operator { start: code[open - 1].start, end: code[close].end, line: code[open - 1].line, directive });
    }
    found
}

/// The operators in `directive`, a `#define` that stands on `line`.
pub(super) fn operators_of_macro(directive: &str, line: u32) -> Vec<Operator> {
    if !may_hold(directive) {
        return Vec::new();
    }
    let body = splice_cpp_raw(directive);
    if !body.trim_start_matches('#').trim_start().starts_with("define") {
        return Vec::new();
    }
    let body = PaddedText::from_string(body[1..].to_owned());
    let (toks, _) = lex_cfamily(&body, &LexOpts { cpp_raw_strings: true, ..LexOpts::default_opts() }, false);
    operators(&toks, body.as_str()).into_iter().map(|operator| Operator { line, ..operator }).collect()
}
