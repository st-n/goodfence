#![forbid(unsafe_code)]

//! Every comment, directive and attribute that silences a linter or a compiler, with all codes in full.
use super::extract_rust::{attributes, holds_in_code, matcher_tokens};
use super::lang_rules::{FamilyKind, LexOpts};
use super::lex::{PaddedText, Tok, TokKind, count_newlines, lex_cfamily};
use super::lex_literals::cs_identifier;
use super::pragmas::{Operator, operators, operators_of_macro};
use super::reach::{Reach as Silenced, TO_THE_END, Tracker, lines};
use super::statements::rust_ident;
use super::tokens::{delim_ends, py_is_alnum, slice_safe, splice_cpp_raw, split_top_level_commas, strip_directive_comments};
use crate::facts_types::IgnoreFact;
use std::mem::{replace, take};

/// Whether the name stands for many codes.
fn is_group(code: &str) -> bool {
    code.contains('*')
        || matches!(code, "warnings" | "unused" | "nonstandard_style" | "future_incompatible" | "rust_2018_idioms")
        || matches!(code, "-Wall" | "-Wextra" | "-Wpedantic" | "-Weverything" | "-Wunused")
        || matches!(
            code.rsplit([':', '.']).next().unwrap_or("").to_ascii_lowercase().as_str(),
            "all" | "cargo" | "complexity" | "correctness" | "nursery" | "pedantic" | "perf" | "restriction" | "style" | "suspicious"
        )
}

/// How far a comment reaches.
#[derive(Clone, Copy, PartialEq)]
enum Reach {
    /// The line that it stands on, or the code behind it if nothing else is there.
    Line,
    /// The line that it stands on alone, also if that has no code.
    Own,
    /// The line behind, also if code stands in front of the comment.
    Next,
    Previous,
    /// The code behind the comment, on the same line or on the next one.
    Before,
    /// To the end of the file, unless a later comment has this word.
    Until(&'static str),
    File,
}

/// How the codes stand behind the word.
#[derive(Clone, Copy, PartialEq)]
enum Codes {
    Never,
    /// `(a, b)`
    Parentheses,
    /// `a, b` or `[a, b]`. Further words are a reason.
    Commas,
    /// `a, b` up to a colon, behind which a reason stands.
    Categories,
    /// `a, b`, on several lines too. The first word of each part is a rule, and what stands behind ` -- ` is a reason.
    Rules,
    /// `a b`
    Spaces,
}
use Codes::*;
use Reach::*;

type Form = (&'static str, Codes, Reach);

/// The forms of clang-tidy, which stand first.
const NOLINT_FORMS: usize = 3;

/// A longer word stands before its own beginning.
fn forms(family: FamilyKind) -> &'static [Form] {
    match family {
        FamilyKind::Cpp => &[
            ("NOLINTNEXTLINE", Parentheses, Next),
            ("NOLINTBEGIN", Parentheses, Until("NOLINTEND")),
            ("NOLINT", Parentheses, Own),
            ("cppcheck-suppress-file", Commas, File),
            ("cppcheck-suppress-begin", Commas, Until("cppcheck-suppress-end")),
            ("cppcheck-suppress-macro", Commas, Line),
            ("cppcheck-suppress", Commas, Line),
        ],
        FamilyKind::CSharp => &[
            ("ReSharper disable once", Commas, Before),
            ("ReSharper disable", Commas, Until("ReSharper restore")),
        ],
        FamilyKind::Swift => &[
            ("swiftlint:disable:next", Spaces, Next),
            ("swiftlint:disable:this", Spaces, Own),
            ("swiftlint:disable:previous", Spaces, Previous),
            ("swiftlint:disable", Spaces, Until("swiftlint:enable")),
        ],
        FamilyKind::Kotlin => &[
            ("noinspection", Commas, Before),
            ("ktlint-disable", Spaces, Own),
        ],
        FamilyKind::JsTs => &[
            ("eslint-disable-next-line", Rules, Next),
            ("eslint-disable-line", Rules, Own),
            ("eslint-disable", Rules, Until("eslint-enable")),
            ("oxlint-disable-next-line", Rules, Next),
            ("oxlint-disable-line", Rules, Own),
            ("oxlint-disable", Rules, Until("oxlint-enable")),
            ("tslint:disable-next-line", Spaces, Next),
            ("tslint:disable-line", Spaces, Own),
            ("tslint:disable", Spaces, Until("tslint:enable")),
            ("biome-ignore-all", Categories, File),
            ("biome-ignore-start", Categories, Until("biome-ignore-end")),
            ("biome-ignore", Categories, Before),
            ("deno-lint-ignore-file", Spaces, File),
            ("deno-lint-ignore", Spaces, Next),
            ("@ts-ignore", Never, Next),
            ("@ts-expect-error", Never, Next),
            ("@ts-nocheck", Never, File),
        ],
        FamilyKind::Rust | FamilyKind::Wgsl | FamilyKind::Hlsl | FamilyKind::Gdshader => &[],
    }
}

fn fact(line: u32, tool: &str, codes: Vec<String>, whole: bool) -> IgnoreFact {
    let group = codes.is_empty() || codes.iter().any(|code| is_group(code));
    IgnoreFact { line, tool: tool.into(), codes, whole, group, over: line, end: 0 }
}

/// `a, b` up to a second word without a comma, or up to one of `ends`. Reads no further, because one line can have
/// thousands of these comments. The number says where the last code ends.
fn listed(text: &str, ends: &[&str]) -> (Vec<String>, usize) {
    let (mut codes, mut word, mut is_over, mut length) = (Vec::new(), "", false, 0);
    let mut keep = |word: &str| codes.extend(Some(word.trim_end_matches(':')).filter(|code| !code.is_empty()).map(String::from));
    for (at, c) in text.char_indices() {
        if c == '\n' || ends.iter().any(|end| text[at..].starts_with(end)) {
            break;
        } else if c == ',' {
            keep(std::mem::take(&mut word));
            is_over = false;
        } else if c.is_whitespace() {
            is_over = !word.is_empty();
        } else if is_over {
            break;
        } else {
            length = at + c.len_utf8();
            word = &text[at - word.len()..length];
        }
    }
    keep(word);
    (codes, length)
}

/// Where the list of an ESLint comment ends: with the comment, or at two dashes or more with space on both sides, behind
/// which a reason stands. Reads no further, because one line can have thousands of these lists.
fn list_end(text: &str) -> usize {
    let ends = |(at, _): &(usize, &str)| {
        let rest = &text[*at..];
        let is_reason = || {
            rest.starts_with("--") && text[..*at].ends_with(char::is_whitespace)
                && rest.trim_start_matches('-').starts_with(char::is_whitespace)
        };
        rest.starts_with("*/") || is_reason()
    };
    text.match_indices(['*', '-']).find(ends).map_or(text.len(), |(at, _)| at)
}

/// The rules of a list. ESLint takes what stands between two commas for one name. Oxlint, which obeys the same comments,
/// also takes each word for one, up to the first two dashes. Whoever is silent for more counts.
fn rules(list: &str) -> Vec<String> {
    let (mut codes, mut is_over) = (Vec::new(), false);
    for part in list.split(',') {
        let mut words = part.split_whitespace();
        let alone = words.clone().nth(1).is_none();
        let seen = words.by_ref().take_while(|word| !word.starts_with("--")).filter(|_| alone || !is_over);
        let plain = seen.map(|word| word.trim_matches([':', '"', '\'']));
        let is_rule = |word: &&str| word.starts_with(|c: char| c.is_alphanumeric() || c == '@') && !word.starts_with("eslint-") && !word.starts_with("oxlint-");
        codes.extend(plain.filter(is_rule).map(String::from));
        is_over |= part.split_whitespace().any(|word| word.starts_with("--"));
    }
    codes
}

/// The rules that `/* eslint a: "off", b: [0] */` switches off for the file.
fn configured(raw: &str) -> Vec<String> {
    let Some(text) = raw.strip_prefix("/*").and_then(|text| text.trim_start().strip_prefix("eslint")) else { return Vec::new() };
    if !text.starts_with(char::is_whitespace) {
        return Vec::new();
    }
    let text = text[..list_end(text)].trim();
    let text = text.strip_prefix('{').and_then(|text| text.strip_suffix('}')).unwrap_or(text);
    let (mut depth, mut quote) = (0usize, None);
    let parts = text.split(|c: char| {
        match (quote, c) {
            (Some(open), _) => quote = quote.filter(|_| c != open),
            (None, '"' | '\'') => quote = Some(c),
            (None, '[' | '{') => depth += 1,
            (None, ']' | '}') => depth = depth.saturating_sub(1),
            _ => {}
        }
        c == ',' && depth == 0 && quote.is_none()
    });
    let plain = |text: &str| text.trim().trim_matches(['"', '\'']).to_owned();
    parts.filter_map(|part| part.split_once(':')).filter_map(|(rule, value)| {
        let level = value.trim().trim_start_matches('[').split([',', ']']).next().unwrap_or("");
        matches!(&*plain(level), "0" | "off").then(|| plain(rule))
    }).collect()
}

/// The codes behind a word that ends at `start`, and how many bytes belong to them alone. `closing` is the place of a
/// parenthesis or line end that was found before, because one line can have thousands of lists that stay open.
fn codes_after(raw: &str, start: usize, form: Codes, closing: &mut usize) -> (Vec<String>, usize) {
    let rest = &raw[start..];
    let list = rest.trim_start_matches([':', ' ', '\t']);
    let (list, end) = list.strip_prefix('[').map_or((list, " --"), |list| (list, "]"));
    let ends = ["\r\n", "\n", "*/", " --", " - ", end];
    match form {
        Never => (Vec::new(), 0),
        Parentheses => {
            let Some(inside) = rest.strip_prefix('(') else { return (Vec::new(), 0) };
            if *closing <= start {
                *closing = start + 1 + inside.find([')', '\n']).unwrap_or(inside.len());
            }
            if !raw[*closing..].starts_with(')') {
                return (Vec::new(), 0);
            }
            (listed(&raw[start + 1..*closing], &[]).0, *closing + 1 - start)
        }
        Commas => {
            let (codes, length) = listed(list, &ends);
            (codes, rest.len() - list.len() + length)
        }
        // A reason follows the colon, also without a space between them.
        Categories => {
            let (codes, length) = listed(list, &[":", "\r\n", "*/", " --", " - ", end]);
            (codes, rest.len() - list.len() + length)
        }
        Rules => {
            let end = list_end(rest);
            (rules(&rest[..end]), end)
        }
        // An order inside the list is no order for the linter, and no rule either.
        Spaces => {
            let is_code = |word: &&str| !word.is_empty() && !word.starts_with("swiftlint:");
            let is_end = |at: &usize| ends.iter().any(|end| list[*at..].starts_with(end));
            let end = list.char_indices().map(|(at, _)| at).find(is_end).unwrap_or(list.len());
            let codes = list[..end].split([' ', '\t', ',']).filter(is_code).map(String::from).collect();
            (codes, rest.len() - list.len() + end)
        }
    }
}

/// The ignores that a reader has found so far, and what is silent at this place of the file.
#[derive(Default)]
struct Found {
    ignores: Vec<IgnoreFact>,
    silent: Tracker,
}

impl Found {
    /// An ignore that holds until another comment ends it.
    fn range(&mut self, line: u32, tool: &str, codes: Vec<String>) {
        self.silent.start(tool, &codes, line, self.ignores.len());
        self.ignores.push(fact(line, tool, codes, false));
    }
}

/// Whether a tool finds this word in a longer one too. `NOLINT` alone says nothing without code in front of it.
fn is_found_inside(word: &str, behind_code: bool) -> bool {
    word.starts_with("NOLINT") && (behind_code || word != "NOLINT")
}

/// Reads the comment `raw`.
fn comment(raw: &str, mut line: u32, forms: &[Form], behind_code: bool, out: &mut Found) {
    let (mut at, mut counted, mut closing) = (0, 0, 0);
    // Every word has at least three ASCII characters. A place where these do not fit needs no comparison.
    let words = forms.iter().flat_map(|form| [Some(form.0), if let Until(end) = form.2 { Some(end) } else { None }]);
    let letters = [0, 1, 2].map(|nth| {
        let both_cases = |word: &str| [word.as_bytes()[nth].to_ascii_lowercase(), word.as_bytes()[nth].to_ascii_uppercase()];
        words.clone().flatten().flat_map(both_cases).fold(0u128, |all, byte| all | 1 << byte)
    });
    let fits = |place: &[u8]| place.iter().zip(letters).all(|(byte, letters)| byte.is_ascii() && letters >> byte & 1 == 1);
    while let Some(skipped) = raw.as_bytes()[at..].windows(3).position(fits) {
        at += skipped;
        let bounded = !raw[..at].chars().next_back().is_some_and(|c| py_is_alnum(c) || c == '_' || c == '-');
        let begins = |word: &str| {
            let is_here = raw[at..].starts_with(word)
                // TypeScript reads this one in any case.
                || word == "@ts-nocheck" && raw.as_bytes()[at..].get(..word.len()).is_some_and(|text| text.eq_ignore_ascii_case(word.as_bytes()));
            is_here && (bounded || is_found_inside(word, behind_code))
        };
        let ends = |form: &&Form| matches!(form.2, Until(end) if begins(end));
        let end = forms.iter().find(ends);
        let Some(&(tool, codes, reach)) = end.or_else(|| forms.iter().find(|form| begins(form.0))) else {
            at += 1;
            continue;
        };
        let word = if let (Some(_), Until(end)) = (end, reach) { end } else { tool };
        let rest = &raw[at + word.len()..];
        let mut read = 0;
        // `NOLINTEND` and `eslint-disabled` are other words.
        // TypeScript looks at no letter behind these two.
        let is_word = matches!(word, "@ts-ignore" | "@ts-expect-error") || !rest.starts_with(|c: char| py_is_alnum(c) || c == '_' || c == '-');
        if is_word {
            line += count_newlines(&raw.as_bytes()[counted..at]);
            counted = at;
            let (codes, length) = codes_after(raw, at + word.len(), codes, &mut closing);
            read = length;
            match reach {
                // `swiftlint:enable:next` holds for one line.
                Until(_) if end.is_some() && [":next", ":this", ":previous"].iter().any(|one| rest.starts_with(one)) => {}
                Until(_) if end.is_some() => out.silent.end(tool, &codes, line),
                Until(_) => out.range(line, tool, codes),
                // As a block, the comment holds until the word that switches the rules on.
                Own if tool == "ktlint-disable" && raw.starts_with("/*") => out.range(line, tool, codes),
                _ => {
                    // Behind a second comment mark it is a comment itself, like the line that it was for.
                    let is_off = raw[..at].get(2..).map(str::trim_end).is_some_and(|front| front.ends_with("//") || front.ends_with("/*"));
                    let over = match reach {
                        _ if is_off => line,
                        Next => line + 1,
                        Previous => line.saturating_sub(1),
                        // Nothing stands behind a comment that goes on to the end of its line.
                        Before if behind_code && raw.starts_with("//") => line + 1,
                        _ => line,
                    };
                    let end = match reach {
                        _ if is_off => line + 1,
                        Own | Previous => over + 1,
                        Line if behind_code => line + 1,
                        // Behind other words it stands on code that somebody made a comment, and not above the next line.
                        Line | Before if over == line && raw[..at].contains(char::is_alphanumeric) => line + 1,
                        _ => 0,
                    };
                    out.ignores.push(IgnoreFact { over, end, ..fact(line, tool, codes, reach == File) });
                }
            }
        }
        at += word.len() + read;
    }
    if raw.starts_with("/*") && raw.contains("ktlint-enable") {
        out.silent.end("ktlint-disable", &[], line);
    }
}

/// `#pragma` of C, C++ and C#, on `line`.
fn pragma(raw: &str, line: u32, csharp: bool, out: &mut Found) {
    let raw = splice_cpp_raw(raw);
    // Most directives are `#define` and `#include`.
    if !["if", "el", "pragma", "nullable"].iter().any(|word| raw.contains(word)) {
        return;
    }
    let text = strip_directive_comments(raw.trim_start_matches('#'));
    let text = text.replace(['(', ')', ',', ':'], " ").replace(';', " ; ");
    let parts: Vec<&str> = text.split_whitespace().collect();
    let words: Vec<&str> = parts.iter().copied().filter(|word| *word != ";").collect();
    out.silent.ifs.read(&words);
    if csharp || !words.starts_with(&["pragma", "warning"]) {
        return order(&words, line, csharp, out);
    }
    // One directive can give several orders: `warning(once: 1; disable: 2)`.
    for (at, part) in parts.split(|word| *word == ";").enumerate() {
        let start = if at == 0 { &[] } else { &words[..2] };
        order(&[start, part].concat(), line, csharp, out);
    }
}

/// One order of a directive to a compiler.
fn order(words: &[&str], line: u32, csharp: bool, out: &mut Found) {
    let codes = |from: usize| {
        let list = words[from..].iter().take_while(|w| !matches!(**w, "default" | "error" | "once" | "enable"));
        list.map(|w| w.trim_matches('"').to_owned()).collect::<Vec<_>>()
    };
    // Compilers keep one stack for `diagnostic` and one for `warning`.
    let silent = &mut out.silent;
    match *words {
        // The compiler of C# takes the number alone for the same code.
        ["pragma", "warning", "disable", ..] if csharp => {
            let full = |code: String| if code.bytes().all(|byte| byte.is_ascii_digit()) { format!("CS{code:0>4}") } else { code };
            out.range(line, "#pragma", codes(3).into_iter().map(full).collect());
        }
        ["pragma", "warning", "disable", ..] => out.range(line, "#pragma", codes(3)),
        ["pragma", "warning", "restore" | "enable", ..] if csharp => {
            // `0168`, `168` and `CS0168` are one code.
            let same = |code: String| {
                let number = code.trim_start_matches("CS").trim_start_matches('0').to_owned();
                // No code has the number 0, and an empty one would stand for all.
                if number.is_empty() { vec![code] } else { vec![format!("CS{number:0>4}"), format!("{number:0>4}"), number, code] }
            };
            silent.end("#pragma", &codes(3).into_iter().flat_map(same).collect::<Vec<_>>(), line);
        }
        ["nullable", "disable", ..] if csharp => {
            out.range(line, "#nullable", Vec::new());
            out.ignores.last_mut().unwrap().whole = true;
        }
        ["nullable", "restore" | "enable", ..] if csharp => silent.end("#nullable", &[], line),
        ["pragma", "warning", "suppress", ..] => out.ignores.push(fact(line, "#pragma", codes(3), false)),
        ["pragma", "warning", "push", ..] => {
            silent.push("#pragma");
            if words[3..] == ["0"] {
                out.range(line, "#pragma", Vec::new());
            }
        }
        ["pragma", "warning", "pop"] => silent.pop("#pragma", line),
        ["pragma", "warning", "default" | "error" | "once" | "enable", ..] if words.len() > 3 => silent.end("#pragma", &codes(3), line),
        ["pragma", "GCC" | "clang", "diagnostic", "ignored", ..] => out.range(line, "#pragma-diagnostic", codes(4)),
        ["pragma", "GCC" | "clang", "diagnostic", "push"] => silent.push("#pragma-diagnostic"),
        ["pragma", "GCC" | "clang", "diagnostic", "pop"] => silent.pop("#pragma-diagnostic", line),
        ["pragma", "GCC" | "clang", "diagnostic", "warning" | "error" | "fatal", _, ..] => silent.end("#pragma-diagnostic", &codes(4), line),
        ["pragma", "GCC" | "clang", "system_header", ..] => out.ignores.push(fact(line, "#pragma", Vec::new(), true)),
        _ => {}
    }
}

/// The macro says nothing where it is defined. What it leaves switched off can hold wherever it is used.
fn definition(raw: &str, line: u32, out: &mut Found) {
    let outside = take(&mut out.silent);
    for operator in operators_of_macro(raw, line) {
        pragma(&operator.directive, line, false, out);
    }
    for id in replace(&mut out.silent, outside).finish(Vec::new()).1 {
        out.ignores[id].whole = true;
    }
}

/// The string literals and names of an argument list, without `name = value`.
fn arguments(toks: &[Tok], src: &str) -> Vec<String> {
    split_top_level_commas(toks, src)
        .into_iter()
        .filter(|arg| !arg.is_empty() && arg.iter().all(|t| t.raw(src) != "="))
        .map(|arg| text(arg, src))
        .collect()
}

fn text(toks: &[Tok], src: &str) -> String {
    toks.iter().map(|t| t.raw(src)).collect::<String>().trim_matches('"').to_owned()
}

/// The names in `@Suppress("A", "B")`, which may also stand in arrays: `names = ["A", "B"]`, `*arrayOf("A")`.
fn kotlin_names(toks: &[Tok], src: &str) -> Vec<String> {
    let names = |arg: &[Tok]| {
        let from = if arg.get(1).is_some_and(|t| t.raw(src) == "=") { 2 } else { 0 };
        let arg = &arg[from + usize::from(arg.get(from).is_some_and(|t| t.raw(src) == "*"))..];
        match arg.iter().position(|t| matches!(t.raw(src), "(" | "[")) {
            Some(open) if open == 0 || arg[0].raw(src) == "arrayOf" => arguments(slice_safe(arg, open + 1, arg.len() - 1), src),
            _ => vec![text(arg, src)],
        }
    };
    split_top_level_commas(toks, src).into_iter().flat_map(names).collect()
}

/// The rule in `[SuppressMessage("category", "rule")]`. Both arguments may have their names in front, in any order.
fn csharp_rule(toks: &[Tok], src: &str) -> Vec<String> {
    let mut args = split_top_level_commas(toks, src);
    args.retain(|arg| arg.iter().all(|t| t.raw(src) != "="));
    let name = |arg: &[Tok]| arg.get(1).filter(|t| t.raw(src) == ":").map(|_| cs_identifier(arg[0].raw(src)).into_owned());
    let rule = args.iter().position(|arg| name(arg).as_deref() == Some("checkId"));
    // Without names the category stands first.
    let from = rule.unwrap_or(usize::from(args.len() > 1));
    let to = if rule.is_some() { from + 1 } else { args.len() };
    args[from..to].iter().map(|arg| csharp_value(&arg[if name(arg).is_some() { 2 } else { 0 }..], src)).collect()
}

/// `"CA1"`, `@"CA1"` and `$"CA1"` are one code. A string with anything that one of these forms reads in its own way is
/// compared as it is written.
fn csharp_value(toks: &[Tok], src: &str) -> String {
    let raw = toks.iter().map(|t| t.raw(src)).collect::<String>();
    let quoted = raw.strip_prefix(['@', '$']).unwrap_or(&raw);
    let value = quoted.strip_prefix('"').and_then(|rest| rest.strip_suffix('"'));
    let is_plain = |value: &&str| value.bytes().all(|b| (b' '..=b'~').contains(&b) && !matches!(b, b'\\' | b'"' | b'{' | b'}'));
    value.filter(is_plain).unwrap_or(&raw).to_owned()
}

/// For each token the bracket that is open around it.
fn around(ends: &[isize]) -> Vec<Option<usize>> {
    let mut open: Vec<usize> = Vec::new();
    let mut close = |i: usize| {
        while open.last().is_some_and(|last| ends[*last] <= i as isize) {
            open.pop();
        }
        let last = open.last().copied();
        open.extend(Some(i).filter(|i| ends[*i] > *i as isize));
        last
    };
    (0..ends.len()).map(&mut close).collect()
}

/// Memoized item-end walks so repeated annotations without a terminator cost linear work.
struct Behind {
    rem_gt: Vec<u32>,
    next_class: Vec<usize>,
    memo: Vec<[u32; 16]>,
}

impl Behind {
    fn new(family: FamilyKind, code: &[Tok], src: &str) -> Self {
        let n = code.len();
        let mut rem_gt = vec![0u32; n];
        let mut gt = 0u32;
        let mut next_class = if family == FamilyKind::Kotlin { vec![n; n] } else { Vec::new() };
        let mut cls = n;
        for i in (0..n).rev() {
            let r = code[i].raw(src);
            if r.starts_with('>') && !r.contains('=') {
                gt = gt.saturating_add(r.len() as u32);
            }
            rem_gt[i] = gt;
            if family == FamilyKind::Kotlin {
                if r == "class" {
                    cls = i;
                }
                next_class[i] = cls;
            }
        }
        Self { rem_gt, next_class, memo: vec![[0u32; 16]; n] }
    }

    /// The first line behind the item that begins at `from`. An item without an end goes on to the end of the file.
    fn end(&mut self, family: FamilyKind, code: &[Tok], ends: &[isize], from: usize, src: &str) -> u32 {
        let raw = |i: usize| code.get(i).map_or("", |tok| tok.raw(src));
        let is_word = |raw: &str| raw.starts_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '`' | '"' | '\''));
        let last_line = |i: usize| code[i].line + count_newlines(raw(i).as_bytes());
        let fill = |memo: &mut [[u32; 16]], path: &[(usize, usize)], res: u32| -> u32 {
            for &(idx, st) in path {
                memo[idx][st] = res;
            }
            res
        };
        // Whether a value has begun, whose braces end nothing, and a declaration, whose commas end nothing.
        let (mut value, mut declares, mut saw_class, mut never_zero, mut angles, mut i) =
            (false, false, false, false, 0u32, from);
        let mut path: Vec<(usize, usize)> = Vec::new();
        while i < code.len() {
            if !never_zero && angles > self.rem_gt[i] {
                never_zero = true;
            }
            if i >= from + 4 && (angles == 0 || never_zero) {
                let st = usize::from(value)
                    | (usize::from(declares) << 1)
                    | (usize::from(saw_class) << 2)
                    | (usize::from(never_zero) << 3);
                let cached = self.memo[i][st];
                if cached != 0 {
                    return fill(&mut self.memo, &path, cached);
                }
                path.push((i, st));
            }
            let step_start = i;
            match raw(i) {
                open @ ("{" | "(" | "[") => {
                    let Ok(close) = usize::try_from(ends[i]) else { return fill(&mut self.memo, &path, TO_THE_END) };
                    i = close;
                    if open == "{" && !value && !matches!(raw(i + 1), "=" | "." | "?" | "else" | "catch" | "finally") {
                        return fill(&mut self.memo, &path, last_line(i) + 1);
                    }
                }
                "}" | ")" | "]" => return fill(&mut self.memo, &path, last_line(i.saturating_sub(1).max(from)) + 1),
                ";" => return fill(&mut self.memo, &path, code[i].line + 1),
                "," if !never_zero && angles == 0 && !declares => return fill(&mut self.memo, &path, code[i].line + 1),
                "<" if !never_zero => angles += 1,
                more if !never_zero && more.starts_with('>') && !more.contains('=') => {
                    angles = angles.saturating_sub(more.len() as u32);
                }
                "=" if !never_zero && angles == 0 => value = true,
                "=>" if family != FamilyKind::Rust => value = true,
                "fn" | "impl" | "struct" | "enum" | "union" | "trait" | "mod" | "class" | "interface" | "object" | "record" | "fun" | "where" => declares = true,
                _ => {}
            }
            // Kotlin ends a declaration with its line, if neither side of the break goes on.
            if family == FamilyKind::Kotlin {
                saw_class |= self.next_class[step_start] <= i;
                if code.get(i + 1).is_some_and(|next| next.line > last_line(i)) {
                    let goes_on = !is_word(raw(i)) && !matches!(raw(i), "}" | ")" | "]" | "!!" | "++" | "--" | "?" | ">");
                    let next = raw(i + 1);
                    let is_joined = !is_word(next) && !matches!(next, "@" | "}" | ")" | "]" | "(" | "[") || matches!(next, "else" | "where" | "get" | "set" | "by" | "catch" | "finally" | "as");
                    let is_header = i - from < 4 && (from..=i).all(|k| is_word(raw(k)));
                    // The main constructor of a class may stand on a line of its own, with annotations.
                    let has_constructor = || code[i + 1..].iter().take_while(|tok| tok.line == code[i + 1].line).any(|tok| tok.raw(src) == "constructor");
                    let is_split = saw_class && has_constructor();
                    if !goes_on && !is_joined && !is_split && !(is_header && !value && matches!(next, "fun" | "val" | "var" | "class" | "object" | "interface")) {
                        return fill(&mut self.memo, &path, last_line(i) + 1);
                    }
                }
            }
            i += 1;
        }
        fill(&mut self.memo, &path, TO_THE_END)
    }
}

/// Keeps in `own` which tokens the ignores consist of.
fn rust_attributes(code: &[Tok], src: &str, out: &mut Vec<IgnoreFact>, own: &mut Vec<(usize, usize)>) {
    let ends = delim_ends(code, src);
    let enclosing = std::cell::LazyCell::new(|| around(&ends));
    let quoted = matcher_tokens(code, &ends, src);
    let mut depth = 0usize;
    // The attributes of one item, whose end is the same for all of them.
    let (mut run, mut last, mut walk) = (0..0, None, None);
    for (i, tok) in code.iter().enumerate() {
        match tok.raw(src) {
            "{" => depth += 1,
            "}" => depth = depth.saturating_sub(1),
            _ => {}
        }
        if quoted[i] || tok.raw(src) != "#" {
            continue;
        }
        let inner = code.get(i + 1).is_some_and(|t| t.raw(src) == "!");
        let open = i + 1 + usize::from(inner);
        if code.get(open).is_none_or(|t| t.raw(src) != "[") {
            continue;
        }
        let Ok(close) = usize::try_from(ends[open]) else { continue };
        // Other attributes of the same item may follow.
        let mut next = close + 1;
        if run.contains(&next) {
            next = run.end;
        }
        while code.get(next).is_some_and(|t| t.raw(src) == "#") && let Some(Ok(end)) = ends.get(next + 1).map(|end| usize::try_from(*end)) {
            next = end + 1;
        }
        run = close + 1..next;
        let items = attributes(slice_safe(code, open + 1, close), src, |predicate| holds_in_code(predicate, src));
        if items.iter().all(|item| matches!(rust_ident(item[0], src), "allow" | "expect")) {
            own.push((i, close));
        }
        for item in items {
            let name = rust_ident(item[0], src);
            if matches!(name, "allow" | "expect") && item.get(1).is_some_and(|t| t.raw(src) == "(") {
                let codes = arguments(slice_safe(item, 2, item.len() - 1), src);
                if !codes.is_empty() {
                    let over = code.get(next).map_or(item[0].line, |t| t.line);
                    // Inside of its braces it holds for all of them.
                    let end = match inner.then(|| enclosing[i]).flatten() {
                        Some(open) => code[ends[open] as usize].line + 1,
                        _ => match last {
                            Some((from, end)) if from == next => end,
                            _ => {
                                let end = walk
                                    .get_or_insert_with(|| Behind::new(FamilyKind::Rust, code, src))
                                    .end(FamilyKind::Rust, code, &ends, next, src);
                                last.insert((next, end)).1
                            }
                        },
                    };
                    out.push(IgnoreFact { over, end, ..fact(item[0].line, name, codes, inner && depth == 0) });
                }
            }
        }
    }
}

/// `@Suppress(...)` of Kotlin, `[SuppressMessage(...)]` of C# and `@diagnostic(off, ...)` of WGSL.
fn annotations(family: FamilyKind, code: &[Tok], src: &str, out: &mut Vec<IgnoreFact>, own: &mut Vec<(usize, usize)>) {
    let names: &[&str] = match family {
        FamilyKind::Kotlin => &["Suppress", "SuppressWarnings", "SuppressLint"],
        FamilyKind::CSharp => &[
            "SuppressMessage", "SuppressMessageAttribute", "UnconditionalSuppressMessage",
            "UnconditionalSuppressMessageAttribute",
        ],
        FamilyKind::Cpp => &["suppress"],
        FamilyKind::Wgsl => &["diagnostic"],
        _ => return,
    };
    let raw = |i: usize| code.get(i).map_or("", |t| t.raw(src));
    let ends = delim_ends(code, src);
    let around = around(&ends);
    let mut inside = 0;
    let (mut run, mut last, mut walk) = (0..0, None, None);
    for i in 1..code.len() {
        if i < inside || raw(i + 1) != "(" {
            continue;
        }
        // C# may write a name as `@SuppressMessage` or with `\u0053`, Kotlin between backticks.
        let name = if family == FamilyKind::CSharp { cs_identifier(raw(i)) } else { raw(i).trim_matches('`').into() };
        if !names.contains(&&*name) {
            continue;
        }
        // The names in front: `@file:`, `[assembly: System.Diagnostics.CodeAnalysis.`, `[[gsl::`.
        let mut first = i;
        while first > 0 && matches!(raw(first - 1), "." | "::") {
            first = first.saturating_sub(2);
        }
        let list = around[i].filter(|open| raw(*open) == "[");
        // Kotlin may have several in brackets, and then the `@` and the target stand in front of these.
        let is_listed = family == FamilyKind::Kotlin && !matches!(raw(first.wrapping_sub(1)), "@" | ":");
        let head = list.filter(|_| is_listed).unwrap_or(first);
        let target = if raw(head.wrapping_sub(1)) == ":" { raw(head.wrapping_sub(2)) } else { "" };
        // In a list the target stands in front of the first one and holds for all.
        let scope = list.filter(|open| raw(open + 2) == ":").map_or(target, |open| raw(open + 1));
        let before = raw(head.wrapping_sub(if target.is_empty() { 1 } else { 3 }));
        let opens = match family {
            FamilyKind::Kotlin => before == "@",
            FamilyKind::CSharp => matches!(before, "[" | ","),
            FamilyKind::Wgsl => before == "@" && raw(i + 2) == "off",
            _ => before == "[" && raw(first) == "gsl",
        };
        let Ok(close) = usize::try_from(ends[i + 1]) else { continue };
        if !opens {
            continue;
        }
        // The arguments hold no other annotation of their own.
        inside = close;
        let args = slice_safe(code, i + 2, close);
        let codes = match family {
            FamilyKind::Kotlin => kotlin_names(args, src),
            FamilyKind::CSharp => csharp_rule(args, src),
            FamilyKind::Wgsl => arguments(slice_safe(args, 2, args.len()), src),
            _ => arguments(args, src),
        };
        // With the `@` or the brackets, if they hold nothing else.
        let before_target = if target.is_empty() { 0 } else { 2 };
        let (mut from, mut to) = (first - if head == first { before_target } else { 0 }, close);
        while from > 0 && (raw(from - 1) == "@" || raw(from - 1) == "[" && raw(to + 1) == "]") {
            to += usize::from(raw(from - 1) == "[");
            from -= 1;
            if from == head && head != first {
                from -= before_target;
            }
        }
        own.push((from, to));
        // Behind the brackets, and behind other annotations of the same item.
        let mut next = list.map_or(close, |open| ends[open] as usize) + 1;
        let first = next;
        if run.contains(&next) {
            next = run.end;
        }
        loop {
            let begin = match raw(next) {
                "]" => next,
                "[" => next,
                "@" => next + 1 + usize::from(raw(next + 2) == "("),
                _ => break,
            };
            next = ends.get(begin).and_then(|end| usize::try_from(*end).ok()).unwrap_or(begin) + 1;
        }
        run = first..next;
        let over = code.get(next).map_or(code[i].line, |t| t.line);
        let end = match last {
            Some((from, end)) if from == next => end,
            _ => {
                let end = walk
                    .get_or_insert_with(|| Behind::new(family, code, src))
                    .end(family, code, &ends, next, src);
                last.insert((next, end)).1
            }
        };
        out.push(IgnoreFact { over, end, ..fact(code[i].line, &name, codes, matches!(&*cs_identifier(scope), "file" | "assembly" | "module")) });
    }
}

/// `diagnostic(off, a.b);` holds for the file. Inside of brackets or of a value the word is a name.
fn wgsl_directives(code: &[Tok], src: &str, out: &mut Vec<IgnoreFact>) {
    let raw = |i: usize| code.get(i).map_or("", |t| t.raw(src));
    for (i, around) in around(&delim_ends(code, src)).into_iter().enumerate() {
        let begins = around.is_none() && matches!(raw(i.wrapping_sub(1)), "" | ";" | "}");
        if begins && raw(i) == "diagnostic" && raw(i + 1) == "(" && raw(i + 2) == "off" && raw(i + 3) == "," {
            let name: String = (i + 4..code.len()).map(raw).take_while(|r| !matches!(*r, ")" | ",")).collect();
            out.push(fact(code[i].line, "diagnostic", vec![name], true));
        }
    }
}

/// `toks` has everything, `code` neither comments nor directives.
pub(super) fn ignores(family: FamilyKind, toks: &[Tok], code: &[Tok], src: &str) -> (Vec<IgnoreFact>, Silenced) {
    let mut found = Found::default();
    let forms = forms(family);
    // The last line that has code so far.
    let mut code_line = 0;
    let operators = if family == FamilyKind::Cpp { operators(toks, src) } else { Vec::new() };
    // An operator is no code, just as a directive is none.
    let (mut inside, mut to) = (operators.iter().peekable(), 0);
    let plain: Vec<&Tok> = code.iter().filter(|tok| {
        while let Some(operator) = inside.next_if(|operator| operator.start <= tok.start) {
            to = operator.end.max(to);
        }
        tok.start >= to
    }).collect();
    let mut before = operators.iter().peekable();
    for &tok in toks {
        while let Some(Operator { start, line, directive, .. }) = before.next_if(|operator| operator.start <= tok.start) {
            let (left, right) = plain.split_at(plain.partition_point(|tok| tok.start < *start));
            found.silent.beside = (left.last().is_some_and(|tok| tok.line == *line), right.first().is_some_and(|tok| tok.line == *line));
            pragma(directive, *line, false, &mut found);
            found.silent.beside = (false, false);
        }
        match tok.kind {
            TokKind::Comment => {
                let raw = tok.raw(src);
                if family == FamilyKind::JsTs {
                    // The linters end and begin at the word itself, so code on its line is silent up to there or from there.
                    let follows = plain.get(plain.partition_point(|next| next.start < tok.start)).is_some_and(|next| next.line == tok.line);
                    found.silent.beside = (code_line == tok.line, follows);
                }
                comment(raw, tok.line, forms, code_line == tok.line, &mut found);
                found.silent.beside = (false, false);
                let rules = if family == FamilyKind::JsTs { configured(raw) } else { Vec::new() };
                if !rules.is_empty() {
                    found.ignores.push(fact(tok.line, "eslint", rules, true));
                }
            }
            TokKind::Preproc if matches!(family, FamilyKind::Cpp | FamilyKind::CSharp | FamilyKind::Hlsl) => {
                pragma(tok.raw(src), tok.line, family == FamilyKind::CSharp, &mut found);
                if family == FamilyKind::Cpp {
                    definition(tok.raw(src), tok.line, &mut found);
                }
                // A directive has its comment inside, and none begins without a slash.
                if tok.raw(src).contains('/') {
                    let inside = PaddedText::from_string(tok.raw(src)[1..].to_string());
                    let (parts, _) = lex_cfamily(&inside, &LexOpts::default_opts(), false);
                    for part in parts.iter().filter(|t| t.kind == TokKind::Comment) {
                        comment(part.raw(inside.as_str()), tok.line + part.line - 1, forms, true, &mut found);
                    }
                }
            }
            // clang-tidy looks for the word in the whole line, and does not know what a string is.
            TokKind::Str if family == FamilyKind::Cpp && tok.raw(src).contains("NOLINT") => {
                comment(tok.raw(src), tok.line, &forms[..NOLINT_FORMS], true, &mut found);
            }
            _ => {}
        }
        if !matches!(tok.kind, TokKind::Comment) {
            code_line = tok.line + count_newlines(tok.raw(src).as_bytes());
        }
    }
    let Found { ignores: mut out, silent } = found;
    // An `#include` that comes to stand inside brings all of its code along.
    let brings = |tok: &&Tok| tok.kind == TokKind::Preproc && tok.raw(src)[1..].trim_start().split(|c: char| !c.is_alphabetic()).next().is_some_and(|word| matches!(word, "include" | "import" | "define"));
    let mut own = Vec::new();
    if family == FamilyKind::Wgsl {
        wgsl_directives(code, src, &mut out);
    }
    match family {
        FamilyKind::Rust => rust_attributes(code, src, &mut out, &mut own),
        _ => annotations(family, code, src, &mut out, &mut own),
    }
    // An ignore is no code. The line below or behind it stays the same line without it.
    let is_own = |tok: &Tok| own.get(own.partition_point(|(_, to)| code[*to].start < tok.start)).is_some_and(|(from, _)| code[*from].start <= tok.start);
    let mut all: Vec<&Tok> = plain.into_iter().filter(|tok| !is_own(tok)).chain(toks.iter().filter(brings)).collect();
    all.sort_by_key(|tok| tok.start);
    let (reach, open) = silent.finish(lines(all.into_iter().map(|tok| (tok.line, tok.raw(src)))));
    for id in open {
        out[id].whole = true;
    }
    out.sort_by_key(|i| i.line);
    (out, reach)
}

#[cfg(test)]
mod tests {
    use super::super::lex::lex_rust;
    use super::*;
    use crate::facts_types::LangDialect as D;

    fn read(family: FamilyKind, dialect: D, src: &str) -> String {
        let text = PaddedText::from_string(src.to_owned());
        let toks = match family {
            FamilyKind::Rust => lex_rust(&text),
            _ => lex_cfamily(&text, &LexOpts::for_dialect(dialect).unwrap(), false).0,
        };
        let code: Vec<Tok> =
            toks.iter().copied().filter(|t| !matches!(t.kind, TokKind::Comment | TokKind::Preproc)).collect();
        let one = |i: &IgnoreFact| format!("{}{}{}", i.line, if i.reach() > 0 { " wide " } else { " " }, i.codes.join(","));
        ignores(family, &toks, &code, src).0.iter().map(one).collect::<Vec<_>>().join("; ")
    }

    #[test]
    fn every_form_gives_its_codes_and_its_reach() {
        let long: Vec<String> = (0..20).map(|n| format!("RULE_{n}")).collect();
        let list = long.join(", ");
        for (family, dialect, src, expected) in [
            (FamilyKind::Cpp, D::Cpp, "int a; // NOLINT\nint b; // NOLINT(x-y, z)\n", "1 wide ; 2 x-y,z"),
            (FamilyKind::Cpp, D::Cpp, "// NOLINTBEGIN(a)\nint b;\n// NOLINTEND(a)\n", "1 a"),
            (FamilyKind::Cpp, D::Cpp, "// NOLINTBEGIN(a)\nint b;\n", "1 wide a"),
            (FamilyKind::Cpp, D::Cpp, "// NOLINTBEGIN(a)\nint b;\n// NOLINTBEGIN(c)\n// NOLINTEND(c)\n", "1 wide a; 3 c"),
            // Behind a lone carriage return there is code again, for the compiler and for the reader.
            (FamilyKind::CSharp, D::CSharp, "// ok\r[assembly: SuppressMessage(\"c\", \"CA1\")]\n", "1 wide CA1"),
            (FamilyKind::Cpp, D::Cpp, "// ok\r[[gsl::suppress(\"x\")]] int c;\n", "1 x"),
            (FamilyKind::Cpp, D::Cpp, "int a; // NOLINT(*)\n// XNOLINT NOLINTED\n", "1 wide *"),
            // An order inside the list of another one is a part of its code, for the tools too.
            (FamilyKind::Cpp, D::Cpp, "int a; // NOLINT(aNOLINT(b) NOLINT(c)\n// cppcheck-suppress a.cppcheck-suppress b\n", "1 aNOLINT(b; 1 c; 2 a.cppcheck-suppress"),
            (FamilyKind::Cpp, D::Cpp, "int a; // NOLINT(a\n/* NOLINTNEXTLINE(b\n) NOLINTNEXTLINE(c) */\n", "1 wide ; 2 wide ; 3 c"),
            (FamilyKind::Cpp, D::Cpp, "// cppcheck-suppress [a, b]\n// cppcheck-suppress c why\n", "1 a,b; 2 c"),
            (FamilyKind::Cpp, D::Cpp, "#pragma GCC diagnostic ignored \"-Wshadow\"\n", "1 wide -Wshadow"),
            (FamilyKind::Cpp, D::Cpp, "#pragma GCC diagnostic push\n#pragma GCC diagnostic ignored \"-Wshadow\"\n#pragma GCC diagnostic pop\n", "2 -Wshadow"),
            // Each form that a macro can hold is read as the directive.
            (FamilyKind::Cpp, D::Cpp, "_Pragma(\"GCC diagnostic ignored \\\"-Wshadow\\\"\")\n", "1 wide -Wshadow"),
            (FamilyKind::Cpp, D::C, "int a;\n_Pragma /* b */ (L\"clang diagnostic \" \"ignored \\\"-Wa\\\"\") int c;\n", "2 wide -Wa"),
            (FamilyKind::Cpp, D::Cpp, "_Pragma(R\"x(GCC diagnostic ignored \"-Wa\")x\")\n_Pra\\\ngma(\"GCC diag\\\nnostic ignored \\\"-Wb\\\"\")\n", "1 wide -Wa; 2 wide -Wb"),
            (FamilyKind::Cpp, D::Cpp, "_Pragma(\"GCC diagnostic push\") _Pragma(\"GCC diagnostic ignored \\\"-Wa\\\"\")\nint b;\n#pragma GCC diagnostic pop\n", "1 -Wa"),
            (FamilyKind::Cpp, D::Cpp, "__pragma(warning(push)) __pragma(warning(disable: 4996 4244))\nint b;\n__pragma(warning(pop))\n__pragma(warning(suppress: 1))\n", "1 4996,4244; 4 1"),
            (FamilyKind::Cpp, D::Cpp, "__pragma(warning(disable: 4996))\n", "1 wide 4996"),
            (FamilyKind::Cpp, D::Cpp, "f(_Pragma, \"GCC diagnostic ignored\"); warning(disable); // _Pragma(\"GCC diagnostic ignored \\\"-Wa\\\"\")\nauto s = \"__pragma(warning(disable: 1))\";\n", ""),
            // A macro that makes the string gets the words as they are.
            (FamilyKind::Cpp, D::Cpp, "#define DO(x) _Pragma(#x)\nDO(GCC diagnostic ignored \"-Wa\")\nDO(warning(disable: 1))\n", "2 wide -Wa; 3 wide 1"),
            (FamilyKind::Cpp, D::Cpp, "#define A(x) _Pragma(\"GCC diagnostic push\") \\\n  _Pragma(\"GCC diagnostic ignored \\\"-Wa\\\"\") x _Pragma(\"GCC diagnostic pop\")\n", "1 -Wa"),
            // The end in another macro is not the end of this one, and none of the directive.
            (FamilyKind::Cpp, D::Cpp, "#pragma GCC diagnostic push\n#pragma GCC diagnostic ignored \"-Wa\"\n#define B __pragma(warning(disable: 1))\n#define E __pragma(warning(pop)) _Pragma(\"GCC diagnostic pop\")\n", "2 wide -Wa; 3 wide 1"),
            (FamilyKind::Cpp, D::Cpp, "#pragma warning(disable: 4996 4244)\n#pragma warning(push, 0)\n", "1 wide 4996,4244; 2 wide "),
            (FamilyKind::Cpp, D::Cpp, "#pragma warning(once: 1; disable: 4996 4244; suppress: 2)\n#pragma warning(;;)\n", "1 wide 4996,4244; 1 2"),
            (FamilyKind::Cpp, D::Cpp, "#include <a> // NOLINT(b)\n[[gsl::suppress(\"x\")]] int c;\n", "1 b; 2 x"),
            (FamilyKind::CSharp, D::CSharp, "#pragma warning disable\n#pragma warning disable CS1, CS2 // why\n", "1 wide ; 2 wide CS1,CS2"),
            (FamilyKind::CSharp, D::CSharp, "[A, SuppressMessage(\"c\", \"CA1:x\", Justification = \"j\")] class B {}\n", "1 CA1:x"),
            (FamilyKind::CSharp, D::CSharp, "[assembly: System.X.SuppressMessage(\"c\", \"CA1\")]\n#nullable disable\n", "1 wide CA1; 2 wide "),
            (FamilyKind::CSharp, D::CSharp, "[assembly: A(1), B, SuppressMessage(\"c\", \"CA1\")]\n[return: A, SuppressMessage(\"c\", \"CA2\")] int f() {}\n", "1 wide CA1; 2 CA2"),
            (FamilyKind::CSharp, D::CSharp, "[@SuppressMessage(\"c\", \"CA1\")] class B {}\n[return: \\u0053uppressMessage(\"c\", \"CA2\")] int f() {}\n", "1 CA1; 2 CA2"),
            (FamilyKind::CSharp, D::CSharp, "// ReSharper disable once A\n// ReSharper disable B\n", "1 A; 2 wide B"),
            (FamilyKind::Wgsl, D::Wgsl, "enable f16;\ndiagnostic(off, a.b);\n@diagnostic(off, c,) @fragment fn f() {}\n@diagnostic(error, d) fn g() {}\n", "2 wide a.b; 3 c"),
            // Inside of a function or a value no compiler reads the word as a directive.
            (FamilyKind::Wgsl, D::Wgsl, "const a = diagnostic(off, x);\nconst b = c.diagnostic(off, x);\nfn f() { diagnostic(off, x);\ndiagnostic(off, x); return diagnostic(off, x); }\n", ""),
            // An opening bracket without an end hides nothing behind it.
            (FamilyKind::Wgsl, D::Wgsl, "#ifdef A\nfn f() {\n#else\nfn f(a: i32) {\n#endif\n}\ndiagnostic(off, x);\n", "7 wide x"),
            (FamilyKind::Swift, D::Swift, "// swiftlint:disable:next a b\n// swiftlint:disable a - why\n", "1 a,b; 2 wide a"),
            // The linter reads on to the end, and its own command is no rule.
            (FamilyKind::Swift, D::Swift, "// swiftlint:disable a swiftlint:enable b\n", "1 wide a,b"),
            // The second order is only a word of the first one. Oxlint obeys the rule behind it.
            (FamilyKind::JsTs, D::TypeScript, "// eslint-disable-line a, b eslint-disable-line c\n// eslint-disable-line a - --\n", "1 a,b,c; 2 a"),
            (FamilyKind::JsTs, D::TypeScript, "// eslint-disable-line a why, 'b' --- c, d\n/* eslint-disable a,\n b */\n", "1 a,why,b; 2 wide a,b"),
            (FamilyKind::JsTs, D::TypeScript, "/* eslint a: 0, 'b/c': [\"off\", {d: 0}], e: 1, f: \"error\" -- g: 0 */\n/* eslint {\"h\": \"off\"} */\n// eslint i: 0\n", "1 wide a,b/c; 2 wide h"),
            (FamilyKind::JsTs, D::TypeScript, "// @ts-ignored\n// @ts-expect-error-now\n// @TS-NoCheck\n// @ts-nochecked\n", "1 wide ; 2 wide ; 3 wide "),
            (FamilyKind::Cpp, D::Cpp, "int a; // XNOLINT(b)\n// XNOLINTNEXTLINE(c)\nauto d = \"NOLINT(e)\"; auto f = \"nolint\";\n", "1 b; 2 c; 3 e"),
            (FamilyKind::Kotlin, D::Kotlin, "@Suppress(\"A\", \"B\") fun f() {}\n@file:Suppress(\"C\")\n", "1 A,B; 2 wide C"),
            (FamilyKind::Kotlin, D::Kotlin, "@Suppress(\"detekt:all\") fun f() {}\n@Suppress(\"detekt.style\", \"style:A\") fun g() {}\n@Suppress(\"style.A\") fun h() {}\n", "1 wide detekt:all; 2 wide detekt.style,style:A; 3 style.A"),
            (FamilyKind::JsTs, D::TypeScript, "// eslint-disable-next-line a/b, c -- why\n/* eslint-disable d */\n// @ts-ignore\n", "1 a/b,c; 2 wide d; 3 wide "),
            (FamilyKind::Rust, D::Rust, "#![allow(a)]\n#[allow(b, clippy::c, reason = \"r\")] fn f() { #![allow(d)] }\n#[cfg_attr(x, expect(clippy::all))] fn g() {}\n", "1 wide a; 2 b,clippy::c; 2 d; 3 wide clippy::all"),
            (FamilyKind::Kotlin, D::Kotlin, "val a = \"// noinspection x\" // noinspection y\nfun Suppress(a: Int) = f(Suppress(1))\n", "1 y"),
            // Names in arrays are names like all others.
            (FamilyKind::Kotlin, D::Kotlin, "@Suppress(names = [\"A\", \"B\"]) fun f() {}\n@Suppress(*arrayOf(\"A\"), \"ALL\") fun g() {}\n", "1 A,B; 2 wide A,ALL"),
            (FamilyKind::Kotlin, D::Kotlin, "@SuppressWarnings(value = [\"A\", \"B\"]) fun f() {}\n@Suppress(\"A\", N.X) fun g() {}\n", "1 A,B; 2 A,N.X"),
            // An index is no list of annotations.
            (FamilyKind::Kotlin, D::Kotlin, "fun f(m: Map<String, Int>) = m[Suppress(\"k\")] + g(a = [Suppress(\"k\")])\n", ""),
            (FamilyKind::Kotlin, D::Kotlin, "@file:[Suppress(\"A\")]\npackage p\n@[JvmStatic Suppress(\"B\")] fun f() {}\n@get:[Suppress(\"C\")] val a = 1\n", "1 wide A; 3 B; 4 C"),
            (FamilyKind::CSharp, D::CSharp, "[SuppressMessage(checkId: \"CA1\", category: \"c\")] class B {}\n[SuppressMessage(category: \"c\", \"CA2\", Justification = \"j\")] class C {}\n", "1 CA1; 2 CA2"),
            (FamilyKind::CSharp, D::CSharp, "#pragma warning disable CS0168\nclass A {}\n#pragma warning restore 0\n", "1 wide CS0168"),
            (FamilyKind::CSharp, D::CSharp, "#pragma warning disable CS0168\nclass A {}\n#pragma warning restore 168\n", "1 CS0168"),
        ] {
            assert_eq!(read(family, dialect, src), expected, "{src}");
        }
        assert_eq!(read(FamilyKind::Kotlin, D::Kotlin, &format!("// noinspection {list}\n")), format!("1 {}", long.join(",")));
    }
}
