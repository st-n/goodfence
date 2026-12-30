#![forbid(unsafe_code)]

//! Tokens and suppressions of HLSL and Godot shaders.

use super::branches::{Chain, match_conditional_directive};
use super::extract_brace::{declares_data, find_functions, may_hold_function};
use super::lang_rules::{FamilyKind, LexOpts, is_type_kw};
use super::lex::{PaddedText, Tok, TokKind, lex_cfamily};
use crate::facts_types::DirectiveFact;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeSet;
use std::ops::Range;
use std::rc::Rc;

/// Kind of the note that some places of a file may hold functions that nobody can read: a macro from another file can
/// make a function or one of its braces. It has the first of these places, the word there, and their number.
pub(crate) const UNREADABLE: &str = "unreadable";

pub(crate) fn unreadable(places: &[Tok], src: &str) -> Option<DirectiveFact> {
    let first = places.first()?;
    let word = first.raw(src).into();
    Some(DirectiveFact { kind: UNREADABLE.into(), rule: word, line: first.line, end_line: 0, detail: places.len().to_string() })
}

/// What the bytes from `\x80` to `\x9f` mean on Windows.
const WINDOWS: &str = "€\u{81}‚ƒ„…†‡ˆ‰Š‹Œ\u{8d}Ž\u{8f}\u{90}‘’“”•–—˜™š›œ\u{9d}žŸ";

/// The text of a file that is no UTF-8, with the letters of old Windows: compilers read such files, and the name of an
/// included file can have such a letter. `None` if it is UTF-8 or no text at all.
pub(crate) fn old_text(raw: &[u8]) -> Option<String> {
    let is_control = |byte: &u8| byte.is_ascii_control() && !matches!(byte, b'\t'..=b'\r');
    // The second byte of an Asian letter can be a `\`. Only some compilers join the next line to it.
    let may_join = |line: &[u8]| matches!(line.trim_ascii_end(), [.., 0x80..=0xff, b'\\']);
    // The mark of UTF-8 is no letter. As one it would hide the directive behind it.
    let raw = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    // No language writes `\xff` and no other letter of its own.
    if !raw.iter().any(|byte| matches!(byte, 0x80..=0xfe))
        || std::str::from_utf8(raw).is_ok()
        || raw.iter().any(is_control)
        || raw.split(|byte| matches!(byte, b'\r' | b'\n')).any(may_join)
    {
        return None;
    }
    Some(letters(raw))
}

/// These bytes as text, whatever they are: what is no UTF-8 stands for the letters of old Windows.
pub(crate) fn letters(raw: &[u8]) -> String {
    let windows: Vec<_> = WINDOWS.chars().collect();
    let letter = |&byte: &u8| if let 0x80..=0x9f = byte { windows[usize::from(byte - 0x80)] } else { byte.into() };
    let mut text = String::with_capacity(raw.len());
    for chunk in raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw).utf8_chunks() {
        text.push_str(chunk.valid());
        text.extend(chunk.invalid().iter().map(letter));
    }
    text
}

/// Takes out the line ends behind a backslash. Returns the text, and where in it each hidden line begins.
fn join_lines(text: &str) -> (String, Vec<usize>) {
    let mut joined = String::with_capacity(text.len());
    let mut breaks = Vec::new();
    let mut from = 0;
    for (at, _) in text.match_indices('\\') {
        let rest = text[at + 1..].trim_start_matches([' ', '\t', '\x0b', '\x0c']);
        if rest.starts_with('\n') {
            joined.push_str(&text[from..at]);
            breaks.push(joined.len());
            from = text.len() - rest.len() + 1;
        }
    }
    joined.push_str(&text[from..]);
    (joined.replace(['\x0b', '\x0c'], " "), breaks)
}

fn block_comments(text: &str) -> Vec<Range<usize>> {
    let text = PaddedText::from_string(text.to_owned());
    let opts = LexOpts { shader_numbers: true, ..LexOpts::default_opts() };
    let toks = lex_cfamily(&text, &opts, false).0.into_iter();
    toks.filter(|t| t.kind == TokKind::Comment && t.raw(text.as_str()).starts_with("/*")).map(|t| t.start..t.end).collect()
}

/// A directive goes on behind a comment of several lines, so spaces take the place of the line ends in comments.
fn unbreak_comments(text: &mut String, breaks: &mut Vec<usize>) {
    if !(text.contains('#') && text.contains("/*")) {
        return;
    }
    for comment in block_comments(text) {
        let ends: Vec<usize> = text[comment.clone()].match_indices('\n').map(|(at, _)| comment.start + at).collect();
        for at in ends {
            text.replace_range(at..at + 1, " ");
            breaks.push(at + 1);
        }
    }
}

/// The codes that `#pragma warning(disable: ..)` switches off, each once.
fn disabled_warnings(directive: &str) -> BTreeSet<String> {
    let text = PaddedText::from_string(directive.to_owned());
    let toks = lex_cfamily(&text, &LexOpts::default_opts(), false).0;
    let words: Vec<&str> = toks.iter().filter(|t| t.kind != TokKind::Comment).map(|t| t.raw(text.as_str())).collect();
    let ["#", "pragma", "warning", "(", modes @ .., ")"] = &words[..] else {
        return BTreeSet::new();
    };
    let modes = modes.split(|word| *word == ")").next().unwrap_or_default();
    let codes = modes.split(|word| *word == ";").filter_map(|mode| mode.strip_prefix(&["disable", ":"])).flatten();
    codes.filter(|code| code.bytes().all(|b| b.is_ascii_digit())).map(|code| code.to_string()).collect()
}

/// Macros in macros and calls in arguments are followed this far.
const MAX_DEPTH: usize = 32;

struct Macro {
    params: Option<Vec<String>>,
    body: Vec<Tok>,
    /// Parameters and body, to compare the definitions of two branches.
    text: String,
}

/// What a name stands for at one place of the file.
#[derive(Clone)]
enum Meaning {
    Itself,
    Macro(Rc<Macro>),
    /// It depends on a condition that this file does not decide.
    Unsure,
}

impl Meaning {
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Macro(a), Self::Macro(b)) => a.text == b.text,
            (Self::Itself, Self::Itself) | (Self::Unsure, Self::Unsure) => true,
            _ => false,
        }
    }
}

/// One `#if` … `#endif`.
struct Group {
    chain: Chain,
    outer_gone: bool,
    /// The scope before the group, and the one that its first branch leaves.
    scope: usize,
    kept: Option<usize>,
    /// How many branches the compiler may take.
    arms: usize,
    /// What the names of this branch meant before it.
    before: FxHashMap<String, Meaning>,
    /// How many of the branches gave a name a meaning, and which one.
    after: FxHashMap<String, (usize, Meaning)>,
}

/// Puts the macros of a file in place where they decide what is a function: everywhere if their brackets stay open, and
/// outside of function bodies. A body keeps its macros, because the author wrote them once and not once for each use.
struct Expander {
    text: String,
    family: FamilyKind,
    names: FxHashMap<String, Meaning>,
    /// The macros that a definition anywhere in the file lets make a function or one of its braces.
    makers: FxHashSet<String>,
    groups: Vec<Group>,
    gone: bool,
    /// Each scope has its outer one, and whether functions can stand in it.
    scopes: Vec<(usize, bool)>,
    scope: usize,
    type_head: bool,
    /// Tokens that may still be looked at, so that macros in macros end.
    budget: usize,
    out: Vec<Tok>,
    unread: Vec<Tok>,
}

impl Expander {
    fn raw(&self, tok: Tok) -> &str {
        tok.raw(&self.text)
    }

    fn meaning(&self, name: &str) -> Meaning {
        self.names.get(name).cloned().unwrap_or(Meaning::Itself)
    }

    fn give(&mut self, name: String, meaning: Meaning) {
        let old = self.names.insert(name.clone(), meaning).unwrap_or(Meaning::Itself);
        if let Some(group) = self.groups.last_mut() {
            group.before.entry(name).or_insert(old);
        }
    }

    fn end_branch(&mut self) {
        let Some(group) = self.groups.last_mut() else { return };
        if !self.gone {
            group.arms += 1;
            group.kept.get_or_insert(self.scope);
        }
        for (name, before) in std::mem::take(&mut group.before) {
            let meaning = self.names.insert(name.clone(), before).unwrap_or(Meaning::Itself);
            let (arms, known) = group.after.entry(name).or_insert_with(|| (0, meaning.clone()));
            *arms += 1;
            if !known.same(&meaning) {
                *known = Meaning::Unsure;
            }
        }
        self.scope = group.scope;
    }

    fn condition(&mut self, directive: &str, tail: &str) {
        let undefined = BTreeSet::new();
        if matches!(directive, "if" | "ifdef" | "ifndef") {
            self.groups.push(Group {
                chain: Chain::default(),
                outer_gone: self.gone,
                scope: self.scope,
                kept: None,
                arms: 0,
                before: FxHashMap::default(),
                after: FxHashMap::default(),
            });
        } else {
            self.end_branch();
        }
        if directive != "endif" {
            if let Some(group) = self.groups.last_mut() {
                self.gone = group.chain.leaves_out(directive, tail, &undefined) || group.outer_gone;
            }
            return;
        }
        let Some(mut group) = self.groups.pop() else { return };
        // Without `#else` the compiler may take none of the branches.
        group.arms += usize::from(!group.chain.leaves_out("else", "", &undefined));
        self.gone = group.outer_gone;
        self.scope = group.kept.unwrap_or(group.scope);
        for (name, (arms, meaning)) in group.after {
            let sure = arms == group.arms || meaning.same(&self.meaning(&name));
            self.give(name, if sure { meaning } else { Meaning::Unsure });
        }
    }

    fn directive(&mut self, tok: Tok) {
        let raw = self.raw(tok).to_owned();
        if let Some((directive, tail)) = match_conditional_directive(&raw) {
            return self.condition(directive, tail);
        }
        if self.gone || !(raw.contains("define") || raw.contains("undef")) {
            return;
        }
        let words = words(&raw);
        let word = |i: usize| words.get(i).map_or("", |t: &Tok| t.raw(&raw));
        match word(1) {
            "undef" => self.give(word(2).to_owned(), Meaning::Itself),
            "define" if words.len() > 2 => {
                let (mut body, mut params) = (3, None);
                let mut sure = true;
                if word(3) == "(" && words[3].start == words[2].end {
                    let close = (3..words.len()).find(|&i| word(i) == ")").unwrap_or(words.len() - 1);
                    let names = words[4..close.max(4)].split(|t| t.raw(&raw) == ",");
                    let names: Vec<_> = names.filter(|name| !name.is_empty()).collect();
                    sure = names.iter().all(|name| name.len() == 1 && name[0].kind == TokKind::Ident);
                    params = Some(names.iter().map(|name| name[0].raw(&raw).to_owned()).collect());
                    body = close + 1;
                }
                let text = (3..words.len()).map(word).collect::<Vec<_>>().join(" ");
                let shift = |t: &Tok| Tok { start: tok.start + t.start, end: tok.start + t.end, ..*t };
                let body = words[body..].iter().map(shift).collect();
                let known = Meaning::Macro(Rc::new(Macro { params, body, text }));
                self.give(word(2).to_owned(), if sure { known } else { Meaning::Unsure });
            }
            _ => {}
        }
    }

    fn spend(&mut self, tokens: usize) -> Option<()> {
        self.budget = self.budget.saturating_sub(tokens);
        (self.budget > 0).then_some(())
    }

    /// The arguments of the call that starts with a bracket, and the number of its tokens.
    fn arguments(&mut self, toks: &[Tok]) -> Option<(Vec<Vec<Tok>>, usize)> {
        let (mut depth, mut args) = (0, vec![Vec::new()]);
        for (i, &tok) in toks.iter().enumerate() {
            self.spend(1)?;
            let raw = self.raw(tok);
            if tok.kind == TokKind::Preproc || i == 0 && raw != "(" {
                return None;
            }
            depth += i32::from(raw == "(") - i32::from(raw == ")");
            match raw {
                ")" if depth == 0 => return Some((args, i + 1)),
                "," if depth == 1 => args.push(Vec::new()),
                _ if i > 0 => args.last_mut()?.push(tok),
                _ => {}
            }
        }
        None
    }

    /// What the use of a macro at the first token becomes, and how many tokens the use has.
    fn expansion(&mut self, toks: &[Tok], active: &mut Vec<String>, depth: usize) -> Option<(Vec<Tok>, usize)> {
        let first = toks[0];
        let Meaning::Macro(found) = self.meaning(self.raw(first)) else { return None };
        let name = self.raw(first).to_owned();
        if first.kind != TokKind::Ident || depth > MAX_DEPTH || active.contains(&name) {
            return None;
        }
        let (mut args, mut used) = (Vec::new(), 1);
        if let Some(params) = &found.params {
            let (given, len) = self.arguments(&toks[1..])?;
            args = given;
            used += len;
            if params.is_empty() && args[0].is_empty() {
                args.clear();
            }
            if args.len() != params.len() {
                return None;
            }
        }
        let is_paste = |this: &Self, i: usize| [i, i + 1].iter().all(|&i| found.body.get(i).is_some_and(|&t| this.raw(t) == "#"));
        let mut made: Vec<Tok> = Vec::new();
        let mut i = 0;
        while i < found.body.len() {
            let paste = is_paste(self, i);
            i += if paste { 2 } else { 0 };
            let Some(&tok) = found.body.get(i) else { break };
            let param = found.params.iter().flatten().position(|param| param == self.raw(tok));
            let mut part = param.map_or_else(|| vec![Tok { line: first.line, ..tok }], |at| args[at].clone());
            if paste {
                if let (Some(left), Some(right)) = (made.pop(), part.first_mut()) {
                    let word = self.raw(left).to_owned() + self.raw(*right);
                    self.text.push(' ');
                    let start = self.text.len();
                    self.text.push_str(&word);
                    *right = Tok { start, end: self.text.len(), ..left };
                }
            } else if param.is_some() && !is_paste(self, i + 1) {
                part = self.expand_all(&part, active, depth + 1);
            }
            self.spend(part.len() + 1)?;
            made.extend(part);
            i += 1;
        }
        active.push(name);
        let made = self.expand_all(&made, active, depth + 1);
        active.pop();
        Some((made, used))
    }

    fn expand_all(&mut self, toks: &[Tok], active: &mut Vec<String>, depth: usize) -> Vec<Tok> {
        let (mut out, mut i) = (Vec::new(), 0);
        while i < toks.len() {
            if let Some((made, used)) = self.expansion(&toks[i..], active, depth) {
                out.extend(made);
                i += used;
            } else {
                out.push(toks[i]);
                i += 1;
            }
        }
        out
    }

    fn is_balanced(&self, toks: &[Tok]) -> bool {
        let mut open = Vec::new();
        let closes = |open: &mut Vec<&str>, bracket| open.pop() == Some(bracket);
        toks.iter().all(|&tok| match self.raw(tok) {
            bracket @ ("(" | "[" | "{") => {
                open.push(bracket);
                true
            }
            ")" => closes(&mut open, "("),
            "]" => closes(&mut open, "["),
            "}" => closes(&mut open, "{"),
            _ => true,
        }) && open.is_empty()
    }

    fn put(&mut self, tok: Tok) {
        self.out.push(tok);
        let raw = tok.raw(&self.text);
        match raw {
            "{" => {
                self.scopes.push((self.scope, self.type_head && self.scopes[self.scope].1));
                self.scope = self.scopes.len() - 1;
                self.type_head = false;
            }
            "}" => {
                self.scope = self.scopes[self.scope].0;
                self.type_head = false;
            }
            // A struct can stand in front of a parameter and of the return type.
            ";" | "(" | ")" => self.type_head = false,
            _ => self.type_head |= is_type_kw(self.family, raw),
        }
    }

    fn run(&mut self, toks: &[Tok]) {
        let mut i = 0;
        while i < toks.len() {
            let tok = toks[i];
            i += 1;
            if tok.kind == TokKind::Preproc {
                self.directive(tok);
                self.out.push(tok);
                continue;
            }
            if self.gone {
                self.out.push(tok);
                continue;
            }
            let expansion = self.expansion(&toks[i - 1..], &mut Vec::new(), 0);
            let Some((made, used)) = expansion.filter(|_| self.budget > 0) else {
                let over = self.budget == 0 && matches!(self.meaning(self.raw(tok)), Meaning::Macro(_));
                let unsure = self.scopes[self.scope].1 && matches!(self.meaning(self.raw(tok)), Meaning::Unsure);
                let hides = unsure && self.makers.contains(self.raw(tok)) && !declares_data(self.raw(tok));
                if over || hides {
                    self.unread.push(tok);
                }
                if hides {
                    i += self.arguments(&toks[i..]).map_or(0, |(_, used)| used);
                    continue;
                }
                self.put(tok);
                continue;
            };
            let whole = self.is_balanced(&made);
            if whole && !self.scopes[self.scope].1 {
                self.put(tok);
                continue;
            }
            i += used - 1;
            // Its lines stand in the macro and not here, and each use would count as a copy of the others.
            if whole && made.iter().any(|&tok| self.raw(tok) == "{") {
                let found = find_functions(self.family, &made, &self.text);
                if !(found.functions.is_empty() && found.unread.is_empty()) {
                    self.unread.push(tok);
                    continue;
                }
            }
            made.into_iter().for_each(|tok| self.put(tok));
        }
    }
}

/// The names of macros whose text may hold a function or one of its braces, by itself or through other macros.
fn makers(toks: &[Tok], src: &str) -> FxHashSet<String> {
    let mut users: FxHashMap<String, Vec<String>> = FxHashMap::default();
    let mut open = Vec::new();
    for directive in toks.iter().filter(|t| t.kind == TokKind::Preproc && t.raw(src).contains("define")) {
        let raw = directive.raw(src);
        let words = words(raw);
        let [_, define, name, body @ ..] = &words[..] else { continue };
        if define.raw(raw) != "define" {
            continue;
        }
        let name = name.raw(raw);
        let braces = |brace| body.iter().filter(|t| t.raw(raw) == brace).count();
        if braces("{") != braces("}") || may_hold_function(body, raw) {
            open.push(name.to_owned());
        }
        for word in body.iter().filter(|t| t.kind == TokKind::Ident) {
            users.entry(word.raw(raw).to_owned()).or_default().push(name.to_owned());
        }
    }
    let mut found = FxHashSet::default();
    while let Some(name) = open.pop() {
        open.extend(users.remove(&name).unwrap_or_default());
        found.insert(name);
    }
    found
}

fn words(text: &str) -> Vec<Tok> {
    let opts = LexOpts { shader_numbers: true, ..LexOpts::default_opts() };
    let mut words = lex_cfamily(&PaddedText::from_string(text.to_owned()), &opts, false).0;
    words.retain(|t| t.kind != TokKind::Comment);
    words
}

/// The tokens before the branch filter, one suppression for each code that a pragma switches off, also inside `#if 0`,
/// and a note for each macro that is a whole function. A name can go on behind a backslash or come out of a macro, so
/// `text` becomes the one that the tokens point into. Their lines are those of the file.
pub fn read(text: &mut PaddedText, family: FamilyKind) -> (Vec<Tok>, Vec<DirectiveFact>) {
    let (mut joined, mut breaks) = join_lines(text.as_str());
    unbreak_comments(&mut joined, &mut breaks);
    breaks.sort_unstable();

    let opts = LexOpts { preproc_lines: true, shader_numbers: true, ..LexOpts::default_opts() };
    let mut toks = lex_cfamily(&PaddedText::from_string(joined.clone()), &opts, false).0;
    let mut hidden = 0;
    for tok in &mut toks {
        hidden += breaks[hidden..].iter().take_while(|at| **at <= tok.start).count();
        tok.line += hidden as u32;
        if tok.kind == TokKind::Preproc && tok.raw(&joined).contains("/*") {
            // Without its comments `#/**/if` is the condition that the branch filter looks for.
            for comment in block_comments(tok.raw(&joined)) {
                let blank = " ".repeat(comment.len());
                joined.replace_range(tok.start + comment.start..tok.start + comment.end, &blank);
            }
        }
    }
    toks.retain(|t| t.kind != TokKind::Comment);
    let makers = makers(&toks, &joined);
    let mut expander = Expander {
        text: joined,
        family,
        names: FxHashMap::default(),
        makers,
        groups: Vec::new(),
        gone: false,
        scopes: vec![(0, true)],
        scope: 0,
        type_head: false,
        budget: (1 << 16) + toks.len() * 16,
        out: Vec::with_capacity(toks.len()),
        unread: Vec::new(),
    };
    expander.run(&toks);
    let Expander { text: made, out: toks, unread, .. } = expander;
    *text = PaddedText::from_string(made);

    let src = text.as_str();
    let pragmas = toks.iter().filter(|t| family == FamilyKind::Hlsl && t.kind == TokKind::Preproc && t.raw(src).contains("warning"));
    let suppression = |line: u32, code: String| DirectiveFact {
        kind: "suppression".into(),
        rule: "#pragma warning".into(),
        line,
        end_line: 0,
        detail: code,
    };
    let mut hits: Vec<_> = pragmas.flat_map(|t| disabled_warnings(t.raw(src)).into_iter().map(|code| suppression(t.line, code))).collect();
    hits.extend(unreadable(&unread, src));
    (toks, hits)
}

#[cfg(test)]
mod tests {
    use super::super::{extract_brace::extract_brace_functions, tokens::READS};
    use super::*;

    /// How often the readers of a text look at a token.
    fn work(text: String, family: FamilyKind) -> u64 {
        let mut text = PaddedText::from_string(text);
        READS.with(|reads| reads.set(0));
        let mut code = read(&mut text, family).0;
        code.retain(|t| !matches!(t.kind, TokKind::Comment | TokKind::Preproc));
        extract_brace_functions(family, &code, text.as_str());
        READS.with(|reads| reads.get())
    }

    #[test]
    fn twice_the_text_is_twice_the_work() {
        let units = [
            "/*", "#/*\n*/", "\\\n", "\\ ", "#if A\n", "#pragma warning(", "struct a ", "struct a:", "a b(", "a b()", "a b() const ",
            "a b() : c ", "a b() { ", "struct a<", "a { if ", "a>(1)", "a { b() { } } ", "{", "}", "(", "[", "a<", "\"", "'",
        ];
        for unit in units {
            for family in [FamilyKind::Hlsl, FamilyKind::Gdshader] {
                let [once, twice] = [2_000, 4_000].map(|times| work(unit.repeat(times), family));
                assert!(twice <= once * 9 / 4 + 100, "{unit:?}: {once} and {twice} looks");
            }
        }
    }

    #[test]
    fn macros_cannot_make_more_work_than_the_text_allows() {
        let doubling: String = (1..40).map(|i| format!("#define M{i} M{} M{}\n", i - 1, i - 1)).collect();
        for (start, unit) in [
            ("#define A(x) x\n", "A("),
            ("#define A(x) x x\n", "A(A(A(A(1)))) "),
            ("#define A {\n", "A "),
            ("", "#if B\n#define A {\n#else\n#define A }\n#endif\nA\n"),
            ("#if B\n", "#elif C\n#define A {\n"),
            ("#if B\n#define A(x) {\n#endif\n", "A(1) "),
            ("#if B\n#define A(x) {\n#endif\n", "A("),
            (doubling.as_str(), "M39 "),
        ] {
            let [once, twice] = [20_000, 40_000].map(|times| work(start.to_owned() + &unit.repeat(times), FamilyKind::Hlsl));
            assert!(twice <= once * 9 / 4 + 100, "{unit:?}: {once} and {twice} looks");
        }
        let mut text = PaddedText::from_string(doubling + "M39 M38");
        let notes = read(&mut text, FamilyKind::Hlsl).1;
        assert_eq!(notes[0].detail, "2", "what goes over the limit is counted");
    }
}
