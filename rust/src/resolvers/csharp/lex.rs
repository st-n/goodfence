//! The tokens of C# and the names in them.
use crate::{
    borders::{PyText, is_format, is_space},
    cfamily::{
        lang_rules::LexOpts,
        lex::{PaddedText, Tok, TokKind, lex_cfamily},
        tokens::{js_ident_start, py_is_alnum, py_is_alpha},
        unicode_tables::is_js_non_ascii_cont_cat,
    },
    facts_types::ParseErrorFact,
};
use std::borrow::Cow;

pub const CONDITIONAL: u32 = 0x01;
pub const UNCERTAIN: u32 = 0x02;
pub const GLOBAL_USING: u32 = 0x04;
pub const ABSOLUTE: u32 = 0x08;
/// `A::B`: only an alias can stand before the sign.
pub const ALIASED: u32 = 0x10;
/// The name of an attribute, which may leave out the `Attribute` at the end of its type.
pub const ATTRIBUTE: u32 = 0x20;
pub const EDITOR: u32 = 0x80;

/// Empty tokens before the first and behind the last one, so that a look around any token stays inside.
pub(super) const EDGES: usize = 4;
/// The index that stands for "no bracket around it" and "no type around it". The token there is empty.
pub(super) const NONE: usize = 1;

/// More conditions inside each other are no source that a person wrote.
const DEEPEST_CONDITION: usize = 512;

/// C# has no sign for a shift or for `<=`: they could also close and compare type arguments. A longer sign stands
/// before its own beginning.
const SIGNS: [&str; 25] = [
    ">>>=", ">>=", "<<=", "??=", "::", "?.", "=>", "==", "!=", "..", "->", "++", "--", "&&", "||", "+=", "-=", "*=",
    "/=", "%=", "&=", "|=", "^=", "??", "=",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Edge,
    Name,
    Literal,
    Sign,
    Directive,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Token<'a> {
    pub kind: Kind,
    /// Of a directive only `#`.
    pub raw: &'a str,
    pub line: u32,
    /// Characters before the token.
    pub offset: u32,
    pub start: usize,
    pub end: usize,
}

const EDGE: Token<'static> = Token { kind: Kind::Edge, raw: "", line: 0, offset: 0, start: 0, end: 0 };

/// Every token of `src` but the comments. The code in `$"{...}"` is there too, each piece in brackets of no width.
pub(super) fn tokens(src: &str) -> Vec<Token<'_>> {
    let text = PaddedText::from_string(plain_breaks(src));
    let opts = LexOpts { csharp_strings: true, preproc_lines: true, ..LexOpts::default_opts() };
    let (outer, holes) = lex_cfamily(&text, &opts, true);
    let mut found = Vec::with_capacity(outer.len() + 2 * EDGES);
    split_signs(src, &outer, &mut found);
    for hole in &holes {
        if let (Some(first), Some(last)) = (hole.first(), hole.last()) {
            let bracket = |raw, at| Token { kind: Kind::Sign, raw, start: at, end: at, ..EDGE };
            found.push(bracket("(", first.start));
            split_signs(src, hole, &mut found);
            found.push(bracket(")", last.end));
        }
    }
    if !holes.is_empty() {
        found.sort_by_key(|t| t.start);
    }
    join_names(src, &found)
}

/// `src` with `\n` for each line end that C# knows, and spaces for other white space. All bytes keep their place.
fn plain_breaks(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for c in src.chars() {
        match c {
            '\u{85}' | '\u{2028}' | '\u{2029}' => out.push('\n'),
            c if c != '\n' && is_space(c) => out.push(' '),
            c => {
                out.push(c);
                continue;
            }
        }
        out.extend(std::iter::repeat_n(' ', c.len_utf8() - 1));
    }
    out
}

/// The shared lexer joins signs that C# keeps apart, so each run of signs is cut again.
fn split_signs<'a>(src: &'a str, toks: &[Tok], out: &mut Vec<Token<'a>>) {
    let mut i = 0;
    while let Some(tok) = toks.get(i) {
        let (start, mut end) = (tok.start, tok.end);
        i += 1;
        let kind = match tok.kind {
            TokKind::Comment => continue,
            TokKind::Ident | TokKind::RawIdent => Kind::Name,
            TokKind::Preproc => Kind::Directive,
            TokKind::Op => Kind::Sign,
            _ => Kind::Literal,
        };
        if kind != Kind::Sign {
            let raw = if kind == Kind::Directive { "#" } else { tok.raw(src) };
            out.push(Token { kind, raw, start, end, ..EDGE });
            continue;
        }
        while let Some(next) = toks.get(i).filter(|t| t.kind == TokKind::Op && t.start == end) {
            end = next.end;
            i += 1;
        }
        let mut at = start;
        while let Some(first) = src[at..end].chars().next() {
            let sign = SIGNS.iter().find(|s| src[at..end].starts_with(**s));
            let len = sign.map_or(first.len_utf8(), |s| s.len());
            out.push(Token { kind, raw: &src[at..at + len], start: at, end: at + len, ..EDGE });
            at += len;
        }
    }
}

/// Puts together the names that the shared lexer cuts at `@`, at an escape or at a combining mark, and counts lines and
/// characters.
fn join_names<'a>(src: &'a str, found: &[Token<'a>]) -> Vec<Token<'a>> {
    let first = |t: &Token<'_>| t.raw.chars().next().unwrap_or(' ');
    let goes_on = |t: &Token<'_>| {
        let c = first(t);
        let is_part = c == '\\' || is_letter_number(c) || is_mark(c) || is_format(c);
        t.kind == Kind::Name || t.kind == Kind::Sign && is_part
    };
    let mut out = vec![EDGE; EDGES];
    let (mut line, mut offset, mut seen, mut i) = (1, 0, 0, 0);
    while let Some(&tok) = found.get(i) {
        i += 1;
        for b in &src.as_bytes()[seen..tok.start] {
            line += u32::from(*b == b'\n');
            offset += u32::from(b & 0xc0 != 0x80);
        }
        seen = tok.start;
        let mut tok = Token { line, offset, ..tok };
        if tok.kind == Kind::Name || matches!(tok.raw, "@" | "\\") || is_letter_number(first(&tok)) {
            while let Some(next) = found.get(i).filter(|t| t.start == tok.end && goes_on(t)) {
                tok.end = next.end;
                i += 1;
            }
            tok.kind = Kind::Name;
            tok.raw = &src[tok.start..tok.end];
        }
        out.push(tok);
    }
    out.extend([EDGE; EDGES]);
    out
}

/// The name as the compiler compares it, or `None` if `raw` is no name.
pub(super) fn decode(raw: &str) -> Option<Cow<'_, str>> {
    let mut name = Cow::Borrowed(raw.strip_prefix('@').unwrap_or(raw));
    if name.contains('\\') {
        name = Cow::Owned(unescape(&name)?);
    }
    let mut chars = name.chars();
    let first = chars.next()?;
    let starts = first == '_' || py_is_alpha(first) || is_letter_number(first);
    if !starts || !chars.all(is_in_name) {
        return None;
    }
    if name.contains(is_format) {
        name = Cow::Owned(name.replace(is_format, ""));
    }
    Some(name)
}

fn unescape(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((before, escape)) = rest.split_once('\\') {
        let digits = match escape.as_bytes().first()? {
            b'u' => 4,
            b'U' => 8,
            _ => return None,
        };
        let hex = escape.get(1..=digits).filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))?;
        out.push_str(before);
        out.push(char::from_u32(u32::from_str_radix(hex, 16).ok()?)?);
        rest = &escape[1 + digits..];
    }
    out.push_str(rest);
    Some(out)
}

fn is_in_name(c: char) -> bool {
    if c.is_ascii() {
        return c == '_' || c.is_ascii_alphanumeric();
    }
    py_is_alpha(c) || is_letter_number(c) || is_mark(c) || is_format(c)
}

/// Unicode category `Nl`.
fn is_letter_number(c: char) -> bool {
    !c.is_ascii() && !py_is_alpha(c) && py_is_alnum(c) && js_ident_start(c)
}

/// `Mn`, `Mc`, `Nd` and `Pc`.
fn is_mark(c: char) -> bool {
    is_js_non_ascii_cont_cat(c)
}

/// What the lines with `#` say about each token.
#[derive(Default)]
pub(super) struct Conditions<'a> {
    pub flags: Vec<u32>,
    /// The word behind the `#` of each directive, with the index of its token.
    pub directives: Vec<(usize, &'a str)>,
    pub errors: Vec<ParseErrorFact>,
}

pub(super) fn error(cause: &str, line: u32) -> ParseErrorFact {
    ParseErrorFact { cause: cause.into(), line, rule: String::new(), detail: String::new() }
}

struct Condition {
    start: usize,
    proves_editor: bool,
    had_else: bool,
}

/// Every branch is read. The error is the only answer about a file that nests conditions too deep.
pub(super) fn conditions<'a>(src: &'a str, tokens: &[Token<'a>]) -> Result<Conditions<'a>, ParseErrorFact> {
    let mut found = Conditions { flags: Vec::with_capacity(tokens.len()), ..Conditions::default() };
    let mut open: Vec<Condition> = Vec::new();
    let mut proven = Vec::new();
    // One line that sets or clears the symbol says that it proves nothing in this file.
    let mut is_overridden = false;
    for (i, tok) in tokens.iter().enumerate() {
        found.flags.push(if open.is_empty() { 0 } else { CONDITIONAL });
        if tok.kind != Kind::Directive {
            continue;
        }
        let text = src[tok.start + 1..tok.end].split("//").next().unwrap_or_default().py_trim_start();
        let (word, rest) = text.split_at(text.find(|c: char| !is_word(c)).unwrap_or(text.len()));
        if word.is_empty() {
            continue;
        }
        found.directives.push((i, word));
        match word {
            "define" | "undef" => {
                let symbol = rest.split("/*").next().unwrap_or_default().py_trim();
                is_overridden |= decode(symbol).as_deref() == Some("UNITY_EDITOR");
            }
            "if" if open.len() == DEEPEST_CONDITION => return Err(error("cs-conditional-cap", tok.line)),
            "if" => open.push(Condition { start: i, proves_editor: needs_editor(rest), had_else: false }),
            "else" | "elif" | "endif" => {
                let Some(mut last) = open.pop() else {
                    found.errors.push(error("cs-unmatched-conditional", tok.line));
                    continue;
                };
                if word == "endif" {
                    if last.proves_editor {
                        proven.push(last.start..i);
                    }
                    continue;
                }
                if last.had_else {
                    found.errors.push(error("cs-unmatched-conditional", tok.line));
                }
                last.had_else = word == "else";
                last.proves_editor = false;
                open.push(last);
            }
            _ => {}
        }
    }
    if let Some(first) = open.first() {
        found.errors.push(error("cs-open-conditional", tokens[first.start].line));
    }
    if !is_overridden {
        // An outer group closes last and covers those inside, so no token is visited twice.
        let mut before = usize::MAX;
        for group in proven.into_iter().rev() {
            if group.end > before {
                continue;
            }
            before = group.start;
            for flags in found.flags[group].iter_mut().filter(|f| **f != 0) {
                *flags |= EDITOR;
            }
        }
    }
    Ok(found)
}

fn is_word(c: char) -> bool {
    c == '_' || py_is_alnum(c)
}

/// Whether the condition cannot hold without `UNITY_EDITOR`. Only `&&` and brackets are understood.
fn needs_editor(condition: &str) -> bool {
    let (mut depth, mut is_named, mut needs_term) = (0_usize, false, true);
    let mut rest = condition.py_trim_start();
    while let Some(c) = rest.chars().next() {
        let len = match c {
            '&' if rest.starts_with("&&") => 2,
            c if is_word(c) => rest.find(|c: char| !is_word(c)).unwrap_or(rest.len()),
            c => c.len_utf8(),
        };
        let (word, tail) = rest.split_at(len);
        match word {
            "(" if needs_term => depth += 1,
            ")" if !needs_term && depth > 0 => depth -= 1,
            "&&" if !needs_term => needs_term = true,
            "true" | "false" => return false,
            _ if needs_term && decode(word).is_some() => {
                is_named |= word == "UNITY_EDITOR";
                needs_term = false;
            }
            _ => return false,
        }
        rest = tail.py_trim_start();
    }
    is_named && depth == 0 && !needs_term
}

/// The tokens of a file with their brackets.
pub(super) struct Code<'a> {
    pub src: &'a str,
    pub tokens: Vec<Token<'a>>,
    /// Behind the last real token.
    pub last: usize,
    pub flags: Vec<u32>,
    /// The decoded name of each token that is one. A keyword is none.
    names: Vec<Option<Cow<'a, str>>>,
    /// The closing bracket of an opening one, else 0. Also for `<` where it opens type arguments.
    pub ends: Vec<usize>,
    /// The opening bracket of a closing one, else 0.
    pub opening: Vec<usize>,
    /// The bracket around each token, or [`NONE`]. `<` does not count.
    pub parent: Vec<usize>,
}

/// What follows a dotted name.
pub(super) struct Chain {
    pub end: usize,
    pub parts: usize,
    pub is_absolute: bool,
}

impl<'a> Code<'a> {
    pub fn new(src: &'a str, tokens: Vec<Token<'a>>, flags: Vec<u32>, errors: &mut Vec<ParseErrorFact>) -> Self {
        let mut names = Vec::with_capacity(tokens.len());
        for tok in &tokens {
            let name = if tok.kind == Kind::Name { decode(tok.raw) } else { None };
            if tok.kind == Kind::Name && name.is_none() {
                errors.push(error("cs-invalid-identifier", tok.line));
            }
            names.push(name.filter(|_| !is_reserved(tok.raw)));
        }
        let (n, last) = (tokens.len(), tokens.len() - EDGES);
        let mut code = Self { src, tokens, last, flags, names, ends: vec![0; n], opening: vec![0; n], parent: vec![NONE; n] };
        code.pair_brackets();
        code.pair_angles();
        code
    }

    pub fn raw(&self, i: usize) -> &'a str {
        self.tokens[i].raw
    }

    pub fn is_name(&self, i: usize) -> bool {
        self.names[i].is_some()
    }

    pub fn name(&self, i: usize) -> &str {
        self.names[i].as_deref().unwrap_or_default()
    }

    /// Behind the bracket at `i` if it is `open` and closed, else `i`.
    pub fn behind(&self, i: usize, open: &str) -> usize {
        if self.raw(i) == open && self.ends[i] > i { self.ends[i] + 1 } else { i }
    }

    /// Each kind of bracket for itself, so that a stray one spoils only its own kind.
    fn pair_brackets(&mut self) {
        let mut open: [Vec<usize>; 3] = Default::default();
        for i in EDGES..self.last {
            match self.raw(i) {
                "(" => open[0].push(i),
                "[" => open[1].push(i),
                "{" => open[2].push(i),
                raw @ (")" | "]" | "}") => {
                    let kind = usize::from(raw == "]") + 2 * usize::from(raw == "}");
                    if let Some(start) = open[kind].pop() {
                        self.ends[start] = i;
                        self.opening[i] = start;
                    }
                }
                _ => {}
            }
        }
    }

    /// A `<` opens type arguments if only parts of types follow up to its `>`, and no operand behind that.
    fn pair_angles(&mut self) {
        let (mut around, mut angles) = (Vec::new(), Vec::new());
        for i in EDGES..self.last {
            while around.last().is_some_and(|&open| self.ends[open] <= i) {
                around.pop();
            }
            self.parent[i] = around.last().copied().unwrap_or(NONE);
            if self.ends[i] > i {
                around.push(i);
            }
            match self.raw(i) {
                "<" => angles.push(i),
                ">" if angles.last().is_some_and(|&open: &usize| self.parent[open] == self.parent[i]) => {
                    let Some(open) = angles.pop() else { continue };
                    let next = self.raw(i + 1);
                    if self.tokens[i + 1].kind == Kind::Literal || matches!(next, "true" | "false" | "null" | "+" | "-" | "=") {
                        continue;
                    }
                    if !angles.is_empty() || next != ">" {
                        self.ends[open] = i;
                        self.opening[i] = open;
                    }
                }
                ")" | "]" => {
                    while angles.last().is_some_and(|&open| self.parent[open] > self.parent[i]) {
                        angles.pop();
                    }
                }
                "." | "::" | "," | "?" | "*" | "(" | "[" | "ref" | "in" | "out" | "delegate" => {}
                _ if self.is_name(i) => {}
                _ => angles.clear(),
            }
        }
    }

    /// The number of type arguments or type parameters behind the name at `i`.
    pub fn arity(&self, i: usize) -> Option<usize> {
        let end = self.behind(i + 1, "<");
        let (mut at, mut count) = (i + 2, 1);
        while at < end {
            count += usize::from(self.raw(at) == ",");
            at = at.max(self.ends[at]) + 1;
        }
        (end > i + 1).then_some(count)
    }

    /// The name at `i`, with the number of its type arguments if it has any, as in ``List`1``.
    pub fn full_name(&self, i: usize) -> String {
        self.arity(i).map_or_else(|| self.name(i).to_owned(), |arity| format!("{}`{arity}", self.name(i)))
    }

    /// Visits the parts of the dotted name at `i`, but not the type arguments.
    pub fn walk(&self, mut i: usize, mut visit: impl FnMut(usize)) -> Chain {
        let is_absolute = self.raw(i) == "global" && self.raw(i + 1) == "::";
        i += if is_absolute { 2 } else { 0 };
        let mut parts = 0;
        while self.is_name(i) {
            visit(i);
            parts += 1;
            i = self.behind(i + 1, "<");
            if self.raw(i) != "." || !self.is_name(i + 1) {
                break;
            }
            i += 1;
        }
        Chain { end: i, parts, is_absolute }
    }

    pub fn chain(&self, i: usize) -> Chain {
        self.walk(i, |_| {})
    }

    pub fn target(&self, i: usize) -> (String, Chain) {
        let mut target = String::new();
        let chain = self.walk(i, |part| {
            if !target.is_empty() {
                target.push('.');
            }
            target.push_str(&self.full_name(part));
        });
        (target, chain)
    }

    pub fn spelling(&self, start: usize, end: usize) -> &'a str {
        &self.src[self.tokens[start].start..self.tokens[end - 1].end]
    }
}

fn is_reserved(raw: &str) -> bool {
    matches!(
        raw,
        "abstract" | "as" | "base" | "break" | "case" | "catch" | "checked" | "class" | "const" | "continue" | "default"
            | "delegate" | "do" | "else" | "enum" | "event" | "explicit" | "extern" | "false" | "finally" | "fixed"
            | "for" | "foreach" | "goto" | "if" | "implicit" | "in" | "interface" | "internal" | "is" | "lock"
            | "namespace" | "new" | "null" | "operator" | "out" | "override" | "params" | "private" | "protected"
            | "public" | "readonly" | "ref" | "return" | "sealed" | "sizeof" | "stackalloc" | "static" | "struct"
            | "switch" | "this" | "throw" | "true" | "try" | "typeof" | "unchecked" | "unsafe" | "using" | "virtual"
            | "volatile" | "while"
    )
}
