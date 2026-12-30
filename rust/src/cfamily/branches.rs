#![forbid(unsafe_code)]
//! Which branches of an `#if` chain the compiler leaves out. The reader of the structure and the reader of
//! the tests both ask here, so that code cannot be gone for the one and there for the other.
use super::lex::{Tok, TokKind};
use super::tokens::strip_directive_comments;
use crate::borders::PyText;
use std::collections::BTreeSet;

/// Longer conditions are not worked out. The limit also bounds the depth of nested parentheses.
const MAX_WORDS: usize = 512;

pub(super) fn match_conditional_directive(raw: &str) -> Option<(&str, &str)> {
    let rest = raw.strip_prefix('#')?.py_trim_start();
    let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(rest.len());
    let word = &rest[..end];
    matches!(word, "if" | "ifdef" | "ifndef" | "elif" | "elifdef" | "elifndef" | "else" | "endif" | "elseif")
        .then_some((word, &rest[end..]))
}

fn words(condition: &str) -> Vec<&str> {
    let name = |c: char| c.is_alphanumeric() || c == '_';
    let mut out = Vec::new();
    let mut rest = condition.trim_start();
    while let Some(first) = rest.chars().next() {
        let len = if name(first) {
            rest.find(|c| !name(c)).unwrap_or(rest.len())
        } else if rest.starts_with("&&") || rest.starts_with("||") {
            2
        } else {
            first.len_utf8()
        };
        if first != '\\' {
            out.push(&rest[..len]);
        }
        rest = rest[len..].trim_start();
    }
    out
}

fn is_name(word: &str) -> bool {
    word.starts_with(|c: char| c.is_alphabetic() || c == '_')
}

/// Works out a condition. The answer is `None` if it depends on what this file does not tell.
struct Condition<'a> {
    words: Vec<&'a str>,
    at: usize,
    undefined: &'a BTreeSet<String>,
}

impl Condition<'_> {
    fn value(text: &str, undefined: &BTreeSet<String>) -> Option<bool> {
        let text = strip_directive_comments(text);
        let mut this = Condition { words: words(&text), at: 0, undefined };
        let value = (this.words.len() <= MAX_WORDS).then(|| this.any()).flatten();
        value.filter(|_| this.at == this.words.len())
    }

    fn peek(&self) -> &str {
        self.words.get(self.at).copied().unwrap_or("")
    }

    fn eat(&mut self, word: &str) -> bool {
        let found = self.peek() == word;
        self.at += usize::from(found);
        found
    }

    fn any(&mut self) -> Option<bool> {
        let mut value = self.all();
        while self.eat("||") {
            value = match (value, self.all()) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            };
        }
        value
    }

    fn all(&mut self) -> Option<bool> {
        let mut value = self.operand();
        while self.eat("&&") {
            value = match (value, self.operand()) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            };
        }
        value
    }

    fn operand(&mut self) -> Option<bool> {
        let value = self.single();
        if matches!(self.peek(), "" | ")" | "&&" | "||") {
            return value;
        }
        // Arithmetic or a comparison.
        while !matches!(self.peek(), "" | ")" | "&&" | "||") {
            if !self.skip_group() {
                self.at += 1;
            }
        }
        None
    }

    fn skip_group(&mut self) -> bool {
        if self.peek() != "(" {
            return false;
        }
        let mut depth = 0;
        while let Some(word) = self.words.get(self.at) {
            self.at += 1;
            depth += i32::from(*word == "(") - i32::from(*word == ")");
            if depth == 0 {
                break;
            }
        }
        true
    }

    fn single(&mut self) -> Option<bool> {
        if self.eat("!") {
            return self.single().map(|v| !v);
        }
        if self.eat("(") {
            let value = self.any();
            return if self.eat(")") { value } else { None };
        }
        let asks = self.eat("defined");
        let group = asks && self.eat("(");
        let word = self.words.get(self.at).copied().unwrap_or("");
        self.at += usize::from(!word.is_empty());
        let value = if is_name(word) {
            match word {
                "true" if !asks => Some(true),
                "false" if !asks => Some(false),
                _ if !asks && self.skip_group() => None,
                _ => self.undefined.contains(word).then_some(false),
            }
        } else if asks {
            None
        } else {
            let digits = word.trim_end_matches(['u', 'U', 'l', 'L']);
            match digits.strip_prefix("0x").or(digits.strip_prefix("0X")) {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => digits.parse::<u64>(),
            }
            .ok()
            .map(|n| n != 0)
        };
        if group && !self.eat(")") { None } else { value }
    }
}

/// One `#if` … `#endif`.
#[derive(Default)]
pub(super) struct Chain {
    /// A branch before was certainly compiled, so none of the later ones is.
    taken: bool,
}

impl Chain {
    /// Opens the branch of a directive. Returns whether the compiler certainly leaves it out.
    pub(super) fn leaves_out(&mut self, directive: &str, tail: &str, undefined: &BTreeSet<String>) -> bool {
        let defined = || {
            let text = strip_directive_comments(tail);
            matches!(words(&text)[..], [name] if undefined.contains(name)).then_some(false)
        };
        let value = match directive {
            "ifdef" | "elifdef" => defined(),
            "ifndef" | "elifndef" => defined().map(|v| !v),
            "else" => strip_directive_comments(tail).py_trim().is_empty().then_some(true),
            _ => Condition::value(tail, undefined),
        };
        let out = self.taken || value == Some(false);
        self.taken |= value == Some(true);
        out
    }
}

/// The directive at a token, and the text after it. Swift has no token of its own for it.
fn directive_at<'a>(toks: &[Tok], i: usize, src: &'a str, swift: bool) -> Option<(&'a str, &'a str)> {
    if toks[i].kind == TokKind::Preproc {
        return match_conditional_directive(toks[i].raw(src));
    }
    if !swift || toks[i].raw(src) != "#" || i > 0 && toks[i - 1].line == toks[i].line {
        return None;
    }
    match_conditional_directive(src[toks[i].start..].lines().next()?)
}

/// Where `import` stands outside of all brackets in Swift. Only one branch of a condition is compiled, and in the others
/// some versions do not even look for brackets. So no branch opens or closes any for the code behind it.
pub(super) fn swift_top_level_imports(toks: &[Tok], src: &str) -> BTreeSet<usize> {
    let toks: Vec<Tok> = toks.iter().copied().filter(|tok| tok.kind != TokKind::Comment).collect();
    let mut found = BTreeSet::new();
    // For each open condition the depth before it, the least one behind its branches so far, and whether one of them has to
    // be compiled.
    let (mut depth, mut open) = (0usize, Vec::<(usize, usize, bool)>::new());
    for (i, tok) in toks.iter().enumerate() {
        match directive_at(&toks, i, src, true) {
            Some(("if", _)) => open.push((depth, usize::MAX, false)),
            Some(("endif", _)) => depth = open.pop().map_or(depth, |(before, least, is_sure)| depth.min(least).min(if is_sure { depth } else { before })),
            Some((word, _)) => {
                if let Some((before, least, is_sure)) = open.last_mut() {
                    (*least, *is_sure) = (depth.min(*least), word == "else");
                    depth = *before;
                }
            }
            None => {}
        }
        match tok.raw(src) {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            "import" if depth == 0 => _ = found.insert(tok.start),
            _ => {}
        }
    }
    found
}

/// For each token whether the compiler may see it, if nothing defines the names in `undefined`.
pub(crate) fn live_tokens(toks: &[Tok], src: &str, swift: bool, undefined: &BTreeSet<String>) -> Vec<bool> {
    let mut open: Vec<(Chain, bool)> = Vec::new();
    let mut out = false;
    let mut live = Vec::with_capacity(toks.len());
    for i in 0..toks.len() {
        if let Some((directive, tail)) = directive_at(toks, i, src, swift) {
            match directive {
                "endif" => out = open.pop().is_some_and(|(_, outer)| outer),
                "if" | "ifdef" | "ifndef" => {
                    let mut chain = Chain::default();
                    let gone = chain.leaves_out(directive, tail, undefined);
                    open.push((chain, out));
                    out |= gone;
                }
                _ => {
                    if let Some((chain, outer)) = open.last_mut() {
                        out = chain.leaves_out(directive, tail, undefined) || *outer;
                    }
                }
            }
        }
        live.push(!out);
    }
    live
}

/// The names that the conditions of a file ask for.
pub(crate) fn condition_names(toks: &[Tok], src: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for tok in toks.iter().filter(|t| t.kind == TokKind::Preproc) {
        let Some((_, tail)) = match_conditional_directive(tok.raw(src)) else { continue };
        let tail = strip_directive_comments(tail);
        names.extend(words(&tail).into_iter().filter(|w| is_name(w) && !matches!(*w, "defined" | "true" | "false")).map(String::from));
    }
    names
}

/// Whether the file names `name` anywhere but in a condition, so that it may define it or rely on it.
pub(crate) fn mentions(toks: &[Tok], src: &str, name: &str) -> bool {
    toks.iter().any(|t| match t.kind {
        TokKind::Comment | TokKind::Str => false,
        TokKind::Preproc => match_conditional_directive(t.raw(src)).is_none() && words(t.raw(src)).contains(&name),
        _ => t.raw(src) == name,
    })
}
