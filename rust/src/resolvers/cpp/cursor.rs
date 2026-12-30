//! A position in the text of C, C++ or HLSL, and the token that starts there.
use super::types::{Dialect, ScanError};
use crate::{borders::is_space, cfamily::tokens::count_newlines};
use memchr::{memchr, memchr3};
use std::borrow::Cow;

/// Without the splices that the text had in it.
pub(super) type Token<'a> = Cow<'a, str>;
pub(super) type Scanned<T> = Result<T, ScanError>;

pub(super) fn invalid<T>(cause: &'static str, line: u32) -> Scanned<T> {
    Err(ScanError { cause, line: Some(line) })
}

/// A position in the physical text. A line that ends with `\` goes on in the next one.
#[derive(Clone, Debug)]
pub struct Cursor<'a> {
    pub text: &'a str,
    pub dialect: Dialect,
    /// Bytes before the position, always between two characters.
    pub at: usize,
    pub line: u32,
    /// A quote that no other one closed before the end of its line. The caller sets it back.
    pub unmatched: bool,
    /// The end of the last string or character.
    pub(super) closed: usize,
    /// Where the text defines a macro for each of [`RAW_PREFIXES`]. C++98 replaces it in front of a string.
    pub(super) raw_macros: [Option<usize>; 5],
    /// The first string that is raw for some compilers only, and ends elsewhere for the others.
    pub(super) undecided: Option<usize>,
}

impl<'a> Cursor<'a> {
    pub fn new(text: &'a str, dialect: Dialect) -> Self {
        Self { text, dialect, at: 0, line: 1, unmatched: false, closed: 0, raw_macros: [None; 5], undecided: None }
    }

    pub(super) fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    /// The next character. Goes over line splices first, so `at` can move.
    pub fn current(&mut self) -> Option<char> {
        while let Some(len) = splice(self.rest()) {
            self.at += len;
            self.line += 1;
        }
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.current()?;
        self.at += ch.len_utf8();
        Some(ch)
    }

    /// The token that starts at `at`, without its splices. A comment is one space. With `header`, `<` starts a name
    /// that ends with `>`, and a `"` must be closed.
    pub fn token(&mut self, header: bool) -> Scanned<Token<'a>> {
        let Some(ch) = self.current() else {
            return Ok("".into());
        };
        let start = self.at;
        match ch {
            '"' => return self.quoted(header),
            '\'' => return self.quoted(false),
            '<' if header => return self.quoted(true),
            '0'..='9' => return Ok(self.word(true)),
            _ => {}
        }
        if is_word(ch) || (ch == '\\' && escape(self.rest()).is_some()) {
            let word = self.word(false);
            let string = self.rest().starts_with('"');
            if string && let Some(prefix) = raw_prefix(&word) {
                if self.undecided.is_none() && self.may_be_raw(prefix, start) && self.ends_elsewhere() {
                    self.undecided = Some(start);
                }
                if self.dialect == Dialect::Cpp {
                    return self.raw(&word);
                }
            }
            if (string || self.rest().starts_with('\'')) && matches!(&*word, "u8" | "u" | "U" | "L") {
                return Ok(format!("{word}{}", self.quoted(false)?).into());
            }
            return Ok(word);
        }
        if let Some(meant) = trigraph(self.rest()) {
            self.at += 3;
            return Ok(meant.into());
        }
        self.at += ch.len_utf8();
        if ch == '.' && self.current().is_some_and(|next| next.is_ascii_digit()) {
            return Ok(format!(".{}", self.word(true)).into());
        }
        if ch == '/' && let Some(next @ ('/' | '*')) = self.current() {
            self.comment(next == '*')?;
            return Ok(" ".into());
        }
        let from_start = &self.text[start..];
        let Some(len) = punctuator(from_start) else {
            return Ok(from_start[..ch.len_utf8()].into());
        };
        self.at = start + len;
        self.line += count_newlines(&from_start.as_bytes()[..len]);
        Ok(joined(&from_start[..len]))
    }

    /// A name, or with `number` a number with its digit separators and the sign of its exponent.
    fn word(&mut self, number: bool) -> Token<'a> {
        let start = self.at;
        let mut last = None;
        loop {
            let part = &self.rest()[..word_part(self.rest(), number)];
            if !part.is_empty() {
                self.line += count_newlines(part.as_bytes());
                self.at += part.len();
                last = part.chars().next_back();
            }
            let Some(ch) = self.current() else {
                break;
            };
            if number && matches!(ch, '+' | '-') && matches!(last, Some('e' | 'E' | 'p' | 'P')) {
                self.at += 1;
                last = Some(ch);
            } else if number && ch == '\'' {
                let before = (self.at, self.line);
                self.bump();
                self.current();
                if word_part(self.rest(), false) == 0 {
                    (self.at, self.line) = before;
                    break;
                }
                last = Some(ch);
            } else if word_part(self.rest(), number) == 0 {
                break;
            }
        }
        joined(&self.text[start..self.at])
    }

    fn quoted(&mut self, header: bool) -> Scanned<Token<'a>> {
        let (start, line) = (self.at, self.line);
        let end = if self.rest().starts_with('<') { b'>' } else { self.text.as_bytes()[start] };
        self.at += 1;
        loop {
            let rest = self.rest().as_bytes();
            self.at += memchr3(b'\\', b'\n', end, rest).unwrap_or(rest.len());
            let Some(ch) = self.current().filter(|&ch| ch != '\n') else {
                if header {
                    return invalid("cpp-unterminated-header", line);
                }
                self.unmatched = true;
                break;
            };
            self.at += ch.len_utf8();
            if ch == char::from(end) {
                break;
            }
            if ch == '\\' && !header && self.current().is_some_and(|escaped| escaped != '\n') {
                self.bump();
            }
        }
        self.closed = self.at;
        Ok(joined(&self.text[start..self.at]))
    }

    /// Whether compilers disagree about the string after the raw prefix at `start`. C has raw strings only with the
    /// extensions of GNU. In C++ a macro can replace the prefix, or it is the suffix of the string right before it.
    fn may_be_raw(&self, prefix: usize, start: usize) -> bool {
        let suffix = || self.closed > 0 && Cursor::new(&self.text[self.closed..start], Dialect::C).current().is_none();
        match self.dialect {
            Dialect::C => true,
            Dialect::Cpp => self.raw_macros[prefix].is_some() || suffix(),
            Dialect::Hlsl => false,
        }
    }

    /// Whether the string at `at` has another end if it is raw.
    fn ends_elsewhere(&self) -> bool {
        let mut ordinary = self.clone();
        let closed = ordinary.quoted(false).is_ok();
        let text = &self.text[self.at..ordinary.at];
        closed && raw_delimiter(self.rest()).is_some_and(|delimiter| !text.ends_with(&format!("){delimiter}\"")))
    }

    /// Splices do not count in a raw string.
    fn raw(&mut self, prefix: &str) -> Scanned<Token<'a>> {
        let text = self.rest();
        let Some(delimiter) = raw_delimiter(text) else {
            return invalid("cpp-raw-delimiter", self.line);
        };
        let body = &text[delimiter.len() + 2..];
        let close = format!("){delimiter}\"");
        let Some(len) = body.find(&close) else {
            return invalid("cpp-unterminated-raw", self.line);
        };
        let whole = &text[..text.len() - body.len() + len + close.len()];
        self.at += whole.len();
        self.closed = self.at;
        self.line += count_newlines(whole.as_bytes());
        Ok(format!("{prefix}{whole}").into())
    }

    /// `at` is on the second character of the comment.
    fn comment(&mut self, block: bool) -> Scanned<()> {
        let bytes = self.text.as_bytes();
        let (start, line) = (self.at, self.line);
        self.at += 1;
        if block {
            let mut from = self.at;
            while let Some(star) = memchr(b'*', &bytes[from..]) {
                from += star + 1;
                if matches!(bytes.get(from), Some(b'/' | b'\\')) {
                    self.at = from;
                    if self.current() == Some('/') {
                        self.at += 1;
                        self.line = line + count_newlines(&bytes[start..self.at]);
                        return Ok(());
                    }
                    from = self.at;
                }
            }
            return invalid("cpp-unterminated-comment", line);
        }
        self.finish_line();
        Ok(())
    }

    /// Goes behind the next `"` after the one at `at`, as compilers do if a raw string has no valid start. Returns
    /// whether it stands in the same line.
    pub(super) fn skip_quoted(&mut self) -> bool {
        let rest = &self.rest().as_bytes()[1..];
        let len = memchr(b'"', rest).map_or(rest.len(), |end| end + 1);
        let lines = count_newlines(&rest[..len]);
        self.at += 1 + len;
        self.line += lines;
        lines == 0
    }

    /// Goes to the end of the line, over the splices in it.
    pub(super) fn finish_line(&mut self) {
        while let Some(len) = memchr(b'\n', self.rest().as_bytes()) {
            if !self.rest()[..len].trim_end_matches(BLANKS).ends_with('\\') {
                self.at += len;
                return;
            }
            self.at += len + 1;
            self.line += 1;
        }
        self.at = self.text.len();
    }
}

pub(super) const BLANKS: [char; 4] = [' ', '\t', '\x0b', '\x0c'];

/// Length of `\`, blanks and the end of the line.
fn splice(text: &str) -> Option<usize> {
    let rest = text.strip_prefix('\\')?.trim_start_matches(BLANKS);
    rest.starts_with('\n').then(|| text.len() - rest.len() + 1)
}

pub(super) fn joined(text: &str) -> Token<'_> {
    let mut out = String::new();
    let (mut kept, mut at) = (0, 0);
    while let Some(found) = memchr(b'\\', &text.as_bytes()[at..]) {
        at += found;
        if let Some(len) = splice(&text[at..]) {
            out.push_str(&text[kept..at]);
            at += len;
            kept = at;
        } else {
            at += 1;
        }
    }
    if kept == 0 {
        return text.into();
    }
    out.push_str(&text[kept..]);
    out.into()
}

const RAW_PREFIXES: [&str; 5] = ["R", "u8R", "uR", "UR", "LR"];

pub(super) fn raw_prefix(word: &str) -> Option<usize> {
    RAW_PREFIXES.iter().position(|prefix| *prefix == word)
}

/// What stands between the `"` and the `(` of a raw string. Compilers take `$`, `@` and `` ` `` in every version.
fn raw_delimiter(text: &str) -> Option<&str> {
    let allowed = |b: &&u8| b.is_ascii_graphic() && !b"()\\".contains(b);
    let len = text.as_bytes()[1..].iter().take(16).take_while(allowed).count();
    text[1 + len..].starts_with('(').then(|| &text[1..=len])
}

/// `??=` and `??/` can start and end lines. [`scan`] reports them for the whole text.
pub(super) const TRIGRAPHS: [(&str, &str); 7] =
    [("??<", "{"), ("??>", "}"), ("??(", "["), ("??)", "]"), ("??!", "|"), ("??'", "^"), ("??-", "~")];

/// The bracket that three characters stand for. Without trigraphs, no valid text has two `?` in a row outside of
/// strings and comments, so this reading hides nothing. `??'` stays a quote, which hides at most the rest of its line.
/// The others are operators like the characters in them.
fn trigraph(text: &str) -> Option<&'static str> {
    TRIGRAPHS[..4].iter().find(|(three, _)| text.starts_with(three)).map(|&(_, one)| one)
}

/// White space, and two characters that compilers take for it.
pub(super) fn is_gap(ch: char) -> bool {
    is_space(ch) || matches!(ch, '\u{feff}' | '\u{180e}')
}

pub(super) fn is_word(ch: char) -> bool {
    if ch.is_ascii() { ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$') } else { !is_gap(ch) }
}

/// Length of the word characters at the start, or of one escape.
fn word_part(text: &str, number: bool) -> usize {
    match text.find(|ch| !(is_word(ch) || (number && ch == '.'))) {
        Some(0) => escape(text).unwrap_or(0),
        end => end.unwrap_or(text.len()),
    }
}

pub(super) fn is_name(mut token: &str) -> bool {
    let named = !token.is_empty();
    while !token.is_empty() {
        match word_part(token, false) {
            0 => return false,
            len => token = &token[len..],
        }
    }
    named
}

/// Length of a character that a name has as `\u00e9`, `\U000000e9`, `\u{e9}` or `\N{NAME}`, with splices anywhere.
fn escape(text: &str) -> Option<usize> {
    let mut cur = Cursor::new(text.strip_prefix('\\')?, Dialect::C);
    let kind = cur.bump()?;
    let digits = match kind {
        'U' => 8,
        'u' if cur.current() != Some('{') => 4,
        'u' | 'N' if cur.bump() == Some('{') => 0,
        _ => return None,
    };
    for _ in 0..digits {
        cur.bump().filter(char::is_ascii_hexdigit)?;
    }
    if digits == 0 {
        let start = cur.at;
        let mut filled = false;
        loop {
            match cur.bump()? {
                '}' => break,
                '\n' | '\\' => return None,
                ch if kind == 'u' && !ch.is_ascii_hexdigit() => return None,
                _ => filled = true,
            }
        }
        // A splice alone fills the braces of a name, but not those of a number.
        if !filled && (kind == 'u' || cur.at == start + 1) {
            return None;
        }
    }
    Some(1 + cur.at)
}

/// Length of an operator that starts with `<`, `%`, `#` or `:` and must not be taken apart.
fn punctuator(text: &str) -> Option<usize> {
    let mut cur = Cursor::new(text, Dialect::C);
    match (cur.bump()?, cur.bump()?) {
        ('<', '%' | ':') | ('%' | ':', '>') | ('#', '#') => Some(cur.at),
        ('%', ':') => {
            let hash = cur.at;
            Some(if cur.bump() == Some('%') && cur.bump() == Some(':') { cur.at } else { hash })
        }
        _ => None,
    }
}
