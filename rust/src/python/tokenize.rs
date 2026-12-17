//! Preserve interpolation pieces for the file count and skip scanner.
//! Each piece also carries its contribution to the folded AST lexeme index.

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Kind {
    Name,
    Number,
    Op,
    Str,
    Start,
    FMiddle,
    TMiddle,
    End,
    Indent,
    Dedent,
    Newline,
    Nl,
}
use Kind::*;
impl Kind {
    pub fn layout(self) -> bool {
        matches!(self, Indent | Dedent | Newline | Nl)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Token<'a> {
    pub kind: Kind,
    pub raw: &'a str,
    pub line: u32,
    pub end: u32,
    pub weight: u32,
    pub column: usize,
    pub start: usize,
}

impl Token<'_> {
    pub fn is_identifier(&self) -> bool {
        self.kind == Name
            && !matches!(
                self.raw,
                "None"
                    | "True"
                    | "False"
                    | "async"
                    | "await"
                    | "class"
                    | "def"
                    | "for"
                    | "in"
                    | "if"
                    | "else"
                    | "elif"
                    | "or"
                    | "and"
                    | "not"
                    | "is"
                    | "try"
                    | "except"
                    | "finally"
                    | "as"
                    | "with"
                    | "while"
                    | "from"
                    | "import"
                    | "return"
                    | "yield"
                    | "pass"
                    | "del"
                    | "assert"
                    | "raise"
                    | "lambda"
                    | "break"
                    | "continue"
                    | "global"
                    | "nonlocal"
            )
            && super::xid::identifier(self.raw)
    }
}

#[derive(Default)]
pub(super) struct Lex<'a> {
    rest: &'a str,
    depth: usize,
    line: u32,
    line_start: usize,
    size: usize,
    pub tokens: Vec<Token<'a>>,
    pub comments: Vec<(u32, &'a str)>,
    pub invalid: bool,
}

// The skip scanner needs original line endings, including inside snippets.
fn continuation(s: &[u8]) -> Option<usize> {
    match s {
        [b'\\', b'\n', ..] => Some(2),
        [b'\\', b'\r', b'\n', ..] => Some(3),
        _ => None,
    }
}

fn number(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = 0;
    let digits = |i: &mut usize, radix: u32| -> Option<()> {
        while let Some(&c) = b.get(*i) {
            if c == b'_' {
                *i += 1;
                if !(*b.get(*i)? as char).is_digit(radix) {
                    return None;
                }
            } else if !(c as char).is_digit(radix) {
                break;
            }
            *i += 1;
        }
        Some(())
    };
    if b[0] == b'0'
        && let Some(radix) = match b.get(1) {
            Some(b'x' | b'X') => Some(16),
            Some(b'b' | b'B') => Some(2),
            Some(b'o' | b'O') => Some(8),
            _ => None,
        }
    {
        i = 2;
        digits(&mut i, radix)?;
        return (i > 2 && !b.get(i).is_some_and(u8::is_ascii_digit)).then_some(i);
    }
    digits(&mut i, 10)?;
    if b.get(i) == Some(&b'.') {
        i += 1;
        if b.get(i).is_some_and(u8::is_ascii_digit) {
            digits(&mut i, 10)?
        }
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        let sign = matches!(b.get(i + 1), Some(b'+' | b'-'));
        if sign || b.get(i + 1).is_some_and(u8::is_ascii_digit) {
            i += 1 + usize::from(sign);
            if !b.get(i)?.is_ascii_digit() {
                return None;
            }
            digits(&mut i, 10)?;
        }
    }
    Some(i + usize::from(matches!(b.get(i), Some(b'j' | b'J'))))
}

impl<'a> Lex<'a> {
    pub fn scan(src: &'a str) -> Self {
        let mut lex = Self {
            rest: src,
            size: src.len(),
            line: 1,
            line_start: src.len(),
            ..Self::default()
        };
        if lex.code(0).is_none() {
            lex.invalid = true
        }
        lex.tokens.retain(|v| v.kind != Nl);
        lex
    }

    fn push(&mut self, kind: Kind, raw: &'a str) {
        let line = self.line;
        // Both lengths are byte offsets from the end of the UTF-8 view.
        let column = self.line_start - self.rest.len();
        for newline in memchr::memchr_iter(b'\n', raw.as_bytes()) {
            self.line += 1;
            self.line_start = self.rest.len() - newline - 1;
        }
        self.tokens.push(Token {
            kind,
            raw,
            line,
            column,
            start: self.size - self.rest.len(),
            end: self.line,
            weight: u32::from(self.depth == 0 && !kind.layout()),
        });
    }
    fn take(&mut self, kind: Kind, n: usize) {
        let (raw, rest) = self.rest.split_at(n);
        self.push(kind, raw);
        self.rest = rest;
    }

    fn code(&mut self, level: usize) -> Option<bool> {
        let field = level > 0;
        let mut nesting = vec![];
        let mut underflow = 0;
        let mut indents = vec![(0, 0)];
        let mut bol = !field;
        let mut logical = false;
        while !self.rest.is_empty() {
            if bol {
                let mut width = (0, 0);
                for c in self.rest.bytes() {
                    match c {
                        b' ' => width.0 += 1,
                        b'\t' => width.0 = (width.0 / 8 + 1) * 8,
                        12 => {
                            width = (0, 0);
                            continue;
                        }
                        _ => break,
                    }
                    width.1 += 1;
                }
                if self.rest.split('\n').next()?.contains('\0') {
                    return None;
                }
                let before = self.rest;
                self.rest = self.rest.trim_start_matches([' ', '\t', '\x0c']);
                if !field
                    && nesting.is_empty()
                    && !self.rest.starts_with(['#', '\n'])
                    && !self.rest.is_empty()
                {
                    if width.0 > indents.last()?.0 {
                        if width.1 <= indents.last()?.1 || indents.len() >= 100 {
                            return None;
                        }
                        indents.push(width);
                        let n = before.len() - self.rest.len();
                        self.rest = before;
                        self.take(Indent, n);
                    } else {
                        while width.0 < indents.last()?.0 {
                            indents.pop();
                            self.push(Dedent, "")
                        }
                        if &width != indents.last()? {
                            return None;
                        }
                    }
                }
                bol = false;
            }
            self.rest = self.rest.trim_start_matches([' ', '\t', '\x0c']);
            let s = self.rest;
            if s.is_empty() {
                break;
            }
            let b = s.as_bytes();
            match b[0] {
                // Reject raw bare CR rather than merging it with the next byte into a bogus Op.
                b'\r' if b.get(1) != Some(&b'\n') => return None,
                b'\r' => {
                    self.rest = &s[1..];
                    continue;
                }
                b'#' => {
                    let n = s.find(['\n', '\r']).unwrap_or(s.len());
                    self.comments.push((self.line, &s[..n]));
                    self.rest = &s[n..];
                    continue;
                }
                b'\n' => {
                    if !field && nesting.is_empty() && logical {
                        self.take(Newline, 1);
                        logical = false
                    } else {
                        self.take(Nl, 1)
                    }
                    bol = true;
                    continue;
                }
                b'\\' => {
                    self.rest = &s[continuation(b)?..];
                    self.line += 1;
                    self.line_start = self.rest.len();
                    if self.rest.is_empty() {
                        return None;
                    }
                    continue;
                }
                b'}' if field && nesting.is_empty() && underflow > 0 => {
                    if level > underflow {
                        self.take(Op, 1)
                    }
                    return None;
                }
                b'}' | b':' if field && nesting.is_empty() && underflow == 0 => return Some(false),
                _ => (),
            }
            logical = true;
            if b[0].is_ascii_digit() || (b[0] == b'.' && b.get(1).is_some_and(u8::is_ascii_digit)) {
                let n = number(s)?;
                let literal = &s[..n];
                self.invalid |= literal.starts_with('0')
                    && literal.bytes().all(|c| c.is_ascii_digit() || c == b'_')
                    && literal.contains(['1', '2', '3', '4', '5', '6', '7', '8', '9']);
                self.take(Number, n);
                continue;
            }
            let n = b
                .iter()
                .take_while(|&&c| c.is_ascii_alphanumeric() || c == b'_' || c >= 128)
                .count();
            if matches!(b.get(n), Some(b'\'' | b'"'))
                && n <= 2
                && matches!(
                    &*s[..n].to_ascii_lowercase(),
                    "" | "u" | "b" | "r" | "br" | "rb" | "f" | "fr" | "rf" | "t" | "tr" | "rt"
                )
            {
                self.string(n)?;
            } else if n > 0 {
                if (2..=3).contains(&n) && matches!(b.get(n), Some(39 | 34)) {
                    let prefix = s[..n].to_ascii_lowercase();
                    if prefix.bytes().all(|c| b"ftrub".contains(&c))
                        && prefix.as_bytes()[0] != prefix.as_bytes()[1]
                        && (prefix.contains('u') || prefix.matches(['b', 'f', 't']).count() > 1)
                    {
                        return None;
                    }
                }
                self.take(Name, n);
            } else {
                match b[0] {
                    0x01..=0x08 | 0x0b | 0x0e..=0x1f | 0x7f => return None,
                    b'(' | b'[' | b'{' => {
                        if nesting.len() >= 200 {
                            return None;
                        }
                        nesting.push(b[0]);
                    }
                    b')' | b']' | b'}' => {
                        if field && nesting.is_empty() {
                            underflow += 1;
                            if underflow > level {
                                return None;
                            }
                        }
                        self.invalid |=
                            nesting.pop() != Some(if b[0] == b')' { b'(' } else { b[0] - 2 });
                    }
                    _ => (),
                }
                let len = [
                    "...", "**=", "//=", "<<=", ">>=", "==", "!=", "<=", ">=", "->", ":=", "+=",
                    "-=", "*=", "/=", "%=", "@=", "&=", "|=", "^=", "**", "//", "<<", ">>",
                ]
                .iter()
                .find(|op| s.starts_with(**op))
                .map_or(1, |op| op.len());
                self.take(Op, len);
                if field && underflow == 1 && b[0] == b'}' && nesting.is_empty() {
                    return Some(true);
                }
            }
        }
        if field || !nesting.is_empty() {
            return None;
        }
        if logical {
            self.push(Newline, "")
        }
        for _ in 1..indents.len() {
            self.push(Dedent, "")
        }
        Some(false)
    }

    fn escape(&mut self, i: usize, bytes: bool) {
        let s = &self.rest.as_bytes()[i + 1..];
        let n = match s.first() {
            Some(b'x') => 2,
            Some(b'u') if !bytes => 4,
            Some(b'U') if !bytes => 8,
            _ => return,
        };
        let hex = self.rest[i + 2..].get(..n);
        self.invalid |= hex.is_none_or(|digits| {
            !digits.bytes().all(|c| c.is_ascii_hexdigit())
                || n == 8
                    && u32::from_str_radix(digits, 16)
                        .ok()
                        .and_then(char::from_u32)
                        .is_none()
        });
    }

    fn string(&mut self, prefix: usize) -> Option<()> {
        let s = self.rest;
        let p = s[..prefix].to_ascii_lowercase();
        let q = &s[prefix..prefix + 1];
        let quote = if s[prefix..].starts_with(&q.repeat(3)) {
            &s[prefix..prefix + 3]
        } else {
            q
        };
        let n = prefix + quote.len();
        if p.contains(['f', 't']) {
            if self.depth >= 149 {
                return None;
            }
            self.take(Start, n);
            self.depth += 1;
            self.middle(
                quote,
                if p.contains('f') { FMiddle } else { TMiddle },
                p.contains('r'),
                0,
            )?;
            self.take(End, quote.len());
            self.depth -= 1;
        } else {
            let mut i = n;
            loop {
                match s.as_bytes().get(i)? {
                    b'\\' => {
                        if !p.contains('r') {
                            self.escape(i, p.contains('b'))
                        }
                        i += continuation(&s.as_bytes()[i..]).unwrap_or(2);
                    }
                    b'\n' if quote.len() == 1 => return None,
                    c if *c == quote.as_bytes()[0] && s[i..].starts_with(quote) => break,
                    _ => i += 1,
                }
            }
            self.invalid |= p.contains('b') && !s[..i].is_ascii();
            self.take(Str, i + quote.len());
        }
        Some(())
    }

    fn middle(&mut self, quote: &str, kind: Kind, raw: bool, spec: usize) -> Option<()> {
        let mut i = 0;
        loop {
            let s = self.rest;
            let b = s.as_bytes();
            match *b.get(i)? {
                b'\n' if quote.len() == 1 => return None,
                b'\\' if !raw && b[i..].starts_with(b"\\N{") => {
                    self.take(kind, i + s[i..].find('}')? + 1);
                    i = 0;
                }
                b'\\' => {
                    if !raw {
                        self.escape(i, false)
                    }
                    i += if matches!(b.get(i + 1), Some(b'{' | b'}')) {
                        1
                    } else {
                        continuation(&b[i..]).unwrap_or(2)
                    }
                }
                c if c == quote.as_bytes()[0] && s[i..].starts_with(quote) => {
                    if i > 0 {
                        self.take(kind, i)
                    }
                    if spec > 0 {
                        self.invalid = true
                    }
                    return Some(());
                }
                c @ (b'{' | b'}') if spec == 0 && b.get(i + 1) == Some(&c) => {
                    self.take(kind, i + 1);
                    self.rest = &self.rest[1..];
                    i = 0;
                }
                c @ (b'{' | b'}') => {
                    if i > 0 || c == b'}' || spec > 0 && b.get(i + 1) == Some(&b'{') {
                        self.take(kind, i)
                    }
                    if c == b'}' {
                        return (spec > 0).then_some(());
                    }
                    if spec >= 3 {
                        return None;
                    }
                    self.take(Op, 1);
                    if self.code(spec + 1)? {
                        i = 0;
                        continue;
                    }
                    if self.rest.starts_with(':') {
                        self.take(Op, 1);
                        self.middle(quote, kind, raw, spec + 1)?;
                        if !self.rest.starts_with('}') {
                            return Some(());
                        }
                    }
                    self.take(Op, 1);
                    i = 0;
                }
                _ => i += 1,
            }
        }
    }
}

// Split only at this level, keeping nested targets and expressions intact.
pub(super) fn items<'a>(tokens: &'a [Token<'a>]) -> impl Iterator<Item = &'a [Token<'a>]> {
    let mut depth = 0usize;
    tokens.split(move |t| match t.raw {
        _ if t.kind != Op => false,
        "(" | "[" | "{" => {
            depth += 1;
            false
        }
        ")" | "]" | "}" => {
            depth = depth.saturating_sub(1);
            false
        }
        _ => t.raw == "," && depth == 0,
    })
}

// The structural lexer splits interpolations. The portable loader anchor
// uses one STRING per original literal, including whitespace inside fields.
pub(super) fn operand_tokens(source: &str, args: &[Token]) -> String {
    let mut result = Vec::new();
    let mut depth = 0;
    let mut start = 0;
    for t in args {
        if t.kind == Start {
            if depth == 0 {
                start = t.start;
            }
            depth += 1;
        } else if t.kind == End {
            depth -= 1;
            if depth == 0 {
                result.push(("STRING", &source[start..t.start + t.raw.len()]));
            }
        } else if depth == 0 {
            let tag = match t.kind {
                Name => "NAME",
                Str => "STRING",
                Number => "NUMBER",
                _ => "OP",
            };
            result.push((tag, t.raw));
        }
    }
    crate::graph::ascii(&serde_json::json!(result).to_string())
}
