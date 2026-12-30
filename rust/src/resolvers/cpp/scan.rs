//! The preprocessor lines of C, C++ and HLSL. No macro is expanded and no branch is chosen, so a keyword that a macro
//! makes is not seen. `__has_include` and `__has_embed` take nothing from a file, so they are not reported.
pub use super::cursor::Cursor;
use super::{
    cursor::{BLANKS, Scanned, TRIGRAPHS, Token, invalid, is_gap, is_name, is_word, joined, raw_prefix},
    types::{CppOp, Dialect, ScanError},
};
use crate::cfamily::{
    lang_rules::sha256_hex,
    tokens::{count_newlines, py_is_digit},
};
use std::collections::BTreeSet;

const MAX_OPERAND: usize = 8192;
const MAX_DEPTH: usize = 512;
const MAX_OPS: usize = 1_000_000;

const HEADER_UNIT: &str = "cpp-header-unit";
const MODULE_IMPORT: &str = "cpp-module-import";
const MODULE_IMPL: &str = "cpp-module-impl";

fn incomplete<T>(line: u32) -> Scanned<T> {
    invalid("cpp-incomplete-declaration", line)
}

/// Whether the rest of the text stays unread after this fault.
pub fn is_limit(cause: &str) -> bool {
    cause.ends_with("-cap")
}

/// `src` has no byte order mark and no `\r`. A fault hides no operation behind it. Only the first one is named, and one
/// that a compiler can skip together with its line is not.
pub fn scan(src: &str, dialect: Dialect) -> (Vec<CppOp>, Vec<ScanError>) {
    let mut scanner = Scanner::new(src, dialect, Reader::Clang);
    let mut limit = scanner.run().err();
    let mut ops = std::mem::take(&mut scanner.ops);
    if scanner.is_doubtful {
        let others = if dialect == Dialect::Hlsl { &[Reader::ClangSkips][..] } else { &[Reader::ClangSkips, Reader::Gcc] };
        for &reader in others {
            if limit.is_some() {
                break;
            }
            let mut other = Scanner::new(src, dialect, reader);
            limit = other.run().err();
            let known: BTreeSet<_> = ops.iter().map(|op| (op.offset, op.operand.clone())).collect();
            let found = other.ops.len();
            other.ops.retain(|op| !known.contains(&(op.offset, op.operand.clone())));
            // Clang can read the branch of one such line and skip that of another. No reading here is such a mixture.
            if scanner.open_lines > 1 && (!other.ops.is_empty() || found < ops.len()) {
                scanner.fault = scanner.fault.or(scanner.open_line.clone());
            }
            ops.append(&mut other.ops);
            scanner.fault = scanner.fault.or(other.fault);
            scanner.cur.undecided = scanner.cur.undecided.or(other.cur.undecided);
        }
        ops.sort_by_key(|op| op.offset);
    }
    let errors = scanner.fault.into_iter().chain(limit).collect();
    count_characters(src, &mut ops);
    if dialect != Dialect::Hlsl && src.contains("??") {
        let readings = |op: CppOp| {
            let other = with_trigraphs(&op);
            std::iter::once(op).chain(other)
        };
        ops = ops.into_iter().flat_map(readings).collect();
    }
    // Some compilers read `??=` as `#` and `??/` as `\`, others do not. No one can say what such a text includes.
    let trigraph = ["??=", "??/"].iter().filter_map(|trigraph| src.find(trigraph)).min();
    for (doubt, at) in [("trigraph", trigraph), ("raw-string", scanner.cur.undecided)] {
        let Some(at) = at else {
            continue;
        };
        let offset = src[..at].chars().count() as u32;
        let place = ops.iter().position(|op| op.offset > offset).unwrap_or(ops.len());
        let uncertain = CppOp {
            form: "cpp-include",
            line: 1 + count_newlines(&src.as_bytes()[..at]),
            offset,
            delimiter: "none",
            operand: format!("{doubt}:{}", sha256_hex(src.as_bytes())),
            literal: None,
            flags: CppOp::TRIGRAPH_UNCERTAIN,
        };
        ops.insert(place, uncertain);
    }
    (ops, errors)
}

/// Turns byte offsets into character offsets. A declaration comes after an include that stands inside it, so the
/// offsets do not always grow.
fn count_characters(src: &str, ops: &mut [CppOp]) {
    if src.is_ascii() {
        return;
    }
    let mut by_offset: Vec<&mut CppOp> = ops.iter_mut().collect();
    by_offset.sort_by_key(|op| op.offset);
    let (mut at, mut characters) = (0, 0);
    for op in by_offset {
        let end = op.offset as usize;
        characters += src[at..end].chars().count() as u32;
        at = end;
        op.offset = characters;
    }
}

/// The same request for a compiler that reads trigraphs, if that changes the header name. Only its options say which
/// of the two files it opens, so both count.
fn with_trigraphs(op: &CppOp) -> Option<CppOp> {
    let literal = op.literal.as_deref().filter(|_| op.operand.contains("??"))?;
    let (open, close) = if op.delimiter == "quote" { ("\"", '"') } else { ("<", '>') };
    let operand = op.operand.strip_prefix(open)?;
    let text = TRIGRAPHS.iter().fold(operand.to_owned(), |text, (three, one)| text.replace(three, one));
    let mut other = CppOp { operand: format!("{open}{text}"), ..op.clone() };
    match text.split_once(close) {
        Some((name, _)) if name == literal => return None,
        Some((name, _)) => other.literal = Some(name.into()),
        // The `>` of `??>` was the only one.
        None => (other.literal, other.delimiter, other.flags) = (None, "none", op.flags | CppOp::COMPUTED),
    }
    Some(other)
}

/// Length of the words and operators at the start that can neither begin nor end a declaration, and the last of them.
fn plain(text: &str) -> Option<(usize, &str)> {
    let bytes = text.as_bytes();
    let (mut at, mut last) = (0, None);
    while let Some(&first) = bytes.get(at) {
        let word = bytes[at..].iter().take_while(|&&b| is_word(char::from(b)) && b.is_ascii()).count();
        let len = match first {
            b'0'..=b'9' => break,
            b'?' if bytes[at..].starts_with(b"??") => break,
            b';' | b'=' | b'+' | b'-' | b',' | b':' | b'*' | b'&' | b'|' | b'!' | b'~' | b'^' | b'>' | b'?' => 1,
            _ if word == 0 || bytes.get(at + word).is_some_and(|b| matches!(b, b'\\' | b'\'' | b'"' | 0x80..)) => break,
            _ => word,
        };
        let token = &text[at..at + len];
        if ["import", "module", "export", "__has_"].iter().any(|start| token.starts_with(start)) {
            break;
        }
        last = Some(token);
        at += len;
        at += bytes[at..].iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
    }
    Some((at, last?))
}

/// After one of these, `import` and `module` are names.
fn takes_name(token: &str) -> bool {
    matches!(
        token,
        "." | "->" | "::" | "=" | "(" | "[" | "," | "+" | "-" | "*" | "/" | "%" | "&" | "|" | "!" | "~" | "^" | "?"
            | ":" | "<" | ">" | "int" | "void" | "char" | "short" | "long" | "float" | "double" | "bool" | "and"
            | "and_eq" | "bitand" | "bitor" | "compl" | "not" | "not_eq" | "or" | "or_eq" | "xor" | "xor_eq"
            | "signed" | "unsigned" | "auto" | "struct" | "class" | "union" | "enum" | "using" | "typedef"
            | "typename" | "const" | "volatile" | "static" | "extern" | "mutable" | "inline" | "virtual" | "friend"
            | "return" | "goto" | "sizeof" | "decltype" | "new" | "delete" | "case" | "operator" | "template"
            | "namespace" | "throw" | "co_return" | "co_yield" | "co_await" | "constexpr" | "consteval"
            | "constinit" | "thread_local"
    )
}

/// No module and no macro can have such a name.
fn is_keyword(token: &str) -> bool {
    takes_name(token)
        || matches!(
            token,
            "alignas" | "alignof" | "asm" | "break" | "catch" | "char8_t" | "char16_t" | "char32_t" | "concept"
                | "const_cast" | "continue" | "default" | "do" | "dynamic_cast" | "else" | "explicit" | "export"
                | "false" | "for" | "if" | "noexcept" | "nullptr" | "private" | "protected" | "public" | "register"
                | "reinterpret_cast" | "requires" | "static_assert" | "static_cast" | "switch" | "this" | "true"
                | "try" | "typeid" | "wchar_t" | "while"
        )
}

fn is_hash(token: &str) -> bool {
    matches!(token, "#" | "%:")
}

/// `shape` has `I` for a name and `H` for a header. Names after the first one are macros that can supply the rest.
fn is_head(shape: &str, import: bool) -> bool {
    let dotted = |text: &'_ str| -> Option<usize> {
        let mut len = text.starts_with('I').then_some(1)?;
        while text[len..].starts_with(".I") {
            len += 2;
        }
        Some(len)
    };
    let part = |text: &str| text.strip_prefix(':').and_then(dotted).map(|len| len + 1);
    let named = dotted(shape).map(|len| len + part(&shape[len..]).unwrap_or(0));
    let imported = if shape.starts_with('H') { Some(1) } else { part(shape) };
    let end = named.or(imported.filter(|_| import));
    end.is_some_and(|end| shape[end..].bytes().all(|b| b == b'I'))
}

/// The characters after a position. It only moves on, so all calls together read the text once.
#[derive(Default)]
struct Window {
    from: usize,
    to: usize,
    characters: usize,
}

impl Window {
    fn move_to<'a>(&mut self, text: &'a str, at: usize) -> &'a str {
        if at < self.to {
            self.characters -= text[self.from..at].chars().count();
        } else {
            (self.to, self.characters) = (at, 0);
        }
        self.from = at;
        let missing = 2 * MAX_OPERAND - self.characters;
        for ch in text[self.to..].chars().take(missing) {
            self.to += ch.len_utf8();
            self.characters += 1;
        }
        &text[self.from..self.to]
    }
}

/// What stands before `import` or `module`.
struct Introducer {
    import: bool,
    exported: bool,
    in_braces: bool,
    /// A `:` after it would make it a label.
    label: bool,
}

/// Whether the text begins with one name, as a variable has it. A module may have dots, and a header has quotes.
fn names_value(text: &str) -> bool {
    let text = text.trim_start_matches(is_gap);
    let behind = text.trim_start_matches(|ch: char| ch == '_' || ch.is_alphanumeric());
    behind.len() < text.len() && behind.trim_start_matches(is_gap).starts_with([';', ',', '='])
}

/// Whether the text after `import` or `module` declares something. `after` is only a part of the text, so that a file
/// full of such words is not read again for each of them.
fn declares(after: &str, whole: bool, dialect: Dialect, line: u32, intro: &Introducer) -> Scanned<bool> {
    let mut cur = Cursor::new(after, dialect);
    let mut shape = String::new();
    let (mut line_start, mut directive) = (false, false);
    let mut steps = 0;
    let suffixed = |shape: &str| (shape.ends_with("II") || shape.ends_with("HI")) && is_head(shape, intro.import);
    while steps < 64 {
        let Some(ch) = cur.current() else {
            if whole {
                return Ok(is_head(&shape, intro.import));
            }
            break;
        };
        let gap = cur.rest().len() - cur.rest().trim_start_matches(is_gap).len();
        if gap > 0 {
            if cur.rest()[..gap].contains('\n') {
                (line_start, directive) = (true, false);
                // The macro at the end can supply the semicolon.
                if suffixed(&shape) {
                    return Ok(true);
                }
            }
            cur.at += gap;
            continue;
        }
        let header = intro.import && shape.is_empty() && !directive;
        if header && ch == '"' {
            return Ok(true);
        }
        let token = match cur.token(header) {
            Ok(token) => token,
            // This `<` can be an ordinary comparison.
            Err(_) if whole || cur.rest().starts_with('\n') => return Ok(false),
            Err(_) => break,
        };
        if token == " " {
            continue;
        }
        if line_start && is_hash(&token) {
            if is_head(&shape, intro.import) {
                return Ok(true);
            }
            directive = true;
        }
        line_start = false;
        if directive {
            continue;
        }
        steps += 1;
        if is_keyword(&token) && suffixed(&shape) {
            return Ok(true);
        }
        match &*token {
            "(" => return Ok(shape == "I" && (intro.import || intro.exported)),
            ";" | "<:" => return Ok(is_head(&shape, intro.import)),
            "[" if shape.ends_with('[') => return Ok(is_head(&shape[..shape.len() - 1], intro.import)),
            ":" if shape.is_empty() && intro.label => return Ok(false),
            "." | ":" | "[" => shape.push_str(&token),
            // With trigraphs the name goes on after this `>`.
            _ if header && ch == '<' && token.ends_with("??>") => return Ok(true),
            _ if header && ch == '<' => shape.push('H'),
            _ if !is_keyword(&token) && !py_is_digit(ch) && is_name(&token) => shape.push('I'),
            _ => return Ok(false),
        }
    }
    if shape.is_empty() && intro.in_braces { Ok(false) } else { incomplete(line) }
}

/// An operation whose end is not reached yet.
struct Operand {
    op: CppOp,
    /// The tokens in `op.operand`.
    parts: usize,
    gap: bool,
    nested: u32,
}

impl Operand {
    /// `offset` counts bytes until the whole text is read.
    fn new(form: &'static str, line: u32, offset: usize, flags: u32) -> Self {
        let offset = offset as u32;
        let op = CppOp { form, line, offset, delimiter: "none", operand: String::new(), literal: None, flags };
        Self { op, parts: 0, gap: false, nested: 0 }
    }

    /// A space that counts only between two tokens.
    fn space(&mut self) {
        self.gap = self.parts > 0;
    }

    fn append(&mut self, token: &str) -> Scanned<()> {
        let op = &mut self.op;
        let quoted = token.starts_with(['"', '<']);
        match token {
            "(" | "[" | "{" | "<%" | "<:" => self.nested += 1,
            ")" | "]" | "}" | "%>" | ":>" if self.nested > 0 => self.nested -= 1,
            _ if self.nested == 0 && (quoted || matches!(token, "import" | "module")) => op.literal = None,
            _ => {}
        }
        if self.parts == 0 && quoted && token.len() > 1 {
            if token.len() == 2 {
                return invalid("invalid-operand", op.line);
            }
            op.literal = Some(token[1..token.len() - 1].into());
            op.delimiter = if token.starts_with('"') { "quote" } else { "angle" };
            if op.form == MODULE_IMPORT {
                op.form = HEADER_UNIT;
            }
        }
        if op.operand.len() + usize::from(self.gap) + token.len() > MAX_OPERAND {
            return invalid("layer-operand-cap", op.line);
        }
        if self.gap {
            op.operand.push(' ');
        }
        op.operand.push_str(token);
        self.parts += 1;
        self.gap = false;
        Ok(())
    }

    /// Only GCC opens the name after a `<` without the `>`, and it reads no HLSL. Nobody does that for a `"`.
    fn open_ended(mut self, text: &str) -> Option<Self> {
        let end = ["//", "/*"].iter().filter_map(|comment| text.find(comment)).min().unwrap_or(text.len());
        let operand = text[..end].trim_end_matches(is_gap);
        let name = operand.strip_prefix('<').filter(|name| !name.is_empty() && operand.len() <= MAX_OPERAND)?;
        (self.op.literal, self.op.delimiter) = (Some(name.into()), "angle");
        self.op.operand = operand.into();
        Some(self)
    }

    fn emit(self, ops: &mut Vec<CppOp>) -> Scanned<()> {
        let mut op = self.op;
        let private = op.operand.strip_prefix(':').is_some_and(|name| name.trim_start_matches(' ') == "private");
        if op.form == MODULE_IMPL && (op.operand.is_empty() || private) {
            return Ok(());
        }
        if op.operand.is_empty() {
            return invalid("invalid-operand", op.line);
        }
        if op.literal.is_none() && op.form != MODULE_IMPL {
            let end = ["[[", "<:<:"].iter().filter_map(|attribute| op.operand.find(attribute)).min();
            let name = &op.operand[..end.unwrap_or(op.operand.len())];
            let module = |ch: char| !ch.is_ascii() || ch.is_ascii_alphanumeric() || "_$.: ".contains(ch);
            if op.form != MODULE_IMPORT || name.is_empty() || !name.chars().all(module) {
                op.flags |= CppOp::COMPUTED;
            }
        }
        if ops.len() >= MAX_OPS {
            return invalid("cpp-site-cap", op.line);
        }
        ops.push(op);
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Depths {
    braces: u32,
    parens: u32,
    attributes: u32,
}

impl Depths {
    fn min(self, other: Self) -> Self {
        Self {
            braces: self.braces.min(other.braces),
            parens: self.parens.min(other.parens),
            attributes: self.attributes.min(other.attributes),
        }
    }
}

/// Where the text stands between two tokens. Each arm of a condition starts with the same one.
#[derive(Clone)]
struct State<'a> {
    depths: Depths,
    /// A declaration can start here.
    boundary: bool,
    exported: bool,
    previous: Token<'a>,
}

/// An open `#if`.
struct Level<'a> {
    line: u32,
    /// Where the current arm starts.
    arm: usize,
    entry: State<'a>,
    /// The lowest depths at the end of an arm. `None` in the first one.
    low: Option<Depths>,
    any_boundary: bool,
    /// After one arm, `import` is no name.
    open_exit: bool,
    seen_else: bool,
    /// An `#if 1` or `#elif 1` was read, so nobody reads the arms behind it.
    taken: bool,
    /// Nobody reads this arm: it is the one of an `#if 0`, or stands behind a taken one or inside of such an arm.
    dead: bool,
}

/// Compilers do not agree where some lines end, so a text with such a line is read in the way of each. An include that
/// one of them opens counts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reader {
    /// Reads every branch that is not dead. There an `#error` or the like ends with its line, whatever is open in it.
    Clang,
    /// Skips every branch. There a comment is a comment, also in an `#error` or in a header name.
    ClangSkips,
    /// Reads a skipped line like another one.
    Gcc,
}

struct Directive<'a> {
    /// Empty right after the `#`.
    name: Token<'a>,
    line: u32,
    offset: usize,
    load: Option<Operand>,
    /// `#error`, `#warning` or `#pragma mark`: compilers do not agree whether a comment or a string can start here.
    raw: bool,
    /// The next word is the first one after the name.
    first: bool,
}

/// What the next token belongs to: the directive of this line, else the declaration around it.
fn open_operand<'o>(
    directive: &'o mut Option<Directive<'_>>,
    declaration: &'o mut Option<Operand>,
) -> Option<&'o mut Operand> {
    match directive {
        Some(directive) => directive.load.as_mut(),
        None => declaration.as_mut(),
    }
}

struct Scanner<'a> {
    cur: Cursor<'a>,
    window: Window,
    ops: Vec<CppOp>,
    fault: Option<ScanError>,
    /// The first `#error` or the like in a branch whose text goes on in the next line for some compilers, and how many
    /// there are. Such a comment can take the whole text, so it is not looked for again and again.
    open_line: Option<ScanError>,
    open_lines: usize,
    /// A line hides other lines from one reader than from another.
    is_doubtful: bool,
    reader: Reader,
    levels: Vec<Level<'a>>,
    state: State<'a>,
    /// An `import` or `module` up to its semicolon.
    declaration: Option<Operand>,
    /// Whether the file declares a type of its own that is called `module` or `import`.
    has_type: [bool; 2],
    /// `pop_macro` can bring a macro back, so no `#undef` is the end of it.
    has_pop_macro: bool,
}

impl<'a> Scanner<'a> {
    fn new(src: &'a str, dialect: Dialect, reader: Reader) -> Self {
        let depths = Depths { braces: 0, parens: 0, attributes: 0 };
        Self {
            cur: Cursor::new(src, dialect),
            window: Window::default(),
            ops: vec![],
            fault: None,
            open_line: None,
            open_lines: 0,
            is_doubtful: false,
            reader,
            levels: vec![],
            state: State { depths, boundary: true, exported: false, previous: "".into() },
            declaration: None,
            has_type: [false; 2],
            has_pop_macro: joined(src).contains("pop_macro"),
        }
    }

    fn conditional(&self) -> u32 {
        if self.levels.is_empty() { 0 } else { CppOp::CONDITIONAL }
    }

    /// Keeps the first fault, because the others often follow from it. Only a limit ends the reading.
    fn note(&mut self, fault: ScanError) -> Scanned<()> {
        if is_limit(fault.cause) {
            return Err(fault);
        }
        self.fault.get_or_insert(fault);
        Ok(())
    }

    /// The same for a fault that ends with its line and hides nothing. In a condition the line can be one that no
    /// compiler reads, so it is no fault there.
    fn note_line(&mut self, fault: ScanError) -> Scanned<()> {
        if self.levels.is_empty() || is_limit(fault.cause) { self.note(fault) } else { Ok(()) }
    }

    fn note_incomplete(&mut self, line: u32) {
        self.fault.get_or_insert(ScanError { cause: "cpp-incomplete-declaration", line: Some(line) });
    }

    fn emit(&mut self, operand: Operand) -> Scanned<()> {
        operand.emit(&mut self.ops).or_else(|fault| self.note_line(fault))
    }

    /// Ends only at a limit.
    fn run(&mut self) -> Scanned<()> {
        let hlsl = self.cur.dialect == Dialect::Hlsl;
        let mut directive: Option<Directive<'a>> = None;
        let mut line_start = true;
        // 1 after `__has_include` and the like, 2 after its parenthesis.
        let mut probe = 0;
        while let Some(ch) = self.cur.current() {
            let (line, start) = (self.cur.line, self.cur.at);
            if ch == '\n' {
                self.cur.line += 1;
                self.cur.at += 1;
                if let Some(load) = directive.take().and_then(|directive| directive.load) {
                    self.emit(load)?;
                }
                (line_start, probe) = (true, 0);
                if let Some(declaration) = &mut self.declaration {
                    declaration.space();
                }
                continue;
            }
            let declaring = self.declaration.is_some();
            let operand = open_operand(&mut directive, &mut self.declaration);
            let reading = operand.is_some();
            let unread = operand.as_ref().is_some_and(|it| it.parts == 0 && it.op.form != MODULE_IMPL);
            if BLANKS.contains(&ch) || (!ch.is_ascii() && is_gap(ch)) {
                let rest = self.cur.rest();
                self.cur.at += rest.find(|ch| ch == '\n' || !is_gap(ch)).unwrap_or(rest.len());
                if let Some(operand) = operand {
                    operand.space();
                }
                continue;
            }
            let quiet = !declaring && self.state.depths.attributes == 0 && probe == 0;
            if quiet && directive.is_none() && let Some((len, last)) = plain(self.cur.rest()) {
                self.cur.at += len;
                (self.state.boundary, self.state.exported) = (last == ";", false);
                self.state.previous = last.into();
                line_start = false;
                continue;
            }
            let raw = directive.as_ref().is_some_and(|directive| directive.raw);
            let skippable = match directive.as_ref().map(|directive| &*directive.name) {
                Some("if") => self.levels.len() > 1,
                Some("elif") => true,
                _ => !self.levels.is_empty(),
            };
            let is_dead = self.reader == Reader::ClangSkips || self.levels.last().is_some_and(|level| level.dead);
            let skipped = skippable && is_dead && self.reader != Reader::Gcc;
            let ends_with_line = raw && !skipped && self.reader != Reader::Gcc;
            if ends_with_line && (self.fault.is_some() || (self.open_line.is_some() && !self.levels.is_empty())) {
                self.cur.finish_line();
                let text = &self.cur.text[start..self.cur.at];
                if text.contains("/*") || text.contains("R\"") {
                    self.is_doubtful = true;
                    self.open_lines += 1;
                }
                continue;
            }
            let token = if ";{}[]()=+-,*&|!~^>".contains(ch) || (ch == ':' && !declaring) {
                self.cur.at += 1;
                Token::from(&self.cur.text[start..=start])
            } else {
                let header = probe == 2 || unread;
                let restart = self.cur.clone();
                let token = self.cur.token(header);
                let is_doubtful = header
                    && match &token {
                        // For Clang a `\"` never ends a name.
                        Ok(token) => (skippable || token.starts_with('"')) && is_ambiguous(token, self.cur.rest()),
                        Err(fault) => skippable && !is_limit(fault.cause) && self.cur.text[start..self.cur.at].contains("/*"),
                    };
                if is_doubtful {
                    self.is_doubtful = true;
                    // For Clang a `"` name goes on also in a branch that it reads.
                    let is_plain = skipped || (self.reader != Reader::Gcc && self.cur.text[start..].starts_with('"'));
                    if token.is_ok() {
                        self.note(ScanError { cause: "cpp-ambiguous-header", line: Some(line) })?;
                    }
                    if token.is_ok() || is_plain {
                        // Nobody can say where the name ends, so there is none.
                        match &mut directive {
                            Some(directive) => directive.load = None,
                            None => self.declaration = None,
                        }
                    }
                    if is_plain {
                        self.cur = restart;
                        probe = 0;
                        continue;
                    }
                }
                if ends_with_line && (token.is_err() || joined(&self.cur.text[start..self.cur.at]).contains('\n')) {
                    // Some compilers see no comment and no string here, so for them the next line is a new one.
                    self.is_doubtful = true;
                    let fault = ScanError { cause: "cpp-ambiguous-directive", line: Some(line) };
                    match token {
                        Err(fault) => self.note(fault)?,
                        Ok(_) => self.note_line(fault.clone())?,
                    }
                    self.open_line.get_or_insert_with(|| fault.clone());
                    self.open_lines += 1;
                    self.cur = Cursor { undecided: self.cur.undecided, ..restart };
                    self.cur.finish_line();
                    continue;
                }
                let token = match token {
                    Ok(token) => token,
                    Err(fault) => match fault.cause {
                        // No compiler finds anything behind it.
                        "cpp-unterminated-comment" | "cpp-unterminated-raw" => {
                            self.note(fault)?;
                            self.cur.at = self.cur.text.len();
                            continue;
                        }
                        "cpp-raw-delimiter" => {
                            if self.cur.skip_quoted() {
                                self.note_line(fault)?;
                            } else {
                                self.note(fault)?;
                            }
                            joined(&self.cur.text[start..self.cur.at])
                        }
                        // A header name without an end takes the rest of its line.
                        _ => {
                            self.note_line(fault)?;
                            let load = match &mut directive {
                                Some(directive) => directive.load.take(),
                                None => {
                                    self.declaration = None;
                                    None
                                }
                            };
                            let text = joined(&self.cur.text[start..self.cur.at]);
                            self.is_doubtful = true;
                            if self.reader == Reader::Gcc
                                && let Some(open) = load.and_then(|load| load.open_ended(&text))
                            {
                                self.emit(open)?;
                            }
                            continue;
                        }
                    },
                };
                if token == " " {
                    if let Some(operand) = open_operand(&mut directive, &mut self.declaration) {
                        operand.space();
                    }
                    continue;
                }
                if std::mem::take(&mut self.cur.unmatched) && reading {
                    self.note_line(ScanError { cause: "invalid-operand", line: Some(line) })?;
                    // Compilers warn about the quote and open the name before it.
                    let operand = match &mut directive {
                        Some(directive) => directive.load.take(),
                        None => self.declaration.take(),
                    };
                    if let Some(operand) = operand {
                        self.emit(operand)?;
                    }
                    continue;
                }
                token
            };
            if line_start && is_hash(&token) {
                directive =
                    Some(Directive { name: "".into(), line, offset: start, load: None, raw: false, first: true });
                (line_start, probe) = (false, 0);
                continue;
            }
            line_start = false;
            let probing = directive.as_ref().is_none_or(|it| it.load.is_some() || matches!(&*it.name, "if" | "elif"));
            if probing {
                let probes = matches!(&*token, "__has_include" | "__has_include_next" | "__has_embed");
                probe = if probe == 1 && token == "(" { 2 } else { u8::from(probes) };
            }
            if let Some(directive) = &mut directive {
                if directive.name.is_empty() {
                    self.condition(&token, line, directive.line)?;
                    let form = match &*token {
                        "include" => Some("cpp-include"),
                        "include_with_pragmas" if hlsl => Some("cpp-include"),
                        "import" => Some("cpp-import"),
                        "include_next" => Some("cpp-include-next"),
                        "embed" => Some("cpp-embed"),
                        _ => None,
                    };
                    let flags = self.conditional();
                    directive.load = form.map(|form| Operand::new(form, directive.line, directive.offset, flags));
                    directive.raw = matches!(&*token, "warning" | "error");
                    directive.name = token;
                    continue;
                }
                if directive.first {
                    directive.raw |= directive.name == "pragma" && token == "mark";
                    if let Some(prefix) = raw_prefix(&token) {
                        self.define(&directive.name, prefix, directive.offset);
                    }
                    directive.first = false;
                }
                if let Some(Err(fault)) = directive.load.as_mut().map(|load| load.append(&token)) {
                    directive.load = None;
                    self.note_line(fault)?;
                }
                continue;
            }
            if hlsl {
                continue;
            }
            if !self.extend(&token, ch)? {
                self.statement(token, line, start);
            }
        }
        if let Some(load) = directive.and_then(|directive| directive.load) {
            self.emit(load)?;
        }
        if hlsl && let Some(line) = self.levels.last().map(|level| level.line) {
            self.note(ScanError { cause: "hlsl-unbalanced-conditional", line: Some(line) })?;
        }
        if let Some(it) = self.declaration.take() && it.op.operand != ":" {
            self.note_incomplete(it.op.line);
        }
        Ok(())
    }

    /// Keeps the first `#define` that can still hold. An `#undef` ends it only if both stand in the same arm, or the
    /// `#undef` further out. A macro with parameters does not replace a name in front of a string.
    fn define(&mut self, directive: &str, prefix: usize, at: usize) {
        let arm = self.levels.last().map_or(0, |level| level.arm);
        let with_parameters = self.cur.current() == Some('(');
        let defined = &mut self.cur.raw_macros[prefix];
        match directive {
            "define" if !with_parameters => *defined = defined.or(Some(at)),
            "undef" if !self.has_pop_macro => *defined = defined.filter(|&defined| defined < arm),
            _ => {}
        }
    }

    /// `#if`, `#else`, `#endif` and their kin. Other directives change nothing.
    fn condition(&mut self, word: &str, line: u32, hash_line: u32) -> Scanned<()> {
        let starts = matches!(word, "if" | "ifdef" | "ifndef");
        let ends = word == "endif";
        if !starts && !ends && !matches!(word, "else" | "elif" | "elifdef" | "elifndef") {
            return Ok(());
        }
        // What it declares depends on the branch, so nothing is guessed from it.
        if let Some(torn) = self.declaration.take() {
            self.note_incomplete(torn.op.line);
        }
        let constant = if matches!(word, "if" | "elif") { self.constant() } else { None };
        if starts {
            let dead = self.levels.last().is_some_and(|level| level.dead) || constant == Some(false);
            if self.levels.len() >= MAX_DEPTH {
                return invalid("cpp-conditional-cap", line);
            }
            self.levels.push(Level {
                line: hash_line,
                arm: self.cur.at,
                entry: self.state.clone(),
                low: None,
                any_boundary: false,
                open_exit: false,
                seen_else: false,
                taken: constant == Some(true),
                dead,
            });
            return Ok(());
        }
        let hlsl = self.cur.dialect == Dialect::Hlsl;
        let group = self.levels.pop();
        let is_misplaced = group.as_ref().is_none_or(|group| group.seen_else && !ends);
        if hlsl && is_misplaced {
            self.note(ScanError { cause: "hlsl-unbalanced-conditional", line: Some(line) })?;
        }
        let Some(mut group) = group else {
            return Ok(());
        };
        let state = &mut self.state;
        let low = group.low.map_or(state.depths, |low| low.min(state.depths));
        group.low = Some(low);
        group.any_boundary |= state.boundary;
        group.open_exit |=
            !takes_name(&state.previous) && (state.previous != "export" || !takes_name(&group.entry.previous));
        if !ends {
            group.seen_else |= word == "else";
            let outer = self.levels.last().is_some_and(|level| level.dead);
            group.dead = outer || group.taken || constant == Some(false);
            group.taken |= constant == Some(true);
            group.arm = self.cur.at;
            *state = group.entry.clone();
            self.levels.push(group);
            return Ok(());
        }
        state.depths = if group.seen_else { low } else { low.min(group.entry.depths) };
        state.boundary = group.any_boundary || (!group.seen_else && group.entry.boundary);
        state.exported = group.entry.exported;
        if state.boundary || group.open_exit {
            state.previous = "".into();
        } else if !group.seen_else || state.previous == "export" {
            state.previous = group.entry.previous;
        }
        Ok(())
    }

    /// The value of an `#if 0` or `#if 1`. Every other condition depends on the build.
    fn constant(&self) -> Option<bool> {
        let mut end = self.cur.clone();
        end.finish_line();
        let text = joined(&self.cur.text[self.cur.at..end.at]);
        let text = text.trim_matches(is_gap);
        let value = text.starts_with('1');
        let rest = text.strip_prefix(['0', '1'])?.trim_start_matches(is_gap);
        let is_comment = |rest: &str| {
            let block = rest.strip_prefix("/*").and_then(|rest| rest.strip_suffix("*/"));
            rest.starts_with("//") || block.is_some_and(|text| !text.contains("*/"))
        };
        (rest.is_empty() || is_comment(rest)).then_some(value)
    }

    /// Whether the token belongs to the open declaration. If it shows that there is none, the declaration is dropped.
    fn extend(&mut self, token: &str, ch: char) -> Scanned<bool> {
        let Some(declaration) = &mut self.declaration else {
            return Ok(false);
        };
        let Operand { op, parts, nested, .. } = &*declaration;
        let outside = *nested == 0;
        if token == ";" && outside {
            if let Some(declaration) = self.declaration.take() {
                self.emit(declaration)?;
            }
            self.state.boundary = true;
            self.state.previous = ";".into();
            return Ok(true);
        }
        // Labels, expressions, and variables or functions with such a name.
        let is_none = (op.operand == ":" && (token == "return" || py_is_digit(ch) || !is_name(token)))
            || (*parts == 0 && ".(){}[]+-*/,&!|%?".contains(ch))
            || (outside && token == "(" && *parts == 1 && op.form == MODULE_IMPL && op.flags & CppOp::EXPORTED == 0)
            || (outside && token == "=" && *parts < 2 && op.literal.is_none());
        if is_none {
            self.declaration = None;
            return Ok(false);
        }
        if let Err(fault) = declaration.append(token) {
            self.declaration = None;
            self.note_line(fault)?;
        }
        Ok(true)
    }

    fn statement(&mut self, token: Token<'a>, line: u32, start: usize) {
        let conditional = self.conditional();
        let state = &mut self.state;
        // Macros can shift the depths. Only the short way for a boundary needs them.
        let depths = &mut state.depths;
        match &*token {
            "{" | "<%" => depths.braces += 1,
            "}" | "%>" => depths.braces = depths.braces.saturating_sub(1),
            "(" => depths.parens += 1,
            ")" => depths.parens = depths.parens.saturating_sub(1),
            _ => {}
        }
        let import = token == "import";
        let mut declared = false;
        if import || token == "module" {
            declared = state.boundary && depths.braces == 0 && depths.parens == 0 && depths.attributes == 0;
            let has_type = &mut self.has_type[usize::from(import)];
            *has_type |= conditional == 0 && matches!(&*state.previous, "struct" | "class" | "union" | "enum");
            // `import x;` inside of a type or a function makes a value of that type.
            let is_value = depths.braces > 0 && *has_type && names_value(self.cur.rest());
            if !declared && !takes_name(&state.previous) && !is_value {
                let after = self.window.move_to(self.cur.text, self.cur.at);
                let whole = after.len() == self.cur.rest().len();
                let in_braces = depths.braces > 0;
                let label = in_braces && matches!(&*state.previous, "{" | "<%" | ";");
                let intro = Introducer { import, exported: state.exported, in_braces, label };
                declared = declares(after, whole, self.cur.dialect, self.cur.line, &intro).unwrap_or_else(|fault| {
                    self.fault.get_or_insert(fault);
                    false
                });
            }
        }
        if token == "export" {
            state.exported = true;
        } else if declared {
            let form = if import { MODULE_IMPORT } else { MODULE_IMPL };
            let exported = if state.exported { CppOp::EXPORTED } else { 0 };
            self.declaration = Some(Operand::new(form, line, start, conditional | exported));
            state.exported = false;
        } else if depths.attributes > 0 {
            match &*token {
                "[" => depths.attributes += 1,
                "]" => depths.attributes -= 1,
                _ => {}
            }
        } else if token == "[" && (state.boundary || state.exported) {
            depths.attributes = 1;
        } else {
            state.boundary = matches!(&*token, ";" | "}" | "%>");
            state.exported = false;
        }
        state.previous = token;
    }
}

/// Whether a compiler that skips this branch can take a part of the header name for a comment or a string that reaches
/// into the `rest` of the text.
fn is_ambiguous(token: &str, rest: &str) -> bool {
    let rest = rest.trim_start_matches(BLANKS);
    let is_last = rest.is_empty() || rest.starts_with('\n');
    if let Some(name) = token.strip_prefix('<') {
        return name.contains("/*") || (!is_last && ["//", "\"", "'"].iter().any(|start| name.contains(start)));
    }
    let name = token.strip_prefix('"').and_then(|name| name.strip_suffix('"')).unwrap_or("");
    !is_last && (name.len() - name.trim_end_matches('\\').len()) % 2 == 1
}

#[cfg(test)]
#[path = "scan_tests.rs"]
mod tests;
