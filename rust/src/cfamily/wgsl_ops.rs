#![forbid(unsafe_code)]

//! Declarations and imports of one WGSL or WESL file, with the directives of naga_oil.
//!
//! Every arm of a condition is read, because the reader does not know which one the build takes. What stands in an arm
//! is marked as conditional.

use crate::cfamily::lang_rules::LexOpts;
use crate::cfamily::lex::lex_cfamily;
use crate::cfamily::tokens::{JsRole, PaddedText, Tok, TokKind, count_newlines};
use crate::facts_types::{Op, Ops, ParseErrorFact};
use crate::python::xid::identifier;

/// Only some builds have the operation.
pub const CONDITIONAL: u32 = 0x01;
/// `public import`: other files can import the name from here.
pub const PUBLIC: u32 = 0x10;
/// The import ends with `*`.
pub const WILDCARD: u32 = 0x20;
/// An attribute stands before the declaration or import.
pub const ATTRIBUTED: u32 = 0x40;

const MAX_OPERAND_BYTES: usize = 8192;
/// Nested groups repeat their prefix in every path. Without a limit a small file could fill the memory.
const MAX_FILE_OPERAND_BYTES: usize = 64 << 20;
const MAX_GROUPS: usize = 64;
const MAX_CONDITIONS: usize = 512;
/// The search for the end of a broken statement may read the rest of the file each time.
const MAX_MISTAKES: usize = 64;

const ITEMS: [&str; 6] = ["fn", "struct", "alias", "var", "const", "override"];
const ANCHORS: [&str; 3] = ["package", "super", "self"];
const NO_NAMES: [&str; 6] = ["_", "as", "import", "else", "private", "public"];

/// `toks` are the tokens of `src` with each directive as one token, comments included.
///
/// Declarations are `wg-provider` (`#define_import_path`) and `wg-item`. Requests are `wesl-import`, `oil-import`
/// (`#import`) and `wesl-use`, a path `a::b` or `"file"::b` in the code. The first error ends the reading.
pub fn read(src: &str, toks: &[Tok]) -> Ops {
    let end = Tok { line: 1 + count_newlines(src.as_bytes()), ..end_token(src.len()) };
    let stream = Stream::new(src, toks.iter().copied(), end);
    let mut scanner = Scanner::default();
    let errors = scanner.scan_all(&stream);
    let Scanner { mut declarations, mut requests, .. } = scanner;
    count_characters(src, &mut declarations);
    count_characters(src, &mut requests);
    Ops { declarations, requests, errors }
}

/// Brings the operations into the order of the file and turns their byte offsets into characters.
fn count_characters(src: &str, ops: &mut [Op]) {
    // A directive between the brackets of `var<...>` comes after the name behind them.
    ops.sort_by_key(|op| op.offset);
    let (mut byte, mut characters) = (0, 0);
    for op in ops {
        let start = op.offset as usize;
        characters += src[byte..start].chars().count() as u32;
        byte = start;
        op.offset = characters;
    }
}

fn end_token(at: usize) -> Tok {
    Tok { kind: TokKind::Eof, start: at, end: at, line: 1, js_role: JsRole::None, hidden_raw: false }
}

fn error(cause: &str, at: &Tok) -> ParseErrorFact {
    ParseErrorFact { cause: cause.into(), line: at.line, rule: String::new(), detail: String::new() }
}

/// The detail of an error about `#MODULE::f()`, `#{MODULE}::f()` or `#{PREFIX}name::f()`.
const HIDDEN_BEGINNING: &str = "only the build knows the beginning of this path, so write the name of the module here";

fn hidden_beginning(at: &Tok) -> ParseErrorFact {
    ParseErrorFact { detail: HIDDEN_BEGINNING.into(), ..error("incomplete-wesl-path", at) }
}

type Read<T> = Result<T, ParseErrorFact>;

/// Tokens without comments. The last one is of the kind `Eof` and has no text, so whoever stands before it can look
/// at the next token.
struct Stream<'a> {
    src: &'a str,
    toks: Vec<Tok>,
}

impl<'a> Stream<'a> {
    fn new(src: &'a str, toks: impl Iterator<Item = Tok>, end: Tok) -> Self {
        let code = toks.filter(|tok| tok.kind != TokKind::Comment);
        Self { src, toks: code.chain([end]).collect() }
    }

    /// The tokens of one directive, with their places in the file.
    fn directive(src: &'a str, whole: &Tok) -> Self {
        let opts = LexOpts { wgsl: true, shader_numbers: true, ..LexOpts::default_opts() };
        let (toks, _) = lex_cfamily(&PaddedText::from_string(whole.raw(src).to_owned()), &opts, false);
        let place = |tok: Tok| Tok {
            start: whole.start + tok.start,
            end: whole.start + tok.end,
            line: whole.line + tok.line - 1,
            ..tok
        };
        Self::new(src, toks.into_iter().map(place), Tok { line: whole.line, ..end_token(whole.end) })
    }

    fn raw(&self, i: usize) -> &'a str {
        self.toks[i].raw(self.src)
    }

    fn kind(&self, i: usize) -> TokKind {
        self.toks[i].kind
    }

    /// The index of the `Eof` token.
    fn end(&self) -> usize {
        self.toks.len() - 1
    }

    /// Whether the token can name a module or an item. naga_oil also accepts the words that WESL reserves.
    fn is_name(&self, i: usize, oil: bool) -> bool {
        let raw = self.raw(i);
        let reserved = ANCHORS.contains(&raw) || NO_NAMES.contains(&raw);
        self.kind(i) == TokKind::Ident && identifier(raw) && (oil || !reserved)
    }

    fn is_quoted(&self, i: usize) -> bool {
        let inner = self.raw(i).strip_prefix('"').and_then(|raw| raw.strip_suffix('"'));
        let closed = |raw: &str| !raw.is_empty() && !raw.contains('"') && !raw.ends_with('\\');
        self.kind(i) == TokKind::Str && inner.is_some_and(closed)
    }

    /// Whether a path begins at `i`. Its first word may be a file in quotes; a string without `::` is none.
    fn begins_path(&self, i: usize) -> bool {
        matches!(self.kind(i), TokKind::Ident | TokKind::Str) && self.raw(i + 1) == "::"
    }

    /// The path `a::b::c` that begins at `i`, and the index behind it.
    fn path(&self, i: usize) -> (String, usize) {
        let mut path = self.raw(i).to_owned();
        let mut end = i + 1;
        while self.raw(end) == "::" && self.kind(end + 1) == TokKind::Ident {
            path.push_str("::");
            path.push_str(self.raw(end + 1));
            end += 2;
        }
        (path, end)
    }

    /// Whether a shader definition of naga_oil, `#{NAME}`, stands at `i`.
    fn is_definition(&self, i: usize) -> bool {
        self.raw(i) == "#" && self.raw(i + 1) == "{" && self.is_name(i + 2, true) && self.raw(i + 3) == "}"
    }

    /// Whether the definition at `i` is a value. As the beginning of a path or of a word in a path it is none.
    fn is_defined_value(&self, i: usize) -> bool {
        self.is_definition(i) && self.raw(i + 4 + usize::from(self.kind(i + 4) == TokKind::Ident)) != "::"
    }

    fn check_condition(&self, name: &str, args: std::ops::Range<usize>, at: &Tok) -> Read<()> {
        let refused = || Err(error("invalid-oil-condition", at));
        if matches!(name, "ifdef" | "ifndef") {
            let one = args.len() == 1 && (self.is_name(args.start, true) || self.kind(args.start) == TokKind::Num);
            return if one { Ok(()) } else { refused() };
        }
        let mut depth = 0;
        for i in args.clone() {
            match self.raw(i) {
                "(" => depth += 1,
                ")" if depth > 0 => depth -= 1,
                ")" | ";" | "{" | "}" => return refused(),
                _ => {}
            }
        }
        let has_value = args.clone().any(|i| matches!(self.kind(i), TokKind::Ident | TokKind::Num));
        let open_end = args.last().is_some_and(|i| self.kind(i) == TokKind::Op && self.raw(i) != ")");
        if depth > 0 || !has_value || open_end { refused() } else { Ok(()) }
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Header {
    #[default]
    None,
    Fn,
    Struct,
    /// Another declaration, or a function whose parameters are read.
    Other,
}

/// What separates the entries of a list with attributes of their own.
#[derive(Clone, Copy, Default, PartialEq)]
enum Fields {
    #[default]
    None,
    Parameters,
    Members,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Branch {
    #[default]
    None,
    If,
    Elif,
    Else,
}

/// The file, a block or a list of fields, and the declaration that is being read in it.
#[derive(Clone, Copy, Default)]
struct Scope {
    /// Inside a function or another declaration.
    local: bool,
    inherited: u32,
    fields: Fields,
    /// Open brackets inside a field, whose commas do not end it.
    nesting: usize,
    header: Header,
    attributes: u32,
    branch: Branch,
    previous: Branch,
}

impl Scope {
    fn finish(&mut self) {
        self.previous = self.branch;
        self.branch = Branch::None;
        self.attributes = 0;
        self.header = Header::None;
    }
}

/// What has to be equal at the end of every arm.
#[derive(Clone, Copy, PartialEq)]
struct Shape {
    braces: usize,
    depth: usize,
    local: bool,
    fields: Fields,
}

/// A chain from `#if` to `#endif`. Each arm begins in the scope before the chain.
struct Arms {
    opening: Tok,
    entry: Scope,
    base: usize,
    depth: usize,
    has_else: bool,
    exit: Option<Shape>,
}

#[derive(Default)]
struct Scanner {
    declarations: Vec<Op>,
    requests: Vec<Op>,
    operand_bytes: usize,
    arms: Vec<Arms>,
    braces: Vec<(Tok, Scope)>,
    scope: Scope,
    /// Blocks around this place that have a condition as attribute.
    depth: usize,
    /// The token that is read, with all that belongs to it.
    place: usize,
}

impl Scanner {
    fn flags(&self) -> u32 {
        self.scope.inherited | self.scope.attributes | if self.arms.is_empty() { 0 } else { CONDITIONAL }
    }

    fn check_depth(&self, at: &Tok) -> Read<()> {
        let open = self.depth + self.arms.len() + usize::from(self.scope.branch != Branch::None);
        if open > MAX_CONDITIONS { Err(error("wgsl-conditional-cap", at)) } else { Ok(()) }
    }

    fn op(&mut self, tag: &'static str, at: &Tok, name: String, alias: Option<&str>, flags: u32) -> Read<Op> {
        let operand = alias.map_or_else(|| name.clone(), |alias| format!("{name} as {alias}"));
        self.operand_bytes += operand.len();
        if operand.len() > MAX_OPERAND_BYTES {
            return Err(error("layer-operand-cap", at));
        }
        if self.operand_bytes > MAX_FILE_OPERAND_BYTES {
            return Err(error("wgsl-operand-total-cap", at));
        }
        Ok(Op {
            tag,
            line: at.line,
            offset: at.start as u32,
            operand,
            name: Some(name),
            alias: alias.map(str::to_owned),
            flags,
            ..Op::default()
        })
    }

    fn declare(&mut self, tag: &'static str, at: &Tok, name: String, flags: u32) -> Read<()> {
        let op = self.op(tag, at, name, None, flags)?;
        self.declarations.push(op);
        Ok(())
    }

    /// Reads one import statement from behind its keyword and returns the index behind it. Groups are flattened: each
    /// name in them is a request of its own.
    fn imports(&mut self, s: &Stream<'_>, mut i: usize, flags: u32, oil: bool) -> Read<usize> {
        let tag = if oil { "oil-import" } else { "wesl-import" };
        // With `::` behind each word. As one text it is copied at once for each name in a group.
        let mut prefix = String::new();
        let mut word = "";
        // The length of the prefix in front of each open group.
        let mut groups: Vec<usize> = Vec::new();
        let mut leaves = Vec::new();
        loop {
            let before = prefix.len();
            while matches!(s.kind(i), TokKind::Ident | TokKind::Str) && s.raw(i + 1) == "::" {
                let raw = s.raw(i);
                let climbs = raw == "super" && word == "super";
                let anchor = groups.is_empty() && (climbs || prefix.is_empty() && ANCHORS.contains(&raw));
                if !(anchor || s.is_name(i, oil) || oil && prefix.is_empty() && s.is_quoted(i)) {
                    return Err(error("invalid-import-path", &s.toks[i]));
                }
                prefix.push_str(raw);
                prefix.push_str("::");
                word = raw;
                i += 2;
            }
            let leaf = &s.toks[i];
            if s.raw(i) == "{" && (groups.is_empty() || prefix.len() > before) {
                if groups.len() == MAX_GROUPS {
                    return Err(error("wgsl-import-group-cap", leaf));
                }
                groups.push(prefix.len());
                i += 1;
                continue;
            }

            let wildcard = s.raw(i) == "*" && !prefix.is_empty();
            if !(wildcard || s.is_name(i, oil) || oil && prefix.is_empty() && s.is_quoted(i)) {
                return Err(error("invalid-import-item", leaf));
            }
            let path = [&prefix, s.raw(i)].concat();
            i += 1;
            let mut alias = None;
            if s.raw(i) == "as" {
                if wildcard || !s.is_name(i + 1, oil) {
                    return Err(error("invalid-import-alias", &s.toks[i]));
                }
                alias = Some(s.raw(i + 1));
                i += 2;
            }
            leaves.push(self.op(tag, leaf, path, alias, flags | if wildcard { WILDCARD } else { 0 })?);

            while let Some(&outer) = groups.last() {
                if s.raw(i) == "," {
                    i += 1;
                    if s.raw(i) != "}" {
                        prefix.truncate(outer);
                        break;
                    }
                }
                if s.raw(i) != "}" {
                    return Err(error("invalid-import-group", &s.toks[i]));
                }
                groups.pop();
                i += 1;
            }
            if !groups.is_empty() {
                continue;
            }
            if s.raw(i) == ";" {
                i += 1;
            } else if !oil {
                return Err(error("incomplete-wesl-import", &s.toks[i]));
            }
            if oil && s.kind(i) != TokKind::Eof {
                return Err(error("invalid-oil-import", &s.toks[i]));
            }
            self.requests.extend(leaves);
            return Ok(i);
        }
    }

    /// Reads the path at `i`, if one begins there, and returns the index of the next token to read.
    fn path_in_code(&mut self, s: &Stream<'_>, i: usize, flags: u32) -> Read<usize> {
        let at = &s.toks[i];
        let headless = s.raw(i) == "::";
        if !headless && !s.begins_path(i) {
            return Ok(i + 1);
        }
        if i > 0 && s.raw(i - 1) == "#" || i >= 4 && s.is_definition(i - 4) {
            return Err(hidden_beginning(at));
        }
        if s.raw(i) == "import" {
            return Err(error("invalid-import-path", at));
        }
        let (name, end) = s.path(i);
        let nameless = headless || at.kind == TokKind::Str && !s.is_quoted(i);
        if nameless || end == i + 1 || s.raw(end) == "::" {
            return Err(error("incomplete-wesl-path", at));
        }
        let op = self.op("wesl-use", at, name, None, flags & CONDITIONAL)?;
        self.requests.push(op);
        Ok(end)
    }

    /// `#else`, `#elif` and `#endif`.
    fn next_arm(&mut self, s: &Stream<'_>, name: &str, at: &Tok) -> Read<()> {
        let args = 2..s.end();
        let shape = Shape {
            braces: self.braces.len(),
            depth: self.depth,
            local: self.scope.local,
            fields: self.scope.fields,
        };
        let Some(arm) = self.arms.last_mut() else {
            return Err(error("unmatched-oil-condition", at));
        };
        if arm.exit.is_some_and(|exit| exit != shape) {
            return Err(error("inconsistent-oil-branches", at));
        }
        if name == "endif" {
            // Without an `#else` there is a build that skips all arms, so they must not leave a block open.
            if !args.is_empty() || !arm.has_else && shape.braces != arm.base {
                return Err(error("invalid-oil-endif", at));
            }
            self.arms.pop();
            return Ok(());
        }
        if arm.has_else {
            return Err(error("duplicate-oil-else", at));
        }
        if name == "elif" {
            s.check_condition(name, args.clone(), at)?;
        } else if !args.is_empty() {
            if !matches!(s.raw(args.start), "if" | "ifdef" | "ifndef") {
                return Err(error("invalid-oil-else", at));
            }
            s.check_condition(s.raw(args.start), args.start + 1..args.end, at)?;
        }
        arm.has_else = args.is_empty();
        arm.exit = Some(shape);
        self.braces.truncate(arm.base);
        self.depth = arm.depth;
        self.scope = arm.entry;
        Ok(())
    }

    fn directive(&mut self, src: &str, at: &Tok) -> Read<()> {
        let s = Stream::directive(src, at);
        if s.kind(1) != TokKind::Ident {
            return Err(error("invalid-oil-directive", at));
        }
        let name = s.raw(1);
        // An arm is conditional for what is in it, not for the words of its own directive.
        let outer = self.flags() & CONDITIONAL;
        match name {
            "import" => return self.imports(&s, 2, outer, true).map(drop),
            "define_import_path" => {
                let refused = || error("invalid-oil-provider", at);
                if !s.is_name(2, true) {
                    return Err(refused());
                }
                let (path, end) = s.path(2);
                let end = end + usize::from(s.raw(end) == ";");
                if s.kind(end) != TokKind::Eof || !path.split("::").all(identifier) {
                    return Err(refused());
                }
                return self.declare("wg-provider", &s.toks[2], path, outer);
            }
            "if" | "ifdef" | "ifndef" => {
                s.check_condition(name, 2..s.end(), at)?;
                self.arms.push(Arms {
                    opening: *at,
                    entry: self.scope,
                    base: self.braces.len(),
                    depth: self.depth,
                    has_else: false,
                    exit: None,
                });
                self.check_depth(at)?;
            }
            "else" | "elif" | "endif" => self.next_arm(&s, name, at)?,
            // At the start of a line `#MODULE::f()` looks like a directive.
            _ if s.raw(2) == "::" => return Err(hidden_beginning(at)),
            _ => {}
        }
        // Paths in conditions and macro bodies are requests too. Macros are not expanded.
        let mut i = 2;
        while i < s.end() {
            i = self.path_in_code(&s, i, outer)?;
        }
        Ok(())
    }

    /// Reads the attribute whose `@` is at `i` and returns the index behind it.
    fn attribute(&mut self, s: &Stream<'_>, mut i: usize) -> Read<usize> {
        let at = &s.toks[i];
        if s.kind(i + 1) != TokKind::Ident {
            return Err(error("invalid-wesl-attribute", at));
        }
        if s.raw(i + 2) == "::" {
            return self.path_in_code(s, i + 1, self.flags());
        }
        let branch = match s.raw(i + 1) {
            "if" => Branch::If,
            "elif" => Branch::Elif,
            "else" => Branch::Else,
            _ => Branch::None,
        };
        i += 2;
        self.scope.attributes |= ATTRIBUTED;
        let arguments = s.raw(i) == "(";
        if branch != Branch::None {
            let follows = matches!(self.scope.previous, Branch::If | Branch::Elif);
            if self.scope.branch != Branch::None
                || arguments != (branch != Branch::Else)
                || branch != Branch::If && !self.scope.local && !follows
            {
                return Err(error("invalid-wesl-condition", at));
            }
            self.scope.branch = branch;
            self.scope.attributes |= CONDITIONAL;
            self.check_depth(at)?;
            if arguments && s.raw(i + 1) == ")" {
                return Err(error("invalid-wesl-condition", at));
            }
        }
        if !arguments {
            return Ok(i);
        }
        let mut depth = 1;
        i += 1;
        while depth > 0 {
            if s.kind(i) == TokKind::Preproc {
                self.directive(s.src, &s.toks[i])?;
            }
            match s.raw(i) {
                // As in `@group(#{MATERIAL_BIND_GROUP})`.
                "#" if s.is_defined_value(i) => {
                    i += 4;
                    continue;
                }
                "" | ";" | "{" | "}" => return Err(error("invalid-wesl-attribute", at)),
                "(" => depth += 1,
                ")" => depth -= 1,
                _ => {}
            }
            i = self.path_in_code(s, i, self.flags())?;
        }
        Ok(i)
    }

    /// Reads the name of the declaration whose keyword is at `i`.
    fn item(&mut self, s: &Stream<'_>, i: usize) -> Read<()> {
        let at = &s.toks[i];
        let mut name = i + 1;
        if s.raw(i) == "var" && s.raw(name) == "<" {
            while !matches!(s.raw(name), "" | ";" | "{" | "}" | ">") {
                name += 1;
            }
            if s.raw(name) != ">" {
                return Err(error("invalid-wgsl-var", at));
            }
            name += 1;
        }
        if s.kind(name) != TokKind::Ident {
            return Err(error("invalid-wgsl-item", at));
        }
        self.declare("wg-item", &s.toks[name], s.raw(name).to_owned(), self.flags())?;
        self.scope.header = match s.raw(i) {
            "fn" => Header::Fn,
            "struct" => Header::Struct,
            _ => Header::Other,
        };
        Ok(())
    }

    fn enter(&mut self, at: &Tok, fields: Fields) {
        let outer = self.scope;
        self.braces.push((*at, outer));
        self.depth += usize::from(outer.branch != Branch::None);
        self.scope = Scope {
            local: outer.local || outer.header != Header::None,
            inherited: outer.inherited | outer.attributes,
            fields,
            ..Scope::default()
        };
    }

    fn leave(&mut self, at: &Tok, closed: Fields) -> Read<()> {
        let floor = self.arms.last().map_or(0, |arm| arm.base);
        if self.braces.len() <= floor {
            return Err(error("unmatched-wesl-brace", at));
        }
        let complete = match self.scope.fields {
            Fields::None => self.scope.branch == Branch::None,
            fields => fields == closed,
        };
        if !complete {
            return Err(error("incomplete-wesl-declaration", at));
        }
        if let Some((_, outer)) = self.braces.pop() {
            self.scope = outer;
        }
        self.depth -= usize::from(self.scope.branch != Branch::None);
        if closed == Fields::Parameters {
            self.scope.header = Header::Other;
        } else {
            self.scope.finish();
        }
        Ok(())
    }

    /// Goes on behind a mistake, because the imports there count as well. Only the first mistake is told: the others may
    /// follow from it. A limit always is.
    fn scan_all(&mut self, s: &Stream<'_>) -> Vec<ParseErrorFact> {
        let mut errors = Vec::new();
        for mistakes in 0.. {
            let Err(mut error) = self.scan(s) else { break };
            if mistakes == MAX_MISTAKES {
                error.cause = "wgsl-mistake-cap".into();
            }
            let is_limit = error.cause.ends_with("-cap");
            if is_limit || errors.is_empty() {
                errors.push(error);
            }
            let starts = |i: &usize| {
                let (before, tok) = (&s.toks[i - 1], &s.toks[*i]);
                before.line < tok.line || matches!(s.raw(i - 1), ";" | "}") || s.raw(*i) == "import" || tok.kind == TokKind::Preproc
            };
            let Some(next) = (self.place + 1..s.end()).find(starts).filter(|_| !is_limit) else { break };
            self.place = next;
            self.arms.clear();
            self.braces.clear();
            self.depth = 0;
            // Nobody knows which conditions hold here.
            self.scope = Scope { inherited: CONDITIONAL, ..Scope::default() };
        }
        errors
    }

    /// Reads from `place` to the end or to a mistake.
    fn scan(&mut self, s: &Stream<'_>) -> Read<()> {
        let mut i = self.place;
        while i < s.end() {
            self.place = i;
            let at = &s.toks[i];
            let Scope { fields, nesting, header, local, .. } = self.scope;
            let listed = fields != Fields::None;
            match s.raw(i) {
                _ if at.kind == TokKind::Preproc => self.directive(s.src, at)?,
                "@" => {
                    i = self.attribute(s, i)?;
                    continue;
                }
                "{" if header == Header::Struct => self.enter(at, Fields::Members),
                "{" => self.enter(at, Fields::None),
                "(" if header == Header::Fn => self.enter(at, Fields::Parameters),
                "(" | "<" if listed => self.scope.nesting += 1,
                raw @ (")" | ">" | ">>") if listed && nesting > 0 => {
                    self.scope.nesting = nesting.saturating_sub(raw.len());
                }
                "}" => self.leave(at, Fields::Members)?,
                ")" if fields == Fields::Parameters => self.leave(at, Fields::Parameters)?,
                ";" => self.scope.finish(),
                "," if listed && nesting == 0 => self.scope.finish(),
                raw if raw == "::" || s.begins_path(i) => {
                    i = self.path_in_code(s, i, self.flags())?;
                    continue;
                }
                "import" => {
                    let public = if i > 0 && s.raw(i - 1) == "public" { PUBLIC } else { 0 };
                    let flags = self.flags() | public;
                    if local || header != Header::None {
                        // It counts all the same: an old mistake above may be why its place is wrong.
                        match self.imports(s, i + 1, flags | CONDITIONAL, false) {
                            Ok(end) => self.place = end - 1,
                            Err(limit) if limit.cause.ends_with("-cap") => return Err(limit),
                            Err(_) => {}
                        }
                        return Err(error("invalid-wesl-import", at));
                    }
                    i = self.imports(s, i + 1, flags, false)?;
                    self.scope.finish();
                    continue;
                }
                raw if ITEMS.contains(&raw) && !local && header == Header::None => self.item(s, i)?,
                _ => {}
            }
            i += 1;
        }
        self.place = i;
        if let Some(arm) = self.arms.last() {
            return Err(error("unterminated-oil-condition", &arm.opening));
        }
        if let Some((opening, _)) = self.braces.last() {
            return Err(error("unterminated-wesl-brace", opening));
        }
        if self.scope.branch != Branch::None {
            return Err(error("incomplete-wesl-condition", &s.toks[i]));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfamily::lex::lex_wgsl_shader_tokens;

    fn ops(src: &str) -> Ops {
        let toks = lex_wgsl_shader_tokens(&PaddedText::from_string(src.into())).expect("tokens");
        let ops = read(src, &toks);
        // Whatever the reader finds has its true place, also in a text that it refuses.
        for op in ops.declarations.iter().chain(&ops.requests) {
            let before: String = src.chars().take(op.offset as usize).collect();
            assert_eq!(op.line as usize, 1 + before.matches('\n').count(), "{op:?}");
            let written = op.name.as_deref().expect("a name");
            let import = op.tag.ends_with("-import");
            let written = if import { written.rsplit("::").next() } else { written.split("::").next() };
            let rest: String = src.chars().skip(op.offset as usize).collect();
            assert!(rest.starts_with(written.expect("a word")), "{op:?} in {src:?}");
        }
        ops
    }

    fn valid(src: &str) -> Ops {
        let ops = ops(src);
        assert_eq!(ops.errors, [], "{src}");
        ops
    }

    fn cause(src: &str) -> (String, u32) {
        let [error] = <[_; 1]>::try_from(ops(src).errors).unwrap_or_else(|errors| panic!("{src:?}: {errors:?}"));
        (error.cause, error.line)
    }

    fn names(ops: &[Op]) -> Vec<(&str, u32)> {
        ops.iter().map(|op| (op.name.as_deref().expect("a name"), op.flags)).collect()
    }

    #[test]
    fn a_wesl_import_gives_one_request_for_each_name() {
        let src = "/* λ */ private import package::lighting;
@if(feature) public import package::util::sample as evaluate;
import { noise::a, noise::b, };
import super::super::util::{first, second as c};
import package::math::{scalar, vector::{dot, cross}};
import package::shared::*;
import self::struct::fn::class as override;
import { a, b };
import single;
";
        let found = valid(src);
        assert_eq!(found.declarations, []);
        assert!(found.requests.iter().all(|op| op.tag == "wesl-import"));
        assert_eq!(names(&found.requests), [
            ("package::lighting", 0),
            ("package::util::sample", CONDITIONAL | PUBLIC | ATTRIBUTED),
            ("noise::a", 0),
            ("noise::b", 0),
            ("super::super::util::first", 0),
            ("super::super::util::second", 0),
            ("package::math::scalar", 0),
            ("package::math::vector::dot", 0),
            ("package::math::vector::cross", 0),
            ("package::shared::*", WILDCARD),
            ("self::struct::fn::class", 0),
            ("a", 0),
            ("b", 0),
            ("single", 0),
        ]);
        let aliases: Vec<_> = found.requests.iter().filter_map(|op| Some((op.alias.as_deref()?, op.operand.as_str()))).collect();
        assert_eq!(aliases, [
            ("evaluate", "package::util::sample as evaluate"),
            ("c", "super::super::util::second as c"),
            ("override", "self::struct::fn::class as override"),
        ]);
        assert_eq!(found.requests[0].offset, 32, "characters, not bytes");
    }

    #[test]
    fn declarations_are_global_and_paths_are_read_everywhere() {
        let found = valid("
/* import fake::a; /* import fake::b; */ import fake::c; */
@group(0) @binding(1) var<storage, read_write> buffer: types::Buffer;
struct Vertex { x: types::Vertex, }
alias T = types::T;
const C = math::pi;
override N: u32;
@if(cfg::flag) {
    @compute @workgroup_size(cfg::size) fn run() {
        var local: lib::sub::T;
        let text = \"hidden::noise\";
        foo /*ok*/ :: fn :: bar(foo::fn::bar());
    }
    @if(more) { const D = cfg::value; }
} @elif(other) { public fn alt() {} }
@else { private fn fallback() {} }
fn tail() { if (true) { let x = a::b::c; } }
");
        let both = CONDITIONAL | ATTRIBUTED;
        assert_eq!(names(&found.declarations), [
            ("buffer", ATTRIBUTED), ("Vertex", 0), ("T", 0), ("C", 0), ("N", 0), ("run", both), ("D", both), ("alt", both),
            ("fallback", both), ("tail", 0),
        ]);
        assert_eq!(names(&found.requests), [
            ("types::Buffer", 0), ("types::Vertex", 0), ("types::T", 0), ("math::pi", 0), ("cfg::flag", 1),
            ("cfg::size", 1), ("lib::sub::T", 1), ("foo::fn::bar", 1), ("foo::fn::bar", 1), ("cfg::value", 1),
            ("a::b::c", 0),
        ]);
    }

    #[test]
    fn an_attribute_belongs_to_one_field_only() {
        let found = valid("
struct S { @if(a) x: a::X, @if(b) y: b::Y, z: c::Z }
fn f(@if(x) a: p::Q, @if(y) b: array<p::Y, 2>, c: p::Z) { some::f(); }
@if(enabled) fn g(@if(x) a: p::Q) { other::g(); }
");
        assert_eq!(names(&found.declarations), [("S", 0), ("f", 0), ("g", CONDITIONAL | ATTRIBUTED)]);
        assert_eq!(names(&found.requests), [
            ("a::X", 1), ("b::Y", 1), ("c::Z", 0), ("p::Q", 1), ("p::Y", 1), ("p::Z", 0), ("some::f", 0), ("p::Q", 1),
            ("other::g", 1),
        ]);
    }

    #[test]
    fn naga_oil_directives_give_providers_and_imports() {
        let found = valid("/* é */ #define_import_path mine::shaders
#import bevy_pbr::{
    lights::{point, /* } /* other::fake */ */ sun as solar},
    // }
    mesh::vertex,
};
#import module
#import {a::b, other::{c, d},}
#import \"rel/path.wgsl\" as local;
#import \"./noise.wgsl\"::x
#import base::*
fn f() { t::call(); local::item(); }
");
        let [provider, item] = found.declarations.as_slice() else { panic!("{:?}", found.declarations) };
        assert_eq!((provider.tag, provider.operand.as_str(), provider.offset), ("wg-provider", "mine::shaders", 28));
        assert_eq!((item.tag, item.operand.as_str()), ("wg-item", "f"));
        let written: Vec<_> = found.requests.iter().map(|op| (op.tag, op.operand.as_str(), op.line)).collect();
        assert_eq!(written, [
            ("oil-import", "bevy_pbr::lights::point", 3),
            ("oil-import", "bevy_pbr::lights::sun as solar", 3),
            ("oil-import", "bevy_pbr::mesh::vertex", 5),
            ("oil-import", "module", 7),
            ("oil-import", "a::b", 8),
            ("oil-import", "other::c", 8),
            ("oil-import", "other::d", 8),
            ("oil-import", "\"rel/path.wgsl\" as local", 9),
            ("oil-import", "\"./noise.wgsl\"::x", 10),
            ("oil-import", "base::*", 11),
            ("wesl-use", "t::call", 12),
            ("wesl-use", "local::item", 12),
        ]);
    }

    #[test]
    fn every_arm_is_read_and_conditional() {
        let found = valid("#if 0
#define_import_path pkg::first
#import a::b
#ifdef X
#import a::c
#else
#import a::d
#endif
#elif cfg::OTHER
fn f() { pkg::x(); }
#else ifndef Y
#import a::e
#endif
/* #import decoy::fake */
#import a::f // #else
#define M vendor::path
fn g() { let s = \"#import bogus::a\"; }
");
        assert_eq!(names(&found.declarations), [("pkg::first", 1), ("f", 1), ("g", 0)]);
        assert_eq!(names(&found.requests), [
            ("a::b", 1), ("a::c", 1), ("a::d", 1), ("cfg::OTHER", 1), ("pkg::x", 1), ("a::e", 1), ("a::f", 0),
            ("vendor::path", 0),
        ]);
    }

    /// Such a line begins behind each line end of WGSL, and only `\n` counts as one for the reader of a file.
    #[test]
    fn a_mistake_hides_no_directive_behind_another_line_end() {
        for end in ["\n", "\r", "\u{b}", "\u{c}", "\u{85}", "\u{2028}", "\u{2029}"] {
            let found = ops(&format!("fn main() {{ b::(){end}#import my::secret\n}}"));
            assert_eq!(found.errors.len(), 1, "{end:?}");
            assert!(found.requests.iter().any(|op| op.name.as_deref() == Some("my::secret")), "{end:?}: {:?}", found.requests);
        }
    }

    #[test]
    fn arms_that_open_the_same_function_share_its_end() {
        let found = valid("#ifdef A
fn a() {
#else ifdef B
fn b() {
#else
fn c() {
#endif
    pkg::shared();
}
fn after() {}
");
        assert_eq!(names(&found.declarations), [("a", 1), ("b", 1), ("c", 1), ("after", 0)]);
        assert_eq!(names(&found.requests), [("pkg::shared", 0)]);
    }

    #[test]
    fn a_shader_definition_can_be_the_argument_of_an_attribute() {
        let found = valid("@group(#{MATERIAL_BIND_GROUP}) @binding(0) var<uniform> m: a::B;");
        assert_eq!(names(&found.declarations), [("m", ATTRIBUTED)]);
        assert_eq!(names(&found.requests), [("a::B", 0)]);
        valid("@group(#{A}u + 1) @if(#{B} == c::D) var a: b;");
        for lost in ["#{A}::b", "#{A}::b::c", "#{A}b::c", "1, #{A}#{B}::c"] {
            assert_eq!(cause(&format!("@custom({lost}) fn f() {{}}")).0, "invalid-wesl-attribute", "{lost}");
            assert_eq!(cause(&format!("@if({lost}) import real::a;")).0, "invalid-wesl-attribute", "{lost}");
        }
        for src in ["@group(#{}) var a: b;", "@group(#{a::b}) var a: b;", "@group(#{A) var a: b;", "@group({A}) var a: b;"] {
            assert_eq!(cause(src).0, "invalid-wesl-attribute", "{src}");
        }
    }

    #[test]
    fn a_path_behind_a_shader_definition_is_refused_with_a_sentence() {
        for src in [
            "fn f() { #{MOD}::g(); }",
            "fn f() -> i32 { return #{MOD}::VALUE; }",
            "var<private> a: #{PKG}::Type;",
            "fn f() { #{PRE}fix::g(); }",
            "fn f() { #MOD::g(); }",
            "fn f() {\n#MOD::g();\n}",
            "#define M #{MOD}::g",
        ] {
            let found = ops(src);
            assert_eq!(names(&found.requests), [], "{src}");
            let [error] = found.errors.as_slice() else { panic!("{src}: {:?}", found.errors) };
            assert_eq!((error.cause.as_str(), error.detail.as_str()), ("incomplete-wesl-path", HIDDEN_BEGINNING), "{src}");
        }
        // As a value it hides no path.
        let found = valid("const N = #{N}u; fn f(a: array<f32, #{N}>) { if (N == #{M}) { a::b(); } }");
        assert_eq!(names(&found.requests), [("a::b", 0)]);
    }

    #[test]
    fn a_quoted_path_in_code_is_a_request_and_a_string_is_none() {
        for src in [
            "fn f() { \"secret/x.wgsl\"::thing(); }",
            "const A = \"secret/x.wgsl\" /* c */ ::thing;",
            "var<private> a: \"secret/x.wgsl\"::thing;",
            "#define M \"secret/x.wgsl\"::thing",
            "@size(\"secret/x.wgsl\"::thing) var<private> a: f32;",
            "@if(\"secret/x.wgsl\"::thing) const A = 1;",
        ] {
            let found = valid(src);
            let [request] = found.requests.as_slice() else { panic!("{src}: {:?}", found.requests) };
            assert_eq!((request.tag, request.operand.as_str()), ("wesl-use", "\"secret/x.wgsl\"::thing"), "{src}");
        }
        let found = valid("const A = \"secret/x.wgsl\"; @size(\"a::b\") var<private> a: f32;\n#define M \"secret/x.wgsl\"");
        assert_eq!(found.requests, []);
        for src in ["const A = \"\"::b;", "const A = 'x.wgsl'::b;", "const A = \"x.wgsl\"::;", "#define M #\"x.wgsl\"::b"] {
            assert_eq!((names(&ops(src).requests), cause(src).0.as_str()), (vec![], "incomplete-wesl-path"), "{src}");
        }
    }

    #[test]
    fn an_open_quote_ends_with_its_line() {
        for end in ["\n", "\r", "\u{b}", "\u{c}", "\u{85}", "\u{2028}", "\u{2029}"] {
            for open in ["'a", "'a\\", "\"a", "\"a\\", "\"a\\\\\\"] {
                let found = valid(&format!("const A = {open}{end}#import r::d\nfn f() {{ b::c(); }}"));
                assert_eq!(names(&found.requests), [("r::d", 0), ("b::c", 0)], "{open:?} {end:?}");
                assert_eq!(found.requests[0].line, 1 + u32::from(end == "\n"));
            }
        }
        assert_eq!(names(&valid("const A = \"a\\\"#import x\"; fn f() { b::c(); }").requests), [("b::c", 0)]);
    }

    #[test]
    fn a_comment_may_stand_before_the_brace_of_a_group() {
        for between in [" // c\n", "/* c\n */", "\n// c\n\n/* { */ // d\n", " /* c */ "] {
            let found = valid(&format!("#import a::{between}{{b, c::{between}{{d}}}}\n#import {between}{{e::f}}\nfn g() {{}}"));
            assert_eq!(names(&found.requests), [("a::b", 0), ("a::c::d", 0), ("e::f", 0)], "{between:?}");
            assert_eq!(names(&found.declarations), [("g", 0)]);
        }
        // Without a path before it, the brace belongs to the code.
        assert_eq!(names(&valid("#import a // c\n{ b::c }").requests), [("a", 0), ("b::c", 0)]);
        assert_eq!(cause("#import a:: // c\nfn f() {}").0, "invalid-import-item");
    }

    #[test]
    fn a_directive_inside_a_declaration_keeps_the_order_of_the_file() {
        let found = valid("var<\n#define_import_path é::x\n> name;");
        assert_eq!(names(&found.declarations), [("é::x", 0), ("name", 0)]);
    }

    #[test]
    fn an_error_names_its_cause_and_line_and_keeps_what_stands_before() {
        for (src, wanted, line) in [
            ("import a::b", "incomplete-wesl-import", 1),
            ("import x::{a,b;", "invalid-import-group", 1),
            ("import x::{};", "invalid-import-item", 1),
            ("import x::else;", "invalid-import-item", 1),
            ("import\npackage;", "invalid-import-item", 2),
            ("import x::{super::y};", "invalid-import-path", 1),
            ("import x::a as super;", "invalid-import-alias", 1),
            ("import x::* as y;", "invalid-import-alias", 1),
            ("fn f() { import a::b; }", "invalid-wesl-import", 1),
            ("fn f() { a::(); }", "incomplete-wesl-path", 1),
            ("fn f() { #MOD::g(); }", "incomplete-wesl-path", 1),
            ("fn f() {\n#MOD::g();\n}", "incomplete-wesl-path", 2),
            ("fn f() { #{MOD}::g::h(); }", "incomplete-wesl-path", 1),
            ("fn f() { ::a::b(); }", "incomplete-wesl-path", 1),
            ("#define M #MOD::g", "incomplete-wesl-path", 1),
            ("import ::a::b;", "invalid-import-path", 1),
            ("@if(a) public import ::a::b;", "invalid-import-path", 1),
            ("#import ::a::b", "invalid-import-item", 1),
            ("import a::super::super::b;", "invalid-import-path", 1),
            ("@else { fn f() {} }", "invalid-wesl-condition", 1),
            ("@if() fn f() {}", "invalid-wesl-condition", 1),
            ("@if(flag { fn f() {}", "invalid-wesl-attribute", 1),
            ("\n@if(flag) { fn f() {}", "unterminated-wesl-brace", 2),
            ("@if(flag) {} @else {} @else {}", "invalid-wesl-condition", 1),
            ("\n@if(flag)", "incomplete-wesl-condition", 2),
            ("struct S { @if(a) }\nfn f(a: b }", "incomplete-wesl-declaration", 2),
            ("\n}", "unmatched-wesl-brace", 2),
            ("var<storage;", "invalid-wgsl-var", 1),
            ("fn 1() {}", "invalid-wgsl-item", 1),
            ("#", "invalid-oil-directive", 1),
            ("#import \"\"", "invalid-import-item", 1),
            ("#import \"path\" trailing", "invalid-oil-import", 1),
            ("#define_import_path a b", "invalid-oil-provider", 1),
            ("#define_import_path a::$b", "invalid-oil-provider", 1),
            ("#ifndef A B\n#endif", "invalid-oil-condition", 1),
            ("#if (X\n#endif", "invalid-oil-condition", 1),
            ("#if X ==\n#endif", "invalid-oil-condition", 1),
            ("#if ()\n#endif", "invalid-oil-condition", 1),
            ("\n#endif", "unmatched-oil-condition", 2),
            ("#if A\n#else BAD\n#endif", "invalid-oil-else", 2),
            ("#if A\n#else\n#elif B\n#endif", "duplicate-oil-else", 3),
            ("#if A\n#endif x", "invalid-oil-endif", 2),
            ("#if X\n{\n#endif\n}", "invalid-oil-endif", 3),
            ("#if X\n{\n#else\n#endif\n}", "inconsistent-oil-branches", 4),
            ("#if X\nfn a(){\n#else\n}\n#endif", "unmatched-wesl-brace", 4),
            ("\n#if A\n#import a", "unterminated-oil-condition", 2),
        ] {
            assert_eq!(cause(src), (wanted.into(), line), "{src:?}");
        }
        let found = ops("import package::ok;\n#ifdef A");
        assert_eq!((names(&found.requests), found.errors.len()), (vec![("package::ok", 0)], 1));
    }

    #[test]
    fn limits_hold_exactly() {
        let nested = |open: &str, middle: &str, close: &str, n: usize| open.repeat(n) + middle + &close.repeat(n);
        let group = |n| format!("import package::{};", nested("x::{", "leaf", "}", n));
        assert_eq!(valid(&group(64)).requests.len(), 1);
        assert_eq!(cause(&group(65)).0, "wgsl-import-group-cap");
        let block = |n| nested("@if(a) {", "fn f() {}", "}", n);
        assert_eq!(names(&valid(&block(512)).declarations), [("f", CONDITIONAL | ATTRIBUTED)]);
        assert_eq!(cause(&block(513)).0, "wgsl-conditional-cap");
        let chain = |n| nested("#if X\n", "#import a::b\n", "#endif\n", n);
        assert_eq!(names(&valid(&chain(512)).requests), [("a::b", 1)]);
        assert_eq!(cause(&chain(513)), ("wgsl-conditional-cap".into(), 513));

        // Bytes count here, not characters.
        let path = format!("x::a{}", "é".repeat(4094));
        for (before, behind) in [("import ", ";"), ("fn f() { ", "(); }"), ("#import ", ""), ("#define_import_path ", "")] {
            valid(&format!("{before}{path}{behind}"));
            assert_eq!(cause(&format!("{before}{path}b{behind}")).0, "layer-operand-cap", "{before}");
        }
        assert_eq!(cause(&format!("import {path} as y;")).0, "layer-operand-cap");
    }

    #[test]
    fn a_repeated_prefix_cannot_fill_the_memory() {
        let src = format!("import {}::{{{}a}};", "p".repeat(8000), "a,".repeat(20_000));
        assert_eq!(cause(&src).0, "wgsl-operand-total-cap");
    }

    #[test]
    fn work_grows_with_the_text_and_not_faster() {
        let reads = |src: String| {
            let toks = lex_wgsl_shader_tokens(&PaddedText::from_string(src.clone())).expect("tokens");
            crate::cfamily::tokens::READS.with(|n| n.set(0));
            read(&src, &toks);
            crate::cfamily::tokens::READS.with(|n| n.get())
        };
        for unit in ["a::b::c(", "{ @if(a) ", "var<a, ", "import a::{b, c as d};\n", "#import /**/ // c\n", "'\\\n", "#if X\n#import a::{b, c}\n#endif\n", "a::"] {
            let (small, large) = (reads(unit.repeat(400)), reads(unit.repeat(4000)));
            assert!(large <= 11 * small, "{unit:?}: {small} and {large} reads");
        }
    }
}
