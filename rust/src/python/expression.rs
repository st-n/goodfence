//! Emit _emit_ast_tokens directly. Binary nodes all emit in source order,
//! while argument lists and some containers need AST field order.
use super::tokenize::{Kind, Kind::*, Token, items, operand_tokens};
use crate::facts_types::{ImportFact, ImportKind, ImportScope};
use rustc_hash::{FxHashMap, FxHashSet};
use unicode_normalization::UnicodeNormalization;

pub(super) struct Parser<'a> {
    pub t: &'a [Token<'a>],
    pub i: usize,
    pub out: Vec<String>,
    pub depth: usize,
    pub loads: Loaders,
}

pub(super) fn op(s: &str) -> Option<&'static str> {
    Some(match s {
        "+" => "Add",
        "-" => "Sub",
        "*" => "Mult",
        "/" => "Div",
        "//" => "FloorDiv",
        "%" => "Mod",
        "**" => "Pow",
        "@" => "MatMult",
        "&" => "BitAnd",
        "|" => "BitOr",
        "^" => "BitXor",
        "<<" => "LShift",
        ">>" => "RShift",
        "==" => "Eq",
        "!=" => "NotEq",
        "<" => "Lt",
        "<=" => "LtE",
        ">" => "Gt",
        ">=" => "GtE",
        "is" => "Is",
        "in" => "In",
        "and" => "And",
        "or" => "Or",
        _ => return None,
    })
}

impl<'a> Parser<'a> {
    pub fn peek(&self) -> &'a str {
        self.t.get(self.i).map_or("", |v| v.raw)
    }
    pub fn bump(&mut self) -> Option<&'a str> {
        let v = self.t.get(self.i)?;
        self.i += 1;
        Some(v.raw)
    }
    pub fn eat(&mut self, s: &str) -> bool {
        if self.peek() != s {
            return false;
        }
        self.i += 1;
        true
    }
    pub fn need(&mut self, s: &str) -> Option<()> {
        self.eat(s).then_some(())
    }
    pub fn is_identifier(token: &Token) -> bool {
        token.kind == Name
            && !matches!(
                token.raw,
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
            && super::xid::identifier(token.raw)
    }

    pub fn name(&mut self) -> Option<String> {
        Self::is_identifier(self.t.get(self.i)?).then_some(())?;
        Some(self.bump()?.nfkc().collect())
    }
    pub fn emit(&mut self, s: &str) {
        self.out.push(s.into())
    }
    pub fn boundary(&self) -> bool {
        matches!(
            self.peek(),
            "" | "\n" | ";" | ")" | "]" | "}" | "=" | ":" | "!" | "," | "in"
        )
    }
    pub fn tuple(&mut self, mode: u8) -> Option<()> {
        let start = self.out.len();
        self.expr(mode)?;
        if self.peek() == "," {
            self.out.insert(start, "Tuple".into());
            self.emit(",");
            while self.eat(",") && !self.boundary() {
                self.expr(mode)?;
                self.emit(",");
            }
        }
        Some(())
    }

    // Mode 1 stops at comprehension filters, mode 2 also stops at "in".
    pub fn expr(&mut self, mode: u8) -> Option<()> {
        if self.depth >= 210 {
            return None;
        }
        self.depth += 1;
        let saved_condition = self.loads.condition;
        loop {
            let begin = self.i;
            let condition = self.loads.condition;
            let writes = self.loads.writes.len();
            let start = self.out.len();
            loop {
                if self.peek() == "*" && (self.out.len() != start || mode == 1) {
                    return None;
                }
                while let Some(unary) = match self.peek() {
                    "-" => Some("USub"),
                    "+" => Some("UAdd"),
                    "~" => Some("Invert"),
                    "not" => Some("Not"),
                    "*" => Some("Starred"),
                    "await" => Some("Await"),
                    _ => None,
                } {
                    self.bump()?;
                    self.emit(unary);
                    if self.peek() == "*" {
                        return None;
                    }
                }
                match self.peek() {
                    "lambda" => {
                        self.lambda()?;
                        break;
                    }
                    "yield" => {
                        self.bump()?;
                        if self.eat("from") {
                            self.emit("YieldFrom");
                            self.expr(0)?
                        } else {
                            self.emit("Yield");
                            if !self.boundary() {
                                self.tuple(0)?
                            }
                        }
                        break;
                    }
                    "(" | "[" | "{" => self.container()?,
                    "True" | "False" | "None" => {
                        let s = self.bump()?;
                        self.emit(&s.to_lowercase())
                    }
                    "..." => {
                        self.bump()?;
                        self.emit("S")
                    }
                    _ => match self.t.get(self.i)?.kind {
                        Str | Start => self.strings()?,
                        Number => {
                            self.bump()?;
                            self.emit("0")
                        }
                        _ => {
                            self.name()?;
                            self.emit("I")
                        }
                    },
                }
                loop {
                    match self.peek() {
                        "." => {
                            self.bump()?;
                            let name = self.name()?;
                            self.emit(&format!(".{name}"))
                        }
                        "(" => self.call(false)?,
                        "[" => self.subscript()?,
                        _ => break,
                    }
                }
                if mode == 2 && self.peek() == "in" || mode == 3 && self.peek() == "|" {
                    break;
                }
                if self.eat("not") {
                    self.need("in")?;
                    self.emit("NotIn")
                } else if let Some(bin) = op(self.peek()) {
                    if matches!(bin, "And" | "Or") {
                        self.loads.condition = condition + 1;
                    }
                    self.bump()?;
                    if bin == "Is" && self.eat("not") {
                        self.emit("IsNot")
                    } else {
                        self.emit(bin)
                    }
                } else {
                    break;
                }
            }
            self.loads.condition = condition;
            if self.eat(":=") {
                if self.out.len() != start + 1 || self.out[start] != "I" {
                    return None;
                }
                self.out.insert(start, "NamedExpr".into());
                self.expr(0)?;
                self.loads
                    .bind(self.t[begin].raw.nfkc().collect(), self.i, Some(""));
            } else if mode == 0 && self.eat("if") {
                self.loads.conditional_body(writes);
                let body = self.out.split_off(start);
                self.emit("ifexp");
                self.expr(1)?;
                self.need("else")?;
                self.out.extend(body);
                self.loads.condition += 1;
                continue;
            }
            break;
        }
        self.loads.condition = saved_condition;
        self.depth -= 1;
        Some(())
    }

    fn lambda(&mut self) -> Option<()> {
        self.bump()?;
        self.emit("Lambda");
        let params = self.arguments(":")?;
        self.loads.enter(false);
        for name in params {
            self.loads.bind(name, 0, Some(""));
        }
        self.expr(0)?;
        self.loads.leave();
        Some(())
    }

    // ast.arguments visits keyword defaults before **kw, positional defaults last.
    pub fn arguments(&mut self, close: &str) -> Option<Vec<String>> {
        let mut params = Vec::new();
        self.emit("arguments");
        let mut defaults = vec![];
        let mut kw_defaults = vec![];
        let mut keyword_only = false;
        while self.peek() != close {
            if self.eat("**") {
                self.out.append(&mut kw_defaults);
                params.push(self.argument(close)?);
                self.eat(",");
                break;
            }
            if !self.eat("/") {
                let star = self.eat("*");
                keyword_only |= star;
                if !star || self.peek() != "," {
                    params.push(self.argument(close)?);
                    if !star && self.eat("=") {
                        let start = self.out.len();
                        self.expr(0)?;
                        let target = if keyword_only {
                            &mut kw_defaults
                        } else {
                            &mut defaults
                        };
                        target.extend(self.out.drain(start..));
                    } else if !keyword_only && !defaults.is_empty() {
                        return None;
                    }
                }
            }
            if !self.eat(",") {
                break;
            }
        }
        self.need(close)?;
        self.out.append(&mut kw_defaults);
        self.out.append(&mut defaults);
        Some(params)
    }

    fn argument(&mut self, close: &str) -> Option<String> {
        let name = self.name()?;
        self.emit("arg");
        if close == ")" && self.eat(":") {
            self.expr(0)?
        }
        Some(name)
    }

    fn comprehension(&mut self, mark: Mark) -> Option<()> {
        let element_end = self.loads.mark();
        let mut first = true;
        while matches!(self.peek(), "for" | "async") {
            self.eat("async");
            self.need("for")?;
            self.emit("comprehension");
            if matches!(self.peek(), "-" | "+" | "~" | "not") {
                return None;
            }
            let start = self.i;
            self.tuple(2)?;
            let targets = &self.t[start..self.i];
            self.need("in")?;
            self.expr(1)?;
            if first {
                self.loads.comprehension(&mark, &element_end);
                first = false;
            }
            let condition = std::mem::take(&mut self.loads.condition);
            self.loads.targets(targets, 0, Some(""));
            self.loads.condition = condition;
            while self.eat("if") {
                self.expr(1)?
            }
        }
        self.loads.leave();
        Some(())
    }

    fn container(&mut self) -> Option<()> {
        let open = self.bump()?;
        let (close, mut kind) = match open {
            "(" => (")", "Tuple"),
            "[" => ("]", "List"),
            _ => ("}", "Dict"),
        };
        let start = self.out.len();
        let mut first = true;
        let mark = self.loads.mark();
        while self.peek() != close {
            if open == "{" && self.eat("**") {
                self.emit(":");
                self.expr(0)?
            } else {
                self.expr(0)?;
                if open == "{" && self.eat(":") {
                    if kind == "Set" || self.peek() == "*" || self.out.get(start)? == "Starred" {
                        return None;
                    }
                    let k = self.out.len();
                    self.expr(0)?;
                    if !matches!(self.peek(), "for" | "async") {
                        self.out.insert(k, ":".into())
                    }
                } else if open == "{" && first {
                    kind = "Set"
                } else if kind == "Dict" {
                    return None;
                }
            }
            if first && matches!(self.peek(), "for" | "async") {
                if self.out.get(start).is_some_and(|v| v == "Starred") {
                    return None;
                }
                let comp = if open == "(" {
                    "GeneratorExp".into()
                } else {
                    format!("{kind}Comp")
                };
                self.out.insert(start, comp);
                self.comprehension(mark)?;
                return self.need(close);
            }
            if first && open == "(" && self.eat(close) {
                return (self.out.get(start)? != "Starred").then_some(());
            }
            if kind != "Dict" {
                self.emit(",")
            }
            first = false;
            if !self.eat(",") {
                break;
            }
        }
        self.out.insert(start, kind.into());
        self.need(close)
    }

    pub fn call(&mut self, class_bases: bool) -> Option<()> {
        let open = self.i;
        self.need("(")?;
        if !class_bases {
            self.emit("(");
        }
        let mut keywords = vec![];
        while self.peek() != ")" {
            let start = self.out.len();
            let kw = if self.t.get(self.i + 1)?.raw == "=" && self.t[self.i].kind == Name {
                let name = self.name()?;
                if !class_bases {
                    self.emit(&format!("{name}="));
                }
                self.bump()?;
                true
            } else {
                self.eat("**")
            };
            if class_bases && kw {
                self.emit("keyword");
            }
            if kw && self.peek() == "*" {
                return None;
            }
            if !kw && !keywords.is_empty() && self.peek() != "*" {
                return None;
            }
            let mark = self.loads.mark();
            self.expr(0)?;
            if matches!(self.peek(), "for" | "async") {
                self.out.insert(start, "GeneratorExp".into());
                self.comprehension(mark)?;
            }
            if !class_bases {
                self.emit(",");
            }
            if kw {
                keywords.extend(self.out.drain(start..))
            }
            if !self.eat(",") {
                break;
            }
        }
        self.out.extend(keywords);
        if !class_bases {
            self.loads.defer_call(open, self.i);
            self.emit(")");
        }
        self.need(")")
    }

    fn subscript(&mut self) -> Option<()> {
        self.bump()?;
        self.emit("[");
        let start = self.out.len();
        let mut tuple = false;
        loop {
            let part = self.out.len();
            if self.peek() != ":" {
                self.expr(0)?
            }
            if self.eat(":") {
                self.out.insert(part, "Slice".into());
                for part in 0..2 {
                    if self.peek() == "*" {
                        return None;
                    }
                    if !self.boundary() {
                        self.expr(0)?
                    }
                    if part == 1 || !self.eat(":") {
                        break;
                    }
                }
            }
            if !tuple && self.peek() == "," {
                self.out.insert(start, "Tuple".into());
                tuple = true
            }
            if tuple {
                self.emit(",")
            }
            if !self.eat(",") || self.peek() == "]" {
                break;
            }
        }
        self.emit("]");
        self.need("]")
    }

    fn strings(&mut self) -> Option<()> {
        let start = self.out.len();
        let mut family = None;
        let mut text = false;
        while let Some(tok) = self.t.get(self.i) {
            if tok.kind == Str {
                self.bump()?;
                let s = tok
                    .raw
                    .trim_start_matches(|c: char| c.is_ascii_alphabetic());
                let prefix = &tok.raw[..tok.raw.len() - s.len()];
                let bytes = prefix.contains(['b', 'B']);
                let f = if bytes { "bytes" } else { "str" };
                if family.is_some_and(|v| v != f && !(v == "JoinedStr" && !bytes)) {
                    return None;
                }
                family.get_or_insert(f);
                let quote = if s.starts_with("\"\"\"") || s.starts_with("'''") {
                    3
                } else {
                    1
                };
                text |= literal_text(&s[quote..s.len() - quote], prefix.contains(['r', 'R']));
            } else if tok.kind == Start {
                let prefix = self.bump()?;
                let template = prefix.contains(['t', 'T']);
                let f = if template { "TemplateStr" } else { "JoinedStr" };
                if family.is_some_and(|v| v != f && !(v == "str" && !template)) {
                    return None;
                }
                family = Some(f);
                self.parts(template, prefix.contains(['r', 'R']), &mut text)?;
                if self.t.get(self.i)?.kind != End {
                    return None;
                }
                self.bump()?;
            } else {
                break;
            }
        }
        if let Some(f @ ("JoinedStr" | "TemplateStr")) = family {
            self.out.insert(start, f.into());
            if text {
                self.emit("S")
            }
        } else {
            self.emit("S")
        }
        Some(())
    }

    fn parts(&mut self, template: bool, raw: bool, text: &mut bool) -> Option<()> {
        loop {
            if matches!(self.t.get(self.i)?.kind, FMiddle | TMiddle) {
                *text |= literal_text(self.bump()?, raw);
            } else if self.eat("{") {
                let start = self.out.len();
                self.emit(if template {
                    "Interpolation"
                } else {
                    "FormattedValue"
                });
                self.tuple(0)?;
                if self.eat("=") || *text {
                    self.out.insert(start, "S".into())
                }
                *text = false;
                if self.eat("!") {
                    let bang = self.t[self.i - 1];
                    let conversion = self.t.get(self.i)?;
                    if conversion.line != bang.line
                        || conversion.column != bang.column + 1
                        || !matches!(self.bump()?, "a" | "s" | "r")
                    {
                        return None;
                    }
                }
                if self.eat(":") {
                    self.emit("JoinedStr");
                    let mut tail = false;
                    self.parts(false, raw, &mut tail)?;
                    if tail {
                        self.emit("S")
                    }
                }
                self.need("}")?;
            } else {
                break;
            }
        }
        Some(())
    }
}

fn literal_text(s: &str, raw: bool) -> bool {
    let content = if raw { s } else { s.trim_start_matches("\\\n") };
    !content.is_empty()
}

impl Parser<'_> {
    pub fn match_header(&self) -> bool {
        self.t[self.i..]
            .iter()
            .take_while(|t| !t.kind.layout())
            .last()
            .is_some_and(|v| v.raw == ":")
    }

    pub fn patterns(&mut self, brackets: bool) -> Option<()> {
        let start = self.out.len();
        self.pattern()?;
        if brackets || self.peek() == "," {
            self.out.insert(start, "MatchSequence".into());
            while self.eat(",") && !self.boundary() && self.peek() != "if" {
                self.pattern()?;
            }
        }
        Some(())
    }

    fn pattern(&mut self) -> Option<()> {
        if self.depth >= 210 {
            return None;
        }
        self.depth += 1;
        let start = self.out.len();
        loop {
            match self.peek() {
                "[" | "(" => {
                    let close = if self.bump()? == "[" { "]" } else { ")" };
                    if self.peek() == close {
                        self.emit("MatchSequence")
                    } else {
                        self.patterns(close == "]")?;
                    }
                    self.need(close)?;
                }
                "{" => {
                    self.bump()?;
                    self.emit("MatchMapping");
                    let mut patterns = vec![];
                    while self.peek() != "}" {
                        if self.eat("**") {
                            self.name()?;
                        } else {
                            self.expr(0)?;
                            self.need(":")?;
                            let k = self.out.len();
                            self.pattern()?;
                            patterns.extend(self.out.drain(k..));
                        }
                        if !self.eat(",") {
                            break;
                        }
                    }
                    self.out.extend(patterns);
                    self.need("}")?;
                }
                "None" | "True" | "False" => {
                    self.bump()?;
                    self.emit("MatchSingleton")
                }
                "*" => {
                    self.bump()?;
                    self.name()?;
                    self.emit("MatchStar")
                }
                _ if self.t.get(self.i)?.kind == Name => {
                    self.name()?;
                    let k = self.out.len();
                    while self.eat(".") {
                        let attr = self.name()?;
                        self.emit(&format!(".{attr}"))
                    }
                    if self.eat("(") {
                        self.out.insert(k, "MatchClass".into());
                        self.out.insert(k + 1, "I".into());
                        while self.peek() != ")" {
                            if self.t.get(self.i + 1)?.raw == "=" {
                                self.name()?;
                                self.bump()?;
                            }
                            self.pattern()?;
                            if !self.eat(",") {
                                break;
                            }
                        }
                        self.need(")")?;
                    } else if self.out.len() == k {
                        self.emit("MatchAs")
                    } else {
                        self.out.insert(k, "MatchValue".into());
                        self.out.insert(k + 1, "I".into())
                    }
                }
                _ => {
                    self.emit("MatchValue");
                    self.expr(3)?
                }
            }
            if self.peek() != "|" {
                break;
            }
            self.bump()?;
            if self.out.get(start)? != "MatchOr" {
                self.out.insert(start, "MatchOr".into())
            }
        }
        if self.eat("as") {
            self.name()?;
            self.out.insert(start, "MatchAs".into())
        }
        self.depth -= 1;
        Some(())
    }
}

const IMPORT_MODULE: &str = "importlib.import_module";
const BUILTIN: &str = "__import__";

// A call can observe an enclosing assignment or a redirected write which
// occurs later in the file. Collect the complete lexical scopes before lookup.
type Role = &'static str;

#[derive(Default)]
struct Binding {
    events: Vec<(usize, Option<Role>, bool)>,
    handlers: Vec<std::ops::Range<usize>>,
    redirected: FxHashSet<Role>,
}

#[derive(Default)]
struct Namespace {
    parent: Option<usize>,
    class: bool,
    bindings: FxHashMap<String, Binding>,
    redirects: FxHashMap<String, String>,
}

struct Write {
    scope: usize,
    name: String,
    site: usize,
    role: Option<Role>,
    conditional: bool,
}

struct Mark {
    writes: usize,
    calls: usize,
    scopes: usize,
}

#[derive(Default)]
pub(super) struct Loaders {
    scopes: Vec<Namespace>,
    current: usize,
    stack: Vec<(usize, usize)>,
    pub condition: usize,
    writes: Vec<Write>,
    calls: Vec<(usize, usize, usize)>,
    imports: Vec<ImportFact>,
}

impl Loaders {
    pub fn new() -> Self {
        Self {
            scopes: vec![Namespace::default()],
            ..Self::default()
        }
    }

    pub fn redirect(&mut self, name: String, direction: &str) {
        self.scopes[self.current]
            .redirects
            .insert(name, direction.into());
    }

    pub fn enter(&mut self, class: bool) {
        let outer = &self.scopes[self.current];
        let parent = if outer.class {
            outer.parent
        } else {
            Some(self.current)
        };
        self.stack.push((self.current, self.condition));
        self.current = self.scopes.len();
        self.scopes.push(Namespace {
            parent,
            class,
            ..Namespace::default()
        });
        if !class {
            self.condition = 0;
        }
    }

    pub fn leave(&mut self) {
        (self.current, self.condition) = self.stack.pop().unwrap();
    }

    pub fn bind(&mut self, name: String, site: usize, role: Option<Role>) {
        self.writes.push(Write {
            scope: self.current,
            name,
            site,
            role,
            conditional: self.condition != 0,
        });
    }

    fn defer_call(&mut self, open: usize, close: usize) {
        self.calls.push((self.current, open, close));
    }

    fn mark(&self) -> Mark {
        Mark {
            writes: self.writes.len(),
            calls: self.calls.len(),
            scopes: self.scopes.len(),
        }
    }

    fn conditional_body(&mut self, first: usize) {
        for write in &mut self.writes[first..] {
            if write.scope == self.current {
                write.conditional = true;
            }
        }
    }

    // The element precedes "for" in source, but only the first iterable
    // belongs to the surrounding scope. Move the element into its own scope.
    fn comprehension(&mut self, start: &Mark, end: &Mark) {
        let outer = self.current;
        let condition = self.condition;
        self.enter(false);
        self.condition = condition;
        for write in &mut self.writes[start.writes..end.writes] {
            if write.scope == outer {
                write.scope = self.current;
            }
        }
        for (scope, _, _) in &mut self.calls[start.calls..end.calls] {
            if *scope == outer {
                *scope = self.current;
            }
        }
        let parent = self.scopes[self.current].parent;
        for scope in &mut self.scopes[start.scopes..end.scopes] {
            if scope.parent == parent {
                scope.parent = Some(self.current);
            }
        }
    }

    fn binding_scope(&self, id: usize, name: &str) -> usize {
        let scope = &self.scopes[id];
        match scope.redirects.get(name).map(String::as_str) {
            Some("global") => 0,
            Some("nonlocal") => {
                let mut outer = scope.parent;
                while let Some(index) = outer.filter(|&i| i != 0) {
                    let parent = &self.scopes[index];
                    if parent
                        .bindings
                        .get(name)
                        .is_some_and(|b| !b.events.is_empty())
                    {
                        return index;
                    }
                    outer = parent.parent;
                }
                scope.parent.filter(|&i| i != 0).unwrap_or(id)
            }
            _ => id,
        }
    }

    pub fn finish(mut self, tokens: &[Token], source: &str) -> Vec<ImportFact> {
        if self.calls.is_empty() {
            return Vec::new();
        }
        let mut redirected = Vec::new();
        for w in self.writes.drain(..) {
            let scope = &mut self.scopes[w.scope];
            if w.scope != 0 && scope.redirects.contains_key(&w.name) {
                redirected.push(w);
            } else {
                let binding = scope.bindings.entry(w.name).or_default();
                binding.events.push((w.site, w.role, w.conditional));
            }
        }
        for w in redirected {
            let id = self.binding_scope(w.scope, &w.name);
            let binding = self.scopes[id].bindings.entry(w.name).or_default();
            binding.redirected.insert(w.role.unwrap_or(""));
        }
        for scope in &mut self.scopes {
            for binding in scope.bindings.values_mut() {
                binding.events.sort_by_key(|e| std::cmp::Reverse(e.0));
            }
        }
        for (scope, open, close) in std::mem::take(&mut self.calls) {
            self.call(scope, &tokens[..open], &tokens[open + 1..close], source);
        }
        self.imports
    }

    fn resolve(&self, mut id: usize, name: &str, site: usize) -> FxHashSet<Role> {
        let mut roles = FxHashSet::default();
        let mut first = true;
        loop {
            let target = self.binding_scope(id, name);
            first &= target == id;
            let scope = &self.scopes[target];
            if let Some(binding) = scope.bindings.get(name) {
                roles.extend(&binding.redirected);
                let handler = binding
                    .handlers
                    .iter()
                    .filter(|r| r.contains(&site))
                    .map(|r| r.start)
                    .max();
                for &(pos, role, conditional) in &binding.events {
                    if first && pos > site {
                        continue;
                    }
                    if handler.is_some_and(|start| pos < start) {
                        break;
                    }
                    roles.extend(role);
                    // Positions are token boundaries. A write ending at the
                    // call's first token is already visible to the call.
                    if !conditional && (first || pos <= site) {
                        if role.is_some() {
                            return roles;
                        }
                        break;
                    }
                }
                if handler.is_some() {
                    roles.insert("");
                    return roles;
                }
                if first && target != 0 && !scope.class && !binding.events.is_empty() {
                    if roles.is_empty() {
                        roles.insert("");
                    }
                    return roles;
                }
            }
            let Some(parent) = scope.parent else { break };
            id = parent;
            first = false;
        }
        roles.insert(match name {
            "__import__" => "__import__",
            "__builtins__" => "builtins",
            _ => "",
        });
        roles
    }

    pub fn handler(&mut self, name: String, start: usize, end: usize) {
        let binding = self.scopes[self.current]
            .bindings
            .entry(name.clone())
            .or_default();
        binding.handlers.push(start..end);
        self.bind(name, end, None);
    }
}

impl Loaders {
    pub fn targets(&mut self, tokens: &[Token], site: usize, role: Option<&'static str>) {
        for item in items(tokens) {
            match item {
                [t] if t.kind == Name => self.bind(t.raw.nfkc().collect(), site, role),
                [star, rest @ ..] if star.raw == "*" => self.targets(rest, site, role),
                [open, inner @ .., close]
                    if matches!((open.raw, close.raw), ("(", ")") | ("[", "]")) =>
                {
                    self.targets(inner, site, role);
                }
                _ => {} // Subscript and attribute assignments do not rebind the receiver.
            }
        }
    }

    pub fn imported(&mut self, spec: &str, alias: Option<String>, site: usize) {
        let (module, child) = spec.split_once(" import ").unwrap_or((spec, ""));
        let top = module.split('.').next().unwrap();
        let role = match (module, child) {
            ("importlib", "import_module") => IMPORT_MODULE,
            ("builtins", "__import__") => BUILTIN,
            (_, "") if alias.is_none() || top == module => match top {
                "importlib" => "importlib",
                "builtins" => "builtins",
                _ => "",
            },
            _ => "",
        };
        let local = alias.unwrap_or_else(|| if child.is_empty() { top } else { child }.into());
        self.bind(local, site, Some(role));
    }

    fn call(&mut self, scope: usize, before: &[Token], args: &[Token], source: &str) {
        let [rest @ .., end] = before else { return };
        if end.kind != Kind::Name {
            return;
        }
        let (prefix, callee, member) = match rest {
            [prefix @ .., base, dot] if dot.raw == "." && base.kind == Kind::Name => {
                (prefix, base, Some(end.raw.nfkc().collect::<String>()))
            }
            _ => (rest, end, None),
        };
        if prefix.last().is_some_and(|t| t.raw == ".") {
            return;
        }
        let name = callee.raw.nfkc().collect::<String>();
        let roles = self.resolve(scope, &name, prefix.len());
        let loader = match member.as_deref() {
            Some("import_module") if roles.contains("importlib") => IMPORT_MODULE,
            Some(BUILTIN) if roles.contains("builtins") => BUILTIN,
            None if roles.contains(IMPORT_MODULE) => IMPORT_MODULE,
            None if roles.contains(BUILTIN) => BUILTIN,
            _ => return,
        };
        let unambiguous = roles.len() == 1;
        let mut name_arg = None;
        let mut package = None;
        let mut from_list = None;
        let mut certain = true;
        let mut positional = 0;
        for arg in items(args) {
            match arg {
                [] => {}
                [t, ..] if matches!(t.raw, "*" | "**") => certain = false,
                [kw, eq, value @ ..] if eq.raw == "=" => match kw.raw {
                    "name" => name_arg = Some(value),
                    "package" => package = super::decode::literal(value),
                    "fromlist" => from_list = Some(value),
                    "level" if loader == BUILTIN => certain &= matches!(value, [v] if v.raw == "0"),
                    _ => {}
                },
                value => {
                    if positional == 0 {
                        name_arg = Some(value);
                    } else if positional == 1 && loader == IMPORT_MODULE {
                        package = super::decode::literal(value);
                    } else if positional == 3 && loader == BUILTIN {
                        from_list = Some(value);
                    } else if positional == 4 && loader == BUILTIN {
                        certain &= matches!(value, [v] if v.raw == "0");
                    }
                    positional += 1;
                }
            }
        }
        let mut kind = ImportKind::from(loader);
        kind.position = Some(callee.column as u32);
        let raw_spec = if let Some(name) = name_arg.and_then(super::decode::literal)
            && certain
            && (!name.starts_with('.')
                || loader == IMPORT_MODULE && package.as_ref().is_some_and(|s| !s.is_empty()))
        {
            kind.scope = ImportScope::Dynamic;
            if name.starts_with('.') {
                let pkg = package.unwrap();
                kind.argument = crate::graph::ascii(&serde_json::json!([name, pkg]).to_string());
                let tail = name.trim_start_matches('.');
                let mut parts: Vec<_> = pkg.split('.').collect();
                let up = name.len() - tail.len() - 1;
                if up >= parts.len() || !parts.iter().all(|part| super::xid::identifier(part)) {
                    kind.scope = ImportScope::Computed;
                    String::new()
                } else {
                    parts.truncate(parts.len() - up);
                    if !tail.is_empty() {
                        parts.push(tail);
                    }
                    parts.join(".")
                }
            } else {
                if unambiguous
                    && loader == BUILTIN
                    && let Some(list) = from_list
                {
                    self.record_from_list(&kind, &name, callee.line, list);
                }
                name
            }
        } else {
            kind.scope = ImportScope::Computed;
            operand_tokens(source, args)
        };
        if !unambiguous {
            kind.scope = ImportScope::Computed;
        }
        self.imports.push(ImportFact {
            raw_spec,
            kind,
            line: callee.line,
            is_type_only: false,
        });
    }

    fn record_from_list(&mut self, kind: &ImportKind, base: &str, line: u32, list: &[Token]) {
        let Some(children) = super::decode::from_list(list) else {
            let mut kind = kind.clone();
            kind.scope = ImportScope::UnknownFromList;
            self.imports.push(ImportFact {
                raw_spec: base.into(),
                kind,
                line,
                is_type_only: false,
            });
            return;
        };
        for child in children {
            let mut kind = kind.clone();
            kind.scope = ImportScope::FromList;
            self.imports.push(ImportFact {
                raw_spec: format!("{base}.{child}"),
                kind,
                line,
                is_type_only: false,
            });
        }
    }
}
