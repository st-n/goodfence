//! Scope traversal follows _functions and _graph_requests. Flattened blocks
//! omit nested definitions, while whole AST statements include their children.
use super::{
    digest::Body,
    expression::{Loaders, Parser, op},
    tokenize::{Kind, Token, normal},
};
use crate::facts_types::{BodyFact, FileFacts, FileRole, ImportFact, ImportKind, ImportScope};
use rustc_hash::FxHashMap;
use sha2::Digest;

/// How far the grammar reaches.
pub(super) struct Reach {
    pub complete: bool,
    /// The line of the first token that does not fit, or of a statement that Python 3.14 refuses.
    pub refused: Option<u32>,
    /// That token is an indent or its end. Python then looks for no other error.
    pub misplaced: bool,
}

pub(super) fn parse(tokens: &[Token], source: &str, facts: &mut FileFacts) -> Reach {
    let mut p = Parser {
        t: tokens,
        i: 0,
        out: vec![],
        depth: 0,
        loads: Loaders::new(),
        newer: None,
    };
    let mut file = File {
        facts,
        seen: FxHashMap::default(),
    };
    let complete = p.block(&mut file, Scope::default(), None).is_some() && p.i == tokens.len();
    let stopped = (!complete).then(|| p.line());
    let misplaced = !complete && p.newer.is_none() && tokens.get(p.i).is_some_and(|t| matches!(t.kind, Kind::Indent | Kind::Dedent));
    if complete {
        file.facts.imports.extend(p.loads.finish(tokens, source));
    }
    Reach { complete, refused: p.newer.or(stopped), misplaced }
}

struct File<'a> {
    facts: &'a mut FileFacts,
    seen: FxHashMap<String, u32>,
}

#[derive(Default, Clone, Copy)]
struct Scope<'a> {
    class: &'a str,
    local: bool,
    types: bool,
    in_loop: bool,
}

impl Parser<'_> {
    fn type_checking(mut test: &[Token]) -> bool {
        // Only a dotted name may remain. Any unmatched or internal parens
        // (including those of a call) disqualify the entire expression.
        while let [open, inner @ .., close] = test
            && open.raw == "("
            && close.raw == ")"
        {
            test = inner;
        }
        let Some((last, prefix)) = test.split_last() else {
            return false;
        };
        let (pairs, remainder) = prefix.as_chunks::<2>();
        last.kind == Kind::Name
            && normal(last.raw) == "TYPE_CHECKING"
            && remainder.is_empty()
            && pairs
                .iter()
                .all(|[name, dot]| name.is_identifier() && dot.raw == ".")
    }

    /// The line of the next token, or of the last one.
    fn line(&self) -> u32 {
        self.t.get(self.i).or(self.t.last()).map_or(1, |t| t.line)
    }

    fn layout(&mut self, kind: Kind) -> bool {
        if self.t.get(self.i).is_some_and(|t| t.kind == kind) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn block(&mut self, file: &mut File, scope: Scope, mut body: Option<&mut Body>) -> Option<()> {
        let mut previous = "";
        let mut decorators = None;
        while self.i < self.t.len() && self.t[self.i].kind != Kind::Dedent {
            self.out.clear();
            let start = self.i;
            if self.eat("@") {
                self.expr(0)?;
                self.layout(Kind::Newline).then_some(())?;
                decorators
                    .get_or_insert_with(Vec::new)
                    .append(&mut self.out);
                continue;
            }
            let asynchronous = self.eat("async");
            let kind = self.peek();
            if decorators.is_some() && !matches!(kind, "def" | "class")
                || asynchronous && !matches!(kind, "def" | "with" | "for")
            {
                return None;
            }
            if previous == "try" && !matches!(kind, "except" | "finally") {
                return None;
            }
            let mut child = scope;
            let generic = body.as_ref().is_some_and(|b| b.inline.is_some());
            let mut whole = false;
            let mut handler = None;
            let condition = self.loads.condition;
            if matches!(
                kind,
                "if" | "elif" | "else" | "for" | "while" | "try" | "except" | "finally"
            ) {
                self.loads.condition += 1;
            }
            match kind {
                "match" if self.match_header() => {
                    self.loads.condition += 1;
                    self.bump()?;
                    self.emit("Match");
                    self.tuple(0)?;
                    self.need(":")?;
                    self.layout(Kind::Newline).then_some(())?;
                    self.layout(Kind::Indent).then_some(())?;
                    child.local = true;
                    let mut cases = Body {
                        inline: Some(std::mem::take(&mut self.out)),
                        ..Body::default()
                    };
                    while self.eat("case") {
                        self.out.clear();
                        self.emit("match_case");
                        self.patterns(false)?;
                        if self.eat("if") {
                            self.expr(0)?
                        }
                        self.need(":")?;
                        cases.inline.as_mut()?.append(&mut self.out);
                        self.suite(file, child, Some(&mut cases))?;
                    }
                    self.layout(Kind::Dedent).then_some(())?;
                    self.out = cases.inline?;
                    self.record(start, body.as_deref_mut());
                    self.loads.condition = condition;
                    previous = kind;
                    continue;
                }
                "def" | "class" => {
                    self.bump()?;
                    let name = self.name()?;
                    let symbol = format!("{}::{name}", scope.class);
                    let params = self.definition_header(
                        kind,
                        asynchronous,
                        decorators.take().unwrap_or_default(),
                        body.as_deref_mut().and_then(|b| b.inline.as_mut()),
                    )?;
                    self.loads.enter(kind == "class");
                    for param in params {
                        self.loads.bind(param, 0, Some(""));
                    }
                    if generic {
                        let tail = std::mem::take(&mut self.out);
                        let parent = body.as_deref_mut()?;
                        child.local = true;
                        self.suite(file, child, Some(parent))?;
                        parent.inline.as_mut()?.extend(tail);
                    } else if kind == "class" {
                        child.class = &symbol;
                        self.suite(file, child, None)?;
                    } else {
                        let mut function = Body::default();
                        child.local = true;
                        self.suite(file, child, Some(&mut function))?;
                        if !scope.local && !scope.types && !scope.in_loop {
                            let n = file.seen.entry(symbol.clone()).or_default();
                            *n += 1;
                            file.facts.bodies.push(BodyFact {
                                symbol: if *n == 1 {
                                    symbol
                                } else {
                                    format!("{symbol}#{n}")
                                },
                                start_line: self.t[start].line,
                                end_line: self.t[..self.i]
                                    .iter()
                                    .rev()
                                    .find(|v| !v.kind.layout())?
                                    .end,
                                statement_count: function.statements.len() as u32,
                                body_tokens: function.weight,
                                clone_weight: function.weight,
                                body_digest: super::digest::hex(&function.hash.finalize()),
                                seed_hashes: function.statements.iter().map(|s| s.key).collect(),
                                statements: function.statements,
                            });
                        }
                    }
                    self.loads.leave();
                    self.loads.bind(name, self.i, Some(""));
                    previous = kind;
                    continue;
                }
                "if" | "elif" | "while" => {
                    if kind == "elif" && !matches!(previous, "if" | "elif") {
                        return None;
                    }
                    self.bump()?;
                    self.emit(match (kind, generic) {
                        ("while", true) => "While",
                        ("while", false) => "while",
                        (_, true) => "If",
                        _ => "if",
                    });
                    let test = self.i;
                    self.expr(0)?;
                    child.in_loop |= kind == "while";
                    child.types |= kind != "while" && Self::type_checking(&self.t[test..self.i]);
                }
                "for" => {
                    self.bump()?;
                    self.emit(if !generic {
                        "for"
                    } else if asynchronous {
                        "AsyncFor"
                    } else {
                        "For"
                    });
                    let target = self.i;
                    self.tuple(2)?;
                    self.loads
                        .targets(&self.t[target..self.i], self.i, Some(""));
                    self.need("in")?;
                    if !generic {
                        self.emit("in");
                    }
                    self.tuple(0)?;
                    child.in_loop = true;
                }
                "with" => {
                    self.bump()?;
                    whole = asynchronous && body.is_some();
                    self.emit(if asynchronous {
                        "AsyncWith"
                    } else if generic {
                        "With"
                    } else {
                        "with"
                    });
                    let parens = self.peek() == "(" && self.wrapped_items();
                    if parens {
                        self.bump()?;
                    }
                    loop {
                        if generic || asynchronous {
                            self.emit("withitem")
                        }
                        self.expr(0)?;
                        if self.eat("as") {
                            let n = self.out.len();
                            let target = self.i;
                            self.expr(0)?;
                            self.loads
                                .targets(&self.t[target..self.i], self.i, Some(""));
                            if !generic && !asynchronous {
                                self.out.truncate(n)
                            }
                        }
                        if !self.eat(",") || self.peek() == ")" {
                            break;
                        }
                    }
                    if parens {
                        self.need(")")?
                    }
                }
                "try" | "except" | "finally" | "else" => {
                    self.bump()?;
                    match kind {
                        "try" if self.try_star() => {
                            whole = true;
                            self.emit("TryStar");
                            child.local = true
                        }
                        "try" if generic => self.emit("Try"),
                        "else"
                            if !matches!(previous, "if" | "elif" | "except" | "for" | "while") =>
                        {
                            return None;
                        }
                        "finally" if !matches!(previous, "try" | "except" | "try-else") => {
                            return None;
                        }
                        "except" if !matches!(previous, "try" | "except") => {
                            return None;
                        }
                        "except" if self.peek() != ":" => {
                            if generic {
                                self.emit("ExceptHandler")
                            }
                            // A `*` here follows a handler without one, and Python refuses the mix.
                            handler = self.caught()?;
                            if !generic {
                                self.out.clear();
                            }
                        }
                        _ => (),
                    }
                }
                _ => {
                    self.simple_line(file, scope, body.as_deref_mut())?;
                    previous = "";
                    continue;
                }
            }
            self.need(":")?;
            let skip = !generic && kind == "else" && matches!(previous, "for" | "while");
            if skip {
                child.in_loop = true
            }
            if whole {
                let mut inner = Body {
                    inline: Some(std::mem::take(&mut self.out)),
                    ..Body::default()
                };
                self.suite(file, child, Some(&mut inner))?;
                if kind == "try" {
                    while self.eat("except") {
                        self.need("*")?;
                        self.out.clear();
                        self.emit("ExceptHandler");
                        let name = self.caught()?;
                        self.need(":")?;
                        let first = self.i;
                        inner.inline.as_mut()?.append(&mut self.out);
                        self.suite(file, child, Some(&mut inner))?;
                        if let Some(name) = name {
                            self.loads.handler(name, first, self.i);
                        }
                    }
                    for tail in ["else", "finally"] {
                        if self.eat(tail) {
                            self.need(":")?;
                            self.suite(file, child, Some(&mut inner))?
                        }
                    }
                }
                self.out = inner.inline?;
                self.record(start, body.as_deref_mut());
                self.loads.condition = condition;
                previous = "";
                continue;
            } else {
                self.record(start, body.as_deref_mut());
                let first = self.i;
                self.suite(file, child, if skip { None } else { body.as_deref_mut() })?;
                if let Some(name) = handler {
                    self.loads.handler(name, first, self.i);
                }
            }
            self.loads.condition = condition;
            previous = if kind == "else" && previous == "except" {
                "try-else"
            } else {
                kind
            };
        }
        (decorators.is_none() && previous != "try").then_some(())
    }

    /// Whether the parenthesis opens a list of `with` items. If not, it belongs to an expression:
    /// an empty tuple, a generator, `yield`, or a value that only stands inside parentheses.
    fn wrapped_items(&self) -> bool {
        let tokens = &self.t[self.i..];
        let mut depth = 0;
        let mut parameters = false;
        for (j, v) in tokens.iter().enumerate() {
            match v.raw {
                _ if !matches!(v.kind, Kind::Op | Kind::Name) => (),
                "lambda" | ":" if depth == 1 => parameters = v.raw == "lambda",
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => {
                    depth -= 1;
                    if depth == 0 {
                        return j > 1 && tokens.get(j + 1).is_some_and(|t| t.raw == ":");
                    }
                }
                "for" | "yield" | ":=" if depth == 1 => return false,
                "*" if depth == 1 && !parameters && matches!(tokens[j - 1].raw, "(" | ",") => return false,
                _ => (),
            }
        }
        false
    }

    fn try_star(&self) -> bool {
        let mut depth = 0;
        for (j, t) in self.t[self.i..].iter().enumerate() {
            match t.kind {
                Kind::Indent => depth += 1,
                Kind::Dedent => depth -= 1,
                Kind::Newline if j > 1 && depth == 0 => (),
                _ => continue,
            }
            if depth == 0 {
                return self
                    .t
                    .get(self.i + j + 1)
                    .is_some_and(|t| t.raw == "except")
                    && self.t.get(self.i + j + 2).is_some_and(|t| t.raw == "*");
            }
        }
        false
    }

    // In a whole AST statement the definition surrounds its suite. Emit
    // arguments/bases now and leave decorators, returns and type parameters
    // in self.out for the caller to append after the suite.
    fn definition_header(
        &mut self,
        kind: &str,
        asynchronous: bool,
        decorators: Vec<String>,
        inline: Option<&mut Vec<String>>,
    ) -> Option<Vec<String>> {
        let params = if self.peek() == "[" {
            self.type_parameters()?;
            std::mem::take(&mut self.out)
        } else {
            vec![]
        };
        let args = if kind == "def" {
            self.need("(")?;
            self.arguments(")")?
        } else {
            if self.peek() == "(" {
                self.call(true)?
            }
            vec![]
        };
        if let Some(out) = inline {
            let node = match (kind, asynchronous) {
                ("class", _) => "ClassDef",
                (_, true) => "AsyncFunctionDef",
                _ => "FunctionDef",
            };
            out.push(node.into());
            out.append(&mut self.out);
            self.out.extend(decorators);
        } else {
            self.out.clear();
        }
        if kind == "def" && self.eat("->") {
            self.expr(0)?
        }
        self.out.extend(params);
        self.need(":")?;
        Some(args)
    }

    fn type_parameters(&mut self) -> Option<()> {
        if !self.eat("[") {
            return Some(());
        }
        let mut default_seen = false;
        loop {
            let parameter = if self.eat("*") {
                "TypeVarTuple"
            } else if self.eat("**") {
                "ParamSpec"
            } else {
                "TypeVar"
            };
            self.emit(parameter);
            self.name()?;
            if parameter == "TypeVar" && self.eat(":") {
                self.plain()?
            }
            if self.eat("=") {
                default_seen = true;
                if parameter == "TypeVarTuple" { self.expr(0)? } else { self.plain()? }
            } else if default_seen {
                return None;
            }
            if !self.eat(",") || self.peek() == "]" {
                break;
            }
        }
        self.need("]")
    }

    /// Reads an expression where `*a`, `yield` and `a := b` need parentheses.
    fn plain(&mut self) -> Option<()> {
        let (first, start) = (self.peek(), self.out.len());
        self.expr(0)?;
        (!matches!(first, "*" | "yield") && (first == "(" || self.out.get(start)? != "NamedExpr")).then_some(())
    }

    /// Reads the exceptions of a handler and the name behind `as`. Several without parentheses cannot have a name.
    fn caught(&mut self) -> Option<Option<String>> {
        let start = self.out.len();
        self.plain()?;
        if self.eat("as") {
            return Some(Some(self.name()?));
        }
        if self.peek() == "," {
            self.out.insert(start, "Tuple".into());
            self.emit(",");
            while self.eat(",") && !self.boundary() {
                self.plain()?;
                self.emit(",");
            }
        }
        Some(None)
    }

    fn suite(&mut self, file: &mut File, scope: Scope, body: Option<&mut Body>) -> Option<()> {
        if !self.layout(Kind::Newline) {
            return self.simple_line(file, scope, body);
        }
        self.layout(Kind::Indent).then_some(())?;
        self.block(file, scope, body)?;
        self.layout(Kind::Dedent).then_some(())
    }

    fn record(&self, start: usize, body: Option<&mut Body>) {
        if let Some(body) = body {
            body.append(
                &self.out,
                self.t[start..self.i].iter().map(|t| t.weight).sum(),
            );
        }
    }

    fn target(&self, start: usize) -> Option<()> {
        let target = &self.out[start..];
        let last = target.last()?;
        (matches!(target[0].as_str(), "Tuple" | "List" | "Starred")
            || (target.len() == 1 && last == "I")
            || last == "]"
            || last.starts_with('.'))
        .then_some(())
    }

    fn simple_line(
        &mut self,
        file: &mut File,
        scope: Scope,
        mut body: Option<&mut Body>,
    ) -> Option<()> {
        loop {
            self.out.clear();
            let start = self.i;
            match self.peek() {
                "from" | "import" => self.import(file, scope)?,
                "lazy" if matches!(self.t.get(start + 1).map(|t| t.raw), Some("from" | "import")) => {
                    // The module loads at the first use of the name, as after an import in a function.
                    self.bump()?;
                    self.newer.get_or_insert(self.line());
                    self.import(file, Scope { local: true, ..scope })?
                }
                "pass" | "break" | "continue" => {
                    let name = self.bump()?;
                    self.emit(match name {
                        "pass" => "Pass",
                        "break" => "Break",
                        _ => "Continue",
                    })
                }
                "type"
                    if self
                        .t
                        .get(start + 2)
                        .is_some_and(|t| matches!(t.raw, "=" | "["))
                        && self.t[start + 1].is_identifier() =>
                {
                    self.i += 2;
                    self.emit("TypeAlias");
                    self.emit("I");
                    self.type_parameters()?;
                    self.need("=")?;
                    self.plain()?;
                }
                "global" | "nonlocal" => {
                    let kind = self.bump()?;
                    if body.as_ref().is_some_and(|b| b.inline.is_some()) {
                        self.emit(if kind == "global" {
                            "Global"
                        } else {
                            "Nonlocal"
                        });
                    }
                    loop {
                        let name = self.name()?;
                        self.loads.redirect(name, kind);
                        if !self.eat(",") {
                            break;
                        }
                    }
                }
                "return" | "raise" | "assert" | "del" => {
                    let kind = self.bump()?;
                    self.emit(match kind {
                        "raise" => "Raise",
                        "return" => "Return",
                        "del" => "Delete",
                        _ => "Assert",
                    });
                    if kind == "return" && !self.boundary() {
                        self.tuple(0)?
                    } else if kind == "del" || kind == "assert" {
                        let first = self.i;
                        self.expr(0)?;
                        while self.eat(",") {
                            if kind == "del" && self.boundary() {
                                break;
                            }
                            self.expr(0)?
                        }
                        if kind == "del" {
                            self.loads.targets(&self.t[first..self.i], self.i, None);
                        }
                    } else if kind == "raise" && !self.boundary() {
                        self.expr(0)?;
                        if self.eat("from") {
                            self.expr(0)?
                        }
                    }
                }
                _ => {
                    self.tuple(0)?;
                    if self.out.first()? == "NamedExpr" && self.t[start].raw != "(" {
                        return None;
                    }
                    let end = self.i;
                    let kind = if self.eat(":") {
                        self.target(0)?;
                        self.expr(0)?;
                        if self.eat("=") {
                            self.tuple(0)?;
                            self.loads.targets(&self.t[start..end], self.i, Some(""));
                        }
                        "AnnAssign"
                    } else if self.peek() == "=" {
                        let (mut target, mut first) = (0, start);
                        let mut targets = Vec::new();
                        while self.eat("=") {
                            self.target(target)?;
                            targets.push(&self.t[first..self.i - 1]);
                            first = self.i;
                            target = self.out.len();
                            self.tuple(0)?
                        }
                        for target in targets {
                            self.loads.targets(target, self.i, Some(""));
                        }
                        "Assign"
                    } else if let Some(bin) = self.peek().strip_suffix('=').and_then(op) {
                        self.bump()?;
                        self.target(0)?;
                        self.loads.targets(&self.t[start..end], end, Some(""));
                        self.emit(bin);
                        self.tuple(0)?;
                        "AugAssign"
                    } else {
                        "Expr"
                    };
                    self.out.insert(0, kind.into());
                }
            }
            self.record(start, body.as_deref_mut());
            if !self.eat(";") || self.layout(Kind::Newline) {
                break;
            }
        }
        if !self.t[self.i - 1].kind.layout() {
            self.layout(Kind::Newline).then_some(())?;
        }
        Some(())
    }

    fn dotted(&mut self) -> Option<String> {
        let mut name = self.name()?;
        while self.eat(".") {
            name.push('.');
            name.push_str(&self.name()?)
        }
        Some(name)
    }

    fn import(&mut self, file: &mut File, scope: Scope) -> Option<()> {
        let site = self.t[self.i];
        let kind = self.bump()?;
        let mut base = String::new();
        if kind == "from" {
            while matches!(self.peek(), "." | "...") {
                base.push_str(self.bump()?)
            }
            if self.peek() != "import" {
                base.push_str(&self.dotted()?)
            }
            if base.is_empty() {
                return None;
            }
            self.need("import")?;
        }
        self.emit(if kind == "from" {
            "ImportFrom"
        } else {
            "Import"
        });
        let parens = kind == "from" && self.eat("(");
        loop {
            let raw_spec = if kind == "import" {
                self.dotted()?
            } else {
                let child = if self.eat("*") {
                    "*".into()
                } else {
                    self.name()?
                };
                format!("{base} import {child}")
            };
            let alias = if self.eat("as") {
                Some(self.name()?)
            } else {
                None
            };
            self.loads.imported(&raw_spec, alias, self.i);
            self.emit("alias");
            let mut form = ImportKind::from(kind);
            form.position = Some(site.column as u32);
            form.scope = if file.facts.role == FileRole::Test {
                ImportScope::Test
            } else if scope.types {
                ImportScope::TypeChecking
            } else if scope.local {
                ImportScope::Function
            } else {
                ImportScope::Module
            };
            file.facts.imports.push(ImportFact {
                raw_spec,
                kind: form,
                line: site.line,
                is_type_only: scope.types,
            });
            if !self.eat(",") || parens && self.peek() == ")" {
                break;
            }
        }
        if parens {
            self.need(")")?
        }
        Some(())
    }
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
                _ if self.t.get(self.i)?.kind == Kind::Name => {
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
