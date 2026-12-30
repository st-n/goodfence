//! Locals, fields and parameters that hide a dotted name.
//!
//! `Db.Run()` is no import if `Db` is a local. But a local does not hide the type in `(Db.Row)x`. So a name is hidden
//! only where the tokens around it prove that a value stands there. In doubt it stays a request.
use super::lex::{Code, EDGES, Kind, NONE};
use rustc_hash::{FxHashMap, FxHashSet};
use std::rc::Rc;

/// How far a part of the source that begins at a token goes. Read from the back, so that nested parts share the work.
pub(super) struct Spans {
    /// Up to the `,`, `;` or closing bracket behind a value.
    pub value: Vec<usize>,
    /// Behind the `?`, `*` and `[]` of a type.
    pub suffix: Vec<usize>,
    /// Up to the `{`, `;` or `}` behind the head of a type.
    pub header: Vec<usize>,
    /// Up to the body behind the constraints of a method.
    body: Vec<usize>,
}

impl Spans {
    pub fn new(code: &Code<'_>, slots: &Slots) -> Self {
        let own: Vec<usize> = (0..code.tokens.len()).collect();
        let mut spans = Self { value: own.clone(), suffix: own.clone(), header: own.clone(), body: own };
        for i in (EDGES..code.last).rev() {
            let (raw, after) = (code.raw(i), i.max(code.ends[i]) + 1);
            if matches!(raw, "?" | "*") || raw == "[" && code.ends[i] > i {
                spans.suffix[i] = spans.suffix[after];
            }
            if !matches!(raw, "," | ";" | ")" | "]" | "}") || slots.is_query(i) {
                spans.value[i] = spans.value[after];
            }
            if !matches!(raw, "{" | ";" | "}") {
                spans.header[i] = spans.header[after];
            }
            if !matches!(raw, "{" | "=>" | ";" | "}" | "#") {
                spans.body[i] = spans.body[i + 1];
            }
        }
        spans
    }
}

/// What a token stands in.
#[derive(Clone, Copy)]
pub(super) struct Around {
    pub space: usize,
    /// The `{` of the type, or [`NONE`].
    pub owner: usize,
}

pub(super) type Bindings = Vec<Binding>;

/// A name that hides others from `start` to `stop`.
pub(super) struct Binding {
    pub name: usize,
    pub start: usize,
    pub stop: usize,
    /// The type around it. A nested type does not see it as proven.
    pub owner: usize,
}

struct Binder<'c, 'a> {
    code: &'c Code<'a>,
    spans: &'c Spans,
    around: &'c [Around],
    found: Bindings,
}

/// All names that hide others, in the order of their `start`.
pub(super) fn bindings(code: &Code<'_>, spans: &Spans, around: &[Around], types: &FxHashMap<usize, Rc<str>>) -> Bindings {
    let mut binder = Binder { code, spans, around, found: Vec::new() };
    for i in EDGES..code.last {
        let before = code.raw(i - 1);
        if code.raw(i) == "(" {
            binder.parameters(i);
        } else if code.is_name(i) && code.raw(i + 1) == "=>" && matches!(before, "=" | "(" | "," | "return" | "async" | "=>") {
            // Behind a comma it is a lambda only among arguments. In a `switch` it is a constant.
            if before != "," || code.raw(code.parent[i]) == "(" {
                let body = i + 2;
                let stop = if code.raw(body) == "{" { code.ends[body] } else { spans.value[body] };
                binder.bind(i, body, stop);
            }
        } else if i == EDGES || matches!(before, "{" | "}" | ";" | "#") {
            binder.variables(i, types);
        }
    }
    binder.found.sort_by_key(|b| b.start);
    binder.found
}

fn is_modifier(raw: &str) -> bool {
    matches!(
        raw,
        "public" | "private" | "internal" | "protected" | "static" | "readonly" | "const" | "volatile" | "unsafe" | "ref"
            | "scoped" | "required" | "new" | "params" | "in" | "out" | "this" | "using" | "await"
            | "virtual" | "override" | "abstract" | "sealed"
    )
}

impl Binder<'_, '_> {
    /// A name below a condition may be missing, so it hides nothing.
    fn bind(&mut self, name: usize, start: usize, stop: usize) {
        if start < stop && self.code.flags[name] == 0 {
            self.found.push(Binding { name, start, stop, owner: self.around[start].owner });
        }
    }

    /// The name behind the attributes, modifiers and the type at `i`.
    fn typed_name(&self, mut i: usize) -> Option<usize> {
        let code = self.code;
        while code.raw(i) == "[" && code.ends[i] > i {
            i = code.ends[i] + 1;
        }
        while is_modifier(code.raw(i)) {
            i += 1;
        }
        if !code.is_name(i) || code.raw(i) == "yield" {
            return None;
        }
        Some(self.spans.suffix[code.chain(i).end]).filter(|&name| code.is_name(name))
    }

    /// Fields are there in the whole type, locals only behind their declaration.
    fn variables(&mut self, i: usize, types: &FxHashMap<usize, Rc<str>>) {
        let code = self.code;
        let parent = code.parent[i];
        if code.flags[i] != 0 || parent != NONE && (code.raw(parent) != "{" || code.flags[parent] != 0) {
            return;
        }
        let stop = if parent == NONE { code.last } else { code.ends[parent] };
        let mut next = self.typed_name(i);
        // A property is there in the whole type, as a field is. With the name of its own type it hides no static member.
        if let Some(name) = next.filter(|&n| types.contains_key(&parent) && matches!(code.raw(n + 1), "{" | "=>")) {
            if (i..name).all(|k| code.name(k) != code.name(name)) {
                self.bind(name, parent + 1, stop);
            }
            return;
        }
        while let Some(name) = next.filter(|&n| n < stop && code.is_name(n) && matches!(code.raw(n + 1), "=" | ";" | ",")) {
            let end = self.spans.value[name + 1];
            if end >= stop || !matches!(code.raw(end), "," | ";") {
                return;
            }
            let start = if types.contains_key(&parent) { parent } else { name };
            self.bind(name, start + 1, stop);
            next = (code.raw(end) == ",").then_some(end + 1);
        }
    }

    /// Of a method, a local function, a constructor, a type or a lambda.
    fn parameters(&mut self, open: usize) {
        let code = self.code;
        let close = code.ends[open];
        if close == 0 || code.flags[open] != 0 {
            return;
        }
        let mut body = close + 1;
        let calls_other = code.raw(body) == ":" && matches!(code.raw(body + 1), "base" | "this") && code.raw(body + 2) == "(";
        if calls_other {
            body = code.ends[body + 2] + 1;
        }
        if code.raw(body) == "where" {
            body = self.spans.body[body];
        }
        let is_statement = matches!(code.raw(open - 1), "if" | "while" | "switch" | "lock");
        if is_statement || !matches!(code.raw(body), "{" | "=>") {
            return;
        }
        let start = if calls_other { close + 2 } else { body + 1 };
        let stop = if code.raw(body) == "{" { code.ends[body] } else { self.spans.value[body + 1] };
        let mut i = open + 1;
        while i < close {
            let bare = (code.raw(body) == "=>" && code.is_name(i)).then_some(i);
            if let Some(name) = self.typed_name(i).or(bare)
                && matches!(code.raw(name + 1), "," | ")" | "=" | "in")
            {
                self.bind(name, start, stop);
            }
            i = self.spans.value[i] + 1;
        }
    }
}

/// What a bracket is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    /// `{` with values.
    Init,
    /// `{` with statements or members.
    Block,
    Call,
    Index,
    /// Of `if`, `while` and the like.
    Header,
    For,
    Foreach,
    Value,
    Cast,
    Params,
    Type,
}

impl Role {
    fn has_values(self) -> bool {
        matches!(self, Self::Call | Self::Index | Self::Header | Self::Init | Self::Value)
    }
}

/// Behind `new` or `stackalloc` and the type.
const CREATED: u8 = 1;
/// A `*` that no expression is around.
const POINTER: u8 = 1 << 1;
/// The `=>` behind the `when` of a `switch` arm.
const GUARD: u8 = 1 << 2;
const PATTERN: u8 = 1 << 3;
/// A word or comma of a query.
const QUERY: u8 = 1 << 4;
/// `?` and `:` of a choice between two values.
const CHOICE: u8 = 1 << 5;
const TYPE_ARGUMENT: u8 = 1 << 6;
/// The first name of a base or constraint.
const TYPE_HEAD: u8 = 1 << 7;

pub(super) struct Slots {
    roles: Vec<Option<Role>>,
    marks: Vec<u8>,
}

fn is_assignment(raw: &str) -> bool {
    matches!(raw, ">>>=" | ">>=" | "<<=" | "??=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "=")
}

fn is_binary(raw: &str) -> bool {
    is_assignment(raw)
        || matches!(raw, "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" | "==" | "!=" | "<" | "??" | ".." | "&&" | "||")
}

fn is_query_word(raw: &str) -> bool {
    matches!(
        raw,
        "from" | "in" | "select" | "where" | "orderby" | "group" | "by" | "into" | "join" | "on" | "equals" | "let"
            | "ascending" | "descending"
    )
}

/// What the walk over a file remembers about the inside of one bracket.
#[derive(Default)]
struct Inside<'a> {
    /// Each `?` that waits for its `:`.
    choices: Vec<usize>,
    is_pattern: bool,
    /// The last word of the query.
    query: Option<&'a str>,
    is_expression: bool,
}

impl Slots {
    pub fn new(code: &Code<'_>) -> Self {
        let mut slots = Self { roles: vec![None; code.tokens.len()], marks: vec![0; code.tokens.len()] };
        let mut brackets: FxHashMap<usize, Inside<'_>> = FxHashMap::default();
        let mut until = 0;
        for i in EDGES..code.last {
            let (raw, before, parent) = (code.raw(i), code.raw(i - 1), code.parent[i]);
            if raw == "<" {
                until = until.max(code.ends[i]);
            }
            if i < until {
                continue;
            }
            let inside = brackets.entry(parent).or_default();
            match raw {
                "new" | "stackalloc" => {
                    let chain = code.chain(i + 1);
                    let mut at = chain.end;
                    let behind = code.behind(at, "(");
                    if chain.parts == 0 && behind > at && matches!(code.raw(behind), "[" | "?" | "(") {
                        at = behind;
                    }
                    slots.mark(at + usize::from(code.raw(at) == "?"), CREATED);
                }
                // A jagged array goes on behind its first length.
                "[" if before == "]" && slots.has(code.opening[i - 1], CREATED) => slots.mark(i, CREATED),
                "{" => {
                    let is_new = slots.has(i, CREATED) || slots.has(code.opening[i - 1], CREATED);
                    let is_init = is_new || matches!(before, "=" | "with") || slots.roles[parent] == Some(Role::Init);
                    slots.roles[i] = Some(if is_init { Role::Init } else { Role::Block });
                }
                "?" if code.raw(i + 1) != "[" => {
                    let holds_values = matches!(code.raw(parent), "(" | "[") || slots.roles[parent] == Some(Role::Init);
                    if inside.is_expression || holds_values {
                        inside.choices.push(i);
                    }
                }
                ":" => {
                    if let Some(question) = inside.choices.pop() {
                        slots.mark(question, CHOICE);
                        slots.mark(i, CHOICE);
                    }
                }
                ";" => inside.choices.clear(),
                _ => {}
            }
            if raw == "from" && code.is_name(i + 1) && code.raw(i + 2) == "in" {
                inside.query = Some(raw);
            }
            if raw == ";" || raw == "," && inside.query != Some("orderby") {
                inside.query = None;
            } else if inside.query.is_some() && (is_query_word(raw) || raw == ",") && before != "." {
                slots.mark(i, QUERY);
                if !matches!(raw, "," | "ascending" | "descending") {
                    inside.query = Some(raw);
                }
            }
            let is_arm = code.raw(parent) == "{" && code.raw(parent - 1) == "switch";
            let ends_pattern = matches!(raw, "when" | "=>" | ":" | ";" | "," | "&&" | "||" | "&" | "|" | "==" | "!=" | "?");
            if matches!(raw, "is" | "case") || is_arm && matches!(before, "{" | ",") {
                inside.is_pattern = true;
            } else if ends_pattern || slots.has(i, QUERY) {
                if raw == "=>" && is_arm && !inside.is_pattern && !inside.is_expression {
                    slots.mark(i, GUARD);
                }
                inside.is_pattern = false;
            }
            if inside.is_pattern || slots.has(parent, PATTERN) {
                slots.mark(i, PATTERN);
            }
            if raw == ";" || raw == "," && is_arm {
                inside.is_expression = false;
            } else if is_assignment(raw) && !matches!(before, "operator" | "checked") || matches!(raw, "=>" | "return" | "throw") {
                inside.is_expression = true;
            } else if raw == "*" && !inside.is_expression {
                slots.mark(i, POINTER);
            }
        }
        slots
    }

    fn mark(&mut self, i: usize, mark: u8) {
        self.marks[i] |= mark;
    }

    fn has(&self, i: usize, mark: u8) -> bool {
        self.marks[i] & mark != 0
    }

    pub fn is_query(&self, i: usize) -> bool {
        self.has(i, QUERY)
    }

    pub fn mark_type(&mut self, i: usize) {
        self.mark(i, TYPE_HEAD);
    }

    fn holds_values(&self, i: usize) -> bool {
        self.roles[i].is_some_and(Role::has_values)
    }

    /// Finds the role of each `(` and `[`, the outer ones first. Needs what [`Self::mark_type`] marks.
    pub fn expressions(&mut self, code: &mut Code<'_>, spans: &Spans) {
        let mut until = 0;
        for i in EDGES..code.last {
            let (raw, close) = (code.raw(i), code.ends[i]);
            if raw == "<" && i >= until && close > i {
                // Among arguments, `(a < b, c > d)` cannot declare a parameter of a generic type.
                let is_argument = self.roles[code.parent[i]] == Some(Role::Call) && matches!(code.raw(i - 2), "(" | ",");
                if is_argument && code.is_name(close + 1) {
                    code.ends[i] = 0;
                    code.opening[close] = 0;
                } else {
                    until = close;
                }
            }
            if i < until {
                self.mark(i, TYPE_ARGUMENT);
            } else if matches!(raw, "(" | "[") && close > i && !self.has(i, PATTERN) {
                self.roles[i] = Some(self.role(code, spans, i, close));
            }
        }
    }

    fn role(&self, code: &Code<'_>, spans: &Spans, i: usize, close: usize) -> Role {
        let (before, after, is_round) = (code.raw(i - 1), code.raw(close + 1), code.raw(i) == "(");
        if is_round {
            match before {
                "for" => return Role::For,
                "foreach" => return Role::Foreach,
                "base" | "this" if code.raw(i - 2) == ":" => return Role::Call,
                _ if self.has(i, CREATED) => return Role::Call,
                "if" | "while" | "using" | "switch" | "lock" => return Role::Header,
                "when" if after == "{" => return Role::Header,
                "checked" | "unchecked" => return Role::Value,
                // The code in a text.
                _ if code.tokens[i].start == code.tokens[i].end => return Role::Value,
                _ => {}
            }
        } else if matches!(code.raw(i + 1), "]" | ",") {
            return Role::Type;
        } else if before == "?" || self.has(i, CREATED) {
            return Role::Index;
        }
        let is_lambda = after == "=>" && !self.has(close + 1, GUARD);
        if is_lambda || after == ":" && matches!(code.raw(close + 2), "base" | "this") {
            return Role::Params;
        }
        if self.is_receiver(code, i) {
            if !matches!(after, "(" | "[") && !self.goes_on(code, spans, close + 1, false) {
                return Role::Params;
            }
            return if is_round { Role::Call } else { Role::Index };
        }
        if self.starts_value(code, i) || is_round && self.starts_statement(code, i) {
            if self.goes_on(code, spans, close + 1, true) {
                return Role::Value;
            }
            let has_operand = is_operand(code, close + 1) || matches!(after, "(" | "!" | "~");
            if is_round && has_operand && spans.value[i + 1] == close {
                return Role::Cast;
            }
        }
        Role::Type
    }

    fn starts_statement(&self, code: &Code<'_>, i: usize) -> bool {
        let (before, parent) = (code.raw(i - 1), code.parent[i]);
        if self.roles[parent] == Some(Role::For) {
            return matches!(before, "(" | ",");
        }
        if parent != NONE && self.roles[parent] != Some(Role::Block) {
            return false;
        }
        let behind_header = || matches!(self.roles[code.opening[i - 1]], Some(Role::Header | Role::For | Role::Foreach));
        matches!(before, "" | "{" | "}" | ";" | "#" | "else" | "do" | ":") || before == ")" && behind_header()
    }

    fn starts_value(&self, code: &Code<'_>, i: usize) -> bool {
        let before = code.raw(i - 1);
        let role = self.roles[code.parent[i]];
        let holds_values = role.is_some_and(Role::has_values);
        if self.has(i - 1, CHOICE | QUERY) || self.roles[code.opening[i - 1]] == Some(Role::Cast) {
            return true;
        }
        match before {
            "ref" | "out" | "in" => {
                role == Some(Role::Call)
                    || before == "in" && role == Some(Role::Foreach)
                    || before == "ref" && matches!(code.raw(i - 2), "=" | "return" | "=>")
            }
            "*" => holds_values || role == Some(Role::For) || !self.has(i - 1, POINTER),
            "(" | "[" | "{" | "," | ":" => holds_values,
            "=>" | "!" | "~" | "++" | "--" | "return" | "throw" | "await" | "when" => true,
            ">" => code.opening[i - 1] == 0,
            ";" => role == Some(Role::For),
            _ => is_binary(before),
        }
    }

    /// Whether the token at `end` can stand behind a value. `grouped`: the value is in brackets.
    fn goes_on(&self, code: &Code<'_>, spans: &Spans, mut end: usize, grouped: bool) -> bool {
        while code.raw(end) == "!" {
            end += 1;
        }
        let raw = code.raw(end);
        match raw {
            "(" | "[" if code.raw(end - 1) == "!" => return !grouped || raw == "[",
            "*" => {
                let next = spans.suffix[end];
                if code.raw(next) == "(" {
                    return code.ends[next] > next && code.raw(code.ends[next] + 1) != "=>";
                }
                return is_operand(code, next) || matches!(code.raw(next), "+" | "-" | "!" | "~" | "&");
            }
            "?" if code.raw(end + 1) == "[" => return !matches!(code.raw(end + 2), "]" | ","),
            _ => {}
        }
        let is_sign = matches!(
            raw,
            ";" | "," | ")" | "]" | "}" | ":" | "=>" | "." | "?." | "->" | "++" | "--" | "as" | "is" | "switch" | ">"
        );
        is_sign || is_binary(raw) || self.has(end, CHOICE | QUERY) || raw == "with" && code.raw(end + 1) == "{"
    }

    /// Whether the bracket at `i` stands behind a value that can be called or indexed.
    fn is_receiver(&self, code: &Code<'_>, i: usize) -> bool {
        let mut at = i - 1;
        loop {
            while code.raw(at) == "!" {
                at -= 1;
            }
            if code.raw(at) == ">" && code.opening[at] != 0 {
                at = code.opening[at] - 1;
            }
            if !code.is_name(at) || code.raw(at - 1) != "." {
                break;
            }
            at -= 2;
        }
        let raw = code.raw(at);
        if matches!(raw, ")" | "]") {
            let open = code.opening[at];
            let asks_type = open != 0 && raw == ")" && matches!(code.raw(open - 1), "typeof" | "default" | "sizeof");
            return asks_type || self.holds_values(open);
        }
        if code.tokens[at].kind == Kind::Literal || raw == "base" || matches!(code.raw(at - 1), "?." | "->" | "::") {
            return true;
        }
        let is_named = code.is_name(at) && !matches!(raw, "nameof" | "await") || raw == "this";
        is_named && !self.has(at, QUERY) && (self.starts_value(code, at) || self.starts_statement(code, at))
    }

    /// Whether the dotted name from `i` to `end` is proven to be a value.
    pub fn is_value(&self, code: &Code<'_>, spans: &Spans, i: usize, end: usize) -> bool {
        if self.has(i, TYPE_ARGUMENT | TYPE_HEAD | PATTERN) {
            return false;
        }
        let next = code.raw(end);
        let goes_on = match next {
            "(" | "[" => matches!(self.roles[end], Some(Role::Call | Role::Index)),
            _ => self.goes_on(code, spans, end, false),
        };
        if !goes_on || code.raw(i - 1) == "out" && next == "*" {
            return false;
        }
        let is_changed = is_assignment(next)
            || matches!(next, "(" | "[" | "?." | "->" | "++" | "--" | "!")
            || next == "?" && code.raw(end + 1) == "[";
        self.starts_value(code, i) || is_changed && self.starts_statement(code, i)
    }

    /// The first tokens of the names in `[A.B, C(1)]` before a declaration, a parameter or a lambda.
    pub fn attributes(&self, code: &Code<'_>) -> FxHashSet<usize> {
        let mut found = FxHashSet::default();
        for i in (EDGES..code.last).filter(|&i| code.raw(i) == "[" && code.ends[i] > i) {
            let (before, close) = (code.raw(i - 1), code.ends[i]);
            let is_in_types = self.has(i, TYPE_ARGUMENT) && matches!(before, "<" | ",");
            let is_behind_type = code.is_name(i - 1) || matches!(before, ")" | ">" | "?" | "*");
            let declares_nothing = matches!(code.raw(close + 1), ";" | "," | ")" | "]" | "}" | "." | ":");
            if !is_in_types && (self.roles[i] != Some(Role::Type) || is_behind_type) || declares_nothing {
                continue;
            }
            // In front there may be a target, as in `[return: A]`.
            let mut at = i + 1 + 2 * usize::from(code.raw(i + 2) == ":");
            let mut names = Vec::new();
            while at < close && code.is_name(at) {
                names.push(at);
                let start = if code.raw(at + 1) == "::" && code.raw(at) != "global" { at + 2 } else { at };
                at = code.behind(code.chain(start).end, "(");
                at += usize::from(code.raw(at) == ",");
            }
            if at == close {
                found.extend(names);
            }
        }
        found
    }

    /// Whether the name at `i`, which has no dot, is proven to be a type.
    pub fn is_type(&self, code: &Code<'_>, spans: &Spans, i: usize) -> bool {
        let (before, end) = (code.raw(i - 1), code.behind(i + 1, "<"));
        let next = spans.suffix[end];
        if matches!(before, "." | "?." | "::" | "->") || matches!(code.raw(end), "." | "::") {
            return false;
        }
        let is_matched = code.raw(end) == "{" && self.has(i, PATTERN);
        if self.has(i, TYPE_HEAD) || is_matched || matches!(before, "new" | "stackalloc" | "as" | "is") {
            return true;
        }
        if self.has(i, TYPE_ARGUMENT) && matches!(before, "<" | "," | "(") {
            return true;
        }
        if is_in_pattern(code, i, end) {
            return true;
        }
        if before == "(" && next == code.ends[i - 1] {
            let is_cast = self.roles[i - 1] == Some(Role::Cast) && is_operand(code, next + 1);
            return is_cast || matches!(code.raw(i - 2), "typeof" | "default" | "sizeof" | "catch");
        }
        // Two names beside each other: a type and what is declared with it.
        let is_choice = (end..next).any(|k| code.raw(k) == "*" || self.has(k, CHOICE));
        let is_declared = (code.is_name(next) || code.raw(next) == "this") && !is_query_word(code.raw(next)) && !matches!(code.raw(next), "and" | "or" | "with" | "when");
        let is_first = !code.is_name(i - 1) || matches!(before, "async" | "required" | "partial" | "scoped" | "file");
        is_declared && is_first && !is_choice && before != ")"
    }
}

/// Whether the names between the `<` behind `i` and `end` are type parameters: of a type, or of a method, which has the
/// type of its result in front.
pub(super) fn declares_parameters(code: &Code<'_>, i: usize, end: usize) -> bool {
    let before = code.raw(i - 1);
    if matches!(before, "class" | "struct" | "record" | "interface") {
        return true;
    }
    let is_behind_type = code.is_name(i - 1) && before != "await" || matches!(before, ">" | "]" | "?" | "*" | ")");
    is_behind_type && code.raw(end) == "("
}

fn is_operand(code: &Code<'_>, i: usize) -> bool {
    matches!(code.tokens[i].kind, Kind::Name | Kind::Literal)
}

/// Whether the name at `i` stands in a pattern behind `is`, `case` or as an arm of a `switch`.
fn is_in_pattern(code: &Code<'_>, i: usize, end: usize) -> bool {
    let mut at = i - 1;
    while matches!(code.raw(at), "not" | "or" | "and") {
        at -= 1;
        while code.raw(at) != "not" && (code.is_name(at) || code.raw(at) == ".") && !matches!(code.raw(at), "or" | "and") {
            at -= 1;
        }
    }
    let is_arm = matches!(code.raw(at), "{" | ",") && code.raw(code.parent[i]) == "{" && code.raw(code.parent[i] - 1) == "switch";
    let is_arm = is_arm && matches!(code.raw(end), "=>" | "or" | "and" | "when");
    at + 1 < i && matches!(code.raw(at), "is" | "case") || is_arm
}
