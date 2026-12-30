//! Declarations and requests of one C# file.
pub use super::lex::{ABSOLUTE, ALIASED, ATTRIBUTE, CONDITIONAL, EDITOR, GLOBAL_USING, UNCERTAIN};
use super::{
    lex::{self, Chain, Code, EDGES, Kind, NONE, Token, decode, error},
    shadow::{self, Around, Bindings, Slots, Spans},
};
use crate::facts_types::{Op, Ops, ParseErrorFact};
use rustc_hash::{FxHashMap, FxHashSet};
use std::{borrow::Cow, rc::Rc};

/// A longer name or operand is an error, and nothing that grows with it is kept.
const LONGEST_OPERAND: usize = 8192;

pub fn is_editor_only(op: &Op) -> bool {
    op.flags & EDITOR != 0
}

/// `src` comes from [`crate::resolvers::ctx::text`].
///
/// Tags of `declarations`: `cs-ns`, `cs-type`, `cs-method` and `cs-extension`, a method that is called like one of its
/// first parameter. Tags of `requests`: `cs-import`, `cs-static`, `cs-alias`, `cs-qualified`, `cs-name`, a type without a dot
/// that the file does not declare, and `cs-call`, a method behind a dot. `name` is the target where it differs from
/// `operand`. In it each type with type arguments ends with their number, as in ``List`1``. `context` of a
/// class has its first base: a class without one is no attribute.
///
/// `context` of a request has three parts: the namespace around it (empty outside of all), its scope, and what hides
/// the name. The scope is `0` for the file, else the places of the `namespace` words around it, joined with dots. The
/// last part is `0`, else the place of the local, field or parameter. A place is the offset of a token plus one. Inside
/// a type its full name is the fourth part.
pub fn read(src: &str) -> Ops {
    let mut reader = match Reader::new(src) {
        Ok(reader) => reader,
        Err(cap) => return Ops { errors: vec![cap], ..Ops::default() },
    };
    reader.scopes();
    let bindings = shadow::bindings(&reader.code, &reader.spans, &reader.around, &reader.types);
    reader.slots.expressions(&mut reader.code, &reader.spans);
    let attributes = reader.slots.attributes(&reader.code);
    reader.qualified(bindings, &attributes);
    reader.types_without_a_dot(&attributes);
    reader.methods();
    let mut ops = reader.ops;
    ops.requests.sort_by_key(|op| op.offset);
    ops.errors.sort_by_key(|e| e.line);
    ops
}

/// A namespace with its scope as `context` has it.
struct Space {
    name: Rc<str>,
    scope: Rc<str>,
}

#[derive(Clone)]
struct Scope {
    around: Around,
    /// What comes before the name of a type that is declared here.
    prefix: Rc<str>,
    /// The scope outside the last `{`, as an index into the list of all left scopes.
    outer: Option<usize>,
}

struct Reader<'a> {
    code: Code<'a>,
    spans: Spans,
    slots: Slots,
    directives: Vec<(usize, &'a str)>,
    spaces: Vec<Space>,
    around: Vec<Around>,
    /// The full name of each type at its `{`.
    types: FxHashMap<usize, Rc<str>>,
    /// Tokens that a directive or a namespace has used up.
    used: FxHashSet<usize>,
    ops: Ops,
}

fn join(prefix: &Rc<str>, name: &str) -> Rc<str> {
    match prefix.len() {
        0 => name.into(),
        // Already an error. Longer text would only cost memory.
        n if n > LONGEST_OPERAND => prefix.clone(),
        _ => format!("{prefix}.{name}").into(),
    }
}

impl<'a> Reader<'a> {
    fn new(src: &'a str) -> Result<Self, ParseErrorFact> {
        let tokens = lex::tokens(src);
        let conditions = lex::conditions(src, &tokens)?;
        let mut errors = conditions.errors;
        let code = Code::new(src, tokens, conditions.flags, &mut errors);
        let slots = Slots::new(&code);
        let spans = Spans::new(&code, &slots);
        let outside = Around { space: 0, owner: NONE };
        Ok(Self {
            around: vec![outside; code.tokens.len()],
            spaces: vec![Space { name: "".into(), scope: "".into() }],
            directives: conditions.directives,
            types: FxHashMap::default(),
            used: FxHashSet::default(),
            ops: Ops { errors, ..Ops::default() },
            code,
            spans,
            slots,
        })
    }

    fn fail(&mut self, cause: &str, i: usize) {
        self.ops.errors.push(error(cause, self.code.tokens[i].line));
    }

    fn declare(&mut self, tag: &'static str, i: usize, name: &str) {
        let operand = without_arity(name).into_owned();
        if operand.len() > LONGEST_OPERAND {
            return self.fail("cs-invalid-operand", i);
        }
        let Token { line, offset, .. } = self.code.tokens[i];
        let (name, flags) = ((operand != name).then(|| name.to_owned()), self.code.flags[i]);
        self.ops.declarations.push(Op { tag, line, offset, operand, name, flags, ..Op::default() });
    }

    /// `op` still lacks its place and context.
    fn request(&mut self, i: usize, hidden_by: u32, op: Op) {
        let space = &self.spaces[self.around[i].space];
        let scope = if space.scope.is_empty() { "0" } else { &*space.scope };
        let mut context = vec![space.name.to_string(), scope.into(), hidden_by.to_string()];
        // The limit counts a sign between the parts.
        let context_len = context.iter().map(String::len).sum::<usize>() + 2;
        let target_len = op.name.as_ref().map_or(0, String::len);
        if op.operand.len().max(context_len).max(target_len) > LONGEST_OPERAND {
            return self.fail("cs-invalid-operand", i);
        }
        context.extend(self.types.get(&self.around[i].owner).map(|name| name.to_string()));
        let Token { line, offset, .. } = self.code.tokens[i];
        let name = op.name.filter(|n| *n != op.operand);
        self.ops.requests.push(Op { line, offset, name, context, ..op });
    }

    /// Takes the parts of the dotted name at `i` out of the search for other names.
    fn use_up(&mut self, i: usize) {
        let used = &mut self.used;
        self.code.walk(i, |part| {
            used.insert(part);
        });
    }

    /// Finds namespaces, types and `using` lines, and what each token stands in. Namespaces are kept apart from
    /// types: a name is looked up in the first and declared in both.
    fn scopes(&mut self) {
        let mut now = Scope { around: self.around[0], prefix: "".into(), outer: None };
        let mut left: Vec<Scope> = Vec::new();
        // Each branch of a condition starts where the first one did, also behind `namespace A;`.
        let mut branches: Vec<Scope> = Vec::new();
        let mut spaces = FxHashMap::default();
        let mut directives = std::mem::take(&mut self.directives).into_iter().peekable();
        for i in EDGES..self.code.last {
            self.around[i] = now.around;
            match self.code.raw(i) {
                "#" => match directives.next_if(|d| d.0 == i).map(|d| d.1) {
                    Some("if") => branches.push(now.clone()),
                    Some("elif" | "else") => now = branches.last().unwrap_or(&now).clone(),
                    Some("endif") => now = branches.pop().unwrap_or(now),
                    _ => {}
                },
                "namespace" => {
                    if let Some((at, space)) = self.namespace(i, now.around.space) {
                        spaces.insert(at, space);
                    }
                }
                "class" | "struct" | "record" | "interface" | "enum" | "delegate" if !self.used.contains(&i) => {
                    self.declaration(i, &now.prefix);
                }
                "where" if self.code.is_name(i + 1) && self.code.raw(i + 2) == ":" => self.type_list(i + 2),
                "using" => self.directive(i),
                "{" => {
                    left.push(now.clone());
                    now.outer = Some(left.len() - 1);
                    if let Some(name) = self.types.get(&i) {
                        now.prefix = name.clone();
                        now.around.owner = i;
                    }
                }
                "}" => now = now.outer.map_or(now, |outer| left[outer].clone()),
                _ => {}
            }
            if let Some(&space) = spaces.get(&i) {
                now.around.space = space;
                now.prefix = self.spaces[space].name.clone();
            }
        }
    }

    /// The new namespace and the token behind which it begins.
    fn namespace(&mut self, i: usize, outer: usize) -> Option<(usize, usize)> {
        let (name, chain) = self.code.target(i + 1);
        self.use_up(i + 1);
        let has_arguments = (i + 1..chain.end).any(|k| self.code.raw(k) == "<");
        if chain.parts == 0 || chain.is_absolute || has_arguments || !matches!(self.code.raw(chain.end), "{" | ";") {
            self.fail("cs-invalid-namespace", i);
            return None;
        }
        let place = (self.code.tokens[i].offset + 1).to_string();
        let outer = &self.spaces[outer];
        let space = Space { name: join(&outer.name, &name), scope: join(&outer.scope, &place) };
        self.declare("cs-ns", i, &space.name);
        self.spaces.push(space);
        Some((chain.end, self.spaces.len() - 1))
    }

    fn declaration(&mut self, i: usize, prefix: &Rc<str>) {
        let code = &self.code;
        let kind = code.raw(i);
        let before = code.raw(i - 1);
        let mut at = i + 1;
        match kind {
            "delegate" => {
                if matches!(code.raw(at), "{" | "*") {
                    return;
                }
                while matches!(code.raw(at), "ref" | "readonly") {
                    at += 1;
                }
                if code.raw(at) == "(" {
                    at = code.ends[at] + 1;
                    if !code.is_name(at) {
                        return; // A delegate without a name.
                    }
                } else {
                    at = code.chain(at).end;
                }
                at = self.spans.suffix[at];
            }
            "record" => {
                at += usize::from(matches!(code.raw(at), "class" | "struct"));
                let is_type = if code.is_name(at) {
                    matches!(code.raw(at + 1), "{" | ";" | "(" | "<" | ":" | "where" | "#")
                } else {
                    at > i + 1 || code.raw(at) == "{"
                };
                if !is_type {
                    return; // `record` is an ordinary name too.
                }
            }
            _ if matches!(before, "record" | ":" | ",") => return,
            // The constraint that lets a type argument be a `ref struct`.
            "struct" if before == "ref" && code.raw(i - 2) == "allows" => return,
            _ => {}
        }
        if !code.is_name(at) {
            return self.fail("cs-invalid-type", i);
        }
        let name = join(prefix, &code.full_name(at));
        self.declare("cs-type", i, &name);
        let head = self.code.behind(self.code.behind(at + 1, "<"), "(");
        if matches!(kind, "class" | "record")
            && self.code.raw(head) == ":"
            && let Some(op) = self.ops.declarations.last_mut()
        {
            op.context.push(self.code.raw(head + 1).to_owned());
        }
        if kind == "delegate" {
            return;
        }
        self.type_list(at + 1);
        let body = self.spans.header[at + 1];
        if self.code.raw(body) == "{" {
            self.types.insert(body, name);
        }
    }

    /// Marks the bases and constraints from `i`, which are types. What stands in their brackets can be a value.
    fn type_list(&mut self, i: usize) {
        let code = &self.code;
        let mut i = code.behind(code.behind(i, "<"), "(");
        let mut separator = ":";
        while code.raw(i) == separator {
            separator = ",";
            i += 1;
            if matches!(code.raw(i), "class" | "struct") {
                i += 1;
            } else {
                self.slots.mark_type(i);
                i = code.chain(i).end;
            }
            i += usize::from(code.raw(i) == "?");
            i = code.behind(i, "(");
        }
    }

    fn directive(&mut self, i: usize) {
        let code = &self.code;
        let is_global = code.raw(i - 1) == "global";
        let mut at = i + 1;
        if code.raw(at) == "(" || code.raw(i - 1) == "await" {
            return;
        }
        let is_static = code.raw(at) == "static";
        at += usize::from(is_static);
        at += usize::from(code.raw(at) == "unsafe");
        let is_alias = code.is_name(at) && code.raw(at + 1) == "=";
        let start = if is_alias { at + 2 } else { at };
        let is_aliased = code.raw(start) != "global" && code.raw(start + 1) == "::";
        let (mut target, Chain { end, parts, is_absolute }) = code.target(if is_aliased { start + 2 } else { start });
        if is_aliased {
            target = format!("{}.{target}", code.name(start));
        }
        let variable = self.spans.suffix[end];
        if !is_static && !is_alias && code.is_name(variable) && code.raw(variable + 1) == "=" {
            return; // A resource. Its type and its value are read like any other.
        }
        let mut stop = end;
        while stop < code.last && !matches!(code.raw(stop), ";" | "{" | "}" | "#" | "using") {
            stop += 1;
        }
        if code.raw(stop) != ";" || start >= stop || !is_complete(code, start, stop) {
            return self.fail("cs-incomplete-using", i);
        }
        let is_plain = parts > 0 && stop == end;
        if !is_plain && !matches!(code.raw(start), "(" | "delegate") && !matches!(code.raw(end), "[" | "?" | "*" | "::") {
            return self.fail("cs-invalid-using", i);
        }
        let site = i - usize::from(is_global);
        let mut flags = code.flags[site];
        for (is_set, flag) in [(is_absolute, ABSOLUTE), (is_aliased, ALIASED), (!is_plain && !is_alias, UNCERTAIN), (is_global, GLOBAL_USING)] {
            flags |= if is_set { flag } else { 0 };
        }
        // An alias can stand for a type that is made of others, or of none that has a name.
        let targets = if is_alias && (!is_plain || is_builtin(&target)) {
            self.names_in(start, stop)
        } else {
            vec![(target, 0, if is_aliased { start + 2 } else { start })]
        };
        let tag = if is_alias { "cs-alias" } else if is_static { "cs-static" } else { "cs-import" };
        let op = Op { tag, operand: code.spelling(at, stop).into(), alias: is_alias.then(|| code.name(at).to_owned()), ..Op::default() };
        self.used.extend(at..=start);
        for (target, more, at) in targets {
            self.used.insert(at);
            self.use_up(at);
            self.request(site, 0, Op { name: Some(target), flags: flags | more, ..op.clone() });
        }
    }

    /// The names of types in a tuple, a function pointer or before `[]`, `?` and `*`, each with its flags and place. An
    /// empty name if there is none: the alias still hides others.
    fn names_in(&self, start: usize, stop: usize) -> Vec<(String, u32, usize)> {
        let (mut found, mut i) = (Vec::new(), start);
        while i < stop {
            let (name, chain) = self.code.target(i);
            let is_part = matches!(self.code.raw(i - 1), ")" | "]" | "?" | "*"); // The name of a part of a tuple.
            if chain.parts == 0 || is_part && !is_builtin(&name) {
                // In brackets stand the calling conventions of a function pointer.
                i = self.code.behind(i, "[").max(i + 1);
                continue;
            }
            if !is_builtin(&name) {
                found.push((name, if chain.is_absolute { ABSOLUTE } else { 0 }, i));
            }
            i = self.spans.suffix[chain.end];
            i += usize::from(self.code.is_name(i));
        }
        if found.is_empty() {
            found.push((String::new(), 0, start));
        }
        found
    }

    /// Each once in its namespace and type. What the file declares itself, also as a type parameter or an alias, hides a type
    /// that another file has.
    fn types_without_a_dot(&mut self, attributes: &FxHashSet<usize>) {
        let code = &self.code;
        let mut own: FxHashSet<&str> = FxHashSet::default();
        let types = self.ops.declarations.iter().filter(|op| op.tag == "cs-type");
        own.extend(types.map(|op| op.name.as_ref().unwrap_or(&op.operand).rsplit('.').next().unwrap_or_default()));
        own.extend(self.ops.requests.iter().filter_map(|op| op.alias.as_deref()));
        let mut found = Vec::new();
        for i in (EDGES..code.last).filter(|&i| code.is_name(i) && !self.used.contains(&i)) {
            let end = code.behind(i + 1, "<");
            if end > i + 1 && shadow::declares_parameters(code, i, end) {
                own.extend((i + 2..end).filter(|&k| code.is_name(k)).map(|k| code.name(k)));
            } else if attributes.contains(&i) && !matches!(code.raw(end), "." | "::") || self.slots.is_type(code, &self.spans, i) {
                found.push(i);
            }
        }
        let (mut seen, mut requests) = (FxHashSet::default(), Vec::new());
        for i in found {
            let (around, operand) = (self.around[i], code.name(i));
            let name = code.arity(i).map(|_| code.full_name(i));
            let space = &self.spaces[around.space];
            let flags = code.flags[i] | if attributes.contains(&i) { attribute_flag(code.raw(i)) } else { 0 };
            let is_new = seen.insert((around.space, around.owner, flags, operand, name.clone()));
            // A name that is too long to be told is no name that anybody declares.
            let is_short = operand.len() + space.name.len() + space.scope.len() < LONGEST_OPERAND;
            let short = name.as_deref().unwrap_or(operand);
            // A class of the same name that is no attribute does not hide one.
            let is_own = own.contains(short) && (flags & ATTRIBUTE == 0 || !is_plain_class(&self.ops.declarations, short));
            if !is_new || !is_short || is_own || flags & ATTRIBUTE != 0 && own.contains(&*long_name(short)) {
                continue;
            }
            requests.push((i, Op { tag: "cs-name", operand: operand.into(), name, flags, ..Op::default() }));
        }
        for (i, op) in requests {
            self.request(i, 0, op);
        }
    }

    /// Extension methods, and the names of those that a call could mean, each once.
    fn methods(&mut self) {
        let (mut seen, mut declared) = (FxHashSet::default(), FxHashSet::default());
        for i in EDGES..self.code.last {
            let open = self.code.behind(i + 1, "<");
            if !self.code.is_name(i) || self.code.raw(open) != "(" {
                continue;
            }
            let is_call = matches!(self.code.raw(i - 1), "." | "?.");
            if is_call && seen.insert(self.code.name(i).to_owned()) {
                self.request(i, 0, Op { tag: "cs-call", operand: self.code.name(i).into(), ..Op::default() });
            }
            // As an argument `this` stands alone or before a sign.
            let is_argument = matches!(self.code.raw(open + 2), "," | ")" | "." | "[" | "?." | "as");
            let is_extension = !is_call && self.code.raw(open + 1) == "this" && !is_argument;
            let name: Rc<str> = self.code.name(i).into();
            let Some(class) = self.types.get(&self.around[i].owner) else { continue };
            if is_extension {
                self.declare("cs-extension", i, &join(class, &name));
                continue;
            }
            // Behind a type comes a declaration, and behind that no operator.
            let is_typed = self.code.is_name(i - 1) || matches!(self.code.raw(i - 1), ">" | "]" | "?" | ")");
            let is_ended = matches!(self.code.raw(self.code.ends[open] + 1), "{" | "=>" | ";" | "where");
            if is_typed && is_ended && !matches!(self.code.raw(i - 1), "await" | "yield") && declared.insert(name.clone()) {
                self.declare("cs-method", i, &name);
            }
        }
    }

    /// The names of `extern alias A;`, each with the scope around it. They stand for assemblies.
    fn extern_aliases(&self) -> Vec<(String, Rc<str>)> {
        let code = &self.code;
        let is_alias = |i: &usize| code.raw(*i) == "extern" && code.raw(i + 1) == "alias" && code.raw(i + 3) == ";";
        let scope = |i: usize| self.spaces[self.around[i].space].scope.clone();
        (EDGES..code.last).filter(is_alias).map(|i| (code.name(i + 2).to_owned(), scope(i))).collect()
    }

    /// Every other dotted name, and what hides it.
    fn qualified(&mut self, bindings: Bindings, attributes: &FxHashSet<usize>) {
        let mut waiting = bindings.into_iter().peekable();
        let mut active: FxHashMap<String, Vec<shadow::Binding>> = FxHashMap::default();
        let mut seen = FxHashSet::default();
        let assemblies = self.extern_aliases();
        for i in EDGES..self.code.last {
            while let Some(binding) = waiting.next_if(|b| b.start == i) {
                active.entry(self.code.name(binding.name).to_owned()).or_default().push(binding);
            }
            let code = &self.code;
            if !code.is_name(i) || self.used.contains(&i) {
                continue;
            }
            if matches!(code.raw(i - 1), "." | "?." | "::" | "->") || !matches!(code.raw(i + 1), "." | "<" | "::") {
                continue;
            }
            let is_aliased = code.raw(i) != "global" && code.raw(i + 1) == "::";
            let (mut target, chain) = code.target(if is_aliased { i + 2 } else { i });
            if chain.parts == 0 && chain.is_absolute {
                self.fail("cs-incomplete-qualified", i);
                continue;
            }
            // One part alone has to be declared close by, unless an alias opens a namespace for it.
            if !chain.is_absolute && chain.parts < 2 - usize::from(is_aliased) {
                continue;
            }
            let mut flags = code.flags[i] | if chain.is_absolute { ABSOLUTE } else { 0 };
            if is_aliased {
                // Nothing here tells which assembly an `extern alias` stands for.
                let here = &self.spaces[self.around[i].space].scope;
                let holds = |scope: &str| here.strip_prefix(scope).is_some_and(|rest| scope.is_empty() || rest.is_empty() || rest.starts_with('.'));
                let is_assembly = assemblies.iter().any(|(name, scope)| name == code.name(i) && holds(scope));
                flags |= if is_assembly { UNCERTAIN } else { ALIASED };
                target = format!("{}.{target}", code.name(i));
            }
            if attributes.contains(&i) {
                flags |= attribute_flag(code.spelling(i, chain.end));
            }
            let around = self.around[i];
            let mut hidden_by = 0;
            if !chain.is_absolute
                && !is_aliased
                && let Some(stack) = active.get_mut(code.name(i))
                && self.slots.is_value(code, &self.spans, i, chain.end)
            {
                while stack.last().is_some_and(|b| b.stop <= i) {
                    stack.pop();
                }
                if let Some(binding) = stack.last().filter(|b| b.owner == around.owner) {
                    hidden_by = code.tokens[binding.name].offset + 1;
                }
            }
            if !chain.is_absolute && !seen.insert((target.clone(), around.space, around.owner, hidden_by, flags)) {
                continue;
            }
            let operand = code.spelling(i, chain.end).into();
            self.request(i, hidden_by, Op { tag: "cs-qualified", operand, name: Some(target), flags, ..Op::default() });
        }
    }
}

fn is_builtin(name: &str) -> bool {
    matches!(
        name,
        "bool" | "byte" | "sbyte" | "short" | "ushort" | "int" | "uint" | "long" | "ulong" | "nint" | "nuint" | "char" | "float"
            | "double" | "decimal" | "string" | "object" | "dynamic" | "void" | "managed" | "unmanaged"
    )
}

/// `name` without the numbers of type arguments.
pub fn without_arity(name: &str) -> Cow<'_, str> {
    if !name.contains('`') {
        return name.into();
    }
    let parts: Vec<_> = name.split('.').map(|part| part.split('`').next().unwrap_or(part)).collect();
    parts.join(".").into()
}

/// The name of the type that an attribute may stand for. The number of type arguments stays last.
pub fn long_name(name: &str) -> String {
    let last = name.rfind('.').map_or(0, |dot| dot + 1);
    let end = name[last..].find('`').map_or(name.len(), |sign| last + sign);
    format!("{}Attribute{}", &name[..end], &name[end..])
}

/// `[@Name]` means just that name.
fn attribute_flag(spelling: &str) -> u32 {
    let last = spelling.split('<').next().unwrap_or(spelling).rsplit(['.', ':']).next().unwrap_or(spelling);
    if last.trim_start().starts_with('@') { 0 } else { ATTRIBUTE }
}

/// Whether `name` is a type of the file, and no part of it has a base.
fn is_plain_class(declarations: &[Op], name: &str) -> bool {
    let mut parts = declarations.iter().filter(|op| op.tag == "cs-type");
    let is_named = |op: &&Op| op.name.as_ref().unwrap_or(&op.operand).rsplit('.').next() == Some(name);
    let parts: Vec<_> = parts.by_ref().filter(is_named).collect();
    !parts.is_empty() && parts.iter().all(|op| op.context.is_empty())
}

fn is_complete(code: &Code<'_>, start: usize, stop: usize) -> bool {
    (start..stop).all(|k| match code.raw(k) {
        ".." | "=" | "#" => false,
        "." | "::" => code.is_name(k + 1),
        "[" | "(" => (k..stop).contains(&code.ends[k]),
        raw @ ("<" | ",") => {
            (raw == "," || (k..stop).contains(&code.ends[k])) && !matches!(code.raw(k + 1), ">" | ";")
        }
        raw => code.tokens[k].kind != Kind::Name || decode(raw).is_some(),
    })
}

#[cfg(test)]
#[path = "../../../tests/csharp/scan.rs"]
mod tests;
