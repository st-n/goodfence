//! What the names in a C# file stand for, by the rules of scopes, `using` lines and aliases.
use super::{
    outside::{Outside, is_platform},
    scan::{ABSOLUTE, ALIASED, ATTRIBUTE, CONDITIONAL, GLOBAL_USING, UNCERTAIN, long_name, without_arity},
    symbols::{Form, Owners, Symbols, outer, parts, prefix_parts},
};
use crate::facts_types::Op;
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};

/// The compiler takes these from the editor or the test runner, also where the repository declares the same name.
const MANAGED: [&str; 2] = ["UnityEditor", "NUnit"];

/// Names with whether each of them holds for certain.
type Targets = BTreeMap<String, bool>;

/// The `using` lines of one scope.
#[derive(Default)]
pub struct Usings {
    /// Empty for lines that hold in more than one file.
    scope: String,
    namespace: String,
    aliases: FxHashMap<String, Targets>,
    prefixes: Targets,
}

impl Usings {
    fn bind(&mut self, op: &Op, names: impl IntoIterator<Item = String>, is_certain: bool) {
        let targets = match &op.alias {
            Some(alias) => self.aliases.entry(alias.clone()).or_default(),
            None => &mut self.prefixes,
        };
        for name in names {
            *targets.entry(name).or_default() |= is_certain;
        }
    }

    /// Takes the `global using` lines of a file. `is_shared` says that the file is known to be compiled together with
    /// those that see the lines.
    pub fn bind_global(&mut self, requests: &[Op], is_shared: bool) {
        for op in requests.iter().filter(|op| op.flags & GLOBAL_USING != 0 && op.flags & UNCERTAIN == 0) {
            self.bind(op, [target(op).to_owned()], is_shared && op.flags & CONDITIONAL == 0);
        }
    }
}

pub fn target(op: &Op) -> &str {
    op.name.as_deref().unwrap_or(&op.operand)
}

/// Everything that a request may stand for.
#[derive(Default)]
pub struct Found<'a> {
    pub owners: Vec<&'a Owners>,
    /// Namespaces from outside the repository.
    pub externals: BTreeSet<String>,
    pub is_unknown: bool,
    /// A `using` line that leads nowhere here and has the name of a library.
    pub is_library: bool,
    pub is_unexplained_namespace: bool,
    /// The file names no type that the line opens, or only a namespace is known of a name. `owners` are then all files
    /// with a type that it could mean.
    pub is_unused: bool,
    /// It could be another type, so it is only a line for the user.
    pub is_doubt: bool,
}

impl Found<'_> {
    /// Whether a rule asks for one of the files.
    pub fn is_asked(&self) -> bool {
        self.owners.iter().any(|owners| owners.is_asked)
    }

    /// The files by number, each once and in order. Those that the project cannot see count only if there is no other.
    pub fn files(&self, sees: Sees<'_>) -> Vec<usize> {
        let files: BTreeSet<_> = self.owners.iter().flat_map(|owners| owners.files.iter().copied()).collect();
        let (seen, hidden): (Vec<_>, Vec<_>) = files.into_iter().partition(|&file| sees(file) != Some(false));
        if seen.is_empty() { hidden } else { seen }
    }
}

/// Whether the project of the file refers to the one of another file. `None` where the project files do not tell it.
pub type Sees<'a> = &'a dyn Fn(usize) -> Option<bool>;

/// What a line opens, by its scope and target: the types that the file names through it.
type Uses<'a> = BTreeMap<(String, String), Vec<&'a Owners>>;

struct Search<'a, 's> {
    symbols: &'a Symbols<'a>,
    sees: Sees<'s>,
    uses: &'s mut Uses<'a>,
    op: &'a Op,
    form: Form,
    namespace: &'a str,
    owners: Vec<&'a Owners>,
    /// Types of that name in projects that this one does not refer to.
    hidden: Vec<&'a Owners>,
    externals: BTreeSet<String>,
    /// A namespace was found and no type in it, or a type.
    finds: [bool; 2],
    /// The full names that a `using` line was found under.
    names: Vec<String>,
    /// What the name is behind an alias.
    followed: Vec<String>,
}

impl<'a, 's> Search<'a, 's> {
    fn new(symbols: &'a Symbols<'a>, op: &'a Op, sees: Sees<'s>, uses: &'s mut Uses<'a>) -> Self {
        let form = match op.tag {
            "cs-import" => Form::Namespace,
            "cs-static" => Form::Type,
            "cs-alias" => Form::Any,
            _ => Form::Prefix,
        };
        let (owners, hidden, externals, finds, names, followed) = Default::default();
        Self { symbols, sees, uses, op, form, namespace: &op.context[0], owners, hidden, externals, finds, names, followed }
    }

    fn is_seen(&self, owners: &Owners) -> bool {
        owners.files.iter().any(|&file| (self.sees)(file) != Some(false))
    }

    /// The types around the request, the inner ones first. They can have parts in other files.
    fn around(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        self.around_within(usize::MAX)
    }

    /// The types around the request whose name has at most `max_parts` dot-separated parts.
    fn around_within(&self, max_parts: usize) -> impl Iterator<Item = &'a str> + use<'a> {
        let (first, namespace) = (prefix_parts(self.op.context.get(3).map_or("", String::as_str), max_parts), self.namespace);
        std::iter::successors(Some(first), |name| Some(outer(name))).take_while(move |name| name.len() > namespace.len())
    }

    /// Looks for the parts of `name` behind the first `floor` bytes. `true` ends the search: the name is declared here
    /// whatever the build sets.
    fn take(&mut self, name: &str, floor: usize) -> bool {
        let attribute = if self.op.flags & ATTRIBUTE != 0 { self.symbols.attribute(name) } else { None };
        let attributed = attribute.is_some();
        let mut local = attribute.or_else(|| self.symbols.lookup(self.form, name, floor));
        let start = self.owners.len();
        if let Some((_, owners)) = &local {
            let (seen, hidden): (Vec<_>, Vec<_>) = owners.iter().copied().partition(|owners| self.is_seen(owners));
            self.hidden.extend(hidden);
            if seen.is_empty() {
                local = None;
            }
            self.owners.extend(seen);
        }
        let is_certain = self.owners[start..].iter().any(|o| o.is_certain);
        if let Some((part, _)) = local.as_ref().filter(|_| self.form == Form::Prefix) {
            let is_type = attributed || self.symbols.lookup(Form::Type, part, 0).is_some();
            self.finds[usize::from(is_type)] = true;
            if !is_type {
                self.owners.truncate(start);
                self.owners.extend(self.symbols.members(part));
            }
        }

        let external = self.symbols.externals(self.form, name, floor);
        let declared = local.as_ref().map_or(0, |(part, _)| part.len());
        let has_external = !external.is_empty();
        let external = external.into_iter().filter(|name| !is_certain || name.len() > declared);
        self.externals.extend(external.map(|name| format!("ns:{name}")));
        let root = name.split('.').next().unwrap_or(name);
        if root.len() > floor && MANAGED.contains(&root) {
            self.externals.insert(format!("ns:{root}"));
        }
        if self.form != Form::Prefix && (local.is_some() || has_external) {
            self.names.push(name.to_owned());
        }
        is_certain
    }

    /// Follows the alias that `name` begins with. `None`: there is none of that name.
    fn follow(&mut self, usings: &Usings, name: &str) -> Option<bool> {
        let head = name.split('.').next().unwrap_or(name);
        let targets = usings.aliases.get(head)?;
        for target in targets.keys() {
            let start = self.owners.len();
            let full = format!("{target}{}", &name[head.len()..]);
            self.take(&full, 0);
            self.followed.push(full);
            self.note(usings, target, start);
        }
        Some(targets.values().any(|is_certain| *is_certain))
    }

    /// The owners from `start` on were found through `target` of `usings`.
    fn note(&mut self, usings: &Usings, target: &str, start: usize) {
        if self.owners.len() > start {
            self.uses.entry((usings.scope.clone(), target.to_owned())).or_default().extend(&self.owners[start..]);
        }
    }

    /// `A::B`. Only an alias can stand before `::`.
    fn aliased(&mut self, visible: &[&Usings]) -> bool {
        let mut is_known = false;
        for usings in visible {
            let ends = self.follow(usings, target(self.op));
            is_known |= ends.is_some();
            if ends == Some(true) {
                break;
            }
        }
        is_known
    }

    /// The type that a name without a dot has here. Most are none of the repository.
    fn types(&self, name: &str) -> Vec<&'a Owners> {
        if self.op.flags & ATTRIBUTE == 0 {
            return self.symbols.exact(name).into_iter().collect();
        }
        let short = || self.symbols.exact(name).filter(|owners| owners.has_base).into_iter().collect();
        self.symbols.attribute(name).map_or_else(short, |(_, owners)| owners)
    }

    /// A type without a dot, by the same order as in [`Self::relative`]. `owners` gets only what no `using` line opens.
    /// The project has to tell of those that they are compiled together.
    fn bare(&mut self, visible: &[&Usings]) {
        let name = target(self.op);
        let short = without_arity(name);
        let long_short = (self.op.flags & ATTRIBUTE != 0).then(|| long_name(&short));
        let Some(limit) = self.symbols.max_short_parts(&short)
            .max(long_short.as_deref().and_then(|long| self.symbols.max_short_parts(long)))
        else {
            return;
        };
        let has_in = |space: &str| {
            self.symbols.has_short_in(&short, space)
                || long_short.as_deref().is_some_and(|long| self.symbols.has_short_in(long, space))
        };
        let spaces = std::iter::successors(Some(self.namespace), |space| (!space.is_empty()).then(|| outer(space)));
        let around: Vec<_> = self.around_within(limit).map(|name| (name, false)).chain(spaces.map(|name| (name, true))).collect();
        for (space, is_namespace) in around {
            super::symbols::work(space.len() + 1);
            let mut ends = false;
            if has_in(space) {
                let full = if space.is_empty() { name.to_owned() } else { format!("{space}.{name}") };
                let near: Vec<_> = self.types(&full).into_iter().filter(|owners| self.is_seen(owners)).collect();
                ends = near.iter().any(|owners| owners.is_certain);
                self.owners.extend(near);
                if ends {
                    return;
                }
            }
            for usings in visible.iter().filter(|usings| is_namespace && usings.namespace == space) {
                for (prefix, is_certain) in &usings.prefixes {
                    if !has_in(prefix) {
                        continue;
                    }
                    let found = self.types(&format!("{prefix}.{name}"));
                    if !found.is_empty() {
                        ends |= *is_certain && found.iter().any(|owners| owners.is_certain && self.is_seen(owners));
                        self.uses.entry((usings.scope.clone(), prefix.clone())).or_default().extend(found);
                    }
                }
            }
            if ends {
                return;
            }
        }
    }

    /// The types around it, then from the inner namespace outward: an alias, then the namespace itself, then the types
    /// in what its `using` lines open.
    fn relative(&mut self, visible: &[&Usings]) {
        let name = target(self.op);
        let head = name.split('.').next().unwrap_or(name);
        let head_plain = without_arity(head);
        let is_inner = self.symbols.is_inner(&head_plain);
        if is_inner {
            let ext_parts = self.symbols.max_external_parts();
            let limit = self.symbols.max_short_parts(&head_plain).unwrap_or(0).max(ext_parts.saturating_sub(1));
            for around in self.around_within(limit) {
                super::symbols::work(around.len() + 1);
                if (self.symbols.has_short_in(&head_plain, around) || parts(around) < ext_parts)
                    && self.take(&format!("{around}.{name}"), around.len())
                {
                    return;
                }
            }
        }
        let mut namespace = self.namespace;
        loop {
            let here = || visible.iter().filter(|usings| usings.namespace == namespace);
            for usings in here() {
                if self.follow(usings, name) == Some(true) {
                    return;
                }
            }
            let ends = match namespace {
                "" => self.take(name, 0),
                _ if !is_inner => false,
                _ => self.take(&format!("{namespace}.{name}"), namespace.len()),
            };
            if ends {
                return;
            }
            let mut ends = false;
            for usings in here().filter(|_| is_inner) {
                for (prefix, is_certain) in &usings.prefixes {
                    let start = self.owners.len();
                    if self.symbols.lookup(Form::Type, &format!("{prefix}.{head}"), 0).is_some() {
                        ends |= self.take(&format!("{prefix}.{name}"), prefix.len()) && *is_certain;
                    }
                    self.note(usings, prefix, start);
                }
            }
            if ends || namespace.is_empty() {
                return;
            }
            namespace = outer(namespace);
        }
    }

}

/// Whether something that nobody reads could declare what a file names.
#[derive(Clone, Copy)]
pub struct Blind {
    /// A `using` line or a `global::` name.
    pub lines: bool,
    /// A type behind its namespace. Where a line opens a library, such a name can also be a type of that library.
    pub names: bool,
}

/// Whether `op` spells a type with its namespace, and neither the repository nor a library is seen to have it.
fn is_unexplained(symbols: &Symbols<'_>, is_library: &dyn Fn(&str) -> bool, visible: &[&Usings], op: &Op) -> bool {
    let name = target(op);
    let is_known = |head: &str| !head.starts_with(char::is_uppercase) || symbols.lookup(Form::Any, head, 0).is_some();
    name.split_once('.').is_some_and(|(head, _)| !is_known(head) && !visible.iter().any(|usings| usings.aliases.contains_key(head)))
        && !is_library(name)
        && !visible.iter().any(|usings| usings.prefixes.keys().any(|space| is_library(space)))
}

/// Whether an import that leads nowhere could mean something in the repository, by any of the names that the compiler
/// tries. Else it is for a library. `followed` has the names behind aliases.
fn may_be_here(symbols: &Symbols<'_>, outside: &Outside, is_blind: bool, is_library: &dyn Fn(&str) -> bool, followed: &[String], op: &Op) -> bool {
    let name = without_arity(target(op));
    let head = name.split('.').next().unwrap_or(&name);
    let is_declared = |name: &str| symbols.lookup(Form::Any, name, 0).is_some();
    let around = (op.flags & ABSOLUTE == 0).then(|| op.context[0].as_str());
    let mut spaces = std::iter::successors(around, |space| Some(outer(space))).take_while(|space| !space.is_empty());
    let mut full = std::iter::once(&*name).chain(followed.iter().map(String::as_str));
    let is_asked = |name: &str| symbols.members(name).is_some_and(|owners| owners.is_asked);
    let is_below = |name: &str| std::iter::successors(Some(outer(name)), |name| Some(outer(name))).take_while(|name| !name.is_empty()).any(is_asked);
    // There is something of the name, or a namespace that begins with it, or a forbidden folder declares one above it.
    is_declared(&name)
        || spaces.any(|space| is_declared(&format!("{space}.{head}")) || outside.may_declare(&format!("{space}.{name}"), space.len()))
        || full.any(|name| outside.may_declare(name, 0) || (is_blind || is_below(name)) && !is_library(name))
}

/// Whether the namespace `space` is open for a request, by the namespace around it or a `using` line.
pub fn is_around(op: &Op, space: &str) -> bool {
    op.context[0].strip_prefix(space).is_some_and(|rest| space.is_empty() || rest.is_empty() || rest.starts_with('.'))
}

/// What each request of a file stands for. A request without an entry names nothing outside its own code.
///
/// `global` has the `global using` lines that the file sees, the closest first. The first ones stand in it.
/// `is_library` tells whether the project of the file has a namespace from outside.
pub fn resolve<'a>(
    symbols: &'a Symbols<'a>,
    outside: &Outside,
    blind: Blind,
    is_library: &dyn Fn(&str) -> bool,
    requests: &'a [Op],
    global: &[&Usings],
    sees: Sees<'_>,
) -> Vec<(&'a Op, Found<'a>)> {
    let mut scopes: FxHashMap<&str, Usings> = FxHashMap::default();
    let (mut uses, mut opening) = (Uses::new(), Vec::new());
    let mut out = Vec::new();
    for op in requests {
        let has = |flag: u32| op.flags & flag != 0;
        let [_, scope, hidden_by, ..] = op.context.as_slice() else { continue };
        if op.tag == "cs-name" {
            let mut search = Search::new(symbols, op, sees, &mut uses);
            search.bare(&visible(&scopes, scope, false, &global[..1]));
            let is_certain = |owners: &&Owners| owners.is_certain && owners.files.iter().any(|&file| sees(file) == Some(true));
            let (owners, mut is_doubt) = (search.owners.clone(), !search.owners.iter().any(is_certain));
            if symbols.is_nested(target(op)) {
                is_doubt |= search.around().any(|around| symbols.may_inherit(around, target(op)));
            }
            if !owners.is_empty() {
                out.push((op, Found { owners, is_doubt, ..Found::default() }));
            }
            continue;
        }
        if op.tag == "cs-call" {
            let visible = visible(&scopes, scope, false, global);
            // The type in front of the dot can have a method of that name itself, and nothing here tells the type.
            let is_sure = symbols.is_only_extension(&op.operand);
            for (space, owners) in symbols.extensions(&op.operand) {
                let line = visible.iter().find(|usings| usings.prefixes.contains_key(*space));
                if let Some(line) = line.filter(|usings| is_sure && !usings.scope.is_empty()) {
                    uses.entry((line.scope.clone(), (*space).to_owned())).or_default().push(owners);
                } else if line.is_some() || is_around(op, space) {
                    let is_doubt = !is_sure || !owners.is_certain || !owners.files.iter().any(|&file| sees(file) == Some(true));
                    out.push((op, Found { owners: vec![owners], is_doubt, ..Found::default() }));
                }
            }
            continue;
        }
        if target(op).is_empty() {
            continue; // An alias of nothing that has a name.
        }
        let is_directive = op.tag != "cs-qualified";
        if !is_directive && !has(ABSOLUTE) && hidden_by != "0" {
            continue;
        }
        let mut search = Search::new(symbols, op, sees, &mut uses);
        let mut is_unknown = has(UNCERTAIN);
        if !is_unknown {
            if has(ABSOLUTE) {
                search.take(target(op), 0);
            } else {
                let visible = visible(&scopes, scope, is_directive, global);
                if has(ALIASED) {
                    is_unknown = !search.aliased(&visible);
                } else {
                    search.relative(&visible);
                }
            }
        }
        if is_directive && !has(GLOBAL_USING) && !has(UNCERTAIN) {
            let mut names = std::mem::take(&mut search.names);
            if names.is_empty() {
                names.push(target(op).to_owned());
            }
            let usings = scopes.entry(scope).or_default();
            usings.namespace.clone_from(&op.context[0]);
            usings.scope.clone_from(scope);
            if matches!(op.tag, "cs-import" | "cs-alias") {
                opening.push((out.len(), scope.clone(), names.clone()));
            }
            usings.bind(op, names, !has(CONDITIONAL));
        } else if op.tag == "cs-import" {
            opening.push((out.len(), String::new(), vec![target(op).to_owned()]));
        }
        let is_unused = search.finds == [true, false];
        let mut owners = search.owners;
        if owners.is_empty() && search.externals.is_empty() {
            owners = search.hidden;
        }
        let is_empty = owners.is_empty() && search.externals.is_empty() && !search.finds[0];
        is_unknown |= is_empty && match is_directive || has(ABSOLUTE) {
            true => may_be_here(symbols, outside, blind.lines, is_library, &search.followed, op),
            false => blind.names && !has(ALIASED) && is_unexplained(symbols, is_library, &visible(&scopes, scope, false, global), op),
        };
        let is_nowhere = is_directive && !is_unknown && owners.is_empty() && !search.finds[0];
        let is_library = is_nowhere && (is_library(&without_arity(target(op))) || search.followed.iter().any(|name| is_library(name)));
        if is_directive || is_unknown || !is_empty {
            let is_unexplained_namespace = op.tag == "cs-import" && is_empty && !is_unknown && !is_library;
            out.push((op, Found { owners, externals: search.externals, is_unknown, is_library, is_unexplained_namespace, is_unused, ..Found::default() }));
        }
    }
    // A line that opens a namespace leads to the types that the file names through it.
    for (at, scope, names) in opening {
        let Some((op, found)) = out.get_mut(at).filter(|(_, found)| !found.owners.is_empty()) else { continue };
        if op.tag == "cs-alias" && names.iter().any(|name| symbols.lookup(Form::Type, name, 0).is_some()) {
            continue;
        }
        let mut used = Vec::new();
        for name in &names {
            used.extend(uses.get(&(scope.clone(), name.clone())).into_iter().flatten().copied());
        }
        found.is_unused = used.is_empty();
        // The platform can have the namespace too, and then the line is for its types.
        if found.is_unused && names.iter().any(|name| is_platform(name) || !symbols.externals(Form::Any, name, 0).is_empty()) {
            let externals = names.iter().flat_map(|name| symbols.externals(Form::Any, name, 0));
            found.externals.extend(externals.map(|name| format!("ns:{name}")));
            found.owners.clear();
            continue;
        }
        found.owners = if found.is_unused { names.iter().filter_map(|name| symbols.members(name)).collect() } else { used };
    }
    out
}

/// The `using` lines that hold in a scope, from the inside out. Lines beside each other do not see each other.
fn visible<'s>(scopes: &'s FxHashMap<&str, Usings>, scope: &str, is_directive: bool, global: &[&'s Usings]) -> Vec<&'s Usings> {
    let mut found = Vec::new();
    let mut now = scope;
    loop {
        if !is_directive || now != scope {
            found.extend(scopes.get(now));
            if now == "0" {
                found.extend(global);
            }
        }
        if now == "0" {
            return found;
        }
        now = match outer(now) {
            "" => "0",
            outer => outer,
        };
    }
}
