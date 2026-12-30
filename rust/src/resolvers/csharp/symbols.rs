//! Which files declare a name of C#, and which names come from outside the repository.
use super::scan::{CONDITIONAL, long_name, without_arity};
use crate::facts_types::Op;
use rustc_hash::{FxHashMap, FxHashSet};

#[cfg(test)]
thread_local! {
    /// Work in C# layer reading and lookup, so tests check scaling without a clock.
    pub(crate) static WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn work(n: usize) {
    #[cfg(test)]
    WORK.set(WORK.get() + n as u64);
    #[cfg(not(test))]
    let _ = n;
}

/// How a request may use a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// `using A.B;` takes only namespaces.
    Namespace,
    /// `using static A.B;` takes only types.
    Type,
    /// An alias takes both.
    Any,
    /// In code the last parts may be members, so the longest part that is declared counts.
    Prefix,
}

/// The files that declare a name, in the order in which they were added.
#[derive(Default)]
pub struct Owners {
    pub files: Vec<usize>,
    /// One of them declares it outside of every `#if`.
    pub is_certain: bool,
    /// A rule asks for one of them.
    pub is_asked: bool,
    /// One of them gives the class a base. Without any it is no attribute.
    pub has_base: bool,
}

impl Owners {
    /// Files come one after the other. `false` if nothing changed.
    pub fn add(&mut self, file: usize, is_asked: bool, is_certain: bool) -> bool {
        let is_new = self.files.last() != Some(&file);
        if is_new {
            self.files.push(file);
            self.is_asked |= is_asked;
        }
        let gains = is_certain && !self.is_certain;
        self.is_certain |= is_certain;
        is_new || gains
    }
}

/// The declarations of all files, whatever assembly they belong to.
pub struct Symbols<'a> {
    /// `namespace A.B` stands under `A` too.
    namespaces: FxHashMap<&'a str, Owners>,
    /// By the name without the numbers of type arguments. Each number has its own type.
    types: FxHashMap<&'a str, Vec<(&'a str, Owners)>>,
    /// By a namespace, what declares types in it and not only further inside.
    members: FxHashMap<&'a str, Owners>,
    /// The last parts of the names of types inside others. A derived class has them without any `using`.
    nested: FxHashSet<&'a str>,
    /// Methods that are declared in the ordinary way or called where no extension of that name is open.
    ordinary: FxHashSet<&'a str>,
    /// By the name of an extension method and the namespace of its class.
    extensions: FxHashMap<&'a str, FxHashMap<&'a str, Owners>>,
    /// Namespaces from outside that the settings name.
    externals: FxHashSet<&'a str>,
    /// Those that rules forbid.
    forbidden: FxHashSet<&'a str>,
    /// The dot-separated parts of the deepest name above. A search through a deeper one starts there.
    max_parts: usize,
    /// The dot-separated parts of the deepest external or forbidden namespace.
    max_external_parts: usize,
    /// Every part of the names above but the first ones.
    inner: FxHashSet<&'a str>,
    /// By short type name (without arity): max part count and every enclosing space that declares it.
    by_short: FxHashMap<&'a str, (usize, FxHashSet<&'a str>)>,
}

/// `name` without its last part, down to the empty name.
pub fn outer(name: &str) -> &str {
    name.rsplit_once('.').map_or("", |(outer, _)| outer)
}

/// Number of dot-separated parts in `name` (0 for empty).
pub fn parts(name: &str) -> usize {
    if name.is_empty() { 0 } else { name.bytes().filter(|&b| b == b'.').count() + 1 }
}

/// Prefix of `name` with at most `max_parts` dot-separated parts.
pub fn prefix_parts(name: &str, max_parts: usize) -> &str {
    if max_parts == 0 {
        return "";
    }
    match name.bytes().enumerate().filter(|&(_, b)| b == b'.').nth(max_parts - 1) {
        Some((dot, _)) => &name[..dot],
        None => name,
    }
}

impl<'a> Symbols<'a> {
    pub fn new(settings: impl Iterator<Item = &'a str>, forbidden: impl Iterator<Item = &'a str>) -> Self {
        let (externals, forbidden): (FxHashSet<_>, FxHashSet<_>) = (settings.collect(), forbidden.collect());
        let max_external_parts = externals.iter().chain(&forbidden).map(|name| parts(name)).max().unwrap_or(0);
        let inner = externals.iter().chain(&forbidden).flat_map(|name| name.split('.').skip(1)).collect();
        let (namespaces, types, members, nested, ordinary, extensions, by_short) = Default::default();
        Self { namespaces, types, members, nested, ordinary, extensions, externals, forbidden, max_parts: max_external_parts, max_external_parts, inner, by_short }
    }

    /// Takes the declarations of one file. No file comes twice. `is_asked` says that a rule names it.
    pub fn add(&mut self, file: usize, is_asked: bool, declarations: &'a [Op]) {
        for op in declarations {
            let is_certain = op.flags & CONDITIONAL == 0;
            let mut name = op.operand.as_str();
            if op.tag == "cs-method" {
                self.ordinary.insert(name);
                continue;
            }
            if op.tag == "cs-extension" {
                let (class, method) = name.rsplit_once('.').unwrap_or_default();
                self.extensions.entry(method).or_default().entry(outer(class)).or_default().add(file, is_asked, is_certain);
                continue;
            }
            let full_name = op.name.as_deref().unwrap_or(name);
            self.max_parts = self.max_parts.max(parts(name));
            self.inner.extend(name.split('.').skip(1));
            if op.tag == "cs-type" {
                let variants = self.types.entry(name).or_default();
                let at = variants.iter().position(|(known, _)| *known == full_name).unwrap_or(variants.len());
                if at == variants.len() {
                    variants.push((full_name, Owners::default()));
                }
                let owners = &mut variants[at].1;
                owners.add(file, is_asked, is_certain);
                owners.has_base |= !op.context.is_empty();
                if self.exact(outer(full_name)).is_some() {
                    self.nested.insert(full_name.rsplit('.').next().unwrap_or_default());
                }
                let (space, short) = name.rsplit_once('.').unwrap_or(("", name));
                let entry = self.by_short.entry(short).or_default();
                entry.0 = entry.0.max(parts(space));
                entry.1.insert(space);
                self.members.entry(outer(full_name)).or_default().add(file, is_asked, is_certain);
                continue;
            }
            // Where nothing changes, the outer names have the file already.
            while !name.is_empty() && self.namespaces.entry(name).or_default().add(file, is_asked, is_certain) {
                name = outer(name);
            }
        }
    }

    /// Whether any namespace can have something that is called `part`.
    pub fn is_inner(&self, part: &str) -> bool {
        self.inner.contains(part)
    }

    pub fn max_short_parts(&self, short: &str) -> Option<usize> {
        self.by_short.get(short).map(|(max_parts, _)| *max_parts)
    }

    pub fn has_short_in(&self, short: &str, space: &str) -> bool {
        self.by_short.get(short).is_some_and(|(_, spaces)| spaces.contains(&*without_arity(space)))
    }

    pub fn is_nested(&self, name: &str) -> bool {
        self.nested.contains(name)
    }

    pub fn max_external_parts(&self) -> usize {
        self.max_external_parts
    }

    /// `name` without the last parts beyond the deepest known name.
    fn cut<'n>(&self, name: &'n str) -> &'n str {
        prefix_parts(name, self.max_parts)
    }

    /// The declarations of `name` or, for [`Form::Prefix`], of the longest part of it with more than `floor` bytes.
    /// With them comes the part that is declared.
    pub fn lookup<'n>(&self, form: Form, name: &'n str, floor: usize) -> Option<(&'n str, Vec<&Owners>)> {
        let mut name = if form == Form::Prefix { self.cut(name) } else { name };
        while name.len() > floor {
            let types = if form == Form::Namespace { vec![] } else { self.variants(name) };
            let namespaces = self.namespaces.get(name).filter(|_| form != Form::Type);
            if !types.is_empty() || namespaces.is_some() {
                return Some((name, types.into_iter().chain(namespaces).collect()));
            }
            if form != Form::Prefix {
                break;
            }
            name = outer(name);
        }
        None
    }

    /// The type that is called exactly `name`.
    pub fn exact(&self, name: &str) -> Option<&Owners> {
        self.types.get(&*without_arity(name))?.iter().find(|(known, _)| *known == name).map(|(_, owners)| owners)
    }

    /// That type, else every type that differs only in the number of its type arguments.
    fn variants(&self, name: &str) -> Vec<&Owners> {
        match self.exact(name) {
            Some(owners) => vec![owners],
            None => self.types.get(&*without_arity(name)).into_iter().flatten().map(|(_, owners)| owners).collect(),
        }
    }

    /// Whether the class `around` can have a type `name` from its base, which nothing here tells.
    pub fn may_inherit(&self, around: &str, name: &str) -> bool {
        self.nested.contains(name) && self.exact(around).is_some_and(|owners| owners.has_base)
    }

    /// Takes the calls of one file, after the declarations of all. `is_open` tells whether it sees a namespace.
    pub fn add_calls(&mut self, requests: &'a [Op], is_open: impl Fn(&Op, &str) -> bool) {
        let is_ordinary = |op: &&Op| !self.extensions.get(&*op.operand).is_some_and(|spaces| spaces.keys().any(|space| is_open(op, space)));
        let calls = requests.iter().filter(|op| op.tag == "cs-call" && self.extensions.contains_key(&*op.operand));
        self.ordinary.extend(calls.filter(is_ordinary).map(|op| op.operand.as_str()));
    }

    /// Whether nothing in the repository tells of another method `name` than extensions.
    pub fn is_only_extension(&self, name: &str) -> bool {
        !self.ordinary.contains(name)
    }

    /// The namespaces with an extension method `name`.
    pub fn extensions(&self, name: &str) -> impl Iterator<Item = (&&'a str, &Owners)> {
        self.extensions.get(name).into_iter().flatten()
    }

    /// The files that declare types in `namespace`.
    pub fn members(&self, namespace: &str) -> Option<&Owners> {
        self.members.get(namespace)
    }

    /// The declarations of the attribute `name` if its type has the longer name. Both, if both can be attributes: the
    /// compiler refuses that, so somebody has to look.
    pub fn attribute<'n>(&self, name: &'n str) -> Option<(&'n str, Vec<&Owners>)> {
        let long = self.exact(&long_name(name))?;
        let short = self.exact(name);
        if short.is_some() && !long.has_base {
            return None;
        }
        Some((name, std::iter::once(long).chain(short.filter(|owners| owners.has_base)).collect()))
    }

    /// The parts of `name` with more than `floor` bytes that come from outside, the longest first: the longest one of
    /// the settings, and what rules forbid down to that. A rule forbids a namespace, which no type has as its name.
    pub fn externals<'n>(&self, form: Form, name: &'n str, floor: usize) -> Vec<&'n str> {
        let whole = name.len();
        let is_type = |part: &str| part.len() == whole && matches!(form, Form::Type | Form::Prefix);
        let (mut name, mut found) = (self.cut(name), Vec::new());
        while name.len() > floor {
            let is_known = self.externals.contains(name);
            if is_known || self.forbidden.contains(name) && !is_type(name) {
                found.push(name);
            }
            if is_known {
                break;
            }
            name = outer(name);
        }
        found
    }
}
