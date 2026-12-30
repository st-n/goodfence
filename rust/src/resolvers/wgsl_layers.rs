//! Imports of WGSL and WESL. The settings are in `wgsl.rs`.
//!
//! WESL names a module by its folders, naga_oil by the path that `#define_import_path` gives it. One file may use both.
//! Files that the policy leaves out are read too, because an import may lead through them.
use super::{
    ctx::{self, Ctx, Language},
    layout::{Resolution, split},
    shader_ctx::{Fault, Tree, Work, asking},
    wgsl::Wgsl,
};
use crate::{
    authority::layers::Layers,
    cfamily::{
        lex::lex_wgsl_shader_tokens,
        tokens::PaddedText,
        wgsl_ops::{self, CONDITIONAL, PUBLIC, WILDCARD},
    },
    facts_types::{LangDialect, Op, Ops},
    graph::Reference,
    python::xid::identifier,
    types::FenceResult,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const LANG: &str = "wgsl";
/// WESL wins where both files are there.
const SUFFIXES: [&str; 2] = ["wesl", "wgsl"];
/// Stands for every item of a module that another file passes on.
const ANY: &str = "*";
const MAX_OWNERS: usize = 256;
/// So many files are in memory at a time.
const BATCH: usize = 256;

pub struct Native;

impl Language for Native {
    fn id(&self) -> &'static str {
        LANG
    }

    fn layers(&self, ctx: &Ctx<'_>, out: &mut Resolution, refs: &mut Vec<Reference>) -> FenceResult<()> {
        let rules = &ctx.cfg.forbid;
        let tree = Tree::new(ctx.listing);
        let mut seeds = BTreeSet::new();
        for file in ctx.files.iter().filter(|f| f.dialect == LangDialect::Wgsl) {
            out.packages.entry(package()).or_default().nodes.insert(file.raw_path.clone());
            seeds.insert(file.raw_path.as_str());
        }
        let has_rule = rules.iter().any(|rule| rule.langs.iter().any(|lang| lang == LANG));
        let mut shaders = Shaders::default();
        shaders.read(ctx, seeds.iter().copied(), true, out)?;
        let settings = &ctx.cfg.wgsl;
        for folder in settings.package.iter().map(|p| &p.root).chain([&settings.package_root]) {
            tree.check_folders(std::iter::once(folder.as_str())).or_else(|fault| fault.report(LANG, rules, out))?;
        }
        let others = ctx.listing.files.keys().map(String::as_str);
        shaders.read(ctx, others.filter(|path| is_module(path) && !is_internal(path) && !seeds.contains(path)), has_rule, out)?;

        seeds.retain(|path| !shaders.undecodable.contains(*path) || shaders.ops.contains_key(*path));
        resolve(&tree, ctx.cfg, &mut shaders, &seeds, out, refs)
    }
}

fn package() -> String {
    format!("{LANG}:workspace")
}

fn is_module(path: &str) -> bool {
    path.rsplit_once('.').is_some_and(|(_, suffix)| SUFFIXES.iter().any(|s| suffix.eq_ignore_ascii_case(s)))
}

/// Folders of Git and of this program hold no sources.
fn is_internal(path: &str) -> bool {
    path.starts_with(".goodfence/") || path.split('/').any(|part| part == ".git")
}

/// What stands in the shaders of one side.
#[derive(Default)]
struct Shaders<'a> {
    ops: BTreeMap<&'a str, Ops>,
    /// Files that are no text. Only a rule asks for their imports, because the fault is told already.
    undecodable: BTreeSet<&'a str>,
    /// Faults of excluded shaders, held until a seed actually imports them when there is no rule.
    deferred: BTreeMap<&'a str, Vec<Fault>>,
}

impl<'a> Shaders<'a> {
    /// A file whose tokens nobody can tell gets no entry. One with a mistake in an import keeps its other imports.
    fn read(&mut self, ctx: &Ctx<'_>, paths: impl Iterator<Item = &'a str>, report_now: bool, out: &mut Resolution) -> FenceResult<()> {
        let asking = asking(LANG, &ctx.cfg.forbid);
        let has_rule = ctx.cfg.forbid.iter().any(|rule| rule.langs.iter().any(|lang| lang == LANG));
        let paths: Vec<_> = paths.collect();
        for batch in paths.chunks(BATCH) {
            for (&path, raw) in batch.iter().zip(ctx.read.read(batch)?) {
                let text = raw.as_deref().ok_or("missing-input").and_then(ctx::text);
                let mut faults = Vec::new();
                match text.map(PaddedText::from_string) {
                    Err(cause) => {
                        self.undecodable.insert(path);
                        faults.push(Fault::new(path, cause));
                        let seen = raw.filter(|_| has_rule).and_then(|raw| partly(&raw));
                        self.ops.extend(seen.map(|ops| (path, ops)));
                    }
                    Ok(text) => match lex_wgsl_shader_tokens(&text) {
                        Err(detail) => faults.push(Fault { detail: detail.into(), ..Fault::new(path, "engine-syntax") }),
                        Ok(tokens) => {
                            let mut ops = wgsl_ops::read(text.as_str(), &tokens);
                            let at = |line: u32| (line > 0).then_some(line);
                            let errors = ops.errors.drain(..);
                            faults.extend(errors.map(|e| Fault {
                                line: at(e.line),
                                detail: e.detail,
                                ..Fault::new(path, &e.cause)
                            }));
                            self.ops.insert(path, ops);
                        }
                    },
                }
                for fault in faults {
                    if report_now {
                        fault.report(LANG, &asking, out)?;
                    } else {
                        self.deferred.entry(path).or_default().push(fault);
                    }
                }
            }
        }
        Ok(())
    }
}

/// What stands in a file that is no clean text. Its fault is told, so its mistakes are not, but an import behind the odd
/// byte can still lead to a file that is new. No shader joins lines, so the first reading is the only one.
fn partly(raw: &[u8]) -> Option<Ops> {
    let text = PaddedText::from_string(ctx::readings(raw).swap_remove(0));
    let tokens = lex_wgsl_shader_tokens(&text).ok()?;
    let mut ops = wgsl_ops::read(text.as_str(), &tokens);
    ops.errors.clear();
    Some(ops)
}

/// `import x;` names no module, so it leads nowhere by itself.
fn is_lone(op: &Op) -> bool {
    op.tag == "wesl-import" && !op.name.as_deref().is_some_and(|name| name.contains("::"))
}

/// The name that an import brings into its file.
fn binding(op: &Op) -> Option<&str> {
    let name = op.name.as_deref()?;
    // `import x as y;` still gives the package `x` another name.
    if op.tag == "wesl-use" || op.flags & WILDCARD != 0 || is_lone(op) && op.alias.is_none() {
        return None;
    }
    Some(op.alias.as_deref().unwrap_or_else(|| name.rsplit_once("::").map_or(name, |(_, last)| last)))
}

/// A package root and the parts of a module path in it.
type Origin<'a> = (&'a str, Vec<&'a str>);
/// A file and the name of something in it.
type Item<'a> = (&'a str, &'a str);

/// The import paths that files give themselves, as a tree of their parts. Node 0 is the root.
struct Providers<'a> {
    children: FxHashMap<(usize, &'a str), usize>,
    /// The files, and whether each has this path in every build. More than one is a fault.
    owners: Vec<Vec<(&'a str, bool)>>,
}

impl<'a> Providers<'a> {
    fn define(&mut self, name: &'a str, path: &'a str, certain: bool) -> Result<(), Fault> {
        let mut node = 0;
        for part in name.split("::") {
            node = *self.children.entry((node, part)).or_insert(self.owners.len());
            if node == self.owners.len() {
                self.owners.push(vec![]);
            }
        }
        let owners = &mut self.owners[node];
        // The files come in order, so an earlier line of this one is the last entry.
        if let Some((_, before)) = owners.last_mut().filter(|(owner, _)| *owner == path) {
            *before |= certain;
            return Ok(());
        }
        let first = owners.first().map(|(owner, _)| *owner);
        owners.push((path, certain));
        let Some(first) = first else { return Ok(()) };
        let detail = format!("'{name}' also defined by '{first}'");
        Err(Fault { detail, ..Fault::new(path, "conflicting-oil-provider") })
    }

    /// The owners of the longest beginning of a path.
    fn longest(&self, parts: &[&str]) -> &[(&'a str, bool)] {
        let mut node = 0;
        let mut found: &[_] = &[];
        for part in parts {
            let Some(&next) = self.children.get(&(node, *part)) else { break };
            node = next;
            if !self.owners[node].is_empty() {
                found = &self.owners[node];
            }
        }
        found
    }
}

/// The modules and items of all shaders.
struct Index<'a> {
    tree: &'a Tree<'a>,
    settings: &'a Wgsl,
    /// All package roots, the longest first.
    roots: Vec<&'a str>,
    providers: Providers<'a>,
    /// What a module declares or passes on, and whether it does so in every build.
    items: FxHashMap<Item<'a>, bool>,
    /// The names behind an item that a module passes on.
    reexports: FxHashMap<Item<'a>, Vec<&'a str>>,
    /// Files such as `a.WESL`, by the path with a lower suffix.
    capitals: FxHashMap<String, Vec<&'a str>>,
}

impl<'a> Index<'a> {
    /// Adds to `faults` each file that takes the import path of another one.
    fn new(
        tree: &'a Tree<'a>,
        settings: &'a Wgsl,
        shaders: &'a BTreeMap<&'a str, Ops>,
        faults: &mut Vec<Fault>,
    ) -> Result<Self, Fault> {
        let mut roots: Vec<_> = settings.package.iter().map(|p| p.root.as_str()).collect();
        roots.push(&settings.package_root);
        roots.sort_by_key(|root| std::cmp::Reverse(if *root == "." { 0 } else { root.len() }));
        let mut index = Self {
            tree,
            settings,
            roots,
            providers: Providers { children: FxHashMap::default(), owners: vec![vec![]] },
            items: FxHashMap::default(),
            reexports: FxHashMap::default(),
            capitals: FxHashMap::default(),
        };
        let paths = tree.listing.files.keys().chain(tree.listing.blocked.keys());
        for path in paths.filter(|path| is_module(path) && !is_internal(path)) {
            let (stem, suffix) = path.rsplit_once('.').unwrap_or((path, ""));
            let lower = suffix.to_ascii_lowercase();
            if suffix != lower {
                index.capitals.entry(format!("{stem}.{lower}")).or_default().push(path);
            }
        }
        for (&path, ops) in shaders {
            tree.charge(Work::Probe, ops.declarations.len() + ops.requests.len())?;
            for op in &ops.declarations {
                let name = op.name.as_deref().unwrap_or_default();
                let certain = op.flags & CONDITIONAL == 0;
                if op.tag == "wg-provider" {
                    faults.extend(index.providers.define(name, path, certain).err());
                } else {
                    index.export((path, name), certain);
                }
            }
            for op in ops.requests.iter().filter(|op| op.tag == "wesl-import" && op.flags & PUBLIC != 0 && !is_lone(op)) {
                let name = if op.flags & WILDCARD != 0 { Some(ANY) } else { binding(op) };
                let Some(name) = name else { continue };
                index.export((path, name), op.flags & CONDITIONAL == 0);
                if name != ANY {
                    index.reexports.entry((path, name)).or_default().extend(op.name.as_deref());
                }
            }
        }
        Ok(index)
    }

    fn export(&mut self, item: Item<'a>, certain: bool) {
        *self.items.entry(item).or_default() |= certain;
    }

    /// The package root of a file, and the parts of its module path in it.
    fn origin(&self, path: &'a str) -> Option<Origin<'a>> {
        let below = |root: &str| if root == "." { Some(path) } else { path.strip_prefix(root)?.strip_prefix('/') };
        let (root, rest) = self.roots.iter().find_map(|&root| Some((root, below(root)?)))?;
        let stem = rest.rsplit_once('.').map_or(rest, |(stem, _)| stem);
        Some((root, if stem == "package" { vec![] } else { stem.split('/').collect() }))
    }

    /// The package root that a path begins at, and the parts of the module path in it.
    fn local(&self, origin: Option<&Origin<'a>>, parts: &[&'a str]) -> Option<Origin<'a>> {
        let (&head, tail) = parts.split_first()?;
        match head {
            "package" => Some((origin?.0, tail.to_vec())),
            "self" => origin.map(|(root, module)| (*root, [module, tail].concat())),
            "super" => {
                let (root, module) = origin?;
                let count = parts.iter().take_while(|part| **part == "super").count();
                let above = &module[..module.len().checked_sub(count)?];
                Some((root, [above, &parts[count..]].concat()))
            }
            name => {
                let package = self.settings.package.iter().find(|p| p.name == name)?;
                Some((&package.root, tail.to_vec()))
            }
        }
    }

    /// The files of one module. Only some systems find a suffix in capitals, so the others take the next file.
    fn modules(&self, root: &str, parts: &[&str]) -> Result<Vec<&'a str>, Fault> {
        let stem = if parts.is_empty() { "package".into() } else { parts.join("/") };
        let mut found = Vec::new();
        for suffix in SUFFIXES {
            let file = format!("{stem}.{suffix}");
            if let Some(path) = self.tree.lookup(root, &file, false)? {
                found.push(path);
                break;
            }
            let whole = if root == "." { file } else { format!("{root}/{file}") };
            for path in self.capitals.get(&whole).into_iter().flatten() {
                found.extend(self.tree.lookup(".", path, false)?);
            }
        }
        Ok(found)
    }

    /// The items behind an item that a module passes on, as far as they are passed on themselves.
    fn behind(&self, item: Item<'a>) -> Result<Vec<Item<'a>>, Fault> {
        let origin = self.origin(item.0);
        let mut found = Vec::new();
        for name in self.reexports.get(&item).into_iter().flatten() {
            self.tree.charge(Work::Probe, 1)?;
            let parts: Vec<_> = name.split("::").collect();
            let Some((root, module)) = self.local(origin.as_ref(), &parts) else { continue };
            let Some((&last, parent)) = module.split_last() else { continue };
            for file in self.modules(root, parent)? {
                if self.reexports.contains_key(&(file, last)) {
                    found.push((file, last));
                } else if !self.items.contains_key(&(file, last)) && self.items.contains_key(&(file, ANY)) {
                    found.push((file, ANY));
                }
            }
        }
        Ok(found)
    }
}

/// Everything that one import may lead to.
#[derive(Default)]
struct Owners<'a> {
    paths: BTreeSet<&'a str>,
    externals: BTreeSet<String>,
    unknown: bool,
}

/// One file while its imports are resolved.
struct Source<'a> {
    path: &'a str,
    origin: Option<Origin<'a>>,
    /// The imports behind each name that they bring into the file, with their flags.
    aliases: FxHashMap<&'a str, BTreeSet<(&'a str, u32)>>,
}

struct Resolver<'a> {
    index: Index<'a>,
    /// Whether an item is passed on in a circle or through a `*`, so that nobody can tell where it ends.
    endless: FxHashMap<Item<'a>, bool>,
}

impl<'a> Resolver<'a> {
    fn is_endless(&mut self, start: Item<'a>) -> Result<bool, Fault> {
        if !self.index.reexports.contains_key(&start) {
            return Ok(false);
        }
        if let Some(&known) = self.endless.get(&start) {
            return Ok(known);
        }
        let mut active = FxHashSet::from_iter([start]);
        let found = self.reaches_no_end(start, &mut active);
        // Also after a fault, so that the next import does not walk all the way to it again.
        self.endless.extend(active.into_iter().map(|item| (item, true)));
        found
    }

    /// Leaves in `active` the items on the way to a circle, a `*` or a fault.
    fn reaches_no_end(&mut self, start: Item<'a>, active: &mut FxHashSet<Item<'a>>) -> Result<bool, Fault> {
        self.index.tree.charge(Work::State, 1)?;
        let mut stack = vec![(start, self.index.behind(start)?)];
        while let Some((item, behind)) = stack.last_mut() {
            let Some(next) = behind.pop() else {
                self.endless.insert(*item, false);
                active.remove(item);
                stack.pop();
                continue;
            };
            let known = self.endless.get(&next).copied();
            if next.1 == ANY || active.contains(&next) || known == Some(true) {
                return Ok(true);
            }
            if known.is_none() {
                self.index.tree.charge(Work::State, 1)?;
                active.insert(next);
                stack.push((next, self.index.behind(next)?));
            }
        }
        Ok(false)
    }

    /// Adds the owners of a WESL path. It may name a module or an item in the module above.
    fn wesl(&mut self, root: &str, parts: &[&'a str], wildcard: bool, owners: &mut Owners<'a>) -> Result<bool, Fault> {
        let modules = self.index.modules(root, parts)?;
        let mut found = !modules.is_empty();
        owners.paths.extend(modules);
        if wildcard {
            return Ok(found);
        }
        let Some((&last, parent)) = parts.split_last() else { return Ok(found) };
        for file in self.index.modules(root, parent)? {
            self.index.tree.charge(Work::Probe, 1)?;
            let certain = self.index.items.get(&(file, last)).copied();
            if certain.is_none() && !self.index.items.contains_key(&(file, ANY)) {
                continue;
            }
            // The rules judge the file that passes the item on, because that is the one the import names.
            owners.paths.insert(file);
            owners.unknown |= certain != Some(true) || self.is_endless((file, last))?;
            found = true;
        }
        Ok(found)
    }

    /// Adds the owners of the path `name`, or of `rest` below it. `oil` says whether it may be a path of naga_oil.
    fn interpret(
        &mut self,
        source: &Source<'a>,
        name: &'a str,
        rest: Option<&'a str>,
        wildcard: bool,
        oil: bool,
        owners: &mut Owners<'a>,
    ) -> Result<(), Fault> {
        if let Some(quoted) = name.strip_prefix('"') {
            let operand = quoted.split('"').next().unwrap_or(quoted);
            let found = self.index.tree.lookup(split(source.path).0, operand, true)?;
            owners.unknown |= found.is_none();
            owners.paths.extend(found);
            return Ok(());
        }
        let mut parts: Vec<_> = [Some(name), rest].into_iter().flatten().flat_map(|path| path.split("::")).collect();
        if wildcard {
            parts.pop();
        }
        self.index.tree.charge(Work::Probe, parts.len())?;
        let providers = if oil { self.index.providers.longest(&parts) } else { &[] };
        let has_provider = !providers.is_empty();
        for &(path, certain) in providers {
            owners.paths.insert(path);
            owners.unknown |= !certain;
        }
        let place = self.index.local(source.origin.as_ref(), &parts);
        let found = place.map(|(root, module)| self.wesl(root, &module, wildcard, owners)).transpose()?;
        if found == Some(true) || has_provider {
            return Ok(());
        }
        let head = parts[0];
        let settings = self.index.settings;
        let anchor = matches!(head, "package" | "self" | "super");
        if !anchor && identifier(head) && !settings.package.iter().any(|p| p.name == head) {
            owners.externals.insert(head.into());
            if settings.external_packages.iter().any(|name| name == head) {
                return Ok(());
            }
        }
        owners.unknown = true;
        Ok(())
    }

    /// Adds the owners of one import. Those that were found before a fault stay.
    fn owners(&mut self, source: &Source<'a>, op: &'a Op, owners: &mut Owners<'a>) -> Result<(), Fault> {
        let name = op.name.as_deref().unwrap_or_default();
        let mut hidden = false;
        if op.tag == "wesl-use"
            && let Some((head, rest)) = name.split_once("::")
        {
            for &(import, flags) in source.aliases.get(head).into_iter().flatten() {
                self.index.tree.charge(Work::Probe, 1)?;
                self.interpret(source, import, Some(rest), false, true, owners)?;
                // An import that only some builds have leaves the plain name to the others.
                hidden |= flags & CONDITIONAL == 0;
            }
        }
        if !hidden {
            self.interpret(source, name, None, op.flags & WILDCARD != 0, op.tag != "wesl-import", owners)?;
        }
        let count = owners.paths.len() + owners.externals.len() + usize::from(owners.unknown);
        if count > MAX_OWNERS {
            return Err(Fault::new(source.path, "layer-candidate-cap"));
        }
        self.index.tree.charge(Work::Owner, count)
    }
}

/// Follows the imports from the files of the policy. A fault leaves the owner of its import open and hides no other
/// import: an old fault may be only a warning. At a limit the run ends.
fn resolve<'a>(
    tree: &'a Tree<'a>,
    cfg: &'a Layers,
    Shaders { ops: shaders, deferred, undecodable }: &'a mut Shaders<'a>,
    seeds: &BTreeSet<&'a str>,
    out: &mut Resolution,
    refs: &mut Vec<Reference>,
) -> FenceResult<()> {
    let mut graph = out.packages.remove(&package()).unwrap_or_default();
    let mut told = FxHashSet::default();
    let has_rule = cfg.forbid.iter().any(|rule| rule.langs.iter().any(|lang| lang == LANG));
    let asking = asking(LANG, &cfg.forbid);
    let mut tell = |fault: Fault| match told.insert((fault.path.clone(), fault.cause.clone())) {
        // That it cannot be read is told already. What it imports is an open question only for a rule.
        true if !has_rule && fault.cause == "missing-wgsl-facts" => Ok(()),
        true => fault.report(LANG, &asking, out),
        false => Ok(()),
    };
    let mut conflicts = Vec::new();
    let index = match Index::new(tree, &cfg.wgsl, shaders, &mut conflicts) {
        Ok(index) => index,
        Err(limit) => return tell(limit),
    };
    conflicts.into_iter().try_for_each(&mut tell)?;
    let mut resolver = Resolver { index, endless: FxHashMap::default() };
    let mut visited: FxHashSet<&str> = seeds.iter().copied().collect();
    let mut queue: VecDeque<&str> = seeds.iter().copied().collect();
    while let Some(path) = queue.pop_front() {
        tree.charge(Work::State, 1).or_else(&mut tell)?;
        for fault in deferred.remove(path).into_iter().flatten() {
            tell(fault)?;
        }
        let Some(ops) = shaders.get(path) else {
            tell(Fault::new(path, "missing-wgsl-facts"))?;
            continue;
        };
        let mut source = Source { path, origin: resolver.index.origin(path), aliases: FxHashMap::default() };
        for op in &ops.requests {
            if let (Some(name), Some(import)) = (binding(op), op.name.as_deref()) {
                source.aliases.entry(name).or_default().insert((import, op.flags));
            }
        }
        for op in &ops.requests {
            if is_lone(op) {
                continue;
            }
            let mut owners = Owners::default();
            if let Err(fault) = resolver.owners(&source, op, &mut owners) {
                tell(Fault { detail: format!("import in {path}, line {}", op.line), ..fault })?;
                owners.unknown = true;
            }
            for &target in &owners.paths {
                graph.link(path, target, (path.into(), op.line));
                if undecodable.contains(target) {
                    tell(Fault::new(target, "missing-wgsl-facts"))?;
                }
                if is_module(target) && visited.insert(target) {
                    queue.push_back(target);
                }
            }
            graph.unresolved += usize::from(owners.unknown);
            let condition = if op.flags & CONDITIONAL != 0 { "conditional" } else { "" };
            refs.push(Reference {
                source: path.into(),
                lang: LANG.into(),
                operand: op.operand.clone(),
                site: (op.line, op.offset as usize, op.tag.into(), condition.into()),
                paths: owners.paths.into_iter().map(str::to_owned).collect(),
                externals: owners.externals.into_iter().collect(),
                unknown: owners.unknown,
                local_only: false,
                editor_guard: false,
                dev: false,
            });
        }
    }
    out.packages.insert(package(), graph);
    Ok(())
}

#[cfg(test)]
mod tests;
