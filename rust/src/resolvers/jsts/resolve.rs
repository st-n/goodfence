//! The files and packages that an import of a script can mean. Node, the compiler and the bundlers do not agree on one
//! order, so everything that one of them finds is an owner. A further owner can block an import and never frees it.
use super::{
    configs::{Config, Spot, TOOLS, Tool, names_bundler},
    json::{self, Object, Value},
    manifests::{MAX_CANDIDATES, Manifests, Package, Project, Scripts, Settings, ancestors, below, split_package},
    reach::{Endings, has_scheme, last},
    versions::{Fit, Versions},
};
use crate::{
    policy_values::is_js_package,
    resolvers::{layout::join, links::{End, Links}},
    types::FenceError,
};
use rustc_hash::FxHashMap;
use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

const SUFFIXES: [&str; 8] = [".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"];
const DECLARATIONS: [&str; 3] = [".d.cts", ".d.mts", ".d.ts"];
const PLATFORMS: [&str; 15] = [
    "android", "browser", "darwin", "desktop", "electron", "ios", "linux", "macos", "mobile", "native", "tvos", "visionos", "web", "win32", "windows",
];
const DEPENDENCIES: [&str; 4] = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
/// What Node brings along.
const BUILT_IN: &str = " assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel \
    dns domain events fs http http2 https inspector module net os path perf_hooks process punycode querystring readline \
    repl stream string_decoder sys timers tls trace_events tty url util v8 vm wasi worker_threads zlib ";
const MAX_REDIRECTS: usize = 16;
/// Files that the configurations of one tool load.
const MAX_CONFIGS: usize = 64;
/// Names looked up for one import. Lists that multiply each other end here.
const MAX_LOOKUPS: u64 = 1 << 16;
/// More names or owners than anybody follows for one import, or for the configurations of one tool.
const TOO_MANY: &str = "layer-candidate-cap";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Candidate {
    Path(String),
    External(String),
    /// A file with this name, if a build or an installation makes it. An ending may follow.
    Absent(String),
    /// Some file below this folder of a package, which a build or an installation makes.
    Within(String),
    /// Another name for what the import finds, that only a rule for this very package asks about.
    Possible(String),
    /// No file of the repository. Only a rule for a package that this text names asks about it.
    Spelled(String),
    Unknown,
}
use Candidate::{Absent, External, Path, Possible, Spelled, Unknown, Within};

/// Why there is no answer.
#[derive(Clone, Debug)]
pub(super) enum Halt {
    /// The import needs more than the program is willing to do.
    Cap(&'static str),
    Read(FenceError),
}

impl From<FenceError> for Halt {
    fn from(error: FenceError) -> Self {
        Self::Read(error)
    }
}

type Found = Result<Vec<Candidate>, Halt>;
/// The answer for one import, which others share.
pub(super) type Owners = Rc<Vec<Candidate>>;

pub(super) struct Resolver<'a> {
    files: &'a BTreeMap<String, u32>,
    pub manifests: Manifests<'a>,
    /// By their spelling in small letters. Few projects ask for them.
    folded: OnceCell<FxHashMap<String, &'a str>>,
    /// Links that an import goes through and that lead out of the repository.
    pub outside: RefCell<BTreeSet<String>>,
    /// By configurations, folder, operand and whether only types are wanted.
    known: RefCell<FxHashMap<(String, String, String, bool), Owners>>,
    endings: OnceCell<Endings<'a>>,
    /// By the folder of an import.
    setups: RefCell<FxHashMap<String, Rc<Setup>>>,
    /// The configurations of tools, by the folder that they count for.
    scripts: OnceCell<Scripts<'a>>,
    /// Names looked up so far.
    pub lookups: Cell<u64>,
}

/// What the tools of a project say about its aliases.
#[derive(Default)]
struct Setup {
    /// Where the configurations are.
    root: String,
    tools: Vec<&'static Tool>,
    config: Config,
}

/// One import on its way.
struct Request<'r, 'a> {
    from: &'r Resolver<'a>,
    settings: Rc<Settings>,
    type_only: bool,
    last_lookup: u64,
}

/// The sources that a compiler turns into a file with this ending, then its declarations.
fn sources_of(suffix: &str) -> (&'static [&'static str], &'static str) {
    match suffix {
        ".js" => (&[".ts", ".tsx"], ".d.ts"),
        ".jsx" => (&[".tsx", ".ts"], ".d.ts"),
        ".mjs" => (&[".mts"], ".d.mts"),
        ".cjs" => (&[".cts"], ".d.cts"),
        _ => (&[], ""),
    }
}

/// The name of a source without `.ts` or `.d.ts`. Any other ending belongs to the name.
fn without_ending(path: &str) -> &str {
    DECLARATIONS.iter().chain(&SUFFIXES).find_map(|ending| path.strip_suffix(ending)).unwrap_or(path)
}

fn split_suffix(path: &str) -> (&str, &str) {
    let name = path.rfind('/').map_or(0, |i| i + 1);
    match path[name..].rfind('.') {
        Some(dot) if path[name..name + dot].contains(|c| c != '.') => path.split_at(name + dot),
        _ => (path, ""),
    }
}

/// What the patterns of a map give for `operand`, each with the text for its `*`. The flag says that a pattern with a
/// second `*` fits, which every program reads in its own way.
struct Mapped<'m, V> {
    hits: Vec<(&'m str, &'m V, String)>,
    unknown: bool,
}

impl Candidate {
    /// The same owner for a rule that asks, but not as a proof.
    pub fn doubted(self) -> Self {
        match self {
            Path(path) => Absent(path),
            External(name) => Possible(name),
            other => other,
        }
    }

    /// The names that an absent file can have in the end.
    pub fn possible_names(path: &str) -> impl Iterator<Item = String> {
        let (stem, suffix) = split_suffix(path);
        let endings = std::iter::once("").chain(SUFFIXES).chain(DECLARATIONS);
        let changed = sources_of(suffix).0.iter().map(move |ending| format!("{stem}{ending}"));
        endings.flat_map(move |ending| [format!("{path}{ending}"), format!("{path}/index{ending}")]).chain(changed)
    }
}

/// An exact key counts alone, else the patterns with the longest text before the `*`.
fn mapped<'m, V>(entries: impl IntoIterator<Item = (&'m String, &'m V)>, operand: &str) -> Mapped<'m, V> {
    let mut out = Mapped { hits: Vec::new(), unknown: false };
    let mut longest = 0;
    for (pattern, value) in entries {
        let Some((head, tail)) = pattern.split_once('*') else {
            if pattern == operand {
                return Mapped { hits: vec![(pattern, value, String::new())], unknown: false };
            }
            continue;
        };
        let end = tail.rsplit('*').next().unwrap_or(tail);
        let Some(middle) = operand.strip_prefix(head).and_then(|rest| rest.strip_suffix(end)) else { continue };
        if tail.contains('*') {
            out.unknown = true;
        } else if out.hits.is_empty() || head.len() >= longest {
            if head.len() > longest {
                out.hits.clear();
            }
            longest = head.len();
            out.hits.push((pattern, value, middle.into()));
        }
    }
    out
}

impl<'a> Resolver<'a> {
    pub fn new(files: &'a BTreeMap<String, u32>, manifests: Manifests<'a>) -> Self {
        Self { files, manifests, folded: OnceCell::new(), outside: RefCell::default(), known: RefCell::default(), endings: OnceCell::new(), setups: RefCell::default(), scripts: OnceCell::new(), lookups: Cell::new(0) }
    }

    fn endings(&self) -> &Endings<'a> {
        self.endings.get_or_init(|| Endings::new(self.files))
    }

    pub fn links(&self) -> &Links<'a> {
        &self.manifests.links
    }

    /// The file that a computer which ignores case takes for this missing one. None if a file has the very name, as a
    /// path that is only doubted can.
    pub fn in_other_case(&self, missing: &str) -> Option<&'a str> {
        let folded = self.folded.get_or_init(|| self.files.keys().map(|path| (path.to_lowercase(), path.as_str())).collect());
        let real = self.links().real(missing);
        let names: Vec<String> = Candidate::possible_names(&real).collect();
        if names.iter().any(|name| self.files.contains_key(name)) {
            return None;
        }
        names.iter().find_map(|name| folded.get(&name.to_lowercase()).copied())
    }

    /// The owners of `operand` in a file of `folder` that belongs to `project`. There is always at least one.
    pub fn resolve(&self, project: &Project, folder: &str, operand: &str, type_only: bool) -> Result<Owners, Halt> {
        let key = (project.key.clone(), folder.to_owned(), operand.to_owned(), type_only);
        if let Some(known) = self.known.borrow().get(&key) {
            return Ok(known.clone());
        }
        let found = match self.owners(project, folder, operand, type_only) {
            // This import stays without an answer, and the others get theirs.
            Err(Halt::Cap(TOO_MANY)) => vec![Unknown],
            found => found?,
        };
        let found = Rc::new(found);
        self.known.borrow_mut().insert(key, found.clone());
        Ok(found)
    }

    /// The owners under any configuration of the project, each of them once.
    fn owners(&self, project: &Project, folder: &str, operand: &str, type_only: bool) -> Found {
        let mut found = Vec::new();
        for settings in &project.settings {
            let last_lookup = self.lookups.get() + MAX_LOOKUPS;
            let request = Request { from: self, settings: settings.clone(), type_only, last_lookup };
            found.extend(request.import(folder, operand)?);
            // The configurations of one build mostly agree, so the limit counts what is left.
            found.sort();
            found.dedup();
            if found.len() > MAX_CANDIDATES {
                return Err(Halt::Cap(TOO_MANY));
            }
        }
        Ok(found)
    }

    /// Whether the repository says that this name is a package, so that no alias has to explain it.
    pub fn is_known_package(&self, folder: &str, operand: &str) -> Result<bool, Halt> {
        let manifests = &self.manifests;
        let name = split_package(operand).0;
        if operand.starts_with("node:") || BUILT_IN.split_ascii_whitespace().any(|module| module == name) {
            return Ok(true);
        }
        let types = format!("@types/{}", name.trim_start_matches('@').replace('/', "__"));
        for above in ancestors(folder) {
            if manifests.workspaces.get(above).is_some_and(|workspace| workspace.members.contains_key(name)) {
                return Ok(true);
            }
            if let Some(Package::Read(package)) = manifests.package(above)? {
                let has = |table: &&str| package.get(table).and_then(Value::as_object).is_some_and(|table| table.contains_key(name) || table.contains_key(&types));
                if DEPENDENCIES.iter().any(has) || package.get("name").and_then(Value::as_str) == Some(name) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn setup(&self, folder: &str) -> Result<Rc<Setup>, Halt> {
        if let Some(known) = self.setups.borrow().get(folder) {
            return Ok(known.clone());
        }
        let mut setup = Setup::default();
        for tool in &TOOLS {
            if self.is_known_package(folder, tool.package)? {
                setup.tools.push(tool);
            }
        }
        let scripts = self.scripts.get_or_init(|| self.manifests.scripts());
        // Of the configurations of one tool the nearest counts.
        let mut nearest = BTreeMap::<&str, (&str, Vec<&str>)>::new();
        for above in ancestors(folder) {
            for &(tool, path) in scripts.get(above).into_iter().flatten() {
                let (at, paths) = nearest.entry(tool).or_insert((above, vec![]));
                if *at == above {
                    paths.push(path);
                }
            }
        }
        let own = self.manifests.nearest_package(folder).unwrap_or("");
        let has_defaults = |tool: &&str| *tool == "vite" || setup.tools.iter().any(|known| known.config == *tool);
        let root = nearest.iter().filter(|(tool, _)| has_defaults(tool)).map(|(_, (at, _))| *at).max_by_key(|at| at.len()).unwrap_or(own);
        for (tool, (at, paths)) in nearest {
            let moved = TOOLS.iter().find(|known| known.config == tool).map_or("", |known| known.moved);
            let before = (tool == "build").then(|| setup.config.clone());
            let bundles = match self.read_configs(&mut setup.config, at, paths, moved) {
                Err(Halt::Cap(TOO_MANY)) => {
                    setup.config.unknown = true;
                    true
                }
                bundles => bundles?,
            };
            if let Some(before) = before.filter(|_| !bundles) {
                setup.config = before;
            }
        }
        for above in ancestors(folder) {
            if let Some(Package::Read(package)) = self.manifests.package(above)? {
                setup.config.read_manifest(&package, Spot { folder: above, root: above });
            }
        }
        setup.config.close();
        setup.root = root.into();
        let setup = Rc::new(setup);
        self.setups.borrow_mut().insert(folder.into(), setup.clone());
        Ok(setup)
    }

    /// Reads the configurations of one tool in the project at `root`, and the files of the repository that they load. Says
    /// whether one of them may bundle.
    fn read_configs(&self, config: &mut Config, root: &str, paths: Vec<&str>, moved: &str) -> Result<bool, Halt> {
        let plain = Request { from: self, settings: Rc::default(), type_only: false, last_lookup: self.lookups.get() + MAX_LOOKUPS };
        let mut next: Vec<String> = paths.into_iter().map(str::to_owned).collect();
        let mut known = BTreeSet::new();
        let mut bundles = false;
        while let Some(path) = next.pop() {
            if !known.insert(path.clone()) {
                continue;
            }
            // A link leads to a file that nobody reads here.
            let script = if self.files.contains_key(&path) { self.manifests.quietly(&[&path])?.pop().flatten() } else { None };
            let Some(script) = script.filter(|_| known.len() <= MAX_CONFIGS) else {
                (config.unknown, bundles) = (true, true);
                continue;
            };
            bundles |= names_bundler(&script);
            let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
            let spot = Spot { folder, root };
            let is_map = path.ends_with(".json") || path.ends_with(".jsonc");
            let loads = match json::object(&script, true) {
                Ok(map) if is_map && ["imports", "scopes", "importMap"].iter().any(|key| map.contains_key(key)) => config.read_map(&map, spot).into_iter().collect(),
                _ => config.read(&script, moved, spot),
            };
            for load in loads {
                let is_relative = load.starts_with('.');
                let found = match join(folder, &load).filter(|_| is_relative) {
                    Some(path) => plain.files(&path)?,
                    None if is_js_package(split_package(&load).0) => plain.package(folder, &load, 0)?,
                    None => vec![],
                };
                let scripts = found.into_iter().filter_map(|found| if let Path(path) = found { Some(self.links().real(&path).into_owned()) } else { None });
                let known = next.len();
                next.extend(scripts.filter(|path| SUFFIXES.iter().chain(&[".json", ".jsonc"]).any(|ending| path.ends_with(ending))));
                config.unknown |= is_relative && next.len() == known && !split_suffix(&load).1.is_empty() && is_map;
            }
        }
        Ok(bundles)
    }
}

fn extend(found: &mut Vec<Candidate>, more: Vec<Candidate>) -> Result<(), Halt> {
    found.extend(more);
    if found.len() > MAX_CANDIDATES { Err(Halt::Cap(TOO_MANY)) } else { Ok(()) }
}

fn or(found: Vec<Candidate>, other: Candidate) -> Vec<Candidate> {
    if found.is_empty() { vec![other] } else { found }
}

fn is_declaration(owner: &Candidate) -> bool {
    matches!(owner, Path(path) if DECLARATIONS.iter().any(|ending| path.ends_with(ending))) || matches!(owner, Absent(_))
}

fn names_package(operand: &str) -> bool {
    operand.starts_with('#') || operand.starts_with("node:") || is_js_package(split_package(operand).0)
}

impl Request<'_, '_> {
    fn import(&self, folder: &str, operand: &str) -> Found {
        if let Some((file, _)) = operand.split_once('?').filter(|(file, _)| !file.is_empty()) {
            // What follows is for a bundler, unless a file has it in its name.
            let mut found = self.import(folder, file)?;
            if let Some(path) = join(folder, operand) {
                extend(&mut found, self.files(&path)?)?;
            }
            return Ok(found);
        }
        if operand.starts_with("./") || operand.starts_with("../") || matches!(operand, "." | "..") {
            return self.relative(folder, operand);
        }
        if operand.starts_with('/') {
            // It begins at a server, below some folder of the repository, or at a disk, above all of it.
            let path = operand.trim_start_matches('/');
            let mut same = join("", path).filter(|path| !path.is_empty()).map_or_else(Vec::new, |path| self.from.endings().with(&path).into_iter().collect());
            same.extend(path.match_indices('/').map(|(end, _)| &path[end + 1..]).filter(|path| !self.files(path).is_ok_and(|found| found.is_empty())));
            let same = same.into_iter().collect();
            let mut found = self.doubted(same)?;
            extend(&mut found, self.aliases(&*self.from.setup(folder)?, operand)?)?;
            return Ok(or(found, Spelled(operand.into())));
        }
        let setup = self.from.setup(folder)?;
        let mut found = Vec::new();
        let mut absent = Vec::new();
        let mut unknown = false;
        let mut is_alias = false;
        if let Some(paths) = &self.settings.paths {
            let base_url = self.settings.base_url.as_ref().filter(|base| **base != paths.base);
            let hits = mapped(paths.near(operand), operand);
            unknown |= hits.unknown;
            // Of two patterns that fit alike the compiler takes the first, and other programs the one with the longer ending.
            let hits = hits.hits.into_iter().take(if self.type_only { 1 } else { usize::MAX });
            for (pattern, targets, middle) in hits {
                // Behind the pattern for everything the compiler still looks for a package.
                is_alias |= pattern != "*";
                for target in targets {
                    if target.matches('*').count() > 1 {
                        unknown = true;
                        continue;
                    }
                    let target = target.replace('*', &middle);
                    for base in [Some(&paths.base), base_url].into_iter().flatten() {
                        if let Some(path) = self.settings.place(base, &target) {
                            extend(&mut found, self.files(&path)?)?;
                            absent.push(Absent(path));
                        }
                    }
                }
            }
        }
        let is_package = if !found.is_empty() {
            // Types can come from a declaration while the program loads the package.
            !self.type_only && found.iter().all(is_declaration) && names_package(operand)
        } else if let Some(path) = self.settings.base_url.as_ref().and_then(|base| join(base, operand)) {
            found = self.files(&path)?;
            // Without a file of this very name, a bundler may take the package.
            if found.is_empty() { !is_alias } else { self.by_name(&path)?.is_empty() }
        } else {
            !is_alias
        };
        // Broken options cannot turn a module of Node into something else without a pattern for it.
        let is_special = operand.starts_with('#') || operand.starts_with("node:");
        if unknown || self.settings.unknown && !is_special {
            found.push(Unknown);
        } else if found.is_empty() && is_alias {
            // The compiler goes on to the packages. The file may still be made by a build.
            found = if names_package(operand) { self.outside(folder, operand)? } else { self.aliases(&setup, operand)? };
            extend(&mut found, absent)?;
        } else {
            // A bundler asks its own aliases first. One that nobody can read is most often the same as in these settings.
            if !found.is_empty() {
                extend(&mut found, self.aliases(&setup, operand)?.into_iter().filter(|owner| *owner != Unknown).collect())?;
            }
            if is_package && !found.is_empty() && !is_special && !self.from.is_known_package(folder, operand)? {
                found.push(Possible(split_package(operand).0.into()));
            } else if is_package {
                extend(&mut found, self.outside(folder, operand)?)?;
            } else if let Some(module) = operand.strip_prefix("node:") {
                // Whatever the options say, Node loads its own module.
                found.push(Possible(split_package(module).0.into()));
            }
        }
        Ok(or(found, Unknown))
    }

    /// What a name means that no file explains. If no manifest lists it, it may be an alias.
    fn outside(&self, folder: &str, operand: &str) -> Found {
        let mut found = self.package(folder, operand, 0)?;
        let manifests = &self.from.manifests;
        let own = manifests.nearest_package(folder);
        let own = own.map(|own| manifests.package(own)).transpose()?.flatten();
        let unread = self.settings.unread;
        let is_entry = operand.starts_with('#');
        let is_name = names_package(operand) && !is_entry;
        let is_known = is_name && self.from.is_known_package(folder, operand)?;
        if is_name && !is_known && !operand.contains('!') {
            // An installation may link a package of the repository that no manifest lists.
            let (name, leaf) = split_package(operand);
            let packages = manifests.named(name)?;
            if packages.len() > MAX_CANDIDATES {
                found.push(Unknown);
            }
            for package in packages.iter().take(MAX_CANDIDATES) {
                let entries = self.entry(package, leaf.unwrap_or(""), 0)?.into_iter();
                extend(&mut found, entries.map(|entry| if entry == Unknown { Within(package.clone()) } else { entry.doubted() }).collect())?;
            }
        }
        let setup = self.from.setup(folder)?;
        let is_brought = !setup.config.unknown && setup.tools.iter().any(|tool| tool.brings(split_package(operand).0));
        let is_explained = match &own {
            _ if operand.contains('!') => true,
            Some(Package::Broken) => true,
            Some(Package::Read(own)) if is_entry => own.contains_key("imports"),
            None if is_entry => !unread.paths,
            None if is_name && !unread.paths && !unread.base_url => true,
            _ => is_known || is_brought,
        };
        let mut aliases = self.aliases(&setup, operand)?;
        if setup.config.unknown && !self.type_only {
            aliases.push(Unknown);
        }
        if is_explained {
            extend(&mut found, aliases)?;
            return Ok(found);
        }
        if !is_name {
            found.clear();
        }
        if has_scheme(operand) || setup.tools.iter().any(|tool| tool.makes(operand)) {
            found = vec![Spelled(operand.into())];
            extend(&mut found, aliases)?;
        } else if !aliases.is_empty() {
            found = aliases;
        } else if unread.paths {
            // Only the settings know where it leads.
            found.push(Unknown);
        } else {
            let endings = self.from.endings();
            // The settings may name the folder where the names start.
            let same = if unread.base_url { join("", operand).map_or_else(Default::default, |name| endings.with(&name)) } else { Default::default() };
            extend(&mut found, self.doubted(same)?)?;
            extend(&mut found, self.doubted(endings.behind_alias(operand))?)?;
        }
        Ok(or(found, Unknown))
    }

    /// What the tools of the project make of `operand` before they look for a package.
    fn aliases(&self, setup: &Setup, operand: &str) -> Found {
        let mut found = Vec::new();
        let config = &setup.config;
        let usual = setup.tools.iter().flat_map(|tool| tool.places(operand, config)).map(|path| Some((setup.root.as_str(), path)));
        for place in config.places(operand).chain(usual) {
            let Some((folder, place)) = place else {
                // The compiler does not ask the tools.
                if !self.type_only {
                    found.push(Unknown);
                }
                continue;
            };
            if has_scheme(&place) {
                found.push(Spelled(place));
                continue;
            }
            let place = place.trim_start_matches('/');
            // An alias can also stand for a package.
            let name = split_package(place).0;
            if is_js_package(name) {
                found.push(Possible(name.into()));
            }
            let Some(path) = join(folder, place) else { return Ok(vec![Unknown]) };
            extend(&mut found, or(self.files(&path)?, Absent(path)))?;
        }
        for root in &config.roots {
            if let Some(path) = join(root, operand) {
                extend(&mut found, self.files(&path)?)?;
            }
        }
        if config.has_more_roots && let Some(path) = join("", operand).filter(|path| !path.is_empty()) {
            extend(&mut found, self.doubted(self.from.endings().with(&path))?)?;
        }
        Ok(found)
    }

    /// What a missing file of a package stands for: its sources if they can be told, else anything in the package. The
    /// package at the root would be the whole repository, so there the file alone counts.
    fn not_built(&self, folder: &str, path: String) -> Found {
        let sources = self.from.endings().sources(folder, below(folder, &path).unwrap_or(&path));
        let mut found = Vec::new();
        extend(&mut found, sources.iter().map(|source| Absent((*source).into())).collect())?;
        found.push(if found.is_empty() && !folder.is_empty() { Within(folder.into()) } else { Absent(path) });
        Ok(found)
    }

    /// Files and folders that an import may mean. None of them is a proof.
    fn doubted(&self, paths: BTreeSet<&str>) -> Found {
        if paths.len() > MAX_CANDIDATES {
            return Ok(vec![Unknown]);
        }
        let mut found = Vec::new();
        for path in paths {
            let files = match self.look(path)? {
                Some(file) => vec![file],
                None => or(self.files(path)?, Within(path.into())),
            };
            extend(&mut found, files.into_iter().map(Candidate::doubted).collect())?;
        }
        Ok(found)
    }

    /// The files with this name and a usual ending, for whom the options do not matter.
    fn by_name(&self, path: &str) -> Found {
        let plain = Request { settings: Rc::default(), ..*self };
        plain.sources(path, self.type_only)
    }

    fn relative(&self, folder: &str, operand: &str) -> Found {
        let Some(path) = join(folder, operand) else { return Ok(vec![Unknown]) };
        let mut found = self.files(&path)?;
        if found.is_empty()
            && let Some(roots) = &self.settings.root_dirs
            && let Some(rest) = roots.iter().filter_map(|root| below(root, &path)).min_by_key(|rest| rest.len())
        {
            // The compiler treats these folders as if they were one.
            for root in roots.iter() {
                if let Some(path) = join(root, rest) {
                    extend(&mut found, self.files(&path)?)?;
                }
            }
        }
        if found.is_empty() {
            let is_installed = path.split('/').any(|part| part == "node_modules");
            if self.settings.unknown || is_installed {
                return Ok(vec![Unknown]);
            }
            if self.settings.unread.paths && self.from.setup(folder)?.tools.is_empty() {
                // They may join folders, as `rootDirs` does. The tools join only the folder of what they make.
                found = self.doubted(self.from.endings().with(last(&path)))?;
            }
            found.push(Absent(path));
        }
        Ok(found)
    }

    /// The file at `path`, also behind links. Nobody knows what is there if one of them leads out of the repository.
    fn look(&self, path: &str) -> Result<Option<Candidate>, Halt> {
        let lookups = &self.from.lookups;
        lookups.set(lookups.get() + 1);
        if lookups.get() > self.last_lookup {
            return Err(Halt::Cap(TOO_MANY));
        }
        let (files, links) = (self.from.files, self.from.links());
        if files.contains_key(path) {
            return Ok(Some(Path(path.into())));
        }
        let is_led = links.lead(path);
        lookups.set(lookups.get() + u64::from(is_led));
        Ok(match is_led.then(|| links.end(path)) {
            Some(End::Inside(real)) if files.contains_key(&real) => Some(Path(path.into())),
            Some(End::Outside(link)) => {
                self.from.outside.borrow_mut().insert(link);
                Some(Unknown)
            }
            _ => None,
        })
    }

    /// All files that `path` can mean, also through the `package.json` of a folder. None if there is no such file.
    fn files(&self, path: &str) -> Found {
        let mut found = self.sources(path, self.type_only)?;
        let (entries, absent) = self.folder(path)?;
        extend(&mut found, entries)?;
        if found.is_empty() {
            if !self.type_only {
                found = self.sources(path, true)?;
            }
            if let (stem, ".js") = split_suffix(path) {
                self.with_suffix(stem, ".jsx", &mut found)?;
            }
        }
        if !found.is_empty() {
            extend(&mut found, absent)?;
        }
        if self.settings.unread.suffixes {
            let index = format!("{path}/index");
            let owners = found.iter().filter_map(|owner| if let Path(path) = owner { Some(path.as_str()) } else { None });
            let names: BTreeSet<_> = owners.chain([path]).map(without_ending).chain([index.trim_start_matches('/')]).collect();
            let variants = names.into_iter().flat_map(|name| self.variants(name)).collect();
            extend(&mut found, variants)?;
        }
        Ok(found)
    }

    /// `x.web.ts` for the name `x`, which `moduleSuffixes` in settings that nobody can read may prefer to every other file.
    /// Only platform endings count here, so sibling files such as `foo.server.ts` or `btn.stories.ts` are no variants.
    fn variants(&self, name: &str) -> Vec<Candidate> {
        let real = self.from.links().real(name);
        let start = format!("{real}.");
        let beside = self.from.files.range(start.clone()..).map(|(path, _)| path).take_while(|path| path.starts_with(&start));
        let is_variant = |path: &&String| {
            let (word, ending) = path[start.len()..].split_once('.').unwrap_or_default();
            let is_source = SUFFIXES.iter().chain(&DECLARATIONS).any(|known| known[1..] == *ending);
            is_source && PLATFORMS.iter().any(|p| p.eq_ignore_ascii_case(word))
        };
        // A rule can mean the link in the name.
        beside.filter(is_variant).map(|path| Path(format!("{name}{}", &path[real.len()..]))).collect()
    }

    /// Adds `stem` + `ending`, also with each of `moduleSuffixes` between them.
    fn with_suffix(&self, stem: &str, ending: &str, found: &mut Vec<Candidate>) -> Result<(), Halt> {
        let suffixes = self.settings.suffixes.as_ref().map_or(&[][..], |list| list.as_slice());
        for suffix in std::iter::once("").chain(suffixes.iter().map(String::as_str).filter(|suffix| !suffix.is_empty())) {
            let file = self.look(&format!("{stem}{suffix}{ending}"))?;
            found.extend(file.filter(|file| *file != Unknown || !found.contains(file)));
        }
        Ok(())
    }

    fn sources(&self, path: &str, declarations: bool) -> Found {
        let mut found = Vec::new();
        let (stem, suffix) = split_suffix(path);
        let (sources, declaration) = sources_of(suffix);
        self.with_suffix(stem, suffix, &mut found)?;
        if !suffix.is_empty() && sources.is_empty() && !found.is_empty() {
            return Ok(found);
        }
        for source in sources {
            self.with_suffix(stem, source, &mut found)?;
        }
        if declarations && !declaration.is_empty() {
            self.with_suffix(stem, declaration, &mut found)?;
        }
        if !SUFFIXES.contains(&suffix) {
            let index = if path.is_empty() { "index".into() } else { format!("{path}/index") };
            let endings = SUFFIXES.iter().chain(DECLARATIONS.iter().filter(|_| declarations));
            for ending in endings {
                self.with_suffix(path, ending, &mut found)?;
                self.with_suffix(&index, ending, &mut found)?;
            }
        }
        Ok(found)
    }

    /// What the `package.json` of a folder names as its entry, and the entries that are not there. `exports` does not
    /// count for a path. Bundlers prefer `browser` and `module` to `main`.
    fn folder(&self, folder: &str) -> Result<(Vec<Candidate>, Vec<Candidate>), Halt> {
        let (mut found, mut absent) = (Vec::new(), Vec::new());
        match self.from.manifests.package(folder)? {
            None => {}
            Some(Package::Broken) => found.push(Unknown),
            Some(Package::Read(package)) => {
                for key in ["typings", "types", "module", "browser", "main"] {
                    let entry = package.get(key).and_then(Value::as_str);
                    if let Some(path) = entry.and_then(|entry| join(folder, entry)) {
                        let hits = self.sources(&path, self.type_only)?;
                        absent.extend(hits.is_empty().then_some(Absent(path)));
                        found.extend(hits);
                    }
                }
            }
        }
        Ok((found, absent))
    }

    /// The targets of an entry in `imports` or `exports`. All conditions count, because each program sets others. Only
    /// the compiler reads an import of types, and it stops at the first condition for types with a file.
    fn targets(&self, folder: &str, value: &Value, middle: &str, depth: usize, imports: bool) -> Found {
        if depth > MAX_REDIRECTS {
            return Err(Halt::Cap("layer-redirect-cap"));
        }
        let mut found = Vec::new();
        match value {
            Value::Text(target) => {
                let target = target.replace('*', middle);
                if target.starts_with("./") {
                    return self.inside(folder, &target);
                }
                if imports && !target.starts_with(['.', '/']) {
                    return self.package(folder, &target, depth + 1);
                }
            }
            Value::List(list) => {
                for item in list {
                    extend(&mut found, self.targets(folder, item, middle, depth, imports)?)?;
                }
            }
            Value::Object(conditions) => {
                for (name, item) in conditions.iter() {
                    let targets = self.targets(folder, item, middle, depth, imports)?;
                    let is_for_types = matches!(name.as_str(), "types" | "default") || name.starts_with("types@");
                    let decides = self.type_only && is_for_types && targets.iter().any(|owner| matches!(owner, Path(_)));
                    extend(&mut found, targets)?;
                    if decides {
                        break;
                    }
                }
            }
            _ => {}
        }
        Ok(or(found, Unknown))
    }

    /// A file of the package in `folder`. A target never leads out of it, and the folder itself is none.
    fn inside(&self, folder: &str, target: &str) -> Found {
        let path = join(folder, target).filter(|path| below(folder, path).is_some_and(|rest| !rest.is_empty()));
        match path.filter(|path| !path.split('/').any(|part| part == "node_modules")) {
            Some(path) => {
                let found = self.files(&path)?;
                Ok(if found.is_empty() { self.not_built(folder, path)? } else { found })
            }
            None => Ok(vec![Unknown]),
        }
    }

    fn mapped_targets(&self, folder: &str, map: &Object, operand: &str, depth: usize, imports: bool) -> Found {
        let mut found = Vec::new();
        let hits = mapped(map.iter(), operand);
        if hits.unknown {
            found.push(Unknown);
        }
        // Of two patterns with the same text before the `*`, Node takes the longer one.
        let longest = hits.hits.iter().map(|(pattern, ..)| pattern.len()).max();
        for (_, value, middle) in hits.hits.into_iter().filter(|(pattern, ..)| Some(pattern.len()) == longest) {
            extend(&mut found, self.targets(folder, value, &middle, depth, imports)?)?;
        }
        Ok(or(found, Unknown))
    }

    /// What the package in `folder` gives to `name/leaf`.
    fn entry(&self, folder: &str, leaf: &str, depth: usize) -> Found {
        let Some(Package::Read(package)) = self.from.manifests.package(folder)? else { return Ok(vec![Unknown]) };
        if let Some(exports) = package.get("exports") {
            let paths = exports.as_object().filter(|map| map.iter().any(|(key, _)| key.starts_with('.')));
            return match paths {
                Some(map) if leaf.is_empty() => self.mapped_targets(folder, map, ".", depth, false),
                Some(map) => self.mapped_targets(folder, map, &format!("./{leaf}"), depth, false),
                None if leaf.is_empty() => self.targets(folder, exports, "", depth, false),
                None => Ok(vec![Unknown]),
            };
        }
        let mut found = self.types_versions(folder, &package, leaf)?;
        if !leaf.is_empty() {
            let plain = self.inside(folder, leaf)?;
            // The compiler does not look there if a version leads elsewhere, so nothing is missing.
            if found.is_empty() || plain.iter().any(|owner| !matches!(owner, Within(_) | Absent(_))) {
                extend(&mut found, plain)?;
            }
            return Ok(found);
        }
        extend(&mut found, self.sources(folder, self.type_only)?)?;
        for key in ["types", "typings", "module", "main"] {
            match package.get(key) {
                None => {}
                Some(Value::Text(entry)) if !entry.starts_with('/') => extend(&mut found, self.inside(folder, entry)?)?,
                Some(_) => found.push(Unknown),
            }
        }
        if let Some(path) = package.get("browser").and_then(Value::as_str).and_then(|entry| join(folder, entry)) {
            extend(&mut found, or(self.files(&path)?, Absent(path)))?;
        }
        if found.is_empty() { self.not_built(folder, format!("{folder}/index.js").trim_start_matches('/').into()) } else { Ok(found) }
    }

    /// `typesVersions` leads the compiler to other files. The first range counts that has the version of the project.
    fn types_versions(&self, folder: &str, package: &Object, leaf: &str) -> Found {
        let mut found = Vec::new();
        let ranges = package.get("typesVersions").and_then(Value::as_object);
        let entries = ["types", "typings", "main"].map(|key| package.get(key).and_then(Value::as_str));
        let entries = entries.into_iter().flatten().map(|entry| entry.trim_start_matches("./")).chain(["index"]);
        let wanted: Vec<&str> = if leaf.is_empty() { entries.collect() } else { vec![leaf] };
        let versions = self.versions(folder)?;
        for (range, map) in ranges.into_iter().flat_map(Object::iter) {
            let fit = versions.fit(range);
            let Some(map) = map.as_object().filter(|_| fit != Fit::None) else { continue };
            for operand in &wanted {
                for (_, targets, middle) in mapped(map.iter(), operand).hits {
                    for target in targets.as_array().into_iter().flatten().filter_map(Value::as_str) {
                        if let Some(path) = join(folder, &target.replace('*', &middle)) {
                            extend(&mut found, self.files(&path)?)?;
                        }
                    }
                }
            }
            if fit == Fit::All {
                break;
            }
        }
        Ok(found)
    }

    /// The versions of the compiler that the packages around `folder` allow.
    fn versions(&self, folder: &str) -> Result<Versions, Halt> {
        for above in ancestors(folder) {
            if let Some(Package::Read(package)) = self.from.manifests.package(above)?
                && let Some(request) = DEPENDENCIES.iter().find_map(|table| package.get(table)?.as_object()?.get("typescript")?.as_str())
            {
                return Ok(Versions::allowed(request));
            }
        }
        Ok(Versions::allowed(""))
    }

    /// An operand that names a package, or with `#` an entry in `imports` of its own package.
    fn package(&self, folder: &str, operand: &str, depth: usize) -> Found {
        if depth > MAX_REDIRECTS {
            return Err(Halt::Cap("layer-redirect-cap"));
        }
        let manifests = &self.from.manifests;
        let nearest = manifests.nearest_package(folder);
        let own = nearest.map(|nearest| manifests.package(nearest)).transpose()?.flatten();
        if operand.starts_with('#') {
            return match (nearest, &own) {
                (Some(nearest), Some(Package::Read(own))) => match own.get("imports").and_then(Value::as_object) {
                    Some(map) => self.mapped_targets(nearest, map, operand, depth, true),
                    None => Ok(vec![Unknown]),
                },
                _ => Ok(vec![Unknown]),
            };
        }
        if let Some(module) = operand.strip_prefix("node:") {
            let name = module.split('/').next().unwrap_or("");
            return Ok(vec![if is_js_package(name) { External(name.into()) } else { Unknown }]);
        }
        let (name, leaf) = split_package(operand);
        let is_odd = |leaf: &str| leaf.split('/').any(|part| matches!(part, "" | "." | ".."));
        if operand.contains('!') || !is_js_package(name) || leaf.is_some_and(is_odd) {
            return Ok(vec![Unknown]);
        }
        let leaf = leaf.unwrap_or("");
        if let (Some(nearest), Some(Package::Read(own))) = (nearest, &own)
            && own.contains_key("exports")
            && own.get("name").and_then(Value::as_str) == Some(name)
        {
            return self.entry(nearest, leaf, depth);
        }
        let mut found = Vec::new();
        let mut is_replaced = false;
        for declaring in ancestors(folder) {
            match manifests.package(declaring)? {
                None => {}
                // It may say that the name stands for a folder.
                Some(Package::Broken) => found.push(Unknown),
                Some(Package::Read(package)) => {
                    for request in DEPENDENCIES.iter().filter_map(|table| package.get(table)?.as_object()?.get(name)?.as_str()) {
                        is_replaced |= self.dependency(declaring, folder, request, leaf, depth, &mut found)?;
                    }
                }
            }
        }
        if is_replaced {
            // A rule may forbid the package by its name, wherever it lies.
            found.push(Possible(name.into()));
        }
        let mut workspaces = ancestors(folder).filter_map(|above| manifests.workspaces.get(above));
        if !is_replaced || workspaces.any(|workspace| workspace.members.contains_key(name)) {
            self.member(folder, name, leaf, depth, &mut found)?;
        }
        Ok(found)
    }

    /// Adds what the `request` of a dependency means besides its name. Returns whether the name itself means nothing.
    fn dependency(
        &self,
        declaring: &str,
        folder: &str,
        request: &str,
        leaf: &str,
        depth: usize,
        found: &mut Vec<Candidate>,
    ) -> Result<bool, Halt> {
        let (protocol, target) = request.split_once(':').unwrap_or(("", request));
        let is_path = target.starts_with(['.', '/']);
        // `name@range`, where the name may begin with an `@` of its own.
        let name = target.char_indices().skip(1).find(|&(_, c)| c == '@').map_or(target, |(end, _)| &target[..end]);
        match protocol {
            "npm" if is_js_package(name) => {
                self.member(folder, name, leaf, depth, found)?;
                found.push(External(name.into()));
                Ok(false)
            }
            "workspace" if !is_path && name.len() < target.len() => {
                self.member(folder, name, leaf, depth, found)?;
                Ok(true)
            }
            "file" | "link" | "portal" | "workspace" | "" if is_path || !matches!(protocol, "workspace" | "") => {
                if [".tgz", ".tar", ".tar.gz"].iter().any(|ending| target.ends_with(ending)) {
                    return Ok(false);
                }
                match join(declaring, target) {
                    Some(path) if self.from.manifests.package(&path)?.is_none() => extend(found, self.inside(&path, if leaf.is_empty() { "index" } else { leaf })?)?,
                    Some(path) => extend(found, self.entry(&path, leaf, depth)?)?,
                    None => found.push(Unknown),
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Adds the packages of the workspaces around `folder` with this name, else the package from outside.
    fn member(&self, folder: &str, name: &str, leaf: &str, depth: usize, found: &mut Vec<Candidate>) -> Result<(), Halt> {
        let workspaces = &self.from.manifests.workspaces;
        let mut is_member = false;
        let mut unknown = false;
        for workspace in ancestors(folder).filter_map(|above| workspaces.get(above)) {
            unknown |= workspace.unknown;
            for member in workspace.members.get(name).into_iter().flatten() {
                is_member = true;
                extend(found, self.entry(member, leaf, depth)?)?;
            }
        }
        if unknown {
            found.push(Unknown);
        } else if !is_member {
            found.push(External(name.into()));
        }
        Ok(())
    }
}
