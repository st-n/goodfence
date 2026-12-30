//! `package.json`, `tsconfig.json` and the lists of workspace packages, as one side of the comparison has them.
use super::json::{self, Broken, Object, Value};
use crate::{
    custody::paths::matches_posix_glob,
    resolvers::{
        ctx::{Ctx, text},
        layout::{LayerError, join},
        links::{End, Links},
    },
    types::{ErrorKind, FenceError, FenceResult},
};
use rustc_hash::FxHashMap;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

const UNREAD: Unread = Unread { paths: true, base_url: true, suffixes: true };
const MAX_BYTES: usize = 1 << 20;
const MAX_TOTAL_BYTES: usize = 128 << 20;
const MAX_HOPS: usize = 8;
/// Owners of one import, and entries of a list that multiplies the names to look up.
pub(super) const MAX_CANDIDATES: usize = 256;

/// `path` and a cause that ends the whole check.
pub(super) fn cap(path: &str, cause: &str) -> FenceError {
    FenceError::new(ErrorKind::UnsafeConfig, "goodfence-layer-input-integrity", format!("'{path}': {cause}"))
}

fn in_folder(folder: &str, name: &str) -> String {
    if folder.is_empty() { name.into() } else { format!("{folder}/{name}") }
}

/// `path` as seen from `folder`, which holds it.
pub(super) fn below<'p>(folder: &str, path: &'p str) -> Option<&'p str> {
    if folder.is_empty() || folder == path {
        return Some(if folder.is_empty() { path } else { "" });
    }
    path.strip_prefix(folder)?.strip_prefix('/')
}

/// The folder and those above it, the root last.
pub(super) fn ancestors(folder: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(folder), |f| (!f.is_empty()).then(|| f.rsplit_once('/').map_or("", |(above, _)| above)))
}

#[derive(Clone)]
pub(super) enum Package {
    /// It is there, but nobody can read it. Whatever depends on it stays unresolved.
    Broken,
    Read(Rc<Object>),
}

/// The package in an operand, and what follows it.
pub(super) fn split_package(operand: &str) -> (&str, Option<&str>) {
    match operand.match_indices('/').nth(usize::from(operand.starts_with('@'))) {
        Some((end, _)) => (&operand[..end], Some(&operand[end + 1..])),
        None => (operand, None),
    }
}

/// Stands at the start of a path for the folder of the configuration that inherits it in the end.
const CONFIG_DIR: &str = "${configDir}";

/// Which options a file may set that is not in the repository, such as the settings of an installed package.
#[derive(Clone, Copy, Default)]
pub(super) struct Unread {
    pub paths: bool,
    pub base_url: bool,
    pub suffixes: bool,
}

/// The options of the compiler that change where an import leads.
#[derive(Clone, Default)]
pub(super) struct Settings {
    /// The file or one that it inherits is broken.
    pub unknown: bool,
    pub unread: Unread,
    hops: usize,
    /// The folder of the file.
    folder: String,
    pub base_url: Option<String>,
    pub paths: Option<Rc<Paths>>,
    pub root_dirs: Option<Rc<Vec<String>>>,
    pub suffixes: Option<Rc<Vec<String>>>,
    jsx: Option<String>,
    jsx_source: Option<String>,
    /// Patterns of `files` and `include`.
    sources: Option<Rc<Vec<String>>>,
    /// Other configurations of the same build.
    references: Vec<String>,
}

impl Settings {
    /// `text` as seen from `base`.
    pub fn place(&self, base: &str, text: &str) -> Option<String> {
        match text.strip_prefix(CONFIG_DIR) {
            Some(rest) => join(&self.folder, rest.trim_start_matches('/')),
            None => join(base, text),
        }
    }

    /// The settings as they count for the file of `folder`, which inherits the others.
    fn seen_from(mut self, folder: &str) -> Self {
        self.folder = folder.into();
        let all = |list: &Rc<Vec<String>>| Rc::new(list.iter().filter_map(|text| self.place("", text)).collect::<Vec<_>>());
        let (root_dirs, sources) = (self.root_dirs.as_ref().map(all), self.sources.as_ref().map(all));
        let base_url = self.base_url.as_ref().and_then(|base| self.place("", base));
        Self { base_url, root_dirs, sources, ..self }
    }

    fn covers(&self, source: &str) -> bool {
        match &self.sources {
            Some(patterns) => matches_posix_glob(source, patterns),
            None => below(&self.folder, source).is_some(),
        }
    }

    /// The module that the compiler loads for markup. `pragma` is the package that the file names itself.
    pub fn jsx_module(&self, pragma: &str) -> Option<String> {
        let mode = self.jsx.as_deref().unwrap_or("");
        let named = Some(pragma).filter(|name| !name.is_empty()).or(self.jsx_source.as_deref());
        let package = named.or(mode.starts_with("react-jsx").then_some("react"))?;
        Some(format!("{package}/{}", if mode == "react-jsxdev" { "jsx-dev-runtime" } else { "jsx-runtime" }))
    }
}

/// The configurations that compile a source.
pub(super) struct Project {
    /// Their files.
    pub key: String,
    pub settings: Vec<Rc<Settings>>,
}

pub(super) struct Paths {
    /// Where the targets started when `paths` was declared.
    pub base: String,
    /// Each pattern with its targets, by the text before its `*`.
    heads: FxHashMap<String, Vec<(String, Vec<String>)>>,
}

impl Paths {
    /// The patterns that can fit `operand`. A project has thousands of imports and may have thousands of patterns.
    pub fn near<'p>(&'p self, operand: &'p str) -> impl Iterator<Item = (&'p String, &'p Vec<String>)> {
        let heads = (0..=operand.len()).filter_map(|end| self.heads.get(operand.get(..end)?));
        heads.flatten().map(|(pattern, targets)| (pattern, targets))
    }
}

#[derive(Default)]
pub(super) struct Workspace {
    /// Folders by the name of the package.
    pub members: BTreeMap<String, BTreeSet<String>>,
    /// There may be members besides these.
    pub unknown: bool,
}

/// The configurations of tools, each with the tool, by the folder of the project.
pub(super) type Scripts<'a> = FxHashMap<&'a str, Vec<(&'static str, &'a str)>>;

/// The tool that a file with this name sets.
fn configured(name: &str) -> Option<&'static str> {
    const TOOLS: [&str; 17] = [
        "astro", "babel", "docusaurus", "electron.vite", "jest", "metro", "next", "nuxt", "quasar", "react-router", "rsbuild", "svelte", "vitest", "wxt",
        "deno", "import_map", "importmap",
    ];
    // These often have a configuration for each purpose, such as `webpack.dev.js`.
    const BUNDLERS: [&str; 7] = ["build", "esbuild", "rolldown", "rollup", "rspack", "vite", "webpack"];
    let (start, ending) = name.trim_start_matches('.').rsplit_once('.').unwrap_or((name, ""));
    if name.starts_with(".babelrc") {
        return Some("babel");
    }
    let is_script = matches!(ending, "js" | "ts" | "mjs" | "mts" | "cjs" | "cts" | "json" | "jsonc");
    if !is_script || start.split('.').any(|part| matches!(part, "test" | "spec" | "d")) {
        return None;
    }
    let tool = TOOLS.iter().find(|tool| start.strip_suffix(".config") == Some(**tool) || matches!(**tool, "deno" | "import_map" | "importmap") && start == **tool);
    let bundler = || BUNDLERS.iter().find(|tool| start.strip_prefix(**tool).is_some_and(|rest| rest.is_empty() || rest.starts_with('.')));
    tool.or_else(bundler).copied()
}

pub(super) struct Manifests<'a> {
    ctx: &'a Ctx<'a>,
    pub links: Links<'a>,
    /// Every folder with a `package.json`, also under the name of a link to it.
    folders: BTreeSet<&'a str>,
    bytes: Cell<usize>,
    packages: RefCell<BTreeMap<String, Package>>,
    /// The folders of all packages, by their names. Few projects ask for them.
    names: RefCell<Option<BTreeMap<String, Vec<String>>>>,
    /// What each configuration says, before another one inherits it.
    settings: RefCell<BTreeMap<String, Rc<Settings>>>,
    pub workspaces: BTreeMap<String, Workspace>,
    /// Without a rule.
    pub errors: RefCell<BTreeSet<LayerError>>,
    /// Settings that inherit a file of this project which is not in the repository, with its name.
    pub gone: RefCell<BTreeSet<(String, String)>>,
}

impl<'a> Manifests<'a> {
    /// Reads what the `sources` depend on.
    pub fn new(ctx: &'a Ctx<'a>, sources: &[&str]) -> FenceResult<Self> {
        let listing = ctx.listing;
        let paths = listing.files.keys().chain(listing.blocked.keys());
        let folder = |path: &'a String| match path.rsplit_once('/') {
            Some((folder, "package.json")) => Some(folder),
            None if path == "package.json" => Some(""),
            _ => None,
        };
        let mut folders: BTreeSet<&str> = paths.filter_map(folder).collect();
        let links = Links::new(&listing.links);
        let is_package = |link: &&str| matches!(links.end(link), End::Inside(real) if folders.contains(real.as_str()));
        let linked: Vec<&str> = listing.links.keys().map(String::as_str).filter(is_package).collect();
        folders.extend(linked);
        let mut manifests = Self {
            ctx,
            links,
            folders,
            bytes: Cell::new(0),
            packages: RefCell::default(),
            names: RefCell::default(),
            settings: RefCell::default(),
            workspaces: BTreeMap::new(),
            errors: RefCell::default(),
            gone: RefCell::default(),
        };
        let from: BTreeSet<&str> = sources.iter().map(|source| folder_of(source)).collect();
        let mut above: BTreeSet<&str> = from.iter().flat_map(|folder| ancestors(folder)).collect();
        above.insert("");
        manifests.load(&above)?;
        for root in above {
            let workspace = manifests.workspace(root)?;
            manifests.workspaces.insert(root.into(), workspace);
        }
        for source in sources {
            manifests.project(source)?;
        }
        Ok(manifests)
    }

    fn error(&self, path: &str, broken: Broken) -> FenceResult<()> {
        if matches!(broken.cause, "manifest-depth-cap" | "manifest-byte-cap" | "layer-candidate-cap") {
            return Err(cap(path, broken.cause));
        }
        let (path, lang, cause) = (path.to_owned(), "jsts".to_owned(), broken.cause.to_owned());
        let error = LayerError { path, lang, rule: String::new(), cause, line: broken.line, detail: String::new() };
        self.errors.borrow_mut().insert(error);
        Ok(())
    }

    pub fn is_there(&self, path: &str) -> bool {
        self.ctx.listing.files.contains_key(path) || self.ctx.listing.blocked.contains_key(path)
    }

    /// The contents of the files, `None` for a file that is reported as broken.
    fn read<T>(&self, paths: &[&str], parse: impl Fn(&str) -> Result<T, Broken>) -> FenceResult<Vec<Option<T>>> {
        let mut out = Vec::with_capacity(paths.len());
        for (path, raw) in paths.iter().zip(self.ctx.read.read(paths)?) {
            let raw = raw.filter(|_| self.ctx.listing.files.contains_key(*path));
            let size = raw.as_ref().map_or(0, Vec::len);
            self.bytes.set(self.bytes.get() + size);
            if self.bytes.get() > MAX_TOTAL_BYTES {
                return Err(cap(path, "layer-input-byte-cap"));
            }
            let parsed = match raw {
                _ if size > MAX_BYTES => Err("manifest-byte-cap".into()),
                Some(raw) => text(&raw).map_err(|_| "manifest-decode".into()).and_then(|text| parse(&text)),
                // A link, or a file that is gone since the listing.
                None => Err("manifest-read".into()),
            };
            if let Err(broken) = parsed {
                self.error(path, broken)?;
                out.push(None);
            } else {
                out.push(parsed.ok());
            }
        }
        Ok(out)
    }

    fn load(&self, folders: &BTreeSet<&str>) -> FenceResult<()> {
        let is_new = |folder: &&&str| self.folders.contains(&*self.links.real(folder)) && !self.packages.borrow().contains_key(**folder);
        let folders: Vec<&str> = folders.iter().filter(is_new).copied().collect();
        let paths: Vec<String> = folders.iter().map(|folder| in_folder(&self.links.real(folder), "package.json")).collect();
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        let read = self.read(&paths, |text| json::object(text, false))?;
        let read = read.into_iter().map(|found| found.map_or(Package::Broken, |object| Package::Read(Rc::new(object))));
        self.packages.borrow_mut().extend(folders.into_iter().map(str::to_owned).zip(read));
        Ok(())
    }

    pub fn package(&self, folder: &str) -> FenceResult<Option<Package>> {
        self.load(&BTreeSet::from([folder]))?;
        Ok(self.packages.borrow().get(folder).cloned())
    }

    /// The configurations that may lead names elsewhere.
    pub fn scripts(&self) -> Scripts<'a> {
        let mut out = Scripts::default();
        for path in self.ctx.listing.files.keys().chain(self.ctx.listing.blocked.keys()) {
            let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
            if let Some(tool) = configured(name) {
                // Such a folder belongs to the project above it.
                let project = match folder.rsplit_once('/').unwrap_or(("", folder)) {
                    (above, "build" | "config" | "configs" | "scripts" | "webpack" | ".config") => above,
                    _ => folder,
                };
                out.entry(project).or_default().push((tool, path));
            }
        }
        out
    }

    /// Texts of the repository that need not be right. Nobody hears of a file that is not.
    pub fn quietly(&self, paths: &[&str]) -> FenceResult<Vec<Option<String>>> {
        let short = |raw: &Vec<u8>| raw.len() <= MAX_BYTES;
        let read = self.ctx.read.read(paths)?;
        Ok(read.into_iter().map(|raw| text(&raw.filter(short)?).ok()).collect())
    }

    /// The folders of all packages in the repository with this name.
    pub fn named(&self, name: &str) -> FenceResult<Vec<String>> {
        if self.names.borrow().is_none() {
            let mut names = BTreeMap::<String, Vec<String>>::new();
            let paths: Vec<String> = self.folders.iter().map(|folder| in_folder(folder, "package.json")).filter(|path| self.ctx.listing.files.contains_key(path)).collect();
            let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
            for (path, text) in paths.iter().zip(self.quietly(&paths)?) {
                let folder = &folder_of(path);
                let package = text.and_then(|text| json::object(&text, false).ok());
                let name = package.as_ref().and_then(|package| package.get("name")).map_or(Some(name_of(folder)), Value::as_str);
                names.entry(name.unwrap_or_default().into()).or_default().push((*folder).into());
            }
            *self.names.borrow_mut() = Some(names);
        }
        Ok(self.names.borrow().as_ref().and_then(|names| names.get(name)).cloned().unwrap_or_default())
    }

    pub fn nearest_package<'f>(&self, folder: &'f str) -> Option<&'f str> {
        ancestors(folder).find(|above| self.folders.contains(above))
    }

    fn workspace(&self, root: &str) -> FenceResult<Workspace> {
        let mut out = Workspace::default();
        let mut members = BTreeSet::new();
        let package = self.package(root)?;
        let mut add = |path: &str, patterns: Result<Option<Vec<String>>, Broken>| -> FenceResult<bool> {
            let selected = patterns.and_then(|patterns| patterns.map_or(Ok((vec![], vec![String::new()])), |patterns| select(root, &self.folders, &patterns)));
            match selected {
                Ok((found, places)) => {
                    // A pattern that nobody can read may name each package below the folder that it starts with.
                    let is_below = |folder: &&str| *folder != root && places.iter().any(|place| below(place, folder).is_some());
                    members.extend(found.into_iter().chain(self.folders.iter().copied().filter(is_below)));
                    Ok(false)
                }
                Err(broken) => self.error(path, broken).map(|()| true),
            }
        };
        match &package {
            Some(Package::Broken) => out.unknown = true,
            Some(Package::Read(package)) => {
                if let Some(value) = package.get("workspaces") {
                    let list = value.as_object().map_or(Some(value), |object| object.get("packages"));
                    out.unknown |= add(&in_folder(root, "package.json"), strings(list, "npm-workspaces").map(Some))?;
                }
            }
            None => {}
        }
        let path = in_folder(root, "pnpm-workspace.yaml");
        if self.is_there(&path) {
            match self.read(&[&path], pnpm_patterns)?.pop().flatten() {
                Some(patterns) => out.unknown |= add(&path, Ok(patterns))?,
                None => out.unknown = true,
            }
        }
        // A package may import itself by its name.
        if (root.is_empty() || !members.is_empty()) && matches!(&package, Some(Package::Read(p)) if p.contains_key("name")) {
            members.insert(root);
        }
        self.load(&members)?;
        for folder in members {
            match self.package(folder)? {
                Some(Package::Read(package)) => match package.get("name").map_or(Some(name_of(folder)), Value::as_str) {
                    Some(name) if !name.is_empty() => {
                        out.members.entry(name.into()).or_default().insert(folder.into());
                    }
                    _ => self.error(&in_folder(folder, "package.json"), "workspace-package-name".into())?,
                },
                _ => out.unknown = true,
            }
        }
        Ok(out)
    }

    /// The configurations that count for a source: the nearest one, or if that leaves the source to others of the same
    /// build, those of them which include it.
    pub fn project(&self, source: &str) -> FenceResult<Project> {
        let names = ["tsconfig.json", "jsconfig.json"];
        let mut near = ancestors(folder_of(source)).flat_map(|above| names.map(|name| in_folder(above, name)));
        let Some(path) = near.find(|path| self.is_there(path)) else {
            return Ok(Project { key: String::new(), settings: vec![Rc::default()] });
        };
        let own = self.settings(&path)?;
        if own.covers(source) || own.references.is_empty() {
            return Ok(Project { key: path, settings: vec![own] });
        }
        let mut found: Vec<(String, Rc<Settings>)> = Vec::new();
        let mut next = own.references.clone();
        while let Some(path) = next.pop() {
            if !found.iter().any(|(known, _)| *known == path) {
                let settings = self.settings(&path)?;
                next.extend(settings.references.iter().cloned());
                found.push((path, settings));
            }
        }
        found.sort_by(|a, b| a.0.cmp(&b.0));
        if found.iter().any(|(_, settings)| settings.covers(source)) {
            found.retain(|(_, settings)| settings.covers(source));
        }
        let (paths, settings): (Vec<_>, Vec<_>) = found.into_iter().unzip();
        Ok(Project { key: paths.join("\n"), settings })
    }

    /// The options in the configuration at `path`.
    fn settings(&self, path: &str) -> FenceResult<Rc<Settings>> {
        if !self.is_there(path) {
            return Ok(Rc::new(Settings { unread: UNREAD, ..Settings::default() }));
        }
        let settings = self.settings_in(path, &mut Vec::new())?;
        Ok(Rc::new(settings.as_ref().clone().seen_from(folder_of(path))))
    }

    /// `chain` are the files that led to this one.
    fn settings_in(&self, path: &str, chain: &mut Vec<String>) -> FenceResult<Rc<Settings>> {
        let known = self.settings.borrow().get(path).cloned();
        if chain.len() + known.as_ref().map_or(0, |settings| settings.hops) > MAX_HOPS {
            return Err(cap(path, "tsconfig-extends-cap"));
        }
        if let Some(known) = known {
            return Ok(known);
        }
        let mut settings = Settings { unknown: true, ..Settings::default() };
        if let Some(document) = self.read(&[path], |text| json::object(text, true))?.pop().flatten() {
            chain.push(path.into());
            match self.inherited(path, &document, chain)?.and_then(|settings| own_options(path, &document, settings)) {
                Ok(read) => settings = read,
                Err(broken) => self.error(path, broken)?,
            }
            chain.pop();
        }
        let settings = Rc::new(settings);
        self.settings.borrow_mut().insert(path.into(), settings.clone());
        Ok(settings)
    }

    /// The file that `extends` names, if it is in the repository. A build can make such a file, or install it.
    fn parent(&self, path: &str, operand: &str) -> FenceResult<Result<Option<String>, Broken>> {
        let there = |path: String| options_file(path, |path| self.is_there(path));
        let folder = folder_of(path);
        if operand.starts_with("./") || operand.starts_with("../") {
            return Ok(join(folder, operand).map(there).ok_or_else(|| "tsconfig-extends-outside".into()));
        }
        let (name, leaf) = split_package(operand);
        let installed = ancestors(folder).map(|above| in_folder(above, &format!("node_modules/{name}")));
        let members = ancestors(folder).filter_map(|above| self.workspaces.get(above)?.members.get(name)).flatten().cloned();
        for package in installed.chain(members) {
            let manifest = match self.package(&package)? {
                Some(Package::Read(manifest)) => Some(manifest),
                _ => None,
            };
            let exports = |leaf: &str| manifest.as_ref()?.get("exports")?.as_object()?.get(&format!("./{leaf}"))?.as_str();
            let named = match leaf {
                Some(leaf) => exports(leaf).unwrap_or(leaf),
                None => manifest.as_ref().and_then(|manifest| manifest.get("tsconfig")?.as_str()).unwrap_or("tsconfig.json"),
            };
            if let Some(found) = join(&package, named).and_then(there) {
                return Ok(Ok(Some(found)));
            }
        }
        Ok(Ok(None))
    }

    fn inherited(&self, path: &str, document: &Object, chain: &mut Vec<String>) -> FenceResult<Result<Settings, Broken>> {
        let mut settings = Settings::default();
        let parents = match document.get("extends") {
            None => vec![],
            Some(Value::Text(parent)) => vec![parent.clone()],
            list => match strings(list, "tsconfig-extends") {
                Ok(parents) => parents,
                Err(broken) => return Ok(Err(broken)),
            },
        };
        for parent in parents {
            let parent = match self.parent(path, &parent)? {
                Ok(Some(parent)) => parent,
                Ok(None) => {
                    if parent.starts_with('.') {
                        self.gone.borrow_mut().insert((path.into(), parent));
                    }
                    settings.unread = UNREAD;
                    continue;
                }
                Err(broken) => return Ok(Err(broken)),
            };
            if chain.contains(&parent) {
                return Ok(Err("tsconfig-extends-cycle".into()));
            }
            let from = self.settings_in(&parent, chain)?;
            let (before, new) = (settings.unread, from.unread);
            settings = Settings {
                unknown: settings.unknown || from.unknown,
                unread: Unread {
                    paths: new.paths || before.paths && from.paths.is_none(),
                    base_url: new.base_url || before.base_url && from.base_url.is_none(),
                    suffixes: new.suffixes || before.suffixes && from.suffixes.is_none(),
                },
                hops: settings.hops.max(from.hops + 1),
                base_url: from.base_url.clone().or(settings.base_url),
                paths: from.paths.clone().or(settings.paths),
                root_dirs: from.root_dirs.clone().or(settings.root_dirs),
                suffixes: from.suffixes.clone().or(settings.suffixes),
                jsx: from.jsx.clone().or(settings.jsx),
                jsx_source: from.jsx_source.clone().or(settings.jsx_source),
                sources: from.sources.clone().or(settings.sources),
                ..Settings::default()
            };
        }
        Ok(Ok(settings))
    }
}

/// What npm calls a package without a name: its folder, with the scope above it.
fn name_of(folder: &str) -> &str {
    let mut parts = folder.rmatch_indices('/').map(|(slash, _)| &folder[slash + 1..]);
    let name = parts.next().unwrap_or(folder);
    Some(parts.next().unwrap_or(folder)).filter(|scoped| scoped.starts_with('@')).unwrap_or(name)
}

fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

fn strings(value: Option<&Value>, cause: &'static str) -> Result<Vec<String>, Broken> {
    let list = value.and_then(Value::as_array).ok_or(cause)?;
    let texts = list.iter().map(|item| item.as_str().map(str::to_owned));
    texts.collect::<Option<_>>().ok_or_else(|| cause.into())
}

/// The options that the file at `path` sets itself, over those that it inherits.
fn own_options(path: &str, document: &Object, mut settings: Settings) -> Result<Settings, Broken> {
    let folder = folder_of(path);
    let place = |text: &str| if text.starts_with(CONFIG_DIR) { Some(text.into()) } else { join(folder, text) };
    let short = |list: Vec<String>| if list.len() > MAX_CANDIDATES { Err(Broken::from("layer-candidate-cap")) } else { Ok(list) };
    let references = document.get("references").and_then(Value::as_array).unwrap_or(&[]);
    let references = references.iter().filter_map(|entry| join(folder, entry.as_object()?.get("path")?.as_str()?));
    settings.references = references.map(|path| if path.ends_with(".json") { path } else { in_folder(&path, "tsconfig.json") }).collect();
    if document.contains_key("files") || document.contains_key("include") {
        let mut sources = Vec::new();
        for key in ["files", "include"] {
            for pattern in document.get(key).map_or(Ok(vec![]), |list| strings(Some(list), "tsconfig-sources"))? {
                let Some(pattern) = place(&pattern) else { continue };
                // A folder stands for everything in it.
                if key == "include" && !pattern.rsplit('/').next().is_some_and(|name| name.contains(['*', '?', '.'])) {
                    sources.push(in_folder(&pattern, "**"));
                }
                sources.push(pattern);
            }
        }
        settings.sources = Some(Rc::new(sources));
    }
    let options = match document.get("compilerOptions") {
        None => return Ok(settings),
        Some(options) => options.as_object().ok_or("tsconfig-options")?,
    };
    if let Some(value) = options.get("baseUrl") {
        settings.base_url = Some(value.as_str().and_then(place).ok_or("tsconfig-base-url")?);
        settings.unread.base_url = false;
    }
    if let Some(value) = options.get("paths") {
        let mut heads = FxHashMap::<_, Vec<_>>::default();
        for (pattern, targets) in value.as_object().ok_or("tsconfig-paths")?.iter() {
            let head = pattern.split('*').next().unwrap_or(pattern);
            heads.entry(head.to_owned()).or_default().push((pattern.clone(), short(strings(Some(targets), "tsconfig-paths")?)?));
        }
        let base = settings.base_url.clone().unwrap_or_else(|| folder.into());
        settings.paths = Some(Rc::new(Paths { base, heads }));
        settings.unread.paths = false;
    }
    if let Some(value) = options.get("rootDirs") {
        let dirs = short(strings(Some(value), "tsconfig-root-dirs")?)?;
        settings.root_dirs = Some(Rc::new(dirs.iter().filter_map(|dir| place(dir)).collect()));
    }
    if let Some(value) = options.get("moduleSuffixes") {
        settings.suffixes = Some(Rc::new(short(strings(Some(value), "tsconfig-module-suffixes")?)?));
        settings.unread.suffixes = false;
    }
    let text = |key: &str| options.get(key).and_then(Value::as_str).map(str::to_owned);
    settings.jsx = text("jsx").or(settings.jsx);
    settings.jsx_source = text("jsxImportSource").or(settings.jsx_source);
    Ok(settings)
}

/// The `folders` that the `patterns` of the package in `root` name, and where the patterns start that nobody can read.
fn select<'f>(root: &str, folders: &BTreeSet<&'f str>, patterns: &[String]) -> Result<(Vec<&'f str>, Vec<String>), Broken> {
    let (mut wanted, mut left_out, mut unread) = (Vec::new(), Vec::new(), Vec::new());
    for pattern in patterns {
        let left = pattern.strip_prefix('!').filter(|rest| !rest.starts_with('('));
        let operand = left.unwrap_or(pattern);
        let operand = operand.strip_prefix("./").unwrap_or(operand).trim_end_matches('/');
        // A list may lead up, but not out of the repository.
        let place = |name: &str| join(root, name).filter(|_| !name.is_empty() && !name.starts_with('/')).ok_or("workspace-pattern");
        match expand(operand).filter(|_| !operand.contains(['\\', '[', ']'])) {
            Some(names) => {
                let list = if left.is_some() { &mut left_out } else { &mut wanted };
                for name in names {
                    list.push(place(&name)?);
                }
            }
            // What it leaves out stays a member, as nobody can tell.
            None if left.is_some() => {}
            None => {
                let end = operand.find(['*', '?', '[', '{', '}', '(', '\\']).unwrap_or(operand.len());
                let start = operand[..end].rsplit_once('/').map_or("", |(start, _)| start);
                unread.push(if start.is_empty() { root.into() } else { place(start)? });
            }
        }
    }
    let is_member = |folder: &str| folder != root && matches_posix_glob(folder, &wanted) && !matches_posix_glob(folder, &left_out);
    Ok((folders.iter().filter(|folder| is_member(folder)).copied().collect(), unread))
}

/// Writes out `{a,b}`, `@(a|b)` and `?(a|b)`. `None` for one in another and for forms that not every program reads alike.
fn expand(pattern: &str) -> Option<Vec<String>> {
    let mut done = vec![String::new()];
    let mut rest = pattern;
    let is_open = |rest: &str, at: usize| matches!(rest.as_bytes()[at], b'{' | b'}') || rest[at..].starts_with('(') && rest[..at].ends_with(['@', '?', '!', '*', '+']);
    while let Some(open) = rest.match_indices(['{', '}', '(']).map(|(at, _)| at).find(|&at| is_open(rest, at)) {
        let is_brace = !rest[open..].starts_with('(');
        let (before, sign) = if is_brace { (&rest[..open], "") } else { rest[..open].split_at(open - 1) };
        if !matches!(sign, "" | "@" | "?") {
            return None;
        }
        let (choices, after) = rest[open + 1..].split_once(if is_brace { '}' } else { ')' }).filter(|_| !rest[open..].starts_with('}'))?;
        let mut choices: Vec<_> = choices.split(if is_brace { ',' } else { '|' }).collect();
        let is_plain = choices.len() > usize::from(is_brace) && choices.iter().all(|choice| !choice.is_empty() && !choice.contains(['{', '(']));
        choices.extend((sign == "?").then_some(""));
        if !is_plain || done.len() * choices.len() > MAX_CANDIDATES {
            return None;
        }
        done = done.iter().flat_map(|head| choices.iter().map(move |choice| format!("{head}{before}{choice}"))).collect();
        rest = after;
    }
    done.iter_mut().for_each(|name| name.push_str(rest));
    Some(done)
}

/// The list `packages` of pnpm. `None` is anything else that YAML allows, so nobody knows the members.
fn pnpm_patterns(text: &str) -> Result<Option<Vec<String>>, Broken> {
    let is_key = |line: &&str| line.strip_prefix("packages").is_some_and(|rest| rest.trim_start().starts_with(':'));
    let is_empty = |line: &str| line.trim_start().is_empty() || line.trim_start().starts_with('#');
    let mut lines = text.split('\n').skip_while(|line| !is_key(line));
    let Some(first) = lines.next() else {
        // pnpm keeps other settings in this file too.
        return Ok((!text.contains("packages")).then(Vec::new));
    };
    let list: Vec<&str> = lines.clone().take_while(|line| is_empty(line) || line.starts_with([' ', '\t', '-', ']'])).collect();
    if lines.any(|line| is_key(&line)) {
        return Err("manifest-duplicate-key".into());
    }
    let list = format!("{}\n{}", first.split_once(':').map_or("", |(_, rest)| rest), list.join("\n"));
    let mut rest = yaml_space(&list);
    let mut patterns = Vec::new();
    let flow = rest.starts_with('[');
    if flow {
        rest = yaml_space(&rest[1..]);
    }
    loop {
        if flow && rest.is_empty() {
            return Err("pnpm-workspace-syntax".into());
        }
        if let Some(after) = rest.strip_prefix(']').filter(|_| flow) {
            return Ok(yaml_space(after).is_empty().then_some(patterns));
        }
        if rest.is_empty() {
            return Ok(Some(patterns));
        }
        if !flow {
            let Some(item) = rest.strip_prefix("- ") else { return Ok(None) };
            rest = item.trim_start_matches(' ');
        }
        let Some((pattern, after)) = yaml_text(rest, flow) else { return Ok(None) };
        patterns.push(pattern);
        rest = yaml_space(after);
        if flow && !rest.is_empty() && !rest.starts_with(']') {
            let Some(after) = rest.strip_prefix(',') else { return Ok(None) };
            rest = yaml_space(after);
        }
    }
}

/// `text` behind spaces, line ends and comments.
fn yaml_space(text: &str) -> &str {
    let mut rest = text.trim_start();
    while rest.starts_with('#') {
        rest = rest.split_once('\n').map_or("", |(_, next)| next).trim_start();
    }
    rest
}

/// One text at the start, and what follows it.
fn yaml_text(text: &str, flow: bool) -> Option<(String, &str)> {
    if let Some(inner) = text.strip_prefix('\'') {
        let mut end = inner.find('\'')?;
        while inner[end + 1..].starts_with('\'') {
            end += 2 + inner[end + 2..].find('\'')?;
        }
        return Some((inner[..end].replace("''", "'"), &inner[end + 1..]));
    }
    if text.starts_with('"') {
        let mut texts = serde_json::Deserializer::from_str(text).into_iter::<String>();
        let value = texts.next()?.ok()?;
        return Some((value, &text[texts.byte_offset()..]));
    }
    let line = text.split('\n').next()?;
    let stop = if flow { line.find([',', ']']) } else { None };
    let end = [stop, line.find(" #")].into_iter().flatten().min().unwrap_or(line.len());
    let plain = line[..end].trim_end();
    let is_plain = !plain.is_empty() && !plain.starts_with(['&', '*', '!', '>', '|', '[', '{', ':', '?', '%', '@', '`']) && !plain.contains(": ");
    is_plain.then(|| (plain.into(), &text[end..]))
}

/// The settings file that a name in `extends` stands for: the file of that name, or else the one with `.json` behind it.
fn options_file(path: String, is_there: impl Fn(&str) -> bool) -> Option<String> {
    [path.clone(), path + ".json"].into_iter().find(|path| is_there(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_workspace_names_its_folders_or_says_that_it_cannot() {
        let folders = ["packages/core", "packages/ui", "packages/extra", "sdk/x"].into();
        let select = |pattern: &str| select("", &folders, &[pattern.into(), "!packages/ui".into()]).unwrap();
        assert_eq!(select("packages/{core,ui}"), (vec!["packages/core"], vec![]));
        assert_eq!(select("packages/@(core|ui)"), (vec!["packages/core"], vec![]));
        assert_eq!(select("{sdk,packages}/?(ui|extra|x)"), (vec!["packages/extra", "sdk/x"], vec![]));
        assert_eq!(select("./packages/*/"), (vec!["packages/core", "packages/extra"], vec![]));
        for unknown in ["{core,{ui,extra}}", "{core,ui", "core}", "{core}", "@(core|(ui))", "@(core", "!(extra)", "+(core)", "{[^x]*,ui}", "[a-z]*"] {
            assert_eq!(select(&format!("packages/{unknown}")), (vec![], vec!["packages".to_owned()]), "{unknown}");
        }
        assert_eq!(super::select("packages/core", &folders, &["../../sdk/*".into()]).unwrap(), (vec!["sdk/x"], vec![]));
        assert_eq!(select("[p]*/core"), (vec![], vec![String::new()]));
        // Nobody can tell what is left out, so it stays.
        assert_eq!(super::select("", &folders, &["sdk/*".into(), "!sdk/[x]".into()]).unwrap(), (vec!["sdk/x"], vec![]));
        for outside in ["../x", "a/../../b", "/x", ""] {
            assert!(super::select("", &folders, &[outside.into()]).is_err(), "{outside}");
        }
    }

    #[test]
    fn pnpm_lists_are_read_and_the_rest_of_yaml_is_unknown() {
        for (text, expected) in [
            ("packages: # list\n  - 'modules/*'\n  - \"!modules/no\"  # omit\n", Some(vec!["modules/*", "!modules/no"])),
            ("packages: ['modules/*', a/b, \"c\",]\n", Some(vec!["modules/*", "a/b", "c"])),
            ("packages: [\n  a, # b\n  'it''s'\n]\nother: 1\n", Some(vec!["a", "it's"])),
            ("a: 1\npackages:\n- x/*\n- y # z\nb:\n  - no\n", Some(vec!["x/*", "y"])),
            ("# nothing\n\n", Some(vec![])),
            ("packages:\n", Some(vec![])),
            ("catalog: {}\nminimumReleaseAge: 1440\n", Some(vec![])),
            ("\"packages\": [a]\n", None),
            ("packages: *all\n", None),
            ("packages:\n  - &a x\n", None),
            ("packages:\n  - a: b\n", None),
            ("packages: a\n", None),
        ] {
            let read = pnpm_patterns(text).unwrap();
            assert_eq!(read, expected.map(|list| list.iter().map(|s| s.to_string()).collect()), "{text}");
        }
        assert_eq!(pnpm_patterns("packages: [a").unwrap_err().cause, "pnpm-workspace-syntax");
        assert_eq!(pnpm_patterns("packages: []\npackages: []").unwrap_err().cause, "manifest-duplicate-key");
    }
}
