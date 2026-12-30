//! Cargo targets have separate module trees, including independent binary roots.
use super::{ctx::Ctx, layout::*, links::Links};
use crate::{
    facts_types::{FileFacts, FileRole, ImportFact, ImportScope, LangDialect as D},
    graph::{Reference, Rule, invalid},
    types::FenceResult,
};
use manifests::{Manifests, Owner, beside};
use names::{Names, Uses, layer_regions};
use redirects::Redirects;
use std::{cell::RefCell, collections::{BTreeMap, BTreeSet}};
mod manifests;
mod names;
mod origin;
mod redirects;
mod selectors;
mod vendored;

#[derive(Default)]
struct Declaration {
    targets: BTreeSet<String>,
    /// `None` lies outside the repository.
    folders: BTreeSet<Option<String>>,
    /// The files that some targets take through a link.
    linked: BTreeSet<String>,
}

#[derive(Default)]
struct Tree {
    /// The files of each module, also those that nobody has read.
    nodes: BTreeMap<Module, BTreeSet<String>>,
    mounts: BTreeMap<String, BTreeMap<u32, BTreeSet<Module>>>,
    declarations: BTreeMap<String, BTreeMap<usize, Declaration>>,
    /// The modules whose file is behind a link, with each path of the file. Nobody reads what is in them.
    hidden: BTreeMap<Module, BTreeSet<String>>,
    /// Whether a walk through the code alone met a file of tests.
    met_tests: bool,
}

struct Visit<'a> {
    file: &'a FileFacts,
    node: String,
    region: u32,
    /// Where `#[path]` and a plain `mod` look for files. `None` lies outside the repository.
    folder: Option<String>,
    base: Option<String>,
    ancestors: BTreeSet<&'a str>,
}

fn child_node(node: &str, name: &str) -> String {
    if node == "crate" {
        name.into()
    } else {
        format!("{node}::{name}")
    }
}

/// The files that a `mod` line can mean, each with the folder of its modules and whether an attribute names it, and any
/// unnormalised paths that cross a link before `..` can hide it. Such a path keeps its normalised file only where the link
/// leads there, as to a folder beside it, since an unused file of that name is not the module.
fn module_files(
    parent: &Visit<'_>,
    decl: &ImportFact,
    production: bool,
    links: Option<&Links<'_>>,
) -> (BTreeSet<(String, String, bool)>, BTreeSet<String>) {
    let mut candidates = BTreeSet::new();
    let mut linked = BTreeSet::new();
    for attr in &decl.kind.paths {
        let Some(folder) = parent.folder.as_deref() else { continue };
        let raw = join_raw(folder, &attr.path).filter(|raw| links.is_some_and(|links| links.lead(raw)));
        if let Some(path) = join(folder, &attr.path)
            && raw.as_ref().is_none_or(|raw| links.is_some_and(|links| *links.real(raw) == *path))
        {
            let base = split(&path).0.to_owned();
            candidates.insert((path, base, true));
        }
        linked.extend(raw);
    }
    if decl.kind.paths.iter().all(|p| p.conditional) {
        if let Some(base) = parent.base.as_deref()
            && links.is_some_and(|links| links.lead(base))
            && let Some(raw) = join_raw(base, &decl.raw_spec)
        {
            linked.insert(format!("{raw}.rs"));
            linked.insert(format!("{raw}/mod.rs"));
        } else if let Some(sub) = parent.base.as_ref().and_then(|base| join(base, &decl.raw_spec)) {
            // The layer rules take each `mod.rs` for the file of its folder, also that of a module with the name `mod`.
            let is_folder = !production && decl.raw_spec == "mod";
            let below = if is_folder { split(&sub).0 } else { &sub };
            candidates.insert((format!("{sub}.rs"), below.to_owned(), false));
            candidates.insert((format!("{sub}/mod.rs"), sub, false));
        }
    }
    (candidates, linked)
}

/// For one crate. `#[path]` can mount a shared file once per way to it, so 2^depth times.
const MAX_MOUNTS: usize = 65_536;

impl Tree {
    /// Adds a module whose file is behind a link. It has no file here, and without it a name in it would seem to be one of
    /// the module around it.
    fn hide(&mut self, module: &Module, path: &str) {
        self.nodes.entry(module.clone()).or_default();
        self.hidden.entry(module.clone()).or_default().insert(path.to_owned());
    }

    /// Mounts the file `root` as a crate, with all modules below it. `listed` has the files that can own a module although
    /// nobody has read them, and `links` leads to more.
    fn walk(
        &mut self,
        group: &BTreeMap<&str, &FileFacts>,
        pkg: &str,
        root: &str,
        production: bool,
        listed: &BTreeMap<String, u32>,
        links: Option<&Links<'_>>,
    ) -> FenceResult<usize> {
        let file = group[root];
        let mut pending = vec![Visit {
            file,
            node: "crate".into(),
            region: 0,
            folder: Some(split(root).0.into()),
            base: Some(split(root).0.into()),
            ancestors: BTreeSet::from([file.raw_path.as_str()]),
        }];
        let mut seen = BTreeSet::new();
        let mut missing = BTreeSet::new();
        // The imports of each file by region, so that many modules in one file are read once.
        let mut regions: BTreeMap<&str, BTreeMap<u32, Vec<usize>>> = BTreeMap::new();
        while let Some(parent) = pending.pop() {
            let path = &parent.file.raw_path;
            if !seen.insert((
                parent.node.clone(),
                path,
                parent.region,
                parent.folder.clone(),
                parent.base.clone(),
            )) {
                continue;
            }
            if seen.len() > MAX_MOUNTS {
                return Err(invalid(format!(
                    "module tree of `{root}` has more than {MAX_MOUNTS} entries; mount shared `#[path]` files once"
                )));
            }
            let module = (pkg.to_owned(), parent.node.clone());
            // A `#[path]` that leaves the repository gives its module no place.
            if production || parent.base.is_some() {
                self.nodes.entry(module.clone()).or_default().insert(path.clone());
            }
            self.mounts
                .entry(path.clone())
                .or_default()
                .entry(parent.region)
                .or_default()
                .insert(module);
            let by_region = regions.entry(path).or_insert_with(|| {
                let mut by_region: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
                let of_layers = if production { Vec::new() } else { layer_regions(parent.file) };
                for (ordinal, decl) in parent.file.imports.iter().enumerate() {
                    let region = of_layers.get(ordinal).copied().unwrap_or(decl.kind.region);
                    by_region.entry(region).or_default().push(ordinal);
                }
                by_region
            });
            for &ordinal in by_region.get(&parent.region).into_iter().flatten() {
                let decl = &parent.file.imports[ordinal];
                if production && decl.scope() != ImportScope::Module
                    || !production && decl.kind.graph_only
                {
                    continue;
                }
                if !matches!(decl.kind.as_str(), "mod" | "inline") {
                    continue;
                }
                let node = child_node(&parent.node, &decl.raw_spec);
                if decl.kind == "inline" {
                    let below = |dir: &Option<String>, path: &str| {
                        let dir = dir.as_deref()?;
                        if let Some(raw) = join_raw(dir, path) && links.is_some_and(|links| links.lead(&raw)) {
                            return Some(raw);
                        }
                        join(dir, path)
                    };
                    let mut dirs: BTreeSet<_> =
                        decl.kind.paths.iter().map(|p| below(&parent.folder, &p.path)).collect();
                    if decl.kind.paths.iter().all(|p| p.conditional) {
                        dirs.insert(below(&parent.base, &decl.raw_spec));
                    }
                    for dir in dirs {
                        pending.push(Visit {
                            file: parent.file,
                            node: node.clone(),
                            region: ordinal as u32 + 1,
                            folder: dir.clone(),
                            base: dir,
                            ancestors: parent.ancestors.clone(),
                        });
                    }
                    continue;
                }
                missing.insert((pkg.to_owned(), node.clone()));
                let mut declaration = (!production).then(|| {
                    let entry = self
                        .declarations
                        .entry(path.clone())
                        .or_default()
                        .entry(ordinal)
                        .or_default();
                    entry.folders.insert(parent.folder.clone());
                    entry
                });
                let (files, mut linked) = module_files(&parent, decl, production, links);
                // Some targets can take the file of an attribute and others the one beside it, so neither stands for the other.
                let has_default = files.iter().any(|(path, _, is_named)| !is_named && listed.contains_key(path));
                let is_open = |(path, _, is_named): &&(String, String, bool)| !listed.contains_key(path) && (*is_named || !has_default);
                let places = files.iter().filter(is_open).map(|(path, ..)| path.clone()).collect::<Vec<_>>();
                for (path, base, _) in files {
                    if let Some(entry) = &mut declaration && (listed.contains_key(&path) || group.contains_key(path.as_str())) {
                        entry.targets.insert(path.clone());
                        // Its file is an owner of the declaration, but no name leads to a module in a block or in the body of a macro.
                        if decl.kind.in_block {
                            continue;
                        }
                    }
                    let Some(&file) = group.get(path.as_str()) else {
                        if !production && listed.contains_key(&path) {
                            self.nodes.entry((pkg.to_owned(), node.clone())).or_default().insert(path);
                        }
                        continue;
                    };
                    if production && file.role != FileRole::Production {
                        self.met_tests = true;
                        continue;
                    }
                    let mut ancestors = parent.ancestors.clone();
                    if !ancestors.insert(file.raw_path.as_str()) {
                        continue;
                    }
                    pending.push(Visit {
                        file,
                        node: node.clone(),
                        region: 0,
                        folder: Some(split(&path).0.into()),
                        base: Some(base),
                        ancestors,
                    });
                }
                let module = (pkg.to_owned(), node);
                linked.extend(places.into_iter().filter(|path| links.is_some_and(|links| links.lead(path))));
                for place in linked {
                    if !decl.kind.in_block {
                        self.hide(&module, &place);
                    }
                    self.declarations.entry(path.clone()).or_default().entry(ordinal).or_default().linked.insert(place);
                }
            }
        }
        Ok(missing.iter().filter(|m| !self.nodes.contains_key(*m)).count())
    }

    fn owners(&self, path: &str, region: u32) -> impl Iterator<Item = &Module> {
        self.mounts
            .get(path)
            .and_then(|regions| regions.get(&region))
            .into_iter()
            .flatten()
    }

    /// The last module on the path, and the names behind it.
    fn reach<'a>(&self, (pkg, node): &Module, spec: &'a str) -> Option<(Module, Vec<&'a str>)> {
        let mut parts = spec.split("::").peekable();
        let mut base = node.clone();
        match parts.peek()? {
            &"crate" => {
                parts.next();
                base = "crate".into();
            }
            &"self" => {
                parts.next();
            }
            &"super" => {
                while parts.next_if_eq(&"super").is_some() {
                    // Nothing lies above the root, so a path with more of them stays there.
                    if base == "crate" {
                        break;
                    }
                    base = base.rsplit_once("::").map_or("crate", |s| s.0).into();
                }
            }
            first if !self.nodes.contains_key(&(pkg.clone(), child_node(node, first))) => return None,
            _ => {}
        }
        Some(self.descend(pkg, base, parts.collect()))
    }

    fn descend<'a>(&self, pkg: &str, base: String, mut parts: Vec<&'a str>) -> (Module, Vec<&'a str>) {
        let mut resolved = (pkg.to_owned(), base);
        let mut known = 0;
        for part in &parts {
            let child = (pkg.to_owned(), child_node(&resolved.1, part));
            if !self.nodes.contains_key(&child) {
                break;
            }
            resolved = child;
            known += 1;
        }
        parts.drain(..known);
        (resolved, parts)
    }
}

/// Whether one module is the other or stands in it. Only those see what is not public there.
fn is_inside(module: &Module, other: &Module) -> bool {
    module.0 == other.0 && (other.1 == "crate" || module.1 == other.1 || module.1.starts_with(&format!("{}::", other.1)))
}

/// The files that a target of Cargo compiles, with its tests or without them: its root and the modules below it. Also how
/// many modules have no file here, and whether there can be more files with its tests.
pub(super) fn compiled_files(group: &BTreeMap<&str, &FileFacts>, root: &str, with_tests: bool) -> FenceResult<(impl Iterator<Item = String> + use<>, usize, bool)> {
    let mut tree = Tree::default();
    let mut missing = 0;
    if group[root].imports.iter().any(|import| matches!(import.kind.as_str(), "mod" | "inline")) {
        missing = tree.walk(group, "", root, !with_tests, &BTreeMap::new(), None)?;
    } else {
        tree.mounts.insert(root.to_owned(), BTreeMap::new());
    }
    let names_tests = |path: &String| group[path.as_str()].imports.iter().any(|import| import.kind == "mod" && import.scope() != ImportScope::Module);
    let has_more = !with_tests && (tree.met_tests || tree.mounts.keys().any(names_tests));
    Ok((tree.mounts.into_keys(), missing, has_more))
}

fn is_standard(name: &str) -> bool {
    matches!(name, "std" | "core" | "alloc" | "proc_macro")
}

fn names_after(spec: &str, skip: usize) -> Vec<&str> {
    spec.split("::").skip(skip).collect()
}

/// The tag of `src/main.rs` where it is a program only for Cargo: one that is listed without a path, while the search for
/// programs is off.
const ONLY_CARGO: &str = "main";

// Layer checks see all Cargo targets, including independent integration
// tests and build scripts. These roots never join the production graph.
pub(super) fn layer_roots<T>(
    dir: &str,
    doc: &toml::Table,
    pkg: &toml::Value,
    group: &BTreeMap<&str, T>,
) -> BTreeMap<String, String> {
    let mut roots: BTreeMap<String, String> = BTreeMap::new();
    let enabled = |key: &str| pkg.get(key).and_then(toml::Value::as_bool) != Some(false);
    if doc.contains_key("lib") || enabled("autolib") {
        let lib = doc
            .get("lib")
            .and_then(|t| t.get("path"))
            .and_then(toml::Value::as_str);
        roots.insert("lib".into(), lib.unwrap_or("src/lib.rs").into());
    }
    if enabled("build") {
        let build = pkg
            .get("build")
            .and_then(toml::Value::as_str)
            .unwrap_or("build.rs");
        roots.insert("build".into(), build.into());
    }
    for (kind, folder, auto) in [
        ("bin", "src/bin/", "autobins"),
        ("test", "tests/", "autotests"),
        ("bench", "benches/", "autobenches"),
        ("example", "examples/", "autoexamples"),
    ] {
        let mut conventional = BTreeMap::new();
        let prefix = join(dir, folder).unwrap_or_default() + "/";
        for (&path, _) in group.range(prefix.as_str()..) {
            let Some(rel) = path.strip_prefix(&prefix) else {
                break;
            };
            let (sub, file) = split(rel);
            if !file.to_ascii_lowercase().ends_with(".rs") {
                continue;
            }
            if sub.is_empty() {
                conventional.insert(stem(file), format!("{folder}{file}"));
            } else if !sub.contains('/') && file == "main.rs" {
                conventional
                    .entry(sub)
                    .or_insert_with(|| format!("{folder}{rel}"));
            }
        }
        let package = pkg.get("name").and_then(toml::Value::as_str).filter(|_| kind == "bin");
        if enabled(auto) {
            roots.extend(package.map(|name| (format!("bin/{name}"), "src/main.rs".into())));
            for (name, path) in &conventional {
                roots.insert(format!("{kind}/{name}"), path.clone());
            }
        }
        for target in doc
            .get(kind)
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(name) = target.get("name").and_then(toml::Value::as_str) else {
                continue;
            };
            let listed = target
                .get("path")
                .and_then(toml::Value::as_str)
                .filter(|path| !path.is_empty());
            let tag = format!("{kind}/{name}");
            if let Some(path) = listed.or_else(|| conventional.get(name).map(String::as_str)) {
                roots.insert(tag, path.into());
            } else if package == Some(name) && !roots.contains_key(&tag) {
                roots.insert(ONLY_CARGO.into(), "src/main.rs".into());
            }
        }
    }
    roots
        .into_iter()
        .filter_map(|(tag, path)| {
            let path = join(dir, &path)?;
            group.contains_key(path.as_str())
                .then_some((format!("{dir}::{tag}"), path))
        })
        .collect()
}

// All targets of one manifest share its library name and dependency bindings.
struct LayerPackage {
    lib_name: String,
    lib: String,
    dependencies: BTreeSet<String>,
}

/// Whom one import can name, in every module that its file is.
#[derive(Default)]
struct Owners {
    paths: BTreeSet<String>,
    externals: BTreeSet<String>,
    /// There is a module in which nothing explains it.
    is_unknown: bool,
    /// The links on the way.
    met: BTreeSet<String>,
    /// The paths behind such a link that name a file, the last of each way.
    behind: BTreeSet<String>,
}

/// What a manifest says about its library and its programs.
struct Targets {
    explicit: BTreeMap<String, String>,
    package: String,
    lib: bool,
    bins: bool,
    /// Programs that are listed without a path. Cargo looks for them in the usual places.
    listed: BTreeSet<String>,
}

impl Default for Targets {
    fn default() -> Self {
        Self { explicit: BTreeMap::new(), package: String::new(), lib: true, bins: true, listed: BTreeSet::new() }
    }
}

impl Targets {
    fn of(doc: &toml::Table, package: Option<&toml::Value>) -> Self {
        let allowed = |key: &str| package.and_then(|p| p.get(key)).and_then(toml::Value::as_bool) != Some(false);
        let name = |v: &toml::Value| v.get("name").and_then(toml::Value::as_str).map(str::to_string);
        let bins = doc.get("bin").and_then(toml::Value::as_array);
        Self {
            explicit: BTreeMap::new(),
            package: package.and_then(name).unwrap_or_default(),
            lib: doc.contains_key("lib") || allowed("autolib"),
            bins: allowed("autobins"),
            listed: bins.into_iter().flatten().filter_map(name).collect(),
        }
    }

    /// Whether Cargo takes the file in the usual place of a target for it.
    fn discovers(&self, tag: &str) -> bool {
        match tag.strip_prefix("bin/") {
            Some(name) => self.bins || self.listed.contains(name),
            None if tag == "main" => self.bins || self.listed.contains(&self.package),
            None => self.lib,
        }
    }
}

type PublicOrigins = (BTreeMap<String, Option<BTreeSet<(Module, String)>>>, BTreeSet<Module>);

#[derive(Default)]
pub(super) struct Layout<'a> {
    production: Tree,
    layers: Tree,
    target_manifests: BTreeMap<String, String>,
    /// The files below an `ONLY_CARGO` root. For the layer rules no crate mounts them.
    only_cargo: Tree,
    packages: BTreeMap<String, LayerPackage>,
    names: Names<'a>,
    public_origins: RefCell<BTreeMap<(Module, bool), PublicOrigins>>,
    /// What `passes` has found.
    passes: RefCell<BTreeMap<Module, BTreeSet<Module>>>,
    manifests: Manifests,
    /// The packages that compile a file as the root of a target.
    roots: BTreeMap<String, BTreeSet<String>>,
    /// `None` where no rule for imports asks for Rust.
    links: Option<Links<'a>>,
    /// The listing of the repository, where `links` is there.
    listing: Option<&'a super::ctx::Listing>,
    rules: &'a [Rule],
}
impl<'a> Layout<'a> {
    /// Refuses rules that select sources of a package but not its manifest.
    pub fn check_selectors(&self, listed: &BTreeMap<String, u32>, rules: &[Rule]) -> FenceResult<()> {
        selectors::check(&self.manifests, &self.roots, listed, rules)
    }

    pub fn new(
        ctx: Ctx<'a>,
        sources: &Sources,
        out: &mut Resolution,
        refs: Option<&mut Vec<Reference>>,
    ) -> FenceResult<Self> {
        let files = ctx.files;
        let mut layout = Self::default();
        let index = if refs.is_some() { Manifests::of(sources, &mut out.layer_errors) } else { Manifests::default() };
        let mut manifests = BTreeMap::new();
        let mut inventory = BTreeMap::new();
        if refs.is_some() {
            for f in files
                .iter()
                .filter(|f| f.dialect == D::Rust && f.role != FileRole::Manifest)
            {
                inventory.insert(f.raw_path.as_str(), f);
            }
        }
        files.iter().filter(|f| f.dialect == D::Rust && f.role != FileRole::Manifest).for_each(|f| layout.names.add(f));
        let mut groups = BTreeMap::<_, BTreeMap<_, _>>::new();
        for f in files.iter().filter(|f| f.role == FileRole::Manifest) {
            let dir = split(&f.raw_path).0;
            // Without layer rules a manifest with a mistake counts as an empty one, and the gate check names it.
            let text = sources.get(&f.raw_path).and_then(|b| str::from_utf8(b).ok()).unwrap_or("");
            let doc = toml::from_str::<toml::Table>(text).unwrap_or_default();
            let package = manifests::package(&doc);
            if doc.contains_key("workspace") && package.is_none()
                && !doc.contains_key("lib") && !doc.contains_key("bin")
            {
                continue;
            }
            let mut targets = Targets::of(&doc, package);
            let field = |v: &toml::Value, k: &str| v.get(k).and_then(toml::Value::as_str).map(str::to_string);
            if let Some(path) = doc.get("lib").and_then(|v| field(v, "path")) {
                targets.explicit.insert("lib".to_string(), path);
            }
            if let Some(bins) = doc.get("bin").and_then(|v| v.as_array()) {
                for bin in bins {
                    if let Some(path) = field(bin, "path") {
                        let tag = field(bin, "name").unwrap_or_else(|| stem(split(&path).1).into());
                        targets.explicit.insert(format!("bin/{tag}"), path);
                    }
                }
            }
            out.modules.insert(
                f.raw_path.clone(),
                vec![(format!("rust:{dir}"), "manifest".into())],
            );
            manifests.insert(dir, targets);
        }
        if let Some(refs) = refs {
            let links = Links::new(&ctx.listing.links);
            let listed: BTreeMap<&str, ()> = ctx.listing.files.keys().chain(ctx.listing.links.keys()).map(|path| (path.as_str(), ())).collect();
            for path in index.packages.keys() {
                let (dir, manifest) = (split(path).0, &index.docs[path]);
                let Some(package) = manifests::package(&manifest.doc) else { continue };
                layout.packages.insert(path.clone(), LayerPackage {
                    lib_name: manifest.lib_name().unwrap_or_default(),
                    lib: format!("{dir}::lib"),
                    dependencies: BTreeSet::new(),
                });
                for (target, root) in layer_roots(dir, &manifest.doc, package, &listed) {
                    let tree = if target[dir.len() + 2..] == *ONLY_CARGO { &mut layout.only_cargo } else { &mut layout.layers };
                    if inventory.contains_key(root.as_str()) {
                        layout.target_manifests.insert(target.clone(), path.clone());
                        tree.walk(&inventory, &target, &root, false, &ctx.listing.files, Some(&links))?;
                    } else {
                        let module = (target, "crate".into());
                        if links.lead(&root) {
                            tree.hide(&module, &root);
                        }
                        tree.nodes.entry(module).or_default().insert(root.clone());
                    }
                    layout.roots.entry(root).or_default().insert(path.clone());
                }
            }
            layout.layers.nodes.append(&mut layout.only_cargo.nodes);
            layout.layers.hidden.append(&mut layout.only_cargo.hidden);
            let redirects = Redirects::of(ctx.read, &ctx.listing.links, &index, &mut out.layer_errors)?;
            references(&index, &redirects, &ctx.cfg.forbid, refs, &mut layout.packages, out)?;
            layout.manifests = index;
            layout.links = Some(links);
            layout.listing = Some(ctx.listing);
            layout.rules = &ctx.cfg.forbid;
        }
        for f in files
            .iter()
            .filter(|f| f.dialect == D::Rust && f.role != FileRole::Manifest)
        {
            let p = f.raw_path.as_str();
            let mut dir = split(p).0;
            while !dir.is_empty() && !manifests.contains_key(dir) {
                dir = split(dir).0;
            }
            // Match _location / _crate_of. Without a manifest or src/
            // marker the first directory names the crate, but the inner
            // module path still includes that directory.
            let (dir, inner) = if manifests.contains_key(dir) {
                (dir, if dir.is_empty() { p } else { &p[dir.len() + 1..] })
            } else if p.starts_with("src/") {
                ("", p)
            } else if let Some((prefix, _)) = p.split_once("/src/") {
                (prefix, &p[prefix.len() + 1..])
            } else {
                (top(p), p)
            };
            let key = if dir.is_empty() { "root" } else { dir };
            out.suppression_packages.insert(p.into(), format!("rust:{key}"));
            groups.entry(dir).or_default().insert(inner, f);
        }
        for (dir, group) in groups {
            let targets = manifests.remove(dir).unwrap_or_default();
            // `./src/app.rs` and `src/app.rs` are one file.
            let mut roots: BTreeMap<String, String> =
                targets.explicit.iter().filter_map(|(tag, path)| Some((tag.clone(), join("", path)?))).collect();
            let prefix = if !roots.is_empty()
                || group.contains_key("src/lib.rs")
                || group.contains_key("src/main.rs")
                || group.keys().any(|p| p.starts_with("src/bin/"))
            {
                "src/"
            } else {
                ""
            };
            for &path in group.keys() {
                let Some(s) = path.strip_prefix(prefix) else {
                    continue;
                };
                let tag = match s.split('/').collect::<Vec<_>>().as_slice() {
                    ["lib.rs"] => "lib".into(),
                    ["main.rs"] => "main".into(),
                    ["bin", name] => format!("bin/{}", stem(name)),
                    ["bin", name, "main.rs"] => format!("bin/{name}"),
                    _ => continue,
                };
                if targets.discovers(&tag) && !roots.values().any(|v| v == path) {
                    roots.entry(tag).or_insert(path.into());
                }
            }
            roots.retain(|_, p| group.contains_key(p.as_str()));
            // The keys count every target. A crate that has only test sources has no production modules.
            for (tag, path) in roots.iter().filter(|(_, path)| group[path.as_str()].role == FileRole::Production) {
                let key = if dir.is_empty() { "root" } else { dir };
                let pkg = if roots.len() > 1 && tag != "lib" {
                    format!("rust:{key}::{tag}")
                } else {
                    format!("rust:{key}")
                };
                let unresolved = layout.production.walk(&group, &pkg, path, true, &BTreeMap::new(), None)?;
                out.packages.entry(pkg.clone()).or_default().unresolved += unresolved;
            }
        }
        for ((pkg, node), sources) in &layout.production.nodes {
            out.packages
                .entry(pkg.clone())
                .or_default()
                .nodes
                .insert(node.clone());
            for source in sources {
                out.modules
                    .entry(source.clone())
                    .or_default()
                    .push((pkg.clone(), node.clone()));
            }
        }
        Ok(layout)
    }

    /// Adds whom `spec` names in the module `user`, or in a file that is no module of a crate. `is_local` says that a type or a
    /// module around the import has the first name.
    fn add_owners(&self, user: Option<&Module>, spec: &str, is_local: bool, import: &ImportFact, found: &mut Owners) {
        let relative = spec.strip_prefix("::").unwrap_or(spec);
        let is_absolute = relative.len() < spec.len() || import.kind == "extern" && spec != "self";
        let head = relative.split("::").next().unwrap_or_default();
        let package = user.map(|user| &self.packages[&self.target_manifests[&user.0]]);
        let has_child = !is_absolute
            && user.is_some_and(|user| self.layers.nodes.contains_key(&(user.0.clone(), child_node(&user.1, head))));
        let library = package.filter(|package| {
            head == package.lib_name && !has_child && self.layers.nodes.contains_key(&(package.lib.clone(), "crate".into()))
        });
        let module = if let Some(package) = library {
            Some(self.layers.descend(&package.lib, "crate".into(), names_after(relative, 1)))
        } else if !is_absolute && (has_child || matches!(head, "crate" | "self" | "super")) {
            user.and_then(|user| self.layers.reach(user, relative))
        } else {
            // The row of the manifest carries a dependency.
            if !is_local && !package.is_some_and(|package| package.dependencies.contains(head)) {
                if is_standard(head) {
                    found.externals.insert(head.to_owned());
                } else {
                    // A path in the code can begin with any name of an item.
                    found.is_unknown |= import.kind != "path";
                }
            }
            return;
        };
        if let Some((module, names)) = &module {
            self.meet_above(user, module, names, found);
        }
        match module.and_then(|(module, _)| self.layers.nodes.get(&module)) {
            Some(files) => found.paths.extend(files.iter().cloned()),
            None => found.is_unknown = true,
        }
    }

    /// Adds the links on the way to `module` and to the `names` in it. Where some targets take a link for a module above it, that
    /// link is on the way too, but not for a `user` that stands in that module itself.
    fn meet_above(&self, user: Option<&Module>, module: &Module, names: &[&str], found: &mut Owners) {
        let ends = module.1.match_indices("::").map(|(end, _)| end).chain([module.1.len()]);
        for end in ends {
            let above = (module.0.clone(), module.1[..end].to_owned());
            let is_around = user.is_some_and(|user| is_inside(user, &above));
            let Some(places) = self.layers.hidden.get(&above).filter(|_| !is_around) else { continue };
            let below: Vec<_> = module.1[end..].split("::").filter(|name| !name.is_empty()).chain(names.iter().copied()).collect();
            places.iter().for_each(|place| self.meet(&above, place, &below, found));
        }
    }

    /// Adds the links on the way to a hidden `module` with the file `place`, and to the modules below it that `names` can mean.
    fn meet(&self, module: &Module, place: &str, names: &[&str], found: &mut Owners) {
        let (Some(links), Some(listing)) = (&self.links, self.listing) else { return };
        let is_file = |path: &String| listing.files.contains_key(&*links.real(path));
        // A file below is a module only where the one above declares it. Else the name is an item of the one above.
        let declares = |path: &String, name: &str| self.names.get(&links.real(path), 0).is_some_and(|uses| uses.modules.contains(name));
        let mut file = Some(place.to_owned()).filter(is_file);
        let mut last = file.clone();
        found.met.extend(links.met(place));
        let mut below = if module.1 == "crate" || split(place).1 == "mod.rs" { split(place).0 } else { stem(place) }.to_owned();
        for name in names {
            below = beside(&below, name);
            let tried = [".rs", "/mod.rs"].map(|end| format!("{below}{end}"));
            found.met.extend(tried.iter().flat_map(|path| links.met(path)));
            file = file.filter(|file| declares(file, name)).and_then(|_| tried.into_iter().find(is_file));
            last = file.clone().or(last);
        }
        if last.is_none() && links.may_reach(place, listing).is_some() {
            last = Some(place.to_owned());
        }
        found.behind.extend(last);
    }

    fn uses<'b>(&'b self, module: &'b Module) -> impl Iterator<Item = &'b Uses<'a>> {
        let tree = &self.production;
        let files = tree.nodes.get(module).into_iter().flatten();
        files.flat_map(move |file| {
            let regions = tree.mounts.get(file).into_iter().flatten().filter(|(_, modules)| modules.contains(module));
            regions.filter_map(|(region, _)| self.names.get(file, *region))
        })
    }

    /// Whether a glob in `module` can take the name from the module `from`.
    fn is_given(&self, module: &Module, from: &Module, name: &str) -> bool {
        is_inside(module, from) || self.uses(from).any(|uses| {
            uses.items.contains(name) || uses.items.contains("!") || uses.public.contains(name) || !uses.public_globs.is_empty()
        })
    }

    /// The module that defines the name behind `module`, and that name, through each `use` that only passes it on. The name
    /// is empty for a module. `None` if nobody is seen to define it. `user` is the module that asks.
    fn origins(&self, user: &Module, module: &Module, rest: &[&str], seen: &mut BTreeSet<(Module, String)>) -> Option<BTreeSet<(Module, String)>> {
        let own = |name: &str| BTreeSet::from([(module.clone(), name.to_owned())]);
        let Some((name, after)) = rest.split_first() else { return Some(own("")) };
        if seen.is_empty() && after.is_empty() {
            let key = (module.clone(), is_inside(user, module) && self.uses(module).nth(1).is_some());
            if let Some(answer) = self.public_origins.borrow().get(&key).and_then(|(names, _)| names.get(*name)) {
                return answer.clone();
            }
        }
        if seen.len() == MAX_STEPS || !seen.insert((module.clone(), rest.join("::"))) {
            return None;
        }
        let uses: Vec<&Uses> = self.uses(module).collect();
        // A type, a function and a macro can share one name, so an item of the module counts beside one that is passed on.
        let mut found = uses.iter().any(|uses| uses.items.contains(*name)).then(|| own(name));
        let is_inside = is_inside(user, module);
        for target in uses.iter().filter(|uses| is_inside || uses.public.contains(*name)).filter_map(|uses| uses.passed.get(*name)).flatten() {
            let found = found.get_or_insert_default();
            let next = self.production.reach(module, target);
            // A new name can stand for less than it seems, and so can one of another crate or of another `use`.
            if next.is_none() || target.rsplit("::").next() != Some(*name) {
                found.extend(own(name));
            }
            if let Some((next, left)) = next {
                let names = [&left, after].concat();
                found.append(&mut self.origins(module, &next, &names, seen).unwrap_or_else(|| self.open(&next, names[0])));
            }
        }
        if found.is_none() {
            let globs = uses.iter().flat_map(|uses| if is_inside { &uses.passed_globs } else { &uses.public_globs });
            for next in globs.filter_map(|glob| self.production.reach(module, glob)) {
                if next.1.is_empty() && self.is_given(module, &next.0, name) && let Some(origins) = self.origins(module, &next.0, rest, seen) {
                    found.get_or_insert_default().extend(origins);
                }
            }
        }
        if let Some(found) = &mut found && uses.iter().any(|uses| uses.items.contains("!")) {
            found.extend(own(name));
        }
        found
    }

    /// Where a name can stand that nobody is seen to define: in the module, or in one that it opens with a glob.
    fn open(&self, module: &Module, name: &str) -> BTreeSet<(Module, String)> {
        let mut found = BTreeSet::new();
        let mut pending = vec![module.clone()];
        while let Some(module) = pending.pop() {
            if found.insert((module.clone(), name.to_owned())) {
                let globs = self.uses(&module).flat_map(|uses| &uses.passed_globs);
                pending.extend(globs.filter_map(|glob| Some(self.production.reach(&module, glob)?.0)));
            }
        }
        found
    }

    /// The modules that define what a module passes on. Who imports the module itself can need each of them.
    fn passes(&self, module: &Module) -> BTreeSet<Module> {
        if let Some(known) = self.passes.borrow().get(module) {
            return known.clone();
        }
        let (mut opened, mut found, mut pending) = (BTreeSet::new(), BTreeSet::new(), vec![module.clone()]);
        while let Some(next) = pending.pop() {
            if opened.insert(next.clone()) {
                // Only modules with several declarations can mix public and private uses of a public name.
                let key = (next.clone(), is_inside(module, &next) && self.uses(&next).nth(1).is_some());
                if !self.public_origins.borrow().contains_key(&key) {
                    let names = self.uses(&next).flat_map(|uses| &uses.public);
                    let origins = |name: &String| self.origins(module, &next, &[name], &mut BTreeSet::new());
                    let answers: BTreeMap<_, _> = names.map(|name| (name.clone(), origins(name))).collect();
                    let modules = answers.values().flatten().flatten().map(|(module, _)| module.clone()).collect();
                    self.public_origins.borrow_mut().insert(key.clone(), (answers, modules));
                }
                found.extend(self.public_origins.borrow()[&key].1.iter().cloned());
                for uses in self.uses(&next) {
                    pending.extend(uses.public_globs.iter().filter_map(|glob| Some(self.production.reach(&next, glob)?.0)));
                }
            }
        }
        found.extend(opened);
        self.passes.borrow_mut().insert(module.clone(), found.clone());
        found
    }

    /// Whether the code of a file needs what its `pub use` names, or only passes it on.
    fn is_needed(&self, import: &ImportFact, owner: &Module, origins: &BTreeSet<(Module, String)>, said: &[String]) -> bool {
        let uses = |module| self.uses(module);
        let is_said = |word: &str| said.binary_search_by(|said| (**said).cmp(word)).is_ok();
        if !import.kind.alias.is_empty() || uses(owner).any(|uses| uses.items.contains("!")) {
            return true;
        }
        let is_item_said = |(module, item): &(Module, String)| {
            !item.is_empty() && self.uses(module).all(|uses| uses.is_needed(item, said))
        };
        if import.kind.argument.ends_with('*') {
            let is_open = |uses: &Uses| uses.items.iter().any(|item| item.ends_with('!')) || !uses.public_globs.is_empty();
            let words = |uses: &Uses| uses.public.iter().map(String::as_str).chain(uses.items.iter().copied()).filter_map(|name| name.rsplit("::").next()).any(is_said);
            let is_trait_said = |module, name: &String| {
                self.origins(owner, module, &[name], &mut BTreeSet::new()).is_none_or(|origins| origins.iter().any(is_item_said))
            };
            return origins.iter().any(|(module, item)| {
                !item.is_empty()
                    || uses(module).any(|uses| is_open(uses) || words(uses) || uses.public.iter().any(|name| is_trait_said(module, name)))
            });
        }
        import.raw_spec.rsplit("::").next().is_some_and(is_said) || origins.iter().any(is_item_said)
    }

    pub fn reduce(
        &self,
        f: &FileFacts,
        has_path: impl Fn(&str) -> bool,
        offsets: Option<&Vec<u32>>,
        text: &SiteText<'_>,
        out: &mut Resolution,
        refs: Option<&mut Vec<Reference>>,
    ) -> FenceResult<()> {
        let p = &f.raw_path;
        let mut refs = refs;
        let layer_regions = layer_regions(f);
        for (ordinal, i) in f.imports.iter().enumerate() {
            let spec = i.raw_spec.as_str();
            if spec.len() > MAX_OPERAND {
                return Err(invalid("operand-byte-limit"));
            }
            if i.scope() == ImportScope::Module && matches!(i.kind.as_str(), "use" | "path") {
                for owner in self.production.owners(p, i.kind.region) {
                    if let Some((module, rest)) = self.production.reach(owner, spec) {
                        let origins = self.origins(owner, &module, &rest, &mut BTreeSet::new())
                            .unwrap_or_else(|| self.open(&module, rest[0]));
                        let is_passed = i.kind.is_public && !i.kind.in_block && !self.is_needed(i, owner, &origins, &f.names.said);
                        let (pkg, dst) = module;
                        out.rust_paths.entry(pkg.clone()).or_default().link(&owner.1, &dst, (p.clone(), i.line));
                        let graph = out.packages.entry(pkg).or_default();
                        if dst == owner.1 && dst == "crate" && i.kind == "use" && spec.starts_with("crate::")
                        {
                            graph.unresolved += 1;
                        }
                        for (origin, item) in origins.into_iter().filter(|_| !is_passed) {
                            let passes = if item.is_empty() { self.passes(&origin) } else { BTreeSet::new() };
                            for (_, node) in passes.iter().chain([&origin]) {
                                graph.link(&owner.1, node, (p.clone(), i.line));
                            }
                        }
                    }
                }
            }
            let Some(refs) = refs.as_deref_mut() else { continue };
            if i.kind.graph_only {
                continue;
            }
            let offset = offsets.map_or_else(|| text.offset(i, "rust", &mut (0, 0)), |s| s[ordinal] as usize);
            let mut targets = BTreeSet::new();
            let start = refs.len();
            let mut externals = BTreeSet::new();
            let mut local_only = false;
            let mut unknown = false;
            let mut proof = String::new();
            let form = match i.kind.as_str() {
                "include" => {
                    if i.scope() == ImportScope::Include {
                        let met: BTreeSet<_> = join_raw(split(p).0, spec)
                            .into_iter()
                            .flat_map(|raw| self.links.iter().flat_map(move |links| links.met(&raw)))
                            .collect();
                        if let Some(links) = self.links.as_ref().filter(|_| Links::block(&met, self.rules, "rust", p)) {
                            unknown = true;
                            proof = links.proof(&met);
                        } else if let Some(path) = join(split(p).0, spec) {
                            local_only = true;
                            if has_path(&path) {
                                targets.insert(path);
                            }
                        }
                    }
                    "rust-include"
                }
                "mod" => {
                    let declaration = self.layers.declarations.get(p).and_then(|d| d.get(&ordinal));
                    let explicit = i.kind.paths.iter().any(|attr| !attr.conditional);
                    for attr in &i.kind.paths {
                        let folders: Vec<Option<&str>> = match declaration {
                            Some(d) => d.folders.iter().map(Option::as_deref).collect(),
                            None => vec![Some(split(p).0)],
                        };
                        let mut escaped = false;
                        let mut owners = BTreeSet::new();
                        let mut met = BTreeSet::new();
                        for dir in folders {
                            if let Some(raw) = dir.and_then(|dir| join_raw(dir, &attr.path))
                                && let Some(links) = self.links.as_ref()
                            {
                                met.extend(links.met(&raw));
                            }
                            match dir.and_then(|dir| join(dir, &attr.path)) {
                                Some(path) => {
                                    owners.insert(path);
                                }
                                None => escaped = true,
                            }
                        }
                        let owners: Vec<_> = owners.into_iter().filter(|s| has_path(s)).collect();
                        let is_blocked = Links::block(&met, self.rules, "rust", p);
                        let attr_proof = self.links.as_ref().filter(|_| is_blocked).map_or_else(String::new, |links| links.proof(&met));
                        if !explicit {
                            targets.extend(owners.iter().cloned());
                        }
                        refs.push(Reference {
                            source: p.clone(),
                            lang: "rust".into(),
                            operand: attr.path.clone(),
                            site: (i.line, offset, "rust-path".into(), attr_proof),
                            paths: owners,
                            externals: vec![],
                            unknown: escaped || is_blocked,
                            local_only: !escaped && !is_blocked,
                            editor_guard: false,
                            dev: false,
                        });
                        if !attr.conditional {
                            break;
                        }
                    }
                    if explicit {
                        continue;
                    }
                    if let Some(found) = declaration {
                        targets.extend(found.targets.iter().cloned());
                        let links = self.links.as_ref();
                        let met = links.iter().flat_map(|links| found.linked.iter().flat_map(|path| links.met(path))).collect();
                        if let Some(links) = links.filter(|_| !targets.is_empty() && Links::block(&met, self.rules, "rust", p)) {
                            unknown = true;
                            proof = links.proof(&met);
                        }
                    }
                    if targets.is_empty() && i.kind.in_expansion {
                        continue;
                    }
                    local_only = true;
                    "rust-mod"
                }
                "use" | "path" | "extern" => {
                    let mut found = Owners::default();
                    let own = if i.kind.argument.is_empty() { spec } else { &i.kind.argument };
                    let add = |user: Option<&Module>, found: &mut Owners| {
                        let (is_local, meanings) = match user {
                            Some(_) => (i.kind.local_type, &i.kind.meanings),
                            None => (i.kind.local_in_file, &i.kind.meanings_in_file),
                        };
                        for meaning in meanings {
                            self.add_owners(user, &meaning.spec, meaning.is_local, i, found);
                        }
                        if meanings.is_empty() {
                            self.add_owners(user, own, is_local, i, found);
                        }
                    };
                    let mut users = self.layers.owners(p, layer_regions[ordinal]).peekable();
                    if users.peek().is_none() {
                        add(None, &mut found);
                        // An old line `mod a;` only warns there, so a new use of a forbidden `a` has to be seen itself.
                        let mut known = Owners::default();
                        self.only_cargo.owners(p, layer_regions[ordinal]).for_each(|user| add(Some(user), &mut known));
                        found.paths.extend(known.paths);
                    }
                    users.for_each(|user| add(Some(user), &mut found));
                    found.paths.remove(p);
                    let is_blocked = Links::block(&found.met, self.rules, "rust", p);
                    found.is_unknown |= is_blocked;
                    let is_unexplained = !found.is_unknown && found.paths.is_empty() && found.externals.is_empty();
                    if let Some((links, listing)) = self.links.as_ref().zip(self.listing).filter(|_| is_unexplained) {
                        found.paths = found.behind.iter().filter_map(|path| links.forbidden(path, listing, self.rules, "rust", p)).collect();
                    }
                    let is_behind = is_blocked || is_unexplained;
                    if is_unexplained && found.paths.is_empty() {
                        continue;
                    }
                    (targets, externals, unknown) = (found.paths, found.externals, found.is_unknown);
                    if let Some(links) = self.links.as_ref().filter(|_| is_behind) {
                        proof = links.proof(&found.met);
                    }
                    "rust-use"
                }
                _ => continue,
            };
            refs.push(Reference {
                source: p.clone(),
                lang: "rust".into(),
                operand: if i.kind.argument.is_empty() { spec.into() } else { i.kind.argument.clone() },
                site: (i.line, offset, form.into(), proof),
                paths: targets.into_iter().collect(),
                externals: externals.into_iter().collect(),
                unknown,
                local_only,
                editor_guard: false,
                dev: false,
            });
            if form == "rust-mod" {
                // Prefer rust-mod over a conditional rust-path at the same site.
                refs[start..].rotate_right(1);
            }
        }
        Ok(())
    }
}

/// More steps than this from name to name are no answer for one import.
const MAX_STEPS: usize = 256;
/// Bytes of one import.
pub(super) const MAX_OPERAND: usize = 8192;
/// More owners than this for one dependency or one import are no answer.
pub(super) const MAX_OWNERS: usize = 256;

fn references(
    manifests: &Manifests,
    redirects: &Redirects<'_>,
    rules: &[Rule],
    refs: &mut Vec<Reference>,
    packages: &mut BTreeMap<String, LayerPackage>,
    out: &mut Resolution,
) -> FenceResult<()> {
    let errors = &mut out.layer_errors;
    for (source, root) in &manifests.packages {
        let root = root.as_ref().unwrap_or(source);
        let (vendored, unexplained) = redirects.vendored(source, root);
        let mut bindings = BTreeSet::new();
        for row in &manifests.docs[source].rows {
            // Only the owner comes from the workspace. The witness belongs to the key of the member.
            let (owner, dep, fault) = manifests.named(source, row);
            // A name binds only if its row can be read, and a path to the outside of the repository can.
            let is_lost = matches!(&owner, Owner::Unknown(place) if !place.starts_with(['.', '/']));
            if fault.is_none() && !is_lost {
                bindings.insert(row.alias.replace('-', "_"));
            }
            errors.extend(fault.map(|cause| manifests::error(source, cause, Some(row.line), &row.alias)));
            if let Owner::Path(dest) = &owner
                && dep.get("package").is_none()
                && manifests.packages.contains_key(dest)
                && let Some(lib_name) = manifests.docs[dest].lib_name()
            {
                bindings.insert(lib_name);
            }
            let mut owners = BTreeSet::from([owner.clone()]);
            if !matches!(owner, Owner::Unknown(_)) {
                let name = dep.get("package").and_then(toml::Value::as_str).unwrap_or(&row.alias);
                redirects.extend(&mut owners, source, root, name, dep);
            }
            // A crate that lies in a folder of this repository is itself all the same: a rule can forbid either.
            let lies_in = match &owner {
                Owner::External(name) => {
                    errors.extend(unexplained.iter().cloned());
                    let (lies_in, met) = vendored.owners(&redirects.origin(dep).0, name);
                    owners.extend((vendored.is_open || Links::block(&met, rules, "rust", source)).then_some(Owner::Unknown(String::new())));
                    lies_in
                }
                _ => BTreeSet::new(),
            };
            owners.remove(&Owner::Path(source.clone()));
            if owners.is_empty() {
                continue;
            }
            if owners.len() > MAX_OWNERS {
                return Err(invalid(format!("{source}:{}: layer-candidate-cap", row.line)));
            }
            let unknown = owners.iter().any(|owner| matches!(owner, Owner::Unknown(_)));
            let (mut paths, mut externals) = (vec![], vec![]);
            // An open one names no owner. It is another one than before all the same if it can lead to a new place.
            if unknown {
                let ends = out.ends.entry(import("rust", source, "cargo-dep", &row.alias)).or_default();
                ends.extend(owners.iter().map(|owner| match owner {
                    Owner::Unknown(place) => ("unknown", redirects.links.real(place).into_owned()),
                    Owner::Path(path) => ("path", path.clone()),
                    Owner::External(name) => ("external", name.clone()),
                }));
            } else {
                for owner in owners {
                    match owner {
                        Owner::Unknown(_) => {}
                        Owner::Path(path) => paths.push(path),
                        Owner::External(name) => externals.push(name),
                    }
                }
            }
            let place = row.scope.iter().flat_map(|scope| ["target", scope]).chain([row.table.as_str(), &row.alias]);
            let proof = crate::graph::ascii(&serde_json::json!(place.collect::<Vec<_>>()).to_string());
            let is_linked = matches!(&owner, Owner::Unknown(place) if redirects.links.lead(place));
            let proof = proof + if is_linked { "; it is behind a link: put a copy in its place, or remove the link" } else { "" };
            let found = Reference {
                source: source.clone(),
                lang: "rust".into(),
                operand: row.alias.clone(),
                site: (row.line, row.offset, "cargo-dep".into(), proof),
                paths,
                externals,
                unknown,
                local_only: false,
                editor_guard: false,
                dev: matches!(row.table.as_str(), "dev-dependencies" | "dev_dependencies"),
            };
            refs.extend(lies_in.into_iter().map(|paths| Reference { paths, externals: vec![], unknown: false, ..found.clone() }));
            refs.push(found);
        }
        if let Some(package) = packages.get_mut(source) {
            package.dependencies = bindings;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATCH: &str = "[patch.crates-io]\nwgpu = { path = \"local\" }\n";
    const OTHER: &str = "[patch.crates-io]\nwgpu = { path = \"other\" }\n";

    /// Whom the dependency of `app` can reach, and the causes and places of the errors. `ws` holds the crates that take
    /// the place of `wgpu`, and `files` and `links` are the rest.
    fn reached(files: &[(&str, &str)], links: &[(&str, &str)]) -> (Vec<String>, Vec<(String, String)>) {
        const CRATE: &str = "[package]\nname = \"wgpu\"\n";
        const APP: &str = "[package]\nname = \"app\"\n[dependencies]\nwgpu = \"1\"\n";
        let own = [("ws/app/Cargo.toml", APP), ("ws/local/Cargo.toml", CRATE), ("ws/other/Cargo.toml", CRATE), ("ws/conf/local/Cargo.toml", CRATE)];
        let map = |rows: &[(&str, &str)]| rows.iter().map(|(path, text)| ((*path).into(), (*text).into())).collect::<Sources>();
        let (sources, links) = (map(&[&own[..], files].concat()), map(links));
        let (mut out, mut refs) = (Resolution::default(), vec![]);
        let reader = crate::resolvers::ctx::Memory { sources: &sources, offsets: &Offsets::new() };
        let listing = crate::resolvers::ctx::Listing { links, ..Default::default() };
        let ctx = Ctx { files: &[], cfg: &Default::default(), read: &reader, listing: &listing, includes: &|_| true, unity: None };
        Layout::new(ctx, &sources, &mut out, Some(&mut refs)).unwrap();
        let of_app = || refs.iter().filter(|r| r.source.ends_with("app/Cargo.toml"));
        let paths = of_app().flat_map(|r| r.paths.clone()).collect();
        // Who only warns about the error must not take the crate for one that everybody knows.
        assert!(out.layer_errors.is_empty() || of_app().any(|r| r.unknown), "{:?}", out.layer_errors);
        (paths, out.layer_errors.into_iter().map(|e| (e.path, e.cause)).collect())
    }

    /// Each answer is that of `cargo tree`, version 1.99.1.
    #[test]
    fn a_linked_configuration_redirects_from_the_place_of_the_link() {
        let folder = [("ws/.cargo", "conf")];
        for (name, files, links) in [
            ("file", vec![("ws/conf/x.toml", PATCH)], vec![("ws/.cargo/config.toml", "../conf/x.toml")]),
            ("old name", vec![("ws/conf/x.toml", PATCH)], vec![("ws/.cargo/config", "../conf/x.toml")]),
            ("folder", vec![("ws/conf/config.toml", PATCH)], folder.to_vec()),
            ("both names", vec![("ws/.cargo/config", PATCH)], vec![("ws/.cargo/config.toml", "config")]),
            ("link behind a link", vec![("ws/b/c/config.toml", PATCH)], vec![("ws/.cargo", "b/d"), ("ws/b/d", "c")]),
            ("included", vec![("ws/.cargo/config.toml", "include = [\"m.toml\"]"), ("ws/conf/m.toml", PATCH)], vec![("ws/.cargo/m.toml", "../conf/m.toml")]),
            ("including", vec![("ws/conf/c.toml", "include = [\"m.toml\"]"), ("ws/.cargo/m.toml", PATCH)], vec![("ws/.cargo/config.toml", "../conf/c.toml")]),
        ] {
            assert_eq!(reached(&files, &links), (vec!["ws/local/Cargo.toml".into()], vec![]), "{name}");
        }
    }

    #[test]
    fn both_names_of_the_configuration_count() {
        let (paths, errors) = reached(&[("ws/.cargo/config", PATCH), ("ws/.cargo/config.toml", OTHER)], &[]);
        assert_eq!((paths, errors), (vec!["ws/local/Cargo.toml".into(), "ws/other/Cargo.toml".into()], vec![]));
    }

    #[test]
    fn a_package_behind_a_link_has_the_workspace_and_the_configuration_of_both_places() {
        let app = ("real/app/Cargo.toml", "[package]\nname = \"app\"\n[dependencies]\nwgpu = \"1\"\n");
        let members = format!("[workspace]\nmembers = [\"linked\"]\n{PATCH}");
        for links in [vec![("ws/linked", "../real/app")], vec![("ws/linked", "../real/app"), ("elsewhere", "ws")]] {
            for redirect in [("ws/Cargo.toml", members.as_str()), ("ws/.cargo/config.toml", PATCH)] {
                let (paths, errors) = reached(&[app, redirect], &links);
                assert!(errors.is_empty() && paths.contains(&"ws/local/Cargo.toml".into()), "{redirect:?}: {paths:?} {errors:?}");
            }
        }
        let (paths, _) = reached(&[app, ("beside/.cargo/config.toml", "paths = [\"../ws/local\"]")], &[("beside/x", "../ws/conf")]);
        assert!(paths.is_empty(), "no package is below that folder: {paths:?}");
    }

    #[test]
    fn a_configuration_behind_the_repository_is_refused_and_a_missing_one_is_not() {
        for (link, target) in [("ws/.cargo", "/etc/cargo"), ("ws/.cargo/config.toml", "../../../x.toml"), (".cargo/config", "/x")] {
            assert_eq!(reached(&[], &[(link, target)]), (vec![], vec![(link.into(), "cargo-config-link".into())]), "{link}");
        }
        for (link, target) in [("ws/.cargo/config.toml", "gone.toml"), ("ws/.cargo/config.toml", "config.toml"), ("beside/.cargo", "/etc")] {
            assert_eq!(reached(&[], &[(link, target)]), (vec![], vec![]), "{link} {target}");
        }
    }

    const VENDORED: &str = "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"vendor\"\n";
    const WGPU: &str = "[package]\nname = \"wgpu\"\n";

    /// Each answer is that of `cargo tree`, version 1.99.1.
    #[test]
    fn a_vendored_crate_lies_in_its_folder_too() {
        let packed = VENDORED.replace("directory", "local-registry");
        let chain = VENDORED.replace("\"v\"\n", "\"a\"\n[source.a]\nregistry = \"https://host/i\"\nreplace-with = \"v\"\n");
        let direct = "[source.crates-io]\ndirectory = \"vendor\"\n";
        let first = "[source.crates-io]\nreplace-with = \"v\"\n";
        let second = "[source.v]\ndirectory = \"../vendor\"\n";
        let own = ("ws/vendor/w/Cargo.toml", WGPU);
        let manifest = "ws/vendor/w/Cargo.toml";
        let config = "ws/.cargo/config.toml";
        let linked = ("ws/vendor", "real");
        for (name, files, links, wanted) in [
            ("folder", vec![(config, VENDORED), own], vec![], vec![manifest]),
            ("chain", vec![(config, &chain), own], vec![], vec![manifest]),
            ("without a second name", vec![(config, direct), own], vec![], vec![manifest]),
            ("two files", vec![(config, first), ("ws/app/.cargo/config.toml", second), own], vec![], vec![manifest]),
            ("linked crate", vec![(config, VENDORED)], vec![("ws/vendor/w", "../local")], vec!["ws/local/Cargo.toml", manifest]),
            ("linked folder", vec![(config, VENDORED), ("ws/real/w/Cargo.toml", WGPU)], vec![linked], vec!["ws/real/w/Cargo.toml", manifest]),
            ("both", vec![(config, VENDORED)], vec![linked, ("ws/real/w", "../local")], vec!["ws/local/Cargo.toml", "ws/real/w/Cargo.toml", manifest]),
            ("folder that Git ignores", vec![(config, VENDORED)], vec![], vec!["ws/vendor/wgpu"]),
            ("linked manifest", vec![(config, VENDORED)], vec![("ws/vendor/w/Cargo.toml", "../../local/Cargo.toml")], vec!["ws/local/Cargo.toml", manifest]),
            ("links one after another", vec![(config, VENDORED), ("ws/real/w/Cargo.toml", WGPU)], vec![("ws/vendor", "mid"), ("ws/mid", "real")], vec!["ws/mid/w/Cargo.toml", "ws/real/w/Cargo.toml", manifest]),
            ("crate that Git ignores", vec![(config, VENDORED)], vec![("ws/vendor/wgpu", "../third/x")], vec!["ws/third/x/Cargo.toml", "ws/vendor/wgpu/Cargo.toml"]),
            ("its version in the name", vec![(config, VENDORED)], vec![("ws/vendor/wgpu-1.0.0", "../third/x"), ("ws/vendor/wgpu-types", "../y")], vec!["ws/third/x/Cargo.toml", "ws/vendor/wgpu-1.0.0/Cargo.toml"]),
            ("another name", vec![(config, VENDORED)], vec![("ws/vendor/z", "../third/x")], vec!["ws/third/x/Cargo.toml", "ws/vendor/wgpu", "ws/vendor/wgpu", "ws/vendor/z/Cargo.toml"]),
            ("a hidden name", vec![(config, VENDORED), own], vec![("ws/vendor/.w", "../local")], vec![manifest]),
            ("a circle beside it", vec![(config, VENDORED), own], vec![("ws/vendor/z", "z"), ("ws/vendor/y", "/y")], vec![manifest]),
            ("link to a folder that Git ignores", vec![(config, VENDORED)], vec![linked], vec!["ws/real/wgpu", "ws/vendor/wgpu"]),
            ("packed crates", vec![(config, &packed)], vec![], vec!["ws/vendor/wgpu"]),
        ] {
            assert_eq!(reached(&files, &links), (wanted.into_iter().map(String::from).collect(), vec![]), "{name}");
        }
        for (name, files) in [
            ("another crate deeper", vec![(config, VENDORED), own, ("ws/vendor/w/x/Cargo.toml", WGPU)]),
            ("another project", vec![(config, VENDORED), own, ("other/.cargo/config.toml", second), ("other/x/Cargo.toml", WGPU)]),
        ] {
            assert_eq!(reached(&files, &[]), (vec![manifest.into()], vec![]), "{name}");
        }
        let git = VENDORED.replace("[source.crates-io]", "[source.g]\ngit = \"https://host/wgpu\"");
        assert_eq!(reached(&[(config, &git), own], &[]), (vec![], vec![]), "the folder is for another origin");
    }

    #[test]
    fn a_link_to_a_vendored_crate_that_nobody_can_follow_is_no_mistake() {
        let config = ("ws/.cargo/config.toml", VENDORED);
        for (link, target) in [
            ("ws/vendor/wgpu", "/srv/repo/ws/third/wgpu"),
            ("ws/vendor/wgpu", "../../../third/wgpu"),
            ("ws/vendor/z", "/srv/repo/ws/third/wgpu"),
            ("ws/vendor/wgpu", "wgpu"),
            ("ws/vendor", "/srv/vendor"),
            ("ws/vendor", "vendor"),
        ] {
            assert_eq!(reached(&[config], &[(link, target)]).1, [], "{link} {target}");
        }
    }

    #[test]
    fn a_configuration_that_asks_for_something_outside_is_named() {
        let config = "ws/.cargo/config.toml";
        for text in [
            "include = [\"/srv/x.toml\"]",
            "include = [\"../../../x.toml\"]",
            "include = [{ path = \"/srv/x.toml\", optional = true }]",
            "paths = [\"/srv/repo/ws/local\"]",
            "[source.crates-io]\nreplace-with = \"home\"",
            "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"/srv/repo/ws/local\"",
            "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\nregistry = \"file:///srv/repo/index\"",
        ] {
            let (paths, errors) = reached(&[(config, text)], &[]);
            assert_eq!((paths, errors), (vec![], vec![(config.into(), "cargo-config-outside".into())]), "{text}");
        }
        let above = [(config, "include = [\"../../x.toml\"]"), ("x.toml", "[source.crates-io]\ndirectory = \"repo/vendor\"")];
        assert_eq!(reached(&above, &[]).1, [("x.toml".into(), "cargo-config-outside".into())]);
        for text in [
            "[source.crates-io]\nreplace-with = \"mirror\"\n[source.mirror]\nregistry = \"sparse+https://host/i/\"",
            "[source.crates-io]\nreplace-with = \"mirror\"\n[registries.mirror]\nindex = \"https://host/i\"",
        ] {
            assert_eq!(reached(&[(config, text)], &[]), (vec![], vec![]), "{text}");
        }
    }
}
