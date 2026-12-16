//! Cargo targets have separate module trees, including independent binary roots.
use super::layout::*;
use crate::{
    facts_types::{FileFacts, FileRole, ImportFact, ImportScope, LangDialect as D},
    graph::{Reference, invalid},
    types::FenceResult,
};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Default)]
struct Declaration {
    targets: BTreeSet<String>,
    folders: BTreeSet<String>,
}

#[derive(Default)]
struct Tree {
    nodes: BTreeMap<Module, BTreeSet<String>>,
    mounts: BTreeMap<String, BTreeMap<u32, BTreeSet<Module>>>,
    declarations: BTreeMap<String, BTreeMap<usize, Declaration>>,
}

struct Visit<'a> {
    file: &'a FileFacts,
    node: String,
    region: u32,
    folder: String,
    base: String,
    ancestors: BTreeSet<&'a str>,
}

fn child_node(node: &str, name: &str) -> String {
    if node == "crate" {
        name.into()
    } else {
        format!("{node}::{name}")
    }
}

fn module_files<'a>(
    group: &BTreeMap<&str, &'a FileFacts>,
    parent: &Visit<'_>,
    decl: &ImportFact,
) -> Vec<(&'a FileFacts, String, String)> {
    let mut candidates = BTreeSet::new();
    for attr in &decl.kind.paths {
        if let Some(path) = join(&parent.folder, &attr.path) {
            let base = split(&path).0.to_owned();
            candidates.insert((path, base));
        }
    }
    if decl.kind.paths.iter().all(|p| p.conditional)
        && let Some(sub) = join(&parent.base, &decl.raw_spec)
    {
        candidates.insert((format!("{sub}.rs"), sub.clone()));
        candidates.insert((format!("{sub}/mod.rs"), sub));
    }
    candidates
        .into_iter()
        .filter_map(|(path, base)| Some((*group.get(path.as_str())?, split(&path).0.into(), base)))
        .collect()
}

impl Tree {
    fn walk(&mut self, group: &BTreeMap<&str, &FileFacts>, pkg: &str, root: &str, production: bool) -> usize {
        let dir = split(root).0;
        let file = group[root];
        let mut pending = vec![Visit {
            file,
            node: "crate".into(),
            region: 0,
            folder: dir.into(),
            base: dir.into(),
            ancestors: BTreeSet::from([file.raw_path.as_str()]),
        }];
        let mut seen = BTreeSet::new();
        let mut missing = BTreeSet::new();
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
            let module = (pkg.to_owned(), parent.node.clone());
            self.nodes.entry(module.clone()).or_default().insert(path.clone());
            self.mounts
                .entry(path.clone())
                .or_default()
                .entry(parent.region)
                .or_default()
                .insert(module);
            for (ordinal, decl) in parent.file.imports.iter().enumerate() {
                if decl.kind.region != parent.region
                    || production && decl.scope() != ImportScope::Module
                    || !production && decl.kind.graph_only
                {
                    continue;
                }
                if !matches!(decl.kind.as_str(), "mod" | "inline") {
                    continue;
                }
                let node = child_node(&parent.node, &decl.raw_spec);
                if decl.kind == "inline" {
                    let mut dirs: BTreeSet<_> = decl
                        .kind
                        .paths
                        .iter()
                        .filter_map(|p| join(&parent.folder, &p.path))
                        .collect();
                    if decl.kind.paths.iter().all(|p| p.conditional)
                        && let Some(default) = join(&parent.base, &decl.raw_spec)
                    {
                        dirs.insert(default);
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
                for (file, folder, base) in module_files(group, &parent, decl) {
                    if production && file.role != FileRole::Production {
                        continue;
                    }
                    if let Some(entry) = &mut declaration {
                        entry.targets.insert(file.raw_path.clone());
                    }
                    let mut ancestors = parent.ancestors.clone();
                    if !ancestors.insert(file.raw_path.as_str()) {
                        continue;
                    }
                    pending.push(Visit {
                        file,
                        node: node.clone(),
                        region: 0,
                        folder,
                        base,
                        ancestors,
                    });
                }
            }
        }
        missing.iter().filter(|m| !self.nodes.contains_key(*m)).count()
    }

    fn owners(&self, path: &str, region: u32) -> impl Iterator<Item = &Module> {
        self.mounts
            .get(path)
            .and_then(|regions| regions.get(&region))
            .into_iter()
            .flatten()
    }

    fn resolve(&self, (pkg, node): &Module, spec: &str) -> Option<Module> {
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
                    base = base.rsplit_once("::").map_or("crate", |s| s.0).into();
                }
            }
            first if !self.nodes.contains_key(&(pkg.clone(), child_node(node, first))) => return None,
            _ => {}
        }
        Some(self.descend(pkg, base, parts))
    }

    fn descend<'a>(&self, pkg: &str, base: String, parts: impl Iterator<Item = &'a str>) -> Module {
        let mut resolved = (pkg.to_owned(), base);
        for part in parts {
            let child = (pkg.to_owned(), child_node(&resolved.1, part));
            if !self.nodes.contains_key(&child) {
                break;
            }
            resolved = child;
        }
        resolved
    }
}

// Layer checks see all Cargo targets, including independent integration
// tests and build scripts. These roots never join the production graph.
fn layer_roots(
    dir: &str,
    doc: &toml::Table,
    pkg: &toml::Value,
    group: &BTreeMap<&str, &FileFacts>,
) -> BTreeMap<String, String> {
    let mut roots = BTreeMap::new();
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
            if sub.is_empty() {
                conventional.insert(stem(file), format!("{folder}{file}"));
            } else if !sub.contains('/') && file == "main.rs" {
                conventional
                    .entry(sub)
                    .or_insert_with(|| format!("{folder}{rel}"));
            }
        }
        if enabled(auto) {
            if kind == "bin"
                && let Some(name) = pkg.get("name").and_then(toml::Value::as_str)
            {
                roots.insert(format!("bin/{name}"), "src/main.rs".into());
            }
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
            if let Some(path) = target
                .get("path")
                .and_then(toml::Value::as_str)
                .or_else(|| conventional.get(name).map(String::as_str))
            {
                roots.insert(format!("{kind}/{name}"), path.into());
            }
        }
    }
    roots
        .into_iter()
        .filter_map(|(tag, path)| {
            let path = join(dir, &path)?;
            group
                .contains_key(path.as_str())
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

#[derive(Default)]
pub(super) struct Layout {
    production: Tree,
    layers: Tree,
    target_manifests: BTreeMap<String, String>,
    packages: BTreeMap<String, LayerPackage>,
}
impl Layout {
    pub fn new(
        files: &[FileFacts],
        sources: &Sources,
        out: &mut Resolution,
        refs: Option<&mut Vec<Reference>>,
    ) -> FenceResult<Self> {
        let mut layout = Self::default();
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
        let mut groups = BTreeMap::<_, BTreeMap<_, _>>::new();
        for f in files.iter().filter(|f| f.role == FileRole::Manifest) {
            let dir = split(&f.raw_path).0;
            let text = sources
                .get(&f.raw_path)
                .and_then(|b| str::from_utf8(b).ok())
                .unwrap_or("");
            let doc = toml::from_str::<toml::Table>(text).map_err(|e| invalid(e.to_string()))?;
            let package = doc.get("package").or_else(|| doc.get("project"));
            if doc.contains_key("workspace") && package.is_none()
                && !doc.contains_key("lib") && !doc.contains_key("bin")
            {
                continue;
            }
            let mut explicit = BTreeMap::new();
            let field = |v: &toml::Value, k: &str| v.get(k).and_then(toml::Value::as_str).map(str::to_string);
            if let Some(path) = doc.get("lib").and_then(|v| field(v, "path")) {
                explicit.insert("lib".to_string(), path);
            }
            if let Some(bins) = doc.get("bin").and_then(|v| v.as_array()) {
                for bin in bins {
                    if let Some(path) = field(bin, "path") {
                        let tag = field(bin, "name").unwrap_or_else(|| stem(split(&path).1).into());
                        explicit.insert(format!("bin/{tag}"), path);
                    }
                }
            }
            out.modules.insert(
                f.raw_path.clone(),
                vec![(format!("rust:{dir}"), "manifest".into())],
            );
            if refs.is_some() && let Some(package) = package {
                let name = doc
                    .get("lib")
                    .and_then(|t| field(t, "name"))
                    .or_else(|| field(package, "name"))
                    .unwrap_or_default();
                layout.packages.insert(
                    f.raw_path.clone(),
                    LayerPackage {
                        lib_name: name.replace('-', "_"),
                        lib: format!("{dir}::lib"),
                        dependencies: BTreeSet::new(),
                    },
                );
                for (target, root) in layer_roots(dir, &doc, package, &inventory) {
                    layout.target_manifests.insert(target.clone(), f.raw_path.clone());
                    layout.layers.walk(&inventory, &target, &root, false);
                }
            }
            manifests.insert(dir, explicit);
        }
        if let Some(refs) = refs {
            references(files, sources, refs, &mut layout.packages)?;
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
            let mut roots = manifests.remove(dir).unwrap_or_default();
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
                if !roots.values().any(|v| v == path) {
                    roots.entry(tag).or_insert(path.into());
                }
            }
            roots.retain(|_, p| group.contains_key(p.as_str()));
            for (tag, path) in &roots {
                let key = if dir.is_empty() { "root" } else { dir };
                let pkg = if roots.len() > 1 && tag != "lib" {
                    format!("rust:{key}::{tag}")
                } else {
                    format!("rust:{key}")
                };
                let unresolved = layout.production.walk(&group, &pkg, path, true);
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

    fn layer_use(&self, owner: &Module, package: &LayerPackage, import: &ImportFact) -> Option<Module> {
        let mut parts = import.raw_spec.split("::");
        let head = parts.next()?;
        if import.kind.self_alias {
            return Some(self.layers.descend(&owner.0, "crate".into(), parts));
        }
        // An extern crate declaration resolves as ::name but reports the bare name.
        if import.kind != "extern" && !import.kind.argument.starts_with("::")
            && let Some(local) = self.layers.resolve(owner, &import.raw_spec)
        {
            return Some(local);
        }
        (head == package.lib_name).then(|| self.layers.descend(&package.lib, "crate".into(), parts))
    }

    pub fn reduce(
        &self,
        f: &FileFacts,
        paths: &BTreeSet<&str>,
        offsets: Option<&Vec<u32>>,
        src: &str,
        out: &mut Resolution,
        refs: Option<&mut Vec<Reference>>,
    ) -> FenceResult<()> {
        let p = &f.raw_path;
        let mut refs = refs;
        let mut block_modules = BTreeMap::new();
        for (ordinal, i) in f.imports.iter().enumerate() {
            let spec = i.raw_spec.as_str();
            if spec.len() > 4096 {
                return Err(invalid("operand-byte-limit"));
            }
            if i.scope() == ImportScope::Module && matches!(i.kind.as_str(), "use" | "path") {
                for owner in self.production.owners(p, i.kind.region) {
                    if let Some((pkg, dst)) = self.production.resolve(owner, spec) {
                        let graph = out.packages.entry(pkg).or_default();
                        if dst == owner.1 && dst == "crate" && i.kind == "use" && spec.starts_with("crate::")
                        {
                            graph.unresolved += 1;
                        }
                        graph.link(&owner.1, &dst, (p.clone(), i.line));
                    }
                }
            }
            let Some(refs) = refs.as_deref_mut() else { continue };
            let layer_region = block_modules.get(&i.kind.region).copied().unwrap_or(i.kind.region);
            if i.kind.graph_only {
                // A block-local mod retains its graph node, but all layer uses in
                // its body belong to the nearest module-level ancestor.
                if i.kind == "inline" {
                    block_modules.insert(ordinal as u32 + 1, layer_region);
                }
                continue;
            }
            let offset = offsets.map_or_else(|| site_offset(i, src, "rust"), |s| s[ordinal] as usize);
            let mut targets = BTreeSet::new();
            let start = refs.len();
            let mut external = None;
            let form = match i.kind.as_str() {
                "include" => {
                    if i.scope() == ImportScope::Include
                        && let Some(path) = join(split(p).0, spec)
                        && paths.contains(path.as_str())
                    {
                        targets.insert(path);
                    }
                    "rust-include"
                }
                "mod" => {
                    let declaration = self.layers.declarations.get(p).and_then(|d| d.get(&ordinal));
                    let explicit = i.kind.paths.iter().any(|attr| !attr.conditional);
                    for attr in &i.kind.paths {
                        let owners: BTreeSet<_> = match declaration {
                            Some(d) => d.folders.iter().filter_map(|dir| join(dir, &attr.path)).collect(),
                            None => join(split(p).0, &attr.path).into_iter().collect(),
                        };
                        let owners: Vec<_> = owners
                            .into_iter()
                            .filter(|s| paths.contains(s.as_str()))
                            .collect();
                        if !explicit {
                            targets.extend(owners.iter().cloned());
                        }
                        refs.push(Reference {
                            source: p.clone(),
                            lang: "rust".into(),
                            operand: attr.path.clone(),
                            site: (i.line, offset, "rust-path".into(), String::new()),
                            paths: owners,
                            external: None,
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
                    }
                    "rust-mod"
                }
                "use" | "path" | "extern" => {
                    let head = spec.split("::").next().unwrap_or_default();
                    let mut owners = self.layers.owners(p, layer_region).peekable();
                    let mut unbound = owners.peek().is_none();
                    for owner in owners {
                        let package = &self.packages[&self.target_manifests[&owner.0]];
                        if let Some(key) = self.layer_use(owner, package, i)
                            && let Some(found) = self.layers.nodes.get(&key)
                        {
                            targets.extend(found.iter().filter(|&dest| dest != p).cloned());
                        } else if !package.dependencies.contains(head) {
                            unbound = true;
                        }
                    }
                    let unknown = unbound && !i.kind.local_type;
                    if unknown && matches!(head, "std" | "core" | "alloc" | "proc_macro") {
                        external = Some(head.to_owned());
                    } else if unknown && (i.kind != "path" || matches!(head, "crate" | "self" | "super")) {
                        // An unresolved candidate in any mount makes the whole use uncertain.
                        targets.clear();
                    } else if targets.is_empty() {
                        continue;
                    }
                    "rust-use"
                }
                _ => continue,
            };
            refs.push(Reference {
                source: p.clone(),
                lang: "rust".into(),
                operand: if i.kind.argument.is_empty() { spec.into() } else { i.kind.argument.clone() },
                site: (i.line, offset, form.into(), String::new()),
                paths: targets.into_iter().collect(),
                external,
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

type Dependencies = BTreeMap<toml::Spanned<String>, toml::Value>;
#[derive(Default, serde::Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Declarations {
    #[serde(alias = "project")]
    package: Option<Package>,
    workspace: Option<Workspace>,
    dependencies: Dependencies,
    #[serde(alias = "dev_dependencies")]
    dev_dependencies: Dependencies,
    #[serde(alias = "build_dependencies")]
    build_dependencies: Dependencies,
    target: BTreeMap<String, Declarations>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct Workspace {
    members: Vec<String>,
    exclude: Vec<String>,
    dependencies: BTreeMap<String, toml::Value>,
}

#[derive(serde::Deserialize)]
struct Package {
    name: String,
    workspace: Option<String>,
}

type Manifests<'a> = BTreeMap<&'a str, (String, Declarations)>;

impl Declarations {
    fn rows(&self) -> impl Iterator<Item = (Option<&str>, &'static str, &Dependencies)> {
        std::iter::once((None, self))
            .chain(self.target.iter().map(|(name, row)| (Some(name.as_str()), row)))
            .flat_map(|(scope, section)| {
                [
                    (scope, "dependencies", &section.dependencies),
                    (scope, "dev-dependencies", &section.dev_dependencies),
                    (scope, "build-dependencies", &section.build_dependencies),
                ]
            })
    }
}

fn manifest(source: &str, path: &str) -> Option<String> {
    let dir = join(split(source).0, path)?;
    join(&dir, "Cargo.toml")
}

// Stop at the nearest workspace, even when it excludes this package. Direct
// path dependencies of members recursively enlist other in-tree packages.
fn memberships<'a>(docs: &Manifests<'a>) -> FenceResult<BTreeMap<&'a str, &'a str>> {
    use crate::custody::paths::matches_posix_glob;
    let mut owners = BTreeMap::new();
    let mut eligible = BTreeMap::new();
    let mut pending = Vec::new();
    for &source in docs.keys() {
        let directory = split(source).0;
        let mut dir = directory;
        loop {
            let path = join(dir, "Cargo.toml").ok_or_else(|| invalid("cargo-workspace"))?;
            if let Some((&root, (_, candidate))) = docs.get_key_value(path.as_str())
                && let Some(ws) = &candidate.workspace
            {
                let member = directory[dir.len()..].trim_start_matches('/');
                if source == root || !matches_posix_glob(member, &ws.exclude) {
                    eligible.insert(source, root);
                    if source == root || matches_posix_glob(member, &ws.members) {
                        pending.push(source);
                    }
                }
                break;
            }
            if dir.is_empty() {
                break;
            }
            dir = split(dir).0;
        }
    }
    while let Some(source) = pending.pop() {
        let root = eligible[source];
        if owners.insert(source, root).is_some() {
            continue;
        }
        for dep in docs[source].1.rows().flat_map(|(_, _, deps)| deps.values()) {
            if let Some(path) = dep.get("path").and_then(toml::Value::as_str)
                && let Some(dest) = manifest(source, path)
                && let Some((&child, &workspace)) = eligible.get_key_value(dest.as_str())
                && workspace == root
            {
                pending.push(child);
            }
        }
    }
    for (&source, (_, doc)) in docs {
        if let Some(path) = doc.package.as_ref().and_then(|p| p.workspace.as_deref()) {
            let (&root, _) = manifest(source, path)
                .and_then(|p| docs.get_key_value(p.as_str()))
                .filter(|(_, (_, d))| d.workspace.is_some())
                .ok_or_else(|| invalid("cargo-workspace"))?;
            owners.insert(source, root);
        }
    }
    Ok(owners)
}

fn references(
    files: &[FileFacts],
    sources: &Sources,
    refs: &mut Vec<Reference>,
    packages: &mut BTreeMap<String, LayerPackage>,
) -> FenceResult<()> {
    let mut docs = Manifests::new();
    for f in files.iter().filter(|f| f.role == FileRole::Manifest) {
        let text = str::from_utf8(
            sources
                .get(&f.raw_path)
                .ok_or_else(|| invalid("missing manifest"))?,
        )
        .map_err(|_| invalid("invalid manifest encoding"))?
        .replace("\r\n", "\n")
        .replace('\r', "\n");
        let doc: Declarations = toml::from_str(&text).map_err(|e| invalid(e.to_string()))?;
        docs.insert(&f.raw_path, (text, doc));
    }
    let owners = memberships(&docs)?;
    for (&source, (text, doc)) in &docs {
        if doc.package.is_none() {
            continue;
        }
        let starts: Vec<_> = std::iter::once(0)
            .chain(text.match_indices('\n').map(|(n, _)| n + 1))
            .collect();
        let mut bindings = BTreeSet::new();
        for (scope, kind, deps) in doc.rows() {
            for (key, dep) in deps {
                let offset = key.span().start;
                let alias = key.get_ref();
                bindings.insert(alias.replace('-', "_"));
                let line = starts.partition_point(|&i| i <= offset);
                let mut provenance = vec![];
                if let Some(name) = scope {
                    provenance.extend(["target", name]);
                }
                provenance.extend([kind, alias.as_str()]);
                let proof = crate::graph::ascii(&serde_json::json!(provenance).to_string());
                // Only the endpoint moves to the root. The witness belongs to
                // the member's key, including its alias and target section.
                let (declaring, dep) = if let Some(inherit) = dep.get("workspace") {
                    if inherit.as_bool() != Some(true)
                        || ["path", "package", "version", "git", "registry"]
                            .iter()
                            .any(|k| dep.get(*k).is_some())
                    {
                        return Err(invalid("cargo-workspace-dependency"));
                    }
                    let root = *owners
                        .get(source)
                        .ok_or_else(|| invalid("cargo-workspace-dependency"))?;
                    let value = docs[root]
                        .1
                        .workspace
                        .as_ref()
                        .and_then(|ws| ws.dependencies.get(alias))
                        .ok_or_else(|| invalid("cargo-workspace-dependency"))?;
                    (root, value)
                } else {
                    (source, dep)
                };
                let name = dep
                    .get("package")
                    .map_or(Some(alias.as_str()), toml::Value::as_str)
                    .ok_or_else(|| invalid("cargo-dependency"))?;
                let mut paths = vec![];
                let mut external = None;
                if let Some(path) = dep.get("path") {
                    let path = path
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| invalid("cargo-dependency-path"))?;
                    if let Some(dest) = manifest(declaring, path) {
                        let package = docs
                            .get(dest.as_str())
                            .and_then(|(_, d)| d.package.as_ref())
                            .ok_or_else(|| invalid("cargo-path-manifest"))?;
                        if package.name != name {
                            return Err(invalid("cargo-package-identity"));
                        }
                        if dep.get("package").is_none() && let Some(target) = packages.get(&dest) {
                            bindings.insert(target.lib_name.clone());
                        }
                        if dest == source {
                            continue;
                        }
                        paths.push(dest);
                    }
                } else if dep.is_str() || dep.as_table().is_some_and(|v| !v.is_empty()) {
                    external = Some(name.into());
                } else {
                    return Err(invalid("cargo-dependency"));
                }
                refs.push(Reference {
                    source: source.into(),
                    lang: "rust".into(),
                    operand: alias.clone(),
                    site: (
                        line as u32,
                        text[..offset].chars().count(),
                        "cargo-dep".into(),
                        proof,
                    ),
                    paths,
                    external,
                    dev: kind == "dev-dependencies",
                });
            }
        }
        if let Some(package) = packages.get_mut(source) {
            package.dependencies = bindings;
        }
    }
    Ok(())
}
