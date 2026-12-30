//! Where Cargo takes a crate from instead: `[patch]` and `[replace]` of a manifest, and `[patch]` and `paths` of the
//! configuration in the folders above a package. `[source]` is in [`super::vendored`].
use super::super::ctx;
use super::super::layout::{LayerError, Sources, join, split};
use super::super::links::{End, Links};
use super::manifests::{Cause, Errors, Manifests, Owner, above, beside, error, read, texts};
use super::origin::Origin;
use super::vendored::{Source, Vendored};
use crate::types::FenceResult;
use std::collections::{BTreeMap, BTreeSet};
use toml::{Table, Value};

/// The origin and the crate that a key of `[replace]` names, such as `name:1.0.0` or `https://host/name#1.0.0`.
fn replaced(selector: &str) -> (Origin, &str) {
    let name = |text: &'_ str| text.find([':', '@']).unwrap_or(text.len());
    if !selector.contains("://") {
        return (Origin::CratesIo, &selector[..name(selector)]);
    }
    let selector = ["git+", "registry+"].iter().find_map(|kind| selector.strip_prefix(kind)).unwrap_or(selector);
    let (place, package) = selector.split_once('#').unwrap_or((selector, ""));
    let last = split(place.trim_end_matches('/')).1;
    let named = if package.is_empty() || package.starts_with(|c: char| c.is_ascii_digit()) {
        last.strip_suffix(".git").unwrap_or(last)
    } else {
        &package[..name(package)]
    };
    (Origin::of(place, &BTreeMap::new()), named)
}

struct Redirect {
    /// `None` stands for every origin.
    from: Option<Origin>,
    /// `None` stands for every crate.
    name: Option<String>,
    to: Owner,
}

/// What a configuration file and the files that it includes say.
#[derive(Default)]
struct Config {
    /// The folder that the paths start at, and the content.
    docs: Vec<(String, Table)>,
    path: String,
    broken: bool,
}

impl Config {
    /// `path` is the name that Cargo opens. What is written there starts at this name, also behind a link.
    fn read(path: &str, reader: &dyn ctx::Read, links: &Links<'_>, errors: &mut Errors) -> FenceResult<Self> {
        let mut config = Self { path: path.into(), ..Self::default() };
        let mut seen = BTreeSet::new();
        let mut pending = vec![path.to_owned()];
        while let Some(path) = pending.pop() {
            let real = match links.end(&path) {
                End::Inside(real) => real,
                End::Outside(link) => {
                    let detail = "this link leads outside the repository, so nobody can check which crates it replaces; put the configuration itself in its place";
                    errors.insert(error(&link, "cargo-config-link", None, detail));
                    config.broken = true;
                    continue;
                }
                End::Nowhere => continue,
            };
            if !seen.insert(path.clone()) {
                continue;
            }
            let Some(raw) = reader.read(&[&real])?.pop().flatten() else { continue };
            let doc = match read(&raw) {
                Ok((_, doc)) => doc,
                Err((cause, line)) => {
                    errors.insert(error(&real, cause, line, ""));
                    config.broken = true;
                    continue;
                }
            };
            let dir = split(&path).0;
            if dir.is_empty() && ["patch", "paths", "source"].iter().any(|key| doc.contains_key(*key)) {
                errors.insert(outside(&real, "its paths start above the repository"));
                config.broken = true;
                continue;
            }
            let included: Vec<&Value> = match doc.get("include") {
                Some(Value::Array(items)) => items.iter().collect(),
                one => one.into_iter().collect(),
            };
            let included = included.iter().filter_map(|item| item.get("path").unwrap_or(item).as_str());
            for name in included {
                if let Some(path) = join(dir, name) {
                    pending.push(path);
                } else {
                    errors.insert(outside(&real, &format!("it includes `{name}`")));
                    config.broken = true;
                }
            }
            config.docs.push((split(dir).0.to_owned(), doc));
        }
        Ok(config)
    }

    fn registries(&self) -> impl Iterator<Item = (String, String)> {
        let tables = self.docs.iter().filter_map(|(_, doc)| doc.get("registries")?.as_table());
        tables.flatten().filter_map(|(name, registry)| Some((name.clone(), registry.get("index")?.as_str()?.to_owned())))
    }
}

/// Settings beside the repository differ from computer to computer, so they are never read. A file here that asks for them
/// is named instead.
fn outside(path: &str, what: &str) -> LayerError {
    let detail = format!("{what}, so nobody can check which crates it replaces; use only files of this repository");
    error(path, "cargo-config-outside", None, &detail)
}

/// Reads the redirects of one file.
struct Reader<'a> {
    manifests: &'a Manifests,
    registries: &'a BTreeMap<String, String>,
    errors: &'a mut Errors,
    path: &'a str,
    dir: &'a str,
}

impl Reader<'_> {
    fn error(&mut self, cause: Cause) {
        self.errors.insert(error(self.path, cause, None, ""));
    }

    /// Cargo refuses a redirect with a mistake. Until it is repaired, nobody knows whose crate this is.
    fn redirect(&mut self, from: Origin, name: &str, alias: &str, entry: &Value) -> Redirect {
        let to = self.manifests.owner(self.dir, alias, entry).unwrap_or_else(|cause| {
            self.error(cause);
            Owner::untold(self.dir, entry)
        });
        Redirect { from: Some(from), name: Some(name.into()), to }
    }

    fn patches(&mut self, doc: &Table) -> Vec<Redirect> {
        let mut found = Vec::new();
        let Some(patch) = doc.get("patch") else { return found };
        for (key, table) in patch.as_table().into_iter().flatten() {
            let origin = Origin::of(key, self.registries);
            for (alias, entry) in table.as_table().into_iter().flatten() {
                match entry.get("package").map_or(Some(alias.as_str()), Value::as_str) {
                    Some(name) => found.push(self.redirect(origin.clone(), name, alias, entry)),
                    None => self.error("cargo-override"),
                }
            }
        }
        if patch.as_table().is_none_or(|patch| patch.values().any(|table| !table.is_table())) {
            self.error("cargo-override");
        }
        found
    }

    fn replacements(&mut self, doc: &Table) -> Vec<Redirect> {
        let Some(replace) = doc.get("replace") else { return vec![] };
        if !replace.is_table() {
            self.error("cargo-override");
        }
        let entries = replace.as_table().into_iter().flatten();
        entries
            .map(|(selector, entry)| {
                let (origin, name) = replaced(selector);
                self.redirect(origin, name, name, entry)
            })
            .collect()
    }

    /// `paths` of a configuration: every package in or below these folders goes before the crate with its name.
    fn paths(&mut self, doc: &Table) -> Vec<Redirect> {
        let Some(listed) = texts(doc.get("paths")) else {
            self.error("cargo-override");
            return vec![];
        };
        let mut found = Vec::new();
        for path in &listed {
            let Some(dir) = join(self.dir, path) else {
                self.errors.insert(outside(self.path, &format!("`paths` has `{path}`")));
                found.push(Redirect { from: None, name: None, to: Owner::Unknown(String::new()) });
                continue;
            };
            let below = |path: &str| dir.is_empty() || path.strip_prefix(&dir).is_some_and(|rest| rest.starts_with('/'));
            let before = found.len();
            for (path, manifest) in self.manifests.docs.iter().filter(|(path, _)| below(path)) {
                if let Some(name) = &manifest.name {
                    found.push(Redirect { from: None, name: Some(name.clone()), to: Owner::Path(path.clone()) });
                }
            }
            if found.len() == before {
                self.error("cargo-path-manifest");
            }
        }
        found
    }
}

/// The redirects of all manifests and configurations.
pub(super) struct Redirects<'a> {
    pub links: Links<'a>,
    manifests: BTreeMap<String, Vec<Redirect>>,
    /// By the folder that holds `.cargo`.
    configs: BTreeMap<String, Vec<Redirect>>,
    /// By the same folder.
    sources: BTreeMap<String, Vec<Source>>,
    registries: BTreeMap<String, String>,
}

impl<'a> Redirects<'a> {
    pub fn of(reader: &dyn ctx::Read, targets: &'a Sources, manifests: &Manifests, errors: &mut Errors) -> FenceResult<Self> {
        let links = Links::new(targets);
        let folders: BTreeSet<String> = manifests.packages.keys().flat_map(|package| links.above(split(package).0)).collect();
        // Cargo still reads the name without an extension, and takes it if both are there. The other one may be meant.
        let paths = folders.iter().flat_map(|dir| [".cargo/config.toml", ".cargo/config"].map(|name| beside(dir, name)));
        let read: Vec<Config> = paths.map(|path| Config::read(&path, reader, &links, errors)).collect::<FenceResult<_>>()?;
        let registries = read.iter().flat_map(Config::registries).collect();
        let mut configs: BTreeMap<String, Vec<Redirect>> = BTreeMap::new();
        let mut tables: BTreeMap<String, Vec<Source>> = BTreeMap::new();
        for config in &read {
            let folder = split(split(&config.path).0).0;
            let found = configs.entry(folder.to_owned()).or_default();
            if config.broken {
                found.push(Redirect { from: None, name: None, to: Owner::Unknown(String::new()) });
            }
            for (dir, doc) in &config.docs {
                let sources = Source::read(&config.path, dir, doc, &links, manifests);
                errors.extend(sources.iter().flat_map(|source| &source.outside).map(|what| outside(&config.path, what)));
                tables.entry(folder.to_owned()).or_default().extend(sources);
                let mut reader = Reader { manifests, registries: &registries, errors, path: &config.path, dir };
                found.extend(reader.patches(doc));
                found.extend(reader.paths(doc));
            }
        }
        let of_manifests = manifests.docs.iter().map(|(path, manifest)| {
            let mut reader = Reader { manifests, registries: &registries, errors, path, dir: split(path).0 };
            let mut found = reader.patches(&manifest.doc);
            found.extend(reader.replacements(&manifest.doc));
            (path.clone(), found)
        });
        Ok(Self { manifests: of_manifests.collect(), links, configs, sources: tables, registries })
    }

    fn folders(&self, source: &str, root: &str) -> BTreeSet<String> {
        let mut folders = self.links.above(split(source).0);
        folders.extend(self.links.above(split(root).0));
        folders
    }

    /// The folders that hold the crates of registries for the package `source` of the workspace `root`, and what keeps
    /// them unknown. That matters only to a dependency that comes from a registry or from Git.
    pub fn vendored(&self, source: &str, root: &str) -> (Vendored<'_>, Errors) {
        let folders = self.folders(source, root);
        let tables: Vec<&Source> = folders.iter().filter_map(|dir| self.sources.get(dir)).flatten().collect();
        let (found, unknown) = Vendored::of(&tables, &self.registries);
        let errors = unknown.iter().map(|(path, name)| outside(path, &format!("nothing here explains the source `{name}`")));
        (found, errors.collect())
    }

    /// Where a dependency that names no path normally comes from, and whether it names a registry for that.
    pub fn origin(&self, dep: &Value) -> (Origin, bool) {
        let field = |key: &str| dep.get(key).and_then(Value::as_str);
        let registry = field("registry").or_else(|| field("registry-index")).filter(|name| *name != Origin::CRATES_IO);
        match (field("git"), registry) {
            (Some(url), _) => (Origin::of(url, &BTreeMap::new()), false),
            (None, Some(registry)) => (Origin::of(registry, &self.registries), true),
            (None, None) => (Origin::CratesIo, false),
        }
    }

    /// Adds everybody who can stand in for the crate `name`, which the dependency `dep` of the package `source` takes from
    /// `owners`. `root` is the manifest of its workspace.
    pub fn extend(&self, owners: &mut BTreeSet<Owner>, source: &str, root: &str, name: &str, dep: &Value) {
        let is_local = dep.get("path").is_some();
        let (origin, is_named) = self.origin(dep);
        let folders = self.folders(source, root);
        let configured = folders.iter().filter_map(|dir| self.configs.get(dir));
        // A workspace that has the package through a link.
        let beyond = folders.iter().filter(|dir| above(split(source).0).chain(above(split(root).0)).all(|own| own != *dir));
        let roots: BTreeSet<String> = beyond.map(|dir| beside(dir, "Cargo.toml")).chain([root.to_owned()]).collect();
        for redirect in configured.chain(roots.iter().filter_map(|root| self.manifests.get(root))).flatten() {
            if redirect.name.as_deref().is_some_and(|crate_name| crate_name != name) {
                continue;
            }
            let owner = match &redirect.from {
                None => redirect.to.clone(),
                Some(_) if is_local => continue,
                // The address behind the name of a registry can stand outside of the repository.
                Some(from) if is_named && *from != Origin::CratesIo => redirect.to.clone(),
                Some(from) => match (from.address(), origin.address()) {
                    (Some(from), Some(at)) if from == at => redirect.to.clone(),
                    (Some(_), Some(_)) => continue,
                    _ if is_named => continue,
                    _ => Owner::Unknown(String::new()),
                },
            };
            owners.insert(owner);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replacement_names_an_origin_and_a_crate() {
        let at = |text: &str| Origin::At(text.into());
        for (selector, origin, name) in [
            ("a:1.0.0", Origin::CratesIo, "a"),
            ("a", Origin::CratesIo, "a"),
            ("https://host/x/a.git", at("https://host/x/a"), "a"),
            ("https://host/x/a#1.0.0", at("https://host/x/a"), "a"),
            ("git+https://host/x/repo#a@1.0.0", at("https://host/x/repo"), "a"),
        ] {
            assert_eq!(replaced(selector), (origin, name), "{selector}");
        }
    }
}
