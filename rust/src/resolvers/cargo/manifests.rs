//! What the manifests of one side declare: packages, their workspaces and their dependencies.
use super::super::{
    ctx,
    layout::{LayerError, Sources, join, split},
};
use crate::custody::paths::matches_posix_glob;
use std::collections::{BTreeMap, BTreeSet};
use toml::{Table, Value, de::DeTable};

/// The name of a mistake, as users see it.
pub(super) type Cause = &'static str;
pub(super) type Errors = BTreeSet<LayerError>;

const MAX_BYTES: usize = 1 << 20;
const MAX_DEPTH: usize = 64;

/// Who can be behind the name of a dependency.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Owner {
    /// The manifest of a package in this repository.
    Path(String),
    External(String),
    /// Nobody can look there. The text says where it would be, if it names a path.
    Unknown(String),
}

impl Owner {
    /// Stands for the owner of `dep`, whose path starts at `dir`, where that one cannot be told. Every spelling of a path is
    /// the same place, as for Cargo.
    pub fn untold(dir: &str, dep: &Value) -> Self {
        let Some(path) = dep.get("path").and_then(Value::as_str) else { return Self::Unknown(String::new()) };
        let (start, dir) = if path.starts_with('/') { ("/", "") } else { ("", dir) };
        let mut parts: Vec<&str> = Vec::new();
        for part in dir.split('/').chain(path.split('/')) {
            match part {
                "" | "." => {}
                ".." if parts.last().is_some_and(|last| *last != "..") => _ = parts.pop(),
                _ => parts.push(part),
            }
        }
        Self::Unknown(format!("{start}{}", parts.join("/")))
    }
}

pub(super) struct Row {
    /// The key below `[target]`.
    pub scope: Option<String>,
    /// As it is written, so also `dev_dependencies`.
    pub table: String,
    pub alias: String,
    pub line: u32,
    /// Characters before the alias.
    pub offset: usize,
    pub dep: Value,
}

pub(super) struct Manifest {
    pub doc: Table,
    pub rows: Vec<Row>,
    pub name: Option<String>,
}

/// An error that concerns every rule of the language.
pub(super) fn error(path: &str, cause: Cause, line: Option<u32>, detail: &str) -> LayerError {
    LayerError { path: path.into(), lang: "rust".into(), rule: String::new(), cause: cause.into(), line, detail: detail.into() }
}

fn too_deep(doc: &Table) -> bool {
    let mut open: Vec<(&Value, usize)> = doc.values().map(|value| (value, 1)).collect();
    while let Some((value, depth)) = open.pop() {
        let nested: Vec<&Value> = match value {
            Value::Table(table) => table.values().collect(),
            Value::Array(items) => items.iter().collect(),
            _ => continue,
        };
        if depth >= MAX_DEPTH {
            return true;
        }
        open.extend(nested.into_iter().map(|value| (value, depth + 1)));
    }
    false
}

/// The text and the content of a TOML file, or the cause and its line.
pub(super) fn read(raw: &[u8]) -> Result<(String, Table), (Cause, Option<u32>)> {
    if raw.len() > MAX_BYTES {
        return Err(("manifest-byte-cap", None));
    }
    let text = ctx::text(raw).map_err(|cause| (if cause == "invalid-utf8" { "manifest-decode" } else { cause }, None))?;
    let doc = toml::from_str::<Table>(&text).map_err(|e| {
        if e.message().contains("max recursion depth") {
            return ("manifest-depth-cap", None);
        }
        let at = e.span().map(|span| span.start).filter(|&at| at < text.len());
        ("manifest-syntax", at.map(|at| text.as_bytes()[..at].iter().filter(|&&b| b == b'\n').count() as u32 + 1))
    })?;
    if too_deep(&doc) {
        return Err(("manifest-depth-cap", None));
    }
    Ok((text, doc))
}

pub(super) fn is_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('-') && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// One condition of a `cfg(...)` in the spelling of `cargo metadata`, and the text behind it.
fn condition(text: &str, depth: usize) -> Option<(String, &str)> {
    let text = text.trim_start_matches(' ');
    let plain = text.strip_prefix("r#").unwrap_or(text);
    let end = plain.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(plain.len());
    if depth > MAX_DEPTH || end == 0 || plain.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let (name, rest) = text.split_at(text.len() - plain.len() + end);
    let next = |text: &'_ str, sign: char| text.trim_start_matches(' ').strip_prefix(sign).map(str::len);
    if !matches!(name, "all" | "any" | "not") {
        let Some(left) = next(rest, '=') else { return Some((name.into(), rest)) };
        let value = rest[rest.len() - left..].trim_start_matches(' ').strip_prefix('"')?;
        let (value, rest) = value.split_once('"')?;
        return Some((format!("{name} = \"{value}\""), rest));
    }
    let mut rest = &rest[rest.len() - next(rest, '(')?..];
    let mut parts = Vec::new();
    while next(rest, ')').is_none() {
        let (part, behind) = condition(rest, depth + 1)?;
        parts.push(part);
        rest = match next(behind, ',') {
            Some(left) if name != "not" => &behind[behind.len() - left..],
            _ => {
                next(behind, ')')?;
                behind
            }
        };
    }
    if name == "not" && parts.len() != 1 {
        return None;
    }
    Some((format!("{name}({})", parts.join(", ")), &rest[rest.len() - next(rest, ')')?..]))
}

/// The key of a table below `[target]`, as `cargo metadata` spells it. A key that Cargo cannot read stays as it is.
fn scope(key: &str) -> String {
    let inner = key.strip_prefix("cfg(").and_then(|rest| rest.strip_suffix(')'));
    let read = inner.and_then(|inner| condition(inner, 0)).filter(|(_, rest)| rest.trim_matches(' ').is_empty());
    read.map_or_else(|| key.into(), |(text, _)| format!("cfg({text})"))
}

/// Every dependency with the place of its name.
fn rows(text: &str, doc: &Table) -> Result<Vec<Row>, Cause> {
    const WRONG: Cause = "cargo-dependency-table";
    let places = DeTable::parse(text).map_err(|_| "manifest-syntax")?;
    let mut sections = vec![(None, doc, places.get_ref())];
    if let (Some(targets), Some(at)) = (doc.get("target"), places.get_ref().get("target")) {
        let (targets, at) = (targets.as_table().ok_or(WRONG)?, at.get_ref().as_table().ok_or(WRONG)?);
        for (name, places) in at.iter() {
            let name = name.get_ref().as_ref();
            let section = targets.get(name).and_then(Value::as_table).ok_or(WRONG)?;
            sections.push((Some(scope(name)), section, places.get_ref().as_table().ok_or(WRONG)?));
        }
    }
    let mut found = Vec::new();
    for (scope, section, places) in sections {
        for table in ["dependencies", "dev-dependencies", "dev_dependencies", "build-dependencies", "build_dependencies"] {
            let (Some(deps), Some(at)) = (section.get(table), places.get(table)) else { continue };
            let (deps, at) = (deps.as_table().ok_or(WRONG)?, at.get_ref().as_table().ok_or(WRONG)?);
            // Cargo reads the old spelling only where the new one is missing.
            if table.contains('_') && section.contains_key(&table.replace('_', "-")) {
                continue;
            }
            for (alias, _) in at.iter() {
                let (start, alias) = (alias.span().start, alias.get_ref().as_ref());
                let dep = deps.get(alias).ok_or(WRONG)?.clone();
                found.push(Row { scope: scope.clone(), table: table.into(), alias: alias.into(), line: 0, offset: start, dep });
            }
        }
    }
    found.sort_by_key(|row| row.offset);
    let (mut from, mut line, mut chars) = (0, 1, 0);
    for row in &mut found {
        let between = &text[from..row.offset];
        from = row.offset;
        line += between.matches('\n').count() as u32;
        chars += between.chars().count();
        (row.line, row.offset) = (line, chars);
    }
    Ok(found)
}

pub(super) fn package(doc: &Table) -> Option<&Value> {
    doc.get("package").or_else(|| doc.get("project"))
}

/// The texts of a list. `None` if it holds anything else.
pub(super) fn texts(value: Option<&Value>) -> Option<Vec<String>> {
    let Some(value) = value else { return Some(vec![]) };
    value.as_array()?.iter().map(|item| item.as_str().map(str::to_owned)).collect()
}

fn folders(workspace: &Value, key: &str) -> Option<Vec<String>> {
    let listed = texts(workspace.get(key))?;
    Some(listed.iter().map(|pattern| pattern.trim_end_matches('/').to_owned()).collect())
}

impl Manifest {
    fn parse(raw: &[u8]) -> Result<Self, (Cause, Option<u32>)> {
        // Cargo reads no other encoding than UTF-8.
        if crate::facts_types::from_utf16(raw).is_some() {
            return Err((if raw.contains(&0) { "nul-byte" } else { "invalid-utf8" }, None));
        }
        let (text, doc) = read(raw)?;
        let whole = |cause: Cause| (cause, None);
        let rows = rows(&text, &doc).map_err(whole)?;
        for (field, cause) in [("package", "cargo-package"), ("project", "cargo-project"), ("workspace", "cargo-workspace")] {
            if doc.get(field).is_some_and(|value| !value.is_table()) {
                return Err(whole(cause));
            }
        }
        let name = package(&doc)
            .map(|p| p.get("name").and_then(Value::as_str).filter(|name| is_name(name)).ok_or("cargo-package"))
            .transpose()
            .map_err(whole)?
            .map(str::to_owned);
        if let Some(workspace) = doc.get("workspace") {
            if workspace.get("dependencies").is_some_and(|deps| !deps.is_table()) {
                return Err(whole("cargo-dependency-table"));
            }
            if folders(workspace, "members").is_none() || folders(workspace, "exclude").is_none() {
                return Err(whole("cargo-workspace"));
            }
        }
        Ok(Self { doc, rows, name })
    }

    /// The library crate name (`[lib].name`, falling back to `package.name`), with `-` normalized to `_`.
    pub fn lib_name(&self) -> Option<String> {
        let name = self.doc.get("lib").and_then(|lib| lib.get("name")?.as_str()).or(self.name.as_deref())?;
        Some(name.replace('-', "_"))
    }

    /// Whether Cargo could read the libraries and programs that it lists.
    fn has_valid_targets(&self) -> bool {
        let text = |value: &Value, key: &str| value.get(key).is_none_or(Value::is_str);
        let lib = self.doc.get("lib").is_none_or(|lib| lib.is_table() && text(lib, "path") && text(lib, "name"));
        let build = package(&self.doc).and_then(|p| p.get("build")).is_none_or(|build| build.is_str() || build.is_bool());
        let named = |target: &Value| target.get("name").is_some_and(Value::is_str) && text(target, "path");
        let lists = ["bin", "test", "bench", "example"].iter().filter_map(|kind| self.doc.get(*kind));
        lib && build && lists.into_iter().all(|list| list.as_array().is_some_and(|targets| targets.iter().all(named)))
    }
}

/// All manifests of one side, also those that the policy leaves out: a dependency can lead to them.
#[derive(Default)]
pub(super) struct Manifests {
    pub docs: BTreeMap<String, Manifest>,
    /// Those that have an error. What depends on them has no known owner.
    broken: BTreeSet<String>,
    /// The packages, each with the manifest of its workspace.
    pub packages: BTreeMap<String, Option<String>>,
}

impl Manifests {
    pub fn of(sources: &Sources, errors: &mut Errors) -> Self {
        let mut all = Self::default();
        for (path, raw) in sources.iter().filter(|(path, _)| split(path).1 == "Cargo.toml") {
            match Manifest::parse(raw) {
                Ok(manifest) => {
                    all.docs.insert(path.clone(), manifest);
                }
                Err((cause, line)) => {
                    errors.insert(error(path, cause, line, ""));
                    all.broken.insert(path.clone());
                }
            }
        }
        let owners = all.memberships();
        let mut packages = BTreeMap::new();
        for (path, manifest) in all.docs.iter().filter(|(_, manifest)| manifest.name.is_some()) {
            let cause = match owners.get(path.as_str()) {
                Some(Err(cause)) => *cause,
                _ if !manifest.has_valid_targets() => "cargo-target",
                root => {
                    let root = root.and_then(|root| root.as_ref().ok());
                    packages.insert(path.clone(), root.map(|root| (*root).to_owned()));
                    continue;
                }
            };
            errors.insert(error(path, cause, None, ""));
        }
        all.packages = packages;
        all
    }

    /// The workspace of each manifest that has one. A package names it, or it is the nearest above, even if that one
    /// excludes the package. Path dependencies of a member below its workspace are members too.
    fn memberships(&self) -> BTreeMap<&str, Result<&str, Cause>> {
        let mut eligible = BTreeMap::new();
        let mut pending = Vec::new();
        for source in self.docs.keys() {
            let directory = split(source).0;
            let Some((root, workspace)) = above(directory).find_map(|dir| {
                let (path, manifest) = self.docs.get_key_value(&beside(dir, "Cargo.toml"))?;
                Some((path.as_str(), manifest.doc.get("workspace")?))
            }) else {
                continue;
            };
            let member = directory[split(root).0.len()..].trim_start_matches('/');
            let listed = |key| matches_posix_glob(member, &folders(workspace, key).unwrap_or_default());
            if source == root || !listed("exclude") {
                eligible.insert(source.as_str(), root);
                if source == root || listed("members") {
                    pending.push(source.as_str());
                }
            }
        }
        let mut owners = BTreeMap::new();
        while let Some(source) = pending.pop() {
            let root = eligible[source];
            if owners.insert(source, Ok(root)).is_some() {
                continue;
            }
            let paths = self.docs[source].rows.iter().filter_map(|row| row.dep.get("path")?.as_str());
            for dest in paths.filter_map(|path| manifest_at(split(source).0, path)) {
                if let Some((&child, &workspace)) = eligible.get_key_value(dest.as_str())
                    && workspace == root
                {
                    pending.push(child);
                }
            }
        }
        for (source, manifest) in &self.docs {
            let Some(named) = package(&manifest.doc).and_then(|p| p.get("workspace")) else { continue };
            let found = named.as_str().and_then(|path| manifest_at(split(source).0, path));
            let owner = match found {
                Some(path) if self.broken.contains(&path) => {
                    owners.remove(source.as_str());
                    continue;
                }
                Some(path) => self.docs.get_key_value(&path).filter(|(_, root)| root.doc.contains_key("workspace")),
                None => None,
            };
            owners.insert(source, owner.map(|(root, _)| root.as_str()).ok_or("cargo-workspace"));
        }
        owners
    }

    /// The table that says where the crate of a dependency comes from, and the manifest that holds it. `None` if that
    /// manifest cannot be read.
    fn declaration<'a>(&'a self, source: &'a str, row: &'a Row) -> Result<Option<(&'a str, &'a Value)>, Cause> {
        const WRONG: Cause = "cargo-workspace-dependency";
        let Some(inherits) = row.dep.get("workspace") else { return Ok(Some((source, &row.dep))) };
        let own = ["path", "package", "version", "git", "registry"].iter().any(|key| row.dep.get(*key).is_some());
        if inherits.as_bool() != Some(true) || own {
            return Err(WRONG);
        }
        let Some(root) = self.packages.get(source).and_then(Option::as_deref) else {
            let named = package(&self.docs[source].doc).and_then(|p| p.get("workspace")?.as_str());
            let named = named.and_then(|path| manifest_at(split(source).0, path));
            let mut roots = above(split(source).0).map(|dir| beside(dir, "Cargo.toml")).chain(named);
            return if roots.any(|root| self.broken.contains(&root)) { Ok(None) } else { Err(WRONG) };
        };
        let shared = self.docs[root].doc.get("workspace").and_then(|workspace| workspace.get("dependencies")?.get(&row.alias));
        shared.map(|dep| Some((root, dep))).ok_or(WRONG)
    }

    /// Whom a row names, the table that says so, and what is wrong with it.
    pub fn named<'a>(&'a self, source: &'a str, row: &'a Row) -> (Owner, &'a Value, Option<Cause>) {
        let (dir, dep) = match self.declaration(source, row) {
            Ok(Some((declaring, dep))) => (split(declaring).0, dep),
            nobody => return (Owner::Unknown(String::new()), &row.dep, nobody.err()),
        };
        match self.owner(dir, &row.alias, dep) {
            Ok(owner) => (owner, dep, None),
            Err(cause) => (Owner::untold(dir, dep), dep, Some(cause)),
        }
    }

    /// Whom a dependency names. Its path starts at `dir`.
    pub fn owner(&self, dir: &str, alias: &str, dep: &Value) -> Result<Owner, Cause> {
        const WRONG: Cause = "cargo-dependency";
        if !is_name(alias) {
            return Err(WRONG);
        }
        let table = match dep {
            Value::String(_) => return Ok(Owner::External(alias.into())),
            Value::Table(table) if !table.is_empty() => table,
            _ => return Err(WRONG),
        };
        if ["git", "registry", "version"].iter().any(|key| table.get(*key).is_some_and(|value| !value.is_str())) {
            return Err(WRONG);
        }
        let name = table.get("package").map_or(Some(alias), Value::as_str).filter(|name| is_name(name)).ok_or(WRONG)?;
        let Some(path) = table.get("path") else { return Ok(Owner::External(name.into())) };
        let path = path.as_str().filter(|path| !path.is_empty()).ok_or("cargo-dependency-path")?;
        let Some(dest) = manifest_at(dir, path) else { return Ok(Owner::untold(dir, dep)) };
        if self.broken.contains(&dest) {
            return Ok(Owner::untold(dir, dep));
        }
        let found = self.docs.get(&dest).ok_or("cargo-path-manifest")?;
        if found.name.as_deref() != Some(name) {
            return Err("cargo-package-identity");
        }
        Ok(Owner::Path(dest))
    }
}

/// The folder and all folders above it, the nearest first.
pub(super) fn above(dir: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(dir), |dir| (!dir.is_empty()).then(|| split(dir).0))
}

/// The path of a file in a folder.
pub(super) fn beside(dir: &str, name: &str) -> String {
    if dir.is_empty() { name.into() } else { format!("{dir}/{name}") }
}

fn manifest_at(dir: &str, path: &str) -> Option<String> {
    join(dir, path).map(|dir| beside(&dir, "Cargo.toml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_has_the_spelling_of_cargo_metadata() {
        for (key, wanted) in [
            ("cfg( unix )", "cfg(unix)"),
            ("cfg( all( unix ,not(target_os=\"macos\"), ) )", "cfg(all(unix, not(target_os = \"macos\")))"),
            ("cfg(feature  =  \"a ,b=c ( d )\")", "cfg(feature = \"a ,b=c ( d )\")"),
            ("cfg(any(x = \"y\"", "cfg(any(x = \"y\""),
            ("cfg(all(unix,target_os=\"linux\"))", "cfg(all(unix, target_os = \"linux\"))"),
            ("cfg(any( not( windows ) , r#x = \" a,b \", ))", "cfg(any(not(windows), r#x = \" a,b \"))"),
            ("cfg(all())", "cfg(all())"),
            ("x86_64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"),
            ("cfg(not(unix,windows))", "cfg(not(unix,windows))"),
            ("cfg( unix windows)", "cfg( unix windows)"),
            ("cfg( all)", "cfg( all)"),
            ("cfg( 9a)", "cfg( 9a)"),
        ] {
            assert_eq!(scope(key), wanted);
        }
        let deep = format!("cfg({}unix{})", "not( ".repeat(100_000), ")".repeat(100_000));
        assert_eq!(scope(&deep), deep);
    }

    #[test]
    fn a_dependency_has_the_place_of_its_name() {
        let text = "\u{feff}# é\r\ndependencies.'a'.version = '1'\n[target.'cfg(unix)'.dependencies.\"b\"]\nversion = '2'\n";
        let manifest = Manifest::parse(text.as_bytes()).unwrap();
        let places: Vec<_> = manifest.rows.iter().map(|row| (row.alias.as_str(), row.scope.as_deref(), row.line, row.offset)).collect();
        assert_eq!(places, [("a", None, 2, 17), ("b", Some("cfg(unix)"), 3, 68)]);
    }
}
