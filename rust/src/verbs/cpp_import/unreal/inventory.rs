//! The modules of a project: what its descriptors declare, compared with the build files that are there.
use super::{
    build_file::{self, BuildFile},
    notes::Notes,
};
use crate::{
    custody::paths::fold_key,
    policy_values as values,
    resolvers::{
        cpp::index::{HEADERS, extension, is_seed},
        ctx::{self, Listing},
        split,
    },
    types::FenceResult,
    verbs::{
        cpp_import::compdb::Item,
        import_session::{Session, refused},
    },
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_DESCRIPTOR: usize = 1 << 20;
const MAX_DESCRIPTORS: usize = 1024;
const MAX_MODULES: usize = 4096;

/// Which programs a module is built into. A module may only use one that is there whenever it is there itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Group {
    Shared,
    Cooked,
    Server,
    Client,
    Program,
    Tools,
}

fn group(role: &str) -> Option<Group> {
    Some(match role {
        "Runtime" | "RuntimeNoCommandlet" | "RuntimeAndProgram" => Group::Shared,
        "CookedOnly" => Group::Cooked,
        "ServerOnly" => Group::Server,
        "ClientOnly" | "ClientOnlyNoCommandlet" => Group::Client,
        "Program" => Group::Program,
        "Editor" | "EditorNoCommandlet" | "EditorAndProgram" | "UncookedOnly" | "Developer" | "DeveloperTool" => Group::Tools,
        _ => return None,
    })
}

#[derive(Debug)]
pub struct Module {
    /// The folder of its project or plugin; empty for the project.
    pub root: String,
    pub name: String,
    /// `None` for a library of somebody else.
    pub group: Option<Group>,
    pub build: BuildFile,
}

#[derive(Debug, Default)]
pub struct Inventory {
    /// Descriptor, module, build file and declared type.
    pub rows: BTreeSet<[String; 4]>,
    /// By their folder.
    pub modules: BTreeMap<String, Module>,
    /// The headers and sources of each module that has any.
    pub files: BTreeMap<String, Vec<String>>,
}

/// The folders above `path`, the nearest first and without the root.
pub fn above(path: &str) -> impl Iterator<Item = &str> {
    path.rmatch_indices('/').map(|(end, _)| &path[..end])
}

/// Unreal takes the name of a module in any letters.
pub fn key(module: &str) -> String {
    module.to_lowercase()
}

/// Whether other files include `path`.
pub fn is_header(path: &str) -> bool {
    extension(path).is_some_and(|e| HEADERS.contains(&e.as_str()))
}

/// What the build shows to a module.
#[derive(Default)]
pub struct Visible<'a> {
    /// Other modules of the repository, in the order in which the build searches them.
    pub own: Vec<(&'a str, &'a Module)>,
    /// Modules that the repository does not have.
    pub engine: BTreeSet<&'a str>,
    /// Whether a build file on the way has a part that nobody can read, so that there can be more.
    pub is_open: bool,
}

impl Inventory {
    /// A module sees everything that its own build file names. Of each of those it sees what they name as public: their
    /// private dependencies are not passed on.
    pub fn visible<'a>(&'a self, dir: &'a str) -> Visible<'a> {
        let by_name = self.by_name();
        let mut found = Visible::default();
        let BuildFile { public, private, unread } = &self.modules[dir].build;
        found.is_open = !unread.is_empty() || self.modules[dir].build == BuildFile::default();
        let mut open: Vec<&String> = private.modules.iter().chain(&public.modules).rev().collect();
        let mut seen = HashSet::from([dir]);
        while let Some(name) = open.pop() {
            let Some(&(dir, module)) = by_name.get(&key(name)) else {
                found.engine.insert(name);
                continue;
            };
            if seen.insert(dir) {
                found.own.push((dir, module));
                found.is_open |= module.build == BuildFile::default() || module.build.unread.iter().any(|(_, list)| !list.starts_with("Private"));
                open.extend(module.build.public.modules.iter().rev());
            }
        }
        found
    }

    /// The modules by [`key`], each with its folder.
    pub fn by_name(&self) -> HashMap<String, (&str, &Module)> {
        self.modules.iter().map(|(dir, module)| (key(&module.name), (dir.as_str(), module))).collect()
    }

    /// The folder of the module that `path` lies in.
    pub fn owner(&self, path: &str) -> Option<&str> {
        above(path).find_map(|dir| self.modules.get_key_value(dir)).map(|(dir, _)| dir.as_str())
    }
}

fn ends(path: &str, endings: [&str; 2]) -> bool {
    let path = path.to_lowercase();
    endings.iter().any(|ending| path.ends_with(ending))
}

fn is_relevant(path: &str) -> bool {
    ends(path, [".uproject", ".uplugin"]) || matches!(path.to_lowercase().split('/').next(), Some("source" | "plugins"))
}

/// Where Unreal looks for a descriptor.
fn is_in_place(path: &str) -> bool {
    let (folder, name) = split(path);
    let is_named = |ending| name.strip_suffix(ending).is_some_and(|name| !name.is_empty());
    folder.is_empty() && is_named(".uproject") || folder.strip_prefix("Plugins/").is_some_and(|rest| !rest.is_empty()) && is_named(".uplugin")
}

/// The declared modules with their types.
fn declared(path: &str, raw: &[u8]) -> FenceResult<Vec<(String, String)>> {
    let wrong = |what: &str| refused(format!("{path}: {what}"));
    let raw = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let doc = serde_json::from_slice(raw).map_err(|e| wrong(&format!("no valid JSON at line {}", e.line())))?;
    let Item::Table(mut doc) = doc else { return Err(wrong("no JSON object")) };
    let rows = match doc.remove("Modules") {
        None => vec![],
        Some(Item::List(rows)) => rows,
        Some(_) => return Err(wrong("`Modules` is no list")),
    };
    let row = |row| {
        let Item::Table(mut row) = row else { return None };
        match (row.remove("Name"), row.remove("Type")) {
            (Some(Item::Text(name)), Some(Item::Text(role))) if !name.is_empty() && !role.is_empty() => Some((name, role)),
            _ => None,
        }
    };
    rows.into_iter().map(row).collect::<Option<_>>().ok_or_else(|| wrong("a module without `Name` or `Type`"))
}

struct Descriptors<'a> {
    /// By their folder.
    owners: BTreeMap<&'a str, &'a str>,
    /// The type of each module, by the folder of its descriptor and its name.
    roles: BTreeMap<(&'a str, String), String>,
}

fn descriptors<'a>(session: &'a Session, rows: &mut BTreeSet<[String; 4]>, notes: &mut Notes) -> FenceResult<Descriptors<'a>> {
    let paths: Vec<&str> = session.listing.files.keys().map(String::as_str).filter(|path| ends(path, [".uproject", ".uplugin"])).collect();
    if paths.len() > MAX_DESCRIPTORS {
        return Err(refused("too many Unreal descriptors"));
    }
    let mut found = Descriptors { owners: BTreeMap::new(), roles: BTreeMap::new() };
    let (mut bytes, mut modules, mut plugins) = (16 * MAX_DESCRIPTOR, MAX_MODULES, HashSet::new());
    for path in paths {
        let raw = session.read.read(&[path])?.pop().flatten().ok_or_else(|| refused(format!("{path}: cannot be read")))?;
        bytes = bytes.checked_sub(raw.len()).filter(|_| raw.len() <= MAX_DESCRIPTOR).ok_or_else(|| refused(format!("{path}: too large")))?;
        let declared = declared(path, &raw)?;
        modules = modules.checked_sub(declared.len()).ok_or_else(|| refused("too many Unreal modules"))?;
        let (root, name) = split(path);
        if found.owners.insert(root, path).is_some() || !is_in_place(path) {
            notes.manual("descriptor-layout");
        }
        if !root.is_empty() {
            if !plugins.insert(fold_key(name.rsplit_once('.').map_or(name, |(name, _)| name))) {
                notes.manual("duplicate-plugin");
            }
            if declared.is_empty() {
                notes.report(["content-plugin", path]);
            }
        }
        rows.insert([path.into(), String::new(), String::new(), String::new()]);
        for (name, role) in declared {
            let is_known = group(&role).is_some();
            if found.roles.insert((root, name), role).is_some() || !is_known {
                notes.manual("duplicate-or-unknown-role");
            }
        }
    }
    if found.owners.keys().any(|root| above(root).any(|dir| found.owners.contains_key(dir))) {
        notes.manual("nested-plugin");
    }
    if !found.owners.contains_key("") {
        notes.manual("missing-project");
    }
    Ok(found)
}

/// The module of a build file: its folder, the folder of its descriptor and its name.
fn place<'a>(path: &'a str, owners: &BTreeMap<&'a str, &'a str>) -> Option<(&'a str, &'a str, &'a str)> {
    let (dir, file) = split(path);
    let name = split(dir).1;
    let root = above(dir).find(|dir| owners.contains_key(dir)).unwrap_or_default();
    let is_word = name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && !name.starts_with(|c: char| c.is_ascii_digit());
    let is_there = owners.contains_key(root) && dir.starts_with(&source(root)) && file.strip_suffix(".Build.cs") == Some(name);
    (is_there && !name.is_empty() && is_word && values::selector("", dir).is_ok() && values::path("", dir).is_ok()).then_some((dir, root, name))
}

/// The folder with the modules of a descriptor.
pub fn source(root: &str) -> String {
    if root.is_empty() { "Source/".into() } else { format!("{root}/Source/") }
}

fn read_build(session: &Session, path: &str, notes: &mut Notes) -> FenceResult<BuildFile> {
    let raw = session.read.read(&[path])?.pop().flatten();
    let build = match raw.as_deref().map_or(Err("missing-input"), ctx::text) {
        Ok(text) => build_file::read(text),
        Err(cause) => {
            notes.report(["unread-build", path, cause]);
            return Ok(BuildFile::default());
        }
    };
    for (line, list) in &build.unread {
        notes.report(["unread-build", path, &line.to_string(), list]);
    }
    Ok(build)
}

pub fn discover(session: &Session, notes: &mut Notes) -> FenceResult<Inventory> {
    let Listing { files, dirs, blocked, .. } = &session.listing;
    if let Some((path, cause)) = blocked.iter().find(|(path, _)| is_relevant(path)) {
        return Err(refused(format!("{path}: {cause}; a module could hide behind it")));
    }
    let mut names = HashSet::new();
    if !files.keys().chain(dirs).all(|path| names.insert(fold_key(path))) {
        notes.manual("path-collision");
    }
    let mut found = Inventory::default();
    let Descriptors { owners, mut roles } = descriptors(session, &mut found.rows, notes)?;
    let mut seen = HashSet::new();
    for path in files.keys().filter(|path| ends(path, [".build.cs", ".target.cs"])) {
        if ends(path, [".target.cs"; 2]) {
            let (dir, file) = split(path);
            let is_there = split(dir).1 == "Source" && owners.contains_key(split(dir).0);
            if !is_there || file.strip_suffix(".Target.cs").is_none_or(str::is_empty) {
                notes.manual("invalid-marker");
            }
            continue;
        }
        let Some((dir, root, name)) = place(path, &owners) else {
            notes.manual("invalid-marker");
            continue;
        };
        let is_library = dir.strip_prefix(&source(root)) == Some(&format!("ThirdParty/{name}"));
        let role = roles.remove(&(root, name.to_owned())).unwrap_or_else(|| if is_library { "ThirdParty".into() } else { String::new() });
        if role.is_empty() || !seen.insert(key(name)) {
            notes.manual("untyped-or-duplicate-module");
        }
        seen.insert(key(name));
        let module = Module { root: root.into(), name: name.into(), group: group(&role), build: read_build(session, path, notes)? };
        found.modules.insert(dir.into(), module);
        found.rows.insert([owners[root].into(), name.into(), path.clone(), role]);
    }
    for (root, name) in roles.keys() {
        notes.manual("descriptor-only-module");
        notes.report(["missing-marker", root, name]);
    }
    if found.modules.keys().any(|dir| found.owner(dir).is_some()) {
        notes.manual("nested-module");
    }
    for path in files.keys().filter(|path| is_seed(path) && is_relevant(path)) {
        if let Some(dir) = found.owner(path).map(str::to_owned) {
            found.files.entry(dir).or_default().push(path.clone());
        } else {
            notes.manual("unplaced-source");
            notes.report(["unplaced-source", path]);
        }
    }
    Ok(found)
}
