//! Which modules may not include each other, as rules of the policy.
use super::{
    inventory::{Group, Inventory, Module, is_header},
    notes::line,
};
use crate::{
    graph::{Rule, sha256},
    resolvers::split,
    verbs::cpp_import::profiles::MOST,
};
use std::collections::BTreeSet;

/// A group, and those whose modules can be built without it.
const FORBIDDEN: [(Group, &str, &str, &[Group]); 5] = {
    use Group::*;
    [
        (Tools, "tools", "E", &[Shared, Cooked, Server, Client]),
        (Program, "program", "P", &[Shared, Cooked, Server, Client]),
        (Cooked, "target", "K", &[Shared]),
        (Server, "target", "V", &[Shared, Cooked, Client]),
        (Client, "target", "C", &[Shared, Cooked, Server]),
    ]
};

/// Modules of the engine that only the editor has.
pub const EDITOR_SDK: [&str; 2] = ["KismetCompiler", "UnrealEd"];

/// Whether every proposal names the headers `selector` as those of the editor.
pub fn is_of_editor(selector: &str) -> bool {
    EDITOR_SDK.iter().any(|sdk| below(sdk) == selector)
}

pub fn is_shipped(group: Option<Group>) -> bool {
    group.is_some_and(|group| !matches!(group, Group::Tools | Group::Program))
}

/// Folders of a module that the build searches, those for itself first.
pub const VISIBILITIES: [&str; 4] = ["Private", "Internal", "Public", "Classes"];

/// The name of a rule or profile. It stays the same while the module does.
pub fn id(tag: &str, module: Option<&Module>, group: &str) -> String {
    let (root, name) = module.map_or(("", ""), |module| (&module.root, &module.name));
    format!("ue-{tag}-{}", &sha256(line(&[root, name, tag, group].map(str::to_owned)).as_bytes())[..20])
}

/// The ending of a path with its dot.
fn extension_as_written(path: &str) -> &str {
    path.rfind('.').map_or("", |dot| &path[dot..])
}

/// The beginning of the names of the rules from [`engine`].
pub const ENGINE: &str = "ue-engine-";

/// The headers of the engine are declared for the whole project. A module in one of the folders `outside` sees nothing of
/// the engine, so it may use none of them.
pub fn engine(outside: &BTreeSet<String>, headers: &BTreeSet<String>) -> Vec<Rule> {
    let mut rules = Rules::default();
    rules.add("engine", None, "engine", &outside.iter().map(|dir| below(dir)).collect(), headers);
    rules.0
}

#[derive(Default)]
struct Rules(Vec<Rule>);

impl Rules {
    /// One rule for each pair of parts that the policy can hold.
    fn add(&mut self, tag: &str, module: Option<&Module>, group: &str, from: &BTreeSet<String>, to: &BTreeSet<String>) {
        let parts = |all: &BTreeSet<String>| all.iter().cloned().collect::<Vec<_>>().chunks(MOST).map(<[String]>::to_vec).collect::<Vec<_>>();
        let (id, about) = (id(tag, module, group), module.map_or(group, |module| &module.name));
        let to = parts(to);
        for (n, (from, to)) in parts(from).into_iter().flat_map(|from| to.iter().map(move |to| (from.clone(), to.clone()))).enumerate() {
            let (to, to_external) = if matches!(group, "sdk" | "engine") { (vec![], to) } else { (to, vec![]) };
            self.0.push(Rule {
                id: format!("{id}-{:03}", n + 1),
                langs: vec!["cpp".into()],
                from,
                from_role: None,
                to_role: None,
                except_from: vec![],
                to,
                to_external,
                dev: true,
                waivable: false,
                reason: format!("Unreal {tag} rules forbid direct dependencies on {about} from these sources."),
            });
        }
    }
}

fn below(dir: &str) -> String {
    format!("{dir}/**")
}

/// What other modules can include of the module in `dir`.
fn surface(dir: &str, files: &[String]) -> BTreeSet<String> {
    let direct = files.iter().filter(|path| split(path).0 == dir && is_header(path));
    let direct = direct.map(|path| format!("{dir}/*{}", extension_as_written(path)));
    let folders = VISIBILITIES[2..].iter().map(|name| format!("{dir}/{name}"));
    direct.chain(folders.filter(|folder| files.iter().any(|path| path.starts_with(&format!("{folder}/")))).map(|folder| below(&folder))).collect()
}

pub fn propose(inventory: &Inventory, dirs: &BTreeSet<String>) -> Vec<Rule> {
    let mut rules = Rules::default();
    // A selector without any file would be dead.
    let active = |takes: &dyn Fn(&str) -> bool| inventory.files.keys().filter(|dir| takes(dir)).map(|dir| below(dir)).collect::<BTreeSet<_>>();
    for (dir, module) in &inventory.modules {
        let surface = surface(dir, inventory.files.get(dir).map_or(&[], Vec::as_slice));
        for (folder, tag) in [("Private", "private"), ("Internal", "internal")] {
            let folder = format!("{dir}/{folder}");
            if dirs.contains(&folder) {
                let to = BTreeSet::from([below(&folder)]);
                rules.add(tag, Some(module), "", &active(&|other| other != dir), &to);
                rules.add(&format!("surface-{tag}"), Some(module), "", &surface, &to);
            }
        }
    }
    let group = |dir: &str| inventory.modules[dir].group;
    for (target, tag, letter, sources) in FORBIDDEN {
        let to = inventory.modules.iter().filter(|(_, module)| module.group == Some(target)).map(|(dir, _)| below(dir)).collect();
        rules.add(tag, None, letter, &active(&|dir| group(dir).is_some_and(|group| sources.contains(&group))), &to);
    }
    rules.add("editor-sdk", None, "sdk", &active(&|dir| is_shipped(group(dir))), &EDITOR_SDK.map(below).into());
    rules.0.sort_by(|a, b| a.id.cmp(&b.id));
    rules.0
}
