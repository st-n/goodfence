//! Every script belongs to the nearest `.asmdef` or `.asmref` above it, or to a default assembly of Unity.
use super::{
    super::{
        ctx::{Ctx, Listing, UnityIndex, text},
        layout::split,
    },
    descriptor::{self, Assembly, Form, MANIFEST, Operand, Result, broken, quoted, too_much},
};
use crate::{
    custody::paths::fold_key,
    graph::{Package, Reference, Role, Roles},
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MAX_FILE: usize = 1 << 20;
const MAX_BYTES: usize = 16 << 20;
const MAX_FILES: usize = 4096;
const MAX_ASSEMBLIES: usize = 1024;
const MAX_REFERENCES: usize = 1_000_000;
/// Files that are read at once.
const BATCH: usize = 64;
const DESCRIPTORS: [&str; 3] = [".asmdef", ".asmref", ".asmdef.meta"];
/// Assemblies of Unity that a rule can name without a setting.
const BUILTIN: [&str; 4] = ["UnityEditor", "UnityEditor.TestRunner", "UnityEngine.TestRunner", "dll:nunit.framework.dll"];
/// Unity compiles these before all other scripts, if they lie directly in `Assets`.
const FIRST_PASS: [&str; 4] = ["Plugins", "Standard Assets", "Pro Standard Assets", "iPhone Standard Assets"];

/// Unity reads the names of its own folders in any case: `HasEditorSpecialFolder` and `MatchClosest` below
/// `Editor/Mono/Scripting/ScriptCompilation` of UnityCsReference. `Tests` is none of them.
fn is_editor(folder: &str) -> bool {
    folder.eq_ignore_ascii_case("Editor")
}
fn is_first_pass(folder: &str) -> bool {
    FIRST_PASS.iter().any(|name| folder.eq_ignore_ascii_case(name))
}
/// The folder of Unity's own that `folder` is or lies in: directly in `Assets`, or `Assets/Plugins/Editor`.
fn own_folder(folder: &str) -> Option<&str> {
    let parts: Vec<&str> = folder.splitn(4, '/').collect();
    let depth = match parts[..] {
        ["Assets", top, next, ..] if top.eq_ignore_ascii_case("Plugins") && is_editor(next) => 3,
        ["Assets", top, ..] if is_editor(top) || is_first_pass(top) => 2,
        _ => return None,
    };
    Some(&folder[..parts[..depth].iter().map(|part| part.len() + 1).sum::<usize>() - 1])
}

/// Unity itself does not look at these.
fn is_ignored(path: &str) -> bool {
    path.split('/').any(|part| part.starts_with('.') || part.ends_with('~'))
}

fn is_descriptor(path: &str) -> bool {
    DESCRIPTORS.iter().any(|suffix| path.ends_with(suffix))
}

#[derive(Default)]
struct Inventory<'a> {
    scripts: Vec<&'a str>,
    metadata: Vec<&'a str>,
}

/// Looks at the whole trees, also at what the policy leaves out: a folder that nobody checks can own a checked script.
fn inventory(listing: &Listing) -> Result<Inventory<'_>> {
    let mut found = Inventory::default();
    let mut spellings: HashMap<String, &str> = HashMap::new();
    let mut assemblies = 0;
    let paths: BTreeSet<&String> = listing.files.keys().chain(listing.blocked.keys()).collect();
    for path in paths {
        if !matches!(path.split('/').next(), Some("Assets" | "Packages")) || is_ignored(path) {
            continue;
        }
        let lower = path.to_lowercase();
        let (is_script, is_metadata) = (lower.ends_with(".cs"), is_descriptor(&lower) || path == MANIFEST);
        if let Some(cause) = listing.blocked.get(path) {
            // Nobody sees what lies behind a link or in a submodule.
            if is_script || is_metadata || matches!(cause.as_str(), "symlink" | "gitlink") {
                return Err(broken(path, cause, ""));
            }
        }
        if !is_script && !is_metadata {
            continue;
        }
        if is_metadata && path != MANIFEST && !is_descriptor(path) {
            return Err(broken(path, "unity-descriptor-case", ""));
        }
        // A sidecar also stands for the file that it describes, even if that one is missing.
        let implied = path.strip_suffix(".meta").filter(|_| is_metadata);
        let mut current = Some(path.as_str());
        while let Some(part) = current.filter(|part| !part.is_empty()) {
            if let Some(cause) = listing.blocked.get(part) {
                return Err(broken(part, cause, ""));
            }
            match spellings.insert(fold_key(part), part) {
                Some(prior) if prior == part => break,
                Some(prior) => return Err(broken(path, "unity-path-collision", quoted(prior))),
                None => {}
            }
            current = implied.filter(|_| part == path).or_else(|| Some(split(part).0));
        }
        if is_script {
            found.scripts.push(path);
            continue;
        }
        found.metadata.push(path);
        assemblies += usize::from(path.ends_with(".asmdef"));
        if assemblies > MAX_ASSEMBLIES || found.metadata.len() > MAX_FILES {
            return Err(too_much(path, "unity-metadata-count-cap"));
        }
    }
    if !listing.dirs.contains("Assets") {
        return Err(broken("Assets", "unity-missing-assets", ""));
    }
    Ok(found)
}

/// One `.asmdef` or `.asmref`, and what the scripts below it get from it.
struct Marker {
    operands: Vec<Operand>,
    owner: String,
    roles: Roles,
}

enum Target {
    File(String),
    External(String),
    Unknown,
}

struct Project<'a> {
    listing: &'a Listing,
    markers: BTreeMap<String, Marker>,
    /// The marker of each folder.
    regions: HashMap<String, String>,
    /// The folder of each `.asmref` without a target, and the place of its reference.
    missing: BTreeMap<String, usize>,
    /// The package manager adds packages that are not in the repository, and one of them can have the target.
    has_unseen_packages: bool,
    /// The file of each assembly, by name and by GUID.
    names: BTreeMap<String, String>,
    guids: HashMap<String, String>,
    /// Assemblies from outside the repository, by name and by `GUID:`.
    external: HashMap<String, String>,
}

/// An assembly outside the repository or a name proves nothing about the code, but nobody may depend on it by mistake.
fn assembly_roles(name: &str, source: BTreeSet<Role>) -> Roles {
    let mut destination = source.clone();
    if name.split('.').any(|part| part == "Editor") {
        destination.insert(Role::Editor);
    }
    if name.split('.').any(|part| part == "Tests") || name.ends_with("Tests") {
        destination.insert(Role::Tests);
    }
    Roles { source, destination }
}

fn member_roles(folder: &str, assembly: &Roles) -> Roles {
    let mut roles = assembly.clone();
    for part in folder.split('/') {
        if is_editor(part) {
            roles.destination.insert(Role::Editor);
        } else if part == "Tests" {
            roles.destination.insert(Role::Tests);
        }
    }
    roles
}

impl<'a> Project<'a> {
    fn new(ctx: &Ctx<'a>) -> Self {
        let mut external: HashMap<String, String> = BUILTIN.iter().map(|name| (name.to_string(), name.to_string())).collect();
        for assembly in ctx.cfg.csharp.iter().flat_map(|csharp| &csharp.external_assemblies) {
            external.insert(assembly.name.clone(), assembly.name.clone());
            if let Some(guid) = &assembly.guid {
                external.insert(format!("GUID:{}", guid.to_ascii_lowercase()), assembly.name.clone());
            }
        }
        Self {
            listing: ctx.listing,
            markers: BTreeMap::new(),
            regions: HashMap::new(),
            missing: BTreeMap::new(),
            has_unseen_packages: false,
            names: BTreeMap::new(),
            guids: HashMap::new(),
            external,
        }
    }

    fn load(&mut self, ctx: &Ctx<'_>, paths: &[&str]) -> Result<()> {
        let mut folded = BTreeSet::new();
        let mut bytes = 0;
        for batch in paths.chunks(BATCH) {
            for (path, raw) in batch.iter().zip(ctx.read.read(batch)?) {
                let raw = raw.ok_or_else(|| broken(path, "missing-input", ""))?;
                bytes += raw.len();
                if raw.len() > MAX_FILE || bytes > MAX_BYTES {
                    return Err(too_much(path, "unity-metadata-byte-cap"));
                }
                let text = text(&raw).map_err(|cause| broken(path, if cause == "nul-byte" { "unity-nul" } else { "unity-encoding" }, ""))?;
                self.add(path, &text, &mut folded)?;
            }
        }
        Ok(())
    }

    fn add(&mut self, path: &str, text: &str, folded: &mut BTreeSet<String>) -> Result<()> {
        if let Some(provider) = path.strip_suffix(".meta") {
            let guid = descriptor::guid(path, text)?;
            if self.listing.files.contains_key(provider)
                && let Some(prior) = self.guids.insert(guid, provider.into())
            {
                return Err(broken(path, "unity-duplicate-guid", prior));
            }
            return Ok(());
        }
        let (doc, operands) = descriptor::parse(path, text)?;
        if path == MANIFEST {
            let (folders, others) = descriptor::packages(&doc)?;
            self.has_unseen_packages = others > 0;
            return self.check_packages(folders);
        }
        let assembly = match path.ends_with(".asmdef") {
            true => Some(descriptor::assembly(path, &doc)?),
            false => descriptor::joined(path, &doc).map(|()| None)?,
        };
        let folder = split(path).0;
        if let Some(prior) = self.regions.insert(folder.into(), path.into()) {
            return Err(broken(path, "unity-multiple-markers", prior));
        }
        let (owner, roles) = match assembly {
            Some(Assembly { name, source }) => {
                // Unity takes two spellings for one name, but a reference needs the exact one.
                if !folded.insert(fold_key(&name)) {
                    return Err(broken(path, "unity-duplicate-name", ""));
                }
                self.names.insert(name.clone(), path.into());
                let roles = member_roles(folder, &assembly_roles(&name, source));
                (name, roles)
            }
            // Its target gives it both, or the next marker above.
            None => Default::default(),
        };
        self.markers.insert(path.into(), Marker { operands, owner, roles });
        Ok(())
    }

    fn check_packages(&self, folders: Vec<&str>) -> Result<()> {
        for folder in folders {
            let steps = descriptor::package_steps(folder)?;
            for step in &steps {
                if let Some(cause) = self.listing.blocked.get(step) {
                    return Err(broken(step, cause, ""));
                }
            }
            let last = steps.last().map_or("", String::as_str);
            if last == "Packages" || !self.listing.dirs.contains(last) || is_ignored(last) {
                return Err(broken(MANIFEST, "unity-package-directory", ""));
            }
        }
        Ok(())
    }

    /// An `.asmref` takes over the owner and the roles of its target.
    fn resolve(&mut self, path: &str, operand: &Operand) -> Result<Target> {
        if operand.form == Form::Library {
            let key = format!("dll:{}", operand.text);
            return Ok(if self.external.contains_key(&key) { Target::External(key) } else { Target::Unknown });
        }
        let key = descriptor::identity(path, &operand.text)?;
        let local = match key.strip_prefix("GUID:") {
            Some(guid) => self.guids.get(guid),
            None => self.names.get(&key),
        };
        let (target, owner, roles) = if let Some(file) = local {
            let Some(provider) = self.markers.get(file) else { return Ok(Target::Unknown) };
            if file == path {
                return Err(broken(path, "unity-self-reference", provider.owner.clone()));
            }
            (Target::File(file.clone()), provider.owner.clone(), provider.roles.clone())
        } else if let Some(name) = self.external.get(&key) {
            let roles = assembly_roles(name, [Role::Runtime].into());
            (Target::External(format!("asm:{name}")), name.clone(), roles)
        } else {
            return Ok(Target::Unknown);
        };
        if operand.form == Form::Joined
            && let Some(marker) = self.markers.get_mut(path)
        {
            marker.owner = owner;
            marker.roles = member_roles(split(path).0, &roles);
        }
        Ok(target)
    }

    fn references(&mut self) -> Result<Vec<Reference>> {
        let mut refs = Vec::new();
        let mut graph = Package::default();
        for path in self.markers.keys().cloned().collect::<Vec<_>>() {
            let operands = self.markers.get_mut(&path).map(|marker| std::mem::take(&mut marker.operands)).unwrap_or_default();
            for operand in operands {
                let target = self.resolve(&path, &operand)?;
                if operand.form == Form::Joined && matches!(target, Target::Unknown) {
                    self.missing.insert(split(&path).0.into(), refs.len());
                }
                let owner = &self.markers[&path].owner;
                if operand.form == Form::Assembly
                    && let Target::File(file) = &target
                {
                    graph.link(owner, &self.markers[file].owner, (path.clone(), operand.line));
                }
                if refs.len() == MAX_REFERENCES {
                    return Err(too_much(".", "engine-contribution-cap"));
                }
                let (paths, externals) = match target {
                    Target::File(file) => (vec![file], vec![]),
                    Target::External(name) => (vec![], vec![name]),
                    Target::Unknown => (vec![], vec![]),
                };
                refs.push(Reference {
                    source: path.clone(),
                    lang: "csharp".into(),
                    site: (operand.line, operand.offset, operand.form.name().into(), owner.clone()),
                    operand: operand.text,
                    paths,
                    externals,
                    unknown: false,
                    local_only: false,
                    editor_guard: false,
                    dev: false,
                });
            }
        }
        if let Some(cycle) = graph.components().first() {
            let names: Vec<String> = cycle.iter().map(|name| quoted(name)).collect();
            return Err(broken(&self.names[&cycle[0]], "unity-assembly-cycle", format!("({})", names.join(", "))));
        }
        Ok(refs)
    }

    /// The assembly and the roles of what lies in `folder`, and whether a marker decides about them. An `.asmref`
    /// without a target decides nothing, as in Unity. Where the repository does not tell which of two assemblies it is,
    /// the roles of both count, so that no rule and no receipt is left out.
    fn member(&self, folder: &str) -> (String, Roles, bool) {
        // A marker above one of these reaches it up to Unity 2022.1 and not since, except for an `.asmdef` in `Assets`.
        let is_all = self.regions.get("Assets").is_some_and(|path| path.ends_with(".asmdef"));
        let own = own_folder(folder).filter(|_| !is_all).unwrap_or_default();
        let (mut decides, mut other) = (None, Roles::default());
        let mut at = folder;
        while decides.is_none() && !at.is_empty() {
            if self.missing.contains_key(at) {
                if self.has_unseen_packages {
                    other.source.insert(Role::Runtime);
                    other.destination.extend([Role::Runtime, Role::Editor, Role::Tests]);
                }
            } else if let Some(path) = self.regions.get(at) {
                let marker = &self.markers[path];
                if at.len() < own.len() {
                    other.source.extend(&marker.roles.source);
                    other.destination.extend(&marker.roles.destination);
                } else {
                    decides = Some(marker);
                }
            }
            at = split(at).0;
        }
        let (owner, mut roles) = if let Some(marker) = decides {
            (marker.owner.clone(), marker.roles.clone())
        } else {
            let (owner, role) = match folder.split('/').any(is_editor) {
                true => ("Assembly-CSharp-Editor", Role::Editor),
                false => ("Assembly-CSharp", Role::Runtime),
            };
            let source = BTreeSet::from([role, Role::Default]);
            (owner.into(), Roles { destination: source.clone(), source })
        };
        roles.source.extend(other.source);
        roles.destination.extend(other.destination);
        (owner, member_roles(folder, &roles), decides.is_some())
    }

    fn build(mut self, scripts: &[&str]) -> Result<UnityIndex> {
        let mut index = UnityIndex { refs: self.references()?, ..UnityIndex::default() };
        for (folder, place) in self.missing.clone() {
            let (owner, roles, _) = self.member(&folder);
            let reference = &mut index.refs[place];
            let advice = if self.has_unseen_packages { "; if a package has it, name it in `external_assemblies`" } else { "" };
            let (path, name) = (quoted(&reference.source), quoted(&reference.operand));
            index.notices.push(format!("Unity assembly reference {path} finds no {name}, its scripts stay in {}{advice}", quoted(&owner)));
            self.markers.insert(reference.source.clone(), Marker { operands: vec![], owner: owner.clone(), roles });
            reference.site.3 = owner;
        }
        for (path, marker) in &self.markers {
            index.owners.insert(path.clone(), marker.owner.clone());
            index.roles.insert(path.clone(), marker.roles.clone());
        }
        for &path in scripts {
            let folder = split(path).0;
            let (owner, roles, has_marker) = self.member(folder);
            if has_marker {
                let differs = |role| roles.destination.contains(&role) && !roles.source.contains(&role);
                if differs(Role::Editor) || differs(Role::Tests) {
                    let owner: String = owner.chars().take(128).collect();
                    index.notices.push(format!("Unity explicit membership mismatch {} in {}", quoted(path), quoted(&owner)));
                }
            } else {
                index.notices.push(format!("Unity default ownership {} in {owner}", quoted(path)));
                if own_folder(folder).and_then(|own| own.split('/').nth(1)).is_some_and(is_first_pass) {
                    index.notices.push(format!("Unity legacy first-pass folder {}", quoted(path)));
                }
            }
            index.owners.insert(path.into(), owner);
            index.roles.insert(path.into(), roles);
        }
        index.names = self.names.into_keys().collect();
        Ok(index)
    }
}

/// Reads paths and descriptors, never a script.
pub(super) fn index(ctx: &Ctx<'_>) -> Result<UnityIndex> {
    let found = inventory(ctx.listing)?;
    let mut project = Project::new(ctx);
    project.load(ctx, &found.metadata)?;
    project.build(&found.scripts)
}
