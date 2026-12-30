//! What the includes of the project show about a proposal, before anybody accepts it.
use super::{
    inventory::{Inventory, above, is_header, key},
    notes::Notes,
    rules::{EDITOR_SDK, is_shipped},
};
use crate::{
    authority::layers::cpp::{CppLayers, is_external},
    custody::paths::fold_key,
    graph::{Package, Rule},
    resolvers::{
        LayerError,
        cpp::{
            scan_layers,
            types::{Candidates, ClosureSink},
        },
        ctx::{Ctx, Listing},
        split,
    },
    types::FenceResult,
    verbs::cpp_import::{profiles::MOST, reading::Reading},
};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

/// A place in a file: its path and the characters before it.
type Place = (String, usize);

#[derive(Default)]
pub struct Audit {
    pub reading: Reading,
    /// Files with something that nobody can read, and the cause.
    broken: BTreeSet<(String, String)>,
    /// Requests without an answer in one of the searches: the line, and what each search says.
    open: BTreeMap<(Place, String), (u32, BTreeSet<String>)>,
    edges: BTreeSet<(String, String)>,
    generated: BTreeMap<Place, (u32, String)>,
    /// The last include of each file.
    last: BTreeMap<String, usize>,
}

/// The name between the quotes or angles.
fn name(operand: &str) -> Option<&str> {
    let inside = |open, close| operand.strip_prefix(open)?.strip_suffix(close);
    inside('"', '"').or_else(|| inside('<', '>')).filter(|name| !name.is_empty())
}

/// Whether the repository itself seems to have the header, so that nobody may call it external.
fn is_own(note: &str) -> bool {
    ["missing internal header", "tracked takeover ", "cpp-root-evidence ", "invalid UHT generated header use", "suffix evidence "]
        .iter()
        .any(|start| note.starts_with(start))
}

impl ClosureSink for Audit {
    /// The check reports such a file for each rule that it concerns. The rest of the project can still have its rules.
    fn error(&mut self, error: LayerError) -> FenceResult<()> {
        self.broken.insert((error.path.clone(), error.cause.clone()));
        self.reading.fault(error);
        Ok(())
    }

    fn source(&mut self, path: &str) {
        self.reading.opened.insert(path.into());
    }

    fn found(&mut self, Candidates { reference, .. }: Candidates) -> FenceResult<()> {
        let (line, offset, form, note) = reference.site;
        let place = (reference.source, offset);
        if form.starts_with("cpp-include") || form.starts_with("cpp-import") {
            let last = self.last.entry(place.0.clone()).or_default();
            *last = offset.max(*last);
        }
        if name(&reference.operand).is_some_and(|name| name.ends_with(".generated.h")) {
            self.generated.insert(place.clone(), (line, note.clone()));
        }
        self.edges.extend(reference.paths.into_iter().map(|path| (place.0.clone(), path)));
        if reference.unknown {
            self.open.entry((place, reference.operand)).or_insert_with(|| (line, BTreeSet::new())).1.insert(note);
        }
        Ok(())
    }
}

/// What it says about a header that a module asks for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Witness {
    /// The engine has it for the game.
    Shipped,
    /// The engine has it, perhaps for the editor alone.
    Tools,
    /// A shipped module that also sees the editor, or whose build file says not everything. It can ask for a header
    /// that it may not have, and then the request has to stay open.
    Unsure,
    /// Its build file is read completely and gives it nothing of the engine, also not through another module.
    Outside,
}

fn witness(inventory: &Inventory, dir: &str) -> Option<Witness> {
    let visible = inventory.visible(dir);
    let sees_editor = visible.engine.iter().any(|name| EDITOR_SDK.iter().any(|sdk| key(sdk) == key(name)));
    let is_shipped = is_shipped(inventory.modules[dir].group);
    if is_shipped && (sees_editor || visible.is_open) {
        return Some(Witness::Unsure);
    }
    if visible.engine.is_empty() {
        // A library without a type is often not compiled here, and has headers of its own system.
        return (!visible.is_open && inventory.modules[dir].group.is_some()).then_some(Witness::Outside);
    }
    Some(if is_shipped { Witness::Shipped } else { Witness::Tools })
}

/// Names for the policy.
#[derive(Default)]
pub struct EngineHeaders {
    pub external: BTreeSet<String>,
    /// Those that no shipped module asks for.
    pub unshipped: BTreeSet<String>,
    /// The folders of the modules that see nothing of the engine.
    pub outside: BTreeSet<String>,
    /// Source files of those modules, with a header that they ask for all the same.
    pub refused: BTreeSet<(String, String)>,
}

/// The names of the repository, whatever their letters.
struct Names {
    /// Each path, and each end of it that starts with a name.
    files: HashSet<String>,
    folders: HashSet<String>,
}

impl Names {
    fn new(listing: &Listing) -> Self {
        let (mut files, mut folders) = (HashSet::new(), HashSet::new());
        for path in listing.files.keys().chain(listing.blocked.keys()) {
            let path = fold_key(path);
            files.extend(path.match_indices('/').map(|(end, _)| path[end + 1..].to_owned()));
            folders.extend(path.split('/').map(str::to_owned));
            files.insert(path);
        }
        Self { files, folders }
    }

    fn has_file(&self, name: &str) -> bool {
        self.files.contains(&fold_key(name))
    }

    /// Nobody knows what lies behind a link, so its name counts too.
    fn has_folder(&self, name: &str) -> bool {
        self.folders.contains(&fold_key(name))
    }
}

impl Audit {
    pub fn run(ctx: &Ctx<'_>, cfg: &CppLayers, rules: &[Rule]) -> FenceResult<Self> {
        let mut audit = Self::default();
        scan_layers(ctx, cfg, rules, &mut audit)?;
        audit.edges.retain(|(_, path)| (ctx.includes)(path));
        Ok(audit)
    }

    /// Names that an open request may stand for, but that the repository seems to have itself.
    pub fn required(&self) -> BTreeSet<String> {
        let own = self.open.iter().filter(|(_, (_, notes))| notes.iter().any(|note| is_own(note)));
        own.filter_map(|((_, operand), _)| name(operand)).map(str::to_owned).collect()
    }

    /// Headers that only the engine can have: no file here has the name, and a module asks for them whose build file
    /// names modules from outside of the repository. A name with a folder stands for the folder, if the repository has
    /// none of that name.
    pub fn engine_headers(&self, inventory: &Inventory, listing: &Listing) -> EngineHeaders {
        let own = inventory.by_name();
        let witnesses: BTreeMap<&str, Witness> = inventory.files.keys().filter_map(|dir| Some((dir.as_str(), witness(inventory, dir)?))).collect();
        let names = Names::new(listing);
        let outside = witnesses.iter().filter(|(_, witness)| **witness == Witness::Outside).map(|(dir, _)| (*dir).to_owned());
        let mut found = EngineHeaders { outside: outside.collect(), ..EngineHeaders::default() };
        let mut asked = BTreeMap::<String, (usize, BTreeSet<Witness>)>::new();
        for (((path, _), operand), (_, notes)) in &self.open {
            let Some(name) = name(operand) else { continue };
            let Some(witness) = inventory.owner(path).and_then(|dir| witnesses.get(dir)) else { continue };
            let is_missing = notes.iter().all(|note| matches!(note.as_str(), "quoted header miss" | "angle header miss" | "missing internal header"));
            let first = name.split_once('/').map(|(first, _)| first);
            let is_foreign = is_external(name) && !name.ends_with(".generated.h") && !first.is_some_and(|first| own.contains_key(&key(first)));
            if is_missing && is_foreign && !names.has_file(name) {
                if *witness == Witness::Outside {
                    found.refused.insert((path.clone(), name.to_owned()));
                    continue;
                }
                let folder = first.filter(|first| !names.has_folder(first)).map(|first| format!("{first}/**"));
                let (count, by) = asked.entry(folder.unwrap_or_else(|| name.to_owned())).or_default();
                *count += 1;
                by.insert(*witness);
            }
        }
        let is_sure = |by: &BTreeSet<Witness>| by.contains(&Witness::Shipped) || !by.contains(&Witness::Unsure);
        let mut asked: Vec<_> = asked.into_iter().filter(|(_, (_, by))| is_sure(by)).collect();
        // The policy has a limit. What does not fit stays open, and the headers with the most requests come first.
        asked.sort_by(|(a, (m, _)), (b, (n, _))| (n, a).cmp(&(m, b)));
        for (name, (_, by)) in asked.into_iter().take(MOST - EDITOR_SDK.len()) {
            if !by.contains(&Witness::Shipped) {
                found.unshipped.insert(name.clone());
            }
            found.external.insert(name);
        }
        found
    }

    pub fn report(&self, inventory: &Inventory, notes: &mut Notes) {
        for (path, cause) in &self.broken {
            notes.report(["unread-source", path, cause]);
        }
        self.report_generated(notes);
        self.report_modules(inventory, notes);
        for (((path, _), _), (line, _)) in &self.open {
            notes.report(["unresolved", path, &line.to_string()]);
        }
    }

    /// The build writes `A.generated.h` for `A.h`, and `A.h` includes it once and at last.
    fn report_generated(&self, notes: &mut Notes) {
        for ((path, offset), (line, note)) in &self.generated {
            let line = &line.to_string();
            let is_taken = note.contains("takeover") || note.contains("owner ");
            let kind = if note == "UHT generated header" { "uht-candidate" } else if is_taken { "tracked-takeover" } else { "uht-mismatch" };
            notes.report([kind, path, line]);
            if self.generated.range((path.clone(), 0)..=(path.clone(), usize::MAX)).nth(1).is_some() {
                notes.report(["uht-duplicate", path, line]);
            }
            if self.last.get(path).is_some_and(|last| last > offset) {
                notes.report(["uht-non-final", path, line]);
            }
        }
    }

    fn report_modules(&self, inventory: &Inventory, notes: &mut Notes) {
        let (mut incoming, mut outgoing, mut graph) = (BTreeMap::<&str, u32>::new(), BTreeMap::<&str, u32>::new(), Package::default());
        for (from, to) in &self.edges {
            if is_header(to) {
                *incoming.entry(to).or_default() += 1;
            }
            let Some(source) = inventory.owner(from) else { continue };
            let is_public = split(from).0 == source || ["Public", "Classes"].iter().any(|dir| from.starts_with(&format!("{source}/{dir}/")));
            if is_header(from) && is_public {
                *outgoing.entry(from).or_default() += 1;
            }
            let Some(target) = inventory.owner(to).filter(|target| *target != source) else { continue };
            graph.link(source, target, (from.clone(), 0));
            notes.report(["cross-module", from, to]);
            if !inventory.modules[source].root.is_empty() && inventory.modules[target].root.is_empty() {
                notes.report(["portability", from, to]);
            }
        }
        for (path, count) in outgoing {
            notes.report(["public-outgoing", path, &count.to_string()]);
        }
        let mut incoming: Vec<_> = incoming.into_iter().collect();
        incoming.sort_by_key(|&(path, count)| (std::cmp::Reverse(count), path));
        for (path, count) in incoming.into_iter().take(20) {
            notes.report(["incoming", &count.to_string(), path]);
        }
        for component in graph.components() {
            notes.report(["scc", &component.join(" "), &shortest_cycle(&component, &graph).join(" ")]);
        }
    }
}

/// The shortest way from a module back to itself, the first by name if there are more.
pub fn shortest_cycle(component: &[String], graph: &Package) -> Vec<String> {
    let next = |from: &str| graph.edges.range((from.to_owned(), String::new())..).map(|(edge, _)| edge);
    let mut best: Vec<String> = vec![];
    for start in component {
        let (mut open, mut seen) = (VecDeque::from([vec![start.clone()]]), BTreeSet::from([start]));
        'search: while let Some(route) = open.pop_front() {
            let last = &route[route.len() - 1];
            for (_, to) in next(last).take_while(|(from, _)| from == last) {
                let longer = || route.iter().chain([to]).cloned().collect::<Vec<_>>();
                if to == start {
                    let found = longer();
                    if best.is_empty() || (found.len(), &found) < (best.len(), &best) {
                        best = found;
                    }
                    break 'search;
                }
                if component.contains(to) && seen.insert(to) {
                    open.push_back(longer());
                }
            }
        }
    }
    best
}

/// Whether `path` lies below one of `dirs`.
pub fn is_below(path: &str, dirs: &BTreeSet<&str>) -> bool {
    above(path).any(|dir| dirs.contains(dir))
}
