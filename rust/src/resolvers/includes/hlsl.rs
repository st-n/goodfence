//! Where the compilers of HLSL look for an include. They do not agree, so every file that one of them can take counts.
use super::{lines::Include, repo::{Found, Repo, Stop}};
use crate::{
    authority::layers::shaders::{Hlsl, Search, is_include},
    custody::paths::matches_posix_glob,
    resolvers::{layout::split, shader_ctx::{Fault, Work}},
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    rc::Rc,
};

/// The name of the search for files that no profile takes.
const FLAT: &str = "FLAT";
const MAX_OWNERS: usize = 256;

struct Profile<'a> {
    name: &'a str,
    quote_roots: &'a [String],
    include_roots: &'a [String],
}

/// One file as one profile reads it.
struct State<'a> {
    path: &'a str,
    folder: &'a str,
    profile: usize,
    /// The folders of all files that lead here. FXC looks for a quoted name in them too.
    above: FxHashSet<&'a str>,
    /// Those of them that the includes did not use yet.
    fresh: Vec<&'a str>,
    children: FxHashMap<&'a str, usize>,
    /// `None` until the file was read.
    includes: Option<Rc<[Include]>>,
    /// The files that each include finds.
    targets: Vec<BTreeSet<&'a str>>,
    /// The includes for which something that is no file stood in the way.
    hindered: BTreeSet<usize>,
    /// The includes that were looked for in a folder that is not there.
    unsearched: BTreeSet<usize>,
    /// Quoted names that are not in the own folder.
    inherited: Vec<usize>,
    queued: bool,
}

struct Walk<'r, 'a> {
    repo: &'r mut Repo<'a>,
    settings: &'a Hlsl,
    profiles: Vec<Profile<'a>>,
    states: Vec<State<'a>>,
    ids: FxHashMap<(&'a str, usize), usize>,
    queue: VecDeque<usize>,
}

/// Follows the includes from `seeds`. Every file is read once, and once more for each profile that comes to it.
pub(super) fn walk<'a>(repo: &mut Repo<'a>, settings: &'a Hlsl, seeds: &BTreeSet<&'a str>) -> Result<Vec<Found<'a>>, Stop> {
    let profile = |search: &'a Search| Profile { name: &search.id, quote_roots: &search.quote_roots, include_roots: &search.include_roots };
    let mut profiles: Vec<_> = settings.search.iter().map(profile).collect();
    profiles.push(Profile { name: FLAT, quote_roots: &[], include_roots: &settings.include_roots });
    let mut walk = Walk { repo, settings, profiles, states: Vec::new(), ids: FxHashMap::default(), queue: VecDeque::new() };
    walk.seed(seeds)?;
    while let Some(id) = walk.queue.pop_front() {
        walk.step(id)?;
    }
    Ok(walk.found()?)
}

impl<'a> Walk<'_, 'a> {
    fn seed(&mut self, seeds: &BTreeSet<&'a str>) -> Result<(), Fault> {
        for path in seeds {
            let before = self.states.len();
            for (profile, search) in self.settings.search.iter().enumerate() {
                self.repo.tree.charge(Work::Probe, search.from.len())?;
                if matches_posix_glob(path, &search.from) {
                    self.state(path, profile)?;
                }
            }
            if self.states.len() == before {
                self.state(path, self.settings.search.len())?;
            }
        }
        Ok(())
    }

    fn state(&mut self, path: &'a str, profile: usize) -> Result<usize, Fault> {
        if let Some(&id) = self.ids.get(&(path, profile)) {
            return Ok(id);
        }
        self.repo.tree.charge(Work::State, 1)?;
        let id = self.states.len();
        let folder = match split(path).0 {
            "" => ".",
            folder => folder,
        };
        self.states.push(State {
            path,
            folder,
            profile,
            above: FxHashSet::default(),
            fresh: Vec::new(),
            children: FxHashMap::default(),
            includes: None,
            targets: Vec::new(),
            hindered: BTreeSet::new(),
            unsearched: BTreeSet::new(),
            inherited: Vec::new(),
            queued: true,
        });
        self.ids.insert((path, profile), id);
        self.queue.push_back(id);
        Ok(id)
    }

    /// Goes on after a fault. The file that a link hides may be the right one, so no other explains the include.
    fn settle(&mut self, id: usize, site: usize, include: &Include, found: Result<bool, Fault>) -> Result<bool, Fault> {
        if found.is_err() {
            self.states[id].hindered.insert(site);
        }
        self.repo.settle(found, self.states[id].path, include)
    }

    fn step(&mut self, id: usize) -> Result<(), Stop> {
        let state = &mut self.states[id];
        state.queued = false;
        let fresh = std::mem::take(&mut state.fresh);
        // A new child gets all folders with its first include. This one only brings what came since then.
        let children: Vec<_> = state.children.values().copied().collect();
        for child in children {
            self.lead(child, &fresh)?;
        }
        let path = self.states[id].path;
        let includes = match self.states[id].includes.clone() {
            Some(includes) => includes,
            None => {
                let waiting = self.queue.iter().map(|&id| self.states[id].path);
                let includes = self.repo.includes(path, waiting)?;
                self.states[id].includes = Some(includes.clone());
                self.states[id].targets = vec![BTreeSet::new(); includes.len()];
                for (site, include) in includes.iter().enumerate() {
                    let found = self.open(id, site, include).map(|()| false);
                    self.settle(id, site, include, found)?;
                }
                includes
            }
        };
        for site in self.states[id].inherited.clone() {
            let include = &includes[site];
            for folder in &fresh {
                let found = self.probe(id, site, folder, include.name.as_deref().unwrap_or_default(), true);
                self.settle(id, site, include, found)?;
            }
        }
        Ok(())
    }

    /// Looks for an include everywhere but in the folders above.
    fn open(&mut self, id: usize, site: usize, include: &Include) -> Result<(), Fault> {
        self.repo.tree.charge(Work::Owner, 1)?;
        let Some(name) = include.name.as_deref() else { return Ok(()) };
        if name.starts_with('/') || name == "Assets" || name.starts_with("Assets/") || name.starts_with("Packages/") {
            return self.open_virtual(id, site, name);
        }
        let (folder, profile) = (self.states[id].folder, self.states[id].profile);
        let Profile { quote_roots, include_roots, .. } = self.profiles[profile];
        let mut roots = [quote_roots, include_roots];
        if include.quoted {
            let found = self.probe(id, site, folder, name, true);
            if self.settle(id, site, include, found)? {
                return Ok(());
            }
            self.states[id].inherited.push(site);
        } else {
            roots[0] = &[];
        }
        // A fault in one root does not end the search in the next.
        // DXC looks in the roots even where FXC finds a file in a folder above.
        for root in roots.into_iter().flatten() {
            let found = self.probe(id, site, root, name, true);
            if self.settle(id, site, include, found)? {
                break;
            }
        }
        Ok(())
    }

    /// A path that the engine maps to a folder. The first mount that fits decides, also if the file is not there.
    fn open_virtual(&mut self, id: usize, site: usize, name: &str) -> Result<(), Fault> {
        if name.split('/').any(|part| part == "..") {
            return Err(Fault::new(name, "unsafe-path"));
        }
        for mount in &self.settings.mount {
            self.repo.tree.charge(Work::Probe, 1)?;
            match name.strip_prefix(&mount.prefix) {
                Some("") => return Ok(()),
                Some(rest) if rest.starts_with('/') => return self.probe(id, site, &mount.root, &rest[1..], false).map(drop),
                _ => {}
            }
        }
        if !name.starts_with('/') {
            self.probe(id, site, ".", name, false)?;
        }
        Ok(())
    }

    /// Adds the files that `name` below `folder` can mean. Returns whether the spelling is exact, which ends a search.
    fn probe(&mut self, id: usize, site: usize, folder: &str, name: &str, climbs: bool) -> Result<bool, Fault> {
        self.repo.tree.charge(Work::Probe, 1)?;
        let (files, is_exact) = self.repo.alike(folder, name, climbs)?;
        if folder != "." && !self.repo.tree.listing.dirs.contains(folder) {
            self.states[id].unsearched.insert(site);
        }
        for file in files {
            let state = &mut self.states[id];
            if !state.targets[site].insert(file) {
                continue;
            }
            self.repo.tree.charge(Work::Owner, 1)?;
            if state.children.contains_key(file) {
                continue;
            }
            let profile = state.profile;
            let child = self.state(file, profile)?;
            let state = &mut self.states[id];
            state.children.insert(file, child);
            let folders: Vec<_> = state.above.iter().copied().chain([state.folder]).collect();
            self.lead(child, &folders)?;
        }
        Ok(is_exact)
    }

    /// Tells a file which folders lead to it.
    fn lead(&mut self, child: usize, folders: &[&'a str]) -> Result<(), Fault> {
        self.repo.tree.charge(Work::Probe, folders.len())?;
        let state = &mut self.states[child];
        for folder in folders {
            if !state.above.insert(folder) {
                continue;
            }
            self.repo.tree.charge(Work::Owner, 1)?;
            state.fresh.push(folder);
            if !state.queued {
                state.queued = true;
                self.queue.push_back(child);
            }
        }
        Ok(())
    }

    fn is_external(&self, name: &str) -> bool {
        self.settings.external_includes.iter().any(|known| {
            let folder = known.strip_suffix("**").filter(|folder| folder.ends_with('/'));
            name == known || folder.is_some_and(|folder| name.starts_with(folder))
        })
    }

    /// Joins what the profiles find for the same line.
    fn found(self) -> Result<Vec<Found<'a>>, Fault> {
        let mut files = BTreeMap::<&str, Vec<&State>>::new();
        for state in &self.states {
            files.entry(state.path).or_default().push(state);
        }
        let mut all = Vec::new();
        for (source, states) in files {
            let Some(includes) = &states[0].includes else { continue };
            for (site, include) in includes.iter().enumerate() {
                let mut found =
                    Found { source, include: include.clone(), paths: BTreeMap::new(), externals: BTreeMap::new(), unknown: None };
                for state in &states {
                    let profile = self.profiles[state.profile].name;
                    let targets = &state.targets[site];
                    for &path in targets {
                        found.paths.entry(path).or_default().insert(profile);
                    }
                    let mut is_known = !targets.is_empty();
                    if !is_known {
                        self.repo.tree.charge(Work::Probe, self.settings.external_includes.len())?;
                        if let Some(name) = include.name.as_deref().filter(|name| is_include(name) && self.is_external(name)) {
                            found.externals.entry(name.into()).or_default().insert(profile);
                            is_known = !state.unsearched.contains(&site);
                        }
                    }
                    if !is_known || state.hindered.contains(&site) {
                        found.unknown.get_or_insert_default().insert(profile);
                    }
                }
                if found.paths.len() + found.externals.len() + usize::from(found.unknown.is_some()) > MAX_OWNERS {
                    return Err(Fault::new(source, "layer-candidate-cap"));
                }
                all.push(found);
            }
        }
        Ok(all)
    }
}
