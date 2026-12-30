//! Which file an include opens. No macro is expanded and no folder of the machine is searched.
use super::{
    groups::{provenance, quoted},
    index::{HEADERS, Suffixes, extension, is_source},
    types::{ClosureSink, CppOp, Probes, over_limit},
};
use crate::{
    authority::layers::cpp::{CppLayers, STANDARD_HEADERS, is_header},
    custody::paths::matches_posix_glob,
    resolvers::{ctx::Listing, layout::{LayerError, split}},
    types::FenceResult,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::{collections::BTreeSet, rc::Rc};

/// What a name stands for in one folder: a file, or what stands in the way and its cause.
type Place<'a> = Result<&'a str, (String, &'a str)>;

/// So many files can one request stand for.
pub const MAX_CANDIDATES: usize = 256;

/// The folders of one search in their order.
pub struct Chain<'a> {
    /// The profile, or `FLAT` for a file without one. Capital letters keep it apart from every profile.
    pub id: &'a str,
    pub roots: Vec<&'a str>,
    /// So many of the first folders are for `#include "..."` only.
    quotes: usize,
    /// The files that a compiler starts from.
    pub from: &'a [String],
    entry: Option<&'a str>,
}

pub const FLAT: usize = 0;

/// How a search has come to a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Origin {
    /// The position of the folder that gave the file, or the file that includes it with quotes.
    pub slot: Option<u32>,
    /// The file lay beside the one that includes it, so no folder of the search was asked.
    pub beside: bool,
}

/// Where a search begins.
#[derive(Clone, Copy)]
struct Start<'n> {
    first: usize,
    /// The folder of the file, which comes before all others.
    folder: Option<&'n str>,
    slot: Option<u32>,
    /// `#include_next` cannot mean the file itself or one that lies in front.
    goes_on: bool,
}

/// What one request can stand for. Without a file and a name the answer is unknown.
#[derive(Debug, Default, PartialEq)]
pub struct Found<'a> {
    pub paths: Vec<&'a str>,
    pub external: Option<String>,
    pub note: String,
    /// How the search has come to the file in `paths`.
    pub origin: Option<Origin>,
    /// The search has begun at the first folder again, where only GCC does so.
    pub restarted: bool,
}

impl Found<'_> {
    fn unknown(note: impl Into<String>) -> Self {
        Self { note: note.into(), ..Self::default() }
    }

    fn external(name: &str, note: &str) -> Self {
        Self { external: Some(name.into()), ..Self::unknown(note) }
    }
}

pub struct Search<'a, 's> {
    pub sink: &'s mut dyn ClosureSink,
    pub probes: Probes,
    /// The one for files without a profile, then the profiles by name.
    pub chains: Vec<Chain<'a>>,
    cfg: &'a CppLayers,
    listing: &'a Listing,
    files: FxHashSet<&'a str>,
    dirs: FxHashSet<&'a str>,
    /// The folders of all searches.
    roots: Vec<&'a str>,
    included: Suffixes<'a>,
    /// Everything in the repository, if a header may be missing because the build writes it.
    tracked: Suffixes<'a>,
    /// Standard headers that the user knows about already.
    noted: BTreeSet<String>,
    /// The folders of the searches that a link or something else that is no folder stands for.
    linked: FxHashSet<&'a str>,
    /// The folders of the searches that are not there at all.
    absent: FxHashSet<&'a str>,
    /// Something that is no file stood in the way of the last request.
    pub hindered: bool,
    /// What [`Self::in_any_root`] has found.
    missed: FxHashMap<String, Rc<[Place<'a>]>>,
}

fn root(root: &str) -> &str {
    if root == "." { "" } else { root }
}

/// Normalized C++20 module name (`a.b` or `a.b:p`), or `None` when it looks computed (macro call or stray words). A word in
/// or behind an attribute can be a macro that brings in another module.
fn module_name(operand: &str) -> Option<String> {
    let end = ["[[", "<:<:"].iter().filter_map(|a| operand.find(a)).min().unwrap_or(operand.len());
    let raw = operand[..end].trim();
    if operand[end..].contains(|ch| !"[]<:> ".contains(ch)) {
        return None;
    }
    let ok = |g: &str| {
        let parts: Vec<_> = g.split('.').map(str::trim).collect();
        parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| !c.is_ascii() || c.is_ascii_alphanumeric() || "_$".contains(c)))
            .then(|| parts.join("."))
    };
    match raw.split_once(':') {
        None => ok(raw),
        Some((h, t)) if !t.contains(':') => Some(format!("{}:{}", ok(h)?, ok(t)?)),
        Some(_) => None,
    }
}

/// Whether a search that goes on behind the folders `behind` can still find `owner` for a line in `path`. `None` stands
/// for a search that begins anew.
fn is_visible(path: &str, owner: &str, behind: Option<&[&str]>, probes: &mut Probes) -> FenceResult<bool> {
    let Some(behind) = behind else {
        return Ok(true);
    };
    if path == owner || behind.contains(&"") {
        return Ok(false);
    }
    for (end, _) in owner.match_indices('/') {
        probes.charge(path)?;
        if behind.contains(&&owner[..end]) {
            return Ok(false);
        }
    }
    Ok(true)
}

impl<'a, 's> Search<'a, 's> {
    pub fn new(
        cfg: &'a CppLayers,
        listing: &'a Listing,
        included: &FxHashSet<&'a str>,
        sink: &'s mut dyn ClosureSink,
    ) -> FenceResult<Self> {
        let mut chains = vec![Chain { id: "FLAT", roots: cfg.include_roots.iter().map(|r| root(r)).collect(), quotes: 0, from: &[], entry: None }];
        chains.extend(cfg.search.iter().map(|profile| {
            let roots = [&profile.quote_roots, &profile.include_roots, &profile.system_roots];
            let roots = roots.into_iter().flatten().map(|r| root(r)).collect();
            let entry = profile.entry_root.as_deref().map(root);
            Chain { id: &profile.id, roots, quotes: profile.quote_roots.len(), from: &profile.from, entry }
        }));
        chains[1..].sort_by_key(|chain| chain.id);
        let mut known = FxHashSet::default();
        let roots = chains.iter().flat_map(|chain| &chain.roots).copied().filter(|root| known.insert(*root)).collect();

        let files = || listing.files.keys().map(String::as_str).filter(|path| is_source(path));
        let takes_over = cfg.uht_generated_headers || !cfg.generated_headers.is_empty();
        let mut tracked: Vec<&str> = if takes_over { files().chain(listing.blocked.keys().map(String::as_str)).collect() } else { vec![] };
        tracked.sort_unstable();
        // A folder can hold nothing but a link. It is there, and the link in it may hide the header.
        let links = listing.blocked.iter().filter(|(_, cause)| *cause == "symlink").map(|(path, _)| path);
        let holders = links.flat_map(|path| path.match_indices('/').map(|(end, _)| &path[..end]));
        let mut search = Self {
            sink,
            probes: Probes::default(),
            chains,
            cfg,
            listing,
            files: files().collect(),
            dirs: listing.dirs.iter().map(String::as_str).chain([""]).chain(holders).collect(),
            roots,
            included: Suffixes::new(files().filter(|path| included.contains(path))),
            tracked: Suffixes::new(tracked.into_iter()),
            noted: BTreeSet::new(),
            linked: FxHashSet::default(),
            absent: FxHashSet::default(),
            hindered: false,
            missed: FxHashMap::default(),
        };
        search.check_roots()?;
        Ok(search)
    }

    pub fn has_profiles(&self) -> bool {
        self.chains.len() > 1
    }

    fn error(&mut self, path: &str, cause: &str) -> FenceResult<()> {
        let (path, lang, cause) = (path.into(), "cpp".into(), cause.into());
        self.sink.error(LayerError { path, lang, rule: String::new(), cause, line: None, detail: String::new() })
    }

    /// A folder that is not there would turn every header in it into one of somebody else.
    fn check_roots(&mut self) -> FenceResult<()> {
        let missing: Vec<_> = self.roots.iter().copied().filter(|root| !root.is_empty() && !self.listing.dirs.contains(*root)).collect();
        for root in missing {
            let above = root.match_indices('/').map(|(end, _)| &root[..end]);
            let blocked = above.chain([root]).filter_map(|path| Some((path, self.listing.blocked.get(path)?))).next_back();
            if blocked.is_some() {
                self.linked.insert(root);
            } else {
                self.absent.insert(root);
            }
            let (path, cause) = blocked.map_or((root, "cpp-missing-root"), |(path, cause)| (path, cause.as_str()));
            self.error(path, cause)?;
        }
        Ok(())
    }

    /// The file `name` below the folder `base`. Each folder on the way has to exist, also one that `..` leaves again.
    fn join(&mut self, base: &str, name: &str) -> FenceResult<Option<&'a str>> {
        if self.linked.contains(base) {
            self.hindered = true;
            return Ok(None);
        }
        match self.locate(base, name)? {
            Ok(file) => Ok(file),
            Err((path, cause)) => {
                self.hindered = true;
                self.error(&path, cause)?;
                Ok(None)
            }
        }
    }

    /// Like [`Self::join`], but gives what stands in the way, such as a link, with its cause.
    fn locate(&mut self, base: &str, name: &str) -> FenceResult<Result<Option<&'a str>, (String, &'a str)>> {
        let mut path = String::with_capacity(base.len() + 1 + name.len());
        path.push_str(base);
        let mut parts = name.split('/').peekable();
        while let Some(part) = parts.next() {
            self.probes.charge(base)?;
            match part {
                "" | "." => continue,
                ".." if path.is_empty() => return Ok(Ok(None)),
                ".." => {
                    path.truncate(path.rfind('/').unwrap_or(0));
                    continue;
                }
                _ => {}
            }
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(part);
            let listing = self.listing;
            let refused = if part == ".git" || path == ".goodfence" { Some("unsafe-path") } else { listing.blocked.get(&path).map(String::as_str) };
            if let Some(cause) = refused {
                return Ok(Err((path, cause)));
            }
            if parts.peek().is_some() && !self.dirs.contains(path.as_str()) {
                return Ok(Ok(None));
            }
        }
        Ok(Ok(self.files.get(path.as_str()).copied()))
    }

    /// Asks for the line `op` of the file `path`, to which the search `chain` has come from `origin`.
    /// There are two answers if GCC and Clang can open different files.
    pub fn find(&mut self, path: &str, op: &CppOp, chain: usize, origin: Origin) -> FenceResult<Vec<Found<'a>>> {
        let Origin { slot, beside } = origin;
        let goes_on = op.form == "cpp-include-next";
        if goes_on && slot.is_none() && !beside {
            return Ok(vec![Found::unknown(if self.has_profiles() { "unknown include_next origin" } else { "unsupported or computed dependency" })]);
        }
        if let Some(name) = self.inline_source(op) {
            return Ok(vec![match self.tracked.ending(&name).first() {
                Some(owner) => Found::unknown(format!("tracked takeover {}", quoted(owner))),
                None => Found::external(&name, "UHT generated source"),
            }]);
        }
        if op.flags & (CppOp::COMPUTED | CppOp::TRIGRAPH_UNCERTAIN) == 0 && let Some(name) = module_name(&op.operand) {
            if op.form == "cpp-module-impl" && (op.flags & CppOp::EXPORTED != 0 || name.contains(':')) {
                return Ok(vec![]);
            }
            if op.form == "cpp-module-import" && matches!(name.as_str(), "std" | "std.compat") {
                let is_declared = matches_posix_glob(&name, &self.cfg.external_headers);
                let next = "standard module. Declare it in layers.cpp.external_headers if no macro and no file here gives the name another meaning";
                return Ok(vec![if is_declared { Found::external(&name, "declared external module") } else { Found::unknown(next) }]);
            }
        }
        let is_lookup = goes_on || matches!(op.form, "cpp-include" | "cpp-import" | "cpp-header-unit");
        let name = match &op.literal {
            Some(name) if is_lookup && op.flags & (CppOp::COMPUTED | CppOp::TRIGRAPH_UNCERTAIN) == 0 => name.as_str(),
            _ if self.has_profiles() => return Ok(vec![Found::unknown("unsupported or computed dependency. Review literal include boundaries")]),
            _ => return Ok(vec![Found::unknown("unsupported or computed dependency")]),
        };
        let has_drive = matches!(name.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic());
        if name.starts_with('/') || name.contains('\\') || has_drive {
            return Ok(vec![Found::unknown("unsupported header spelling")]);
        }
        let folder = (op.delimiter == "quote").then_some(split(path).0);
        if chain == FLAT {
            let found = self.every_root(path, name, folder)?;
            return Ok(vec![if found.paths.is_empty() { self.miss(path, op, name, (FLAT, 0), None)? } else { found }]);
        }
        let anew = Start { first: if folder.is_some() { 0 } else { self.chains[chain].quotes }, folder, slot, goes_on: false };
        let start = match slot {
            Some(slot) if goes_on => Start { first: slot as usize + 1, folder: None, goes_on, ..anew },
            _ => anew,
        };
        let found = self.search(path, (op, name), chain, start)?;
        if goes_on && beside {
            // Clang goes on where the folder of the includer stands. GCC knows no folder here and takes all of them.
            let other = self.search(path, (op, name), chain, Start { first: 0, folder: None, slot: None, goes_on })?;
            // The same file can still be left for another one, if the two have come to it in different ways.
            if (&other.paths, &other.external, other.origin) != (&found.paths, &found.external, found.origin) {
                return Ok(vec![found, Found { restarted: true, ..other }]);
            }
        }
        Ok(vec![found])
    }

    fn search(&mut self, path: &str, (op, name): (&CppOp, &str), chain: usize, start: Start<'_>) -> FenceResult<Found<'a>> {
        let mut found = self.first_root(path, name, chain, start)?;
        if found.paths.is_empty() {
            let behind = start.goes_on.then(|| self.chains[chain].roots[..start.first].to_vec());
            found = self.miss(path, op, name, (chain, start.first), behind.as_deref())?;
        }
        Ok(found)
    }

    /// `A.gen.cpp`, which the build of Unreal writes for a header `A.h` and a source file includes by a macro.
    fn inline_source(&self, op: &CppOp) -> Option<String> {
        let stem = op.operand.strip_prefix("UE_INLINE_GENERATED_CPP_BY_NAME(")?.strip_suffix(')')?.trim();
        let is_unreal = self.cfg.uht_generated_headers && op.form == "cpp-include" && is_header(stem) && !stem.contains('/');
        (is_unreal && !self.tracked.ending(&format!("{stem}.h")).is_empty()).then(|| format!("{stem}.gen.cpp"))
    }

    /// Without a profile nobody knows the order of the folders, so each file is a candidate.
    fn every_root(&mut self, path: &str, name: &str, folder: Option<&str>) -> FenceResult<Found<'a>> {
        let mut found = Found::default();
        let count = self.chains[FLAT].roots.len();
        for place in 0..=count {
            let base = match place.checked_sub(1) {
                None => folder,
                Some(place) => Some(self.chains[FLAT].roots[place]).filter(|root| Some(*root) != folder),
            };
            let Some(base) = base else { continue };
            if let Some(owner) = self.join(base, name)?
                && !found.paths.contains(&owner)
            {
                if found.paths.len() == MAX_CANDIDATES {
                    return Err(over_limit(path, if self.has_profiles() { "cpp-site-cap" } else { "layer-candidate-cap" }));
                }
                found.paths.push(owner);
            }
        }
        if self.has_profiles() {
            let owners: Vec<_> = found.paths.iter().map(|owner| format!("owner {}", quoted(owner))).collect();
            found.note = provenance(&owners);
        } else if let Some(first) = found.paths.first() {
            found.note = format!("primary owner {}", quoted(first));
        }
        Ok(found)
    }

    /// The first hit wins, as for a compiler. The later ones are only named.
    fn first_root(&mut self, path: &str, name: &str, chain: usize, start: Start<'_>) -> FenceResult<Found<'a>> {
        let mut found = Found::default();
        let mut examples = vec![];
        if let Some(folder) = start.folder
            && let Some(owner) = self.join(folder, name)?
        {
            (found.paths, found.origin) = (vec![owner], Some(Origin { slot: start.slot, beside: true }));
            examples.push(format!("local owner {}", quoted(owner)));
        }
        for place in start.first..self.chains[chain].roots.len() {
            let root = self.chains[chain].roots[place];
            // No compiler looks behind the first hit, so nothing there can be wrong.
            let owner = if found.paths.is_empty() { self.join(root, name)? } else { self.locate(root, name)?.unwrap_or(None) };
            let Some(owner) = owner else {
                continue;
            };
            let role = if found.paths.is_empty() {
                (found.paths, found.origin) = (vec![owner], Some(Origin { slot: Some(place as u32), beside: false }));
                "owner"
            } else {
                self.probes.charge(path)?;
                "shadow"
            };
            examples.push(format!("slot {place} {role} {}", quoted(owner)));
        }
        found.note = provenance(&examples);
        Ok(found)
    }

    /// Whose header it is that no folder has. The order of the questions decides: a sign that the repository has the
    /// header comes before every name that is known to be external. The search went through the folders of `chain` from
    /// the position `first` on.
    fn miss(&mut self, path: &str, op: &CppOp, name: &str, (chain, first): (usize, usize), behind: Option<&[&str]>) -> FenceResult<Found<'a>> {
        let cfg = self.cfg;
        // Nobody knows what such a folder has. Only a standard header or one that the build writes is external without it.
        let lacks_root = self.chains[chain].roots[first..].iter().any(|root| self.absent.contains(root));
        if !is_header(name) {
            return Ok(Found::unknown("noncanonical header miss"));
        }
        if matches_posix_glob(name, &cfg.internal_headers) {
            return Ok(Found::unknown("missing internal header"));
        }
        let stem = name.strip_suffix(".generated.h").filter(|_| cfg.uht_generated_headers && !name.contains('/'));
        let is_named = matches_posix_glob(name, &cfg.generated_headers);
        let is_unreal = stem.is_some_and(|stem| {
            let (own, plain) = (split(path).1, format!("\"{name}\""));
            op.form == "cpp-include" && op.operand == plain && is_header(stem) && own.strip_suffix(".h") == Some(stem)
        });
        if (is_named || is_unreal)
            && let Some(&owner) = self.tracked.ending(name).first()
        {
            let listing = self.listing;
            if let Some(cause) = listing.blocked.get(owner) {
                self.error(owner, cause)?;
            }
            return Ok(Found::unknown(format!("tracked takeover {}", quoted(owner))));
        }
        if self.has_profiles() {
            for place in self.in_any_root(name)?.iter() {
                match place {
                    Err((path, cause)) => {
                        self.hindered = true;
                        self.error(path, cause)?;
                    }
                    Ok(owner) if is_visible(path, owner, behind, &mut self.probes)? => {
                        return Ok(Found::unknown(format!("cpp-root-evidence possible local owner {}", quoted(owner))));
                    }
                    Ok(_) => {}
                }
            }
        }
        if is_named {
            return Ok(Found::external(name, "explicit-generated header"));
        }
        if is_unreal {
            return Ok(Found::external(name, "UHT generated header"));
        }
        if stem.is_some() {
            return Ok(Found::unknown("invalid UHT generated header use"));
        }
        if !lacks_root && matches_posix_glob(name, &cfg.external_headers) {
            return Ok(Found::external(name, "declared external header"));
        }
        if STANDARD_HEADERS.contains(name) {
            self.note_shadow(path, name, behind)?;
            return Ok(Found::external(name, "standard header"));
        }
        let is_telling = name.contains('/') || self.has_profiles() && extension(name).is_some_and(|e| HEADERS.contains(&e.as_str()));
        if is_telling {
            for &owner in self.included.ending(name) {
                if is_visible(path, owner, behind, &mut self.probes)? {
                    let next = "Add the missing include root to layers.cpp.include_roots or declare layers.cpp.external_headers";
                    return Ok(Found::unknown(format!("suffix evidence {}. {next}", quoted(owner))));
                }
            }
        }
        Ok(match op.delimiter {
            _ if lacks_root => Found::unknown("a folder of the search is missing"),
            "quote" => Found::unknown("quoted header miss"),
            // The build of Unreal passes the folders of the engine for both forms, so this one can name an editor header.
            _ if cfg.uht_generated_headers => Found::unknown("angle header miss"),
            _ => Found::external(name, "angle header miss"),
        })
    }

    /// What `name` stands for in the folders of all searches. Many files miss the same header, so each name is looked up
    /// once.
    fn in_any_root(&mut self, name: &str) -> FenceResult<Rc<[Place<'a>]>> {
        if let Some(known) = self.missed.get(name) {
            return Ok(known.clone());
        }
        let mut places = vec![];
        for place in 0..self.roots.len() {
            places.extend(self.locate(self.roots[place], name)?.transpose());
        }
        let places: Rc<[Place<'a>]> = places.into();
        self.missed.insert(name.into(), places.clone());
        Ok(places)
    }

    /// Tells the user once that the repository has a file with the name of a standard header.
    fn note_shadow(&mut self, path: &str, name: &str, behind: Option<&[&str]>) -> FenceResult<()> {
        if !self.has_profiles() && self.noted.contains(name) {
            return Ok(());
        }
        let mut owners = vec![];
        for owner in self.included.ending(name) {
            if is_visible(path, owner, behind, &mut self.probes)? {
                owners.push(quoted(owner));
            }
        }
        if owners.is_empty() {
            return Ok(());
        }
        let more = owners.len().saturating_sub(8);
        let mut shown = owners.join(", ");
        if self.has_profiles() && more > 0 {
            shown = format!("{} ({more} omitted)", owners[..8].join(", "));
        }
        let text = format!(
            "cpp-std-shadow {} also appears at {shown}. Add the missing include root to layers.cpp.include_roots for local ownership.",
            quoted(name)
        );
        if self.noted.insert(if self.has_profiles() { text.clone() } else { name.into() }) {
            self.sink.notice(text);
        }
        Ok(())
    }

    /// Where a file that a compiler starts from stands in the folders of the search, if the profile says so.
    pub fn entry_slot(&self, path: &str, chain: usize) -> Option<u32> {
        let Chain { entry, roots, .. } = &self.chains[chain];
        let entry = entry.filter(|entry| entry.is_empty() || path.strip_prefix(entry).is_some_and(|rest| rest.starts_with('/')))?;
        roots.iter().position(|root| *root == entry).map(|place| place as u32)
    }
}
