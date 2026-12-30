//! Modules of an Unreal project as rules: which module may include what, and in which folders each one searches.
use super::{
    compdb::DBProposal,
    profiles::{MOST, source_ending},
};
use crate::{
    authority::layers::cpp::{CppLayers, CppSearch, STANDARD_HEADERS, is_external},
    policy_values as values,
    resolvers::{
        cpp::profile_closure,
        ctx::Ctx,
        join, split,
    },
    types::FenceResult,
    verbs::import_session::Session,
};
use audit::{Audit, EngineHeaders};
use build_file::Base;
use inventory::{Inventory, Module, is_header};
use rules::{VISIBILITIES, id};
use std::collections::{BTreeMap, BTreeSet, HashSet};

mod audit;
mod build_file;
pub mod drift;
mod inventory;
mod notes;
mod proposal;
mod rules;

pub use proposal::{MARK, Proposal};

/// The folders in which the compiler looks for the headers of a module, and how many of the first are its own.
///
/// The build adds the public folders of each module that the build file names, and of those that these pass on. Without
/// them each include of another module would be unknown. `Internal` is searched as well, because a rule judges it.
fn folders(dir: &str, inventory: &Inventory, dirs: &BTreeSet<String>) -> (Vec<String>, usize) {
    let below = |dir: &str, names: &[&str]| names.iter().map(|name| format!("{dir}/{name}")).filter(|dir| dirs.contains(dir)).collect::<Vec<_>>();
    let mut all = below(dir, &VISIBILITIES);
    all.push(dir.into());
    let own = all.len();
    let named = |dir: &str, module: &Module, folders: &[(Base, String)]| {
        let place = |(base, path): &(Base, String)| {
            let bases = match base {
                Base::Module => vec![dir.to_owned()],
                Base::Plugin => vec![module.root.clone()],
                Base::Source => vec![inventory::source(&module.root), dir.to_owned()],
            };
            let path = if *base == Base::Source { path } else { path.trim_start_matches('/') };
            bases.iter().find_map(|base| join(base, path).filter(|path| dirs.contains(path)))
        };
        folders.iter().filter_map(place).collect::<Vec<_>>()
    };
    let module = &inventory.modules[dir];
    all.extend(named(dir, module, &module.build.private.folders));
    all.extend(named(dir, module, &module.build.public.folders));
    // `#include "Other/Public/A.h"` starts from the folder above a module.
    let visible = inventory.visible(dir);
    let mut beside = if visible.own.is_empty() && visible.engine.is_empty() { vec![] } else { vec![split(dir).0.to_owned()] };
    for (dir, module) in visible.own {
        all.extend(below(dir, &["Public", "Classes", "Internal"]));
        all.extend(named(dir, module, &module.build.public.folders));
        all.push(dir.into());
        beside.push(split(dir).0.into());
    }
    all.extend(beside);
    let mut known = HashSet::new();
    all.retain(|dir| known.insert(dir.clone()));
    (all, own)
}

struct Draft<'a> {
    session: &'a Session,
    ctx: &'a Ctx<'a>,
    db: Option<&'a DBProposal>,
    inventory: Inventory,
    out: Proposal,
}

impl Draft<'_> {
    /// The tables for the search, and the names that belong to the project even if no folder has them.
    fn search(&mut self) -> FenceResult<()> {
        let Self { session, ctx, db, inventory, out } = self;
        out.cpp = CppLayers { uht_generated_headers: true, search: db.map_or(vec![], |db| db.profiles.clone()), ..CppLayers::default() };
        let reached = if db.is_some() { profile_closure(ctx, &out.cpp, &out.rules)? } else { BTreeSet::new() };
        let mut internal: BTreeSet<String> = inventory.modules.values().map(|module| format!("{}/**", module.name)).collect();
        let (mut public, mut headers) = (BTreeMap::<&str, BTreeSet<&str>>::new(), BTreeSet::new());
        for (dir, files) in &inventory.files {
            let (folders, own) = folders(dir, inventory, &session.listing.dirs);
            let mut left = vec![];
            for path in files.iter().filter(|path| is_header(path)) {
                headers.insert(split(path).1);
                if db.is_some() && !reached.contains(path) {
                    if values::path("", path).is_err() || values::selector("", path).is_err() {
                        out.notes.manual("unsafe-header-selector");
                    }
                    left.push(path.clone());
                }
                for folder in &folders[..own] {
                    let Some(rest) = path.strip_prefix(folder.as_str()).and_then(|rest| rest.strip_prefix('/')) else { continue };
                    let first = rest.split_once('/').map(|(first, _)| first);
                    internal.extend(first.filter(|first| is_external(first)).map(|first| format!("{first}/**")));
                    if folder == dir && first.is_none() || folder != dir && matches!(split(folder).1, "Public" | "Classes") {
                        public.entry(rest).or_default().insert(path);
                    }
                }
            }
            if db.is_none() {
                left = vec![format!("{dir}/**")];
            }
            for (part, from) in left.chunks(MOST).enumerate() {
                let id = format!("{}-{:03}", id("search", Some(&inventory.modules[dir]), ""), part + 1);
                out.own_folders.insert(id.clone(), own);
                let (from, include_roots) = (from.to_vec(), folders.clone());
                out.cpp.search.push(CppSearch { id, from, include_roots, quote_roots: vec![], system_roots: vec![], entry_root: None });
            }
        }
        for (name, paths) in public.iter().filter(|(_, paths)| paths.len() > 1) {
            let row = ["ambiguous-public", name].into_iter().chain(paths.iter().copied());
            out.notes.reports.push(row.map(str::to_owned).collect());
        }
        out.cpp.search.sort_by(|a, b| a.id.cmp(&b.id));

        // A name without a folder that only a left-out file has, or that the standard library has too.
        let roots: HashSet<&str> = out.cpp.search.iter().flat_map(|s| s.quote_roots.iter().chain(&s.include_roots).chain(&s.system_roots)).map(String::as_str).collect();
        let files = || session.listing.files.keys().map(|path| (path, split(path)));
        let found: HashSet<&str> = files().filter(|(_, (dir, _))| roots.contains(if dir.is_empty() { "." } else { dir })).map(|(_, (_, name))| name).collect();
        let included: HashSet<&str> = files().filter(|(path, _)| session.config.includes(path)).map(|(_, (_, name))| name).collect();
        let hidden = headers.into_iter().filter(|name| !found.contains(name) && (STANDARD_HEADERS.contains(name) || !included.contains(name)));
        internal.extend(hidden.map(str::to_owned));
        out.cpp.internal_headers = internal.into_iter().collect();
        Ok(())
    }

    /// Whether every source file has a search of the database.
    fn check_database(&mut self, db: &DBProposal) {
        for (why, count) in &db.manual {
            *self.out.notes.manual.entry(why.clone()).or_default() += count;
        }
        let covered: HashSet<&str> = db.units.iter().map(|(path, _)| path.as_str()).collect();
        let own: HashSet<&String> = self.inventory.files.values().flatten().collect();
        let listing = &self.session.listing;
        for path in listing.files.keys().chain(listing.blocked.keys()).filter(|path| source_ending(path).is_some()) {
            let is_own = own.contains(path);
            if !is_own && !self.session.config.includes(path) {
                continue;
            }
            if !covered.contains(path.as_str()) {
                self.out.notes.manual("uncovered-tu");
            }
            if !is_own {
                self.out.notes.report(["other-tu", path]);
            }
        }
    }

    fn check_limits(&mut self) {
        let out = &mut self.out;
        for (name, count) in [("rules", out.rules.len()), ("profiles", out.cpp.search.len()), ("headers", out.cpp.internal_headers.len())] {
            if !(1..=MOST).contains(&count) {
                out.notes.manual(&format!("{name}-limit"));
                out.notes.report([&format!("{name}-total"), &count.to_string()]);
            }
        }
    }

    /// Reads all includes with the proposal, and declares the headers that belong to the engine.
    fn audit(&mut self) -> FenceResult<()> {
        let Self { session, ctx, inventory, out, .. } = self;
        let mut audit = match Audit::run(ctx, &out.cpp, &out.rules) {
            Ok(audit) => audit,
            // Each search walks through the headers of all modules that it reaches. If that is too much here, it is too
            // much for every check with this policy.
            Err(_) => {
                for profile in &mut out.cpp.search {
                    let own = out.own_folders.get(&profile.id).copied().unwrap_or(usize::MAX);
                    if own < profile.include_roots.len() {
                        profile.include_roots.truncate(own);
                        out.notes.report(["search-too-large", &profile.id]);
                    }
                }
                Audit::run(ctx, &out.cpp, &out.rules)?
            }
        };
        let EngineHeaders { external, unshipped, outside, refused } = audit.engine_headers(inventory, &session.listing);
        out.refused = refused;
        if !external.is_empty() {
            // The folder `UI` of the project does not make every `UI/...` its own.
            let shared: BTreeSet<String> = external.iter().filter_map(|name| Some(format!("{}/**", name.split_once('/')?.0))).collect();
            out.cpp.internal_headers.retain(|name| !shared.contains(name) && !external.contains(name));
            for name in &external {
                out.notes.report(["engine-headers", name]);
            }
            // Else code of the editor could move into the game with its headers.
            for rule in out.rules.iter_mut().filter(|rule| !rule.to_external.is_empty()) {
                rule.to_external.extend(unshipped.iter().filter(|name| !rules::is_of_editor(name)).cloned());
                rule.to_external.sort_unstable();
                out.unshipped.clone_from(&unshipped);
            }
            out.rules.extend(rules::engine(&outside, &external));
            out.rules.sort_by(|a, b| a.id.cmp(&b.id));
            out.cpp.external_headers = external.into_iter().collect();
            audit = Audit::run(ctx, &out.cpp, &out.rules)?;
        }
        if !out.is_valid() {
            out.notes.manual("unrepresentable-policy");
        }
        audit.report(inventory, &mut out.notes);
        out.required = audit.required();
        audit.reading.settle(inventory.files.values().flatten(), ctx.includes);
        for path in inventory.files.values().flatten().filter(|path| !audit.reading.opened.contains(*path)) {
            out.notes.manual("hidden-seed");
            out.notes.report(["hidden-seed", path]);
        }
        out.reading = audit.reading;
        Ok(())
    }
}

pub fn propose(session: &Session, db: Option<&DBProposal>) -> FenceResult<Proposal> {
    let mut out = Proposal::default();
    let inventory = inventory::discover(session, &mut out.notes)?;
    // Each module needs a rule of its own already.
    if inventory.modules.len() <= MOST {
        out.rules = rules::propose(&inventory, &session.listing.dirs);
    }
    out.inventory.clone_from(&inventory.rows);
    let includes = |path: &str| session.config.includes(path);
    let ctx = Ctx { files: &[], cfg: session.config.layers(), listing: &session.listing, read: &*session.read, includes: &includes, unity: None };
    let mut draft = Draft { session, ctx: &ctx, db, inventory, out };
    if let Some(db) = db {
        draft.check_database(db);
    }
    draft.search()?;
    draft.check_limits();
    if draft.out.notes.manual.is_empty() {
        draft.audit()?;
    }
    let mut out = draft.out;
    out.audits = db.iter().flat_map(|db| db.audits.iter().cloned()).chain([("unresolved".into(), 0)]).collect();
    for row in &out.notes.reports {
        *out.audits.entry(row[0].clone()).or_default() += 1;
    }
    let modules = out.inventory.iter().filter(|row| !row[1].is_empty()).count();
    out.audits.insert("modules".into(), modules as u32);
    out.audits.insert("descriptors".into(), (out.inventory.len() - modules) as u32);
    if !out.notes.manual.is_empty() {
        out.rules.clear();
        out.exit_code = 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
