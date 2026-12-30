//! Follows the includes from file to file. Each file is read once, and its lines are asked again for each search that
//! reaches it, because a header can include another file in each of them.
use super::{
    groups::MAX_REQUESTS,
    index::{Rules, Selectors, UNITS, extension, is_seed, is_source},
    lookup::{FLAT, Origin, Search},
    scan::{is_limit, scan},
    types::{Candidates, ClosureSink, CppOp, Dialect, ScanError, over_limit},
};
use crate::{
    authority::layers::cpp::CppLayers,
    custody::paths::matches_posix_glob,
    graph::{Reference, Rule},
    resolvers::{
        ctx::{self, Ctx, Read},
        layout::LayerError,
    },
    types::FenceResult,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::rc::Rc;

const MAX_STATES: usize = 250_000;
/// So many files are in memory at the same time.
const BATCH: usize = 256;

/// A file, and the search that reached it.
type State<'a> = (&'a str, usize, Origin);

/// Something that keeps a file from being read to its end.
struct Fault<'a> {
    path: &'a str,
    cause: &'static str,
    line: Option<u32>,
}

/// The requests of a file that is no clean text.
fn partly(raw: &[u8], dialect: Dialect) -> (Vec<CppOp>, Vec<ScanError>) {
    let (mut all, mut faults) = (vec![], vec![]);
    for text in ctx::readings(raw) {
        let (ops, errors) = scan(&text, dialect);
        let known: FxHashSet<_> = all.iter().map(|op: &CppOp| (op.offset, op.operand.clone())).collect();
        all.extend(ops.into_iter().filter(|op| !known.contains(&(op.offset, op.operand.clone()))));
        for error in errors {
            if !faults.contains(&error) {
                faults.push(error);
            }
        }
    }
    all.sort_by_key(|op| op.offset);
    (all, faults)
}

pub struct Walk<'a, 's> {
    search: Search<'a, 's>,
    listing: &'a ctx::Listing,
    read: &'a dyn Read,
    included: &'a FxHashSet<&'a str>,
    rules: Rules<'a>,
    /// The requests of each file that was read.
    ops: FxHashMap<&'a str, Rc<[CppOp]>>,
    faults: Vec<Fault<'a>>,
    /// Files that another one includes. A rule cannot be answered if one of them is broken.
    bridges: FxHashSet<&'a str>,
    seen: FxHashSet<State<'a>>,
    /// The files whose lines were asked, with the search and its slot.
    asked: FxHashSet<(&'a str, usize, Option<u32>)>,
    pending: Vec<State<'a>>,
    requests: usize,
}

impl<'a, 's> Walk<'a, 's> {
    pub fn new(
        ctx: &Ctx<'a>,
        cfg: &'a CppLayers,
        rules: &'a [Rule],
        included: &'a FxHashSet<&'a str>,
        sink: &'s mut dyn ClosureSink,
    ) -> FenceResult<Self> {
        Ok(Self {
            search: Search::new(cfg, ctx.listing, included, sink)?,
            listing: ctx.listing,
            read: ctx.read,
            included,
            rules: Rules::new(rules),
            ops: FxHashMap::default(),
            faults: vec![],
            bridges: FxHashSet::default(),
            seen: FxHashSet::default(),
            asked: FxHashSet::default(),
            pending: vec![],
            requests: 0,
        })
    }

    /// Walks from every file that a profile takes.
    /// Returns the files without a profile, from which nothing has started yet.
    pub fn profiles(&mut self) -> FenceResult<Vec<&'a str>> {
        let from = Selectors::new(self.search.chains.iter().map(|chain| chain.from));
        let mut others = vec![];
        for path in self.listing.files.keys().map(String::as_str).filter(|path| is_source(path)) {
            if !is_seed(path) || !self.included.contains(path) && self.rules.of(path).is_empty() {
                continue;
            }
            let chains = from.matching(path, || self.search.probes.charge(path))?;
            if chains.is_empty() {
                others.push(path);
            }
            for chain in chains {
                let slot = self.search.entry_slot(path, chain);
                self.enter(path, chain, Origin { slot, beside: false })?;
            }
        }
        self.drain()?;
        Ok(others)
    }

    /// Walks from the files without a profile. A header that a profile has reached is known by then, but a compiler
    /// still starts from each unit alone.
    pub fn flat(&mut self, others: &[&'a str]) -> FenceResult<()> {
        let is_open = |path: &&str| !self.ops.contains_key(path) || extension(path).is_some_and(|e| UNITS.contains(&e.as_str()));
        let open: Vec<_> = others.iter().copied().filter(is_open).collect();
        for path in open {
            self.enter(path, FLAT, Origin { slot: None, beside: false })?;
        }
        self.drain()
    }

    pub fn reached(&self) -> impl Iterator<Item = &'a str> {
        self.ops.keys().copied()
    }

    /// Reports each broken file: to the rules that look at it, or once for the whole walk with `all` or without any rule.
    pub fn report_faults(&mut self, all: bool) -> FenceResult<()> {
        self.faults.sort_by_key(|fault| fault.path);
        for &Fault { path, cause, line } in &self.faults {
            let error = |rule: &str| LayerError {
                path: path.into(),
                lang: "cpp".into(),
                rule: rule.into(),
                cause: cause.into(),
                line,
                detail: String::new(),
            };
            if all || self.rules.all.is_empty() {
                self.search.sink.error(error(""))?;
                continue;
            }
            let from = self.rules.of(path);
            for (i, rule) in self.rules.all.iter().enumerate() {
                if self.bridges.contains(path) || from.contains(&i) || matches_posix_glob(path, &rule.to) {
                    self.search.sink.error(error(&rule.id))?;
                }
            }
        }
        Ok(())
    }

    fn enter(&mut self, path: &'a str, chain: usize, origin: Origin) -> FenceResult<()> {
        if self.seen.insert((path, chain, origin)) {
            if self.search.has_profiles() && self.seen.len() > MAX_STATES {
                return Err(over_limit(path, "cpp-context-cap"));
            }
            self.pending.push((path, chain, origin));
        }
        Ok(())
    }

    fn drain(&mut self) -> FenceResult<()> {
        while !self.pending.is_empty() {
            let mut states = std::mem::take(&mut self.pending);
            states.sort_unstable();
            let mut paths: Vec<_> = states.iter().map(|state| state.0).filter(|path| !self.ops.contains_key(path)).collect();
            paths.dedup();
            for batch in paths.chunks(BATCH) {
                self.open(batch)?;
            }
            for state in states {
                let (path, chain, origin) = state;
                // Only `#include_next` asks whether the file lay beside its includer.
                let is_new = self.asked.insert((path, chain, origin.slot));
                for op in self.ops[path].clone().iter().filter(|op| is_new || op.form == "cpp-include-next") {
                    self.ask(state, op)?;
                }
            }
        }
        Ok(())
    }

    fn open(&mut self, paths: &[&'a str]) -> FenceResult<()> {
        for (&path, raw) in paths.iter().zip(self.read.read(paths)?) {
            self.search.sink.source(path);
            let raw = raw.as_deref();
            // Only the small letter stands for C.
            let dialect = if path.ends_with(".c") { Dialect::C } else { Dialect::Cpp };
            let (ops, errors) = match raw.map_or(Err("missing-input"), ctx::text) {
                Ok(text) => scan(&text, dialect),
                Err(cause) => {
                    self.faults.push(Fault { path, cause, line: None });
                    partly(raw.unwrap_or_default(), dialect)
                }
            };
            for error in errors {
                if is_limit(error.cause) {
                    return Err(over_limit(path, error.cause));
                }
                self.faults.push(Fault { path, cause: error.cause, line: error.line });
            }
            self.ops.insert(path, ops.into());
        }
        Ok(())
    }

    fn ask(&mut self, (path, chain, origin): State<'a>, op: &CppOp) -> FenceResult<()> {
        let has_profiles = self.search.has_profiles();
        self.requests += 1;
        if has_profiles && self.requests > MAX_REQUESTS {
            return Err(over_limit(path, "cpp-context-cap"));
        }
        let found = self.search.find(path, op, chain, origin)?;
        // The file that a link hides may be the right one, so no other explains the request.
        let hindered = std::mem::take(&mut self.search.hindered);
        for found in found {
            for &owner in &found.paths {
                self.bridges.insert(owner);
                self.enter(owner, chain, found.origin.unwrap_or(Origin { slot: None, beside: false }))?;
            }
            let reference = Reference {
                source: path.into(),
                lang: "cpp".into(),
                operand: op.operand.clone(),
                site: (op.line, op.offset as usize, op.form.into(), found.note),
                unknown: hindered || found.paths.is_empty() && found.external.is_none(),
                paths: found.paths.into_iter().map(str::to_owned).collect(),
                externals: found.external.into_iter().collect(),
                local_only: false,
                editor_guard: false,
                dev: false,
            };
            let slot = origin.slot.filter(|_| !found.restarted);
            let slot = has_profiles.then(|| (self.search.chains[chain].id.to_owned(), slot));
            self.search.sink.found(Candidates { reference, slot })?;
        }
        Ok(())
    }
}
