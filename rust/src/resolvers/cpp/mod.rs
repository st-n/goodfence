//! Includes and module imports of C and C++.
use super::{
    ctx::{Ctx, Language},
    layout::{LayerError, Resolution},
};
use crate::{
    authority::layers::cpp::CppLayers,
    custody::paths::matches_posix_glob,
    graph::{Reference, Rule},
    types::FenceResult,
};
use index::{Rules, is_seed};
use rustc_hash::{FxHashMap, FxHashSet};
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    slice,
};
use types::{Candidates, ClosureSink, over_limit};
use walk::Walk;

mod cursor;
pub mod groups;
/// The import commands compare their proposals with the same [`index::Selectors`].
pub mod index;
mod lookup;
pub mod scan;
pub mod types;
mod walk;

#[cfg(test)]
mod tests;

pub struct Native;

impl Language for Native {
    fn id(&self) -> &'static str {
        "cpp"
    }

    fn layers(&self, ctx: &Ctx<'_>, out: &mut Resolution, _refs: &mut Vec<Reference>) -> FenceResult<()> {
        // A policy with such a rule has the table. Without a policy there are no folders to search either.
        let no_folders = CppLayers::default();
        let cfg = ctx.cfg.cpp.as_ref().unwrap_or(&no_folders);
        let included = included(ctx);
        let mut verdicts = Verdicts::new(&ctx.cfg.forbid, &included, out);
        for (path, cause) in &ctx.listing.blocked {
            verdicts.blocked(path, cause);
        }
        scan_layers(ctx, cfg, &ctx.cfg.forbid, &mut verdicts)?;
        verdicts.finish()
    }
}

/// Walks every include that a rule can reach. The import commands ask about settings that are not in the policy yet,
/// so `cfg` and `rules` count, and not `ctx.cfg`.
pub fn scan_layers(ctx: &Ctx<'_>, cfg: &CppLayers, rules: &[Rule], sink: &mut dyn ClosureSink) -> FenceResult<()> {
    let included = included(ctx);
    let mut walk = Walk::new(ctx, cfg, rules, &included, sink)?;
    let others = walk.profiles()?;
    walk.flat(&others)?;
    walk.report_faults(false)
}

/// The files that the search profiles reach. Anything that cannot be read is an error.
pub fn profile_closure(ctx: &Ctx<'_>, cfg: &CppLayers, rules: &[Rule]) -> FenceResult<BTreeSet<String>> {
    let included = included(ctx);
    let mut strict = Strict;
    let mut walk = Walk::new(ctx, cfg, rules, &included, &mut strict)?;
    walk.profiles()?;
    walk.report_faults(true)?;
    Ok(walk.reached().map(str::to_owned).collect())
}

/// The files that count as the repository's own.
fn included<'a>(ctx: &Ctx<'a>) -> FxHashSet<&'a str> {
    ctx.listing.files.keys().map(String::as_str).filter(|path| (ctx.includes)(path)).collect()
}

/// For settings that are written from the answer: they must not rest on a file that nobody could read.
struct Strict;

impl ClosureSink for Strict {
    fn error(&mut self, error: LayerError) -> FenceResult<()> {
        Err(over_limit(&error.path, &error.cause))
    }

    fn source(&mut self, _path: &str) {}

    fn found(&mut self, _found: Candidates) -> FenceResult<()> {
        Ok(())
    }
}

/// One line of a file, with its form and operand.
type Request = (String, usize, String, String);

/// The rules that look at a file.
struct Judges {
    /// Positions in [`Rules::all`].
    places: Vec<usize>,
    /// The same rules, as [`groups::judge`] takes them.
    rules: Vec<Rule>,
}

/// Judges what the walk finds, and counts it for each rule.
struct Verdicts<'a> {
    rules: Rules<'a>,
    included: &'a FxHashSet<&'a str>,
    out: &'a mut Resolution,
    /// For each file that was read.
    sources: FxHashMap<String, Rc<Judges>>,
    /// With profiles the answers to one request come one by one, and the verdict needs all of them.
    open: BTreeMap<Request, Vec<Candidates>>,
    judged: usize,
}

impl<'a> Verdicts<'a> {
    fn new(rules: &'a [Rule], included: &'a FxHashSet<&'a str>, out: &'a mut Resolution) -> Self {
        let rules = Rules::new(rules);
        for rule in &rules.all {
            out.counts.entry(rule.id.clone()).or_default();
        }
        Self { rules, included, out, sources: FxHashMap::default(), open: BTreeMap::new(), judged: 0 }
    }

    /// Something in the place of a file, such as a link. It is an error for each rule that it can hide a file from.
    fn blocked(&mut self, path: &str, cause: &str) {
        let from = if is_seed(path) { self.rules.of(path) } else { vec![] };
        for (i, rule) in self.rules.all.iter().enumerate() {
            let mut patterns = rule.from.iter().chain(&rule.to);
            if from.contains(&i) || matches_posix_glob(path, &rule.to) || patterns.any(|pattern| may_be_below(path, pattern)) {
                let (path, lang, rule) = (path.into(), "cpp".into(), rule.id.clone());
                self.out.layer_errors.insert(LayerError { path, lang, rule, cause: cause.into(), line: None, detail: String::new() });
            }
        }
    }

    fn judge(&mut self, site: &[Candidates]) -> FenceResult<()> {
        let request = &site[0].reference;
        let Some(judges) = self.sources.get(&request.source).filter(|judges| !judges.rules.is_empty()).cloned() else {
            return Ok(());
        };
        let kind = |path: &str| if self.included.contains(path) { "path" } else { "excluded_path" };
        let owners = site.iter().flat_map(|found| &found.reference.paths).map(|path| (kind(path), path));
        let owners: BTreeSet<_> = owners.chain(site.iter().flat_map(|found| &found.reference.externals).map(|name| ("external", name))).collect();
        if owners.len() > lookup::MAX_CANDIDATES {
            return Err(over_limit(&request.source, "cpp-site-cap"));
        }
        for &rule in &judges.places {
            let count = self.out.counts.entry(self.rules.all[rule].id.clone()).or_default();
            count.references += 1;
            count.owners.extend(owners.iter().map(|(kind, name)| ((*kind).to_owned(), (*name).clone())));
        }
        if groups::judge(&judges.rules, site, kind, (&mut self.out.layers, &mut self.out.evidence))? {
            self.out.add_ends(site.iter().map(|found| &found.reference));
        }
        self.judged += 1;
        // Counting costs time, so the limit is only looked at now and then.
        if self.judged.is_multiple_of(4096) {
            self.limit(&request.source)?;
        }
        Ok(())
    }

    fn limit(&self, path: &str) -> FenceResult<()> {
        if self.out.layers.values().map(BTreeSet::len).sum::<usize>() > groups::MAX_REQUESTS {
            return Err(over_limit(path, "edge-site-limit"));
        }
        Ok(())
    }

    fn finish(mut self) -> FenceResult<()> {
        for site in std::mem::take(&mut self.open).into_values() {
            self.judge(&site)?;
        }
        self.limit(".")?;
        for (key, sites) in self.out.layers.iter().filter(|(key, _)| key.lang == "cpp" && key.kind == "unresolved") {
            self.out.counts.entry(key.rule.clone()).or_default().unresolved += sites.len() as u32;
        }
        Ok(())
    }
}

impl ClosureSink for Verdicts<'_> {
    fn error(&mut self, error: LayerError) -> FenceResult<()> {
        if error.rule.is_empty() {
            let each = self.rules.all.iter().map(|rule| LayerError { rule: rule.id.clone(), ..error.clone() });
            self.out.layer_errors.extend(each);
        } else {
            self.out.layer_errors.insert(error);
        }
        Ok(())
    }

    fn source(&mut self, path: &str) {
        let places = self.rules.of(path);
        for &rule in &places {
            self.out.counts.entry(self.rules.all[rule].id.clone()).or_default().sources += 1;
        }
        let rules = places.iter().map(|&rule| self.rules.all[rule].clone()).collect();
        self.sources.insert(path.into(), Rc::new(Judges { places, rules }));
    }

    fn found(&mut self, found: Candidates) -> FenceResult<()> {
        if found.slot.is_none() {
            return self.judge(slice::from_ref(&found));
        }
        let Reference { source, site: (_, offset, form, _), operand, .. } = &found.reference;
        if self.sources.get(source).is_some_and(|judges| !judges.rules.is_empty()) {
            let request = (source.clone(), *offset, form.clone(), operand.clone());
            self.open.entry(request).or_default().push(found);
        }
        Ok(())
    }

    fn notice(&mut self, text: String) {
        self.out.notices.push(text);
    }
}

/// Whether `pattern` can match something below `path`, as if `path` was a folder.
fn may_be_below(path: &str, pattern: &str) -> bool {
    let above = pattern.match_indices('/').map(|(end, _)| &pattern[..end]);
    let whole = Some(pattern).filter(|pattern| *pattern == "**" || pattern.ends_with("/**"));
    above.chain(whole).any(|part| matches_posix_glob(path, &[part.to_owned()]))
}
