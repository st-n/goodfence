//! What each layer rule looked at, for the languages whose requests are judged together. The others count while they
//! judge.
use super::{
    cpp,
    ctx::Language,
    includes, jsts,
    layout::Resolution,
};
use crate::{
    custody::paths::matches_posix_glob,
    graph::{LayerKey, Reference, Rule},
};
use rustc_hash::FxHashSet;
use std::collections::BTreeSet;

/// Such a language has to count too. Until it does, a rule for it alone has no numbers, which is not zero.
fn judges_itself(lang: &str) -> bool {
    let judges: [&dyn Language; 4] = [&cpp::Native, &jsts::Native, &includes::HLSL, &includes::GDSHADER];
    judges.iter().any(|language| language.id() == lang)
}

/// `sources` are all files of the languages, with an import or without. A request that several readers found in one
/// place counts once.
pub(super) fn requests<'a>(
    rules: &[Rule],
    sources: impl Iterator<Item = (&'a str, &'a str)>,
    refs: &[Reference],
    scanned: &FxHashSet<&str>,
    out: &mut Resolution,
) {
    let sources: BTreeSet<_> = sources.filter(|(lang, _)| !judges_itself(lang)).collect();
    for rule in rules.iter().filter(|rule| rule.langs.iter().any(|lang| !judges_itself(lang))) {
        let has_role = |path: &str, role| out.roles.get(path).is_some_and(|roles| roles.source.contains(&role));
        let takes = |(lang, path): &&(&str, &str)| {
            rule.langs.iter().any(|own| own == lang)
                && matches_posix_glob(path, &rule.from)
                && !matches_posix_glob(path, &rule.except_from)
                && rule.from_role.is_none_or(|role| has_role(path, role))
        };
        let own: FxHashSet<(&str, &str)> = sources.iter().filter(takes).copied().collect();
        let count = out.counts.entry(rule.id.clone()).or_default();
        count.sources += own.len() as u32;
        let mut seen = FxHashSet::default();
        for r in refs.iter().filter(|r| own.contains(&(r.lang.as_str(), r.source.as_str()))) {
            if r.dev && !rule.dev {
                continue;
            }
            count.references += u32::from(seen.insert((&r.source, &r.site.1, &r.site.2, &r.operand)));
            let kind = |path: &str| if scanned.contains(path) { "path" } else { "excluded_path" };
            count.owners.extend(r.paths.iter().map(|path| (kind(path).into(), path.clone())));
            count.owners.extend(r.externals.iter().map(|name| ("external".into(), name.clone())));
        }
    }
}

/// After the verdict, because only that tells whether a rule needs the target.
pub(super) fn unresolved(out: &mut Resolution, is_new: impl Fn(&str) -> bool) {
    let open = |key: &LayerKey| key.kind == "unresolved" && !judges_itself(&key.lang) && is_new(&key.lang);
    for (key, sites) in out.layers.iter().filter(|(key, _)| open(key)) {
        out.counts.entry(key.rule.clone()).or_default().unresolved += sites.len() as u32;
    }
}
