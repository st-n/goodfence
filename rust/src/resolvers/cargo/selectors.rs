//! A dependency belongs to the manifest of its package. A rule that selects only sources would never see it.
use super::manifests::{Manifests, above, beside};
use crate::{
    custody::paths::matches_posix_glob,
    graph::{Rule, invalid},
    resolvers::layout::split,
    types::{FenceError, FenceResult},
};
use std::collections::{BTreeMap, BTreeSet};

fn refusal(rule: &Rule, path: &str, detail: &str) -> FenceError {
    invalid(format!("'{path}': cargo-selector-granularity (rule {}: {detail})", rule.id))
}

/// `roots` has the packages that compile a file as the root of a target, and `listed` also the files that nobody has read.
pub(super) fn check(manifests: &Manifests, roots: &BTreeMap<String, BTreeSet<String>>, listed: &BTreeMap<String, u32>, rules: &[Rule]) -> FenceResult<()> {
    let mut files: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for path in listed.keys().filter(|path| path.to_ascii_lowercase().ends_with(".rs")) {
        let nearest = || above(split(path).0).find_map(|dir| Some(manifests.packages.get_key_value(&beside(dir, "Cargo.toml"))?.0));
        let owners = roots.get(path).map_or_else(|| nearest().into_iter().collect(), |owners| owners.iter().collect::<Vec<_>>());
        for owner in owners {
            files.entry(owner).or_default().push(path);
        }
    }
    let name = |package: &str| manifests.docs[package].name.as_deref().unwrap_or_default();
    for rule in rules.iter().filter(|rule| rule.langs.iter().any(|lang| lang == "rust")) {
        let selected = |path: &str| matches_posix_glob(path, &rule.from) && !matches_posix_glob(path, &rule.except_from);
        let by_source: BTreeSet<&str> = files.iter().filter(|(_, files)| files.iter().any(|p| selected(p))).map(|(p, _)| *p).collect();
        let by_manifest = manifests.packages.keys().map(String::as_str).filter(|package| selected(package));
        let from: BTreeSet<&str> = by_manifest.chain(by_source.iter().copied()).collect();
        for selector in &rule.to {
            let hit = |path: &str| matches_posix_glob(path, std::slice::from_ref(selector));
            for (package, files) in files.iter().filter(|(package, _)| !matches_posix_glob(package, &rule.to)) {
                if from.iter().any(|other| other != package) && files.iter().any(|path| hit(path)) {
                    return Err(refusal(rule, package, &format!(
                        "to selector '{selector}' selects source in foreign package {} but misses {package}. Use '{package}' or its package subtree.",
                        name(package),
                    )));
                }
            }
        }
        let forbids_another = |package: &str| {
            !rule.to_external.is_empty() || manifests.packages.keys().any(|other| other != package && matches_posix_glob(other, &rule.to))
        };
        if let Some(package) = by_source.into_iter().find(|package| !selected(package) && forbids_another(package)) {
            let covers = |glob: &&String| files[package].iter().any(|p| selected(p) && matches_posix_glob(p, std::slice::from_ref(*glob)));
            let selector = rule.from.iter().find(covers).map_or("", String::as_str);
            let repair = if matches_posix_glob(package, &rule.from) {
                format!("Remove the matching except_from selector for '{package}'.")
            } else {
                format!("Include '{package}' in from.")
            };
            return Err(refusal(rule, package, &format!(
                "from selector '{selector}' selects package {} without selecting {package}. {repair}",
                name(package),
            )));
        }
    }
    Ok(())
}
