#![forbid(unsafe_code)]
//! Settings files under another spelling. Windows and macOS read `.RUFF.toml` where a tool asks for `.ruff.toml`, so each
//! such file is judged as the one whose place it takes there.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use crate::{
    custody::paths::fold_key,
    resolvers::{Sources, join, split},
};

use super::{
    common::{GateEvalConfig, GateFinding},
    slices::is_named_by_ending,
};

/// The names of [`super::slices`], [`super::takeover`] and [`super::makefile`]. Of two for one key the first is asked first.
const NAMES: &[&str] = &[
    "pyproject.toml", "Cargo.toml", "clippy.toml", ".clippy.toml", "deny.toml", "ruff.toml", ".ruff.toml", "pytest.toml", ".pytest.toml",
    "pytest.ini", ".pytest.ini", "tox.ini", "setup.cfg", "mypy.ini", ".mypy.ini", "pyrightconfig.json", ".coveragerc", ".coveragerc.toml",
    "eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts", "eslint.config.mts", "eslint.config.cts",
    "package.json", "makefile", "Makefile", "GNUmakefile", "justfile", "Justfile", ".justfile",
];

/// The path that a tool asks for, where this one is another spelling of it.
pub(super) fn stands_for(path: &str) -> Option<String> {
    let (dir, name) = split(path);
    let (above, folder) = split(dir);
    // Every path of a project comes here, and a name in small letters is its own key.
    let is_key = name.bytes().all(|byte| byte.is_ascii() && !byte.is_ascii_uppercase());
    let key = if is_key { Cow::Borrowed(name) } else { Cow::Owned(fold_key(name)) };
    let meant = if matches!(&*key, "config" | "config.toml") && fold_key(folder) == ".cargo" {
        join(above, &format!(".cargo/{key}"))
    } else if NAMES.contains(&name) || is_named_by_ending(name) {
        None
    } else if is_named_by_ending(&key) {
        join(dir, &key)
    } else {
        NAMES.iter().find(|known| known.eq_ignore_ascii_case(&key)).and_then(|known| join(dir, known))
    };
    meant.filter(|meant| meant != path)
}

/// Judges each touched file of another spelling in the place of the one that a tool asks for.
pub(super) fn evaluate_spellings(
    [base, cand]: [&Sources; 2],
    touched: &BTreeSet<String>,
    cfg: &GateEvalConfig<'_>,
    judge: impl Fn([&Sources; 2], &BTreeSet<String>, &GateEvalConfig<'_>) -> Vec<GateFinding>,
    findings: &mut Vec<GateFinding>,
) {
    let mut views: Vec<BTreeMap<String, &String>> = Vec::new();
    for path in touched.iter().filter(|path| (cfg.includes)(path)) {
        let Some(first) = stands_for(path) else { continue };
        let key = fold_key(&first);
        let there = base.keys().chain(cand.keys()).find(|known| fold_key(known) == key && stands_for(known).is_none());
        let name = there.unwrap_or(&first);
        // Every system reads the other file now, as the target has it.
        if !cand.contains_key(path) && base.contains_key(name) && base.get(name) == cand.get(name) {
            continue;
        }
        match views.iter_mut().find(|view| !view.contains_key(name)) {
            Some(view) => drop(view.insert(name.clone(), path)),
            None => views.push(BTreeMap::from([(name.clone(), path)])),
        }
    }
    for view in views {
        let names: BTreeMap<&String, &String> = view.iter().map(|(name, path)| (*path, name)).collect();
        let named = |path: &String| names.get(path).map_or(path, |name| *name).clone();
        let files = |side: &Sources| -> Sources {
            // The file of the other spelling comes last and so takes the place.
            let (own, others): (Vec<_>, Vec<_>) = side.iter().partition(|(path, _)| names.contains_key(path));
            others.into_iter().chain(own).map(|(path, raw)| (named(path), raw.clone())).collect()
        };
        let [base_paths, cand_paths] = [cfg.base_paths, cfg.cand_paths].map(|paths| paths.iter().map(named).collect::<Vec<_>>());
        let cfg = GateEvalConfig { workflows: false, base_paths: &base_paths, cand_paths: &cand_paths, ..*cfg };
        for mut finding in judge([&files(base), &files(cand)], &touched.iter().map(named).collect(), &cfg) {
            if let Some(path) = view.get(&finding.file) {
                for text in [&mut finding.actual, &mut finding.anchor] {
                    *text = text.replace(&finding.file, path);
                }
                finding.file = (*path).clone();
            }
            if !findings.contains(&finding) {
                findings.push(finding);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{super::{slices::ESLINT_JS_NAMES, takeover::PLACES}, stands_for};

    #[test]
    fn every_place_of_a_setting_has_other_spellings() {
        for name in PLACES.iter().map(|place| place.1).chain(ESLINT_JS_NAMES.iter().copied()) {
            assert_eq!((stands_for(name), stands_for(&name.to_uppercase()).as_deref()), (None, Some(name)));
        }
        assert_eq!(stands_for("a/Config.toml"), None);
    }
}
