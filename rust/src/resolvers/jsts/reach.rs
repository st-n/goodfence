//! The files that a name can mean when the settings that explain it are not in the repository. An alias with a `*` keeps
//! what follows its start, so only files with the same ending come into question.
use super::manifests::below;
use crate::resolvers::layout::join;
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};

/// Whether the name has a scheme, such as `bun:test`, `npm:chalk@5` or `https://deno.land/x`. None of them is a file here.
pub(super) fn has_scheme(operand: &str) -> bool {
    let name = |scheme: &str| scheme.len() > 1 && scheme.starts_with(|c: char| c.is_ascii_lowercase()) && scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c));
    operand.split_once(':').is_some_and(|(scheme, rest)| name(scheme) && scheme != "file" && !rest.is_empty())
}

/// An operand without the signs that mark an alias.
fn unmarked(operand: &str) -> &str {
    operand.trim_start_matches(['$', '@', '~', '#', '/'])
}

/// The last part of a path without its ending.
fn stem(name: &str) -> &str {
    let declared = [".d.ts", ".d.mts", ".d.cts"].iter().find_map(|ending| name.strip_suffix(ending));
    declared.unwrap_or_else(|| name.rsplit_once('.').map_or(name, |(stem, _)| if stem.is_empty() { name } else { stem }))
}

/// Files and folders by the last part of their name. Each stands with its path as an import may spell it.
pub(super) struct Endings<'a>(FxHashMap<&'a str, BTreeSet<(&'a str, &'a str)>>);

pub(super) fn last(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

impl<'a> Endings<'a> {
    pub fn new(files: &'a BTreeMap<String, u32>) -> Self {
        let mut out: FxHashMap<&str, BTreeSet<_>> = FxHashMap::default();
        for path in files.keys() {
            let name = stem(last(path));
            out.entry(name).or_default().insert((&path[..path.len() - last(path).len() + name.len()], path.as_str()));
            let mut above = path.as_str();
            while let Some((folder, _)) = above.rsplit_once('/') {
                // The folders above are known since the first file in this one.
                if !out.entry(last(folder)).or_default().insert((folder, folder)) {
                    break;
                }
                above = folder;
            }
        }
        Self(out)
    }

    /// The files and folders whose path ends with `path`, which is not empty.
    pub fn with(&self, path: &str) -> BTreeSet<&'a str> {
        // What looks like the ending of a file may belong to its name, as in `user.service`.
        let names = [path, &path[..path.len() - last(path).len() + stem(last(path)).len()]];
        let is_part = |before: &str| before.is_empty() || before.ends_with('/');
        let spelled = |name: &'_ str| {
            let name = name.to_owned();
            let same = self.0.get(last(&name)).into_iter().flatten();
            same.filter(move |(path, _)| path.strip_suffix(name.as_str()).is_some_and(is_part)).map(|(_, path)| *path)
        };
        names.into_iter().filter(|name| !name.is_empty()).flat_map(spelled).collect()
    }

    /// The files and folders that an alias at the start of `operand` can lead to. The alias is the first part and gives
    /// way to a folder, and the parts behind it stay. A longer alias leaves the last part alone.
    pub fn behind_alias(&self, operand: &str) -> BTreeSet<&'a str> {
        let rest = operand.split_once('/').map_or(unmarked(operand), |(_, rest)| rest);
        let Some(rest) = join("", rest).filter(|rest| !rest.is_empty()) else { return BTreeSet::new() };
        let found = self.with(&rest);
        if found.is_empty() { self.with(last(&rest)) } else { found }
    }

    /// The sources that a build in the package at `folder` can turn into `made`. They have the same name and place, but
    /// below another folder of the package, as `src/a.ts` has for `dist/esm/a.js`.
    pub fn sources(&self, folder: &str, made: &str) -> Vec<&'a str> {
        let name = &made[..made.len() - last(made).len() + stem(last(made)).len()];
        let ways: Vec<&str> = std::iter::successors(Some(name), |rest| rest.split_once('/').map(|(_, rest)| rest)).collect();
        let is_source = |path: &str| below(folder, path).is_some_and(|path| ways.contains(&path) || path.split_once('/').is_some_and(|(_, path)| ways.contains(&path)));
        let found: Vec<_> = self.0.get(last(name)).into_iter().flatten().filter(|(name, _)| is_source(name)).map(|(_, path)| *path).collect();
        if !found.is_empty() || !last(made).contains(".d.") {
            return found;
        }
        // `a.js.d.ts` can declare the `a.js` that a build makes, and `a.vue.d.ts` declares the file `a.vue` itself.
        let is_script = [".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"].iter().any(|ending| name.ends_with(ending));
        self.sources(folder, name).into_iter().filter(|path| is_script || last(path) == last(name)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_alias_keeps_what_follows_it() {
        let files = ["src/lib/db.ts", "src/lib/index.ts", "src/lib/server/db.ts", "src/b/x.svelte", "kit/ui/src/main.ts", "a.b/c.ts", "src/user.service.ts", "app/z.ts", "b/app/z.ts"];
        let files = files.map(|path| (path.to_owned(), 0)).into();
        let endings = Endings::new(&files);
        for (operand, found) in [
            ("$lib/db", &["src/lib/db.ts", "src/lib/server/db.ts"][..]),
            ("$lib/server/db.js", &["src/lib/server/db.ts"]),
            ("~/gone/db", &["src/lib/db.ts", "src/lib/server/db.ts"]),
            ("@secret/x.svelte", &["src/b/x.svelte"]),
            ("@acme/ui", &["kit/ui"]),
            ("$lib", &["src/lib"]),
            ("$lib/index.js", &["src/lib/index.ts"]),
            ("a.b", &["a.b"]),
            ("~/user.service", &["src/user.service.ts"]),
            ("@app/z", &["app/z.ts", "b/app/z.ts"]),
            ("$secret", &[]),
            ("@/", &[]),
            ("@/../x", &[]),
        ] {
            assert_eq!(endings.behind_alias(operand).into_iter().collect::<Vec<_>>(), found, "{operand}");
        }
    }

    #[test]
    fn a_built_file_has_a_source_of_the_same_name() {
        let files = ["ui/src/index.ts", "ui/src/deep/index.ts", "ui/a.ts", "ui/src/b/c.ts", "ui/src/t.gen.ts", "ui/src/t.ts", "ui/src/v.vue", "ui/src/v.ts", "ui/src/w.js", "ui/src/w.js.ts", "other/src/index.ts"];
        let files = files.map(|path| (path.to_owned(), 0)).into();
        let endings = Endings::new(&files);
        for (made, found) in [
            ("dist/index.js", &["ui/src/index.ts"][..]),
            ("dist/esm/index.mjs", &["ui/src/index.ts"]),
            ("dist/a.d.ts", &["ui/a.ts"]),
            ("dist/a.d.mts", &["ui/a.ts"]),
            ("dist/t.gen.d.ts", &["ui/src/t.gen.ts"]),
            ("dist/t.d.ts", &["ui/src/t.ts"]),
            ("dist/t.js.d.ts", &["ui/src/t.ts"]),
            ("dist/t.mts.d.mts", &["ui/src/t.ts"]),
            ("dist/v.vue.d.ts", &["ui/src/v.vue"]),
            // The whole name comes first, and another ending is a part of the name.
            ("dist/w.js.d.ts", &["ui/src/w.js.ts"]),
            ("dist/t.made.d.ts", &[]),
            ("dist/t.js.js", &[]),
            ("lib/b/c.js", &["ui/src/b/c.ts"]),
            ("dist/c.js", &[]),
        ] {
            assert_eq!(endings.sources("ui", made), found, "{made}");
        }
    }

    #[test]
    fn a_scheme_is_no_alias_and_no_drive() {
        for (operand, wanted) in [("bun:test", true), ("npm:chalk@5", true), ("https://deno.land/x", true), ("virtual:pwa", true), ("file:///x", false), ("C:/x", false), ("@/a:b", false), ("a", false)] {
            assert_eq!(has_scheme(operand), wanted, "{operand}");
        }
    }
}
