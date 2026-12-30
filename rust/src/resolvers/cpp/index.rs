//! The paths of one side, sorted for the questions that a search for a header asks.
use crate::{custody::paths::matches_posix_glob, graph::Rule, types::FenceResult};
use rustc_hash::FxHashMap;
use std::{collections::BTreeSet, slice};

/// Files that a compiler can start from.
pub const UNITS: [&str; 12] = ["c", "cc", "cpp", "cxx", "c++", "c++m", "cppm", "ixx", "ccm", "cxxm", "mpp", "mxx"];
/// Files that are read even if nothing includes them.
pub const HEADERS: [&str; 12] = ["h", "hh", "hpp", "hxx", "h++", "inc", "inl", "ipp", "tpp", "txx", "tcc", "def"];

/// Whether the walk starts from `path` by itself.
pub fn is_seed(path: &str) -> bool {
    extension(path).is_some_and(|e| UNITS.contains(&e.as_str()) || HEADERS.contains(&e.as_str()))
}

/// The policy is no source, whatever a pattern says.
pub fn is_source(path: &str) -> bool {
    !path.starts_with(".goodfence/")
}

/// Many lists of patterns, each known by its position. A path is only compared with the patterns that can match it.
pub struct Selectors<'a> {
    exact: FxHashMap<&'a str, Vec<usize>>,
    /// Patterns that begin with the plain name of a folder.
    below: FxHashMap<&'a str, Vec<(usize, &'a String)>>,
    general: Vec<(usize, &'a String)>,
}

impl<'a> Selectors<'a> {
    pub fn new(lists: impl IntoIterator<Item = &'a [String]>) -> Self {
        let mut all = Self { exact: FxHashMap::default(), below: FxHashMap::default(), general: vec![] };
        for (list, patterns) in lists.into_iter().enumerate() {
            for pattern in patterns {
                match pattern.split_once('/') {
                    _ if !pattern.contains(['*', '?']) => all.exact.entry(pattern).or_default().push(list),
                    Some((folder, _)) if !folder.contains(['*', '?']) => all.below.entry(folder).or_default().push((list, pattern)),
                    _ => all.general.push((list, pattern)),
                }
            }
        }
        all
    }

    /// The lists with a pattern for `path`. `charge` is called for each comparison.
    pub fn matching(&self, path: &str, mut charge: impl FnMut() -> FenceResult<()>) -> FenceResult<BTreeSet<usize>> {
        let mut found: BTreeSet<usize> = self.exact.get(path).into_iter().flatten().copied().collect();
        let folder = path.split('/').next().unwrap_or(path);
        for &(list, pattern) in self.below.get(folder).into_iter().flatten().chain(&self.general) {
            if !found.contains(&list) {
                charge()?;
                if matches_posix_glob(path, slice::from_ref(pattern)) {
                    found.insert(list);
                }
            }
        }
        Ok(found)
    }
}

/// The rules for C and C++, by the files whose includes they judge.
pub struct Rules<'a> {
    pub all: Vec<&'a Rule>,
    from: Selectors<'a>,
}

impl<'a> Rules<'a> {
    pub fn new(rules: &'a [Rule]) -> Self {
        let all: Vec<&Rule> = rules.iter().filter(|rule| rule.langs.iter().any(|lang| lang == "cpp")).collect();
        let from = Selectors::new(all.iter().map(|rule| rule.from.as_slice()));
        Self { all, from }
    }

    /// Positions in `all`.
    pub fn of(&self, path: &str) -> Vec<usize> {
        // Only a charge can fail, and there is none.
        let from = self.from.matching(path, || Ok(())).unwrap_or_default();
        from.into_iter().filter(|&rule| !matches_posix_glob(path, &self.all[rule].except_from)).collect()
    }
}

/// Paths by their last names, so that `a/b.h` finds `lib/a/b.h`.
#[derive(Default)]
pub struct Suffixes<'a> {
    /// The number of a suffix, by the number of the suffix without its first name. The empty suffix is 0.
    nodes: FxHashMap<(usize, &'a str), usize>,
    paths: Vec<Vec<&'a str>>,
}

impl<'a> Suffixes<'a> {
    /// `paths` are sorted.
    pub fn new(paths: impl Iterator<Item = &'a str>) -> Self {
        let mut all = Self { paths: vec![vec![]], ..Self::default() };
        for path in paths {
            let mut node = 0;
            for name in path.rsplit('/') {
                let next = all.paths.len();
                node = *all.nodes.entry((node, name)).or_insert(next);
                if node == next {
                    all.paths.push(vec![]);
                }
                all.paths[node].push(path);
            }
        }
        all
    }

    /// The sorted paths that end with the names in `name`. It has at least one.
    pub fn ending(&self, name: &str) -> &[&'a str] {
        let node = name.rsplit('/').try_fold(0, |node, name| self.nodes.get(&(node, name)).copied());
        node.map_or(&[], |node| &self.paths[node])
    }
}

/// The part behind the last dot in lower case, or nothing: `.h` alone is a name.
pub fn extension(path: &str) -> Option<String> {
    let name = path.rsplit('/').next().unwrap_or(path).trim_start_matches('.');
    name.rsplit_once('.').map(|(_, extension)| extension.to_ascii_lowercase())
}
