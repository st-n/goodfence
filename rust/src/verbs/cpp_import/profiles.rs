//! Search profiles with as few patterns as possible, from the folders of each source file.
use crate::{
    authority::layers::cpp::CppSearch,
    custody::paths::matches_posix_glob,
    graph::{ascii, invalid, sha256},
    types::FenceResult,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Folders of one source file: for quotes, for includes, of the system.
pub type Chain = [Vec<String>; 3];

const SOURCES: [&str; 12] = [".c", ".cc", ".cpp", ".cxx", ".c++", ".c++m", ".cppm", ".ixx", ".ccm", ".cxxm", ".mpp", ".mxx"];
/// As many as the policy takes, for the profiles and for the patterns of one profile.
pub const MOST: usize = 256;
const MAX_PATTERN: usize = 1024;

/// The ending of a file that a compiler is called with, as it is written there.
pub fn source_ending(path: &str) -> Option<&str> {
    let name = path.rsplit('/').next()?;
    // Dots at the start belong to the name: `.c` is a hidden file without an ending.
    let ending = &name[name.len() - name.trim_start_matches('.').len()..];
    let ending = &ending[ending.rfind('.')?..];
    SOURCES.iter().any(|known| known.eq_ignore_ascii_case(ending)).then_some(ending)
}

/// The different names that a proposal keeps, with a limit on their bytes.
pub struct Names {
    left: usize,
    kept: HashSet<String>,
}

impl Names {
    pub fn new(bytes: usize) -> Self {
        Self { left: bytes, kept: HashSet::new() }
    }

    pub fn keep(&mut self, name: &str) -> FenceResult<()> {
        if !self.kept.contains(name) {
            self.left = self.left.checked_sub(name.len()).ok_or_else(|| invalid("too many names in one proposal"))?;
            self.kept.insert(name.to_owned());
        }
        Ok(())
    }
}

/// All source files of the repository in order, so that the files below a folder stand together.
struct Index<'a> {
    below: BTreeMap<&'a str, Vec<&'a str>>,
    /// How many lie directly in a folder.
    beside: BTreeMap<(&'a str, &'a str), usize>,
}

impl<'a> Index<'a> {
    fn new(files: impl Iterator<Item = &'a str>) -> Self {
        let files: BTreeSet<&str> = files.collect();
        let mut index = Self { below: BTreeMap::new(), beside: BTreeMap::new() };
        for path in files {
            if let Some(ending) = source_ending(path) {
                index.below.entry(ending).or_default().push(path);
                *index.beside.entry((folder(path), ending)).or_default() += 1;
            }
        }
        index
    }

    /// Files with this ending below `folder`, which is empty or ends with `/`.
    fn below(&self, folder: &str, ending: &str) -> &[&'a str] {
        let all = self.below.get(ending).map_or(&[][..], Vec::as_slice);
        let from = all.partition_point(|path| *path < folder);
        let count = all[from..].partition_point(|path| path.starts_with(folder));
        &all[from..from + count]
    }

    fn count_beside(&self, folder: &str, ending: &str) -> usize {
        self.beside.get(&(folder, ending)).copied().unwrap_or_default()
    }

    /// Patterns for exactly the files of `wanted`, all with this ending and below `folder`.
    fn select(&self, folder: &str, ending: &str, wanted: &[&'a str], out: &mut Vec<String>) {
        if wanted.len() < 2 {
            out.extend(wanted.iter().map(|&path| path.to_owned()));
            return;
        }
        let whole = format!("{folder}**/*{ending}");
        if whole.len() <= MAX_PATTERN && self.below(folder, ending).len() == wanted.len() {
            out.push(whole);
            return;
        }
        let (mut direct, mut deeper) = (Vec::new(), BTreeMap::<&str, Vec<&str>>::new());
        for &path in wanted {
            match path[folder.len()..].find('/') {
                Some(end) => deeper.entry(&path[..=folder.len() + end]).or_default().push(path),
                None => direct.push(path),
            }
        }
        let flat = format!("{folder}*{ending}");
        if direct.len() >= 2 && flat.len() <= MAX_PATTERN && self.count_beside(folder, ending) == direct.len() {
            out.push(flat);
        } else {
            out.extend(direct.into_iter().map(str::to_owned));
        }
        for (folder, wanted) in deeper {
            self.select(folder, ending, &wanted, out);
        }
    }

    /// The files that the policy will give to `pattern`, by its own reading of patterns.
    fn matched(&self, pattern: &str) -> Vec<&'a str> {
        let ending = source_ending(pattern).unwrap_or_default();
        let Some(star) = pattern.find('*') else {
            // A path stands for itself. Reading its whole folder for each would take the square of the files.
            let all = self.below("", ending);
            return all.binary_search(&pattern).map(|at| all[at]).into_iter().collect();
        };
        let one = [pattern.to_owned()];
        self.below(&pattern[..star], ending).iter().copied().filter(|path| matches_posix_glob(path, &one)).collect()
    }
}

/// The folder of `path` with its `/`; empty for the root.
fn folder(path: &str) -> &str {
    &path[..path.rfind('/').map_or(0, |end| end + 1)]
}

/// Tables that give each source file exactly its folders. `None`: the policy cannot hold so many.
pub fn propose<'a>(
    files: impl Iterator<Item = &'a str>, groups: &BTreeMap<Chain, BTreeSet<&'a str>>, names: &mut Names,
) -> FenceResult<Option<Vec<CppSearch>>> {
    let index = Index::new(files);
    let mut profiles = Vec::new();
    for (chain, sources) in groups {
        let mut by_ending = BTreeMap::<&str, Vec<&str>>::new();
        for &path in sources {
            by_ending.entry(source_ending(path).unwrap_or_default()).or_default().push(path);
        }
        let mut patterns = Vec::new();
        for (ending, paths) in by_ending {
            index.select("", ending, &paths, &mut patterns);
        }
        patterns.sort_unstable();
        for pattern in &patterns {
            names.keep(pattern)?;
        }
        let matched: BTreeSet<&str> = patterns.iter().flat_map(|pattern| index.matched(pattern)).collect();
        if matched != *sources {
            return Err(invalid("patterns that stand for other source files"));
        }
        // The name stays the same while the folders do, so that a later import finds its own tables again.
        let text = serde_json::to_string(chain).map_err(|_| invalid("folders that cannot be written"))?;
        let digest = &sha256(ascii(&text).as_bytes())[..20];
        let [quote, include, system] = chain;
        for (part, from) in patterns.chunks(MOST).enumerate() {
            if profiles.len() == MOST {
                return Ok(None);
            }
            profiles.push(CppSearch {
                id: format!("db-{digest}-{:03}", part + 1),
                from: from.to_vec(),
                include_roots: include.clone(),
                quote_roots: quote.clone(),
                system_roots: system.clone(),
                entry_root: None,
            });
        }
    }
    profiles.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Some(profiles))
}
