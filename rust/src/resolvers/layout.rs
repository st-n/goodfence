use crate::{
    facts_types::{ImportFact, LangDialect as D},
    graph::{Evidence, LayerKey, Package, Reference, Roles, Witnesses, ascii},
};
use std::collections::{BTreeMap, BTreeSet};
pub type Sources = BTreeMap<String, Vec<u8>>;
// These are lexical inputs only. Imports, packages, providers and layer
// witnesses are resolved against the current inventory on every run.
pub(crate) type Offsets = BTreeMap<String, Vec<u32>>;
pub type Module = (String, String);
/// Something that keeps a language from answering a rule.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LayerError {
    pub path: String,
    pub lang: String,
    pub rule: String,
    pub cause: String,
    pub line: Option<u32>,
    pub detail: String,
}

/// What the evidence of an import says if a link is on its way.
pub(crate) const BEHIND: &str = "behind a link, and goodfence follows none";

/// What one rule looked at.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Count {
    pub sources: u32,
    pub references: u32,
    pub unresolved: u32,
    /// Kind and name of everything that was imported.
    pub owners: BTreeSet<(String, String)>,
}

/// Language and file of an import, with its form and its text as in the target of a [`LayerKey`] without a known owner.
type Import = [String; 3];

pub(super) fn import(lang: &str, source: &str, form: &str, operand: &str) -> Import {
    [lang.into(), source.into(), ascii(&serde_json::json!([form, operand]).to_string())]
}

#[derive(Default)]
pub struct Resolution {
    pub modules: BTreeMap<String, Vec<Module>>,
    pub packages: BTreeMap<String, Package>,
    /// Rust paths before following re-exports. Only warnings use these edges.
    pub(crate) rust_paths: BTreeMap<String, Package>,
    pub suppression_packages: BTreeMap<String, String>,
    pub cross: BTreeMap<String, Package>,
    pub layers: Witnesses,
    /// Also of files that the policy leaves out.
    pub layer_errors: BTreeSet<LayerError>,
    pub evidence: Evidence,
    /// Kind and name of every place that an import may lead to, in the files that `layers` names.
    pub ends: BTreeMap<Import, BTreeSet<(&'static str, String)>>,
    /// Imports by the name of a library, or without a known owner, in files that a rule holds for, and how many there are.
    /// `true`: it is a library for all that is known, and only a link that nobody reads makes a doubt of it.
    pub libraries: BTreeMap<Import, (bool, u32)>,
    /// C# namespace usings by file, then `(enclosing_namespace, target)`. Only unexplained names carry a warning line.
    pub(crate) csharp_usings: BTreeMap<String, BTreeMap<(String, String), Option<u32>>>,
    /// Test files that code imports. Read them again as production files: then they have functions, ignores and errors.
    pub imported_tests: BTreeSet<String>,
    pub roles: BTreeMap<String, Roles>,
    /// Lines for the user. They change no verdict.
    pub notices: Vec<String>,
    /// By the name of the rule.
    pub counts: BTreeMap<String, Count>,
}

impl Resolution {
    /// Adds places to those that are there. Two readers may find the same import in different places; the first keeps
    /// its evidence.
    pub(crate) fn add_witnesses(&mut self, (layers, evidence): (Witnesses, Evidence)) {
        for (key, sites) in layers {
            self.layers.entry(key).or_default().extend(sites);
        }
        for (key, text) in evidence {
            self.evidence.entry(key).or_insert(text);
        }
    }

    pub(crate) fn add_ends<'a>(&mut self, refs: impl IntoIterator<Item = &'a Reference>) {
        for r in refs {
            let ends = self.ends.entry(import(&r.lang, &r.source, &r.site.2, &r.operand)).or_default();
            ends.extend(r.paths.iter().map(|path| ("path", path.clone())));
            ends.extend(r.externals.iter().map(|name| ("external", name.clone())));
            // The same places behind a link that is turned are others.
            ends.extend(r.site.3.contains(BEHIND).then(|| ("link", r.site.3.clone())));
            let is_told = ends.iter().any(|end| end.0 == "unknown");
            if !is_told && (r.unknown || r.paths.is_empty() && r.externals.is_empty()) {
                ends.insert(("unknown", String::new()));
            }
        }
    }

    /// Whether the import of `key`, which has no known owner, can lead nowhere that it could not `before`. Its name and
    /// its text do not say so: a manifest, a setting or a new folder can turn it elsewhere.
    pub(crate) fn leads_as(&self, before: &Self, key: &LayerKey) -> bool {
        let import = [key.lang.clone(), key.source.clone(), key.target.clone()];
        self.ends.get(&import).zip(before.ends.get(&import)).is_some_and(|(now, old)| now.is_subset(old))
    }

    /// Whether `key` names a library that the file named `before` as often, and only a link makes a doubt of it. The link has a
    /// finding of its own, and the lines of every file would hide it.
    pub(crate) fn is_told_by_link(&self, before: &Self, key: &LayerKey) -> bool {
        let import = [key.lang.clone(), key.source.clone(), key.target.clone()];
        let lines = self.libraries.get(&import).zip(before.libraries.get(&import));
        key.kind == "unresolved" && lines.is_some_and(|((is_library, now), (_, old))| *is_library && now <= old)
    }
}

pub(super) fn in_any_test_folder(dir: &str) -> bool {
    dir.to_ascii_lowercase().split('/').any(|d| matches!(d, "test" | "tests" | "__tests__" | "spec" | "benches" | "examples"))
}

pub fn language(d: D) -> &'static str {
    match d {
        D::Python2 => "python",
        D::Rust => "rust",
        D::C | D::Cpp => "cpp",
        D::CSharp => "csharp",
        D::Kotlin => "kotlin",
        D::Swift => "swift",
        D::Wgsl => "wgsl",
        D::Hlsl => "hlsl",
        D::Gdshader => "gdshader",
        _ => "jsts",
    }
}
pub(crate) fn split(p: &str) -> (&str, &str) {
    p.rsplit_once('/').unwrap_or(("", p))
}
pub(super) fn top(p: &str) -> &str {
    p.split_once('/').map_or("root", |v| v.0)
}
pub(super) fn stem(p: &str) -> &str {
    let (_, name) = split(p);
    match name.rsplit_once('.') {
        Some((head, _)) if !head.is_empty() => &p[..p.len() - name.len() + head.len()],
        _ => p,
    }
}
/// The names that an import can give a file by its place, whether or not a folder above it is a package.
pub(super) fn names_by_place(path: &str) -> [String; 2] {
    names_of_module(stem(path))
}
/// The same names for the place of a module without the extension of its file.
pub(super) fn names_of_module(module: &str) -> [String; 2] {
    let module = module.strip_suffix("/__init__").unwrap_or(module);
    [module.replace('/', "."), module.trim_start_matches("src/").replace('/', ".")]
}
/// `join_raw` with `.` and `..` taken away. `None` above the repository or in a folder of Git or goodfence.
pub(crate) fn join(base: &str, path: &str) -> Option<String> {
    let raw = join_raw(base, path)?;
    // One more name below a tidy folder, which many modules in each other ask for.
    let plain = !path.contains('/') && !matches!(path, "" | "." | ".." | ".git" | ".goodfence");
    if plain && !base.is_empty() && !base.starts_with('/') && !base.ends_with('/') && !base.contains("//") {
        return Some(raw);
    }
    let mut parts: Vec<_> = base.split('/').filter(|s| !s.is_empty()).collect();
    for part in path.split('/') {
        match part {
            "." | "" => continue,
            ".." => {
                parts.pop()?;
            }
            ".git" | ".goodfence" => return None,
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// Joins `base` and `path` without popping `..`, so links on the way stay visible before normalisation.
pub(crate) fn join_raw(base: &str, path: &str) -> Option<String> {
    if path.starts_with('/') || path.contains([':', '\\']) {
        return None;
    }
    let base = base.trim_matches('/');
    Some(if base.is_empty() { path.to_owned() } else { format!("{base}/{path}") })
}

/// A source text with marks, so that a position costs the same anywhere in the file.
pub(super) struct SiteText<'a> {
    src: &'a str,
    lines: Vec<usize>,
    /// Bytes and characters before each mark.
    marks: Vec<(usize, usize)>,
}

const MARK_BYTES: usize = 256;

impl<'a> SiteText<'a> {
    pub fn new(src: &'a str) -> Self {
        let mut marks = Vec::with_capacity(src.len() / MARK_BYTES + 1);
        let mut mark = (0, 0);
        // To count the characters of a block is much faster than to look at each of them.
        while mark.0 < src.len() || marks.is_empty() {
            marks.push(mark);
            let end = src.ceil_char_boundary(mark.0 + MARK_BYTES);
            mark = (end, mark.1 + src[mark.0..end].chars().count());
        }
        let lines = std::iter::once(0).chain(memchr::memchr_iter(b'\n', src.as_bytes()).map(|n| n + 1)).collect();
        Self { src, lines, marks }
    }

    fn chars_before(&self, at: usize) -> usize {
        if !self.src.is_char_boundary(at) {
            return 0;
        }
        let (start, chars) = self.marks[self.marks.partition_point(|m| m.0 <= at) - 1];
        chars + self.src[start..at].chars().count()
    }

    /// The characters before the import `i`. `cursor` is the end of the import before it.
    pub fn offset(&self, i: &ImportFact, lang: &str, cursor: &mut (u32, usize)) -> usize {
        if matches!(lang, "rust" | "jsts")
            && let Some(pos) = i.kind.position
        {
            return self.chars_before(pos as usize);
        }
        let start = self.lines.get(i.line.saturating_sub(1) as usize).map_or(self.src.len(), |&n| n);
        let end = self.lines.get(i.line.max(1) as usize).map_or(self.src.len(), |&n| n - 1);
        let line = &self.src[start..end];
        let line = line.strip_suffix('\r').unwrap_or(line);
        let min_col = if i.line == cursor.0 {
            cursor.1
        } else {
            0
        };
        let find_from = |needle: &str| {
            let from = min_col.min(line.len());
            line.get(from..)
                .and_then(|s| s.find(needle).map(|p| from + p))
                .or_else(|| line.find(needle))
        };
        let pos = if lang == "python"
            && let Some(col) = i.kind.position
        {
            Some(col as usize)
        } else if lang == "jsts" && i.kind == "dynamic-import" {
            find_from("import(").or_else(|| find_from("import"))
        } else if lang == "jsts" {
            find_from(i.kind.as_str())
        } else if lang == "wgsl" {
            // These kinds are names of forms and not words of the language.
            None
        } else {
            line.find(i.kind.as_str())
        }
        .unwrap_or_else(|| line.len() - line.trim_start().len());
        if lang == "jsts" {
            let step = line.get(pos..).and_then(|s| s.chars().next()).map_or(1, char::len_utf8);
            *cursor = (i.line, pos + step);
        }
        self.chars_before(start + pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_keeps_to_the_rules_for_one_name() {
        for (base, path, joined) in [
            ("a/b", "c", Some("a/b/c")),
            ("", "c", Some("c")),
            ("/a//b/", "c", Some("a/b/c")),
            ("a", ".git", None),
            ("a", "..", Some("")),
            ("a", ".", Some("a")),
            ("a", "c:d", None),
        ] {
            assert_eq!(join(base, path).as_deref(), joined, "{base} {path}");
        }
    }

    #[test]
    fn stem_strips_only_an_extension_on_the_last_component() {
        for (path, expected) in [
            ("foo.py", "foo"),
            ("a/b/foo.py", "a/b/foo"),
            ("lib.v1/outer/door", "lib.v1/outer/door"),
            ("lib.v1/outer/door.py", "lib.v1/outer/door"),
            ("lib.v1/outer/__init__.py", "lib.v1/outer/__init__"),
            (".hidden", ".hidden"),
            ("lib.v1/.hidden", "lib.v1/.hidden"),
        ] {
            assert_eq!(stem(path), expected, "{path}");
        }
        assert_eq!(names_by_place("lib.v1/outer/door"), ["lib.v1.outer.door", "lib.v1.outer.door"]);
        assert_eq!(names_by_place("lib.v1/outer/door.py"), ["lib.v1.outer.door", "lib.v1.outer.door"]);
        assert_eq!(names_by_place("lib.v1/outer/__init__.py"), ["lib.v1.outer", "lib.v1.outer"]);
    }

    #[test]
    fn site_text_counts_characters_like_a_walk_from_the_start() {
        let src = "aé\n".repeat(200) + &"x🦀y".repeat(300) + "\n\nend";
        let text = SiteText::new(&src);
        assert!(text.marks.len() > 5);
        for at in 0..src.len() + 3 {
            assert_eq!(text.chars_before(at), src.get(..at).unwrap_or("").chars().count(), "{at}");
        }
    }
}
