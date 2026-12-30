//! Whether a namespace that no script declares could still belong to the repository.
use super::symbols::outer;
use crate::{
    custody::paths::{could_match_below, matches_posix_glob},
    graph::Rule,
    resolvers::{ctx::Ctx, links::{End, Links}},
    types::FenceResult,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeSet;

/// How many files one call reads.
pub const BATCH: usize = 256;
/// Outside of the repository there is more of these than what a file here may add to them.
const PLATFORMS: [&str; 5] = ["system", "microsoft", "unityengine", "unityeditor", "nunit"];
/// A build makes C# of these, with a namespace that stands in them.
const SCHEMAS: [&str; 7] = ["proto", "fbs", "thrift", "tt", "xsd", "wsdl", "edmx"];

/// All names are [`plain`].
#[derive(Default)]
pub struct Outside {
    /// The namespaces that the build gives to the code that it makes for a project.
    roots: FxHashSet<String>,
    /// What schemas declare, and whether one of them is in a folder that a rule forbids.
    schemas: FxHashMap<String, bool>,
    /// What scripts declare that are not fully read.
    broken: FxHashSet<String>,
    /// What cannot be read at all, so it could declare anything.
    unread: Vec<Unread>,
}

struct Unread {
    path: String,
    /// The names of a link.
    names: Vec<String>,
    /// Whether it counts for every rule. Else one of the names has to lie in what the rule forbids.
    is_anywhere: bool,
}

impl Unread {
    fn is_in_target(&self, rule: &Rule) -> bool {
        self.names.iter().any(|name| matches_posix_glob(name, &rule.to) || could_match_below(name, &rule.to))
    }
}

/// A build changes the case of a name and the signs between its words.
fn plain(name: &str) -> String {
    name.replace([' ', '-', '_'], "").to_ascii_lowercase()
}

/// Whether `name` is of a library that every project has.
pub fn is_platform(name: &str) -> bool {
    name.split('.').next().is_some_and(|root| PLATFORMS.iter().any(|platform| root.eq_ignore_ascii_case(platform)))
}

fn is_cs(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".cs")
}

/// The names behind `namespace` and what other languages call it. Thrift has the language in between.
fn namespaces(text: &str) -> Vec<String> {
    let words = text.split(|c: char| !c.is_alphanumeric() && c != '.' && c != '_').map(plain);
    let words: Vec<String> = words.filter(|word| !word.is_empty()).collect();
    let is_key = |word: &str| matches!(word, "namespace" | "csharpnamespace" | "package" | "targetnamespace");
    // `import namespace="System.Linq"` in a template only opens it.
    let is_named = |at: usize| is_key(&words[at]) && (at == 0 || words[at - 1] != "import");
    let found = (0..words.len()).filter(|&at| is_named(at)).flat_map(|at| words.iter().skip(at + 1).take(2));
    found.map(|word| word.trim_matches('.').to_owned()).collect()
}

/// The values of an attribute or element of a project file.
pub fn values<'t>(text: &'t str, before: &'t str) -> impl Iterator<Item = &'t str> {
    text.split(before).skip(1).filter_map(|rest| rest.split(['"', '<', ';']).next()).map(str::trim)
}

impl Outside {
    /// `broken` are the scripts with an error, and `is_target` tells what a rule forbids.
    pub fn read(ctx: &Ctx<'_>, links: &Links<'_>, broken: &BTreeSet<String>, is_target: impl Fn(&str) -> bool) -> FenceResult<Self> {
        let mut found = Self::default();
        for (path, cause) in &ctx.listing.blocked {
            let (names, is_anywhere) = match (&**cause, broken.contains(path)) {
                ("symlink", is_script) => {
                    let way = links.way(path);
                    let is_read = |real: &str| if is_script { ctx.listing.files.contains_key(real) && is_cs(real) && !broken.contains(real) } else { ctx.listing.dirs.contains(real) || ctx.listing.files.contains_key(real) };
                    if matches!(&way.end, End::Inside(real) if is_read(real)) {
                        continue;
                    }
                    (way.names, is_script)
                }
                // Nobody reads a submodule either.
                ("gitlink", _) if is_target(&format!("{path}/x.cs")) => (vec![], true),
                (_, true) if is_target(path) => (vec![], true),
                _ => continue,
            };
            found.unread.push(Unread { path: path.clone(), names, is_anywhere });
        }
        let scripts = broken.iter().map(String::as_str).filter(|path| is_target(path) && ctx.listing.files.contains_key(*path));
        let suffix = |path: &str| path.rsplit_once('.').map_or(String::new(), |(_, suffix)| suffix.to_ascii_lowercase());
        let is_read = |path: &&str| SCHEMAS.contains(&&*suffix(path)) || matches!(&*suffix(path), "csproj" | "props" | "targets");
        let mut paths: Vec<&str> = ctx.listing.files.keys().map(String::as_str).filter(is_read).collect();
        paths.extend(scripts);
        for batch in paths.chunks(BATCH) {
            for (path, raw) in batch.iter().zip(ctx.read.read(batch)?) {
                // Zero bytes stand between the letters of some encodings.
                let raw: Vec<u8> = raw.unwrap_or_default().into_iter().filter(|&byte| byte != 0).collect();
                super::symbols::work(raw.len());
                let text = String::from_utf8_lossy(&raw);
                match &*suffix(path) {
                    "cs" => found.broken.extend(namespaces(&text)),
                    "csproj" | "props" | "targets" => found.project(path, &text),
                    _ => namespaces(&text).into_iter().for_each(|name| *found.schemas.entry(name).or_default() |= is_target(path)),
                }
            }
        }
        Ok(found)
    }

    /// What nobody reads and what could so declare any name for a file with these rules.
    pub fn unread(&self, rules: &[&Rule]) -> Option<&str> {
        let is_near = |unread: &&Unread| unread.is_anywhere || rules.iter().any(|rule| unread.is_in_target(rule));
        self.unread.iter().find(is_near).filter(|_| !rules.is_empty()).map(|unread| &*unread.path)
    }

    /// The first link that nobody reads and that stands in what one of these rules forbids, with that rule.
    pub fn link<'r>(&self, rules: &[&'r Rule]) -> Option<(&str, &'r Rule)> {
        self.unread.iter().find_map(|unread| rules.iter().find(|rule| unread.is_in_target(rule)).map(|rule| (&*unread.path, *rule)))
    }

    fn project(&mut self, path: &str, text: &str) {
        let name = path.rsplit('/').next().and_then(|file| file.rsplit_once('.')).map_or(path, |(name, _)| name);
        if path.to_ascii_lowercase().ends_with(".csproj") {
            self.roots.insert(plain(name));
        }
        for root in ["<RootNamespace>", "<AssemblyName>", "<PackageId>"].into_iter().flat_map(|tag| values(text, tag)) {
            let root = plain(&root.replace("$(MSBuildProjectName)", name));
            self.roots.extend(root.split('$').next().map(|root| root.trim_end_matches('.').to_owned()).filter(|root| !root.is_empty()));
        }
    }

    /// Whether a build or a script with a mistake could declare `name`, though no other script does. Its first `floor` bytes
    /// are the namespace that the search stands in, so what declares only that tells nothing.
    pub fn may_declare(&self, name: &str, floor: usize) -> bool {
        let (floor, name, is_platform) = (plain(&name[..floor]).len(), plain(name), is_platform(name));
        // The platform is there anyway, so only a schema in a forbidden folder makes a doubt of one of its names.
        let is_schema = |part: &str| self.schemas.get(part).is_some_and(|is_target| *is_target || !is_platform);
        let ends_behind = |part: &String| format!(".{name}.").rfind(&format!(".{part}.")).is_some_and(|at| at + part.len() > floor);
        let mut parts = std::iter::successors(Some(&*name), |name| Some(outer(name))).take_while(|name| name.len() > floor);
        self.broken.iter().any(ends_behind) || parts.any(|part| self.roots.contains(part) || is_schema(part))
    }
}
