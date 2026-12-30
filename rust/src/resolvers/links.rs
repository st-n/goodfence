//! Symbolic links of a repository, as the system follows them.
use super::{ctx::{Ctx, Listing}, kinds::is_checked, layout::{BEHIND, Sources, names_of_module, split, stem}};
use crate::{
    custody::paths::{could_match_below, matches_posix_glob},
    graph::{Reference, Rule},
};
use std::{borrow::Cow, collections::{BTreeMap, BTreeSet}};

/// Linux gives up after as many links.
const MAX_LINKS: usize = 40;
/// More names than this say no more about a file.
const MAX_NAMES: usize = 64;

/// Whether an import takes the link for a module file. Only that loses its extension in a name; a folder keeps every dot.
fn is_python_file(link: &str) -> bool {
    link.to_ascii_lowercase().ends_with(".py")
}

/// Whether `link` could keep `rule` from an answer: a file that the rule names could stand at its path or below it. What the
/// rule leaves out counts too, because nobody knows what is there.
pub(crate) fn hides(link: &str, rule: &Rule) -> bool {
    matches_posix_glob(link, &rule.to) || could_match_below(link, &rule.to) || could_match_below(link, &rule.from)
}

/// Whether `link` counts for `rule`: it stands for a file that goodfence checks, or it could hide something from the rule.
pub(crate) fn judges(link: &str, rule: &Rule) -> bool {
    is_checked(link) || hides(link, rule)
}

/// The rules for `lang` that hold for the file `source`.
fn near<'r>(rules: impl IntoIterator<Item = &'r Rule>, lang: &str, source: &str) -> impl Iterator<Item = &'r Rule> {
    rules.into_iter().filter(move |rule| {
        rule.langs.iter().any(|named| named == lang) && matches_posix_glob(source, &rule.from) && !matches_posix_glob(source, &rule.except_from)
    })
}

/// Where a path ends when every link on it is followed.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum End {
    Inside(String),
    /// The link, for the message.
    Outside(String),
    /// The links go round in a circle, so for every program there is no file.
    Nowhere,
}

/// A path and every other name that it has by the `links` on the way to its end. Out of the repository it has none.
#[derive(Clone)]
pub(crate) struct Way {
    pub names: Vec<String>,
    pub links: Vec<String>,
    pub end: End,
}

/// The path of the names that are still `open` behind a place without links. `None` if one of them is left again.
fn spelled<'a>(real: &[&'a str], open: &[&'a str]) -> Option<String> {
    let mut parts = real.to_vec();
    let mut is_named = false;
    for &part in open.iter().rev() {
        match part {
            "" | "." => {}
            ".." if is_named || parts.pop().is_none() => return None,
            ".." => {}
            _ => {
                is_named = true;
                parts.push(part);
            }
        }
    }
    Some(parts.join("/"))
}

pub(crate) struct Links<'a> {
    targets: &'a Sources,
    /// The links to a folder.
    holders: BTreeMap<String, Vec<&'a str>>,
}

impl<'a> Links<'a> {
    /// `targets` has the text of each link.
    pub fn new(targets: &'a Sources) -> Self {
        let mut links = Self { targets, holders: BTreeMap::new() };
        for link in targets.keys() {
            if let End::Inside(folder) = links.end(link) {
                links.holders.entry(folder).or_default().push(link);
            }
        }
        links
    }

    /// Whether a link stands on the way to `path`, or is it. Asks once for each folder above, before any `..` pops it.
    pub fn lead(&self, path: &str) -> bool {
        if self.targets.is_empty() {
            return false;
        }
        if path.split('/').any(|part| matches!(part, "" | "." | "..")) {
            let mut parts = Vec::new();
            for part in path.split('/') {
                match part {
                    "" | "." => continue,
                    ".." if parts.pop().is_none() => return false,
                    ".." => continue,
                    _ => parts.push(part),
                }
                if self.targets.contains_key(&parts.join("/")) {
                    return true;
                }
            }
            return false;
        }
        let above = path.match_indices('/').map(|(end, _)| &path[..end]);
        above.chain([path]).any(|path| self.targets.contains_key(path))
    }

    /// The place of `path`, which stays the same where no link is on the way.
    pub fn real<'p>(&self, path: &'p str) -> Cow<'p, str> {
        match self.lead(path).then(|| self.end(path)) {
            Some(End::Inside(real)) => real.into(),
            _ => path.into(),
        }
    }

    pub fn end(&self, path: &str) -> End {
        self.way(path).end
    }

    pub fn way(&self, path: &str) -> Way {
        let (mut names, mut links) = (vec![path.to_owned()], vec![]);
        let end = self.walk(path, &mut names, &mut links);
        if let End::Inside(real) = &end && names.last() != Some(real) {
            names.push(real.clone());
        }
        Way { names, links, end }
    }

    /// The links on the way to `path`, also those that only another link leads to.
    pub fn met(&self, path: &str) -> Vec<String> {
        if self.lead(path) { self.way(path).links } else { vec![] }
    }

    /// Whether `path` leads through a link to a listed file, a blocked entry, or a link whose target
    /// folder has no listed files (for example deleted or unreadable target directories).
    pub fn may_reach(&self, path: &str, listing: &Listing) -> Option<String> {
        let End::Inside(real) = self.lead(path).then(|| self.end(path))? else { return None };
        let blocked = |p: &str| {
            p.match_indices('/').map(|(end, _)| &p[..end]).chain([p]).any(|part| listing.blocked.contains_key(part))
        };
        let empty_target = || {
            self.met(path).into_iter().any(|link| match self.end(&link) {
                End::Inside(target) => !listing.files.contains_key(&target) && !listing.dirs.contains(&target),
                _ => false,
            })
        };
        (listing.files.contains_key(&real) || blocked(&real) || empty_target()).then_some(real)
    }

    /// The file that `path` leads to by a link, if a rule for `source` forbids that file by its own name.
    pub fn forbidden<'r>(&self, path: &str, listing: &Listing, rules: impl IntoIterator<Item = &'r Rule>, lang: &str, source: &str) -> Option<String> {
        let real = self.may_reach(path, listing)?;
        near(rules, lang, source).any(|rule| matches_posix_glob(&real, &rule.to)).then_some(real)
    }

    /// Whether one of the links `met` on the way of an import in `source` keeps a rule for that file from an answer: any that
    /// stands for a file that goodfence checks, and another one if it hides something from that rule.
    pub fn block<'r>(met: &BTreeSet<String>, rules: impl IntoIterator<Item = &'r Rule>, lang: &str, source: &str) -> bool {
        !met.is_empty() && near(rules, lang, source).any(|rule| met.iter().any(|link| judges(link, rule)))
    }

    /// The evidence of an import behind these links. It says where each leads, so one that is turned makes another import.
    pub fn proof(&self, met: &BTreeSet<String>) -> String {
        let ways: Vec<_> = met.iter().map(|link| format!("{link} -> {}", String::from_utf8_lossy(&self.targets[link]).escape_debug())).collect();
        format!("{BEHIND}: {}", ways.join(", "))
    }

    fn walk(&self, path: &str, names: &mut Vec<String>, links: &mut Vec<String>) -> End {
        let mut open: Vec<&str> = path.rsplit('/').collect();
        let (mut real, mut link, mut followed) = (Vec::new(), "", 0);
        while let Some(part) = open.pop() {
            match part {
                "" | "." => {}
                ".." if real.pop().is_none() => return End::Outside(link.into()),
                ".." => {}
                _ => real.push(part),
            }
            let Some((from, target)) = self.targets.get_key_value(&real.join("/")) else { continue };
            (link, followed) = (from, followed + 1);
            if followed > MAX_LINKS {
                return End::Nowhere;
            }
            links.push(from.clone());
            match str::from_utf8(target) {
                Ok(target) if !target.starts_with('/') && !target.contains([':', '\\']) => open.extend(target.rsplit('/')),
                _ => return End::Outside(link.into()),
            }
            real.pop();
            names.extend(spelled(&real, &open));
        }
        End::Inside(real.join("/"))
    }

    /// The links that satisfy `is_judged`, plus any link standing below the folder one of them leads to (transitively),
    /// so a multi-hop name through a judged link is never crowded out by unrelated links.
    pub fn relevant(&self, is_judged: impl Fn(&str) -> bool) -> BTreeSet<&'a str> {
        let mut keep = BTreeSet::new();
        let mut dirs = BTreeSet::new();
        for link in self.targets.keys() {
            if is_judged(link) {
                keep.insert(link.as_str());
                if let End::Inside(folder) = self.end(link) {
                    dirs.insert(folder);
                }
            }
        }
        let mut added = !dirs.is_empty();
        while added {
            added = false;
            for link in self.targets.keys() {
                if keep.contains(link.as_str()) {
                    continue;
                }
                let under = dirs.iter().any(|dir| dir.is_empty() || link.strip_prefix(dir.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')));
                if under && keep.insert(link.as_str()) && let End::Inside(folder) = self.end(link) {
                    added |= dirs.insert(folder);
                }
            }
        }
        keep
    }

    /// The other paths of `path` using only links in `keep`, plus the largest prefix length of `path` whose linked names
    /// overflowed `MAX_NAMES`, if any.
    pub fn names_in(&self, path: &str, keep: &BTreeSet<&str>) -> (Vec<(usize, String)>, Option<usize>) {
        if keep.is_empty() {
            return (Vec::new(), None);
        }
        let mut found: Vec<(usize, String)> = Vec::new();
        let mut overflow: Option<usize> = None;
        let (mut last, mut name, mut next) = (None, path.to_owned(), 0);
        loop {
            let ends = name.match_indices('/').map(|(end, _)| end).chain([name.len()]);
            for (end, link) in ends.flat_map(|end| {
                self.holders
                    .get(&name[..end])
                    .into_iter()
                    .flatten()
                    .filter(|link| keep.contains(*link))
                    .map(move |link| (end, link))
            }) {
                let other = format!("{link}{}", &name[end..]);
                let prefix = last.unwrap_or(end);
                // A link to a folder around itself gives names without an end.
                if other != path && found.iter().all(|(_, known)| *known != other) {
                    if found.len() < MAX_NAMES {
                        found.push((prefix, other));
                    } else {
                        overflow = Some(overflow.map_or(prefix, |prev| prev.max(prefix)));
                    }
                }
            }
            let Some((end, other)) = found.get(next).cloned() else { return (found, overflow) };
            (last, name, next) = (Some(end), other, next + 1);
        }
    }

    /// The names in a folder that are links, or folders whose manifest is one.
    pub fn packages_in(&self, dir: &str) -> impl Iterator<Item = &str> {
        self.targets.keys().filter_map(move |link| {
            let (folder, name) = split(link);
            let (above, package) = split(folder);
            let is_manifest = name == "Cargo.toml" && !folder.is_empty() && above == dir;
            if folder == dir { Some(name) } else { is_manifest.then_some(package) }
        })
    }

    /// The folder, all folders above it, and those from which a link leads to one of these. Cargo looks for a workspace
    /// and a configuration above the path that somebody uses, not above the place that it ends at.
    pub fn above(&self, dir: &str) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        let mut open = vec![dir];
        while let Some(dir) = open.pop() {
            if found.insert(dir.to_owned()) {
                open.push(split(dir).0);
                open.extend(self.holders.get(dir).into_iter().flatten().map(|link| split(link).0));
            }
        }
        found
    }
}

/// The links of the repository, and what a link to a module or to a folder of modules can be called in an import.
pub(super) struct PythonLinks<'a> {
    links: Links<'a>,
    listing: &'a Listing,
    rules: &'a [Rule],
    names: BTreeMap<String, BTreeSet<&'a str>>,
}

impl<'a> PythonLinks<'a> {
    /// `None` where there is no link or no rule for Python.
    pub fn new(ctx: &Ctx<'a>, paths: &BTreeSet<&str>) -> Option<Self> {
        let (targets, rules) = (&ctx.listing.links, &ctx.cfg.forbid);
        if targets.is_empty() || !rules.iter().any(|rule| rule.langs.iter().any(|lang| lang == "python")) {
            return None;
        }
        let links = Links::new(targets);
        let mut names = BTreeMap::<_, BTreeSet<_>>::new();
        for link in targets.keys() {
            let mut root = split(link).0;
            // In a package, the name begins with the outermost one.
            while paths.contains(format!("{root}/__init__.py").as_str()) {
                root = split(root).0;
            }
            let by_place = names_of_module(if is_python_file(link) { stem(link) } else { link });
            let real = links.real(link);
            let missing_dir = !is_python_file(link) && !ctx.listing.dirs.contains(&*real) && !ctx.listing.files.contains_key(&*real);
            let is_package = root != split(link).0 || paths.contains(format!("{real}/__init__.py").as_str()) || missing_dir;
            let in_package = by_place[0].get(root.len() + 1..).filter(|_| !root.is_empty() && is_package).map(String::from);
            for name in by_place.into_iter().chain(in_package) {
                names.entry(name).or_default().insert(link.as_str());
            }
        }
        Some(Self { links, listing: ctx.listing, rules, names })
    }

    /// The files that an absolute import can mean if one of the links leads there.
    fn candidates(&self, spec: &str) -> Vec<String> {
        let ends = spec.match_indices('.').map(|(end, _)| end).chain([spec.len()]);
        let known = ends.filter_map(|end| Some((spec[end..].replace('.', "/"), self.names.get(&spec[..end])?)));
        let files = known.flat_map(|(rest, links)| links.iter().flat_map(move |link| match is_python_file(link) {
            true => rest.is_empty().then(|| (*link).to_owned()).into_iter().collect(),
            false => vec![format!("{link}{rest}.py"), format!("{link}{rest}/__init__.py")],
        }));
        files.collect()
    }

    /// Whether links on the way of `spec`, or to the files `beside` the import `r`, keep a rule from an answer, or lead an import
    /// that nothing else explains to a forbidden file. Then `r` says so.
    pub fn block(&self, spec: &str, beside: &[String], r: &mut Reference) -> bool {
        let candidates = self.candidates(spec);
        let tried = || candidates.iter().chain(beside);
        let met = tried().flat_map(|path| self.links.met(path)).collect();
        let is_blocked = Links::block(&met, self.rules, "python", &r.source);
        let is_unexplained = !is_blocked && r.paths.is_empty();
        if is_unexplained {
            r.paths = tried().filter_map(|path| self.links.forbidden(path, self.listing, self.rules, "python", &r.source)).collect::<BTreeSet<_>>().into_iter().collect();
        }
        if !is_blocked && (!is_unexplained || r.paths.is_empty()) {
            return false;
        }
        r.unknown |= is_blocked;
        r.site.3 = self.links.proof(&met);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_ends_where_the_system_finds_it() {
        let targets = [
            ("a/.cargo", "../conf"),
            ("conf/config.toml", "deep/../x.toml"),
            ("conf/deep", "../other/folder"),
            ("abs", "/etc"),
            ("up", "../../x"),
            ("windows", "C:\\x"),
            ("round", "round"),
            ("dir", "a"),
        ];
        let targets: Sources = targets.map(|(link, target)| (link.into(), target.into())).into();
        let links = Links::new(&targets);
        let inside = |path: &str| End::Inside(path.into());
        for (path, end) in [
            ("plain/x", inside("plain/x")),
            ("a/.cargo/more.toml", inside("conf/more.toml")),
            // `..` counts from the end of the link before it.
            ("a/.cargo/config.toml", inside("other/x.toml")),
            ("dir/.cargo/more.toml", inside("conf/more.toml")),
            ("abs/config", End::Outside("abs".into())),
            ("up", End::Outside("up".into())),
            ("windows", End::Outside("windows".into())),
            ("round/x", End::Nowhere),
        ] {
            assert_eq!(links.end(path), end, "{path}");
        }
        for (path, real) in [("plain/x", "plain/x"), ("dir/b", "a/b"), ("dirt/b", "dirt/b"), ("abs/x", "abs/x"), ("round", "round")] {
            assert_eq!(links.real(path), real);
        }
        let names = |path: &str| links.way(path).names;
        assert_eq!(names("dir/.cargo/more.toml"), ["dir/.cargo/more.toml", "a/.cargo/more.toml", "conf/more.toml"]);
        assert_eq!(names("a/.cargo/config.toml"), ["a/.cargo/config.toml", "conf/config.toml", "other/x.toml"]);
        // The other way round: what leads to a path, through any number of links.
        let all = links.relevant(|_| true);
        let back = |path: &str| links.names_in(path, &all).0.into_iter().map(|(_, name)| name).collect::<BTreeSet<_>>();
        assert_eq!(back("conf/more.toml"), ["a/.cargo/more.toml", "dir/.cargo/more.toml"].map(String::from).into());
        assert_eq!(back("plain/x"), BTreeSet::new());
        assert_eq!(links.met("dir/.cargo/more.toml").len(), 2);
        assert_eq!(links.above("a/b"), ["", "a", "a/b"].map(String::from).into());
        assert_eq!(links.above("conf"), ["", "a", "conf"].map(String::from).into());
        // `..` after a link crosses it before moving up; `..` over a plain folder does not.
        assert!(links.lead("a/.cargo/../x"));
        assert!(links.lead("a/sub/../.cargo/../x"));
        assert!(links.lead("a/./.cargo/../x"));
        assert!(!links.lead("a/sub/../x"));
        assert_eq!(links.met("a/.cargo/../x"), ["a/.cargo"]);
        assert_eq!(links.met("a/sub/../.cargo/../x"), ["a/.cargo"]);
        assert_eq!(links.real("a/.cargo/../x"), "x");
        // Unrelated links never crowd out a judged link, and overflow reports the prefix length.
        let mut many: Sources = (0..64).map(|i| (format!("a{i:02}"), b"far".to_vec())).collect();
        many.insert("src/door".into(), b"../far".to_vec());
        let links = Links::new(&many);
        let keep = links.relevant(|link| link == "src/door");
        let (names, overflow) = links.names_in("far/Q.cs", &keep);
        assert_eq!(names, vec![(3, "src/door/Q.cs".to_owned())]);
        assert_eq!(overflow, None);
        let all = links.relevant(|_| true);
        let (names, overflow) = links.names_in("far/Q.cs", &all);
        assert_eq!(names.len(), MAX_NAMES);
        assert_eq!(overflow, Some(3));
    }
}
