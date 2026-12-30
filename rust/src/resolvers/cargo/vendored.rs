//! `[source]` of a configuration: Cargo reads the crates of a registry or of a Git repository from a folder.
use super::super::layout::{join, split};
use super::super::links::{End, Links, Way};
use super::manifests::{Manifests, beside};
use super::origin::Origin;
use std::collections::{BTreeMap, BTreeSet};
use toml::{Table, Value};

/// One table below `[source]`.
pub(super) struct Source {
    /// The configuration, for messages.
    pub path: String,
    name: String,
    /// Whose crates it stands for.
    origin: Option<Origin>,
    /// `replace-with`
    next: Option<String>,
    folder: Option<Folder>,
    /// What leads out of the repository.
    pub outside: Vec<String>,
}

struct Folder {
    /// The folder as the configuration names it, and by every link on the way to its place.
    names: Vec<String>,
    links: Vec<String>,
    /// The way to each manifest, by the name of the crate. A rule can name each step.
    crates: BTreeMap<String, Vec<Way>>,
    /// The same for the manifests that nobody can read here, by the name in the folder.
    unread: BTreeMap<String, Way>,
}

/// An address that the computer itself answers, so it can lead back into the repository.
pub(super) fn is_file(address: &str) -> bool {
    address.split_once("://").is_some_and(|(scheme, _)| scheme.to_ascii_lowercase().ends_with("file"))
}

/// `cargo vendor` calls the folder of a crate by its name, or with the version behind it.
fn is_folder_of(name: &str, folder: &str) -> bool {
    let version = folder.strip_prefix(name);
    version.is_some_and(|version| version.is_empty() || version.strip_prefix('-').is_some_and(|version| version.starts_with(|c: char| c.is_ascii_digit())))
}

impl Folder {
    fn read(way: Way, links: &Links<'_>, manifests: &Manifests) -> Self {
        let mut folder = Self { names: way.names, links: way.links, crates: BTreeMap::new(), unread: BTreeMap::new() };
        // Behind a link that leads nowhere here, no crate has a name.
        let End::Inside(dir) = &way.end else { return folder };
        // Cargo looks one level deep, and not at hidden names.
        let below = beside(dir, "");
        let own = manifests.docs.range(below.clone()..).map(|(path, _)| split(path).0).take_while(|folder| folder.starts_with(&below) || folder == dir);
        let own = own.map(split).filter(|(above, name)| *above == dir && !name.is_empty()).map(|(_, name)| name);
        let packages: BTreeSet<&str> = own.chain(links.packages_in(dir)).filter(|name| !name.starts_with('.')).collect();
        for package in packages {
            let way = links.way(&beside(&folder.names[0], &format!("{package}/Cargo.toml")));
            let manifest = if let End::Inside(path) = &way.end { manifests.docs.get(path) } else { None };
            match manifest.and_then(|manifest| manifest.name.clone()) {
                Some(name) => folder.crates.entry(name).or_default().push(way),
                None => {
                    folder.unread.insert(package.to_owned(), way);
                }
            }
        }
        folder
    }

    /// Where the crate can lie. A folder that Git ignores, a submodule and a registry of packed crates have no manifests
    /// here, but a rule can name them too.
    fn owners(&self, name: &str) -> Vec<Way> {
        let named = self.unread.iter().filter(|(folder, _)| is_folder_of(name, folder)).map(|(_, way)| way);
        let found: Vec<Way> = self.crates.get(name).into_iter().flatten().chain(named).cloned().collect();
        if !found.is_empty() {
            return found;
        }
        // Cargo takes the name from the manifest, so each folder that nobody can read may be the one.
        let names: Vec<String> = self.names.iter().map(|dir| beside(dir, name)).collect();
        let usual = Way { end: End::Inside(names[0].clone()), names, links: self.links.clone() };
        self.unread.values().filter(|way| way.end != End::Nowhere).cloned().chain([usual]).collect()
    }
}

impl Source {
    /// The tables of one file, whose paths start at `dir`.
    pub fn read(path: &str, dir: &str, doc: &Table, links: &Links<'_>, manifests: &Manifests) -> Vec<Self> {
        let mut found = vec![];
        for (name, table) in doc.get("source").and_then(Value::as_table).into_iter().flatten() {
            let field = |key: &str| table.get(key).and_then(Value::as_str);
            let address = field("registry").or_else(|| field("git"));
            let origin = if name == Origin::CRATES_IO { Some(name.as_str()) } else { address };
            let has = |place: &str| format!("`[source]` has `{place}`");
            let mut outside: Vec<String> = address.filter(|address| is_file(address)).map(has).into_iter().collect();
            let folder = field("directory").or_else(|| field("local-registry")).and_then(|folder| {
                let named = join(dir, folder);
                outside.extend(named.is_none().then(|| has(folder)));
                named.map(|named| Folder::read(links.way(&named), links, manifests))
            });
            found.push(Self {
                path: path.into(),
                name: name.clone(),
                origin: origin.map(|origin| Origin::of(origin, &BTreeMap::new())),
                next: field("replace-with").map(str::to_owned),
                folder,
                outside,
            });
        }
        found
    }
}

/// The folders that take the place of a registry or a repository for one package.
pub(super) struct Vendored<'a> {
    folders: Vec<(&'a Origin, &'a Folder)>,
    /// A table leads out of the repository, so nobody knows where the crates come from.
    pub is_open: bool,
}

impl<'a> Vendored<'a> {
    /// `sources` are the tables that the package sees. The second part has each `replace-with` that no table here and no
    /// name in `registries` explains, with its file.
    pub fn of(sources: &[&'a Source], registries: &BTreeMap<String, String>) -> (Self, Vec<(&'a str, &'a str)>) {
        let (mut found, mut unknown) = (vec![], vec![]);
        for start in sources {
            let Some(origin) = &start.origin else { continue };
            let (mut seen, mut open) = (BTreeSet::new(), vec![start.name.as_str()]);
            while let Some(name) = open.pop() {
                if !seen.insert(name) {
                    continue;
                }
                for source in sources.iter().filter(|source| source.name == name) {
                    let Some(next) = &source.next else {
                        found.extend(source.folder.as_ref().map(|folder| (origin, folder)));
                        continue;
                    };
                    let is_known = sources.iter().any(|other| other.name == *next);
                    if !is_known && registries.get(next).is_none_or(|index| is_file(index)) {
                        unknown.push((source.path.as_str(), next.as_str()));
                    }
                    open.push(next);
                }
            }
        }
        let is_open = !unknown.is_empty() || sources.iter().any(|source| !source.outside.is_empty());
        (Self { folders: found, is_open }, unknown)
    }

    /// Where the crate `name` from `origin` lies. It is still the same crate, so this is no other owner beside it. Each
    /// list has all folders that can hold it, one step further on their ways: the lists do not exclude each other. With
    /// them come the links on these ways.
    pub fn owners(&self, origin: &Origin, name: &str) -> (BTreeSet<Vec<String>>, BTreeSet<String>) {
        let same = |from: &Origin| from.address().zip(origin.address()).is_none_or(|(from, origin)| from == origin);
        let ways: Vec<Way> = self.folders.iter().filter(|(from, _)| same(from)).flat_map(|(_, folder)| folder.owners(name)).collect();
        let steps = ways.iter().map(|way| way.names.len()).max().unwrap_or(0);
        let step = |i: usize| ways.iter().filter_map(|way| way.names.get(i).or(way.names.last()).cloned()).collect::<BTreeSet<_>>();
        let met = ways.iter().flat_map(|way| way.links.iter().cloned()).collect();
        ((0..steps).map(|i| step(i).into_iter().collect()).collect(), met)
    }
}
