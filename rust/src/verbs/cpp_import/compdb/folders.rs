//! What a path of the build stands for in the repository. Nothing here looks at the disk.
use crate::{
    custody::paths::fold_key,
    graph::invalid,
    policy_values::{self as values, is_control_or_format},
    resolvers::ctx::Listing,
    types::{FenceError, FenceResult},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Component, Path},
};

pub const MAX_PATH: usize = 4096;

/// Why a compiler call gives no folders.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    /// A person has to look at this one; the others count.
    Manual(&'static str),
    /// The same for an option that could change where headers are found.
    Option(String),
    /// A path of Windows, read on another system. Nothing here can tell which names are the same there.
    Foreign,
    /// The whole input is refused.
    Invalid,
}

impl From<FenceError> for Stop {
    fn from(_: FenceError) -> Self {
        Self::Invalid
    }
}

pub fn accept(ok: bool, why: &'static str) -> Result<(), Stop> {
    if ok { Ok(()) } else { Err(Stop::Manual(why)) }
}

/// Stops at the option `word` and names it. What the user gave it stays out: that can be a path or a secret.
pub fn known(ok: bool, word: &str) -> Result<(), Stop> {
    if ok {
        return Ok(());
    }
    let end = word.char_indices().skip(1).find(|(_, c)| matches!(c, '=' | '/' | '\\')).map_or(word.len(), |(at, c)| at + usize::from(c == '='));
    Err(Stop::Option(word[..end].to_owned()))
}

pub fn ensure(ok: bool, why: &str) -> FenceResult<()> {
    if ok { Ok(()) } else { Err(invalid(why)) }
}

/// Whether `path` starts with a letter for a Windows drive.
pub fn has_drive(path: &str) -> bool {
    matches!(path.as_bytes(), [letter, b':', ..] if letter.is_ascii_alphabetic())
}

/// Whether Windows takes both for one name. Letters that only one direction of the change makes equal are two names.
fn is_same_name(a: &str, b: &str) -> bool {
    let is_same = |(a, b): (char, char)| a == b || a.to_uppercase().eq(b.to_uppercase()) && a.to_lowercase().eq(b.to_lowercase());
    a.chars().count() == b.chars().count() && a.chars().zip(b.chars()).all(is_same)
}

/// `path` with `/` between its parts. A drive becomes its first part, as in [`host_name`].
fn plain(path: &str, on_windows: bool) -> Result<String, Stop> {
    if !on_windows {
        if has_drive(path) || path.starts_with(r"\\") {
            return Err(Stop::Foreign);
        }
        accept(!path.starts_with("//") && !path.contains('\\'), "path")?;
        return Ok(path.to_owned());
    }
    let path = path.replace('\\', "/");
    accept(!path.starts_with("//?/") && !path.starts_with("//./"), "device-path")?;
    accept(!path.starts_with("//"), "network-path")?;
    if !has_drive(&path) {
        return Ok(path);
    }
    // `C:a` counts from a folder that only the build knows.
    accept(path[2..].starts_with('/'), "path")?;
    Ok(format!("/{path}"))
}

/// An absolute path of this system, written with `/` and without `..`. On Windows the drive is its first part.
pub fn host_name(path: &Path) -> FenceResult<String> {
    let mut parts = Vec::new();
    for part in path.components() {
        match part {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => drop(parts.pop()),
            Component::Prefix(_) | Component::Normal(_) => {
                let part = part.as_os_str().to_str().ok_or_else(|| invalid("a path that is not UTF-8"))?;
                parts.push(part.trim_start_matches(r"\\?\"));
            }
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

/// A path of the build machine, and the same place in the repository.
#[derive(Debug, PartialEq, Eq)]
pub struct Place {
    pub host: String,
    pub repo: Option<String>,
}

pub struct Folders<'a> {
    /// Whether the paths are those of Windows.
    pub on_windows: bool,
    listing: &'a Listing,
    /// Folders of the build machine that lie in the repository. The root is empty.
    bound: BTreeMap<String, String>,
    bound_folded: BTreeSet<String>,
    /// The spelling of each path by its folded one. `None`: there are two.
    spellings: HashMap<String, Option<&'a str>>,
}

impl<'a> Folders<'a> {
    pub fn new(root: &str, mappings: &[(String, String)], listing: &'a Listing, on_windows: bool) -> FenceResult<Self> {
        let mut bound = BTreeMap::from([(root.trim_end_matches('/').to_owned(), ".".to_owned())]);
        for (from, to) in mappings {
            let from = plain(from, on_windows).unwrap_or_default();
            let is_plain = from.strip_prefix('/').is_some_and(|rest| rest.split('/').all(|part| !matches!(part, "" | "." | "..")));
            let clean = from.len() <= MAX_PATH && !from.contains(|c: char| c == '\\' || is_control_or_format(c));
            ensure(is_plain && clean, "a folder of the build that is no plain absolute path")?;
            values::directory("--map-prefix", to)?;
            let new = fold_key(&from) + "/";
            let apart = |old: &String| {
                let old = fold_key(old) + "/";
                !old.starts_with(&new) && !new.starts_with(&old)
            };
            ensure(bound.keys().all(apart), "two folders of the build, one inside the other")?;
            bound.insert(from, to.clone());
        }
        let mut spellings = HashMap::new();
        for path in listing.files.keys().chain(&listing.dirs).chain(listing.blocked.keys()) {
            let known = spellings.entry(fold_key(path)).or_insert(Some(path.as_str()));
            if *known != Some(path) {
                *known = None;
            }
        }
        let bound_folded = bound.keys().map(|path| fold_key(path)).collect();
        Ok(Self { on_windows, listing, bound, bound_folded, spellings })
    }

    /// The folder of the repository that `host` stands for. `host` gets the spelling that is known.
    fn binding(&self, host: &mut String) -> Result<Option<String>, Stop> {
        if let Some(place) = self.bound.get(host) {
            return Ok(Some(place.clone()));
        }
        if !self.bound_folded.contains(&fold_key(host)) {
            return Ok(None);
        }
        let known = self.bound.iter().find(|(known, _)| self.on_windows && is_same_name(known, host));
        let (known, place) = known.ok_or(Stop::Manual("alias"))?;
        host.clone_from(known);
        Ok(Some(place.clone()))
    }

    /// `path` of the repository as the repository spells it, if Windows would find it there.
    fn spelled(&self, path: String) -> String {
        let known = if self.on_windows { self.spellings.get(&fold_key(&path)).copied().flatten() } else { None };
        known.filter(|known| is_same_name(known, &path)).map_or(path, str::to_owned)
    }

    /// The drive of the folder `base`, on which `path` lies if it starts with `/`. A folder of `--map-prefix` has none.
    fn drive<'b>(&self, base: &'b str, path: &str) -> &'b str {
        let is_mapped = || self.bound_folded.iter().any(|bound| !bound.is_empty() && (fold_key(path) + "/").starts_with(&format!("{bound}/")));
        let drive = base.get(..3).filter(|drive| self.on_windows && has_drive(&drive[1..]));
        drive.filter(|_| !has_drive(&path[1..]) && !is_mapped()).unwrap_or_default()
    }

    /// Follows `path` from the folder `base`, part by part. A compiler would follow links, so a place that the listing
    /// does not vouch for is left to a person.
    pub fn resolve(&self, base: &str, path: &str) -> Result<Place, Stop> {
        ensure(path.len() <= MAX_PATH, "a path that is too long")?;
        accept(!path.is_empty(), "path")?;
        let path = plain(path, self.on_windows)?;
        let base = if path.starts_with('/') { self.drive(base, &path) } else { base };
        let mut host = String::new();
        let mut repo = self.bound.get("").cloned();
        for part in base.split('/').chain(path.split('/')) {
            if matches!(part, "" | ".") {
                continue;
            }
            accept(repo.as_ref().is_none_or(|repo| !self.listing.files.contains_key(repo)), "non-directory")?;
            if part == ".." {
                let is_drive = self.on_windows && host.len() == 3 && has_drive(&host[1..]);
                accept(!host.is_empty() && !is_drive && !self.bound.contains_key(&host), "escape")?;
                host.truncate(host.rfind('/').unwrap_or_default());
                repo = repo.map(|repo| repo.rsplit_once('/').map_or(".", |(above, _)| above).to_owned());
                continue;
            }
            // Windows leaves out dots and spaces at the end of a name, and `a:b` is a stream of the file `a`.
            let is_drive = host.is_empty() && part.len() == 2 && has_drive(part);
            accept(!self.on_windows || is_drive || !part.ends_with(['.', ' ']) && !part.contains(':'), "path")?;
            let inside = repo.map(|repo| self.spelled(if repo == "." { part.to_owned() } else { repo + "/" + part }));
            host.push('/');
            host.push_str(inside.as_ref().and_then(|path| path.rsplit('/').next()).unwrap_or(part));
            repo = if inside.is_some() { inside } else { self.binding(&mut host)? };
            let Some(repo) = &repo else { continue };
            accept(!matches!(fold_key(part).as_str(), ".git" | ".goodfence"), "metadata")?;
            let one_spelling = self.spellings.get(&fold_key(repo)).is_none_or(|known| *known == Some(repo.as_str()));
            accept(one_spelling && !self.listing.blocked.contains_key(repo), "alias")?;
        }
        ensure(host.len() <= MAX_PATH, "a path that is too long")?;
        if host.is_empty() {
            host.push('/');
        }
        Ok(Place { host, repo })
    }

    /// Whether a folder of the build machine lies above one of the repository.
    pub fn holds_repository(&self, host: &str) -> bool {
        let below = format!("{}/", host.trim_end_matches('/'));
        let is_below = |bound: &String| bound.starts_with(&below) || self.on_windows && fold_key(bound).starts_with(&fold_key(&below));
        self.bound.keys().any(is_below)
    }

    pub fn is_absolute(&self, path: &str) -> bool {
        path.starts_with('/') || self.on_windows && (path.starts_with('\\') || has_drive(path))
    }

    /// Whether `host` has a part such as `PROGRA~1`. It can stand for a folder of another name.
    pub fn has_short_name(&self, host: &str) -> bool {
        let is_short = |part: &str| part.split('~').skip(1).any(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
        self.on_windows && host.split('/').any(is_short)
    }

    /// Whether the policy can name `path` as a folder to search.
    pub fn is_root(&self, path: &str) -> bool {
        path == "." || self.listing.dirs.contains(path) && values::directory("", path).is_ok()
    }
}
