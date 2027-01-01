#![forbid(unsafe_code)]
use super::*;
#[cfg(unix)]
use crate::supervisor::{ChildSpec, foreign};
use crate::types::{CanonicalRootKey, Closed};
use std::path::Component;
#[cfg(unix)]
use std::time::{Duration, Instant};

pub(crate) fn config_error() -> FenceError {
    refused(UNSUPPORTED)
}

fn refused(message: impl Into<String>) -> FenceError {
    FenceError::new(ErrorKind::UnsafeConfig, "goodfence-lease-invalid", message)
}

fn setting(key: &str) -> FenceError {
    let hint = match key {
        "extensions.refstorage" => ": run `git refs migrate --ref-format=files`",
        "core.sparsecheckout" | "core.sparsecheckoutcone" | "index.sparse" => ": run `git sparse-checkout disable`",
        "core.splitindex" => ": run `git update-index --no-split-index` and remove it",
        "include.path" | "includeif.path" => ": copy the included settings into this file",
        "core.excludesfile" => ": use `.git/info/exclude`, or set it in your user settings",
        _ => ": remove it",
    };
    refused(format!("unsupported setting `{key}` in the Git configuration of this repository{hint}"))
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Config {
    pub hash: Hash,
    pub filemode: bool,
    pub autocrlf: Option<bool>,
    pub case_fold: bool,
    /// What the repository itself says about them. Without a word from it, the settings of the user count.
    pub(super) own_filemode: Option<bool>,
    pub(super) own_case_fold: Option<bool>,
    /// Without it, Git writes a link as a plain file with its target.
    pub symlinks: bool,
    pub(super) own_symlinks: Option<bool>,
    pub(super) excludes: Option<PathBuf>,
    pub(super) attributes: Option<PathBuf>,
    pub precompose: bool,
    worktree_config: bool,
    worktree: Option<PathBuf>,
    pub(crate) remotes: BTreeSet<String>,
    pub(crate) fetch_urls: BTreeMap<String, Vec<String>>,
    pub(crate) push_urls: BTreeMap<String, Vec<String>>,
    pub(crate) instead_of: Vec<(String, Vec<String>)>,
    pub(crate) push_instead_of: Vec<(String, Vec<String>)>,
    pub(crate) branches: BTreeMap<String, String>,
    bare: bool,
    submodule: bool,
    reftable: bool,
    /// Every ref, if Git keeps them in tables. See `prospective::refs`.
    pub(crate) table: Option<BTreeMap<String, String>>,
    /// The branch that is checked out, without `refs/heads/`.
    pub(super) branch: Option<String>,
    pub(super) warnings: Vec<String>,
    /// Why goodfence refuses this repository, although its refs and objects can be read: for a setting, or for a
    /// history that is not the one of the commits.
    refused: Option<String>,
    /// The first setting that only a lease refuses.
    unproven: Option<String>,
}

fn push_url_rewrite(rules: &mut Vec<(String, Vec<String>)>, base: String, prefix: String) {
    if let Some((_, prefixes)) = rules.iter_mut().find(|(b, _)| b == &base) {
        prefixes.push(prefix);
    } else {
        rules.push((base, vec![prefix]));
    }
}

/// `s` is lower case. As in Git, a number other than 0 is true too.
pub(super) fn boolean(s: &str) -> Result<bool> {
    match s {
        "true" | "on" | "yes" => return Ok(true),
        "false" | "off" | "no" | "" => return Ok(false),
        _ => (),
    }
    let number = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let number = number.strip_prefix(['-', '+']).unwrap_or(number);
    let (digits, unit) = number.strip_suffix(['k', 'm', 'g']).map_or((number, 1), |rest| {
        (rest, 1i64 << if number.ends_with('k') { 10 } else if number.ends_with('m') { 20 } else { 30 })
    });
    let value = match digits.strip_prefix("0x") {
        Some(hex) => i64::from_str_radix(hex, 16),
        None if digits.starts_with('0') => i64::from_str_radix(digits, 8),
        None => digits.parse(),
    };
    let value = value.ok().filter(|_| !digits.contains(['-', '+'])).and_then(|v| v.checked_mul(unit));
    // Git reads a 32-bit number here.
    value.filter(|&v| v <= i64::from(i32::MAX)).map(|v| v != 0).ok_or_else(config_error)
}

impl Config {
    fn refuse(&mut self, key: &str) {
        self.refused.get_or_insert_with(|| setting(key).message);
    }

    fn vet(&self) -> Result<()> {
        self.refused.as_deref().map_or(Ok(()), |why| Err(refused(why)))
    }

    /// A lease proves that nothing else changed, so it takes no setting that names other files or hides edits.
    fn vet_lease(&self) -> Result<()> {
        self.vet()?;
        self.unproven.as_deref().map_or(Ok(()), |key| Err(setting(key)))
    }
}

impl user::Take for Config {
    fn set(&mut self, key: user::Key, value: Option<&[u8]>, reader: &user::Reader, place: &user::Place) -> Result<()> {
        let (section, sub, name) = key;
        let included = place.depth > 0;
        // Git reads the format of the repository from its own file alone.
        if included && (section == "extensions" || matches!(key, ("core", None, "bare" | "worktree" | "repositoryformatversion"))) {
            return Ok(());
        }
        if section == "extensions" && sub.is_some() {
            return Err(setting(section));
        }
        // `[core "x"]` is another section than `[core]`.
        let k = format!("{section}{}.{name}", if sub.is_some() { ".*" } else { "" });
        let lower = value.map_or("true".into(), |v| String::from_utf8_lossy(v).to_ascii_lowercase());
        let v = lower.as_str();
        let wrong = || user::refuse(&place.name(), &format!("bad value for `{}`", k.replace(".*", "")));
        let on = || boolean(v).map_err(|_| wrong());
        let text = || str::from_utf8(value.unwrap_or_default()).map(str::to_owned).map_err(|_| wrong());
        if let ("remote", Some(name)) = (section, sub) {
            self.remotes.insert(name.to_owned());
        }
        match (k.as_str(), sub) {
            ("branch.*.remote", Some(branch)) => drop(self.branches.insert(branch.to_owned(), text()?)),
            ("remote.*.url", Some(remote)) => self.fetch_urls.entry(remote.to_owned()).or_default().push(text()?),
            ("remote.*.pushurl", Some(remote)) => self.push_urls.entry(remote.to_owned()).or_default().push(text()?),
            ("url.*.insteadof" | "url.*.pushinsteadof", Some(base)) => {
                value.ok_or_else(wrong)?;
                let rules = if name == "insteadof" { &mut self.instead_of } else { &mut self.push_instead_of };
                push_url_rewrite(rules, base.to_owned(), text()?);
            }
            ("core.bare", _) => self.bare = on()?,
            ("core.autocrlf", _) => self.autocrlf = Some(v == "input" || on()?),
            ("core.filemode", _) => {
                self.filemode = on()?;
                self.own_filemode = Some(self.filemode);
            }
            ("core.ignorecase", _) => {
                self.case_fold = on()?;
                self.own_case_fold = Some(self.case_fold);
            }
            ("core.symlinks", _) => self.own_symlinks = Some(on()?),
            ("core.precomposeunicode", _) => self.precompose = on()?,
            ("core.fsmonitor", _) => if boolean(v).is_err() {
                self.refuse(&k);
            },
            ("core.eol", _) if matches!(v, "crlf" | "lf" | "native") => (),
            ("core.repositoryformatversion", _) if matches!(v, "0" | "1") => (),
            ("extensions.objectformat", _) => {
                self.hash = match v {
                    "sha1" => Hash::Sha1,
                    "sha256" => Hash::Sha256,
                    _ => return Err(wrong()),
                }
            }
            ("extensions.refstorage", _) if matches!(v, "files" | "reftable") => self.reftable = v == "reftable",
            // `pointer` resolves relative and absolute paths.
            ("extensions.relativeworktrees", _) => drop(on()?),
            ("extensions.worktreeconfig", _) => self.worktree_config = on()?,
            // This path is only compared with the place of the submodule, which can have any name.
            ("core.worktree", _) if self.submodule && cfg!(unix) && is_odd(&shown(value.unwrap_or_default())) => {
                self.worktree = Some(on_disk(Path::new(""), &shown(value.unwrap_or_default())));
            }
            ("core.worktree", _) if self.submodule => {
                let target = PathBuf::from(text()?);
                local(&target)?;
                self.worktree = Some(target);
            }
            ("core.excludesfile" | "core.attributesfile", _) => {
                if let Some(path) = reader.path(value, &k, place)? {
                    *(if name == "excludesfile" { &mut self.excludes } else { &mut self.attributes }) = Some(path);
                }
                self.unproven.get_or_insert(k);
            }
            // The index itself says which of these forms it has.
            (
                "core.splitindex" | "core.sparsecheckout" | "core.sparsecheckoutcone" | "index.sparse"
                | "extensions.preciousobjects",
                _,
            ) => if on()? {
                self.unproven.get_or_insert(k);
            },
            (
                "diff.external" | "merge.*.driver" | "merge.default" | "core.eol" | "extensions.partialclone"
                | "extensions.noop",
                _,
            ) => self.refuse(&k.replace(".*", "")),
            ("core.worktree" | "core.repositoryformatversion", _) => return Err(setting(&k)),
            _ if section == "extensions" => return Err(setting(&k)),
            _ => (), // No helper, remote, pager or filter is ever invoked.
        }
        Ok(())
    }

    fn doubt(&mut self, _: Self, why: String) -> Result<()> {
        Err(user::refuse("this repository", &format!("{why}, and it sets something that counts here")))
    }
}

/// A Git directory: open, and where it is.
#[derive(Clone, Copy)]
struct Folder<'a>(&'a Dir, &'a Path);

/// What `HEAD` holds, for programs that do not know better, where Git keeps the refs in tables.
const IN_TABLES: &[u8] = b"ref: refs/heads/.invalid";
const SMALLER: &str = "make the file smaller than 1 MiB";

/// Why Git shows another history here than the commits have. Such a note exists in one clone only, so a check in CI
/// would give another answer, and whoever can write it could hide a change with it.
fn altered_history(common: &Dir, table: Option<&BTreeMap<String, String>>) -> Result<Option<String>> {
    let set = |name: &str| std::env::var_os(name);
    if set("GIT_SHALLOW_FILE").is_some_and(|file| !file.is_empty()) {
        return Ok(Some("the variable GIT_SHALLOW_FILE cuts off the history: unset it".into()));
    }
    if set("GIT_REPLACE_REF_BASE").is_some_and(|base| base != "refs/replace/") {
        return Ok(Some("the variable GIT_REPLACE_REF_BASE names refs that replace commits: unset it".into()));
    }
    if set("GIT_GRAFT_FILE").is_some_and(|file| !file.is_empty()) {
        return Ok(Some("the variable GIT_GRAFT_FILE names a file that gives commits other parents: unset it".into()));
    }
    let grafts = optional(common, "info/grafts", 1 << 20).about(|| "`.git/info/grafts`".into(), "delete it")?.unwrap_or_default();
    if grafts.split(|&b| b == b'\n').any(|line| !line.trim_ascii().is_empty() && !line.starts_with(b"#")) {
        return Ok(Some("`.git/info/grafts` gives commits other parents in this clone: delete it".into()));
    }
    let replaced = match table {
        Some(table) => table.keys().any(|name| name.starts_with("refs/replace/")),
        None => {
            let packed = optional(common, "packed-refs", 256 << 20).about(|| "`.git/packed-refs`".into(), FSCK)?;
            packed.is_some_and(|rows| memchr::memmem::find(&rows, b" refs/replace/").is_some())
                || entry(common, "refs")?.is_some_and(|e| e.kind == EntryKind::Dir)
                    && entry(&common.open_child_dir("refs")?, "replace")?.is_some()
                    && !descend(common, "refs/replace")?.read_dir_entries()?.is_empty()
        }
    };
    Ok(replaced.then(|| {
        "refs below `refs/replace/` put other commits in the place of some in this clone: `git replace -l` lists them, \
         `git replace -d` deletes them. All of them: git replace -d $(git replace -l)".into()
    }))
}

/// The branch that `HEAD` stands for in the end: a branch can be another name of another one.
fn checked_out(read: impl Fn(&str) -> Option<Vec<u8>>) -> Option<String> {
    let mut branch = None;
    let mut next = read("HEAD");
    for _ in 0..5 {
        let Some(name) = next.as_deref().and_then(|bytes| bytes.strip_prefix(b"ref:")) else { break };
        let name = String::from_utf8_lossy(name.trim_ascii()).into_owned();
        next = read(&name);
        branch = name.strip_prefix("refs/heads/").map(str::to_owned);
    }
    branch
}

/// The settings of a repository. A refused setting is only recorded: see `Config::vet`.
fn configuration(custody: Custody, common: Folder, git: Folder, submodule: bool, closed: &Closed) -> Result<(Config, [u8; 32])> {
    if std::env::var_os("GIT_ALTERNATE_OBJECT_DIRECTORIES").is_some_and(|dirs| !dirs.is_empty()) {
        return Err(refused("the variable GIT_ALTERNATE_OBJECT_DIRECTORIES names objects of another repository: unset it"));
    }
    for file in ["objects/info/alternates", "objects/info/http-alternates"] {
        if optional(common.0, file, 65536).about(|| format!("`.git/{file}`"), FSCK)?.is_some() {
            return Err(refused(format!(
                "this clone borrows objects from another one, as `.git/{file}` says: run `git repack -ad`, then delete that file",
            )));
        }
    }
    let head = optional(git.0, "HEAD", 8192).about(|| "`.git/HEAD`".into(), FSCK)?.unwrap_or_default();
    let table = if head.starts_with(IN_TABLES) { prospective::refs(git.1, closed)? } else { None };
    let branch = checked_out(|name| match &table {
        Some(table) => table.get(name).map(|value| value.clone().into_bytes()),
        None if name == "HEAD" => Some(head.clone()),
        None => optional(common.0, name, 8192).ok().flatten(),
    });
    let mut cfg = Config {
        hash: Hash::Sha1,
        filemode: true,
        autocrlf: None,
        case_fold: false,
        own_filemode: None,
        own_case_fold: None,
        symlinks: true,
        own_symlinks: None,
        excludes: None,
        attributes: None,
        precompose: false,
        worktree_config: false,
        worktree: None,
        remotes: BTreeSet::new(),
        fetch_urls: BTreeMap::new(),
        push_urls: BTreeMap::new(),
        instead_of: Vec::new(),
        push_instead_of: Vec::new(),
        branches: BTreeMap::new(),
        bare: false,
        submodule,
        reftable: false,
        table: None,
        branch,
        warnings: Vec::new(),
        refused: altered_history(common.0, table.as_ref())?,
        unproven: None,
    };
    let mut reader = user::Reader::new(git.1, cfg.branch.clone());
    let file = common.1.join("config");
    let config = custody.read(common.0, "config", What::Settings, None, 1 << 20).about(|| "`.git/config`".into(), SMALLER)?.0;
    frame(&mut reader.seen, &config);
    reader.rows(&config, &user::Place { file: Some(&file), depth: 0 }, &mut cfg)?;
    if let Some(extra) = custody.optional(git.0, "config.worktree", What::Settings, 1 << 20).about(|| "`.git/config.worktree`".into(), SMALLER)? {
        frame(&mut reader.seen, &extra);
        let mut local = cfg.clone();
        let file = git.1.join("config.worktree");
        reader.rows(&extra, &user::Place { file: Some(&file), depth: 0 }, &mut local)?;
        if local.hash != cfg.hash || local.reftable != cfg.reftable {
            return Err(refused("`.git/config.worktree` sets the format of the repository: remove `extensions` from it"));
        }
        if cfg.worktree_config {
            cfg = local;
        } else {
            (cfg.refused, cfg.unproven) = (local.refused, local.unproven);
        }
    }
    if cfg.reftable != table.is_some() {
        return Err(setting("extensions.refstorage"));
    }
    if reader.includes {
        cfg.unproven.get_or_insert_with(|| "include.path".into());
    }
    cfg.table = table;
    cfg.warnings = reader.warnings;
    Ok((cfg, *reader.seen.finalize().as_bytes()))
}

pub(crate) fn local(path: &Path) -> Result<()> {
    let s = path.to_str().ok_or_else(config_error)?;
    let norm = s.replace('\\', "/");
    custody::paths::reject_hostile_os_path(path).map_err(|_| config_error())?;
    #[cfg(windows)]
    let extended = matches!(path.components().next(), Some(Component::Prefix(p))
        if matches!(p.kind(), std::path::Prefix::VerbatimDisk(_))) && path.is_absolute();
    #[cfg(not(windows))]
    let extended = false;
    if (norm.starts_with("//") && !extended)
        || norm.starts_with("/??/")
        || s.chars().any(char::is_control)
        || (!cfg!(windows) && s.contains('\\'))
        || s.is_empty()
    {
        return Err(config_error());
    }
    Ok(())
}

/// Whose checkout a command opens.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owner {
    /// That of this user or of the system.
    Own,
    /// Also that of somebody else if this user told Git to trust it. For commands that only read.
    Trusted,
}

fn trusted(path: &Path, owner: Owner) -> Result<bool> {
    #[cfg(unix)]
    return Ok(owner == Owner::Trusted && user::trusts(path)?);
    #[cfg(windows)]
    {
        let _ = (path, owner);
        Ok(true)
    }
}

/// Bind the supplied directory before consuming any bytes beneath it.
/// POSIX ancestors may have search permission without directory listing access.
pub(crate) fn anchor(path: &Path) -> Result<Dir> {
    anchor_of(path, Owner::Own)
}

/// With `Owner::Trusted`, `admit` has to follow.
fn anchor_of(path: &Path, owner: Owner) -> Result<Dir> {
    local(path)?;
    let absolute = std::path::absolute(path).map_err(|_| config_error())?;
    local(&absolute)?;
    check(!absolute.components().any(|c| c == Component::ParentDir))?;
    #[cfg(unix)]
    {
        let absolute = crate::sys::behind_system_link(absolute)?;
        let dir = custody::open::anchor(&absolute, owner == Owner::Own)?;
        let key = dir.canonical_root_key()?;
        let expected: Vec<&str> = absolute
            .components()
            .filter_map(|c| match c {
                Component::Normal(name) => name.to_str(),
                _ => None,
            })
            .collect();
        let actual: Vec<&str> = key.components.iter().map(String::as_str).collect();
        check(expected == actual)?;
        Ok(dir)
    }
    #[cfg(not(unix))]
    {
        let _ = owner;
        // Keep the whole verbatim drive root intact (including its trailing
        // separator) and bind the rest one no-reparse component at a time.
        let volume = absolute.ancestors().last().ok_or_else(config_error)?;
        check(volume.is_absolute())?;
        let mut dir = Dir::open_root(volume)?;
        for part in absolute.strip_prefix(volume).map_err(|_| config_error())?.components() {
            let Component::Normal(name) = part else { return Err(config_error()) };
            dir = dir.open_child_dir(name.to_str().ok_or_else(config_error)?)?;
        }
        Ok(dir)
    }
}

/// The path in the file `name`, as it is written there.
fn written(custody: Custody, dir: &Dir, name: &str, prefix: &str, base: &Path) -> Result<PathBuf> {
    let what = match name { "gitdir" => What::Back, ".git" => What::Pointer, _ => What::Settings };
    let (bytes, _) = custody.read(dir, name, what, None, 8192)?;
    pointer_target(&bytes, prefix, base)
}

fn pointer_target(bytes: &custody::open::Said, prefix: &str, base: &Path) -> Result<PathBuf> {
    let target = Path::new(belonging::path_in(utf(bytes)?.strip_prefix(prefix).ok_or_else(config_error)?));
    local(target)?;
    Ok(base.join(target))
}

fn pointer(dir: &Dir, name: &str, prefix: &str, base: &Path) -> Result<PathBuf> {
    joined(base, &written(Custody::of(Role::Read), dir, name, prefix, base)?)
}

/// Where the path in `file` leads. For Git, each folder on the way must be there, also one that `..` leaves again.
#[cfg(unix)]
fn led_to(way: &Path, file: &str, repair: &str) -> Result<PathBuf> {
    way.canonicalize().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => undecided(format!(
            "{file} leads to `{}`, and a folder on this way does not exist: {repair}",
            crate::stop::display::safe_display_text(&way.display().to_string()),
        )),
        std::io::ErrorKind::PermissionDenied => {
            FenceError::new(ErrorKind::IoRefusal, crate::types::NO_ACCESS, custody::paths::closed_way(way, &e))
        }
        _ => config_error(),
    })
}

/// The Git folder that the file `.git` of a checkout names. A link on the way counts only if nobody else can lead it
/// elsewhere.
fn named_git_folder(dir: &Dir, checkout: &Path, owner: Owner, custody: Custody) -> Result<(PathBuf, Dir)> {
    let way = written(custody, dir, ".git", "gitdir: ", checkout)?;
    let target = joined(checkout, &way)?;
    #[cfg(unix)]
    {
        let real = led_to(&way, "`.git`", "for a linked worktree, run `git worktree repair <this folder>` in the main checkout; \
                                           otherwise correct the path in `.git`, or clone again")?;
        if custody.written() || real != crate::sys::behind_system_link(target.clone())? || custody::paths::has_link(&way) {
            let git = custody.way(&way)?;
            check(git.path() == real)?;
            return Ok((real, git));
        }
    }
    // Windows opens each folder without following a link, and `git worktree repair` leaves such a path as it is.
    #[cfg(windows)]
    if target.ancestors().any(Path::is_symlink) {
        let way = match target.canonicalize() {
            // Git does not take the prefix that Windows puts in front.
            Ok(real) => format!(". Write `gitdir: {}` into that file, or clone again", real.display().to_string().trim_start_matches(r"\\?\")),
            Err(_) => " to no folder: clone again".into(),
        };
        return Err(undecided(format!("the path in `.git` leads through a link{way}")));
    }
    let git = anchor_of(&target, owner)?;
    Ok((target, git))
}

/// Git's own test for a nested repository: `.git` is one, or points to one. A link or unreadable part is an error.
pub(crate) fn is_repository(dir: &Dir, path: &Path, marker: EntryKind) -> Result<bool> {
    let git = match marker {
        EntryKind::Dir => dir.open_child_dir(".git")?,
        EntryKind::File => {
            let Ok(target) = pointer(dir, ".git", "gitdir: ", path) else { return Ok(false) };
            if !target.try_exists().map_err(|_| config_error())? { return Ok(false); }
            anchor(&target)?
        }
        _ => return Err(config_error()),
    };
    let Some(head) = optional(&git, "HEAD", 8192)? else { return Ok(false) };
    let head = utf(&head)?.trim_end();
    let valid = head.strip_prefix("ref:").is_some_and(|name| name.trim_start().starts_with("refs/"))
        || (matches!(head.len(), 40 | 64) && head.bytes().all(|b| b.is_ascii_hexdigit()));
    let common = if entry(&git, "commondir")?.is_some() {
        let at = pointer(dir, ".git", "gitdir: ", path)?;
        anchor(&pointer(&git, "commondir", "", &at)?)?
    } else {
        git
    };
    for name in ["objects", "refs"] {
        match entry(&common, name)? {
            Some(e) if e.kind == EntryKind::Dir => {}
            Some(e) if e.kind == EntryKind::Symlink => return Err(config_error()),
            _ => return Ok(false),
        }
    }
    Ok(valid)
}

fn joined(base: &Path, target: &Path) -> Result<PathBuf> {
    let mut result = PathBuf::new();
    for c in base.join(target).components() {
        match c {
            Component::ParentDir => check(result.pop())?,
            Component::Normal(n) if n != ".git" => {
                // Elsewhere, every component of a path is the plain name of an entry.
                if cfg!(windows) {
                    crate::custody::paths::validate_single_component(n.to_str().ok_or_else(config_error)?)?;
                }
                result.push(n);
            }
            _ => result.push(c),
        }
    }
    check(result.is_absolute())?;
    Ok(result)
}

struct Binding {
    git: Dir,
    common: Dir,
    forbidden: Vec<CanonicalRootKey>,
    closed: Vec<CanonicalRootKey>,
    admin: PathBuf,
    base: PathBuf,
    linked: bool,
    by_file: bool,
}

#[cfg(windows)]
fn same_dir_handles(a: &Dir, b: &Dir) -> Result<bool> {
    let (a_id, b_id) = (a.dir_identity()?, b.dir_identity()?);
    Ok(
        a_id.volume_id == b_id.volume_id
            && a_id.file_id == b_id.file_id
            && a.canonical_root_key()? == b.canonical_root_key()?,
    )
}

fn same_dir_path(actual: &Path, expected: &Path, expected_dir: &Dir) -> Result<bool> {
    if actual == expected {
        return Ok(true);
    }
    #[cfg(windows)]
    {
        let resolved = anchor(actual)?;
        same_dir_handles(&resolved, expected_dir)
    }
    #[cfg(not(windows))]
    {
        let _ = expected_dir;
        Ok(false)
    }
}

/// A linked worktree can be deleted or moved by hand. Git keeps its entry until `git worktree prune` and works on.
fn neighbour(entry_dir: &Dir, here: &Path) -> Result<CanonicalRootKey> {
    let back = pointer(entry_dir, "gitdir", "", here)?;
    let checkout = back.parent().and_then(|p| p.canonicalize().ok()).ok_or_else(config_error)?;
    let dir = anchor(&checkout)?;
    entry(&dir, ".git")?.ok_or_else(config_error)?;
    dir.canonical_root_key()
}

/// Adds the worktrees of a repository to `forbidden`, without the one whose Git folder is `own`: its entry comes back.
fn worktrees(common: &Dir, base: &Path, own: &Path, forbidden: &mut Vec<CanonicalRootKey>) -> Result<Option<(Dir, PathBuf)>> {
    let mut found = None;
    if entry(common, "worktrees")?.is_none() {
        return Ok(found);
    }
    let wts = common.open_child_dir("worktrees")?;
    let mut entries = wts.read_dir_entries()?;
    check(entries.len() <= 1024)?;
    entries.sort_by(|a, b| a.raw_name.cmp(&b.raw_name));
    for e in entries {
        // Git takes the name of the work folder, which need not fit another system.
        let name = shown(&e.raw_name);
        let here = on_disk(&base.join("worktrees"), &name);
        if here == own {
            found = Some((open_dir(&wts, &name)?, here));
            continue;
        }
        forbidden.extend(open_dir(&wts, &name).and_then(|dir| neighbour(&dir, &here)).ok());
    }
    Ok(found)
}

/// What is closed to a command that also runs where no repository can be opened: the folders of each one that `here`
/// lies in, up to the first that Git takes.
#[cfg(windows)]
pub(crate) fn closed_around(here: &Path) -> Closed {
    let mut closed = (!custody::state::is_in_git_folder(here)).then(Vec::new);
    let is_marked = |dir: &&Path| !matches!(dir.join(".git").symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    for dir in here.ancestors().filter(is_marked) {
        let found = anchor(dir).and_then(|root| bind(&root, dir, Owner::Own, Custody::of(Role::Read))).ok();
        closed = closed.zip(found).map(|(known, more)| [known, more.closed].concat());
        if belonging::is_top(dir) {
            break;
        }
    }
    Closed::new(closed)
}

/// As in Git, the pointer files alone say where the Git directory is: it can have any name and any place.
fn bind(root: &Dir, path: &Path, owner: Owner, custody: Custody) -> Result<Binding> {
    let mut forbidden = vec![root.canonical_root_key()?];
    let marker = entry(root, ".git")?.ok_or_else(config_error)?;
    let (admin, git) = match marker.kind {
        EntryKind::Dir => (path.join(".git"), root.open_child_dir(".git")?),
        EntryKind::File => named_git_folder(root, path, owner, custody)?,
        _ => return Err(config_error()),
    };
    let linked = marker.kind == EntryKind::File && entry(&git, "commondir")?.is_some();
    let base = if linked {
        let entries = admin.parent().filter(|p| p.ends_with("worktrees")).ok_or_else(config_error)?;
        entries.parent().ok_or_else(config_error)?.to_owned()
    } else {
        admin.clone()
    };
    let common = anchor_of(&base, owner)?;
    custody.admit(&[root, &git, &common], || trusted(path, owner))?;
    custody.repository(root, &git, &common, linked)?;
    if owner == Owner::Trusted {
        // Somebody else could change folders between the two looks at `.git`.
        let [one, two] = [git.dir_identity()?, common.dir_identity()?];
        check(linked || (one.volume_id, one.file_id) == (two.volume_id, two.file_id))?;
    }
    if base.ends_with(".git") {
        let main = anchor_of(base.parent().ok_or_else(config_error)?, owner)?;
        custody.admit(&[&main], || trusted(path, owner))?;
        forbidden.push(main.canonical_root_key()?);
    }
    forbidden.push(common.canonical_root_key()?);
    if entry(&common, "commondir")?.is_some() {
        return Err(config_error());
    }
    let own = worktrees(&common, &base, &admin, &mut forbidden)?;
    check(own.is_some() || !linked)?;
    if let Some((dir, here)) = own {
        let way = written(custody, &dir, "commondir", "", &here)?;
        let named = joined(&here, &way)?;
        #[cfg(unix)]
        {
            let real = led_to(&way, "`commondir` in the Git folder of this worktree", "write `../..` into that file")?;
            check(real == base.canonicalize().map_err(|_| config_error())?)?;
            // As for `.git`, a link on the way counts only if nobody else can lead it elsewhere.
            if custody.written() || named != base || custody::paths::has_link(&way) {
                let through = custody.way(&way)?;
                check(through.dir_identity()? == common.dir_identity()?)?;
            }
        }
        #[cfg(not(unix))]
        check(same_dir_path(&named, &base, &common)?)?;
        let back = joined(&here, &written(custody, &dir, "gitdir", "", &here)?)?;
        check(back.ends_with(".git"))?;
        let checkout = back.parent().ok_or_else(config_error)?;
        let again = anchor_of(checkout, owner)?;
        // The back pointer must lead to the very checkout whose marker we already read.
        check(again.dir_identity()? == root.dir_identity()? && dir.dir_identity()? == git.dir_identity()?)?;
        let key = again.canonical_root_key()?;
        #[cfg(windows)]
        let same_checkout = checkout == path || (key == forbidden[0] && same_dir_handles(&again, root)?);
        #[cfg(not(windows))]
        let same_checkout = checkout == path;
        check(same_checkout && key == forbidden[0])?;
    }
    let closed = [root, &git, &common].map(Dir::canonical_root_key).into_iter().collect::<Result<_>>()?;
    Ok(Binding { git, common, forbidden, closed, admin, base, linked, by_file: marker.kind == EntryKind::File })
}

#[derive(Eq, PartialEq)]
pub(crate) struct Revision {
    pub oid: Id,
    pub canonical: Option<String>,
    pub via_origin_head: bool,
    signature: [u8; 32],
}

impl Revision {
    /// `HEAD` of a repository without a commit.
    pub(crate) fn nothing(hash: Hash) -> Self {
        Self { oid: Id::null(hash), canonical: None, via_origin_head: false, signature: [0; 32] }
    }
}

pub(crate) const ORIGIN_HEAD: &str = "refs/remotes/origin/HEAD";

/// Split `@`, `@~1`, `HEAD~2` or `HEAD^2~1` into steps from HEAD: the spellings that Python's `target_specs`
/// takes besides names and object IDs. Plain `HEAD` stays an ordinary reference.
fn head_steps(spec: &str) -> Option<Vec<(char, usize)>> {
    if spec == "@" {
        return Some(vec![]);
    }
    let mut rest = spec.strip_prefix("HEAD").or_else(|| spec.strip_prefix('@')).filter(|rest| !rest.is_empty())?;
    let mut steps = vec![];
    while !rest.is_empty() {
        let step = rest.chars().next().filter(|c| matches!(c, '~' | '^'))?;
        rest = &rest[1..];
        let (digits, tail) = rest.split_at(rest.bytes().take_while(u8::is_ascii_digit).count());
        steps.push((step, if digits.is_empty() { 1 } else { digits.parse().ok()? }));
        rest = tail;
    }
    Some(steps)
}

pub(crate) fn is_relative_to_head(spec: &str) -> bool {
    spec == "HEAD" || head_steps(spec).is_some()
}

/// Another way to write `HEAD`, such as `@` or `HEAD~0^0`.
pub(crate) fn is_other_name_of_head(spec: &str) -> bool {
    head_steps(spec).is_some_and(|steps| steps.iter().all(|(_, n)| *n == 0))
}

pub(crate) const AMBIGUOUS: &str = "goodfence-target-ambiguous";
pub(crate) const INVALID_NAME: &str = "goodfence-target-invalid";

/// Git warns and picks one. Whoever may create a branch or a tag could then choose the target, so this is refused.
fn ambiguous(spec: &str, first: &str, second: &str) -> FenceError {
    FenceError::new(
        ErrorKind::UnsafeConfig,
        AMBIGUOUS,
        format!("`{spec}` means two things: `{first}` and `{second}`; write the one you mean exactly like that"),
    )
}

fn configured_remote<'a>(spec: &str, remotes: &'a BTreeSet<String>) -> Option<&'a str> {
    remotes.iter().map(String::as_str).chain(["origin"])
        .filter(|r| spec.strip_prefix(r).is_some_and(|rest| rest.starts_with('/')))
        .max_by_key(|r| r.len())
}

fn remote_name<'a>(name: &'a str, remotes: &'a BTreeSet<String>) -> Option<&'a str> {
    let spec = name.strip_prefix("refs/remotes/")?;
    configured_remote(spec, remotes).or_else(|| spec.split_once('/').map(|(r, _)| r))
}

/// The branch in `HEAD` if Git takes its name and only this program does not.
fn odd_branch(head: &[u8]) -> Option<&[u8]> {
    let name = head.strip_prefix(b"ref: ")?.trim_ascii_end();
    let odd = str::from_utf8(name).is_err() && crate::prepush::refs::valid_ref(name);
    name.strip_prefix(b"refs/heads/").filter(|_| odd)
}

fn reference(common: &Dir, git: &Dir, cfg: &Config, spec: &str, cache: Option<&Packed>) -> Result<Option<Revision>> {
    find_reference(common, git, cfg, spec, cache).about(|| format!("the ref `{spec}`"), FSCK)
}

fn find_reference(
    common: &Dir,
    git: &Dir,
    cfg: &Config,
    spec: &str,
    cache: Option<&Packed>,
) -> Result<Option<Revision>> {
    let hash = cfg.hash;
    let mut sig = blake3::Hasher::new();
    frame(&mut sig, spec.as_bytes());
    let candidates = if matches!(spec, ORIGIN_HEAD | "origin/HEAD") {
        [ORIGIN_HEAD, "refs/remotes/origin/main", "refs/remotes/origin/master"].map(str::to_owned).to_vec()
    } else if spec == "HEAD" || spec.starts_with("refs/") {
        vec![spec.to_owned()]
    } else if configured_remote(spec, &cfg.remotes).is_some() {
        vec![format!("refs/remotes/{spec}")]
    } else if spec.contains('/') {
        ["remotes", "heads", "tags"].map(|p| format!("refs/{p}/{spec}")).to_vec()
    } else {
        ["heads", "tags", "remotes/origin"].map(|p| format!("refs/{p}/{spec}")).to_vec()
    };
    let allow_origin_head_fallback = matches!(spec, ORIGIN_HEAD | "origin/HEAD");
    let mut found: Option<(String, Revision)> = None;
    for mut name in candidates {
        let remote = name.starts_with("refs/remotes/");
        let asked = name.clone();
        let is_origin_head = name == ORIGIN_HEAD;
        // Prefer qualified remotes. Preserve ambiguity checks for local branches and tags.
        if remote && found.is_some() { break; }
        for depth in 0..8 {
            let valid = name == "HEAD"
                || name.starts_with("refs/")
                    && name.len() <= 1024
                    && !name.contains("..")
                    && !name.contains("@{")
                    && !name.contains([' ', '^', '~', ':', '?', '*', '[', '\\'])
                    && name.split('/').all(|s| !s.is_empty() && !s.starts_with('.') && !s.ends_with(".lock"));
            if !valid {
                return Err(FenceError::new(
                    ErrorKind::UnsafeConfig,
                    INVALID_NAME,
                    format!("{name:?} cannot be the name of a branch or tag; write a branch, a tag, a commit ID or `HEAD~1`"),
                ));
            }
            let dir = if name == "HEAD" { git } else { common };
            frame(&mut sig, name.as_bytes());
            let raw = match &cfg.table {
                None => optional_pinned(dir, &name, 8192, &mut sig).about(|| format!("`{name}`"), FSCK)?,
                Some(table) => match table.get(&name) {
                    Some(value) => Some(value.clone().into_bytes()),
                    None => break,
                },
            };
            let packed;
            let value = if let Some(data) = &raw {
                if name == "HEAD" && let Some(branch) = odd_branch(data) {
                    return Err(undecided(format!(
                        "the branch that is checked out, `{}`, has a name that is not UTF-8: \
                         give it another name with `git branch -m NEW-NAME`",
                        shown(branch)
                    )));
                }
                let line = utf(data)?.trim_end_matches(['\r', '\n']);
                if let Some(target) = line.strip_prefix("ref: ") {
                    // Keep every symref hop in the same remote's namespace.
                    if let Some(remote) = remote_name(&name, &cfg.remotes)
                        && !target.starts_with(&format!("refs/remotes/{remote}/"))
                    {
                        if allow_origin_head_fallback && is_origin_head {
                            break;
                        }
                        return Err(invalid());
                    }
                    check(depth < 7 && target.starts_with("refs/"))?;
                    name = target.to_owned();
                    continue;
                }
                frame(&mut sig, data);
                line
            } else {
                let table = if let Some(table) = cache.filter(|_| name.starts_with("refs/heads/") || remote) {
                    table
                } else {
                    packed = Packed::load(common, &name)?;
                    &packed
                };
                frame(&mut sig, &table.signature);
                let Some(value) = table.names.get(&name) else { break };
                value
            };
            let rev = Revision {
                oid: oid(value.as_bytes(), hash).about(|| format!("`{name}`"), FSCK)?,
                via_origin_head: is_origin_head && depth > 0,
                canonical: Some(name),
                signature: *sig.finalize().as_bytes(),
            };
            if remote { return Ok(Some(rev)); }
            if let Some((first, _)) = &found {
                return Err(ambiguous(spec, first, &asked));
            }
            found = Some((asked, rev));
            break;
        }
    }
    Ok(found.map(|(_, rev)| rev))
}

pub(crate) struct Admin {
    pub custody: Custody,
    pub root: Dir,
    pub common: Dir,
    pub git: Dir,
    pub path: PathBuf,
    admin: PathBuf,
    base: PathBuf,
    pub forbidden: Vec<CanonicalRootKey>,
    /// Fewer than `forbidden`: as in 0.18.0, the other worktrees and the main one may hold programs for this one.
    pub closed: Closed,
    pub(crate) cfg: Config,
    pub config_digest: [u8; 32],
    pub info_attrs: Vec<u8>,
    pub excludes: Vec<u8>,
}

/// Git works in the repository of another account only if this user or this machine names it in `safe.directory`. `owners`
/// are those that it asks about: of `.git`, of the folder with the files and of the Git folder. Only where one of them is
/// another account, Git is started: it alone knows all its rules, such as the one for `sudo`.
#[cfg(unix)]
fn refuse_as_git(top: &Path, owners: &[u32], closed: &Closed) -> Result<()> {
    if owners.iter().all(|owner| *owner == crate::sys::current_euid()) {
        return Ok(());
    }
    let git = foreign::find_git(closed)?;
    let spec = ChildSpec {
        exe: git.file.clone(),
        args: ["rev-parse", "--git-dir"].map(str::to_owned).to_vec(),
        cwd: top.to_owned(),
        env_overrides: vec![("LC_ALL".into(), "C".into())],
        stdout_limit: 1 << 16,
        stderr_limit: 1 << 16,
    };
    let out = foreign::start_git(&git, spec, "", None, Instant::now() + Duration::from_secs(5))?;
    let said = String::from_utf8_lossy(&out.stderr);
    if out.exit_code == Some(0) || !said.contains("dubious ownership") {
        return Ok(());
    }
    let said = said.lines().map(str::trim).filter(|line| !line.is_empty()).collect::<Vec<_>>().join(" ");
    Err(FenceError::new(ErrorKind::UnsafeAcl, "goodfence-git-owner", crate::stop::display::safe_display_text(&said)))
}

const NO_REPOSITORY: &str = "this folder is in no Git repository. Open the original Git checkout. For a new project, run `git init` and commit the starting files before making changes";

impl Admin {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_of(path, Owner::Own)
    }

    pub(crate) fn open_of(path: &Path, owner: Owner) -> Result<Self> {
        let admin = Self::open_unvetted_of(path, owner, Custody::of(Role::Read))?;
        admin.vet()?;
        Ok(admin)
    }

    /// Refuse the settings that `open_unvetted` let pass.
    pub(crate) fn vet(&self) -> Result<()> {
        self.cfg.vet()
    }

    pub(super) fn vet_lease(&self) -> Result<()> {
        self.cfg.vet_lease()
    }

    /// Refuses `info/attributes` if others can change it: it decides how files are merged and compared.
    pub(crate) fn load_push_attributes(&mut self) -> Result<()> {
        if entry(&self.common, "info")?.is_none() { return Ok(()); }
        let info = self.common.open_child_dir("info")?;
        if entry(&info, "attributes")?.is_none() { return Ok(()); }
        #[cfg(unix)]
        info.trusted()?;
        let (bytes, _) = self.custody.read(&info, "attributes", What::Attributes, None, 1 << 20)?;
        self.info_attrs = bytes.into_bytes();
        Ok(())
    }

    /// Only for finding out whether goodfence is in use here. Call `vet` before anything else.
    pub(crate) fn open_unvetted(path: &Path) -> Result<Self> {
        Self::open_unvetted_of(path, Owner::Own, Custody::of(Role::Read))
    }

    pub(crate) fn open_unvetted_of(path: &Path, owner: Owner, custody: Custody) -> Result<Self> {
        let path = std::path::absolute(path).map_err(|_| config_error())?;
        let way = "its name, or a link on the way to it, is not supported; rename it or start from the real folder";
        #[cfg(unix)]
        let root = local(&path).and_then(|()| if custody.written() { custody.checkout(&path) } else { anchor_of(&path, owner) });
        #[cfg(windows)]
        let root = local(&path).and_then(|()| anchor_of(&path, owner));
        let root = root.about(|| format!("the folder `{}`", path.display()), way)?;
        #[cfg(unix)]
        let path = root.path().to_path_buf();
        if owner == Owner::Trusted { custody.admit(&[&root], || trusted(&path, owner))?; }
        if entry(&root, ".git")?.is_none() && path.ancestors().skip(1).all(|above| above.join(".git").symlink_metadata().is_err()) {
            return Err(refused(NO_REPOSITORY));
        }
        let Binding { git, common, forbidden, closed, admin, base, linked, by_file } = bind(&root, &path, owner, custody).about(
            || "`.git`, or a folder that it names".into(),
            "if this checkout was moved or copied, run `git worktree repair` in it, or clone again",
        )?;
        let closed = Closed::new(Some(closed));
        #[cfg(unix)]
        refuse_as_git(&path, &[crate::sys::lstat_posix(&path.join(".git"))?.uid, root.at_open().0, git.at_open().0], &closed)?;
        let (cfg, config_digest) = configuration(custody, Folder(&common, &base), Folder(&git, &admin), by_file, &closed)?;
        // These two settings describe the main checkout. Git does not apply them to a linked worktree.
        if !linked {
            if cfg.bare {
                return Err(undecided("`core.bare` says that this repository has no files: run `git config core.bare false`"));
            }
            if let Some(back) = &cfg.worktree {
                let same = joined(&admin, back).and_then(|back| same_dir_path(&back, &path, &root));
                check(same.unwrap_or(false))
                    .about(|| "the folder that `core.worktree` names".into(), "run `git config --unset core.worktree`")?;
            }
        }
        let info = |file: &str| {
            Ok(optional(&common, file, 1 << 20).about(|| format!("`.git/{file}`"), SMALLER)?.unwrap_or_default())
        };
        // A deletion or a push without policy needs no attributes.
        let info_attrs = if custody.defers_attributes() { Vec::new() } else { info("info/attributes")? };
        let excludes = info("info/exclude")?;
        let mut admin = Self { custody, root, common, git, path, admin, base, forbidden, closed, cfg, config_digest, info_attrs, excludes };
        user::settle(&mut admin)?;
        Ok(admin)
    }

    pub(crate) fn branch(&self, name: &str, cache: &Packed) -> Result<Option<Revision>> {
        reference(&self.common, &self.git, &self.cfg, name, Some(cache))
    }

    pub(crate) fn matches_environment(&self) -> bool {
        let Ok(objects) = self.common.open_child_dir("objects") else {
            return false;
        };
        [
            ("GIT_DIR", &self.git),
            ("GIT_WORK_TREE", &self.root),
            ("GIT_COMMON_DIR", &self.common),
            ("GIT_OBJECT_DIRECTORY", &objects),
        ]
        .into_iter()
        .all(|(name, expected)| {
            std::env::var_os(name).is_none_or(|value| {
                let Ok(path) = std::fs::canonicalize(value) else {
                    return false;
                };
                let Ok(actual) = anchor(&path).and_then(|d| d.dir_identity()) else {
                    return false;
                };
                expected
                    .dir_identity()
                    .is_ok_and(|id| id.volume_id == actual.volume_id && id.file_id == actual.file_id)
            })
        })
    }

    /// The Git directory of this checkout. A linked worktree has its own.
    pub(super) fn admin_path(&self) -> &Path {
        &self.admin
    }

    /// The Git directory that all worktrees share.
    pub(super) fn common_path(&self) -> &Path {
        &self.base
    }

    pub fn sensitive(&self) -> Result<Vec<PathBuf>> {
        let mut paths = vec![
            self.path.join(".git"),
            self.admin.join("HEAD"),
            self.admin.join("index"),
            self.base.join("config"),
        ];
        for (dir, root, name) in [
            (&self.root, &self.path, ".goodfence"),
            (&self.git, &self.admin, "config.worktree"),
            (&self.git, &self.admin, "commondir"),
            (&self.git, &self.admin, "gitdir"),
        ] {
            if entry(dir, name)?.is_some() {
                paths.push(root.join(name));
            }
        }
        Ok(paths)
    }

    pub(crate) fn resolve(&self, spec: &str) -> Result<Revision> {
        self.try_resolve(spec)?.ok_or_else(|| undecided(format!("`{spec}` names no commit here: commit or fetch first")))
    }

    /// The remote that a missing `origin/v1` belongs to, and the local branch and tag of that name. They never
    /// stand in for the branch of the remote: whoever may create one could then choose the target.
    pub(crate) fn local_namesakes(&self, spec: &str) -> Option<(&str, Vec<String>)> {
        let remote = configured_remote(spec, &self.cfg.remotes)?;
        let names = [format!("refs/heads/{spec}"), format!("refs/tags/{spec}")];
        let found: Vec<_> = names.into_iter().filter(|name| matches!(self.try_resolve(name), Ok(Some(_)))).collect();
        (!found.is_empty()).then_some((remote, found))
    }

    pub(crate) fn try_resolve(&self, spec: &str) -> Result<Option<Revision>> {
        if let Some(steps) = head_steps(spec) {
            return self.walk_head(spec, &steps);
        }
        let named = reference(&self.common, &self.git, &self.cfg, spec, None)?;
        let hash = self.cfg.hash;
        if !(4..=hash.len_in_hex()).contains(&spec.len()) || !spec.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(named);
        }
        let db = pack::Database::load(&self.common, hash)?;
        let mut result = named;
        if let Some(rev) = &mut result {
            rev.oid = db.peel(rev.oid)?;
        }
        let ids: Vec<Id> = if spec.len() == hash.len_in_hex() {
            let id = oid(spec.as_bytes(), hash)?;
            db.batch().object_witness(id).map(|_| id).into_iter().collect()
        } else {
            self.prefix(&spec.to_ascii_lowercase())?.into_iter().collect()
        };
        match (&result, &ids[..]) {
            // For Git the name counts more than a short ID. Refuse only if the ID means a commit too, and another one.
            (Some(rev), _) => {
                if let Some(id) = ids.iter().find(|&&id| db.peel(id).is_ok_and(|commit| commit != rev.oid)) {
                    return Err(ambiguous(spec, rev.canonical.as_deref().unwrap_or(spec), &id.to_string()));
                }
            }
            (None, []) => (),
            (None, [first, second, ..]) => return Err(ambiguous(spec, &first.to_string(), &second.to_string())),
            (None, [id]) => {
                // The ID of a file or a folder names no commit.
                result = db.batch().commit(*id)?.map(|oid| {
                    Revision { oid, canonical: None, via_origin_head: false, signature: [0; 32] }
                });
            }
        }
        db.recheck(&self.common)?;
        Ok(result)
    }

    /// Follow the steps of `head_steps` from HEAD. A parent that does not exist resolves to nothing.
    fn walk_head(&self, spec: &str, steps: &[(char, usize)]) -> Result<Option<Revision>> {
        let Some(mut rev) = reference(&self.common, &self.git, &self.cfg, "HEAD", None)? else {
            return Ok(None);
        };
        let db = pack::Database::load(&self.common, self.cfg.hash)?;
        let mut batch = db.batch();
        for &(step, count) in steps {
            let (rounds, nth) = if step == '~' { (count, 0) } else { (count.min(1), count.saturating_sub(1)) };
            for _ in 0..rounds {
                if let Some(&parent) = cut_off(&mut batch, rev.oid)?.first() {
                    return Err(pack::cut(parent));
                }
                let Some(&id) = date_and_parents(&mut batch, rev.oid)?.1.get(nth) else { return Ok(None) };
                rev.oid = id;
            }
        }
        db.recheck(&self.common)?;
        let mut sig = blake3::Hasher::new();
        frame(&mut sig, spec.as_bytes());
        frame(&mut sig, &rev.signature);
        rev.signature = *sig.finalize().as_bytes();
        rev.canonical = None;
        Ok(Some(rev))
    }

    pub(super) fn submodule(&self, path: &str, staged: &Leaf, lease: bool) -> Result<Leaf> {
        self.submodule_head(path, staged, lease)
            .about(|| format!("the submodule `{path}`"), "run `git submodule update --init` for it")
    }

    fn submodule_head(&self, path: &str, staged: &Leaf, lease: bool) -> Result<Leaf> {
        let (dir, top) = (descend(&self.root, path)?, on_disk(&self.path, path));
        let Some(marker) = entry(&dir, ".git")? else {
            check(dir.read_dir_entries()?.is_empty())?;
            return Ok(staged.clone());
        };
        let (admin, location) = if marker.kind == EntryKind::Dir {
            (dir.open_child_dir(".git")?, top.join(".git"))
        } else {
            let target = pointer(&dir, ".git", "gitdir: ", &top)?;
            // The folder below `modules` has the name of the submodule, which stays when the submodule is moved.
            let mut module_dir = None;
            for (parent, location) in [(&self.git, &self.admin), (&self.common, &self.base)] {
                let modules = location.join("modules");
                let Ok(dir) = parent.open_child_dir("modules") else { continue };
                let same = |p: &&Path| same_dir_path(p, &modules, &dir).unwrap_or(false);
                let Some(top) = target.ancestors().skip(1).find(same) else { continue };
                let name = target.strip_prefix(top).ok().and_then(Path::to_str).ok_or_else(invalid)?;
                module_dir = Some(descend(&dir, &name.replace('\\', "/"))?);
                break;
            }
            let module_dir = module_dir.ok_or_else(invalid)?;
            (module_dir, target)
        };
        check(entry(&admin, "commondir")?.is_none())?;
        let place = Folder(&admin, &location);
        let (cfg, _) = configuration(self.custody, place, place, true, &self.closed)?;
        if lease { cfg.vet_lease()? } else { cfg.vet()? }
        check(!cfg.bare)?;
        if let Some(back) = &cfg.worktree {
            check(same_dir_path(&joined(&location, back)?, &top, &dir)?)?;
        } else {
            check(marker.kind == EntryKind::Dir)?;
        }
        Leaf::new(
            LINK,
            reference(&admin, &admin, &cfg, "HEAD", None)?.ok_or_else(invalid)?.oid,
        )
    }
}

impl Admin {
    // Match against *all* objects before peeling, including blobs and
    // unreachable objects. Duplicate copies of a packed ID count only once.
    fn prefix(&self, text: &str) -> Result<BTreeSet<Id>> {
        let hash = self.cfg.hash;
        let objects = self.common.open_child_dir("objects")?;
        let mut matches = BTreeSet::new();
        if entry(&objects, &text[..2])?.is_some() {
            let fan = objects.open_child_dir(&text[..2])?;
            for item in fan.read_dir_entries()? {
                let name = &item.raw_name;
                if name.len() + 2 == hash.len_in_hex() && name.starts_with(&text.as_bytes()[2..])
                    && name.iter().all(u8::is_ascii_hexdigit)
                {
                    matches.insert(oid(format!("{}{}", &text[..2], utf(name)?).as_bytes(), hash)?);
                }
            }
        }
        let pack = objects.open_child_dir("pack")?;
        let padded = format!("{text:0<width$}", width = hash.len_in_hex());
        let prefix = gix_hash::Prefix::new(&oid(padded.as_bytes(), hash)?, text.len()).map_err(|_| invalid())?;
        for file in pack.read_dir_entries()? {
            if !file.raw_name.ends_with(b".idx") {
                continue;
            }
            let name = utf(&file.raw_name)?;
            let raw = pack::table(&pack, name)?;
            checked(&raw, hash)?;
            let index = gix_pack::index::File::from_data(raw, name.into(), hash).map_err(|_| invalid())?;
            let mut found = 0..0;
            index.lookup_prefix(prefix, Some(&mut found));
            matches.extend(found.map(|position| index.oid_at_index(position).to_owned()));
        }
        Ok(matches)
    }

    /// A read-only object view needs neither a worktree nor an index. It is also given of a checkout of somebody else
    /// that this user told Git to trust.
    /// Keep ordinary status and lease discovery restricted to worktrees.
    pub(crate) fn objects(path: &Path) -> Result<Self> {
        Self::objects_of(path, Owner::Trusted)
    }

    pub(crate) fn objects_of(path: &Path, owner: Owner) -> Result<Self> {
        let admin = Self::objects_unvetted(path, owner)?;
        admin.vet()?;
        Ok(admin)
    }

    fn objects_unvetted(path: &Path, owner: Owner) -> Result<Self> {
        let custody = Custody::of(if owner == Owner::Own { Role::Push } else { Role::Read });
        let path = std::path::absolute(path).map_err(|_| config_error())?;
        let root = anchor_of(&path, owner)?;
        #[cfg(unix)]
        let path = root.path().to_path_buf();
        let admin = match entry(&root, ".git")? {
            None => {
                let is_bare = entry(&root, "HEAD")?.is_some_and(|e| e.kind == EntryKind::File)
                    && entry(&root, "objects")?.is_some_and(|e| e.kind == EntryKind::Dir);
                if is_bare {
                    path.clone()
                } else {
                    if custody::state::is_in_git_folder(&path) {
                        return Err(undecided("this is the folder `.git` of a repository: start in the folder that has its files"));
                    }
                    let orphan = |dir: &Path| {
                        let outer = dir.ancestors().skip(1).find(|anc| anc.join(".git").symlink_metadata().is_ok());
                        match outer {
                            Some(top) => refused(format!(
                                "{} has a `.goodfence` but is no Git repository (in no Git repository of its own), so it is not clear whether this folder belongs to it or to {}. \
                                 If it is left over, delete it; or run this in {}",
                                dir.display(),
                                top.display(),
                                top.display()
                            )),
                            None => refused(NO_REPOSITORY),
                        }
                    };
                    if custody::state::holds_policy(&path) {
                        return Err(orphan(&path));
                    }
                    for anc in path.ancestors().skip(1) {
                        let anc_dir = anchor_of(anc, owner)?;
                        if entry(&anc_dir, ".git")?.is_some() {
                            return Self::objects_unvetted(anc, owner);
                        }
                        if custody::state::holds_policy(anc) {
                            return Err(orphan(anc));
                        }
                    }
                    return Err(refused(NO_REPOSITORY));
                }
            }
            Some(_) => return Self::open_unvetted_of(&path, owner, custody),
        };
        let git = anchor(&admin)?;
        let common = anchor(&admin)?;
        check(entry(&git, "commondir")?.is_none())?;
        custody.admit(&[&git], || trusted(&path, owner))?;
        custody.repository(&root, &git, &common, false)?;
        let mut forbidden = vec![git.canonical_root_key()?];
        worktrees(&git, &admin, &admin, &mut forbidden)?;
        // 0.18.0 refuses a repository without files. Nobody can tell what else belongs to one, so it chooses nothing.
        let closed = Closed::new(None);
        #[cfg(unix)]
        refuse_as_git(&path, &[root.at_open().0], &closed)?;
        let (cfg, config_digest) = configuration(custody, Folder(&common, &admin), Folder(&git, &admin), false, &closed)?;
        if !cfg.bare {
            return Err(undecided("this is the folder `.git` of a repository: start in the folder that has its files"));
        }
        let info_attrs = if custody.defers_attributes() {
            Vec::new()
        } else {
            optional(&common, "info/attributes", 1 << 20).about(|| "`info/attributes`".into(), SMALLER)?.unwrap_or_default()
        };
        let mut opened = Self {
            custody,
            root,
            git,
            common,
            path,
            base: admin.clone(),
            admin,
            forbidden,
            closed,
            cfg,
            config_digest,
            info_attrs,
            excludes: vec![],
        };
        if owner == Owner::Own {
            user::settle(&mut opened)?;
        }
        Ok(opened)
    }
}

// Cache parent edges and materialise the target closure at most once per push.
pub(crate) struct Ancestry<'a> {
    db: &'a pack::Database,
    batch: pack::Batch<'a>,
    target: Id,
    parents: BTreeMap<Id, Vec<Id>>,
    left: BTreeSet<Id>,
}

impl<'a> Ancestry<'a> {
    pub fn new(db: &'a pack::Database, target: Id) -> Self {
        Self {
            db,
            batch: db.batch(),
            target,
            parents: BTreeMap::new(),
            left: BTreeSet::new(),
        }
    }

    fn extend(&mut self, id: Id, pending: &mut Vec<Id>) -> Result<()> {
        if let std::collections::btree_map::Entry::Vacant(slot) = self.parents.entry(id) {
            slot.insert(date_and_parents(&mut self.batch, id)?.1);
            check(self.parents.len() <= 2_000_000)?;
        }
        pending.extend(&self.parents[&id]);
        Ok(())
    }

    pub fn bases(&mut self, head: Id) -> Result<Vec<Id>> {
        // That search says which commit is missing where a shallow clone ends too early.
        if !self.db.shallow.is_empty() { merge_bases(self.db, self.target, head) } else { self.all_bases(head) }
    }

    fn all_bases(&mut self, head: Id) -> Result<Vec<Id>> {
        if self.left.contains(&head) {
            return Ok(vec![head]);
        }
        let mut right = BTreeSet::new();
        let mut pending = vec![head];
        while right.len() < 4096 {
            let Some(id) = pending.pop() else { break };
            if id == self.target {
                return Ok(vec![id]);
            }
            if right.insert(id) {
                self.extend(id, &mut pending)?;
            }
        }
        if self.left.is_empty() {
            let mut work = vec![self.target];
            while let Some(id) = work.pop() {
                if self.left.insert(id) {
                    self.extend(id, &mut work)?;
                }
            }
        }
        if self.left.contains(&head) {
            return Ok(vec![head]);
        }
        while let Some(id) = pending.pop() {
            if id == self.target {
                return Ok(vec![id]);
            }
            if right.insert(id) {
                self.extend(id, &mut pending)?;
            }
        }
        // Every parent of a common ancestor is itself common.
        let mut bases: BTreeSet<_> = self.left.intersection(&right).copied().collect();
        for id in self.left.intersection(&right) {
            for parent in &self.parents[id] {
                bases.remove(parent);
            }
        }
        Ok(bases.into_iter().collect())
    }

    /// The commits of `head`, parents first. With `new`, without those that the target has.
    pub fn since(&mut self, head: Id, new: bool) -> Result<Vec<(Id, Vec<Id>)>> {
        let mut known = BTreeSet::new();
        let mut work = if new { vec![self.target] } else { vec![] };
        while let Some(id) = work.pop() {
            if known.insert(id) {
                self.extend(id, &mut work)?;
            }
        }
        let mut out = vec![];
        let mut work = vec![(head, false)];
        while let Some((id, done)) = work.pop() {
            if done {
                out.push((id, self.parents[&id].clone()));
            } else if known.insert(id) {
                // Nobody can say what the commits before this one held, unless the target has them.
                if let Some(&parent) = cut_off(&mut self.batch, id)?.iter().find(|parent| !known.contains(*parent)) {
                    return Err(pack::cut(parent));
                }
                work.push((id, true));
                let mut parents = vec![];
                self.extend(id, &mut parents)?;
                work.extend(parents.into_iter().map(|p| (p, false)));
            }
        }
        Ok(out)
    }
}

/// The commit date and the parents. As in Git, a commit where a shallow clone ends has none, even if they are there.
fn date_and_parents(batch: &mut pack::Batch, id: Id) -> Result<(i64, Vec<Id>)> {
    let (date, parents) = stored_parents(batch, id)?;
    Ok((date, if batch.ends_at(id) { Vec::new() } else { parents }))
}

/// The parents that a shallow clone leaves out.
fn cut_off(batch: &mut pack::Batch, id: Id) -> Result<Vec<Id>> {
    Ok(if batch.ends_at(id) { stored_parents(batch, id)?.1 } else { Vec::new() })
}

/// As in Git, a date that cannot be read is 0.
fn stored_parents(batch: &mut pack::Batch, id: Id) -> Result<(i64, Vec<Id>)> {
    let bytes = batch.get(id, Kind::Commit)?;
    let commit = gix_object::CommitRef::from_bytes(&bytes, id.kind())
        .map_err(|_| invalid())
        .about(|| format!("the commit {id}"), FSCK)?;
    Ok((commit.time().map_or(0, |t| t.seconds), commit.parents().collect()))
}

/// All merge bases of two commits. If there are none, but could be where a shallow clone ends, that is refused.
pub(crate) fn merge_bases(db: &pack::Database, target: Id, head: Id) -> Result<Vec<Id>> {
    let (bases, seen) = present_bases(db, target, head)?;
    if bases.is_empty() {
        let mut batch = db.batch();
        for id in seen {
            cut_off(&mut batch, id)?.first().map_or(Ok(()), |&parent| Err(pack::cut(parent)))?;
        }
    }
    Ok(bases)
}

/// The merge bases that this clone has, and every commit that was looked at. Walks back from both commits by date, like
/// Git, and stops as soon as everything left is known to be common history. Usually that takes a few commits, not the
/// whole history of the target.
pub(super) fn present_bases(db: &pack::Database, target: Id, head: Id) -> Result<(Vec<Id>, Vec<Id>)> {
    const COMMON: u8 = 1 | 2;
    const BELOW: u8 = 4; // An ancestor of a common commit.
    let mut batch = db.batch();
    let mut commits = BTreeMap::new();
    let mut marks = BTreeMap::<Id, u8>::new();
    let mut queue = BTreeSet::new();
    let mut open = BTreeSet::new();
    let mut found = BTreeSet::new();
    let mut next = vec![(target, 1), (head, 2)];
    loop {
        for (id, mark) in next.drain(..) {
            let entry = marks.entry(id).or_default();
            if *entry | mark == *entry {
                continue;
            }
            *entry |= mark;
            if *entry & BELOW == 0 { open.insert(id) } else { open.remove(&id) };
            if let std::collections::btree_map::Entry::Vacant(slot) = commits.entry(id) {
                slot.insert(date_and_parents(&mut batch, id)?);
            }
            queue.insert((commits[&id].0, id));
        }
        check(commits.len() <= 2_000_000)?;
        if open.is_empty() {
            break;
        }
        let (_, id) = queue.pop_last().ok_or_else(invalid)?;
        open.remove(&id);
        let mut mark = marks[&id];
        if mark == COMMON {
            found.insert(id);
            mark |= BELOW;
        }
        next.extend(commits[&id].1.iter().map(|&parent| (parent, mark)));
    }
    found.retain(|id| marks[id] & BELOW == 0);
    // With wrong dates, one of several candidates can be an ancestor of another. The full walk decides.
    let bases = if found.len() > 1 { Ancestry::new(db, target).all_bases(head)? } else { found.into_iter().collect() };
    Ok((bases, marks.into_keys().collect()))
}

/// The merge bases of a live check. There is at least one, or the check cannot compare anything.
pub(crate) fn common_commits(db: &pack::Database, target: Id, head: Id, spec: &str) -> Result<Vec<Id>> {
    // A clone without history does not have the commits behind this one, and nothing needs them.
    if target == head {
        return Ok(vec![head]);
    }
    let bases = merge_bases(db, target, head)?;
    if bases.is_empty() {
        return Err(crate::graph::invalid(format!(
            "no common commit with the target `{spec}`: merge it into your branch, or choose another target",
        )));
    }
    Ok(bases)
}

#[cfg(all(test, unix))]
mod anchor_tests {
    use super::anchor;
    use std::path::Path;

    #[test]
    fn a_folder_is_bound_through_a_link_of_the_system_and_through_no_other() {
        for link in ["/tmp", "/var", "/etc", "/bin", "/lib"].map(Path::new).into_iter().filter(|link| link.is_symlink()) {
            let real = link.canonicalize().unwrap();
            assert_eq!(anchor(link).unwrap().path(), real);
            let below = std::fs::read_dir(link).unwrap().flatten().find(|e| e.file_type().unwrap().is_dir() && e.path().read_dir().is_ok());
            if let Some(below) = below {
                assert_eq!(anchor(&below.path()).unwrap().path(), real.join(below.file_name()));
            }
        }
        let near = std::env::temp_dir().join(format!("gf-anchor-{}", std::process::id()));
        std::fs::create_dir_all(near.join("real/below")).unwrap();
        std::os::unix::fs::symlink(near.join("real"), near.join("way")).unwrap();
        let bound = ["real/below", "way", "way/below"].map(|path| anchor(&near.join(path)).is_ok());
        std::fs::remove_dir_all(&near).unwrap();
        assert_eq!(bound, [true, false, false]);
    }
}
