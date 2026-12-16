#![forbid(unsafe_code)]
use super::*;
use crate::types::CanonicalRootKey;
use std::path::Component;

pub(crate) fn config_error() -> FenceError {
    FenceError::new(
        ErrorKind::UnsafeConfig,
        "goodfence-lease-invalid",
        "unsupported Git administration or configuration",
    )
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Config {
    pub hash: Hash,
    pub filemode: bool,
    pub autocrlf: bool,
    pub case_fold: bool,
    worktree_config: bool,
    worktree: Option<PathBuf>,
    remotes: BTreeSet<String>,
}

fn boolean(s: &str) -> Result<bool> {
    match s {
        "true" | "on" | "yes" | "1" => Ok(true),
        "false" | "off" | "no" | "0" | "" => Ok(false),
        _ => Err(config_error()),
    }
}

impl Config {
    fn parse(&mut self, bytes: &[u8], submodule: bool) -> Result<()> {
        let file =
            gix_config::File::from_bytes_no_includes(bytes, gix_config::file::Metadata::api(), Default::default())
                .map_err(|_| config_error())?;
        for s in file.sections() {
            let section = utf(s.header().name())?.to_ascii_lowercase();
            if matches!(section.as_str(), "include" | "includeif")
                || (section == "extensions" && s.header().subsection_name().is_some())
            {
                return Err(config_error());
            }
            if section == "remote" && let Some(name) = s.header().subsection_name() {
                self.remotes.insert(utf(name)?.to_owned());
            }
            for (key, val) in s.body() {
                let k = format!("{}.{}", section, key.to_ascii_lowercase());
                let v = if val.is_empty() && s.body().value_implicit(&key) == Some(None) {
                    "true".into()
                } else {
                    utf(&val)?.to_ascii_lowercase()
                };
                match k.as_str() {
                    "core.autocrlf" => self.autocrlf = v == "input" || boolean(&v)?,
                    "core.filemode" => self.filemode = boolean(&v)?,
                    "core.ignorecase" => self.case_fold = boolean(&v)?,
                    "core.fsmonitor" => {
                        boolean(&v)?;
                    }
                    "core.eol" if matches!(v.as_str(), "crlf" | "lf" | "native") => (),
                    "core.repositoryformatversion" if matches!(v.as_str(), "0" | "1") => (),
                    "extensions.objectformat" => {
                        self.hash = match v.as_str() {
                            "sha1" => Hash::Sha1,
                            "sha256" => Hash::Sha256,
                            _ => return Err(config_error()),
                        }
                    }
                    "extensions.worktreeconfig" => self.worktree_config = boolean(&v)?,
                    "core.bare"
                    | "core.splitindex"
                    | "index.sparse"
                    | "core.sparsecheckout"
                    | "core.sparsecheckoutcone"
                        if !boolean(&v)? => {}
                    "core.worktree" if submodule => {
                        let target = PathBuf::from(utf(&val)?);
                        local(&target)?;
                        self.worktree = Some(target);
                    }
                    "core.hookspath"
                    | "diff.external"
                    | "merge.driver"
                    | "merge.default"
                    | "core.eol"
                    | "core.bare"
                    | "core.worktree"
                    | "core.splitindex"
                    | "core.repositoryformatversion"
                    | "core.sparsecheckout"
                    | "index.sparse"
                    | "core.sparsecheckoutcone"
                    | "core.excludesfile"
                    | "core.attributesfile" => return Err(config_error()),
                    _ if section == "extensions" => return Err(config_error()),
                    _ => (), // No helper, remote, pager or filter is ever invoked.
                }
            }
        }
        Ok(())
    }
}

fn configuration(common: &Dir, git: &Dir, sub: bool) -> Result<(Config, [u8; 32])> {
    if std::env::var_os("GIT_ALTERNATE_OBJECT_DIRECTORIES").is_some()
        || optional(common, "objects/info/alternates", 65536)?.is_some()
        || optional(common, "objects/info/http-alternates", 65536)?.is_some()
    {
        return Err(config_error());
    }
    let mut cfg = Config {
        hash: Hash::Sha1,
        filemode: true,
        autocrlf: false,
        case_fold: false,
        worktree_config: false,
        worktree: None,
        remotes: BTreeSet::new(),
    };
    let mut digest = blake3::Hasher::new();
    let config = read(common, "config", None, 65536)?.0;
    cfg.parse(&config, sub)?;
    frame(&mut digest, &config);
    if let Some(extra) = optional(git, "config.worktree", 65536)? {
        let mut local = cfg.clone();
        local.parse(&extra, sub)?;
        if local.hash != cfg.hash {
            return Err(config_error());
        }
        if cfg.worktree_config {
            cfg = local;
        }
        frame(&mut digest, &extra);
    }
    Ok((cfg, *digest.finalize().as_bytes()))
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

/// Bind the supplied directory before consuming any bytes beneath it.
/// POSIX ancestors may have search permission without directory listing access.
pub(crate) fn anchor(path: &Path) -> Result<Dir> {
    local(path)?;
    let absolute = std::path::absolute(path).map_err(|_| config_error())?;
    local(&absolute)?;
    check(!absolute.components().any(|c| c == Component::ParentDir))?;
    #[cfg(unix)]
    {
        let dir = Dir::open_root(&absolute)?;
        let key = dir.canonical_root_key()?;
        let expected = absolute.components().filter_map(|c| match c {
            Component::Normal(name) => name.to_str(),
            _ => None,
        });
        check(expected.eq(key.components.iter().map(String::as_str)))?;
        Ok(dir)
    }
    #[cfg(not(unix))]
    {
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

fn pointer(dir: &Dir, name: &str, prefix: &str, base: &Path) -> Result<PathBuf> {
    let (bytes, _) = read(dir, name, None, 8192)?;
    let value = utf(&bytes)?.strip_prefix(prefix).ok_or_else(config_error)?;
    let value = value.strip_suffix('\n').unwrap_or(value);
    let target = Path::new(value.strip_suffix('\r').unwrap_or(value));
    local(target)?;
    joined(base, target)
}

fn joined(base: &Path, target: &Path) -> Result<PathBuf> {
    let mut result = PathBuf::new();
    for c in base.join(target).components() {
        match c {
            Component::ParentDir => check(result.pop())?,
            Component::Normal(n) if n != ".git" => {
                custody::validate_repo_path_component(n.to_str().ok_or_else(config_error)?)?;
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
    admin: PathBuf,
    base: PathBuf,
}

fn bind(root: &Dir, path: &Path) -> Result<Binding> {
    let mut forbidden = vec![root.canonical_root_key()?];
    let marker = entry(root, ".git")?.ok_or_else(config_error)?;
    let (primary, admin) = match marker.kind {
        EntryKind::Dir => (path.to_owned(), path.join(".git")),
        EntryKind::File => {
            let target = pointer(root, ".git", "gitdir: ", path)?;
            let wt = target.parent().ok_or_else(config_error)?;
            let common = wt.parent().ok_or_else(config_error)?;
            check(wt.ends_with("worktrees") && common.ends_with(".git"))?;
            (common.parent().ok_or_else(config_error)?.to_owned(), target)
        }
        _ => return Err(config_error()),
    };
    let co = anchor(&primary)?;
    let common = co.open_child_dir(".git")?;
    forbidden.extend([co.canonical_root_key()?, common.canonical_root_key()?]);
    if entry(&common, "commondir")?.is_some() {
        return Err(config_error());
    }
    let base = primary.join(".git");
    let mut bound = None;
    if entry(&common, "worktrees")?.is_some() {
        let wts = common.open_child_dir("worktrees")?;
        let mut entries = wts.read_dir_entries()?;
        check(entries.len() <= 1024)?;
        entries.sort_by(|a, b| a.raw_name.cmp(&b.raw_name));
        for e in entries {
            let name = utf(&e.raw_name)?;
            custody::validate_repo_path_component(name)?;
            let here = base.join("worktrees").join(name);
            let dir = wts.open_child_dir(name)?;
            check(pointer(&dir, "commondir", "", &here)? == base)?;
            let back = pointer(&dir, "gitdir", "", &here)?;
            check(back.ends_with(".git"))?;
            let checkout = back.parent().ok_or_else(config_error)?;
            let linked = anchor(checkout)?;
            check(pointer(&linked, ".git", "gitdir: ", checkout)? == here)?;
            forbidden.push(linked.canonical_root_key()?);
            if here == admin {
                check(checkout == path && linked.canonical_root_key()? == forbidden[0])?;
                bound = Some(dir);
            }
        }
    }
    let git = if admin == base { root.open_child_dir(".git")? } else { bound.ok_or_else(config_error)? };
    Ok(Binding { git, common, forbidden, admin, base })
}

#[derive(Eq, PartialEq)]
pub(crate) struct Revision {
    pub oid: Id,
    pub canonical: Option<String>,
    signature: [u8; 32],
}

pub(crate) const ORIGIN_HEAD: &str = "refs/remotes/origin/HEAD";

fn configured_remote<'a>(spec: &str, remotes: &'a BTreeSet<String>) -> Option<&'a str> {
    remotes.iter().map(String::as_str).chain(["origin"])
        .filter(|r| spec.strip_prefix(r).is_some_and(|rest| rest.starts_with('/')))
        .max_by_key(|r| r.len())
}

fn remote_name<'a>(name: &'a str, remotes: &'a BTreeSet<String>) -> Option<&'a str> {
    let spec = name.strip_prefix("refs/remotes/")?;
    configured_remote(spec, remotes).or_else(|| spec.split_once('/').map(|(r, _)| r))
}

fn reference(common: &Dir, git: &Dir, cfg: &Config, spec: &str) -> Result<Option<Revision>> {
    let hash = cfg.hash;
    let mut sig = blake3::Hasher::new();
    frame(&mut sig, spec.as_bytes());
    if spec.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(Some(Revision { oid: oid(spec.as_bytes(), hash)?, canonical: None, signature: [0; 32] }));
    }
    let mut packed = None;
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
    let mut found = None;
    for mut name in candidates {
        let remote = name.starts_with("refs/remotes/");
        // Prefer qualified remotes. Preserve ambiguity checks for local branches and tags.
        if remote && found.is_some() { break; }
        for depth in 0..8 {
            check(
                name == "HEAD"
                    || name.starts_with("refs/")
                        && name.len() <= 1024
                        && !name.contains("..")
                        && !name.contains("@{")
                        && !name.contains([' ', '^', '~', ':', '?', '*', '[', '\\'])
                        && name.split('/').all(|s| !s.is_empty() && !s.starts_with('.') && !s.ends_with(".lock")),
            )?;
            let dir = if name == "HEAD" { git } else { common };
            frame(&mut sig, name.as_bytes());
            let raw = optional_pinned(dir, &name, 8192, &mut sig)?;
            let value = if let Some(data) = &raw {
                let line = utf(data)?.trim_end_matches(['\r', '\n']);
                if let Some(target) = line.strip_prefix("ref: ") {
                    // Keep every symref hop in the same remote's namespace.
                    if let Some(remote) = remote_name(&name, &cfg.remotes)
                        && !target.starts_with(&format!("refs/remotes/{remote}/"))
                    {
                        break;
                    }
                    check(depth < 7 && target.starts_with("refs/"))?;
                    name = target.to_owned();
                    continue;
                }
                line
            } else {
                if packed.is_none() {
                    packed = Some(optional_pinned(common, "packed-refs", 16 << 20, &mut sig)?.unwrap_or_default());
                }
                let mut hits = utf(packed.as_deref().ok_or_else(invalid)?)?
                    .lines()
                    .filter_map(|s| s.split_once(' '))
                    .filter(|(_, n)| *n == name);
                let Some((v, _)) = hits.next() else { break };
                check(hits.next().is_none())?;
                v
            };
            let rev = Revision {
                oid: oid(value.as_bytes(), hash)?,
                canonical: Some(name),
                signature: *sig.finalize().as_bytes(),
            };
            if remote { return Ok(Some(rev)); }
            check(found.replace(rev).is_none())?;
            break;
        }
    }
    Ok(found)
}

pub(crate) struct Admin {
    pub root: Dir,
    pub common: Dir,
    pub git: Dir,
    pub path: PathBuf,
    admin: PathBuf,
    base: PathBuf,
    pub forbidden: Vec<CanonicalRootKey>,
    pub(crate) cfg: Config,
    pub config_digest: [u8; 32],
    pub info_attrs: Vec<u8>,
    pub excludes: Vec<u8>,
}

impl Admin {
    pub fn open(path: &Path) -> Result<Self> {
        local(path)?;
        let path = std::path::absolute(path).map_err(|_| config_error())?;
        let root = anchor(&path)?;
        let Binding { git, common, forbidden, admin, base } = bind(&root, &path)?;
        let (cfg, config_digest) = configuration(&common, &git, false)?;
        let info_attrs = optional(&common, "info/attributes", 1 << 20)?.unwrap_or_default();
        let excludes = optional(&common, "info/exclude", 1 << 20)?.unwrap_or_default();
        Ok(Self { root, common, git, path, admin, base, forbidden, cfg, config_digest, info_attrs, excludes })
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
        self.try_resolve(spec)?.ok_or_else(invalid)
    }

    pub(crate) fn try_resolve(&self, spec: &str) -> Result<Option<Revision>> {
        reference(&self.common, &self.git, &self.cfg, spec)
    }

    pub(super) fn submodule(&self, path: &str, staged: &Leaf) -> Result<Leaf> {
        let dir = descend(&self.root, path)?;
        let Some(marker) = entry(&dir, ".git")? else {
            check(dir.read_dir_entries()?.is_empty())?;
            return Ok(staged.clone());
        };
        let (admin, location) = if marker.kind == EntryKind::Dir {
            (dir.open_child_dir(".git")?, self.path.join(path).join(".git"))
        } else {
            let target = pointer(&dir, ".git", "gitdir: ", &self.path.join(path))?;
            let suffix = format!("modules/{path}");
            check(target == self.base.join(&suffix) || target == self.admin.join(&suffix))?;
            (descend(if target.starts_with(&self.admin) { &self.git } else { &self.common }, &suffix)?, target)
        };
        check(entry(&admin, "commondir")?.is_none())?;
        let (cfg, _) = configuration(&admin, &admin, true)?;
        if let Some(back) = &cfg.worktree {
            check(joined(&location, back)? == self.path.join(path))?;
        } else {
            check(marker.kind == EntryKind::Dir)?;
        }
        Leaf::new(LINK, reference(&admin, &admin, &cfg, "HEAD")?.ok_or_else(invalid)?.oid)
    }
}
