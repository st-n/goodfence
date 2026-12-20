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
    pub(crate) remotes: BTreeSet<String>,
    pub(crate) fetch_urls: BTreeMap<String, Vec<String>>,
    pub(crate) push_urls: BTreeMap<String, Vec<String>>,
    pub(crate) instead_of: Vec<(String, Vec<String>)>,
    pub(crate) push_instead_of: Vec<(String, Vec<String>)>,
    pub(crate) branches: BTreeMap<String, String>,
    bare: bool,
}

fn push_url_rewrite(rules: &mut Vec<(String, Vec<String>)>, base: String, prefix: String) {
    if let Some((_, prefixes)) = rules.iter_mut().find(|(b, _)| b == &base) {
        prefixes.push(prefix);
    } else {
        rules.push((base, vec![prefix]));
    }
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
                    "remote.url" | "remote.pushurl" | "branch.remote" => {
                        if let Some(sub) = s.header().subsection_name() {
                            let name = utf(sub)?.to_owned();
                            let value = utf(&val)?.to_owned();
                            if k == "branch.remote" {
                                self.branches.insert(name, value);
                            } else if k == "remote.url" {
                                self.fetch_urls.entry(name).or_default().push(value);
                            } else {
                                self.push_urls.entry(name).or_default().push(value);
                            }
                        }
                    }
                    "url.insteadof" | "url.pushinsteadof" => {
                        if let Some(sub) = s.header().subsection_name() {
                            if val.is_empty() && s.body().value_implicit(&key) == Some(None) {
                                return Err(config_error());
                            }
                            let base = utf(sub)?.to_owned();
                            let prefix = utf(&val)?.to_owned();
                            let target = if k == "url.insteadof" {
                                &mut self.instead_of
                            } else {
                                &mut self.push_instead_of
                            };
                            push_url_rewrite(target, base, prefix);
                        }
                    }
                    "core.bare" => self.bare = boolean(&v)?,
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
                    "core.splitindex"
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
        fetch_urls: BTreeMap::new(),
        push_urls: BTreeMap::new(),
        instead_of: Vec::new(),
        push_instead_of: Vec::new(),
        branches: BTreeMap::new(),
        bare: false,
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

#[cfg(unix)]
fn anchor_components_match(expected: &[&str], actual: &[&str], macos: bool) -> bool {
    expected == actual
        || (macos
            && matches!(expected.first().copied(), Some("var" | "tmp" | "etc"))
            && actual.first().copied() == Some("private")
            && actual[1..] == expected[..])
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
        let expected: Vec<&str> = absolute
            .components()
            .filter_map(|c| match c {
                Component::Normal(name) => name.to_str(),
                _ => None,
            })
            .collect();
        let actual: Vec<&str> = key.components.iter().map(String::as_str).collect();
        check(anchor_components_match(&expected, &actual, cfg!(target_os = "macos")))?;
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
                crate::custody::paths::validate_os_path_component(n.to_str().ok_or_else(config_error)?)?;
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
            check(same_dir_path(&pointer(&dir, "commondir", "", &here)?, &base, &common)?)?;
            let back = pointer(&dir, "gitdir", "", &here)?;
            check(back.ends_with(".git"))?;
            let checkout = back.parent().ok_or_else(config_error)?;
            let linked = anchor(checkout)?;
            check(same_dir_path(&pointer(&linked, ".git", "gitdir: ", checkout)?, &here, &dir)?)?;
            let linked_key = linked.canonical_root_key()?;
            forbidden.push(linked_key.clone());
            if here == admin {
                #[cfg(windows)]
                let same_checkout =
                    checkout == path || (linked_key == forbidden[0] && same_dir_handles(&linked, root)?);
                #[cfg(not(windows))]
                let same_checkout = checkout == path;
                check(same_checkout && linked_key == forbidden[0])?;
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
    pub via_origin_head: bool,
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

fn reference(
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
    let mut found = None;
    for mut name in candidates {
        let remote = name.starts_with("refs/remotes/");
        let is_origin_head = name == ORIGIN_HEAD;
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
            let packed;
            let value = if let Some(data) = &raw {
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
                oid: oid(value.as_bytes(), hash)?,
                via_origin_head: is_origin_head && depth > 0,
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
        #[cfg(target_os = "macos")]
        let path = root.path().to_path_buf();
        let Binding { git, common, forbidden, admin, base } = bind(&root, &path)?;
        let (cfg, config_digest) = configuration(&common, &git, false)?;
        check(!cfg.bare)?;
        let info_attrs = optional(&common, "info/attributes", 1 << 20)?.unwrap_or_default();
        let excludes = optional(&common, "info/exclude", 1 << 20)?.unwrap_or_default();
        Ok(Self { root, common, git, path, admin, base, forbidden, cfg, config_digest, info_attrs, excludes })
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
        let named = reference(&self.common, &self.git, &self.cfg, spec, None)?;
        let hash = self.cfg.hash;
        if !(4..=hash.len_in_hex()).contains(&spec.len()) || !spec.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(named);
        }
        let db = pack::Database::load(&self.common, hash)?;
        let by_id = if spec.len() == hash.len_in_hex() {
            let id = oid(spec.as_bytes(), hash)?;
            db.batch().object_witness(id).map(|_| id)
        } else {
            self.prefix(&spec.to_ascii_lowercase())?
        };
        let mut result = named;
        if let Some(rev) = &mut result {
            rev.oid = db.peel(rev.oid)?;
        }
        if let Some(id) = by_id {
            let commit = db.peel(id)?;
            check(result.as_ref().is_none_or(|r| r.oid == commit))?;
            result.get_or_insert(Revision { oid: commit, canonical: None, via_origin_head: false, signature: [0; 32] });
        }
        db.recheck(&self.common)?;
        Ok(result)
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
            let expected_admin = self.admin.join(&suffix);
            let expected_base = self.base.join(&suffix);
            let module_dir = if target == expected_admin {
                descend(&self.git, &suffix)?
            } else if target == expected_base {
                descend(&self.common, &suffix)?
            } else {
                #[cfg(windows)]
                {
                    let mut matched = None;
                    for (parent, expected) in [(&self.git, &expected_admin), (&self.common, &expected_base)] {
                        if let Ok(cand) = descend(parent, &suffix)
                            && same_dir_path(&target, expected, &cand)?
                        {
                            matched = Some(cand);
                            break;
                        }
                    }
                    matched.ok_or_else(invalid)?
                }
                #[cfg(not(windows))]
                {
                    return Err(invalid());
                }
            };
            (module_dir, target)
        };
        check(entry(&admin, "commondir")?.is_none())?;
        let (cfg, _) = configuration(&admin, &admin, true)?;
        check(!cfg.bare)?;
        if let Some(back) = &cfg.worktree {
            check(same_dir_path(&joined(&location, back)?, &self.path.join(path), &dir)?)?;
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
    fn prefix(&self, text: &str) -> Result<Option<Id>> {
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
                    check(matches.len() == 1)?;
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
            let raw = read(&pack, name, Some(&file.identity), MAX as u64)?.0;
            checked(&raw, hash)?;
            let index = gix_pack::index::File::from_data(raw, name.into(), hash).map_err(|_| invalid())?;
            if let Some(position) = index.lookup_prefix(prefix, None) {
                matches.insert(index.oid_at_index(position.map_err(|_| invalid())?).to_owned());
                check(matches.len() == 1)?;
            }
        }
        Ok(matches.pop_first())
    }

    /// A read-only object view needs neither a worktree nor an index.
    /// Keep ordinary status and lease discovery restricted to worktrees.
    pub(crate) fn objects(path: &Path) -> Result<Self> {
        let path = std::path::absolute(path).map_err(|_| config_error())?;
        let root = anchor(&path)?;
        #[cfg(target_os = "macos")]
        let path = root.path().to_path_buf();
        let (admin, sub) = match entry(&root, ".git")? {
            None => {
                let is_bare = entry(&root, "HEAD")?.is_some_and(|e| e.kind == EntryKind::File)
                    && entry(&root, "objects")?.is_some_and(|e| e.kind == EntryKind::Dir);
                if is_bare {
                    (path.clone(), false)
                } else {
                    for anc in path.ancestors().skip(1) {
                        let anc_dir = anchor(anc)?;
                        if entry(&anc_dir, ".git")?.is_some() {
                            return Self::objects(anc);
                        }
                    }
                    return Err(config_error());
                }
            }
            Some(marker) if marker.kind == EntryKind::File => {
                let target = pointer(&root, ".git", "gitdir: ", &path)?;
                if entry(&anchor(&target)?, "commondir")?.is_some() {
                    return Self::open(&path);
                }
                (target, true)
            }
            Some(_) => return Self::open(&path),
        };
        let git = anchor(&admin)?;
        let common = anchor(&admin)?;
        check(entry(&git, "commondir")?.is_none())?;
        let (cfg, config_digest) = configuration(&common, &git, sub)?;
        check(cfg.bare != sub)?;
        if let Some(back) = &cfg.worktree {
            check(same_dir_path(&joined(&admin, back)?, &path, &root)?)?;
        }
        let forbidden = vec![root.canonical_root_key()?, git.canonical_root_key()?];
        let info_attrs = optional(&common, "info/attributes", 1 << 20)?.unwrap_or_default();
        Ok(Self {
            root,
            git,
            common,
            path,
            base: admin.clone(),
            admin,
            forbidden,
            cfg,
            config_digest,
            info_attrs,
            excludes: vec![],
        })
    }
}

// Cache parent edges and materialise the target closure at most once per push.
pub(crate) struct Ancestry<'a> {
    batch: pack::Batch<'a>,
    target: Id,
    parents: BTreeMap<Id, Vec<Id>>,
    left: BTreeSet<Id>,
}

impl<'a> Ancestry<'a> {
    pub fn new(db: &'a pack::Database, target: Id) -> Self {
        Self {
            batch: db.batch(),
            target,
            parents: BTreeMap::new(),
            left: BTreeSet::new(),
        }
    }

    fn extend(&mut self, id: Id, pending: &mut Vec<Id>) -> Result<()> {
        if let std::collections::btree_map::Entry::Vacant(slot) = self.parents.entry(id) {
            let bytes = self.batch.get(id, Kind::Commit)?;
            let commit = gix_object::CommitRef::from_bytes(&bytes, id.kind()).map_err(|_| invalid())?;
            slot.insert(commit.parents().collect());
            check(self.parents.len() <= 2_000_000)?;
        }
        pending.extend(&self.parents[&id]);
        Ok(())
    }

    pub fn bases(&mut self, head: Id) -> Result<Vec<Id>> {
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
}

#[cfg(all(test, unix))]
mod anchor_tests {
    use super::anchor_components_match;

    #[test]
    fn macos_system_symlink_matching_is_strict() {
        assert!(anchor_components_match(&["var", "folders", "x"], &["private", "var", "folders", "x"], true));
        assert!(anchor_components_match(&["tmp", "repo"], &["private", "tmp", "repo"], true));
        assert!(anchor_components_match(&["etc", "ssl"], &["private", "etc", "ssl"], true));
        assert!(!anchor_components_match(&["var", "folders", "x"], &["private", "var", "folders", "x"], false));
        assert!(!anchor_components_match(&["Users", "a", "link"], &["private", "Users", "a", "link"], true));
        assert!(!anchor_components_match(&["var", "link"], &["private", "var", "elsewhere"], true));
    }
}
