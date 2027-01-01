#![forbid(unsafe_code)]

//! Native zero-spawn Git discovery, attachment inspection, and 4-file Team Policy Authority (Wave 2 Lane T).

use crate::custody::open::{Custody, Role, What};
use crate::authority::{NEWER, local::Own};
use crate::law::{self, policy2::Rules, refuse_newer};
use crate::resolvers::Sources;
use crate::check::target::{self, Measure};
use crate::custody;
use crate::git::admin::{Admin, Ancestry, ORIGIN_HEAD, Owner, Revision};
use crate::git::index::Index;
use crate::git::{self, Dir, pack::{Batch, Database}};
use crate::supervisor::parse_strict_json;
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult};
use gix_hash::ObjectId;
use gix_object::Kind as ObjKind;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const CONFIG_REL: &str = ".goodfence/config.toml";
pub const BASELINE_REL: &str = ".goodfence/baseline.toml";
pub const VARIANTS_REL: &str = ".goodfence/variants.toml";
pub const WAIVERS_REL: &str = ".goodfence/waivers.toml";
pub use crate::git::belonging::MARKER_REL;
pub const POLICY_FILES: [&str; 4] = [CONFIG_REL, BASELINE_REL, VARIANTS_REL, WAIVERS_REL];
const POLICY_BASENAMES: [&str; 4] = ["config.toml", "baseline.toml", "variants.toml", "waivers.toml"];
const MAX_POLICY_BYTES: u64 = 16 * 1024 * 1024;

fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError { FenceError::new(kind, code, msg) }
fn bad_policy(code: &'static str, msg: impl Into<String>) -> FenceError { err(ErrorKind::UnsafeConfig, code, msg) }
fn corrupt(msg: &'static str) -> FenceError { err(ErrorKind::CorruptGitObject, "goodfence-git-object", msg) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityMode { Local, Team }
impl AuthorityMode {
    pub fn as_str(self) -> &'static str { match self { Self::Local => "local", Self::Team => "team" } }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyEntry { pub mode: u32, pub oid: String }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentMarker { pub mode: AuthorityMode, pub target: Option<String> }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthoritySnapshot {
    pub warnings: Vec<String>,
    pub mode: AuthorityMode,
    pub head_oid: String,
    /// The commit that the work is compared with: the common commit of HEAD and the protected target.
    pub base_oid: Option<String>,
    pub marker: Option<AttachmentMarker>,
    pub policy_changes: Vec<PolicyChange>,
    /// The policy of the target, of HEAD or of the work tree has `schema = 2`. Then the check itself judges every change
    /// of it.
    pub law: bool,
    /// The config of the target or of HEAD is gone from the working tree, the index or the commits of this branch, or is
    /// now one for this clone only. With `schema = 2` it is the whole policy. The check reads the one of the target then,
    /// and says nothing of the loss.
    pub policy_gone: bool,
    pub policy_files: BTreeMap<String, PolicyEntry>,
    pub config_digest: [u8; 32],
    pub index_digest: [u8; 32],
}

pub(crate) struct AttachedRepo {
    pub toplevel: PathBuf,
    pub admin: Admin,
    pub snapshot: AuthoritySnapshot,
    /// Why the tree cannot be judged, although the policy files could be compared.
    pub unjudged: Option<FenceError>,
    /// What the check compares with: the tip of the target, whose rules count. If this branch changed the policy, it is
    /// the common commit instead, because that change is reported on its own.
    pub compare: Option<String>,
    /// That tip is a branch of this clone, which commits can move. It may be the branch of the work itself.
    pub target_is_local: bool,
    /// The line of a comparison with another branch than the one that the policy names.
    pub compared: Option<String>,
    /// Without a fetched branch of a remote nobody can accept anything.
    pub fetched: bool,
}
pub(crate) enum RepoInspection { NotGitRepo, Unattached, Attached(Box<AttachedRepo>) }

/// The codes of a search for the repository that could not go on. Then nobody knows whether goodfence is in use.
const SEARCH_ENDED: [&str; 2] = ["goodfence-discover", "goodfence-discover-access"];

fn discovery_error(path: &Path, e: std::io::Error) -> FenceError {
    if cfg!(not(unix)) || e.kind() != std::io::ErrorKind::PermissionDenied {
        return err(ErrorKind::IoRefusal, SEARCH_ENDED[0], e.to_string());
    }
    // The last folder on the way that can be seen is the one that nobody may pass.
    let closed = path.ancestors().skip(1).find(|dir| dir.symlink_metadata().is_ok()).unwrap_or(path);
    err(ErrorKind::IoRefusal, SEARCH_ENDED[1], format!("goodfence may not open `{}`: {e}", closed.display()))
}

/// Check the supplied path and, if different, the ancestry it resolves to.
/// A sticky ceiling on either path must never hide an enclosing repository.
pub fn discover_git_toplevel(probe: &Path) -> FenceResult<Option<PathBuf>> {
    discover_checkout(probe, Owner::Own)
}

/// With `Owner::Trusted`, also a checkout of somebody else is found. Whoever opens it then decides about its owner.
pub(crate) fn discover_checkout(probe: &Path, owner: Owner) -> FenceResult<Option<PathBuf>> {
    git::admin::local(probe)?;
    let abs = std::path::absolute(probe).map_err(|e| discovery_error(probe, e))?;
    // A trailing slash would make lstat follow a final directory symlink.
    #[cfg(unix)]
    let abs = crate::sys::behind_system_link(abs.components().collect())?;
    let start = if abs.symlink_metadata().map_err(|e| discovery_error(&abs, e))?.is_file() {
        abs.parent().unwrap_or(&abs)
    } else {
        &abs
    };
    let lexical = discover_ancestors(start, owner);
    #[cfg(unix)]
    {
        let real = start.canonicalize().map_err(|e| discovery_error(start, e))?;
        if real != start {
            let resolved = discover_ancestors(&real, owner)?;
            let candidate = lexical?.map(std::fs::canonicalize).transpose().map_err(|e| discovery_error(start, e))?;
            if candidate != resolved {
                return Err(err(ErrorKind::CustodyEscape, "goodfence-discover-alias", "inconsistent Git ancestry"));
            }
            return Ok(resolved);
        }
    }
    lexical
}

pub(crate) use crate::custody::state::holds_policy;
#[cfg(unix)]
use crate::custody::state::is_trusted as trusted;

/// The folder around this one with a policy that lies in no repository of its own: the repository is gone, or `.git` is.
pub(super) fn orphan_policy(probe: &Path) -> FenceResult<Option<PathBuf>> {
    let start = probe.canonicalize().map_err(|e| discovery_error(probe, e))?;
    let in_git = |dir: &Path| dir.join(".git").symlink_metadata().is_ok();
    let nearest = start.ancestors().find(|dir| holds_policy(dir) || in_git(dir));
    Ok(nearest.filter(|dir| !in_git(dir)).map(Path::to_path_buf))
}

pub(super) fn refuse_orphan_policy(probe: &Path) -> FenceResult<()> {
    match orphan_policy(probe)? {
        Some(_) => Err(corrupt("a goodfence policy is here, but its Git repository is gone")),
        None => Ok(()),
    }
}

/// A shared temp directory can contain planted markers. Only a root- or user-owned
/// repository or worktree pointer makes the sticky directory itself a refusal.
#[cfg(unix)]
fn owned_repository(dir: &Path) -> FenceResult<bool> {
    use std::os::unix::fs::MetadataExt;
    if holds_policy(dir) { return Ok(true); }
    let marker = dir.join(".git");
    let st = match marker.symlink_metadata() {
        Ok(st) => st,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(discovery_error(&marker, e)),
    };
    if !trusted(&st) { return Ok(false); }
    if st.is_dir() {
        // Any of them shows a repository, also a damaged one.
        for part in ["HEAD", "objects", "refs", "config", "index"] {
            match marker.join(part).symlink_metadata() {
                Ok(_) => return Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(discovery_error(&marker.join(part), e)),
            }
        }
        return Ok(false);
    }
    if !st.is_file() || st.len() < 8 { return Ok(false); }
    let (file, id) = Custody::of(Role::Read).file(&Dir::open_root(dir)?, ".git", What::Kept, None)?;
    let mut prefix = [0; 8];
    if id.volume_id != u128::from(st.dev()) || id.file_id != u128::from(st.ino())
        || file.read_at(0, &mut prefix)? != prefix.len() || file.identity()? != id
    {
        return Err(git::churn());
    }
    Ok(&prefix == b"gitdir: ")
}

fn discover_ancestors(start: &Path, owner: Owner) -> FenceResult<Option<PathBuf>> {
    #[cfg(unix)]
    let mut beyond_ceiling = false;
    #[cfg(not(unix))]
    let (beyond_ceiling, _) = (false, owner);
    let mut nearest = None;
    for dir in start.ancestors() {
        #[cfg(unix)]
        {
            let st = crate::sys::lstat_posix(dir)?;
            if custody::metadata::is_sticky_temp_mode(st.mode) {
                beyond_ceiling = true;
                if nearest.is_none() && owned_repository(dir)? {
                    return Err(err(ErrorKind::UnsafeAcl, "goodfence-discover-sticky", "Git repository in a sticky directory"));
                }
                continue;
            }
            // Even after discovery ends, every path component must be link-free.
            if (!beyond_ceiling && nearest.is_none()) || st.mode & 0o170_000 == 0o120_000 {
                let check = if owner == Owner::Own { custody::acl::check_posix_bits } else { custody::open::check_rights };
                check(dir, &st, Some(dir))?;
            }
        }
        if nearest.is_some() { continue; }
        match dir.join(".git").symlink_metadata() {
            Ok(_) if beyond_ceiling => return Err(err(
                ErrorKind::UnsafeAcl, "goodfence-discover-sticky", "Git marker above a sticky directory",
            )),
            Ok(_) if !git::belonging::is_top(dir) => {}
            Ok(_) => nearest = Some(dir.to_path_buf()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(discovery_error(&dir.join(".git"), e)),
        }
    }
    Ok(nearest)
}

fn parse_oid(hex: &str) -> FenceResult<ObjectId> {
    ObjectId::from_hex(hex.as_bytes()).map_err(|_| bad_policy("goodfence-git-oid", "invalid Git OID hex"))
}

fn is_unborn_head(admin: &Admin) -> FenceResult<bool> {
    let Some(raw) = git::optional(&admin.git, "HEAD", 8192)? else { return Ok(false); };
    let line = std::str::from_utf8(&raw).map_err(|_| bad_policy("goodfence-git-ref", "non-UTF-8 HEAD"))?.trim_end_matches(['\r', '\n']);
    Ok(line.starts_with("ref: refs/"))
}

/// A link would let somebody move the policy without a change of `.goodfence` itself.
pub(crate) const NO_FOLDER: &str = "`.goodfence` is a link or a file, and goodfence reads its policy only from a real folder of this name. Put the folder itself there and commit that";

pub(crate) fn read_commit_policy_tree(db: &mut Batch<'_>, commit_oid: ObjectId) -> FenceResult<BTreeMap<String, PolicyEntry>> {
    let commit = db.get(commit_oid, ObjKind::Commit)?;
    let root_tree = gix_object::CommitRefIter::from_bytes(&commit, commit_oid.kind()).tree_id().map_err(|_| corrupt("corrupt commit"))?;
    let root_bytes = db.get(root_tree, ObjKind::Tree)?;
    let mut gf_tree = None;
    for item in gix_object::TreeRefIter::from_bytes(&root_bytes, root_tree.kind()) {
        let e = item.map_err(|_| corrupt("corrupt root tree"))?;
        // An odd name is never one of the policy. The check names it.
        let name = &*git::shown(e.filename);
        if name.eq_ignore_ascii_case(".goodfence") {
            if name != ".goodfence" { return Err(bad_policy("goodfence-policy-alias", format!("case-folding alias `{name}`"))); }
            if !e.mode.is_tree() { return Err(bad_policy("goodfence-policy-alias", NO_FOLDER)); }
            gf_tree = Some(e.oid.to_owned());
        }
    }
    let Some(gf_oid) = gf_tree else { return Ok(BTreeMap::new()); };
    let gf_bytes = db.get(gf_oid, ObjKind::Tree)?;
    let mut out = BTreeMap::new();
    for item in gix_object::TreeRefIter::from_bytes(&gf_bytes, gf_oid.kind()) {
        let e = item.map_err(|_| corrupt("corrupt .goodfence tree"))?;
        let name = &*git::shown(e.filename);
        let lower = name.to_ascii_lowercase();
        if POLICY_BASENAMES.contains(&lower.as_str()) {
            if name != lower { return Err(bad_policy("goodfence-policy-alias", format!("case-folding policy alias `.goodfence/{name}`"))); }
            let mode = u32::from(e.mode.value());
            if !e.mode.is_blob() || !matches!(mode, 0o100_644 | 0o100_755) {
                return Err(bad_policy("goodfence-policy-alias", format!("invalid policy mode at `.goodfence/{name}`")));
            }
            out.insert(format!(".goodfence/{name}"), PolicyEntry { mode, oid: e.oid.to_string() });
        }
    }
    Ok(out)
}

struct ParsedConfigMeta { mode: AuthorityMode, target: Option<String> }

fn parse_config_meta(bytes: &[u8]) -> FenceResult<ParsedConfigMeta> {
    refuse_newer(bytes)?;
    let text = std::str::from_utf8(bytes).map_err(|_| bad_policy("goodfence-baseline-invalid", "non-UTF-8 config.toml"))?;
    let val: toml::Value = toml::from_str(text).map_err(|e| bad_policy("goodfence-baseline-invalid", format!("invalid config.toml: {e}")))?;
    let Some(table) = val.as_table() else { return Err(bad_policy("goodfence-baseline-invalid", "config.toml must be a TOML table")); };
    // The check decides what a config without `mode` means.
    let absent = || toml::Value::String(crate::authority::Config::default().mode);
    let mode = match table.get("mode").cloned().unwrap_or_else(absent) {
        toml::Value::String(s) if s == "local" => AuthorityMode::Local,
        toml::Value::String(s) if s == "team" => AuthorityMode::Team,
        _ => return Err(bad_policy("goodfence-baseline-invalid", "invalid mode in .goodfence/config.toml")),
    };
    let target = match table.get("target") {
        None => None,
        Some(toml::Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        _ => return Err(bad_policy("goodfence-baseline-invalid", "invalid target in .goodfence/config.toml")),
    };
    Ok(ParsedConfigMeta { mode, target })
}

/// A linked worktree without a marker of its own belongs to the attachment of its repository.
fn read_marker(admin: &Admin, custody: Custody) -> FenceResult<Option<AttachmentMarker>> {
    let own = custody.optional(&admin.git, MARKER_REL, What::Marker, 65536)?;
    let raw = if own.is_some() { own } else { custody.optional(&admin.common, MARKER_REL, What::Marker, 65536)? };
    raw.as_ref().map(parse_marker).transpose()
}

fn parse_marker(raw: &custody::open::Said) -> FenceResult<AttachmentMarker> {
    let Value::Object(map) = parse_strict_json(raw).map_err(|_| bad_policy("goodfence-marker-invalid", "invalid attachment marker"))? else {
        return Err(bad_policy("goodfence-marker-invalid", "invalid attachment marker"));
    };
    let mode = match map.get("mode").and_then(Value::as_str) {
        Some("local") => AuthorityMode::Local,
        Some("team") => AuthorityMode::Team,
        _ => return Err(bad_policy("goodfence-marker-invalid", "invalid attachment marker mode")),
    };
    let target = match map.get("target") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        _ if mode == AuthorityMode::Team => return Err(bad_policy("goodfence-marker-invalid", "missing team attachment target")),
        _ => None,
    };
    if mode == AuthorityMode::Team && target.is_none() {
        return Err(bad_policy("goodfence-marker-invalid", "missing team attachment target"));
    }
    Ok(AttachmentMarker { mode, target })
}

impl ParsedConfigMeta {
    /// A policy without a config has the default one, and that is a team policy.
    fn of_no_config() -> Self { Self { mode: AuthorityMode::Team, target: None } }
}

struct LivePolicyFile { mode: u32, bytes: Vec<u8> }

/// One policy file that is not as on the protected branch. `how` is a fixed text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyChange { pub path: String, pub how: &'static str }

const COMMITTED: &str = "changed in the commits of this branch";
const STAGED: &str = "changed in the index";
const EDITED: &str = "changed in the working tree";
const MISSING: &str = "missing in the working tree";
const ADDED: &str = "added in the working tree";
const MODE: &str = "changed file mode";
const RENAMED: &str = "another spelling of a policy path";
const REPLACED: &str = "not a regular file or folder";
const UNREADABLE: &str = "unreadable";

/// The policy files on disk, and the paths that only look like one. Neither is trusted for a verdict.
fn read_live_policy_files(root: &Dir) -> FenceResult<(BTreeMap<String, LivePolicyFile>, Vec<PolicyChange>)> {
    let (mut out, mut odd) = (BTreeMap::new(), Vec::new());
    for e in root.read_dir_entries()? {
        if let Ok(name) = std::str::from_utf8(&e.raw_name) && name.eq_ignore_ascii_case(".goodfence") {
            if name != ".goodfence" {
                odd.push(PolicyChange { path: name.into(), how: RENAMED });
            } else if e.kind != EntryKind::Dir {
                odd.push(PolicyChange { path: name.into(), how: REPLACED });
            }
        }
    }
    if !git::entry(root, ".goodfence")?.is_some_and(|meta| meta.kind == EntryKind::Dir) { return Ok((out, odd)); }
    let custody = Custody::of(Role::Stop);
    let opened = custody.folder(root, ".goodfence").and_then(|dir| {
        let entries = dir.read_dir_entries()?;
        Ok((dir, entries))
    });
    let (gf_dir, entries) = match opened {
        Ok(pair) => pair,
        Err(e) if e.kind == ErrorKind::UnsafeAcl => return Err(e),
        Err(_) => {
            odd.push(PolicyChange { path: ".goodfence".into(), how: UNREADABLE });
            return Ok((out, odd));
        }
    };
    for e in entries {
        let Ok(name) = std::str::from_utf8(&e.raw_name) else { continue };
        let lower = name.to_ascii_lowercase();
        if !POLICY_BASENAMES.contains(&lower.as_str()) { continue; }
        let path = format!(".goodfence/{name}");
        if name != lower {
            odd.push(PolicyChange { path, how: RENAMED });
        } else if e.kind != EntryKind::File {
            odd.push(PolicyChange { path, how: REPLACED });
        } else if let Ok((bytes, id)) = custody.read(&gf_dir, name, What::Policy, Some(&e.identity), MAX_POLICY_BYTES) {
            out.insert(path, LivePolicyFile { mode: id.mode, bytes: bytes.into_bytes() });
        } else {
            odd.push(PolicyChange { path, how: UNREADABLE });
        }
    }
    Ok((out, odd))
}

struct AnchoredRemote { ref_name: String, oid: ObjectId }

fn anchored_remote_teams(
    admin: &Admin,
    db: &mut Batch<'_>,
    head_commit: Option<ObjectId>,
) -> FenceResult<Vec<AnchoredRemote>> {
    let mut anchors = Vec::new();
    let Some(default) = admin.try_resolve(ORIGIN_HEAD)? else { return Ok(anchors); };
    // Only a direct ref retains the origin/HEAD name. Check it first, then
    // the independent origin/main anchor used by Python's _origin_target.
    let main = if default.canonical.as_deref() == Some(ORIGIN_HEAD) {
        admin.try_resolve("refs/remotes/origin/main")?
    } else { None };
    for rev in std::iter::once(default).chain(main) {
        if let Some(anchor) = remote_team_target(admin, db, head_commit, rev)? {
            anchors.push(anchor);
        }
    }
    Ok(anchors)
}

fn remote_team_target(
    admin: &Admin,
    db: &mut Batch<'_>,
    head_commit: Option<ObjectId>,
    remote: Revision,
) -> FenceResult<Option<AnchoredRemote>> {
    let remote_ref = remote.canonical.ok_or_else(|| corrupt("missing remote ref name"))?;
    let remote_oid = db.peel(remote.oid)?;
    let remote_policy = read_commit_policy_tree(db, remote_oid)?;
    let remote_cfg = policy_meta(db, &remote_policy)?;
    if !remote_cfg.as_ref().is_some_and(|c| c.mode == AuthorityMode::Team) {
        return Ok(None);
    }
    if let Some(t) = remote_cfg.as_ref().and_then(|c| c.target.as_deref())
        && !target::is_place_of_head(t)
        && let Some(rev) = admin.try_resolve(t)?
        && let Some(full_ref) = rev.canonical
        && full_ref.starts_with("refs/remotes/")
    {
        let commit = db.peel(rev.oid)?;
        if Some(commit) != head_commit {
            return Ok(Some(AnchoredRemote { ref_name: full_ref, oid: commit }));
        }
    }
    Ok(Some(AnchoredRemote { ref_name: remote_ref, oid: remote_oid }))
}

fn resolve_target_commit(admin: &Admin, db: &mut Batch<'_>, preferred: Option<&str>) -> FenceResult<Option<ObjectId>> {
    if let Some(t) = preferred {
        return admin.try_resolve(t)?.map(|rev| db.peel(rev.oid)).transpose();
    }
    // In full, so that a tag of that name does not hide the branch.
    for cand in [ORIGIN_HEAD, "refs/heads/main", "refs/heads/master"] {
        if let Some(rev) = admin.try_resolve(cand)? { return Ok(Some(db.peel(rev.oid)?)); }
    }
    Ok(None)
}

/// Whether these files are a policy, and whether the law reads it.
fn is_policy(db: &mut Batch<'_>, policy: &BTreeMap<String, PolicyEntry>) -> FenceResult<(bool, bool)> {
    let law = match policy.get(CONFIG_REL) {
        Some(entry) => {
            let raw = db.get(parse_oid(&entry.oid)?, ObjKind::Blob)?;
            law::takes(&BTreeMap::from([(CONFIG_REL.to_owned(), raw)]))
        }
        None => false,
    };
    Ok((law || policy.contains_key(BASELINE_REL), law))
}

/// A commit to compare with, and the policy it holds.
struct Protected { base: ObjectId, policy: BTreeMap<String, PolicyEntry> }

fn policy_meta(db: &mut Batch<'_>, policy: &BTreeMap<String, PolicyEntry>) -> FenceResult<Option<ParsedConfigMeta>> {
    let Some(entry) = policy.get(CONFIG_REL) else {
        return Ok(policy.contains_key(BASELINE_REL).then(ParsedConfigMeta::of_no_config));
    };
    let oid = parse_oid(&entry.oid)?;
    parse_config_meta(&db.get(oid, ObjKind::Blob)?).map(Some)
}

/// The common commit of `tip` and HEAD. Work that others merged into the target since then is not a change here.
/// Until the first policy is merged, the one of HEAD counts, as in CI.
fn protected_by(
    database: &Database, db: &mut Batch<'_>, tip: ObjectId, head: ObjectId, own: &BTreeMap<String, PolicyEntry>,
) -> FenceResult<Protected> {
    // With several common commits, each of them is older than the work on this branch, so any of them hides nothing.
    let bases = Ancestry::new(database, tip).bases(head)?;
    let &base = bases.first().ok_or_else(|| {
        bad_policy("goodfence-policy-target", "no common commit with the protected target: merge it into this branch")
    })?;
    let policy = read_commit_policy_tree(db, base)?;
    let meta = policy_meta(db, &policy)?;
    if meta.is_none() && policy.is_empty() && read_commit_policy_tree(db, tip)?.is_empty() {
        return Ok(Protected { base, policy: own.clone() });
    }
    let Some(meta) = meta else {
        return Err(bad_policy("goodfence-policy-unmerged",
            "this branch starts before the policy was on the protected target: merge the policy, or the target into this branch"));
    };
    if meta.mode != AuthorityMode::Team {
        return Err(bad_policy("goodfence-policy-local", "the policy on the protected target is not a team policy"));
    }
    Ok(Protected { base, policy })
}

fn committed_changes(head: &BTreeMap<String, PolicyEntry>, base: &BTreeMap<String, PolicyEntry>) -> Vec<PolicyChange> {
    POLICY_FILES.into_iter().filter(|path| head.get(*path) != base.get(*path))
        .map(|path| PolicyChange { path: path.into(), how: COMMITTED }).collect()
}

/// Whether Git would store this file as `id`. It may have written the file with other line ends. If nobody can say what it
/// would store, it is something else.
fn would_be(admin: &Admin, db: &mut Batch<'_>, index: Option<&Index>, path: &str, bytes: &[u8], id: &str) -> FenceResult<bool> {
    let stored = parse_oid(id)?;
    let oid = gix_object::compute_hash(admin.cfg.hash, ObjKind::Blob, bytes).map_err(|_| corrupt("blob hash failed"))?;
    Ok(oid == stored || index.is_some_and(|index| git::status::would_store(admin, db, index, path, bytes).is_ok_and(|id| id == stored)))
}

/// Index and working tree against HEAD.
fn uncommitted_changes(
    head: &BTreeMap<String, PolicyEntry>, live: &BTreeMap<String, LivePolicyFile>, index: Option<&Index>, admin: &Admin, db: &mut Batch<'_>,
) -> FenceResult<Vec<PolicyChange>> {
    let cfg = &admin.cfg;
    let mut changes = Vec::new();
    let mut add = |path: &str, how| changes.push(PolicyChange { path: path.into(), how });
    let mut staged = BTreeMap::new();
    for (path, leaf) in index.iter().flat_map(|index| &index.files) {
        let lower = path.to_ascii_lowercase();
        if lower.strip_prefix(".goodfence/").is_some_and(|rest| POLICY_BASENAMES.contains(&rest)) {
            if POLICY_FILES.contains(&path.as_str()) {
                staged.insert(path.as_str(), PolicyEntry { mode: leaf.mode, oid: leaf.oid.clone() });
            } else {
                add(path, RENAMED);
            }
        }
    }
    for path in POLICY_FILES {
        let committed = head.get(path);
        if index.is_some() && staged.get(path) != committed { add(path, STAGED); }
        match (committed, live.get(path)) {
            (None, None) => {}
            (Some(_), None) => add(path, MISSING),
            (None, Some(_)) => add(path, ADDED),
            (Some(want), Some(file)) => {
                if !would_be(admin, db, index, path, &file.bytes, &want.oid)? { add(path, EDITED); }
                if cfg.filemode && file.mode != want.mode { add(path, MODE); }
            }
        }
    }
    Ok(changes)
}

/// Inspect the repository of `probe`, or the next one above it that uses goodfence, and build a verified
/// before/after `AuthoritySnapshot`. A repository that cannot be read only counts if something in it says so.
pub(super) fn inspect_and_snapshot(probe: &Path, report: impl FnOnce(&[String])) -> FenceResult<RepoInspection> {
    crate::failpoints::hit("stop_inspect");
    // A relative path such as `.` ends before the folders above it, and a link hides those of the place that it names.
    // The commits of a repository there may hold a policy that the disk has lost.
    let says_so = |dir: &Path| git::belonging::has_traces(dir) || git::belonging::is_top(dir) && !matches!(inspect_used(dir, |_| {}), Ok(None));
    let is_used = || [std::path::absolute(probe), probe.canonicalize()].iter().flatten().any(|path| path.ancestors().any(says_so));
    let mut next = match discover_git_toplevel(probe) {
        Err(e) if !SEARCH_ENDED.contains(&e.code) && !is_used() => None,
        found => found?,
    };
    let mut answer = RepoInspection::NotGitRepo;
    let mut report = Some(report);
    while let Some(toplevel) = next {
        match inspect_used(&toplevel, |warnings| if let Some(report) = report.take() { report(warnings) })? {
            Some(found) => return Ok(RepoInspection::Attached(Box::new(found))),
            None => answer = RepoInspection::Unattached,
        }
        next = git::belonging::enclosing(&toplevel);
    }
    Ok(answer)
}

/// The repository at `toplevel` if goodfence is in use there. If it cannot be read, something in it must say so: a policy
/// that was found before the error, an error about one, or what is left of one.
pub(super) fn inspect_used(toplevel: &Path, report: impl FnOnce(&[String])) -> FenceResult<Option<AttachedRepo>> {
    let mut attached = false;
    match inspect_repository(toplevel.to_path_buf(), report, &mut attached) {
        Ok(RepoInspection::Attached(found)) => Ok(Some(*found)),
        Err(e) if attached || e.kind == ErrorKind::UnsafeAcl => Err(e),
        Err(e) if ["policy", "marker", "baseline", "target"].iter().any(|part| e.code.starts_with(&format!("goodfence-{part}-")))
            || git::belonging::has_traces(toplevel) => Err(e),
        _ => Ok(None),
    }
}

/// A changed policy does not end the inspection: it is listed, and the tree is judged with the policy of the protected
/// base. An error is a repository in which nothing can be judged.
/// `attached` says whether goodfence is in use, also beside an error that came later.
fn inspect_repository(toplevel: PathBuf, report: impl FnOnce(&[String]), attached: &mut bool) -> FenceResult<RepoInspection> {
    let custody = Custody::of(Role::Stop);
    let (admin, acls) = match Admin::open_unvetted_of(&toplevel, Owner::Own, custody) {
        Ok(admin) => {
            let acls = custody::acl::hook_acls(&admin.root);
            (admin, acls)
        }
        // A deleted policy may survive only in HEAD or the protected branch. A read-only
        // inspection can establish that Stop applies, but can never clear the refusal.
        Err(e) if e.kind == ErrorKind::UnsafeAcl && !git::belonging::has_traces(&toplevel) => {
            match Admin::open_unvetted(&toplevel) {
                Ok(admin) => (admin, Err(e)),
                Err(_) => return Err(e),
            }
        }
        Err(e) => return Err(e),
    };
    if let Ok(found) = &acls && !found.warnings.is_empty() { report(&found.warnings); }
    let cfg = &admin.cfg;
    let database = Database::load(&admin.common, cfg.hash)?;
    let mut db = database.batch();
    let marker = read_marker(&admin, custody)?;
    // What it says is a matter of the check. Here it only means that somebody judges by a policy.
    let own = Own::read_for(&admin, custody)?;
    let is_accepted = own.as_ref().is_some_and(|own| own.accepted().is_ok());
    let own = own.is_some();
    let (live_files, odd) = read_live_policy_files(&admin.root)?;

    let head_commit = match admin.try_resolve("HEAD")? {
        Some(rev) => Some(db.peel(rev.oid)?),
        None if is_unborn_head(&admin)? => None,
        None => return Err(bad_policy("goodfence-git-head", "missing or invalid HEAD")),
    };
    // An unusable policy in HEAD or on disk only ends the inspection if no protected policy can stand in for it.
    let (head_policy, mut head_error) = match head_commit.map(|oid| read_commit_policy_tree(&mut db, oid)) {
        None => (BTreeMap::new(), None),
        Some(Ok(policy)) => (policy, None),
        Some(Err(e)) if e.kind == ErrorKind::UnsafeConfig => (BTreeMap::new(), Some(e)),
        Some(Err(e)) => return Err(e),
    };
    let head_cfg = match policy_meta(&mut db, &head_policy) {
        Ok(meta) => meta,
        Err(e) if matches!(e.code, "goodfence-baseline-invalid" | NEWER) => { head_error = Some(e); None }
        Err(e) => return Err(e),
    };
    let live_cfg = match live_files.get(CONFIG_REL) {
        Some(file) => Some(parse_config_meta(&file.bytes)),
        None => live_files.contains_key(BASELINE_REL).then(|| Ok(ParsedConfigMeta::of_no_config())),
    };
    let live_law = live_files.get(CONFIG_REL).is_some_and(|file| law::takes(&BTreeMap::from([(CONFIG_REL.to_owned(), file.bytes.clone())])));
    let live_team = matches!(&live_cfg, Some(Ok(c)) if c.mode == AuthorityMode::Team);
    let is_local = matches!(&live_cfg, Some(Ok(c)) if c.mode == AuthorityMode::Local);
    // Where the owner accepted a policy for this clone, the check says what to do about the other one.
    let live_target = match &live_cfg { Some(Ok(c)) => c.target.clone(), _ => None };
    let mut anchors = anchored_remote_teams(&admin, &mut db, head_commit)?;

    *attached = marker.is_some()
        || own
        || !odd.is_empty()
        || live_files.contains_key(BASELINE_REL)
        || head_policy.contains_key(BASELINE_REL)
        || head_error.is_some()
        || head_cfg.as_ref().is_some_and(|c| c.mode == AuthorityMode::Team)
        || live_team
        || matches!(live_cfg, Some(Err(_)))
        || !anchors.is_empty();
    if !*attached {
        // HEAD names no other commit, so it says nothing about where a policy could be.
        let named = live_target.as_deref().filter(|t| !target::is_place_of_head(t));
        let tip = resolve_target_commit(&admin, &mut db, named)?;
        if let Some(spec) = named && tip.is_none() {
            return Err(bad_policy("goodfence-policy-target", format!("cannot resolve authority target `{spec}`")));
        }
        if let Some(tip) = tip && Some(tip) != head_commit {
            let policy = read_commit_policy_tree(&mut db, tip)?;
            *attached = is_policy(&mut db, &policy)?.0;
        }
    }
    // The change may have deleted the policy, made it a local one, or named another target.
    let own_target = head_cfg.as_ref().filter(|c| c.mode == AuthorityMode::Team).and_then(|c| c.target.as_deref());
    let is_itself = match (own_target, head_commit) {
        (Some(spec), Some(head)) => target::is_itself(&admin, &database, spec, head)?,
        _ => false,
    };
    let mut is_moved = false;
    // A branch of the remote at HEAD is the change itself, and says nothing about the rules before it.
    if let Some(head) = head_commit && anchors.iter().all(|anchor| anchor.oid == head)
        && let Some((ref_name, oid)) = target::old_target(&admin, &database, head)?
    {
        anchors.push(AnchoredRemote { ref_name, oid });
        (*attached, is_moved) = (true, own_target.is_some());
    }
    if !*attached {
        database.recheck(&admin.common)?;
        return Ok(RepoInspection::Unattached);
    }
    let warnings = acls?.warnings;
    admin.vet()?;

    let Some(head_oid) = head_commit else { return Err(bad_policy("goodfence-git-head", "missing HEAD commit")); };
    let marker_team_target = marker.as_ref().filter(|m| m.mode == AuthorityMode::Team).and_then(|m| m.target.clone());
    let head_is_team = head_cfg.as_ref().is_some_and(|c| c.mode == AuthorityMode::Team);

    if !head_is_team && anchors.is_empty() && marker_team_target.is_none() {
        // Nothing protects a policy here. Local mode is judged by the check itself.
        if let Some(e) = head_error { return Err(e); }
        // The check names the mistake, and goes on with the policy that the owner accepted.
        if let Some(Err(e)) = live_cfg && !own { return Err(e); }
        if let Some(change) = odd.first() {
            return Err(bad_policy("goodfence-policy-alias", format!("`{}` is {}", change.path, change.how)));
        }
        if live_team && !own { return Err(bad_policy("goodfence-policy-uncommitted", "uncommitted team policy")); }
        if !live_files.contains_key(BASELINE_REL) && !live_law && !own {
            return Err(bad_policy("goodfence-policy-missing", crate::authority::no_baseline(live_files.contains_key(CONFIG_REL), is_local)));
        }
        let index = Index::load(&admin.git, cfg.hash, true)?;
        let pref = live_target.as_deref().or_else(|| head_cfg.as_ref().and_then(|c| c.target.as_deref()));
        if let Some(t) = pref && resolve_target_commit(&admin, &mut db, Some(t))?.is_none() {
            return Err(bad_policy("goodfence-policy-target", format!("cannot resolve authority target `{t}`")));
        }
        database.recheck(&admin.common)?;
        return Ok(RepoInspection::Attached(Box::new(AttachedRepo {
            toplevel,
            unjudged: None,
            compare: None,
            target_is_local: false,
            compared: None,
            fetched: false,
            snapshot: AuthoritySnapshot {
                warnings, mode: AuthorityMode::Local, head_oid: head_oid.to_string(), base_oid: None, marker,
                policy_changes: Vec::new(), law: live_law, policy_gone: false, policy_files: BTreeMap::new(), config_digest: admin.config_digest, index_digest: index.digest,
            },
            admin,
        })));
    }

    // --- Team policy authority ---
    // The first reason why the rest cannot be judged. A changed policy is reported all the same.
    let mut unjudged = head_error.into_iter().chain(live_cfg.and_then(Result::err)).find(|e| e.code == NEWER);
    let mut tips = Vec::new();
    let measure = target::measure(&admin, &database, head_oid)?;
    let team_spec = if head_is_team { head_cfg.as_ref().and_then(|c| c.target.clone()) } else { None };
    let named = match team_spec.as_deref() {
        None => None,
        Some(spec) if is_itself => {
            unjudged = Some(bad_policy("goodfence-policy-target", target::self_referential(spec).message));
            None
        }
        // A person has to look at the new target first, so the old one is compared.
        Some(_) if is_moved => None,
        Some(spec) => admin.try_resolve(spec)?.or_else(|| {
            unjudged = Some(bad_policy("goodfence-policy-target", format!("cannot resolve protected team target `{spec}`")));
            None
        }),
    };
    if let Some(rev) = &named { tips.push(db.peel(rev.oid)?); }
    if let Some(spec) = marker_team_target.as_deref() {
        let bound = if target::is_place_of_head(spec) { None } else { admin.try_resolve(spec)? };
        let matches = bound.as_ref().is_some_and(|marked| match &named {
            Some(rev) => (marked.canonical.is_some() && marked.canonical == rev.canonical)
                || (team_spec.as_deref() == Some(spec) && marked.oid == rev.oid),
            None if head_is_team || !anchors.is_empty() => anchors.iter().any(|a| marked.canonical.as_deref() == Some(a.ref_name.as_str())),
            None => true,
        });
        if !matches {
            unjudged.get_or_insert_with(|| bad_policy("goodfence-marker-target", "cannot bind team attachment to protected team policy"));
        } else if tips.is_empty() && anchors.is_empty() && let Some(marked) = bound {
            tips.push(db.peel(marked.oid)?);
        }
    }
    tips.extend(anchors.iter().map(|anchor| anchor.oid));
    if tips.is_empty() && team_spec.is_none() && let Some(default) = admin.try_resolve(ORIGIN_HEAD)? {
        let tip = db.peel(default.oid)?;
        if read_commit_policy_tree(&mut db, tip)?.is_empty() { tips.push(tip); }
    }
    let fetched = matches!(measure, Measure::Remote { .. });
    if let Measure::Remote { commit, .. } = measure {
        (tips, unjudged) = (vec![commit], unjudged.filter(|e| e.code == NEWER));
    }
    if tips.is_empty() && unjudged.is_none() {
        unjudged = Some(bad_policy("goodfence-policy-target", "cannot resolve protected team target: configure target or origin/HEAD"));
    }

    let mut changes = odd;
    let mut base = None;
    let mut law = live_law || is_policy(&mut db, &head_policy)?.1;
    let (mut on_target, mut ended_by_owner) = (false, false);
    let mut before = None;
    for tip in tips {
        match protected_by(&database, &mut db, tip, head_oid, &head_policy) {
            Ok(found) => {
                law |= is_policy(&mut db, &found.policy)?.1;
                let stands = !read_commit_policy_tree(&mut db, tip)?.is_empty();
                on_target |= stands;
                ended_by_owner |= !stands && !read_commit_policy_tree(&mut db, found.base)?.is_empty();
                let differs = committed_changes(&head_policy, &found.policy);
                // The config that names its own target may be the change, and a ref can be moved to HEAD. So the first
                // target whose policy differs goes before those that agree with this branch.
                if base.is_none_or(|(_, agrees, _)| agrees && !differs.is_empty()) {
                    base = Some((found.base, differs.is_empty(), tip));
                    before = Some(found.policy);
                }
                changes.extend(differs);
            }
            Err(e) => { unjudged.get_or_insert(e); }
        }
    }
    // A remote branch protects the policy, whatever the changed config names as its target. Without a change, the rules there
    // name the branch of this work too, such as `main` for work on `main`.
    if base.is_some() && unjudged.as_ref().is_some_and(|e| e.code == "goodfence-policy-target") && (is_itself || !changes.is_empty()) {
        unjudged = None;
    }
    let index = match Index::load(&admin.git, cfg.hash, true) {
        Ok(index) => Some(index),
        Err(e) => { unjudged.get_or_insert(e); None }
    };
    // A file without a word is no policy either, and one that only this clone has is none for the others. That holds for the
    // commit, the index and the disk: what is lost in one of them comes back from there.
    let counts = |bytes: &[u8]| {
        let is_empty = str::from_utf8(bytes).is_ok_and(|text| text.parse::<toml::Table>().is_ok_and(|table| table.is_empty()));
        !is_empty && (is_accepted || !parse_config_meta(bytes).is_ok_and(|config| config.mode == AuthorityMode::Local))
    };
    let ids = |policy: &BTreeMap<String, PolicyEntry>| -> BTreeMap<String, String> {
        policy.iter().map(|(path, entry)| (path.clone(), entry.oid.clone())).collect()
    };
    let mut read = |ids: &BTreeMap<String, String>| -> Option<Sources> {
        ids.iter().map(|(path, id)| Some((path.clone(), db.get(parse_oid(id).ok()?, ObjKind::Blob).ok()?))).collect()
    };
    let committed = ids(&head_policy);
    let staged: Option<BTreeMap<String, String>> = index.as_ref().map(|index| {
        POLICY_FILES.iter().filter_map(|path| Some(((*path).to_owned(), index.files.get(*path)?.oid.clone()))).collect()
    });
    let target = before.map(|policy| ids(&policy));
    let live: Sources = live_files.iter().map(|(path, file)| (path.clone(), file.bytes.clone())).collect();
    // The check judges the policy on the disk, so each stored one has to be that or the one of the target. Only version 2 says
    // everything in one file, so only there rules can be compared: no looser than one of the two is enough.
    let is_new = |policy: &Sources| policy.is_empty() || policy.len() == 1 && law::takes(policy);
    let mut stored = [Some(&committed), staged.as_ref(), target.as_ref()].into_iter().flatten();
    let all_new = is_new(&live) && stored.all(|ids| read(ids).is_some_and(|policy| is_new(&policy)));
    let rules = |policy: &Sources| law::policy2::read(policy).ok().flatten();
    let sides = [target.as_ref().and_then(&mut read), Some(live.clone())].map(|policy| rules(&policy.filter(|_| all_new)?));
    let mut is_stored = |ids: &BTreeMap<String, String>| {
        let Some(policy) = read(ids).filter(|policy| policy.get(CONFIG_REL).is_some_and(|bytes| counts(bytes))) else {
            // Where the target is not known, nobody can say that these files are gone from it.
            return target.as_ref().is_none_or(|target| target == ids);
        };
        let is_as_strict = |than: &Rules| rules(&policy).is_some_and(|stored| law::policy2::loosened(than, &stored).is_ok_and(|found| found.is_empty()));
        let is_on_disk = || ids.keys().eq(live.keys()) && ids.iter().all(|(path, id)| {
            would_be(&admin, &mut database.batch(), index.as_ref(), path, &live[path], id).unwrap_or(false)
        });
        target.as_ref().is_none_or(|target| target == ids) || sides.iter().flatten().any(is_as_strict) || is_on_disk()
    };
    let is_kept = live.get(CONFIG_REL).is_some_and(|bytes| counts(bytes))
        && is_stored(&committed)
        && staged.as_ref().is_none_or(&mut is_stored);
    let policy_gone = !is_kept && (on_target || !head_policy.is_empty() && !ended_by_owner);
    changes.extend(uncommitted_changes(&head_policy, &live_files, index.as_ref(), &admin, &mut db)?);
    let mut paths = std::collections::BTreeSet::new();
    changes.retain(|change| paths.insert(change.path.clone()));
    database.recheck(&admin.common)?;
    let compare = base.map(|(id, _, tip)| if law || changes.is_empty() { tip } else { id }.to_string());
    let is_here = |rev: &Revision| rev.canonical.as_deref().is_none_or(|name| target::is_here(&admin, name));
    let target_is_local = anchors.is_empty() && named.as_ref().is_some_and(is_here);
    Ok(RepoInspection::Attached(Box::new(AttachedRepo {
        toplevel,
        unjudged,
        compare,
        target_is_local,
        // What is wrong with the target is said above.
        fetched,
        compared: target::told(&admin, &database, head_oid, base.map(|(.., tip)| tip)).ok().flatten(),
        snapshot: AuthoritySnapshot {
            warnings, mode: AuthorityMode::Team, head_oid: head_oid.to_string(),
            base_oid: base.map(|(id, ..)| id.to_string()), marker,
            policy_changes: changes, law, policy_gone, policy_files: head_policy, config_digest: admin.config_digest,
            index_digest: index.map(|i| i.digest).unwrap_or_default(),
        },
        admin,
    })))
}

/// The same judgement against `first`, an earlier base: the common commit with HEAD, and what the policy changed since.
pub(super) fn since_base(att: &AttachedRepo, first: &str) -> FenceResult<(String, Vec<PolicyChange>)> {
    let database = Database::load(&att.admin.common, att.admin.cfg.hash)?;
    let mut db = database.batch();
    let head = parse_oid(&att.snapshot.head_oid)?;
    let found = protected_by(&database, &mut db, parse_oid(first)?, head, &att.snapshot.policy_files)?;
    Ok((found.base.to_string(), committed_changes(&att.snapshot.policy_files, &found.policy)))
}

/// Re-verify authority after child check finishes to detect mid-check mutation/churn.
pub fn verify_unchanged(toplevel: &Path, expected: &AuthoritySnapshot) -> FenceResult<()> {
    match inspect_and_snapshot(toplevel, |_| {})? {
        RepoInspection::Attached(att) if &att.snapshot == expected => Ok(()),
        _ => Err(err(ErrorKind::ConcurrentChurn, "goodfence-policy-churn", "team authority changed during check")),
    }
}

#[cfg(test)]
mod line_end_tests {
    use super::*;
    use crate::stop::ng_t_tests::{TempDirGuard, git_ok, init_team_repo};

    /// What differs from HEAD, without the look at the rights of the folders above. So it also runs where Stop refuses them.
    fn edited(repo: &Path) -> Vec<String> {
        let admin = Admin::open_unvetted(repo).unwrap();
        let database = Database::load(&admin.common, admin.cfg.hash).unwrap();
        let mut db = database.batch();
        let head = db.peel(admin.try_resolve("HEAD").unwrap().unwrap().oid).unwrap();
        let policy = read_commit_policy_tree(&mut db, head).unwrap();
        let (live, odd) = read_live_policy_files(&admin.root).unwrap();
        assert!(odd.is_empty() && live.len() == POLICY_FILES.len());
        let index = Index::load(&admin.git, admin.cfg.hash, true).unwrap();
        let changes = uncommitted_changes(&policy, &live, Some(&index), &admin, &mut db).unwrap();
        changes.into_iter().map(|change| format!("{} {}", change.path, change.how)).collect()
    }

    #[test]
    fn only_what_git_would_store_is_compared() {
        let tmp = TempDirGuard::new("line_ends");
        let repo = init_team_repo(&tmp.path);
        let config = repo.join(CONFIG_REL);
        for setting in ["core.autocrlf", "core.eol"] {
            if setting == "core.eol" {
                git_ok(&repo, &["config", "core.autocrlf", "false"]);
                std::fs::write(repo.join(".git/info/attributes"), "* text\n").unwrap();
            }
            git_ok(&repo, &["config", setting, if setting == "core.eol" { "crlf" } else { "true" }]);
            std::fs::remove_dir_all(repo.join(".goodfence")).unwrap();
            git_ok(&repo, &["checkout", "--", "."]);
            let lines = std::fs::read_to_string(&config).unwrap();
            assert!(lines.contains("\r\n"), "{setting}");
            git_ok(&repo, &["diff", "--quiet"]);
            assert!(edited(&repo).is_empty(), "{setting}: {:?}", edited(&repo));
            for body in [lines.replace("team", "local"), lines.replacen("\r\n", "\r\r\n", 1), format!("{lines}\r")] {
                std::fs::write(&config, &body).unwrap();
                assert_eq!(edited(&repo), [format!("{CONFIG_REL} {EDITED}")], "{setting}: {body:?}");
            }
            std::fs::write(&config, &lines).unwrap();
        }
        std::fs::remove_file(repo.join(".git/info/attributes")).unwrap();
        assert_eq!(edited(&repo).len(), POLICY_FILES.len(), "without a setting every byte counts");
    }
}

#[cfg(test)]
mod remote_tests {
    use super::{CONFIG_REL, ORIGIN_HEAD, RepoInspection, inspect_and_snapshot};
    use crate::stop::ng_t_tests::{TempDirGuard, git_ok, init_team_repo};

    /// The change names another branch, and `origin` is an old copy of the project.
    #[test]
    fn a_check_a_stop_and_a_push_ask_one_function_under_schema_2() {
        use crate::check::target::{Measure, measure};
        use crate::git::{admin::Admin, pack::Database};
        use crate::prepush::{plan, refs};
        let tmp = TempDirGuard::new("one_target");
        let repo = init_team_repo(&tmp.path);
        let policy = |target: &str, refs: &[&str]| {
            std::fs::write(repo.join(CONFIG_REL), format!("schema = 2\nmode = \"team\"\ntarget = \"{target}\"\n")).unwrap();
            git_ok(&repo, &["commit", "-qam", target]);
            refs.iter().for_each(|name| git_ok(&repo, &["update-ref", name, "HEAD"]));
        };
        policy("origin/main", &["refs/remotes/origin/main"]);
        policy("upstream/main", &["refs/remotes/upstream/main"]);
        policy("origin/lax", &["refs/remotes/origin/lax"]);
        for name in ["origin", "upstream"] {
            git_ok(&repo, &["config", &format!("remote.{name}.url"), "../elsewhere.git"]);
        }
        let admin = Admin::open(&repo).unwrap();
        let db = Database::load(&admin.common, admin.cfg.hash).unwrap();
        let tip = |name: &str| admin.resolve(name).unwrap().oid;
        let expected = tip("refs/remotes/upstream/main");
        let head = tip("HEAD");
        assert_eq!(measure(&admin, &db, head).unwrap(), Measure::Remote { name: "refs/remotes/upstream/main".into(), commit: expected });

        match inspect_and_snapshot(&repo, |_| {}) {
            Ok(RepoInspection::Attached(att)) => assert_eq!(att.snapshot.base_oid, Some(expected.to_string()), "stop"),
            // Until the law can judge this schema, the hook refuses it.
            found => assert_eq!((crate::law::READY, found.err().map(|err| err.code)), (false, Some(super::NEWER)), "stop"),
        }

        let push = [refs::RefUpdate { new: head, remote: b"refs/heads/work".to_vec(), old: None, change: refs::Change::Create }];
        let (commits, _) = plan::objects(&db, &push).unwrap();
        let found = plan::attachment(&admin, &db, &push, &commits, Some("origin")).unwrap().unwrap();
        assert_eq!(tip(&found.target.tracking()), expected, "push");
    }

    #[test]
    fn direct_origin_head_at_head_still_checks_origin_main() {
        let tmp = TempDirGuard::new("direct_origin_head");
        let repo = init_team_repo(&tmp.path);
        git_ok(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        std::fs::write(repo.join(CONFIG_REL), "schema = 1\nmode = \"team\"\n").unwrap();
        git_ok(&repo, &["commit", "-am", "change team policy"]);
        git_ok(&repo, &["update-ref", ORIGIN_HEAD, "HEAD"]);

        let Ok(RepoInspection::Attached(att)) = inspect_and_snapshot(&repo, |_| {}) else { panic!("origin/main policy drift") };
        let changed: Vec<_> = att.snapshot.policy_changes.iter().map(|c| (c.path.as_str(), c.how)).collect();
        assert_eq!(changed, [(CONFIG_REL, super::COMMITTED)]);
        assert_ne!(att.snapshot.base_oid.as_ref(), Some(&att.snapshot.head_oid), "the unchanged origin/main is the base");

        git_ok(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        let Ok(RepoInspection::Attached(att)) = inspect_and_snapshot(&repo, |_| {}) else { panic!("attached") };
        assert!(att.unjudged.is_none() && att.snapshot.policy_changes.is_empty());
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::discover_git_toplevel;
    use crate::stop::ng_t_tests::{TempDirGuard, init_team_repo};
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    fn linked_ceiling(base: &Path, repo: &Path) {
        let real = repo.join("real");
        fs::create_dir_all(real.join("sticky/sub")).unwrap();
        fs::create_dir(real.join("normal")).unwrap();
        fs::set_permissions(real.join("sticky"), fs::Permissions::from_mode(0o1777)).unwrap();
        symlink(real, base.join("out_link")).unwrap();
    }

    #[test]
    fn sticky_probe_checks_the_real_repository_above_a_symlink() {
        let tmp = TempDirGuard::new("linked_repo");
        let repo = init_team_repo(&tmp.path);
        linked_ceiling(&tmp.path, &repo);
        fs::write(repo.join("real/sticky/sub/file"), "tracked").unwrap();
        for path in [repo.join("real/sticky/sub"), tmp.path.join("out_link/sticky/sub")] {
            for probe in [path.clone(), path.join("file")] {
                assert_eq!(discover_git_toplevel(&probe).unwrap_err().code, "goodfence-discover-sticky");
            }
        }
    }

    #[test]
    fn sticky_probe_refuses_symlink_even_without_an_outer_marker() {
        let tmp = TempDirGuard::new("linked_no_repo");
        linked_ceiling(&tmp.path, &tmp.path);
        fs::write(tmp.path.join("real/sticky/.git"), "planted").unwrap();
        assert_eq!(discover_git_toplevel(&tmp.path.join("real/sticky/sub")).unwrap(), None);
        for suffix in ["normal", "sticky/sub", ""] {
            let path = tmp.path.join("out_link").join(suffix);
            assert_eq!(discover_git_toplevel(&path).unwrap_err().code, "goodfence-acl-symlink");
        }
        // A local marker must not short-circuit the ancestor check either.
        fs::create_dir(tmp.path.join("real/normal/.git")).unwrap();
        assert!(discover_git_toplevel(&tmp.path.join("out_link/normal")).is_err());
    }
}
