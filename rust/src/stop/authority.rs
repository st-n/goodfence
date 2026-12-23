#![forbid(unsafe_code)]

//! Native zero-spawn Git discovery, attachment inspection, and 4-file Team Policy Authority (Wave 2 Lane T).

use super::display::display_name;
use crate::authority::refuse_newer;
use crate::custody;
use crate::git::admin::{Admin, ORIGIN_HEAD, Revision};
use crate::git::index::Index;
use crate::git::{self, Dir, pack::{Batch, Database}};
use crate::supervisor::parse_strict_json;
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult};
use gix_hash::{Kind as HashKind, ObjectId};
use gix_object::Kind as ObjKind;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const CONFIG_REL: &str = ".goodfence/config.toml";
pub const BASELINE_REL: &str = ".goodfence/baseline.toml";
pub const VARIANTS_REL: &str = ".goodfence/variants.toml";
pub const WAIVERS_REL: &str = ".goodfence/waivers.toml";
pub const MARKER_REL: &str = "goodfence-attached.json";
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
    pub target_oid: Option<String>,
    pub marker: Option<AttachmentMarker>,
    pub policy_files: BTreeMap<String, PolicyEntry>,
    pub config_digest: [u8; 32],
    pub index_digest: [u8; 32],
}

pub(crate) struct AttachedRepo {
    pub toplevel: PathBuf,
    pub admin: Admin,
    pub snapshot: AuthoritySnapshot,
}
pub(crate) enum RepoInspection { NotGitRepo, Unattached, Attached(Box<AttachedRepo>) }

fn discovery_error(e: std::io::Error) -> FenceError {
    err(ErrorKind::IoRefusal, "goodfence-discover", e.to_string())
}

/// Check the supplied path and, if different, the ancestry it resolves to.
/// A sticky ceiling on either path must never hide an enclosing repository.
pub fn discover_git_toplevel(probe: &Path) -> FenceResult<Option<PathBuf>> {
    git::admin::local(probe)?;
    let abs = std::path::absolute(probe).map_err(discovery_error)?;
    // A trailing slash would make lstat follow a final directory symlink.
    #[cfg(unix)]
    let abs: PathBuf = abs.components().collect();
    let start = if abs.symlink_metadata().map_err(discovery_error)?.is_file() {
        abs.parent().unwrap_or(&abs)
    } else {
        &abs
    };
    let lexical = discover_ancestors(start);
    #[cfg(unix)]
    {
        let real = start.canonicalize().map_err(discovery_error)?;
        if real != start {
            let resolved = discover_ancestors(&real)?;
            let candidate = lexical?.map(std::fs::canonicalize).transpose().map_err(discovery_error)?;
            if candidate != resolved {
                return Err(err(ErrorKind::CustodyEscape, "goodfence-discover-alias", "inconsistent Git ancestry"));
            }
            return Ok(resolved);
        }
    }
    lexical
}

/// A shared temp directory can contain planted markers. Only a root- or user-owned
/// repository or worktree pointer makes the sticky directory itself a refusal.
#[cfg(unix)]
fn owned_repository(dir: &Path) -> FenceResult<bool> {
    use std::os::unix::fs::MetadataExt;
    let marker = dir.join(".git");
    let st = match marker.symlink_metadata() {
        Ok(st) => st,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(discovery_error(e)),
    };
    if st.uid() != 0 && st.uid() != crate::sys::current_euid() { return Ok(false); }
    if st.is_dir() {
        return match marker.join("HEAD").symlink_metadata() {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(discovery_error(e)),
        };
    }
    if !st.is_file() || st.len() < 8 { return Ok(false); }
    let (file, id) = Dir::open_root(dir)?.open_child_file(".git", None)?;
    let mut prefix = [0; 8];
    if id.volume_id != u128::from(st.dev()) || id.file_id != u128::from(st.ino())
        || file.read_at(0, &mut prefix)? != prefix.len() || file.identity()? != id
    {
        return Err(git::churn());
    }
    Ok(&prefix == b"gitdir: ")
}

fn discover_ancestors(start: &Path) -> FenceResult<Option<PathBuf>> {
    #[cfg(unix)]
    let mut beyond_ceiling = false;
    #[cfg(not(unix))]
    let beyond_ceiling = false;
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
                custody::acl::check_posix_bits(dir, &st, Some(dir))?;
            }
        }
        if nearest.is_some() { continue; }
        match dir.join(".git").symlink_metadata() {
            Ok(_) if beyond_ceiling => return Err(err(
                ErrorKind::UnsafeAcl, "goodfence-discover-sticky", "Git marker above a sticky directory",
            )),
            Ok(_) => nearest = Some(dir.to_path_buf()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(discovery_error(e)),
        }
    }
    Ok(nearest)
}

fn parse_oid(hex: &[u8], hash: HashKind) -> FenceResult<ObjectId> {
    if hex.len() != hash.len_in_bytes() * 2 { return Err(bad_policy("goodfence-git-oid", "invalid Git OID length")); }
    ObjectId::from_hex(hex).map_err(|_| bad_policy("goodfence-git-oid", "invalid Git OID hex"))
}

fn is_head_target_spec(spec: &str) -> bool {
    let s = spec.trim();
    s.eq_ignore_ascii_case("HEAD") || s == "@" || s.eq_ignore_ascii_case("refs/HEAD")
}

fn is_unborn_head(admin: &Admin) -> FenceResult<bool> {
    let Some(raw) = git::optional(&admin.git, "HEAD", 8192)? else { return Ok(false); };
    let line = std::str::from_utf8(&raw).map_err(|_| bad_policy("goodfence-git-ref", "non-UTF-8 HEAD"))?.trim_end_matches(['\r', '\n']);
    Ok(line.starts_with("ref: refs/"))
}

fn read_commit_policy_tree(db: &mut Batch<'_>, commit_oid: ObjectId) -> FenceResult<BTreeMap<String, PolicyEntry>> {
    let commit = db.get(commit_oid, ObjKind::Commit)?;
    let root_tree = gix_object::CommitRefIter::from_bytes(&commit, commit_oid.kind()).tree_id().map_err(|_| corrupt("corrupt commit"))?;
    let root_bytes = db.get(root_tree, ObjKind::Tree)?;
    let mut gf_tree = None;
    for item in gix_object::TreeRefIter::from_bytes(&root_bytes, root_tree.kind()) {
        let e = item.map_err(|_| corrupt("corrupt root tree"))?;
        let name = std::str::from_utf8(e.filename).map_err(|_| bad_policy("goodfence-policy-alias", "non-UTF-8 tree entry"))?;
        if name.eq_ignore_ascii_case(".goodfence") {
            if name != ".goodfence" { return Err(bad_policy("goodfence-policy-alias", format!("case-folding alias `{name}`"))); }
            if !e.mode.is_tree() { return Err(bad_policy("goodfence-policy-alias", "`.goodfence` in tree is not a directory")); }
            gf_tree = Some(e.oid.to_owned());
        }
    }
    let Some(gf_oid) = gf_tree else { return Ok(BTreeMap::new()); };
    let gf_bytes = db.get(gf_oid, ObjKind::Tree)?;
    let mut out = BTreeMap::new();
    for item in gix_object::TreeRefIter::from_bytes(&gf_bytes, gf_oid.kind()) {
        let e = item.map_err(|_| corrupt("corrupt .goodfence tree"))?;
        let name = std::str::from_utf8(e.filename).map_err(|_| bad_policy("goodfence-policy-alias", "non-UTF-8 .goodfence entry"))?;
        let lower = name.to_ascii_lowercase();
        if POLICY_BASENAMES.contains(&lower.as_str()) {
            if name != lower { return Err(bad_policy("goodfence-policy-alias", format!("case-folding policy alias `.goodfence/{name}`"))); }
            let mode = u32::from(e.mode.value());
            if !e.mode.is_blob() || !matches!(mode, 0o100_644 | 0o100_755) {
                return Err(bad_policy("goodfence-policy-alias", format!("invalid policy mode at `.goodfence/{name}`")));
            }
            if name == "config.toml" { refuse_newer(&db.get(e.oid.to_owned(), ObjKind::Blob)?)?; }
            out.insert(format!(".goodfence/{name}"), PolicyEntry { mode, oid: e.oid.to_string() });
        }
    }
    Ok(out)
}

#[derive(Default)]
struct ParsedConfigMeta { mode: Option<AuthorityMode>, target: Option<String> }

fn parse_config_meta(bytes: &[u8]) -> FenceResult<ParsedConfigMeta> {
    refuse_newer(bytes)?;
    let text = std::str::from_utf8(bytes).map_err(|_| bad_policy("goodfence-baseline-invalid", "non-UTF-8 config.toml"))?;
    let val: toml::Value = toml::from_str(text).map_err(|e| bad_policy("goodfence-baseline-invalid", format!("invalid config.toml: {e}")))?;
    let Some(table) = val.as_table() else { return Err(bad_policy("goodfence-baseline-invalid", "config.toml must be a TOML table")); };
    let mode = match table.get("mode") {
        None => None,
        Some(toml::Value::String(s)) if s == "local" => Some(AuthorityMode::Local),
        Some(toml::Value::String(s)) if s == "team" => Some(AuthorityMode::Team),
        _ => return Err(bad_policy("goodfence-baseline-invalid", "invalid mode in .goodfence/config.toml")),
    };
    let target = match table.get("target") {
        None => None,
        Some(toml::Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        _ => return Err(bad_policy("goodfence-baseline-invalid", "invalid target in .goodfence/config.toml")),
    };
    Ok(ParsedConfigMeta { mode, target })
}

fn read_marker(admin: &Admin) -> FenceResult<Option<AttachmentMarker>> {
    let Some(raw) = git::optional(&admin.git, MARKER_REL, 65536)? else { return Ok(None); };
    let Value::Object(map) = parse_strict_json(&raw).map_err(|_| bad_policy("goodfence-marker-invalid", "invalid attachment marker"))? else {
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
    Ok(Some(AttachmentMarker { mode, target }))
}

struct LivePolicyFile { mode: u32, bytes: Vec<u8> }

fn read_live_policy_files(root: &Dir) -> FenceResult<BTreeMap<String, LivePolicyFile>> {
    for e in root.read_dir_entries()? {
        if let Ok(name) = std::str::from_utf8(&e.raw_name) && name.eq_ignore_ascii_case(".goodfence") {
            if name != ".goodfence" { return Err(bad_policy("goodfence-policy-alias", format!("case-folding alias `{name}`"))); }
            if e.kind != EntryKind::Dir { return Err(bad_policy("goodfence-policy-alias", "`.goodfence` must be a regular directory")); }
        }
    }
    let Some(meta) = git::entry(root, ".goodfence")? else { return Ok(BTreeMap::new()); };
    if meta.kind != EntryKind::Dir { return Err(bad_policy("goodfence-policy-alias", "`.goodfence` must be a regular directory")); }
    let gf_dir = root.open_child_dir(".goodfence")?;
    let mut out = BTreeMap::new();
    for e in gf_dir.read_dir_entries()? {
        let Ok(name) = std::str::from_utf8(&e.raw_name) else { continue };
        let lower = name.to_ascii_lowercase();
        if POLICY_BASENAMES.contains(&lower.as_str()) {
            if name != lower { return Err(bad_policy("goodfence-policy-alias", format!("case-folding policy alias `.goodfence/{name}`"))); }
            if e.kind != EntryKind::File { return Err(bad_policy("goodfence-policy-alias", format!("non-regular policy file `.goodfence/{name}`"))); }
            let (bytes, id) = git::read(&gf_dir, name, Some(&e.identity), MAX_POLICY_BYTES)?;
            out.insert(format!(".goodfence/{name}"), LivePolicyFile { mode: id.mode, bytes });
        }
    }
    Ok(out)
}

struct AnchoredRemote {
    ref_name: String,
    via_origin_head: bool,
    oid: ObjectId,
    policy: BTreeMap<String, PolicyEntry>,
}

fn policy_mixed(repo: &Path, head: ObjectId, target: &str, tip: ObjectId, via_origin_head: bool) -> FenceError {
    let name = display_name(&repo.file_name().unwrap_or(repo.as_os_str()).to_string_lossy());
    let mut label = display_name(target.strip_prefix("refs/remotes/").unwrap_or(target));
    let hint = if via_origin_head {
        label = format!("origin/HEAD -> {label}");
        "Pull or rebase, or run 'git remote set-head origin -a' if the default branch moved."
    } else {
        "Check the target and pull or rebase to sync policy."
    };
    bad_policy("goodfence-policy-mixed", format!(
        "goodfence-policy-mixed: repository policy is out of sync in {name} (HEAD {} .goodfence/ differs from {label} {}). {hint}",
        &head.to_string()[..12], &tip.to_string()[..12],
    ))
}

impl AnchoredRemote {
    fn mismatch(&self, repo: &Path, head: ObjectId) -> FenceError {
        policy_mixed(repo, head, &self.ref_name, self.oid, self.via_origin_head)
    }
}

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
    let via_origin_head = remote.via_origin_head;
    let remote_oid = db.peel(remote.oid)?;
    let remote_policy = read_commit_policy_tree(db, remote_oid)?;
    let remote_cfg = match remote_policy.get(CONFIG_REL) {
        Some(e) => Some(parse_config_meta(&db.get(parse_oid(e.oid.as_bytes(), admin.cfg.hash)?, ObjKind::Blob)?)?),
        None => None,
    };
    if !remote_cfg.as_ref().is_some_and(|c| c.mode == Some(AuthorityMode::Team)) {
        return Ok(None);
    }
    if let Some(t) = remote_cfg.as_ref().and_then(|c| c.target.as_deref())
        && !is_head_target_spec(t)
        && let Some(rev) = admin.try_resolve(t)?
        && let Some(full_ref) = rev.canonical
        && full_ref.starts_with("refs/remotes/")
    {
        let commit = db.peel(rev.oid)?;
        if Some(commit) != head_commit {
            let pol = read_commit_policy_tree(db, commit)?;
            return Ok(Some(AnchoredRemote {
                via_origin_head: rev.via_origin_head || (via_origin_head && full_ref == remote_ref),
                ref_name: full_ref, oid: commit, policy: pol,
            }));
        }
    }
    Ok(Some(AnchoredRemote { via_origin_head, ref_name: remote_ref, oid: remote_oid, policy: remote_policy }))
}

fn resolve_target_commit(admin: &Admin, db: &mut Batch<'_>, preferred: Option<&str>) -> FenceResult<Option<ObjectId>> {
    if let Some(t) = preferred {
        return admin.try_resolve(t)?.map(|rev| db.peel(rev.oid)).transpose();
    }
    for cand in [ORIGIN_HEAD, "main", "master"] {
        if let Some(rev) = admin.try_resolve(cand)? { return Ok(Some(db.peel(rev.oid)?)); }
    }
    Ok(None)
}

/// Inspect repository attachment and build a verified before/after `AuthoritySnapshot`.
pub(super) fn inspect_and_snapshot(probe: &Path, report: impl FnOnce(&[String])) -> FenceResult<RepoInspection> {
    crate::failpoints::hit("stop_inspect");
    let Some(toplevel) = discover_git_toplevel(probe)? else { return Ok(RepoInspection::NotGitRepo); };
    let admin = Admin::open(&toplevel)?;
    let warnings = custody::check_host_acls(&admin.root, &[], false)?.warnings;
    if !warnings.is_empty() { report(&warnings); }
    let cfg = &admin.cfg;
    let database = Database::load(&admin.common, cfg.hash)?;
    let mut db = database.batch();
    let (marker, live_files) = (read_marker(&admin)?, read_live_policy_files(&admin.root)?);

    let head_commit = match admin.try_resolve("HEAD")? {
        Some(rev) => Some(db.peel(rev.oid)?),
        None if is_unborn_head(&admin)? => None,
        None => return Err(bad_policy("goodfence-git-head", "missing or invalid HEAD")),
    };
    let head_policy = match head_commit { Some(oid) => read_commit_policy_tree(&mut db, oid)?, None => BTreeMap::new() };
    let live_cfg = live_files.get(CONFIG_REL).map(|f| parse_config_meta(&f.bytes)).transpose()?;
    let anchors = anchored_remote_teams(&admin, &mut db, head_commit)?;

    let mut attached = marker.is_some()
        || live_files.contains_key(BASELINE_REL)
        || head_policy.contains_key(BASELINE_REL)
        || live_cfg.as_ref().is_some_and(|c| c.mode == Some(AuthorityMode::Team))
        || !anchors.is_empty();
    if !attached
        && let Some(tip) = resolve_target_commit(&admin, &mut db, live_cfg.as_ref().and_then(|c| c.target.as_deref()))?
        && Some(tip) != head_commit
        && read_commit_policy_tree(&mut db, tip)?.contains_key(BASELINE_REL)
    {
        attached = true;
    }
    if !attached {
        database.recheck(&admin.common)?;
        return Ok(RepoInspection::Unattached);
    }

    let Some(head_oid) = head_commit else { return Err(bad_policy("goodfence-git-head", "missing HEAD commit")); };
    let head_cfg = match head_policy.get(CONFIG_REL) {
        Some(e) => Some(parse_config_meta(&db.get(parse_oid(e.oid.as_bytes(), cfg.hash)?, ObjKind::Blob)?)?),
        None => None,
    };
    let marker_team_target = marker.as_ref().filter(|m| m.mode == AuthorityMode::Team).and_then(|m| m.target.clone());
    let head_is_team = head_cfg.as_ref().is_some_and(|c| c.mode == Some(AuthorityMode::Team));
    let live_is_team = live_cfg.as_ref().is_some_and(|c| c.mode == Some(AuthorityMode::Team));

    if let Some(rem) = anchors.first() && !head_is_team {
        return Err(rem.mismatch(&toplevel, head_oid));
    }
    if marker_team_target.is_some() && !head_is_team {
        return Err(bad_policy("goodfence-policy-drift", "cannot bind team attachment to protected team policy"));
    }
    if !head_is_team && live_is_team { return Err(bad_policy("goodfence-policy-drift", "uncommitted team policy")); }

    let index = Index::load(&admin.git, cfg.hash)?;
    if !head_is_team {
        let pref = live_cfg.as_ref().and_then(|c| c.target.as_deref()).or_else(|| head_cfg.as_ref().and_then(|c| c.target.as_deref()));
        if let Some(t) = pref && resolve_target_commit(&admin, &mut db, Some(t))?.is_none() {
            return Err(bad_policy("goodfence-policy-target", format!("cannot resolve authority target `{t}`")));
        }
        database.recheck(&admin.common)?;
        return Ok(RepoInspection::Attached(Box::new(AttachedRepo {
            toplevel,
            snapshot: AuthoritySnapshot {
                warnings, mode: AuthorityMode::Local, head_oid: head_oid.to_string(), target_oid: None, marker,
                policy_files: BTreeMap::new(), config_digest: admin.config_digest, index_digest: index.digest,
            },
            admin,
        })));
    }

    // --- Team 4-file policy authority ---
    let cfg_target = head_cfg.as_ref().and_then(|c| c.target.as_deref());
    if cfg_target.is_some_and(is_head_target_spec) {
        return Err(bad_policy("goodfence-policy-target", "protected team target cannot be HEAD"));
    }
    if marker_team_target.as_deref().is_some_and(is_head_target_spec) {
        return Err(bad_policy("goodfence-policy-target", "team attachment target cannot be HEAD"));
    }
    let mut resolve_team_spec = |spec: &str| -> FenceResult<(Option<String>, ObjectId, bool)> {
        let Some(rev) = admin.try_resolve(spec)? else {
            return Err(bad_policy("goodfence-policy-target", format!("cannot resolve protected team target `{spec}`")));
        };
        Ok((rev.canonical, db.peel(rev.oid)?, rev.via_origin_head))
    };
    let target_oid = if let Some(ct) = cfg_target {
        let (ct_ref, ct_oid, via_origin_head) = resolve_team_spec(ct)?;
        if let Some(mt) = marker_team_target.as_deref() {
            let (mt_ref, mt_oid, _) = resolve_team_spec(mt)?;
            let matched = (mt_ref.is_some() && mt_ref == ct_ref) || (mt == ct && mt_oid == ct_oid);
            if !matched {
                return Err(bad_policy("goodfence-policy-drift", "cannot bind team attachment to protected team policy"));
            }
        }
        if head_policy != read_commit_policy_tree(&mut db, ct_oid)? {
            let label = if matches!(ct, ORIGIN_HEAD | "origin/HEAD") { ct_ref.as_deref().unwrap_or(ct) } else { ct };
            return Err(policy_mixed(&toplevel, head_oid, label, ct_oid, via_origin_head));
        }
        ct_oid
    } else {
        let Some(rem) = anchors.first() else {
            return Err(bad_policy("goodfence-policy-target", "cannot resolve protected team target: configure target or origin/HEAD"));
        };
        if let Some(mt) = marker_team_target.as_deref() {
            let (mt_ref, _, _) = resolve_team_spec(mt)?;
            if !anchors.iter().any(|anchor| mt_ref.as_deref() == Some(anchor.ref_name.as_str())) {
                return Err(bad_policy("goodfence-policy-drift", "cannot bind team attachment to protected team policy"));
            }
        }
        rem.oid
    };
    for anchor in &anchors {
        if head_policy != anchor.policy {
            return Err(anchor.mismatch(&toplevel, head_oid));
        }
    }
    let mut index_policy = BTreeMap::new();
    for (path, leaf) in &index.files {
        let lower = path.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix(".goodfence/") && POLICY_BASENAMES.contains(&rest) {
            if !POLICY_FILES.contains(&path.as_str()) {
                return Err(bad_policy("goodfence-policy-alias", format!("case-folding index alias `{path}`")));
            }
            index_policy.insert(path.clone(), PolicyEntry { mode: leaf.mode, oid: leaf.oid.clone() });
        }
    }
    if index_policy != head_policy { return Err(bad_policy("goodfence-policy-drift", "team policy index drift")); }
    for path in POLICY_FILES {
        match (head_policy.get(path), live_files.get(path)) {
            (None, None) => {}
            (Some(_), None) | (None, Some(_)) => return Err(bad_policy("goodfence-policy-drift", format!("team policy mode or presence changed at {path}"))),
            (Some(exp), Some(live)) => {
                if cfg.filemode && live.mode != exp.mode {
                    return Err(bad_policy("goodfence-policy-drift", format!("team policy mode or presence changed at {path}")));
                }
                let live_oid = gix_object::compute_hash(cfg.hash, ObjKind::Blob, &live.bytes).map_err(|_| bad_policy("goodfence-policy-drift", "blob hash failed"))?.to_string();
                if live_oid != exp.oid {
                    return Err(bad_policy("goodfence-policy-drift", format!("team policy content changed at {path}")));
                }
            }
        }
    }
    database.recheck(&admin.common)?;
    Ok(RepoInspection::Attached(Box::new(AttachedRepo {
        toplevel,
        snapshot: AuthoritySnapshot {
            warnings, mode: AuthorityMode::Team, head_oid: head_oid.to_string(), target_oid: Some(target_oid.to_string()), marker,
            policy_files: head_policy, config_digest: admin.config_digest, index_digest: index.digest,
        },
        admin,
    })))
}

/// Re-verify authority after child check finishes to detect mid-check mutation/churn.
pub fn verify_unchanged(toplevel: &Path, expected: &AuthoritySnapshot) -> FenceResult<()> {
    match inspect_and_snapshot(toplevel, |_| {})? {
        RepoInspection::Attached(att) if &att.snapshot == expected => Ok(()),
        _ => Err(err(ErrorKind::ConcurrentChurn, "goodfence-policy-churn", "team authority changed during check")),
    }
}

#[cfg(test)]
mod remote_tests {
    use super::{CONFIG_REL, ORIGIN_HEAD, RepoInspection, inspect_and_snapshot};
    use crate::stop::ng_t_tests::{TempDirGuard, git_ok, init_team_repo};

    #[test]
    fn direct_origin_head_at_head_still_checks_origin_main() {
        let tmp = TempDirGuard::new("direct_origin_head");
        let repo = init_team_repo(&tmp.path);
        git_ok(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        std::fs::write(repo.join(CONFIG_REL), "schema = 1\nmode = \"team\"\n").unwrap();
        git_ok(&repo, &["commit", "-am", "change team policy"]);
        git_ok(&repo, &["update-ref", ORIGIN_HEAD, "HEAD"]);

        let error = inspect_and_snapshot(&repo, |_| {}).err().expect("origin/main policy drift");
        assert_eq!(error.code, "goodfence-policy-mixed");
        assert!(error.message.contains("differs from origin/main "));

        git_ok(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        assert!(matches!(inspect_and_snapshot(&repo, |_| {}), Ok(RepoInspection::Attached(_))));
    }
}

#[test]
fn mixed_policy_bounds_and_escapes_hostile_names() {
    let hostile = format!("bad\n\r\x1b[31m\u{202e}\u{6dd}{}", "😀".repeat(5000));
    let oid = |digit: &str| ObjectId::from_hex(digit.repeat(40).as_bytes()).unwrap();
    let error = policy_mixed(Path::new(&hostile), oid("a"), &hostile, oid("b"), true);
    assert_eq!(error.code, "goodfence-policy-mixed");
    assert_eq!(error.message.matches(r"bad\n\r\x1b[31m\u202e\u06dd").count(), 2);
    assert!(error.message.chars().count() <= 1024 && error.message.contains("... bbbbbbbbbbbb"));
    assert!(error.message.contains("git remote set-head origin -a"));
    assert!(!error.message.contains(['\n', '\r', '\x1b', '\u{202e}']));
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
