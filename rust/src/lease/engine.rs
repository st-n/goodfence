#![forbid(unsafe_code)]
use crate::custody;
use self::{LeaseCheckArgs as Args, LeaseCheckOutput as Output};
use super::witness::Witness;
use serde::Serialize;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct LeaseCheckArgs {
    pub root: PathBuf,
    pub lease_file: PathBuf,
    pub json: bool,
    pub verify_hash: bool,
    pub strict_host: bool,
    pub no_cache: bool,
    pub snapshot_handle: Option<String>,
    pub snapshot_manifest: Option<PathBuf>,
}

impl LeaseCheckArgs {
    /// The lease as it is asked about a work tree, with nothing kept beside it.
    pub(super) fn new(root: PathBuf, lease_file: PathBuf) -> Self {
        Self { root, lease_file, json: false, verify_hash: false, strict_host: false, no_cache: true, snapshot_handle: None, snapshot_manifest: None }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct LeaseCheckOutput {
    pub ok: bool,
    pub exit_code: u8,
    pub advisory: bool,
    pub touched: Vec<String>,
    pub denied: Vec<String>,
    pub warnings: Vec<String>,
    pub receipt_blake3: Option<String>,
    pub opens_count: u64,
    /// The commit of the lease. Empty if the lease gave no verdict.
    #[serde(skip)]
    pub base: String,
    #[serde(skip)]
    pub problems: Vec<Problem>,
}

use crate::git::{
    self, Dir,
    admin::{self, Admin},
    belonging, churn, invalid,
    pack::Database,
    prospective::clean_merge,
    status::{self, View, tree},
};
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult as Result, FileIdentity, Problem};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub(super) struct Lease {
    base: String,
    allow_globs: Vec<String>,
    deny_globs: Vec<String>,
    max_touched_files: Option<usize>,
    forbid_new_files: bool,
}

fn bad_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}'|'\u{600}'..='\u{605}'|'\u{61c}'|'\u{200b}'..='\u{200f}'
        |'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'|'\u{e0000}'..='\u{e007f}')
}

fn selectors(globs: &[String]) -> bool {
    globs.iter().collect::<BTreeSet<_>>().len() == globs.len()
        && globs.iter().all(|g| {
            g.len() <= 1024
                && !g.starts_with('!')
                && !g.contains(['[', ']', '\\'])
                && !g.chars().any(bad_char)
                && !(g.as_bytes().get(1) == Some(&b':') && g.as_bytes()[0].is_ascii_alphabetic())
                && g.split('/')
                    .all(|s| !matches!(s, "" | "." | "..") && s.trim() == s && (s == "**" || !s.contains("**")))
        })
}

const KEYS: [&str; 6] = ["schema", "base", "allow_globs", "deny_globs", "max_touched_files", "forbid_new_files"];

const MAX_BYTES: u64 = 65536;

/// A fault of the lease itself. `code` is `goodfence-lease-` and the reason that the finding names.
pub(super) fn fault(code: &'static str, detail: impl Into<String>) -> FenceError {
    FenceError::new(ErrorKind::UnsafeConfig, code, detail)
}

/// What is wrong with a name for a commit: `HEAD`, a branch, a tag and a whole object ID are allowed.
fn wrong_base(s: &str) -> Option<&'static str> {
    if s.is_empty() || s.len() > 1024 {
        Some("lease base must be a nonempty bounded string")
    } else if s == "@"
        || s.starts_with(['-', '/'])
        || s.ends_with('/')
        || s.contains("//")
        || s.contains("..")
        || s.contains("@{")
        || s.contains(['^', '~', ':', '?', '*', '[', '\\'])
        || s.chars().any(|c| c.is_whitespace() || bad_char(c))
    {
        Some("invalid lease base syntax")
    } else {
        (s.bytes().all(|b| b.is_ascii_hexdigit()) && !matches!(s.len(), 40 | 64)).then_some("unsupported hexadecimal base width")
    }
}

pub(super) fn parse(bytes: &[u8]) -> Result<Lease> {
    let text = str::from_utf8(bytes).map_err(|_| fault("goodfence-lease-invalid-utf8", "lease is not valid UTF-8"))?;
    let table: toml::Table = toml::from_str(text).map_err(|_| fault("goodfence-lease-invalid-toml", "malformed lease TOML"))?;
    if table.get("schema") != Some(&toml::Value::Integer(1)) {
        return Err(fault("goodfence-lease-invalid-schema", "lease schema must be integer 1"));
    }
    if table.keys().any(|key| !KEYS.contains(&key.as_str())) {
        return Err(fault("goodfence-lease-unknown-key", "lease contains unsupported keys or tables"));
    }
    let base = table.get("base").and_then(toml::Value::as_str).unwrap_or_default();
    if let Some(what) = wrong_base(base) {
        return Err(fault("goodfence-lease-invalid-base", what));
    }
    let value = |what: String| fault("goodfence-lease-invalid-value", what);
    let globs = |key: &str, required: bool| {
        let Some(given) = table.get(key) else {
            return if required { Err(value(format!("missing required field `{key}`"))) } else { Ok(Vec::new()) };
        };
        let list = given.as_array().filter(|list| list.len() <= 256 && !(required && list.is_empty()));
        let list: Option<Vec<_>> = list.and_then(|list| list.iter().map(|glob| glob.as_str().map(str::to_owned)).collect());
        let list = list.ok_or_else(|| value(format!("invalid `{key}` array")))?;
        if selectors(&list) { Ok(list) } else { Err(fault("goodfence-lease-invalid-selector", format!("invalid selector in `{key}`"))) }
    };
    let (allow_globs, deny_globs) = (globs("allow_globs", true)?, globs("deny_globs", false)?);
    let max_touched_files = match table.get("max_touched_files") {
        None => None,
        Some(max) => {
            let max = max.as_integer().and_then(|max| usize::try_from(max).ok()).filter(|max| *max > 0);
            Some(max.ok_or_else(|| value("max_touched_files must be a positive integer".into()))?)
        }
    };
    let forbid_new_files = table.get("forbid_new_files").map_or(Some(false), toml::Value::as_bool);
    let forbid_new_files = forbid_new_files.ok_or_else(|| value("forbid_new_files must be a boolean".into()))?;
    Ok(Lease { base: base.into(), allow_globs, deny_globs, max_touched_files, forbid_new_files })
}

fn problem(rule: &str, file: &str, [expected, actual, detail]: [&str; 3], anchor: &[&str]) -> Problem {
    let anchor = [&["lease/1"], anchor].concat();
    Problem {
        blocks: true,
        rule: format!("goodfence-lease-{rule}"),
        file: file.into(),
        line: 1,
        symbol: "task-scope".into(),
        expected: expected.into(),
        actual: actual.into(),
        detail: detail.into(),
        anchor: crate::graph::ascii(&serde_json::json!(anchor).to_string()),
    }
}

fn unusable(err: &FenceError) -> Problem {
    let reason = match (err.code.strip_prefix("goodfence-lease-"), err.kind) {
        (Some(reason), _) if !matches!(reason, "invalid" | "acl") => reason,
        (_, ErrorKind::ConcurrentChurn) => "changed-during-read",
        (_, ErrorKind::UnsafeAcl | ErrorKind::IoRefusal | ErrorKind::CustodyEscape) => "unsafe-file",
        (_, ErrorKind::UnsafePathName) => "incomplete-comparison",
        (_, ErrorKind::CorruptGitObject) => "git-failure",
        _ => "unsafe-administration",
    };
    problem("invalid", ".", ["valid external lease", reason, &err.message], &["invalid", reason])
}

/// What the lease does not allow in a change. `touched` says of each path whether the base has it.
fn judge(lease: &Lease, touched: &BTreeMap<String, bool>) -> Vec<Problem> {
    let mut found = Vec::new();
    for (path, in_base) in touched {
        let outside = if custody::matches_security_glob(path, &lease.deny_globs) {
            Some(["explicitly denied", "This changed path matches deny_globs."])
        } else if !lease.allow_globs.iter().any(|g| matches(path, g)) {
            Some(["outside allow_globs", "This changed path does not match allow_globs."])
        } else {
            None
        };
        if let Some([actual, detail]) = outside {
            found.push(problem("out-of-scope", path, ["allowed and not denied", actual, detail], &["scope", path]));
        }
        if lease.forbid_new_files && !in_base {
            let words = ["existing base file", "new file", "forbid_new_files prohibits introducing paths absent from the lease base."];
            found.push(problem("new-file-forbidden", path, words, &["new", path]));
        }
    }
    if let Some(max) = lease.max_touched_files.filter(|max| touched.len() > *max) {
        let (expected, actual) = (format!("<= {max} touched files"), format!("{} touched files", touched.len()));
        found.push(problem("max-files-exceeded", ".", [&expected, &actual, "Touched file count exceeds max_touched_files."], &["count"]));
    }
    found
}

impl Output {
    fn of(base: String, touched: Vec<String>, problems: Vec<Problem>) -> Self {
        let denied: BTreeSet<_> = problems.iter().map(|p| p.file.clone()).collect();
        Self {
            ok: problems.is_empty(),
            exit_code: u8::from(!problems.is_empty()),
            advisory: true,
            touched,
            denied: denied.into_iter().collect(),
            warnings: Vec::new(),
            receipt_blake3: None,
            opens_count: 0,
            base,
            problems,
        }
    }

    /// A lease that cannot be used allows nothing.
    pub(super) fn unusable(err: &FenceError) -> Self {
        Self::of(String::new(), Vec::new(), vec![unusable(err)])
    }
}

// Selectors exclude character classes. '?' consumes one Unicode scalar.
fn segment(value: &str, glob: &str) -> bool {
    if !glob.contains(['*', '?']) {
        return value == glob;
    }
    let mut pattern = glob.chars();
    let mut text = value.chars().peekable();
    let mut backtrack = None;
    while let Some(&c) = text.peek() {
        match pattern.next() {
            Some('*') => backtrack = Some((pattern.clone(), text.clone())),
            Some(p) if p == '?' || p == c => {
                text.next();
            }
            _ => {
                let Some((p, t)) = &mut backtrack else { return false };
                if t.next().is_none() {
                    return false;
                }
                text = t.clone();
                pattern = p.clone();
            }
        }
    }
    pattern.all(|p| p == '*')
}

pub(crate) fn matches(path: &str, glob: &str) -> bool {
    if glob == "**" {
        return true;
    }
    let parts = path.split('/').collect::<Vec<_>>();
    let mut ok = vec![false; parts.len() + 1];
    ok[0] = true;
    let mut selectors = glob.split('/').peekable();
    while let Some(s) = selectors.next() {
        if s == "**" {
            if selectors.peek().is_none() {
                return ok[..parts.len()].contains(&true);
            }
            for i in 1..ok.len() {
                ok[i] |= ok[i - 1];
            }
        } else {
            for i in (1..ok.len()).rev() {
                ok[i] = ok[i - 1] && segment(parts[i - 1], s);
            }
            ok[0] = false;
        }
    }
    ok[parts.len()]
}

pub(super) fn evaluate(
    policy: &Lease,
    view: &View,
    receipt: Option<String>,
    opens: u64,
    mut warnings: Vec<String>,
) -> Result<Output> {
    let mut touched = BTreeMap::new();
    let mut records = 0;
    let keys = view.base.keys().chain(view.index.keys()).chain(view.work.keys()).collect::<BTreeSet<_>>();
    for path in keys {
        let base = view.base.get(path);
        let index = view.index.get(path);
        let work = view.work.get(path);
        if base == index && base == work {
            continue;
        }
        records += usize::from(index != base) + usize::from(work != base || (index.is_none() && work.is_some()));
        touched.insert(path.clone(), base.is_some());
    }
    if records > MAX_RECORDS {
        return Err(too_many());
    }
    warnings.sort();
    warnings.dedup();
    let problems = judge(policy, &touched);
    Ok(Output {
        advisory: receipt.is_none(),
        warnings,
        receipt_blake3: receipt,
        opens_count: opens,
        ..Output::of(view.base_id.clone(), touched.into_keys().collect(), problems)
    })
}

const MAX_RECORDS: usize = 100_000;

fn too_many() -> FenceError {
    fault("goodfence-lease-git-limit", format!("the change has more than {MAX_RECORDS} files"))
}

pub(super) fn external(path: &Path) -> Result<(Dir, &str)> {
    git::admin::local(path)?;
    let spelling = path.to_str().ok_or_else(invalid)?;
    if spelling.ends_with(['/', '\\']) || spelling.ends_with("/.") {
        return Err(fault("goodfence-lease-unsafe-file", "external path cannot end with a separator"));
    }
    if spelling.contains("//") {
        return Err(fault("goodfence-lease-unsafe-ancestor", "external path contains repeated separators"));
    }
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(invalid)?;
    custody::validate_repo_path_component(name)?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if parent.components().any(|c| c == std::path::Component::ParentDir) {
        return Err(fault("goodfence-lease-unsafe-ancestor", "external path contains traversal component"));
    }
    Ok((git::admin::anchor(parent)?, name))
}

/// `path`, outside of everything that belongs to the repository.
fn outside<'a>(a: &Admin, path: &'a Path) -> Result<(Dir, &'a str)> {
    let (dir, name) = external(path)?;
    let mut forbidden = a.forbidden.clone();
    // Whoever works in the project around a submodule works in the submodule too.
    for top in std::iter::successors(belonging::outer(&a.path), |top| belonging::outer(top)) {
        for folder in belonging::git_folders(&top).iter().chain([&top]) {
            forbidden.push(git::admin::anchor(&folder.canonicalize().map_err(|_| invalid())?)?.canonical_root_key()?);
        }
    }
    custody::assert_confined(&dir.canonical_root_key()?, &forbidden)
        .map_err(|_| fault("goodfence-lease-in-repository", "external path lies inside a repository boundary"))?;
    if git::entry(&a.common, "worktrees")?.is_none() {
        return Ok((dir, name));
    }
    // Nobody can tell whether `path` lies in a worktree that is registered and gone.
    for entry in a.common.open_child_dir("worktrees")?.read_dir_entries()? {
        let name = String::from_utf8_lossy(&entry.raw_name);
        let pointer = git::optional(&a.common, &format!("worktrees/{name}/gitdir"), 8192)?.unwrap_or_default();
        let marker = a.common.path().join("worktrees").join(&*name).join(String::from_utf8_lossy(&pointer).trim_end());
        if pointer.is_empty() || marker.symlink_metadata().is_err() {
            return Err(fault(
                "goodfence-lease-unsafe-administration",
                format!("the folder of the worktree `{name}` is gone: bring it back, or run `git worktree prune`"),
            ));
        }
    }
    Ok((dir, name))
}

/// Whether a report of this lease may be written to `output`: not where it would be a change, and not over the lease.
pub(crate) fn admit_output(root: &Path, lease: &Path, output: &Path) -> Result<()> {
    let a = Admin::objects(root)?;
    let leaf = |path: &Path| -> Result<Option<FileIdentity>> {
        let (dir, name) = outside(&a, path)?;
        custody::acl::check_lease_parent(&dir, false)?;
        match dir.lookup_child(name)? {
            None => return Ok(None),
            Some(entry) if entry.kind == EntryKind::Symlink => {
                return Err(fault("goodfence-lease-symlink", format!("`{}` is a link, and links are not followed here", path.display())));
            }
            Some(_) => {}
        }
        let (file, id) = dir.open_child_file(name, None)?;
        crate::sys::verify_lease_file_handle(&file)?;
        Ok(Some(id))
    };
    let lease = leaf(lease)?.ok_or_else(missing)?;
    match leaf(output)? {
        Some(id) if (id.volume_id, id.file_id) == (lease.volume_id, lease.file_id) => Err(fault("goodfence-lease-unsafe-file", "the report would replace the lease")),
        _ => Ok(()),
    }
}

fn missing() -> FenceError {
    fault("goodfence-lease-missing", "lease file does not exist")
}

pub(super) fn recheck(path: &Path, dir: &Dir, id: FileIdentity) -> Result<()> {
    let (fresh, name) = external(path)?;
    if fresh.canonical_root_key()? != dir.canonical_root_key()? || fresh.open_child_file(name, Some(&id))?.1 != id
    {
        return Err(churn());
    }
    Ok(())
}

pub(super) fn read_policy(dir: &Dir, name: &str, strict: bool) -> Result<(Vec<u8>, FileIdentity, Vec<String>)> {
    let acl = custody::acl::check_lease_parent(dir, strict)?;
    match dir.lookup_child(name)? {
        None => return Err(missing()),
        Some(entry) if entry.kind == EntryKind::Symlink => return Err(fault("goodfence-lease-symlink", "lease path is a symlink")),
        Some(entry) if entry.kind != EntryKind::File => return Err(fault("goodfence-lease-unsafe-file", "lease file rejected (unsafe-file)")),
        Some(entry) if entry.identity.size > MAX_BYTES => return Err(fault("goodfence-lease-oversize", "lease file rejected (oversize)")),
        Some(_) => {}
    }
    let (file, opened) = dir.open_child_file(name, None)?;
    crate::sys::verify_lease_file_handle(&file)?;
    let read = file.read_all_bounded(MAX_BYTES);
    // An unlink or permission change during the read must refuse even when
    // the bounded reader also saw churn (which live checks normally retry).
    crate::sys::verify_lease_file_handle(&file)?;
    let (policy, after) = read?;
    if opened != after {
        return Err(churn());
    }
    Ok((policy, after, acl.warnings))
}

fn cache_veto() -> bool {
    std::env::var_os("CI").is_some_and(|v| !v.is_empty())
        || std::env::var_os("GOODFENCE_NO_CACHE").is_some_and(|v| v == "1")
}

pub(super) struct Capture {
    pub view: View,
    pub policy: Vec<u8>,
    opens: u64,
    warnings: Vec<String>,
}

pub(super) fn capture(args: &Args, sealing: bool) -> Result<Capture> {
    let a = Admin::open(&custody::acl::resolve_user_dir(&args.root)?)?;
    let (dir, name) = outside(&a, &args.lease_file)?;
    let paths = a.sensitive()?;
    let leaves = paths.iter().map(|p| p.as_path()).collect::<Vec<_>>();
    let mut acl = custody::check_host_acls(&a.root, &leaves, args.strict_host)?;
    let (policy, id, warnings) = read_policy(&dir, name, args.strict_host)?;
    acl.warnings.extend(warnings);
    let lease = parse(&policy)?;
    commit(&a, &lease.base)?;
    let scope = serde_json::to_vec(&a.forbidden).map_err(|_| invalid())?;
    // A lease can lie in the Git folder of a stranger, but nothing is written there.
    let is_ours = !custody::state::is_in_git_folder(dir.path());
    let cache = is_ours && !sealing && !args.no_cache && !cache_veto() && crate::sys::verify_private_state_dir(&dir).is_ok();
    let mut witness = Witness::load(&dir, &scope, cache, args.verify_hash);
    let view = status::scan(&a, &lease.base, &mut witness, id)?;
    recheck(&args.lease_file, &dir, id)?;
    custody::assert_confined(&dir.canonical_root_key()?, &a.forbidden)?;
    witness.save(&dir, name)?;
    Ok(Capture { view, policy, opens: witness.opens, warnings: acl.warnings })
}

fn commit(a: &Admin, spec: &str) -> Result<admin::Revision> {
    a.try_resolve(spec)?.ok_or_else(|| fault("goodfence-lease-invalid-base", "missing ref"))
}

/// The change that CI judges: from `target` to what `target` becomes when HEAD is merged. The lease has to begin at
/// `target` too, else it would allow another change than the one that is judged.
pub(super) fn merged(root: &Path, lease_file: &Path, target: &str) -> Result<Output> {
    let a = Admin::objects(root)?;
    let (dir, name) = outside(&a, lease_file)?;
    let (policy, id, _) = read_policy(&dir, name, false)?;
    let lease = parse(&policy)?;
    let db = Database::load(&a.common, a.cfg.hash)?;
    let peeled = |spec: &str| db.peel(commit(&a, spec)?.oid);
    let (target, head) = (peeled(target)?, peeled("HEAD")?);
    if peeled(&lease.base)? != target {
        return Err(fault("goodfence-lease-base-mismatch", "lease base does not match expected target commit"));
    }
    let base = tree(&db, target)?;
    let bases = admin::merge_bases(&db, target, head)?;
    // As in 0.18.0, a lease keeps Git out of every worktree.
    let result = if bases == [target] { tree(&db, head)? } else { clean_merge(&a, &db, &bases, [target, head], &a.forbidden)? };
    db.recheck(&a.common)?;
    recheck(lease_file, &dir, id)?;
    let paths = base.keys().chain(result.keys()).filter(|path| base.get(*path) != result.get(*path));
    let touched: BTreeMap<_, _> = paths.map(|path| (path.clone(), base.contains_key(path))).collect();
    if touched.len() > MAX_RECORDS {
        return Err(too_many());
    }
    let problems = judge(&lease, &touched);
    Ok(Output::of(target.to_string(), touched.into_keys().collect(), problems))
}

pub(super) fn live(args: &Args) -> Result<Output> {
    let result = match capture(args, false) {
        Err(e) if matches!(e.kind, ErrorKind::ConcurrentChurn | ErrorKind::IoRefusal) => capture(args, false)?,
        other => other?,
    };
    evaluate(&parse(&result.policy)?, &result.view, None, result.opens, result.warnings)
}
