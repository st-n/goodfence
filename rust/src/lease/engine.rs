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
}

use crate::git::{
    self, Dir,
    admin::Admin,
    churn, invalid,
    status::{self, View},
};
use crate::types::{ErrorKind, FenceError, FenceResult as Result, FileIdentity};
use std::{collections::BTreeSet, path::Path};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Lease {
    schema: u8,
    base: String,
    allow_globs: Vec<String>,
    #[serde(default)]
    deny_globs: Vec<String>,
    max_touched_files: Option<usize>,
    #[serde(default)]
    forbid_new_files: bool,
}

fn bad_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}'|'\u{600}'..='\u{605}'|'\u{61c}'|'\u{200b}'..='\u{200f}'
        |'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'|'\u{e0000}'..='\u{e007f}')
}

fn selectors(globs: &[String]) -> bool {
    globs.len() <= 256
        && globs.iter().collect::<BTreeSet<_>>().len() == globs.len()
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

pub(super) fn parse(bytes: &[u8]) -> Result<Lease> {
    let bad = || FenceError::new(ErrorKind::UnsafeConfig, "goodfence-lease-invalid", "invalid lease");
    let policy: Lease = toml::from_str(str::from_utf8(bytes).map_err(|_| bad())?).map_err(|_| bad())?;
    let s = &policy.base;
    if bytes.len() > 65536
        || policy.schema != 1
        || policy.allow_globs.is_empty()
        || policy.max_touched_files == Some(0)
        || !selectors(&policy.allow_globs)
        || !selectors(&policy.deny_globs)
        || s.is_empty()
        || s.len() > 1024
        || s == "@"
        || s.starts_with(['-', '/'])
        || s.ends_with('/')
        || s.contains("//")
        || s.contains("..")
        || s.contains("@{")
        || s.contains(['^', '~', ':', '?', '*', '[', '\\'])
        || s.chars().any(|c| c.is_whitespace() || bad_char(c))
    {
        return Err(bad());
    }
    Ok(policy)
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
    let mut touched = Vec::new();
    let mut denied = BTreeSet::new();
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
        touched.push(path.clone());
        if custody::matches_security_glob(path, &policy.deny_globs)
            || !policy.allow_globs.iter().any(|g| matches(path, g))
            || (policy.forbid_new_files && base.is_none())
        {
            denied.insert(path.clone());
        }
    }
    if records > 100_000 {
        return Err(invalid());
    }
    if policy.max_touched_files.is_some_and(|max| touched.len() > max) {
        denied.insert(".".into());
    }
    warnings.sort();
    warnings.dedup();
    Ok(Output {
        ok: denied.is_empty(),
        exit_code: u8::from(!denied.is_empty()),
        advisory: receipt.is_none(),
        touched,
        denied: denied.into_iter().collect(),
        warnings,
        receipt_blake3: receipt,
        opens_count: opens,
    })
}

pub(super) fn external(path: &Path) -> Result<(Dir, &str)> {
    git::admin::local(path)?;
    if path.to_str().is_none_or(|s| s.ends_with(['/', '\\']) || s.ends_with("/.") || s.contains("//")) {
        return Err(invalid());
    }
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(invalid)?;
    custody::validate_repo_path_component(name)?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if parent.components().any(|c| c == std::path::Component::ParentDir) {
        return Err(invalid());
    }
    Ok((git::admin::anchor(parent)?, name))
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
    let (file, opened) = dir.open_child_file(name, None)?;
    crate::sys::verify_lease_file_handle(&file)?;
    let read = file.read_all_bounded(65536);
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
    let a = Admin::open(&args.root)?;
    let (dir, name) = external(&args.lease_file)?;
    custody::assert_confined(&dir.canonical_root_key()?, &a.forbidden)?;
    let paths = a.sensitive()?;
    let leaves = paths.iter().map(|p| p.as_path()).collect::<Vec<_>>();
    let mut acl = custody::check_host_acls(&a.root, &leaves, args.strict_host)?;
    let (policy, id, warnings) = read_policy(&dir, name, args.strict_host)?;
    acl.warnings.extend(warnings);
    let lease = parse(&policy)?;
    let scope = serde_json::to_vec(&a.forbidden).map_err(|_| invalid())?;
    let cache = !sealing && !args.no_cache && !cache_veto() && crate::sys::verify_private_state_dir(&dir).is_ok();
    let mut witness = Witness::load(&dir, &scope, cache, args.verify_hash);
    let view = status::scan(&a, &lease.base, &mut witness, id)?;
    recheck(&args.lease_file, &dir, id)?;
    custody::assert_confined(&dir.canonical_root_key()?, &a.forbidden)?;
    witness.save(&dir, name)?;
    Ok(Capture { view, policy, opens: witness.opens, warnings: acl.warnings })
}

pub(super) fn live(args: &Args) -> Result<Output> {
    let result = match capture(args, false) {
        Err(e) if matches!(e.kind, ErrorKind::ConcurrentChurn | ErrorKind::IoRefusal) => capture(args, false)?,
        other => other?,
    };
    evaluate(&parse(&result.policy)?, &result.view, None, result.opens, result.warnings)
}
