#![forbid(unsafe_code)]
//! The record of a stop that was let through although findings remained. The next Stop, `hook pre-push` and
//! `doctor --install` show it until a check of the same working tree is clean.

use super::state::sha256_hex;
use crate::custody::{acl::read_private, state::state_base};
use crate::supervisor::parse_strict_json;
use crate::sys::{self, SafeDirHandle};
use crate::types::{EntryKind, FenceResult};
use serde_json::{Value, json};
use std::path::Path;

const FOLDER: &str = "hook-releases";
const MAX_RULES: usize = 8;
const MAX_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub repo: String,
    pub rules: Vec<String>,
}

impl Release {
    /// One line for people. Rule names come from the program, the path is made safe by the caller.
    pub fn line(&self) -> String {
        format!("an earlier stop ended unfixed, with open findings: {}", self.rules.join(", "))
    }
}

pub(crate) fn repo_key(root: &Path) -> String {
    #[cfg(unix)]
    return sha256_hex(std::os::unix::ffi::OsStrExt::as_bytes(root.as_os_str()));
    #[cfg(not(unix))]
    sha256_hex(root.to_string_lossy().as_bytes())
}

fn folder(base: Option<&Path>, create: bool) -> FenceResult<Option<SafeDirHandle>> {
    let base = match base {
        Some(base) => base.to_path_buf(),
        None => state_base(false)?,
    };
    if create {
        return sys::create_private_dir(&base)?.create_private_child(FOLDER).map(Some);
    }
    if !base.join(FOLDER).is_dir() {
        return Ok(None);
    }
    sys::open_private_dir(&base)?.open_private_child(FOLDER).map(Some)
}

fn parse(raw: &[u8]) -> Option<Release> {
    let Value::Object(map) = parse_strict_json(raw).ok()? else { return None };
    let rules = map.get("rules")?.as_array()?.iter().map(|r| r.as_str().map(str::to_owned)).collect::<Option<_>>()?;
    Some(Release { repo: map.get("repo")?.as_str()?.to_owned(), rules })
}

/// Keeps the names of the open rules. They are few, and never a path or a text of the repository.
pub fn note<'a>(base: Option<&Path>, root: &Path, rules: impl Iterator<Item = &'a str>) -> FenceResult<()> {
    let rules: std::collections::BTreeSet<_> = rules.collect();
    let rules: Vec<_> = rules.into_iter().take(MAX_RULES).collect();
    let body = json!({"schema": 1, "repo": root.to_string_lossy(), "rules": rules}).to_string() + "\n";
    let Some(dir) = folder(base, true)? else { return Ok(()) };
    sys::atomic_write_private(&dir, &format!("{}.json", repo_key(root)), body.as_bytes())
}

/// `None` only if there is no record. One that cannot be read still says that a stop was let through.
fn load(dir: &SafeDirHandle, name: &str) -> Option<Release> {
    // Another session can delete or replace the record between the look and the reading. That is no unreadable one.
    let mut read = None;
    for _ in 0..8 {
        if matches!(dir.lookup_child(name), Ok(None)) {
            return None;
        }
        read = read_private(dir, name, MAX_BYTES).ok();
        if read.is_some() {
            break;
        }
    }
    let unread = || Release { repo: "unknown".into(), rules: vec!["unreadable record".into()] };
    Some(read.and_then(|raw| parse(&raw)).unwrap_or_else(unread))
}

pub fn pending(base: Option<&Path>, root: &Path) -> Option<Release> {
    load(&folder(base, false).ok()??, &format!("{}.json", repo_key(root)))
}

/// Every working tree with an open record, for `doctor`.
pub fn all(base: Option<&Path>) -> Vec<Release> {
    let Ok(Some(dir)) = folder(base, false) else { return Vec::new() };
    // Only the names: other sessions write and delete here, and a file that is gone by now must not end the list.
    let Ok(names) = dir.read_dir_names() else { return Vec::new() };
    let mut names: Vec<_> = names.into_iter().filter_map(|name| String::from_utf8(name).ok()).filter(|name| name.ends_with(".json")).collect();
    names.sort();
    names.retain(|name| dir.lookup_child(name).map_or(true, |e| e.is_some_and(|e| e.kind == EntryKind::File)));
    names.iter().filter_map(|name| load(&dir, name)).collect()
}

pub fn clear(base: Option<&Path>, root: &Path) -> FenceResult<()> {
    match folder(base, false)? {
        Some(dir) if pending(base, root).is_some() => dir.unlink_child(&format!("{}.json", repo_key(root))),
        _ => Ok(()),
    }
}
