#![forbid(unsafe_code)]
//! The entries on disk that the check cannot read. It ends at the first of them, so after a refusal this looks for all.
//! What the work added comes back as a finding with its path, so that the agent can repair it.

use crate::custody::paths::validate_repo_path_component;
use crate::git::{self, admin::Admin, index::Index, pack::Database, status};
use crate::supervisor::verdict::ValidatedFinding;
use gix_attributes::glob::pattern::Case;
use std::fs::{DirEntry, FileType, read_dir};
use std::path::Path;
use std::time::Instant;

pub const RULE: &str = "goodfence-entry-unreadable";
const MAX_FOUND: usize = 50;
const MAX_ENTRIES: usize = 250_000;
/// The largest file that the check reads.
const MAX_FILE: u64 = 64 << 20;
const GITLINK: u32 = 0o160_000;

fn finding(path: &str, actual: &str) -> ValidatedFinding {
    ValidatedFinding {
        severity: "HARD FAIL".into(), rule: RULE.into(), file: path.into(), line: 1, symbol: "entry".into(),
        expected: "a file that can be read".into(), actual: actual.into(), detail: String::new(),
    }
}

#[cfg(unix)]
fn closed(entry: &DirEntry) -> bool {
    use std::os::unix::fs::MetadataExt;
    entry.metadata().is_ok_and(|m| m.uid() == crate::sys::current_euid() && m.mode() & 0o400 == 0)
}
#[cfg(not(unix))]
fn closed(_: &DirEntry) -> bool { false }

const REMOVE: &str = "remove it or add it to .gitignore";

/// Why the check cannot read this entry, whatever the target holds.
fn odd(kind: FileType, name: &str, entry: &DirEntry) -> Option<String> {
    if !kind.is_file() && !kind.is_dir() && !kind.is_symlink() {
        return Some(format!("neither a file, a folder nor a link; {REMOVE}"));
    }
    if matches!(name, ".gitignore" | ".gitattributes") && !kind.is_file() {
        return Some("not a regular file; replace it with one".into());
    }
    (kind.is_file() && closed(entry)).then(|| "no read permission; restore it".into())
}

/// `base` is the commit that the work is compared with.
pub(super) fn unreadable(admin: &Admin, base: Option<&str>, deadline: Instant) -> Vec<ValidatedFinding> {
    let target = base.and_then(|id| {
        let db = Database::load(&admin.common, admin.cfg.hash).ok()?;
        status::tree(&db, gix_hash::ObjectId::from_hex(id.as_bytes()).ok()?).ok()
    });
    let tracked = Index::load(&admin.git, admin.cfg.hash, true).map(|index| index.files).unwrap_or_default();
    let case = if admin.cfg.case_fold { Case::Fold } else { Case::Sensitive };
    let mut ignores = gix_ignore::Search::default();
    let _ = status::add_ignores(&mut ignores, &admin.excludes, "exclude", None);
    let (mut found, mut seen) = (Vec::new(), 0);
    let mut pending = vec![(admin.root.path().to_path_buf(), String::new())];
    while let Some((dir, prefix)) = pending.pop() {
        let Ok(entries) = read_dir(&dir) else {
            found.push(finding(&prefix, "a folder that cannot be opened; restore its rights"));
            continue;
        };
        let rules = format!("{prefix}.gitignore");
        // Avoid opening devices or pipes. The handle still checks the file if it changed.
        if dir.join(".gitignore").symlink_metadata().is_ok_and(|m| m.is_file())
            && let Ok((bytes, _)) = git::read(&admin.root, &rules, None, MAX_FILE)
        {
            let _ = status::add_ignores(&mut ignores, &bytes, &rules, Some(Path::new("")));
        }
        for entry in entries.flatten() {
            seen += 1;
            if seen > MAX_ENTRIES || found.len() >= MAX_FOUND || Instant::now() >= deadline {
                return found;
            }
            let Ok(kind) = entry.file_type() else { continue };
            let raw = entry.file_name();
            let path = format!("{prefix}{}", git::shown(raw.as_encoded_bytes()));
            let known = tracked.contains_key(&path) || target.as_ref().is_some_and(|t| t.contains_key(&path));
            if !known && status::matches_ignore(&ignores, &path, kind.is_dir(), case) {
                continue;
            }
            let Some(name) = raw.to_str() else {
                // The check reads such a name, and an old one is no finding. Another cause ended it.
                let folder = format!("{path}/");
                let holds = |t: &git::Tree| t.contains_key(&path) || t.range(folder.clone()..).next().is_some_and(|(file, _)| file.starts_with(&folder));
                if target.as_ref().is_some_and(|t| !holds(t)) {
                    found.push(finding(&path, "a name that is not UTF-8; rename it"));
                }
                continue;
            };
            if name == ".git" {
                let folder = prefix.trim_end_matches('/');
                if !folder.is_empty() {
                    found.push(finding(folder, &format!("another Git checkout; move it away, {REMOVE}")));
                }
                continue;
            }
            if let Some(why) = odd(kind, name, &entry) {
                found.push(finding(&path, &why));
            } else if validate_repo_path_component(name).is_err() {
                if !known {
                    found.push(finding(&path, "a name that not every system can store; rename it"));
                }
            } else if kind.is_dir() {
                let module = tracked.get(&path).is_some_and(|leaf| leaf.mode == GITLINK);
                if !module {
                    pending.push((entry.path(), format!("{path}/")));
                }
            } else if !known && kind.is_file() && entry.metadata().is_ok_and(|m| m.len() > MAX_FILE) {
                found.push(finding(&path, &format!("larger than 64 MiB; {REMOVE}")));
            }
        }
    }
    found
}
