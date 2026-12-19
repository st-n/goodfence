#![forbid(unsafe_code)]
//! Bounded no-follow directory walk, failpoint barriers, and safe bounded file reads.

use crate::custody::paths;
use crate::sys::{SafeDirHandle, SafeFileHandle};
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult, FileIdentity};
use std::collections::HashMap;

const MAX_WALK_DEPTH: usize = 128;
const MAX_WALK_ENTRIES: usize = 100_000;
pub use super::metadata::parse_win_dir_info_buffer;

fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(kind, code, msg)
}

impl SafeFileHandle {
    /// Read entire file up to `max_bytes`, returning exact bytes + post-read FileIdentity recheck.
    pub fn read_all_bounded(&self, max_bytes: u64) -> FenceResult<(Vec<u8>, FileIdentity)> {
        let before = self.identity()?;
        if before.size > max_bytes {
            return Err(err(ErrorKind::IoRefusal, "goodfence-read-oversize", "file exceeds max_bytes"));
        }
        let mut out = Vec::with_capacity(usize::try_from(before.size).unwrap_or(0));
        let (mut buf, mut off) = ([0u8; 8192], 0u64);
        loop {
            let n = self.read_at(off, &mut buf)?;
            if n == 0 { break; }
            #[cfg(all(test, feature = "failpoints"))]
            if off == 0 {
                crate::failpoints::hit(&format!("first_chunk:{}:{}", before.volume_id, before.file_id));
            }
            off = off.saturating_add(n as u64);
            if off > max_bytes {
                return Err(err(ErrorKind::IoRefusal, "goodfence-read-oversize", "file grew past max_bytes"));
            }
            out.extend_from_slice(&buf[..n]);
        }
        let after = self.identity()?;
        if after != before || out.len() as u64 != after.size {
            return Err(err(ErrorKind::ConcurrentChurn, "goodfence-read-churn", "file identity changed during read"));
        }
        Ok((out, after))
    }
}

#[cfg(unix)]
fn validate_symlink_confined(parent: &SafeDirHandle, name: &str, dir_depth: usize) -> FenceResult<()> {
    let target = parent.readlink_child(name)?;
    let raw = target.to_string_lossy();
    if raw.is_empty() || raw.starts_with(['/', '\\']) || (raw.len() >= 2 && raw.as_bytes()[0].is_ascii_alphabetic() && raw.as_bytes()[1] == b':') {
        return Err(err(ErrorKind::CustodyEscape, "goodfence-symlink-escape", format!("absolute/drive symlink escape: {name}")));
    }
    let mut depth = dir_depth as isize;
    for part in raw.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(err(ErrorKind::CustodyEscape, "goodfence-symlink-escape", format!("relative symlink escapes root: {name} -> {raw}")));
                }
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

/// Bounded no-follow directory walk with pre-descent ignore pruning, failpoint hooks
/// (`walk_enum`, `walk_open`, `walk_recheck`), and handle identity recheck.
pub fn walk_worktree<F>(root: &SafeDirHandle, mut should_descend: F) -> FenceResult<Vec<(String, FileIdentity)>>
where
    F: FnMut(&str) -> bool,
{
    let mut results: Vec<(String, FileIdentity)> = Vec::new();
    let mut stack: Vec<(Option<SafeDirHandle>, String, usize)> = vec![(None, String::new(), 0)];
    while let Some((owned_dir, prefix, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            return Err(err(ErrorKind::CustodyEscape, "goodfence-walk-depth", "worktree exceeded max walk depth"));
        }
        let dir = owned_dir.as_ref().unwrap_or(root);
        let entries = dir.read_dir_entries()?;
        crate::failpoints::hit("walk_enum");
        let mut seen_folded: HashMap<String, String> = HashMap::with_capacity(entries.len());
        let mut child_dirs: Vec<(SafeDirHandle, String, usize)> = Vec::new();
        for entry in entries {
            let name = std::str::from_utf8(&entry.raw_name).map_err(|_| err(ErrorKind::UnsafePathName, "goodfence-non-utf8-name", "non-UTF-8 name"))?;
            let rel_path = if prefix.is_empty() { name.to_owned() } else { format!("{prefix}/{name}") };
            if entry.kind == EntryKind::Dir && !should_descend(&rel_path) {
                continue;
            }
            paths::validate_repo_path_component(name)?;
            if let Some(prev) = seen_folded.insert(paths::fold_key(name), name.to_owned()) && prev != name {
                return Err(err(ErrorKind::UnsafePathName, "goodfence-walk-collision", format!("walk collision: {prev:?} vs {name:?}")));
            }
            match entry.kind {
                EntryKind::ReparseCloud => {
                    return Err(err(ErrorKind::CustodyEscape, "goodfence-walk-cloud", format!("refusing cloud placeholder: {rel_path}")));
                }
                EntryKind::ReparseMountPoint | EntryKind::ReparseOther | EntryKind::Special => {
                    return Err(err(ErrorKind::CustodyEscape, "goodfence-walk-reparse-or-special", format!("refusing junction/reparse/special: {rel_path}")));
                }
                EntryKind::Symlink => {
                    #[cfg(unix)]
                    {
                        validate_symlink_confined(dir, name, depth)?;
                        if results.len() >= MAX_WALK_ENTRIES { return Err(err(ErrorKind::IoRefusal, "goodfence-walk-limit", "max walk entries")); }
                        results.push((rel_path, entry.identity));
                    }
                    #[cfg(windows)]
                    return Err(err(ErrorKind::CustodyEscape, "goodfence-walk-symlink", format!("refusing Windows symlink: {rel_path}")));
                }
                EntryKind::Dir => {
                    crate::failpoints::hit("walk_open");
                    let child = dir.open_child_dir(name)?;
                    crate::failpoints::hit("walk_recheck");
                    let (child_id, after) = (child.dir_identity()?, dir.stat_child(name)?);
                    if after.kind != EntryKind::Dir {
                        return Err(err(ErrorKind::CustodyEscape, "goodfence-walk-dir-swap", format!("dir swapped for non-dir: {rel_path}")));
                    }
                    if child_id.volume_id != entry.identity.volume_id || child_id.file_id != entry.identity.file_id || after.identity.volume_id != child_id.volume_id || after.identity.file_id != child_id.file_id {
                        return Err(err(ErrorKind::ConcurrentChurn, "goodfence-walk-dir-churn", format!("dir identity drifted: {rel_path}")));
                    }
                    child_dirs.push((child, rel_path, depth + 1));
                }
                EntryKind::File => {
                    crate::failpoints::hit("walk_open");
                    let (fh, opened_id) = dir.open_child_file(name, Some(&entry.identity))?;
                    crate::failpoints::hit("walk_recheck");
                    let (final_id, after) = (fh.identity()?, dir.stat_child(name)?);
                    if after.kind != EntryKind::File {
                        return Err(err(ErrorKind::CustodyEscape, "goodfence-walk-file-swap", format!("file swapped for non-file: {rel_path}")));
                    }
                    if final_id != opened_id || after.identity.volume_id != final_id.volume_id || after.identity.file_id != final_id.file_id {
                        return Err(err(ErrorKind::ConcurrentChurn, "goodfence-walk-file-churn", format!("file identity drifted: {rel_path}")));
                    }
                    drop(fh);
                    if results.len() >= MAX_WALK_ENTRIES { return Err(err(ErrorKind::IoRefusal, "goodfence-walk-limit", "max walk entries")); }
                    results.push((rel_path, final_id));
                }
            }
        }
        for (child, path, next_depth) in child_dirs.into_iter().rev() {
            stack.push((Some(child), path, next_depth));
        }
    }
    results.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(results)
}
