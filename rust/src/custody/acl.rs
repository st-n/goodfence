#![forbid(unsafe_code)]
//! SEC-03 volume/path confinement, sticky temp ceiling, SEC-02 `0o022` checks, and host ACL ladder.

use crate::custody::paths;
use crate::sys::SafeDirHandle;
use crate::types::{ErrorKind, FenceError, FenceResult, FileIdentity};
use std::path::Path;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclReport {
    pub warnings: Vec<String>,
}

fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(kind, code, msg)
}

pub use super::metadata::{assert_confined, canonicalize_windows_path_key, is_sticky_temp_mode};

pub use super::metadata::{evaluate_windows_acl, format_icacls_guidance};

#[cfg(unix)]
pub(crate) fn check_posix_bits(path: &Path, st: &crate::sys::PosixStatInfo, repo: Option<&Path>) -> FenceResult<()> {
    let (mode, uid) = (st.mode, st.uid);
    if (mode & 0o170_000) == 0o120_000 {
        return Err(err(ErrorKind::CustodyEscape, "goodfence-acl-symlink", format!("symlink rejected: {}", path.display())));
    }
    if uid != crate::sys::current_euid() && uid != 0 {
        return Err(err(ErrorKind::UnsafeAcl, "goodfence-acl-owner", format!("untrusted owner uid={uid} on {}", path.display())));
    }
    if mode & 0o002 != 0 {
        return Err(err(ErrorKind::UnsafeAcl, "goodfence-sec02-world-writable", format!("SEC-02 0o002 world-writable on {}", path.display())));
    }
    if mode & 0o020 != 0 {
        // Strict checks can revisit the marker as a sensitive leaf or HEAD's
        // parent. Only the root's own directory marker gets the same relief.
        let repo_dir = mode & 0o170_000 == 0o040_000 && repo.is_some_and(|root| {
            root.starts_with(path) || (path.parent() == Some(root) && path.ends_with(".git"))
        });
        if !repo_dir || !crate::sys::is_upg_group(uid, st.gid) {
            return Err(err(ErrorKind::UnsafeAcl, "goodfence-sec02-group-writable", format!("SEC-02 0o020 group-writable on {}", path.display())));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_broken_git_marker(dir: &Path, repo: Option<&Path>) -> FenceResult<()> {
    let dot_git = dir.join(".git");
    let Ok(st) = crate::sys::lstat_posix(&dot_git) else { return Ok(()); };
    let ft = st.mode & 0o170_000;
    if ft == 0o120_000 || (ft != 0o040_000 && ft != 0o100_000) {
        return Err(err(ErrorKind::CustodyEscape, "goodfence-broken-git-marker", format!("broken/symlink .git at {}", dot_git.display())));
    }
    check_posix_bits(&dot_git, &st, repo)?;
    if ft == 0o100_000 {
        let dh = SafeDirHandle::open_root(dir)?;
        let (fh, _) = dh.open_child_file(".git", None)?;
        let (bytes, _) = fh.read_all_bounded(4096)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| err(ErrorKind::CustodyEscape, "goodfence-broken-git-marker", "non-UTF-8 .git"))?;
        let target = text
            .strip_prefix("gitdir:")
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| err(ErrorKind::CustodyEscape, "goodfence-broken-git-marker", format!("broken inner .git at {}", dot_git.display())))?;
        paths::reject_hostile_os_path(Path::new(target))?;
    }
    Ok(())
}

#[cfg(unix)]
fn check_posix_ancestors(start_dir: &Path, repo: Option<&Path>, check_git_markers: bool) -> FenceResult<()> {
    let mut cur = Some(start_dir);
    while let Some(dir) = cur {
        let st = crate::sys::lstat_posix(dir)?;
        if repo != Some(dir) && is_sticky_temp_mode(st.mode) && (st.uid == 0 || st.uid == crate::sys::current_euid()) {
            break; // D5 generalized sticky temp ceiling: stop ascent & skip direct .git probe.
        }
        check_posix_bits(dir, &st, repo)?;
        if check_git_markers {
            check_broken_git_marker(dir, repo)?;
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Lease directories never qualify for the repository private-group exception.
#[cfg(unix)]
pub(crate) fn check_lease_parent(dir: &SafeDirHandle, _: bool) -> FenceResult<AclReport> {
    crate::sys::verify_lease_parent(dir)?;
    check_posix_ancestors(dir.path(), None, true)?;
    Ok(AclReport::default())
}

#[cfg(windows)]
pub(crate) fn check_lease_parent(dir: &SafeDirHandle, strict: bool) -> FenceResult<AclReport> {
    check_host_acls(dir, &[], strict)
}

/// Check the repository and ancestors. Strict mode includes sensitive leaves.
pub fn check_host_acls(repo_root: &SafeDirHandle, sensitive_leaves: &[&Path], strict_host: bool) -> FenceResult<AclReport> {
    for leaf in sensitive_leaves {
        paths::reject_hostile_os_path(leaf)?;
    }
    #[cfg(unix)]
    {
        let repo = Some(repo_root.path());
        check_posix_ancestors(repo_root.path(), repo, true)?;
        if strict_host {
            for leaf in sensitive_leaves {
                let st = crate::sys::lstat_posix(leaf)?;
                check_posix_bits(leaf, &st, repo)?;
                if let Some(parent) = leaf.parent() {
                    check_posix_ancestors(parent, repo, false)?;
                }
            }
        }
        Ok(AclReport::default())
    }
    #[cfg(windows)]
    {
        let mut report = AclReport::default();
        let root = repo_root.path();
        let mut check = |path: &Path, leaf: bool| -> FenceResult<()> {
            let info = if path == root {
                crate::sys::inspect_win_acl_handle(repo_root)?
            } else {
                crate::sys::inspect_win_acl_path(path)?
            };
            if let Some(w) = info.evaluate(&path.display().to_string(), leaf, strict_host)? {
                report.warnings.push(w);
            }
            Ok(())
        };
        for dir in root.ancestors() {
            check(dir, false)?;
        }
        if strict_host {
            for &leaf in sensitive_leaves {
                for path in leaf.ancestors() {
                    check(path, path == leaf)?;
                }
            }
        }
        Ok(report)
    }
}

/// Bind both permissions and bytes to the same opened file and directory.
pub(crate) fn read_private(dir: &SafeDirHandle, name: &str, limit: u64) -> FenceResult<Vec<u8>> {
    read_private_with_identity(dir, name, limit).map(|(bytes, _)| bytes)
}

pub(crate) fn read_private_with_identity(
    dir: &SafeDirHandle,
    name: &str,
    limit: u64,
) -> FenceResult<(Vec<u8>, FileIdentity)> {
    crate::sys::verify_private_state_dir(dir)?;
    let (file, opened) = dir.open_child_file(name, None)?;
    crate::sys::verify_private_file_handle(&file)?;
    let (bytes, after) = file.read_all_bounded(limit)?;
    if opened != after {
        return Err(err(ErrorKind::ConcurrentChurn, "goodfence-private-churn", "private file changed"));
    }
    crate::sys::verify_private_file_handle(&file)?;
    Ok((bytes, after))
}
