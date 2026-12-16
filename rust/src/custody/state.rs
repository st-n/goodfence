#![forbid(unsafe_code)]
#[cfg(unix)]
use crate::{custody, sys};
use crate::{
    custody::paths,
    types::{ErrorKind, FenceError, FenceResult},
};
use std::path::{Component, Path, PathBuf};
fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(kind, code, msg)
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let v = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(windows))]
    let v = std::env::var_os("HOME");
    v.filter(|s| !s.is_empty()).map(PathBuf::from)
}

pub(crate) fn state_base(cache: bool) -> FenceResult<PathBuf> {
    let base = if let Some(explicit) = std::env::var_os("GOODFENCE_STATE_DIR").filter(|v| !v.is_empty()) {
        let s = explicit.to_str().ok_or_else(|| {
            err(
                ErrorKind::UnsafePathName,
                "goodfence-state-utf8",
                "non-UTF-8 GOODFENCE_STATE_DIR",
            )
        })?;
        if s == "~" {
            home_dir().ok_or_else(|| err(ErrorKind::UnsafeAcl, "goodfence-state-home", "HOME unavailable"))?
        } else if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
            home_dir()
                .ok_or_else(|| err(ErrorKind::UnsafeAcl, "goodfence-state-home", "HOME unavailable"))?
                .join(rest)
        } else {
            PathBuf::from(s)
        }
    } else {
        #[cfg(windows)]
        let env_base = std::env::var_os("LOCALAPPDATA").unwrap_or_default();
        #[cfg(not(windows))]
        let env_base =
            std::env::var_os(if cache { "XDG_CACHE_HOME" } else { "XDG_STATE_HOME" }).unwrap_or_default();
        let p = PathBuf::from(&env_base);
        let root = if !env_base.is_empty() && p.is_absolute() {
            p
        } else {
            let home = home_dir()
                .ok_or_else(|| err(ErrorKind::UnsafeAcl, "goodfence-state-home", "HOME unavailable"))?;
            if cache {
                home.join(".cache")
            } else {
                home.join(".local").join("state")
            }
        };
        root.join("goodfence")
    };
    validate_state_base_path(&base)?;
    Ok(base)
}

pub(crate) fn validate_state_base_path(base: &Path) -> FenceResult<()> {
    if !base.is_absolute()
        || base.file_name().is_none()
        || base.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(err(
            ErrorKind::UnsafeAcl,
            "goodfence-state-invalid",
            format!("invalid absolute state dir: {}", base.display()),
        ));
    }
    paths::reject_hostile_os_path(base)
}

pub(crate) fn reject_git_ancestors(path: &Path) -> FenceResult<()> {
    let mut cur = Some(path);
    while let Some(dir) = cur {
        #[cfg(unix)]
        if let Ok(st) = sys::lstat_posix(dir)
            && custody::metadata::is_sticky_temp_mode(st.mode)
        {
            break;
        }
        if dir.file_name().is_some_and(|n| n == ".git")
            || dir.join(".git").symlink_metadata().is_ok()
            || (dir.join("HEAD").is_file()
                && (dir.join("objects").is_dir() || dir.join("commondir").is_file()))
        {
            return Err(err(
                ErrorKind::CustodyEscape,
                "goodfence-state-in-git",
                "state directory inside Git worktree or admin",
            ));
        }
        cur = dir.parent();
    }
    Ok(())
}
