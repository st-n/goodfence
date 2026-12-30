#![forbid(unsafe_code)]
#[cfg(unix)]
use crate::{custody, sys};
use crate::{
    custody::{home::{HOME, Use, bind, locate}, paths},
    types::{ErrorKind, FenceError, FenceResult},
};
use std::path::{Component, Path, PathBuf};
fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(kind, code, msg)
}

pub(crate) fn state_base(cache: bool) -> FenceResult<PathBuf> {
    base_for(if cache { Use::Cache } else { Use::Memory })
}

/// The real folder that goodfence keeps for `what`.
pub(crate) fn base_for(what: Use) -> FenceResult<PathBuf> {
    let base = named_base(what)?;
    if what == Use::Cache {
        return Ok(base);
    }
    match bind(&base, what, "the state of goodfence") {
        Ok((real, _)) => Ok(real),
        // Whoever can replace the link chooses the folder.
        Err(e) if paths::has_link(&base) => Err(err(e.kind, "goodfence-state-link", e.message)),
        // Whoever opens it judges it, and says what is wrong with it.
        Err(_) => Ok(base),
    }
}

/// The same as the user names it. A folder that is not in the home folder is not looked at: a check that keeps nothing
/// must not touch it.
pub(crate) fn named_base(what: Use) -> FenceResult<PathBuf> {
    let named = std::env::var_os("GOODFENCE_STATE_DIR").filter(|named| !named.is_empty());
    let home = || {
        // Nobody makes a home folder only to put a cache there.
        let home = locate(what)?.filter(|home| what != Use::Cache || named.is_some() || home.is_dir());
        let home = home.ok_or_else(|| err(ErrorKind::UnsafeAcl, "goodfence-state-home", format!("there is no home folder to keep the state in: set {HOME}, or GOODFENCE_STATE_DIR to a folder of your own")))?;
        // A cache follows no link, and whoever opens its folder refuses one.
        if what == Use::Cache { Ok(home) } else { Ok(bind(&home, what, "the state of goodfence")?.0) }
    };
    let root = || -> FenceResult<PathBuf> {
        let (variable, below) = match (cfg!(windows), what) {
            (true, _) => ("LOCALAPPDATA", if what == Use::Cache { ".cache" } else { ".local/state" }),
            (false, Use::Cache) => ("XDG_CACHE_HOME", ".cache"),
            (false, _) => ("XDG_STATE_HOME", ".local/state"),
        };
        match std::env::var_os(variable).map(PathBuf::from).filter(|dir| dir.is_absolute()) {
            Some(dir) => Ok(dir),
            None => Ok(home()?.join(below)),
        }
    };
    let base = match &named {
        None => root()?.join("goodfence"),
        Some(named) => {
            let named = named.to_str().ok_or_else(|| err(ErrorKind::UnsafePathName, "goodfence-state-utf8", "non-UTF-8 GOODFENCE_STATE_DIR"))?;
            let below_home = named.strip_prefix('~').filter(|rest| rest.is_empty() || rest.starts_with(['/', '\\']));
            match below_home {
                // Whoever has no place of their own for a cache gets none, and a `~` is none.
                _ if what == Use::Cache => root().map(|_| named.into())?,
                Some(rest) => home()?.join(rest.trim_start_matches(['/', '\\'])).components().collect(),
                None => named.into(),
            }
        }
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

/// How to make a folder that lasts and that nobody else can write to, where the home folder itself is a repository.
#[cfg(not(windows))]
const OUTSIDE: &str = "To make one: sudo install -d -m 700 -o \"$(id -u)\" /var/lib/goodfence-\"$(id -u)\"";
#[cfg(windows)]
const OUTSIDE: &str = "A new folder in %PUBLIC% or in a temporary folder is no good place, because others can write there";

/// Whether Git keeps a repository in `dir`, whatever its name: a bare one, one apart from its files, or a linked one.
fn holds_a_repository(dir: &Path) -> bool {
    // Git also takes a `HEAD` that is a link, and the branch behind it may not be there yet.
    dir.join("HEAD").symlink_metadata().is_ok_and(|head| !head.is_dir()) && (dir.join("objects").is_dir() || dir.join("commondir").is_file())
}

/// Whether the system shares this folder among all users. Whoever owns a folder can give it the same rights.
#[cfg(unix)]
fn is_shared_temp(dir: &Path) -> bool {
    sys::lstat_posix(dir).is_ok_and(|st| st.uid == 0 && custody::metadata::is_sticky_temp_mode(st.mode))
}

#[cfg(windows)]
fn is_shared_temp(_dir: &Path) -> bool {
    false
}

/// Whether goodfence is meant to check this folder, whatever is left of its repository. A policy that somebody else
/// planted in a shared folder does not count.
pub(crate) fn holds_policy(dir: &Path) -> bool {
    dir.join(".goodfence").symlink_metadata().is_ok_and(|st| (st.is_dir() || st.is_symlink()) && is_trusted(&st))
}

#[cfg(unix)]
pub(crate) fn is_trusted(st: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    custody::open::owner_ok(st.uid())
}

#[cfg(not(unix))]
pub(crate) fn is_trusted(_st: &std::fs::Metadata) -> bool {
    true
}

/// Whether a file at `path` would lie in the folder where Git keeps a repository, even if none is there yet. Git starts
/// programs from there and reads settings that name others. `path` is absolute and has no links.
pub(crate) fn is_in_git_folder(path: &Path) -> bool {
    let is_named = |dir: &Path| dir.file_name().is_some_and(|name| paths::fold_key(&name.to_string_lossy()) == ".git");
    // Anybody can put the files of a repository into a shared temporary folder.
    path.ancestors().any(is_named) || path.ancestors().take_while(|dir| !is_shared_temp(dir)).any(holds_a_repository)
}

pub(crate) fn reject_git_ancestors(path: &Path) -> FenceResult<()> {
    // `/tmp` may be a link, and only the folder behind it shows that everybody writes there.
    #[cfg(unix)]
    let path = sys::behind_system_link(path.to_path_buf())?;
    let mut cur: Option<&Path> = Some(path.as_ref());
    while let Some(dir) = cur {
        if is_shared_temp(dir) {
            break;
        }
        if dir.file_name().is_some_and(|n| n == ".git")
            || dir.join(".git").symlink_metadata().is_ok()
            || holds_a_repository(dir)
        {
            return Err(err(
                ErrorKind::CustodyEscape,
                "goodfence-state-in-git",
                format!(
                    "the folder for the memory of goodfence, {}, lies in the Git repository {}, where Git can publish it or clean it \
                     away. Set GOODFENCE_STATE_DIR to a folder of your own outside of it, also for the program that starts your agent. {OUTSIDE}",
                    path.display(),
                    dir.display()
                ),
            ));
        }
        cur = dir.parent();
    }
    Ok(())
}
