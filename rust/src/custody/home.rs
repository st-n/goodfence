#![forbid(unsafe_code)]
//! The home folder and the folder for temporary files, for every use of them: `locate` finds the home folder, `bind`
//! opens a folder for a use or says why it may not, and `scratch` makes a private folder that goes away again.

use crate::{
    custody::paths,
    sys,
    types::{ErrorKind, FenceError, FenceResult},
};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub(crate) const HOME: &str = if cfg!(windows) { "USERPROFILE" } else { "HOME" };

fn refused(kind: ErrorKind, message: String) -> FenceError {
    FenceError::new(kind, "goodfence-home", message)
}

/// What a folder is for. This decides what stands in for a home folder that is not named, and who may write on the way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Use {
    /// The settings and skills of agent apps, their backups, and the list of accepted secrets.
    Settings,
    /// What the stop check and the counts remember.
    Memory,
    /// Facts that can be computed again.
    Cache,
    /// A project that gets a policy.
    Project,
    /// Folders that go away again.
    Temporary,
}

/// The home folder as this user names it, or `None` without one. Nothing is looked at yet.
pub(crate) fn locate(what: Use) -> FenceResult<Option<PathBuf>> {
    located(what, std::env::var_os(HOME), sys::account_home_dir)
}

/// Without the variable the account says it. An empty one names no folder, and it must never become `/`. Only the
/// memory asks the account then too: a stop check that cannot count holds nobody. A cache is not worth a guess.
fn located(what: Use, named: Option<OsString>, account: impl FnOnce() -> Option<PathBuf>) -> FenceResult<Option<PathBuf>> {
    let is_empty = named.as_ref().is_some_and(|named| named.is_empty());
    let home = match named {
        Some(named) if !is_empty => Some(PathBuf::from(named)),
        _ if what == Use::Cache || (is_empty && what != Use::Memory) => None,
        _ => account(),
    };
    let Some(home) = home else { return Ok(None) };
    if !home.is_absolute() {
        return Err(refused(ErrorKind::UnsafeAcl, format!("{HOME} is not set to an absolute path")));
    }
    paths::reject_hostile_os_path(&home)?;
    Ok(Some(home))
}

/// The real folder behind `path`, and whether it is there. Links of root and of this user are followed. A way that
/// another user can change is refused, and `purpose` says in the refusal what it leads to.
///
/// This asks each folder and link by its path, and access lists of macOS not at all. A group may be able to write on the
/// way, see below. So the caller opens the real folder part by part, follows no link and asks what it has opened.
#[cfg(unix)]
pub(crate) fn bind(path: &Path, what: Use, purpose: &str) -> FenceResult<(PathBuf, bool)> {
    use crate::custody::acl::{is_sticky_temp_mode, only_adds_names, trusted_home_ancestor};
    use std::io::ErrorKind::{NotADirectory, NotFound};
    paths::reject_hostile_os_path(path)?;
    let (real, steps) = paths::follow(path).map_err(|e| refused(ErrorKind::IoRefusal, format!("cannot follow `{}`: {e}", path.display())))?;
    let us = sys::current_euid();
    // In a shared folder of this user others can add names, but replace none. Among settings a new name counts already.
    let is_trusted = |st: &sys::PosixStatInfo| trusted_home_ancestor(st, us) || (what != Use::Settings && st.uid == us && is_sticky_temp_mode(st.mode));
    // Whoever can replace the link chooses the folder with the settings, and a new temporary folder can be replaced too.
    let is_shared = |st: &sys::PosixStatInfo, holds_link| (what == Use::Temporary || (what == Use::Settings && holds_link)) && !only_adds_names(st);
    let is_there = |dir: &Path, holds_link| match sys::lstat_posix(dir) {
        Ok(st) if !is_trusted(&st) => Err(refused(ErrorKind::UnsafeAcl, format!(
            "untrusted or world-writable {} `{}` on the way to {purpose}; {}", if dir.is_dir() { "folder" } else { "file" }, dir.display(),
            if st.uid == us { "run `chmod o-w` on it" } else { "use a folder owned by you" }
        ))),
        Ok(st) if is_shared(&st, holds_link) => Err(refused(ErrorKind::UnsafeAcl, format!(
            "a group can replace what lies in the folder `{}` on the way to {purpose}; run `chmod g-w` or use a path around it", dir.display()
        ))),
        Ok(_) => Ok(true),
        Err(_) if dir.symlink_metadata().is_err_and(|e| matches!(e.kind(), NotFound | NotADirectory)) => Ok(false),
        Err(e) => Err(e),
    };
    for step in &steps {
        if !is_there(&step.folder, step.target.is_some())? {
            return Ok((real, false));
        }
        if let Some(link) = step.name.as_ref().filter(|_| step.target.is_some()).map(|name| step.folder.join(name))
            && !super::open::owner_ok(sys::lstat_posix(&link)?.uid)
        {
            return Err(refused(ErrorKind::UnsafeAcl, format!("untrusted link `{}` on the way to {purpose}; use a path whose links belong to you", link.display())));
        }
    }
    let exists = is_there(&real, false)?;
    Ok((real, exists))
}

/// The same on Windows, but nobody asks here who may change the way. Whoever opens the state asks the access list of each
/// part then. For settings, `init` and `attach` nobody asks.
#[cfg(windows)]
pub(crate) fn bind(path: &Path, _what: Use, _purpose: &str) -> FenceResult<(PathBuf, bool)> {
    match crate::custody::acl::resolve_user_dir(path) {
        Ok(real) => Ok((real, true)),
        Err(e) if e.kind == ErrorKind::IoRefusal && path.symlink_metadata().is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) => Ok((path.to_path_buf(), false)),
        Err(e) => Err(e),
    }
}

/// The home folder whose settings may be read and changed.
pub(crate) fn settings_home() -> FenceResult<PathBuf> {
    let home = locate(Use::Settings)?.ok_or_else(|| refused(ErrorKind::UnsafeAcl, format!("there is no home folder: {HOME} is empty, or the account has none")))?;
    Ok(bind(&home, Use::Settings, "user settings")?.0)
}

/// A private folder for temporary files. It goes with this value.
pub(crate) struct Scratch {
    /// The real folder.
    pub(crate) path: PathBuf,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The places for temporary files, in the order in which they are tried.
fn temporary_places() -> Vec<PathBuf> {
    if cfg!(windows) {
        return vec![std::env::temp_dir()];
    }
    let named = ["TMPDIR", "TEMP", "TMP"].into_iter().filter_map(std::env::var_os).filter(|dir| !dir.is_empty());
    named.map(PathBuf::from).chain(["/tmp", "/var/tmp", "/usr/tmp"].map(PathBuf::from)).collect()
}

/// Makes a new private folder in the first place that takes one and where nobody else can put another in its stead.
pub(crate) fn scratch(name: &str) -> FenceResult<Scratch> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let builder = sys::private_builder();
    // A name that exists is never used or emptied: in a shared folder, somebody else can have prepared it.
    let make = |place: &Path| {
        let (folder, exists) = bind(place, Use::Temporary, "temporary files").map_err(|e| e.message)?;
        if !exists {
            return Err("it does not exist".to_owned());
        }
        loop {
            let path = folder.join(format!("goodfence-{name}-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
            match builder.create(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                made => return made.map(|()| Scratch { path }).map_err(|e| e.to_string()),
            }
        }
    };
    let mut failed = Vec::new();
    for place in temporary_places() {
        match make(&place) {
            Ok(made) => return Ok(made),
            Err(e) => failed.push(format!("`{}`: {e}", place.display())),
        }
    }
    Err(refused(ErrorKind::IoRefusal, format!("cannot create a temporary directory in {}", failed.join(", "))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_stands_in_for_a_home_folder_that_nobody_names() {
        let own = std::env::temp_dir().join("own");
        let ask = |what, named: Option<&str>| located(what, named.map(OsString::from), || Some(own.clone())).unwrap();
        for (what, unset, empty) in [(Use::Settings, true, false), (Use::Memory, true, true), (Use::Cache, false, false)] {
            assert_eq!(ask(what, None), unset.then(|| own.clone()), "{what:?} unset");
            assert_eq!(ask(what, Some("")), empty.then(|| own.clone()), "{what:?} empty");
            assert_eq!(ask(what, own.join("named").to_str()), Some(own.join("named")), "{what:?} named");
            assert!(located(what, Some("relative".into()), || None).is_err(), "{what:?} relative");
        }
        assert_eq!(located(Use::Memory, None, || None).unwrap(), None);
        #[cfg(unix)]
        assert!(sys::account_home_dir().is_some_and(|home| home.is_absolute()));
    }

    #[cfg(unix)]
    #[test]
    fn a_way_that_others_can_change_is_refused() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let top = scratch("bind").unwrap();
        let at = |name: &str| top.path.join(name);
        let folder = |name: &str, mode| {
            std::fs::create_dir(at(name)).unwrap();
            std::fs::set_permissions(at(name), std::fs::Permissions::from_mode(mode)).unwrap();
        };
        for (name, mode) in [("safe", 0o700), ("group", 0o2775), ("open", 0o777), ("shared", 0o1777)] {
            folder(name, mode);
            symlink(at("safe"), at(name).join("link")).unwrap();
        }
        symlink(at("safe"), at("own")).unwrap();
        let ask = |name: &str, what| bind(&at(name), what, "the test").ok();
        for (name, real, is_there) in [("safe", "safe", true), ("own", "safe", true), ("group/link", "safe", true), ("own/gone/deep", "safe/gone/deep", false)] {
            assert_eq!(ask(name, Use::Settings), Some((at(real), is_there)), "{name}");
        }
        for name in ["open", "open/link", "open/gone", "shared", "shared/link", "shared/gone"] {
            assert_eq!(ask(name, Use::Settings), None, "{name}");
            assert_eq!(ask(name, Use::Memory).is_some(), name.starts_with("shared"), "{name}");
        }
    }

    #[test]
    fn a_scratch_folder_goes_with_its_value() {
        let (one, two) = (scratch("test").unwrap(), scratch("test").unwrap());
        assert!(one.path != two.path && one.path.is_dir());
        let gone = one.path.clone();
        drop(one);
        assert!(!gone.exists() && two.path.is_dir());
    }
}
