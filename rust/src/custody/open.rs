#![forbid(unsafe_code)]

//! The command chooses a role. The reader names the use of the entry, independently of its spelling.
use crate::sys::{SafeDirHandle as Dir, SafeFileHandle};
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult, FileIdentity};
#[cfg(unix)]
use super::metadata::is_sticky_temp_mode;
use std::path::Path;

use super::metadata::Permit;

impl Dir {
    /// Handle-relative content reads. The caller supplies an identity or applies its own stricter rule.
    pub fn open_child_file(&self, name: &str, expected: Option<&FileIdentity>) -> FenceResult<(SafeFileHandle, FileIdentity)> {
        Custody::of(Role::Read).file(self, name, What::Kept, expected)
    }

    pub(crate) fn link_text(&self, name: &str) -> FenceResult<std::path::PathBuf> {
        self.readlink_child(Permit(()), name)
    }

    #[cfg(unix)]
    pub fn open_root(path: &Path) -> FenceResult<Self> {
        anchor(path, true)
    }

    #[cfg(unix)]
    pub fn open_child_dir(&self, name: &str) -> FenceResult<Self> {
        super::paths::validate_single_component(name)?;
        self.listed_folder(name.as_bytes())
    }

    #[cfg(unix)]
    pub(crate) fn listed_folder(&self, name: &[u8]) -> FenceResult<Self> {
        self.open_raw_dir(Permit(()), name)
    }

    /// A folder on the way to another one, which this user may have to pass without listing it. Its owner and its mode
    /// count as those of any other. Nothing can be listed through it: `listed` ends the way.
    #[cfg(unix)]
    pub(crate) fn passed_child_dir(&self, name: &str) -> FenceResult<Self> {
        super::paths::validate_single_component(name)?;
        self.pass_raw_dir(Permit(()), name.as_bytes())
    }

    /// Windows needs the right to list each folder on the way too, as before.
    #[cfg(windows)]
    pub(crate) fn passed_child_dir(&self, name: &str) -> FenceResult<Self> { self.open_child_dir(name) }

    #[cfg(windows)]
    pub(crate) fn listed(self) -> FenceResult<Self> { Ok(self) }
}

/// An anchor can have search-only ancestors. When Git decides ownership, admission follows separately.
#[cfg(unix)]
pub(crate) fn anchor(path: &Path, own: bool) -> FenceResult<Dir> {
    let dir = Dir::open_anyones(Permit(()), path)?;
    if own { dir.verify_owner()?; }
    Ok(dir)
}

pub(crate) const CHANGED: &str = "generation changed";

pub(crate) fn churn() -> FenceError {
    FenceError::new(ErrorKind::ConcurrentChurn, "goodfence-lease-invalid", CHANGED)
}

pub(crate) fn entry(dir: &Dir, name: &str) -> FenceResult<Option<crate::types::DirEntryMeta>> {
    dir.listed_child(name)?.map(|e| Ok(crate::types::DirEntryMeta { identity: identity_now(dir, &e)?, ..e })).transpose()
}

/// A folder on Windows says what a file was when it was last closed under this name. A change through another hard link
/// is missing there, so the file itself has to say it.
pub(crate) fn identity_now(dir: &Dir, listed: &crate::types::DirEntryMeta) -> FenceResult<FileIdentity> {
    let Some(name) = str::from_utf8(&listed.raw_name).ok().filter(|_| cfg!(windows) && listed.kind == EntryKind::File) else {
        return Ok(listed.identity);
    };
    #[cfg(windows)]
    if let Some(now) = dir.state_by_name(name, &listed.identity) {
        return Ok(now);
    }
    match dir.lookup_child(name) {
        Ok(now) => now.map(|e| e.identity).ok_or_else(churn),
        // Whoever may not ask may not read either, and the reader says that.
        Err(_) => Ok(listed.identity),
    }
}

/// Git deletes files while it tidies up. A listed name that is gone is a change, not a fault.
pub(crate) fn gone(dir: &Dir, name: &str, e: FenceError) -> FenceError {
    match entry(dir, name) {
        Ok(None) => churn(),
        // Another file went away while this folder was listed.
        Err(now) if now.kind == ErrorKind::ConcurrentChurn => now,
        _ => e,
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Foreign {
    Take,
    #[cfg(unix)]
    PassOver,
    Refuse,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role { Read, Check, Push, Attach, Stop }

#[derive(Clone, Copy)]
pub(crate) enum What { Kept, Settings, Pointer, Marker, Pin, Policy, Back, Attributes }

#[derive(Clone, Copy)]
pub(crate) struct Custody(Role);

/// Only the handle that passed the rule may supply these bytes.
pub(crate) struct Said(Vec<u8>);

impl std::ops::Deref for Said {
    type Target = [u8];
    fn deref(&self) -> &[u8] { &self.0 }
}

impl Said {
    pub(crate) fn into_bytes(self) -> Vec<u8> { self.0 }
}

impl Custody {
    pub(crate) const fn of(role: Role) -> Self { Self(role) }

    pub(crate) fn defers_attributes(self) -> bool { self.0 == Role::Push }

    pub(crate) fn checks_layers(self) -> bool { matches!(self.0, Role::Check | Role::Stop) }

    fn needs(self, what: What) -> bool {
        use Role::*;
        match what {
            What::Kept => false,
            What::Settings | What::Pointer => true,
            What::Marker => matches!(self.0, Push | Attach | Stop),
            What::Pin => matches!(self.0, Push | Check | Stop),
            What::Policy => self.0 == Attach,
            What::Back => matches!(self.0, Attach | Stop),
            What::Attributes => self.0 == Push,
        }
    }

    #[cfg(all(unix, test))]
    fn judge(self, what: What, path: &Path, uid: u32, mode: u32) -> FenceResult<()> {
        if !self.needs(what) { return Ok(()); }
        verify_owner(uid, path)?;
        not_public(mode, path)
    }

    pub(crate) fn file(
        self, dir: &Dir, name: &str, what: What, expected: Option<&FileIdentity>,
    ) -> FenceResult<(SafeFileHandle, FileIdentity)> {
        #[cfg(unix)]
        return dir.open_checked(Permit(()), name, expected, |uid, mode, rights| {
            if !self.needs(what) { return Ok(()); }
            let path = dir.path().join(name);
            verify_owner(uid, &path)?;
            not_public(mode, &path)?;
            if matches!(what, What::Pointer) && self.written() { group(&path, &rights(), true)?; }
            Ok(())
        });
        #[cfg(windows)]
        {
            let _ = (self, what);
            dir.open_checked(Permit(()), name, expected)
        }
    }

    pub(crate) fn read(
        self, dir: &Dir, name: &str, what: What, expected: Option<&FileIdentity>, limit: u64,
    ) -> FenceResult<(Said, FileIdentity)> {
        let (file, id) = self.file(dir, name, what, expected)?;
        let (bytes, after) = file.read_all_bounded(limit)?;
        if after != id || expected.is_some_and(|e| e != &id) {
            return Err(churn());
        }
        Ok((Said(bytes), id))
    }

    pub(crate) fn optional(self, dir: &Dir, name: &str, what: What, limit: u64) -> FenceResult<Option<Said>> {
        let Some(entry) = entry(dir, name)? else { return Ok(None) };
        self.read(dir, name, what, Some(&entry.identity), limit)
            .map(|(bytes, _)| Some(bytes))
            .map_err(|e| gone(dir, name, e))
    }
}

#[cfg(unix)]
fn has_nonroot_link(steps: &[super::paths::Step]) -> bool {
    steps.iter().any(|s| s.target.is_some() && s.folder.parent().is_some())
}

fn io(e: std::io::Error) -> FenceError {
    FenceError::new(ErrorKind::IoRefusal, "goodfence-settings-read", e.to_string())
}

impl Custody {
    pub(crate) fn settings(self, path: &Path, foreign: Foreign) -> FenceResult<Option<Said>> {
        use std::io::{ErrorKind::{NotADirectory, NotFound, PermissionDenied}, Read};
        const LIMIT: u64 = 1 << 20;
        let empty = || Ok(Some(Said(Vec::new())));
        if cfg!(windows) && path.as_os_str().eq_ignore_ascii_case("NUL") { return empty(); }
        let missing = |e: &std::io::Error| matches!(e.kind(), NotFound | NotADirectory | PermissionDenied);
        #[cfg(unix)]
        if !matches!(foreign, Foreign::Take) {
            let read = || {
                let (real, steps) = match super::paths::follow(path) {
                    Ok(followed) => followed,
                    Err(e) if missing(&e) => return Ok(None),
                    Err(e) => return Err(io(e)),
                };
                for step in steps.iter().filter(|s| s.target.is_some()) {
                    let Some(name) = &step.name else { continue };
                    let link = step.folder.join(name);
                    verify_owner(crate::sys::lstat_posix(&link)?.uid, &link)?;
                }
                let has_link = has_nonroot_link(&steps);
                // An absent settings file under a linked home supplies no authority. A link at the
                // file itself still needs its whole path checked, even when its target is missing.
                if has_link && steps.last().is_some_and(|s| s.is_last && s.target.is_none())
                    && real.symlink_metadata().is_err_and(|e| e.kind() == NotFound)
                {
                    return Ok(None);
                }
                let dir_steps = if steps.last().is_some_and(|s| s.name.is_some() && s.target.is_none()) {
                    &steps[..steps.len() - 1]
                } else {
                    &steps[..]
                };
                let checked_dir = if has_link {
                    let target_dir = if dir_steps.len() == steps.len() {
                        real.as_path()
                    } else {
                        real.parent().ok_or_else(churn)?
                    };
                    match self.walk(target_dir, dir_steps, Walk::Settings) {
                        Ok(dir) => Some(dir),
                        Err(e) if e.kind == ErrorKind::IoRefusal && real.metadata().is_err_and(|err| missing(&err)) => None,
                        Err(e) => return Err(e),
                    }
                } else {
                    None
                };
                match real.metadata() {
                    Ok(st) if !st.is_file() => return empty(),
                    Err(e) if missing(&e) => return Ok(None),
                    Err(e) => return Err(io(e)),
                    _ => {}
                }
                let parent = real.parent().ok_or_else(churn)?;
                let name = real.file_name().and_then(|name| name.to_str()).ok_or_else(churn)?;
                let dir = match checked_dir {
                    Some(dir) => dir,
                    None => anchor(parent, false)?,
                };
                if dir.path() != parent { return Err(churn()); }
                self.read(&dir, name, What::Settings, None, LIMIT).map(|(bytes, _)| Some(bytes))
            };
            return match read() {
                Err(e) if e.kind == ErrorKind::UnsafeAcl && matches!(foreign, Foreign::PassOver) => empty(),
                result => result,
            };
        }
        match path.metadata() {
            Ok(st) if !st.is_file() => return empty(),
            Err(e) if missing(&e) => return Ok(None),
            Err(e) => return Err(io(e)),
            _ => {}
        }
        #[cfg(windows)]
        let _ = foreign;
        let file = match std::fs::File::open(path) {
            Err(e) if missing(&e) => return Ok(None),
            other => other.map_err(io)?,
        };
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes).map_err(io)?;
        if bytes.len() as u64 > LIMIT {
            return Err(io(std::io::Error::other("the file is larger than 1 MiB")));
        }
        Ok(Some(Said(bytes)))
    }
}

#[cfg(unix)]
pub(crate) fn trusted_home_ancestor_bits(uid: u32, mode: u32, us: u32) -> bool {
    (uid == 0 || uid == us) && (mode & 0o002 == 0 || (uid == 0 && mode & 0o1000 != 0))
}

#[cfg(unix)]
pub(crate) fn owner_ok(uid: u32) -> bool {
    uid == 0 || uid == crate::sys::current_euid()
}

#[cfg(unix)]
/// Refuses what belongs neither to this user nor to the system.
pub(crate) fn verify_owner(uid: u32, path: &Path) -> FenceResult<()> {
    if owner_ok(uid) { return Ok(()); }
    let us = crate::sys::current_euid();
    let shown = path.display();
    let mut message = format!(
        "`{shown}` belongs to user {uid}, and goodfence runs as user {us}. Run it as user {uid}, or give this to user {us}: `chown -R {us} {shown}`"
    );
    if path.join(".git").symlink_metadata().is_ok() {
        message += &format!(
            ". If only the folder itself is that of user {uid} and you trust them, `git config --global --add safe.directory {shown}` \
             is enough for `check --ci`, `doctor` and `review pack`"
        );
    }
    Err(FenceError::new(ErrorKind::UnsafeAcl, crate::types::OTHER_OWNER, message))
}

/// To take over a folder above the project, such as the home folder of somebody else, is no way out.
#[cfg(unix)]
fn above(e: FenceError, uid: u32, path: &Path) -> FenceError {
    if e.code != crate::types::OTHER_OWNER { return e; }
    let us = crate::sys::current_euid();
    let message = format!(
        "`{}` belongs to user {uid}, who can replace everything below it, and goodfence runs as user {us}. \
         Work in a folder where each one above belongs to user {us} or to the system",
        path.display()
    );
    FenceError { message, ..e }
}

#[cfg(unix)]
pub(crate) fn check_posix_bits(path: &Path, st: &crate::sys::PosixStatInfo, repo: Option<&Path>) -> FenceResult<()> {
    if st.mode & 0o170_000 != 0o120_000 {
        verify_owner(st.uid, path).map_err(|e| FenceError { code: "goodfence-acl-owner", ..e })?;
    }
    check_rights(path, st, repo)
}

/// The same for a folder whose owner somebody else decides about.
#[cfg(unix)]
pub(crate) fn check_rights(path: &Path, st: &crate::sys::PosixStatInfo, repo: Option<&Path>) -> FenceResult<()> {
    let mode = st.mode;
    if (mode & 0o170_000) == 0o120_000 {
        return Err(FenceError::new(ErrorKind::CustodyEscape, "goodfence-acl-symlink", format!("symlink rejected: {}", path.display())));
    }
    if mode & 0o002 != 0 {
        return Err(FenceError::new(ErrorKind::UnsafeAcl, "goodfence-sec02-world-writable", format!("SEC-02 0o002 world-writable on {}", path.display())));
    }
    let repo_dir = mode & 0o170_000 == 0o040_000 && repo.is_some_and(|root| {
        root.starts_with(path) || (path.parent() == Some(root) && path.ends_with(".git"))
    });
    group(path, st, repo_dir)
}

#[cfg(unix)]
fn group(path: &Path, st: &crate::sys::PosixStatInfo, private: bool) -> FenceResult<()> {
    if st.mode & 0o020 != 0 && (!private || !st.has_own_group()) {
        return Err(FenceError::new(ErrorKind::UnsafeAcl, "goodfence-sec02-group-writable", format!("SEC-02 0o020 group-writable on {}", path.display())));
    }
    Ok(())
}

#[cfg(unix)]
fn trusted(uid: u32, mode: u32, path: &Path) -> FenceResult<()> {
    if is_sticky_temp_mode(mode) { return Ok(()); }
    verify_owner(uid, path)?;
    not_public(mode, path)
}

#[cfg(unix)]
fn not_public(mode: u32, path: &Path) -> FenceResult<()> {
    if mode & 0o002 == 0 { return Ok(()); }
    let message = format!("everybody can change `{0}`: run `chmod o-w {0}`", path.display());
    Err(FenceError::new(ErrorKind::UnsafeAcl, "goodfence-sec02-world-writable", message))
}

#[cfg(unix)]
pub(crate) fn check_marker(path: &Path, st: &crate::sys::PosixStatInfo) -> FenceResult<()> {
    verify_owner(st.uid, path)?;
    not_public(st.mode, path)?;
    group(path, st, true)
}

#[cfg(unix)]
impl Dir {
    pub(crate) fn verify_owner(&self) -> FenceResult<()> {
        verify_owner(self.at_open().0, self.path())
    }

    /// Nobody can read the access list through a handle that only passes, so the group counts as one of strangers.
    fn unread_list(&self, e: FenceError) -> FenceError {
        if !self.is_passage() { return e; }
        let message = format!("{}. Its access list could not be read, because you may not list it: `chmod u+r` by its owner helps", e.message);
        FenceError { message, ..e }
    }

    pub(crate) fn own_closed(&self) -> FenceResult<()> {
        let (uid, mode) = self.at_open();
        verify_owner(uid, self.path())?;
        not_public(mode, self.path())
    }

    pub(crate) fn trusted_for(&self, user: u32) -> FenceResult<()> {
        let (uid, mode) = self.at_open();
        if uid != user { verify_owner(uid, self.path())?; }
        not_public(mode, self.path())
    }

    pub(crate) fn trusted(&self) -> FenceResult<()> {
        let (uid, mode) = self.at_open();
        trusted(uid, mode, self.path())
    }
}

impl Custody {
    pub(crate) fn admit(self, folders: &[&Dir], trusted_by_git: impl FnOnce() -> FenceResult<bool>) -> FenceResult<()> {
        #[cfg(unix)]
        if let Some(refusal) = folders.iter().find_map(|dir| dir.verify_owner().err()) && !trusted_by_git()? {
            return Err(refusal);
        }
        #[cfg(windows)]
        let _ = (folders, trusted_by_git);
        Ok(())
    }

    pub(crate) fn folder(self, root: &Dir, name: &str) -> FenceResult<Dir> {
        let dir = root.open_child_dir(name)?;
        #[cfg(unix)]
        if matches!(self.0, Role::Attach | Role::Check | Role::Stop) {
            dir.own_closed()?;
        }
        Ok(dir)
    }

    /// The common folder of a linked worktree is outside the checkout Git was asked to trust.
    pub(crate) fn repository(self, root: &Dir, git: &Dir, common: &Dir, linked: bool) -> FenceResult<()> {
        #[cfg(unix)]
        {
            let uid = common.at_open().0;
            if linked {
                verify_owner(uid, common.path())?;
            }
            if matches!(self.0, Role::Attach | Role::Stop) && uid != crate::sys::current_euid() {
                let why = format!("the common Git folder `{}` must belong to the current user", common.path().display());
                return Err(FenceError::new(ErrorKind::UnsafeAcl, crate::types::OTHER_OWNER, why));
            }
            if matches!(self.0, Role::Push | Role::Attach | Role::Stop) {
                git.own_closed()?;
                common.own_closed()?;
                if self.written() {
                    group(git.path(), &git.rights()?, true)?;
                    group(common.path(), &common.rights()?, true)?;
                }
                if linked {
                    let worktrees = common.open_child_dir("worktrees")?;
                    worktrees.trusted()?;
                    if self.written() {
                        group(worktrees.path(), &worktrees.rights()?, true)?;
                    }
                }
                if is_sticky_temp_mode(root.at_open().1) { not_public(root.at_open().1, root.path())?; }
                if self.0 == Role::Push {
                    let through = self.way(git.path())?;
                    if through.dir_identity()? != git.dir_identity()? { return Err(churn()); }
                }
            }
        }
        #[cfg(windows)]
        let _ = (root, git, common, linked);
        Ok(())
    }
}

#[cfg(unix)]
impl Custody {
    pub(crate) fn project(self, path: &Path) -> FenceResult<()> {
        let root = self.way(path)?;
        not_public(root.at_open().1, root.path())?;
        if root.lookup_child(".goodfence")?.is_some_and(|e| e.kind == crate::types::EntryKind::Dir) {
            self.folder(&root, ".goodfence")?;
        }
        Ok(())
    }

    /// Keep each directory until the next component is bound. In particular, a `..` may leave a directory
    /// only after that directory has answered. A link restarts at its actual parent or at the filesystem root.
    pub(crate) fn way(self, path: &Path) -> FenceResult<Dir> {
        let (real, steps) = super::paths::follow(path).map_err(io)?;
        self.walk(&real, &steps, Walk::Way)
    }

    pub(crate) fn checkout(self, path: &Path) -> FenceResult<Dir> {
        let (real, steps) = super::paths::follow(path).map_err(io)?;
        self.walk(&real, &steps, Walk::Checkout)
    }

    fn walk(self, real: &Path, steps: &[super::paths::Step], kind: Walk) -> FenceResult<Dir> {
        use std::os::unix::ffi::OsStrExt;
        let mut stack = vec![Dir::open_root(Path::new("/"))?];
        for step in steps {
            let dir = stack.last().ok_or_else(churn)?;
            if dir.path() != step.folder { return Err(churn()); }
            let Some(name) = &step.name else {
                if stack.len() > 1 { stack.pop(); }
                continue;
            };
            if let Some(target) = &step.target {
                let name = name.to_str().ok_or_else(churn)?;
                let link = dir.path().join(name);
                let before = dir.stat_child(name)?;
                let st = crate::sys::lstat_posix(&link)?;
                verify_owner(st.uid, &link)?;
                if before.identity.volume_id != u128::from(st.dev) || before.identity.file_id != u128::from(st.ino)
                    || dir.link_text(name)? != *target || dir.stat_child(name)?.identity != before.identity
                {
                    return Err(churn());
                }
                if target.is_absolute() { stack.truncate(1); }
            } else {
                let child = dir.pass_raw_dir(Permit(()), name.as_os_str().as_bytes())?;
                let (uid, mode) = child.at_open();
                let judge = || -> FenceResult<()> {
                    match kind {
                        Walk::Settings => {
                            if !trusted_home_ancestor_bits(uid, mode, crate::sys::current_euid()) {
                                verify_owner(uid, child.path())?;
                                not_public(mode, child.path())?;
                            }
                        }
                        Walk::Way | Walk::Checkout => {
                            child.trusted()?;
                            if is_sticky_temp_mode(mode) && self.written() {
                                verify_owner(uid, child.path())?;
                            }
                            if (matches!(kind, Walk::Checkout) || self.written()) && !is_sticky_temp_mode(mode) && mode & 0o020 != 0 {
                                group(child.path(), &child.rights()?, true).map_err(|e| child.unread_list(e))?;
                            }
                        }
                    }
                    Ok(())
                };
                judge().map_err(|e| if child.path() == real { e } else { above(e, uid, child.path()) })?;
                stack.push(child);
            }
        }
        let dir = stack.pop().filter(|dir| dir.path() == real).ok_or_else(churn)?.listed()?;
        if matches!(kind, Walk::Settings) {
            not_public(dir.at_open().1, dir.path())?;
        }
        Ok(dir)
    }

    /// Doctor reports whether a hook could trust these groups without opening the repository as a writer.
    pub(crate) fn hook_groups(self, root: &Path, git: &Dir, common: &Dir) -> FenceResult<()> {
        let marker = root.join(".git");
        group(&marker, &crate::sys::lstat_posix(&marker)?, true)?;
        group(git.path(), &git.rights()?, true)?;
        group(common.path(), &common.rights()?, true)?;
        let check_ancestors = |start: &Path| -> FenceResult<()> {
            for path in start.ancestors() {
                let st = crate::sys::lstat_posix(path)?;
                if path != start && is_sticky_temp_mode(st.mode) && owner_ok(st.uid) { break; }
                group(path, &st, true)?;
            }
            Ok(())
        };
        check_ancestors(root)?;
        if git.path() != root.join(".git") {
            check_ancestors(git.path())?;
        }
        if common.path() != git.path() && common.path() != root.join(".git") {
            check_ancestors(common.path())?;
        }
        Ok(())
    }

    pub(crate) fn written(self) -> bool { matches!(self.0, Role::Attach | Role::Stop) }
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum Walk { Way, Checkout, Settings }

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn only_authority_for_this_role_needs_a_trusted_writer() {
        use Role::*;
        use What::*;
        let path = Path::new("file");
        for (what, needs) in [
            (Kept, &[][..]), (Settings, &[Read, Check, Push, Attach, Stop]),
            (Pointer, &[Read, Check, Push, Attach, Stop]),
            (Marker, &[Push, Attach, Stop]), (Pin, &[Push, Check, Stop]),
            (Policy, &[Attach]), (Back, &[Attach, Stop]), (Attributes, &[Push]),
        ] {
            for role in [Read, Check, Push, Attach, Stop] {
                let rule = Custody::of(role);
                let us = crate::sys::current_euid();
                for (owner, mode, safe) in [(us, 0o644, true), (0, 0o664, true), (us + 1, 0o644, false), (us, 0o666, false)] {
                    assert_eq!(rule.judge(what, path, owner, mode).is_ok(), safe || !needs.contains(&role));
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn root_level_system_link_does_not_mark_settings_as_linked() {
        use super::super::paths::Step;
        use std::path::PathBuf;
        let root_link = Step {
            folder: PathBuf::from("/"),
            name: Some(PathBuf::from("var")),
            target: Some(PathBuf::from("/private/var")),
            is_last: false,
        };
        let home_file = Step {
            folder: PathBuf::from("/private/var/home"),
            name: Some(PathBuf::from(".gitconfig")),
            target: None,
            is_last: true,
        };
        assert!(!has_nonroot_link(&[root_link, home_file]));
        let user_link = Step {
            folder: PathBuf::from("/private/var/home"),
            name: Some(PathBuf::from(".gitconfig")),
            target: Some(PathBuf::from("../dots/c")),
            is_last: true,
        };
        assert!(has_nonroot_link(&[user_link]));
    }
}
