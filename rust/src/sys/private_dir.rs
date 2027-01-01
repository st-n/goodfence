//! Create state directories with private permissions from the first instant.
#[cfg(unix)]
use super::unix::{
    SafeDirHandle, SafeFileHandle, current_euid, fstat_fd, mode_bits, verify_private_file_handle, verify_private_state_dir,
};
#[cfg(windows)]
use super::windows::{SafeDirHandle, inspect_win_acl_handle, verify_private_state_dir};
use crate::custody::paths;
use crate::types::{ErrorKind, FenceError, FenceResult};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::path::PathBuf;
use std::path::{Component, Path};

fn refused() -> FenceError {
    FenceError::new(
        ErrorKind::UnsafeAcl,
        "goodfence-state-dir",
        "unsafe private directory path or permissions",
    )
}

#[cfg(unix)]
fn created(result: io::Result<()>) -> FenceResult<()> {
    match result {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(FenceError::new(
            ErrorKind::IoRefusal,
            "goodfence-state-mkdir",
            e.to_string(),
        )),
    }
}

#[cfg(unix)]
fn child(parent: &SafeDirHandle, name: &str, create: bool) -> FenceResult<SafeDirHandle> {
    use crate::custody::metadata::is_sticky_temp_mode;
    let st = fstat_fd(parent.fd)?;
    let mode = mode_bits(st.st_mode);
    if (st.st_uid != current_euid() && st.st_uid != 0) || (mode & 0o022 != 0 && !is_sticky_temp_mode(mode)) {
        return Err(FenceError::new(ErrorKind::UnsafeAcl, "goodfence-state-way", format!(
            "the folder `{}` on the way belongs to another user, or others can write to it: run `chmod go-w` on it, or set \
             GOODFENCE_STATE_DIR to a folder elsewhere", parent.path().display()
        )));
    }
    match parent.passed_child_dir(name) {
        Err(_) if create => parent.ensure_child_dir(name),
        other => other,
    }
}

#[cfg(unix)]
impl SafeDirHandle {
    pub(crate) fn ensure_child_dir(&self, name: &str) -> FenceResult<Self> {
        self.ensure_dir(name, 0o700)
    }
    pub(crate) fn ensure_profile_dir(&self, name: &str) -> FenceResult<Self> {
        self.ensure_dir(name, 0o755)
    }
    fn ensure_dir(&self, name: &str, mode: libc::mode_t) -> FenceResult<Self> {
        paths::validate_single_component(name)?;
        if let Ok(existing) = self.open_child_dir(name) {
            return Ok(existing);
        }
        let c = std::ffi::CString::new(name).map_err(|_| refused())?;
        // The borrowed directory stays open and the single name is NUL terminated.
        if unsafe { libc::mkdirat(self.fd, c.as_ptr(), mode) } != 0 {
            created(Err(io::Error::last_os_error()))?;
        }
        self.open_child_dir(name)
    }
}

#[cfg(windows)]
fn child(parent: &SafeDirHandle, name: &str, create: bool) -> FenceResult<SafeDirHandle> {
    inspect_win_acl_handle(parent)?.verify(false)?;
    if !create { return parent.open_child_dir(name); }
    if let Ok(existing) = parent.open_child_dir(name) {
        return Ok(existing);
    }
    private(parent.ensure_child_dir(name)?)
}

impl SafeDirHandle {
    /// Preserve the Unix root ownership check when binding the client by handle.
    pub(crate) fn open_profile_client(&self, name: &str) -> FenceResult<Self> {
        let client = self.open_child_dir(name)?;
        #[cfg(unix)]
        client.verify_owner()?;
        Ok(client)
    }

    fn step_profile_client(&self, name: &str, create: bool) -> FenceResult<Self> {
        paths::validate_single_component(name)?;
        match self.lookup_child(name)? {
            Some(entry) if entry.kind == crate::types::EntryKind::Dir => self.open_profile_client(name),
            Some(_) => Err(FenceError::new(
                ErrorKind::CustodyEscape,
                "goodfence-profile-dir",
                "expected a plain directory",
            )),
            None if create => {
                let dir = self.ensure_profile_dir(name)?;
                #[cfg(unix)]
                dir.verify_owner()?;
                Ok(dir)
            }
            None => self.open_profile_client(name),
        }
    }

    /// Walk a multi-segment relative client path without following links, verifying plain directories and Unix ownership.
    pub(crate) fn open_profile_client_rel(&self, parts: &[&str]) -> FenceResult<Self> {
        let Some((&first, rest)) = parts.split_first() else {
            return Err(refused());
        };
        let mut cur = self.step_profile_client(first, false)?;
        for &part in rest {
            cur = cur.step_profile_client(part, false)?;
        }
        Ok(cur)
    }

    /// Walk a multi-segment relative client path, returning `Ok(None)` if any segment does not exist yet.
    pub(crate) fn try_open_profile_client_rel(&self, parts: &[&str]) -> FenceResult<Option<Self>> {
        let Some((&first, rest)) = parts.split_first() else {
            return Err(refused());
        };
        let step = |parent: &Self, name: &str| -> FenceResult<Option<Self>> {
            paths::validate_single_component(name)?;
            match parent.lookup_child(name)? {
                None => Ok(None),
                Some(entry) if entry.kind == crate::types::EntryKind::Dir => parent.open_profile_client(name).map(Some),
                Some(_) => Err(FenceError::new(
                    ErrorKind::CustodyEscape,
                    "goodfence-profile-dir",
                    "expected a plain directory",
                )),
            }
        };
        let Some(mut cur) = step(self, first)? else {
            return Ok(None);
        };
        for &part in rest {
            let Some(next) = step(&cur, part)? else {
                return Ok(None);
            };
            cur = next;
        }
        Ok(Some(cur))
    }

    /// Walk and create missing segments of a multi-segment relative client path without following links.
    pub(crate) fn ensure_profile_client_rel(&self, parts: &[&str]) -> FenceResult<Self> {
        let Some((&first, rest)) = parts.split_first() else {
            return Err(refused());
        };
        let mut cur = self.step_profile_client(first, true)?;
        for &part in rest {
            cur = cur.step_profile_client(part, true)?;
        }
        Ok(cur)
    }

    pub(crate) fn create_private_child(&self, name: &str) -> FenceResult<Self> {
        paths::validate_single_component(name)?;
        private(child(self, name, true)?.listed()?)
    }
    /// Open an existing owner-private child directory. Nothing is created.
    pub(crate) fn open_private_child(&self, name: &str) -> FenceResult<Self> {
        paths::validate_single_component(name)?;
        private(child(self, name, false)?.listed()?)
    }
}

fn private(dir: SafeDirHandle) -> FenceResult<SafeDirHandle> {
    verify_private_state_dir(&dir)?;
    #[cfg(unix)]
    if mode_bits(fstat_fd(dir.fd)?.st_mode) & 0o077 != 0 {
        return Err(refused());
    }
    Ok(dir)
}

/// Makes folders that only this user may enter. On Windows, the folder above hands its rights down.
pub(crate) fn private_builder() -> std::fs::DirBuilder {
    #[cfg(unix)]
    {
        let mut builder = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
    }
    #[cfg(windows)]
    std::fs::DirBuilder::new()
}

/// Bind every component without following links, including existing parents.
pub fn create_private_dir(path: &Path) -> FenceResult<SafeDirHandle> {
    bind_private_dir(path, true)
}

/// As `create_private_dir`, but every component must already exist.
pub fn open_private_dir(path: &Path) -> FenceResult<SafeDirHandle> {
    bind_private_dir(path, false)
}

fn bind_private_dir(path: &Path, create: bool) -> FenceResult<SafeDirHandle> {
    private(bind_dir(path, |dir, name| child(dir, name, create))?)
}

/// A profile may be redirected. Require a local, reparse-free chain without
/// imposing the more restrictive state-directory DACL on client settings.
pub(crate) fn open_profile_dir(path: &Path) -> FenceResult<SafeDirHandle> {
    bind_dir(path, SafeDirHandle::passed_child_dir)
}

/// The same, and `judge` is asked about each folder once it is open: another user can show one folder to whoever asks for
/// a path, and another one to whoever opens it.
pub(crate) fn open_judged_dir(path: &Path, judge: impl Fn(&SafeDirHandle) -> FenceResult<()>) -> FenceResult<SafeDirHandle> {
    let dir = bind_dir(path, |dir, name| judge(dir).and_then(|()| dir.passed_child_dir(name)))?;
    judge(&dir).map(|()| dir)
}

/// macOS keeps `/var`, `/tmp` and `/etc` as links to folders below `/private`, and some Linux systems do it with
/// `/home`. Only root can change an entry of `/`, so such a link is as safe as the folder. Any other link stays refused.
#[cfg(unix)]
pub(crate) fn behind_system_link(path: PathBuf) -> FenceResult<PathBuf> {
    use super::unix::lstat_posix;
    let mut parts = path.components();
    let (Some(Component::RootDir), Some(Component::Normal(first))) = (parts.next(), parts.next()) else { return Ok(path) };
    let (root, link) = (Path::new("/"), Path::new("/").join(first));
    let is_system_link = || -> FenceResult<bool> {
        let (above, st) = (lstat_posix(root)?, lstat_posix(&link)?);
        Ok(st.uid == 0 && st.mode & 0o170_000 == 0o120_000 && above.uid == 0 && above.mode & 0o022 == 0)
    };
    // The caller names a folder that is missing better than this.
    if !is_system_link().unwrap_or(false) {
        return Ok(path);
    }
    let target = std::fs::read_link(&link).map_err(|_| refused())?;
    // Joining an empty rest would add a slash, and a path with a slash at its end follows a second link.
    Ok(root.join(target).components().chain(parts).collect())
}

fn bind_dir(path: &Path, descend: impl Fn(&SafeDirHandle, &str) -> FenceResult<SafeDirHandle>) -> FenceResult<SafeDirHandle> {
    paths::reject_hostile_os_path(path)?;
    let path = std::path::absolute(path).map_err(|_| refused())?;
    #[cfg(unix)]
    let path = behind_system_link(path)?;
    let root = path.ancestors().last().ok_or_else(refused)?;
    let mut dir = SafeDirHandle::open_root(root)?;
    for part in path.strip_prefix(root).map_err(|_| refused())?.components() {
        let Component::Normal(name) = part else {
            return Err(refused());
        };
        let name = name.to_str().ok_or_else(refused)?;
        paths::validate_single_component(name)?;
        dir = descend(&dir, name)?;
    }
    dir.listed()
}

/// Advisory exclusive lock over one private state directory, released on drop. Unix locks the directory
/// descriptor (shared with Python). Windows and cache writers hold a private `.lock` file.
pub(crate) enum StateLock<'a> {
    #[cfg(unix)]
    Directory(&'a SafeDirHandle),
    File { file: std::fs::File, _dir: &'a SafeDirHandle },
}

impl Drop for StateLock<'_> {
    fn drop(&mut self) {
        match self {
            #[cfg(unix)]
            Self::Directory(dir) => dir.funlock(),
            Self::File { file, .. } => {
                let _ = file.unlock();
            }
        }
    }
}

impl SafeDirHandle {
    #[cfg(unix)]
    fn private_lock_file(&self) -> FenceResult<std::fs::File> {
        use std::os::fd::FromRawFd;
        // Open or create relative to the held directory, without following
        // links or blocking on a FIFO. Verify this same descriptor before use.
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // When several processes create a file at once, macOS tells some of them that it does not exist. Not so with O_EXCL.
        let mut fd = unsafe { libc::openat(self.fd, c".lock".as_ptr(), flags | libc::O_CREAT | libc::O_EXCL, 0o600) };
        if fd < 0 && io::Error::last_os_error().kind() == io::ErrorKind::AlreadyExists {
            fd = unsafe { libc::openat(self.fd, c".lock".as_ptr(), flags) };
        }
        if fd < 0 {
            return Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-state-lock-open", io::Error::last_os_error().to_string()));
        }
        let file = SafeFileHandle { fd };
        verify_private_file_handle(&file)?;
        // Transfer sole ownership to File. ManuallyDrop prevents double close.
        let file = std::mem::ManuallyDrop::new(file);
        Ok(unsafe { std::fs::File::from_raw_fd(file.fd) })
    }

    /// Lock the verified handle. Only a competing lock can return Ok(None).
    pub(crate) fn try_private_lock(&self) -> FenceResult<Option<StateLock<'_>>> {
        use std::fs::TryLockError;
        #[cfg(unix)]
        let lock = self.private_lock_file()?;
        #[cfg(windows)]
        let lock = self.open_lock_file(".lock")?;
        match lock.try_lock() {
            Ok(()) => Ok(Some(StateLock::File { file: lock, _dir: self })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(FenceError::new(ErrorKind::IoRefusal, "goodfence-state-lock", e.to_string())),
        }
    }
}

#[cfg(unix)]
fn lease_permissions(st: &libc::stat, kind: u32) -> FenceResult<()> {
    if (st.st_uid != current_euid() && st.st_uid != 0)
        || mode_bits(st.st_mode) & 0o170_022 != kind
        || (kind == 0o100_000 && st.st_nlink != 1)
    {
        return Err(FenceError::new(ErrorKind::UnsafeAcl, "goodfence-lease-acl", "unsafe lease owner, type, permissions or link count"));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn verify_lease_parent(dir: &SafeDirHandle) -> FenceResult<()> {
    lease_permissions(&fstat_fd(dir.fd)?, 0o040_000)
}

#[cfg(unix)]
pub(crate) fn verify_lease_file_handle(file: &SafeFileHandle) -> FenceResult<()> {
    lease_permissions(&fstat_fd(file.fd)?, 0o100_000)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempPrivateDir {
        path: PathBuf,
        dir: SafeDirHandle,
    }

    impl TempPrivateDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            loop {
                let seq = NEXT.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!("gf-{label}-{}-{seq}", std::process::id()));
                match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => {
                        let dir = open_private_dir(&path).expect("open private temp dir");
                        return Self { path, dir };
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("cannot create {}: {e}", path.display()),
                }
            }
        }
    }

    impl Drop for TempPrivateDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn only_a_link_that_root_keeps_in_the_top_folder_is_followed() {
        let near = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-system-link-{}", std::process::id()));
        std::fs::create_dir(&near).unwrap();
        std::os::unix::fs::symlink(&near, near.join("way")).unwrap();
        let through = open_profile_dir(&near.join("way")).map(|dir| dir.path().to_path_buf()).map_err(|e| e.code);
        std::fs::remove_dir_all(&near).unwrap();
        assert_eq!(through, Err("goodfence-nofollow-escape"));
        for link in ["/var", "/tmp", "/etc", "/bin", "/lib", "/home"].map(Path::new) {
            if link.symlink_metadata().is_ok_and(|meta| meta.is_symlink()) {
                assert_eq!(open_profile_dir(link).unwrap().path(), link.canonicalize().unwrap());
                let behind = behind_system_link(link.to_path_buf()).unwrap();
                assert!(!behind.to_str().unwrap().ends_with('/'), "{behind:?}");
            }
        }
    }

    #[test]
    fn dropping_file_state_lock_unlocks_shared_open_file_description() {
        let temp = TempPrivateDir::new("state-lock");
        let lock = temp
            .dir
            .try_private_lock()
            .expect("first try_private_lock")
            .expect("first lock should succeed");
        // Duplicate the fd to share the same open file description, simulating a
        // fork()ed child that temporarily inherits the fd before exec().
        let dup_fd = match &lock {
            StateLock::File { file, .. } => file.try_clone().expect("clone lock fd"),
            StateLock::Directory(_) => panic!("expected StateLock::File from try_private_lock"),
        };
        assert!(temp.dir.try_private_lock().expect("contended try_private_lock").is_none());

        drop(lock);

        // Even with dup_fd still alive (referencing the same open file description),
        // Drop must call unlock() so a new lock succeeds immediately.
        let second = temp.dir.try_private_lock().expect("reacquire after drop");
        assert!(
            second.is_some(),
            "StateLock::File drop must release flock even while a cloned fd stays open"
        );
        drop(second);
        drop(dup_fd);
    }
}
