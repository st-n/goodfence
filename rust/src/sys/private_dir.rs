//! Create state directories with private permissions from the first instant.
#[cfg(unix)]
use super::unix::{
    SafeDirHandle, SafeFileHandle, current_euid, fstat_fd, mode_bits, verify_private_file_handle, verify_private_state_dir,
};
#[cfg(windows)]
use super::windows::{SafeDirHandle, verify_private_file_handle, verify_private_state_dir};
use crate::custody::paths;
use crate::types::{ErrorKind, FenceError, FenceResult};
use std::io;
use std::path::{Component, Path};

fn refused() -> FenceError {
    FenceError::new(
        ErrorKind::UnsafeAcl,
        "goodfence-state-dir",
        "unsafe private directory path or permissions",
    )
}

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
    use std::ffi::CString;
    let st = fstat_fd(parent.fd)?;
    let mode = mode_bits(st.st_mode);
    if (st.st_uid != current_euid() && st.st_uid != 0) || (mode & 0o022 != 0 && !is_sticky_temp_mode(mode)) {
        return Err(refused());
    }
    if !create { return parent.open_child_dir(name); }
    if let Ok(existing) = parent.open_child_dir(name) {
        return Ok(existing);
    }
    let c = CString::new(name).map_err(|_| refused())?;
    // The borrowed directory stays open and the single name is NUL terminated.
    if unsafe { libc::mkdirat(parent.fd, c.as_ptr(), 0o700) } != 0 {
        created(Err(io::Error::last_os_error()))?;
    }
    parent.open_child_dir(name)
}

#[cfg(windows)]
fn mkdir(path: &Path) -> io::Result<()> {
    use std::{os::windows::ffi::OsStrExt, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::CreateDirectoryW,
    };
    let sddl: Vec<_> = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)\0"
        .encode_utf16()
        .collect();
    let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut descriptor = null_mut();
    // Both strings are terminated and live across the calls. The descriptor
    // belongs to LocalFree once conversion succeeds.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut descriptor, null_mut())
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let result = if CreateDirectoryW(wide.as_ptr(), &attrs) == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        LocalFree(descriptor.cast());
        result
    }
}

#[cfg(windows)]
pub(crate) fn verify_state_parent(path: &Path) -> FenceResult<()> {
    super::windows::inspect_win_acl_path(path)?.verify(false)
}

#[cfg(windows)]
fn child(parent: &SafeDirHandle, name: &str, create: bool) -> FenceResult<SafeDirHandle> {
    verify_state_parent(parent.path())?;
    if !create { return parent.open_child_dir(name); }
    if let Ok(existing) = parent.open_child_dir(name) {
        return Ok(existing);
    }
    let path = parent.path().join(name);
    created(mkdir(&path))?;
    let dir = parent.open_child_dir(name)?;
    verify_private_state_dir(&dir)?;
    Ok(dir)
}

impl SafeDirHandle {
    pub(crate) fn create_private_child(&self, name: &str) -> FenceResult<Self> {
        paths::validate_single_component(name)?;
        private(child(self, name, true)?)
    }
    /// Open an existing owner-private child directory. Nothing is created.
    pub(crate) fn open_private_child(&self, name: &str) -> FenceResult<Self> {
        paths::validate_single_component(name)?;
        private(child(self, name, false)?)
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

/// Bind every component without following links, including existing parents.
pub fn create_private_dir(path: &Path) -> FenceResult<SafeDirHandle> {
    bind_private_dir(path, true)
}

/// As `create_private_dir`, but every component must already exist.
pub fn open_private_dir(path: &Path) -> FenceResult<SafeDirHandle> {
    bind_private_dir(path, false)
}

fn bind_private_dir(path: &Path, create: bool) -> FenceResult<SafeDirHandle> {
    paths::reject_hostile_os_path(path)?;
    let path = std::path::absolute(path).map_err(|_| refused())?;
    if path.file_name().is_none() || path.components().any(|c| c == Component::ParentDir) {
        return Err(refused());
    }
    let root = path.ancestors().last().ok_or_else(refused)?;
    let mut dir = SafeDirHandle::open_root(root)?;
    for part in path.strip_prefix(root).map_err(|_| refused())?.components() {
        let Component::Normal(name) = part else {
            return Err(refused());
        };
        let name = name.to_str().ok_or_else(refused)?;
        paths::validate_single_component(name)?;
        dir = child(&dir, name, create)?;
    }
    private(dir)
}

impl SafeDirHandle {
    /// Lock the verified handle, never a second path lookup. Creation is
    /// exclusive so competing first writers cannot replace a locked inode.
    pub(crate) fn try_private_lock(&self) -> Option<std::fs::File> {
        use std::fs::File;
        let name = ".lock";
        let open = || self.open_child_file(name, None).ok();
        let (file, _) = open().or_else(|| {
            #[cfg(unix)]
            {
                let flags =
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
                // Bind creation to the same directory descriptor as lookup.
                let fd = unsafe { libc::openat(self.fd, c".lock".as_ptr(), flags, 0o600) };
                if fd >= 0 {
                    unsafe {
                        libc::close(fd);
                    }
                }
            }
            #[cfg(windows)]
            drop(File::create_new(self.path().join(name)));
            open()
        })?;
        verify_private_file_handle(&file).ok()?;
        // Transfer sole ownership to File. ManuallyDrop prevents double close.
        let file = std::mem::ManuallyDrop::new(file);
        #[cfg(unix)]
        let lock = {
            use std::os::fd::FromRawFd;
            unsafe { File::from_raw_fd(file.fd) }
        };
        #[cfg(windows)]
        let lock = {
            use std::os::windows::io::FromRawHandle;
            unsafe { File::from_raw_handle(file.handle) }
        };
        lock.try_lock().ok()?;
        Some(lock)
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
