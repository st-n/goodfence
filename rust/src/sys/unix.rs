use super::budget::WriteBudget;
use crate::custody::{metadata, paths};
use crate::custody::metadata::Permit;
use crate::types::{CanonicalRootKey, DirEntryMeta, EntryKind, ErrorKind, FenceError, FenceResult, FileIdentity, NO_ACCESS};
use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::unix::{ffi::OsStrExt, io::RawFd};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug)]
pub(crate) struct PosixStatInfo {
    pub mode: u32, pub uid: u32, pub gid: u32, pub dev: u64, pub ino: u64,
    /// The rights of the group can be those of others too, whom an access list names.
    pub has_list: bool,
}
pub struct SafeDirHandle {
    pub(super) fd: RawFd, path: PathBuf, opened: (u32, u32),
    /// This user may not list the folder. The handle only leads to the names in it.
    is_passage: bool,
}
pub struct SafeFileHandle { pub(super) fd: RawFd }

impl Drop for SafeDirHandle { fn drop(&mut self) { unsafe { libc::close(self.fd); } } }
impl Drop for SafeFileHandle { fn drop(&mut self) { unsafe { libc::close(self.fd); } } }

fn fe(k: ErrorKind, c: &'static str, m: impl Into<String>) -> FenceError { FenceError::new(k, c, m) }
fn last_e(c: &'static str) -> FenceError { fe(ErrorKind::IoRefusal, c, io::Error::last_os_error().to_string()) }
fn cstr(b: &[u8]) -> FenceResult<CString> {
    CString::new(b).map_err(|_| fe(ErrorKind::UnsafePathName, "goodfence-nul-path", "NUL in path"))
}
/// The answer of a system call. Giving back memory can change `errno`. So nothing may come between the call and this, and
/// the name for the call has to live longer.
fn done(answer: libc::c_int) -> io::Result<libc::c_int> {
    if answer < 0 { Err(io::Error::last_os_error()) } else { Ok(answer) }
}
/// Missing rights are a fault of their own, whoever meets them: nothing is damaged, and nothing changed. `other` names any
/// other error, and its kind stays, because some callers begin again and others go on without what they asked for.
fn refusal(e: &io::Error, path: &Path, kind: ErrorKind, other: &'static str) -> FenceError {
    if e.kind() == io::ErrorKind::PermissionDenied {
        return fe(kind, NO_ACCESS, format!("goodfence may not open `{}`: {e}", path.display()));
    }
    fe(kind, other, e.to_string())
}
fn open_err(op: &str, path: &Path, e: &io::Error) -> FenceError {
    if e.raw_os_error() == Some(libc::ELOOP) {
        return fe(ErrorKind::CustodyEscape, "goodfence-nofollow-escape", format!("{op}: symlink"));
    }
    let err = refusal(e, path, ErrorKind::IoRefusal, "goodfence-io-open");
    if err.code == NO_ACCESS { err } else { FenceError { message: format!("{op}: {e}"), ..err } }
}
/// Opens a folder that this user may search but not list. `fstat` still tells its owner and mode.
#[cfg(target_os = "linux")]
const PASSAGE: libc::c_int = libc::O_PATH;
#[cfg(target_os = "macos")]
const PASSAGE: libc::c_int = libc::O_SEARCH;
// macOS has a signed dev_t and narrower mode_t than Linux.
#[cfg(target_os = "macos")]
fn device(dev: libc::dev_t) -> u64 { dev as u64 }
#[cfg(target_os = "linux")]
fn device(dev: libc::dev_t) -> u64 { dev }
pub(super) fn mode_bits(mode: impl Into<u32>) -> u32 { mode.into() }
fn stat_parts(st: &libc::stat) -> (EntryKind, FileIdentity) {
    let (kind, mode) = metadata::classify_posix_mode(mode_bits(st.st_mode));
    (kind, FileIdentity {
        volume_id: u128::from(device(st.st_dev)),
        file_id: u128::from(st.st_ino),
        change_time_ns: i128::from(st.st_ctime) * 1_000_000_000 + i128::from(st.st_ctime_nsec),
        mtime_ns: i128::from(st.st_mtime) * 1_000_000_000 + i128::from(st.st_mtime_nsec),
        size: u64::try_from(st.st_size).unwrap_or(0),
        mode,
    })
}
pub(super) fn fstat_fd(fd: RawFd) -> FenceResult<libc::stat> {
    let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 { return Err(last_e("goodfence-fstat")); }
    Ok(st)
}
pub(crate) fn current_euid() -> u32 { unsafe { libc::geteuid() } }
/// Whether this user may open a name in the folder. The system answers, so groups and access lists count.
pub(crate) fn can_pass(folder: &Path) -> io::Result<bool> {
    let c = CString::new(folder.as_os_str().as_bytes())?;
    passes(done(unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), libc::X_OK, libc::AT_EACCESS) }))
}
/// Only EACCES is a no. Some containers refuse the question itself with EPERM, which Rust calls by the same name.
fn passes(answer: io::Result<libc::c_int>) -> io::Result<bool> {
    match answer {
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => Ok(false),
        answer => answer.map(|_| true),
    }
}
pub(crate) fn lstat_posix(path: &Path) -> FenceResult<PosixStatInfo> {
    let (c, mut st) = (cstr(path.as_os_str().as_bytes())?, unsafe { std::mem::zeroed::<libc::stat>() });
    done(unsafe { libc::lstat(c.as_ptr(), &mut st) }).map_err(|e| refusal(&e, path, ErrorKind::IoRefusal, "goodfence-lstat"))?;
    Ok(posix_info(&st, Some(&c), -1))
}
/// What `st` says about the file at `path` or, without one, about the open file `fd`.
fn posix_info(st: &libc::stat, path: Option<&CStr>, fd: RawFd) -> PosixStatInfo {
    let mode = mode_bits(st.st_mode);
    PosixStatInfo { mode, uid: st.st_uid, gid: st.st_gid, dev: device(st.st_dev), ino: st.st_ino, has_list: mode & 0o020 != 0 && has_list(path, fd) }
}
/// Whether there is an access list, or nobody can say. NFS has lists of its own, and always one.
#[cfg(target_os = "linux")]
fn has_list(path: Option<&CStr>, fd: RawFd) -> bool {
    let is_none = |name: &CStr| {
        let size = match path {
            Some(path) => unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) },
            None => unsafe { libc::fgetxattr(fd, name.as_ptr(), std::ptr::null_mut(), 0) },
        };
        size < 0 && matches!(io::Error::last_os_error().raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP))
    };
    ![c"system.posix_acl_access", c"system.nfs4_acl"].into_iter().all(is_none)
}
/// There the rights of the group never show a list, and no group is taken for the owner's own.
#[cfg(target_os = "macos")]
fn has_list(_: Option<&CStr>, _: RawFd) -> bool { false }
#[cfg(target_os = "linux")]
unsafe fn clear_errno() { unsafe { *libc::__errno_location() = 0; } }
#[cfg(target_os = "macos")]
unsafe fn clear_errno() { unsafe { *libc::__error() = 0; } }

impl SafeDirHandle {
    /// Keep the facts from the opening fstat. A later permissions check uses a fresh fstat via rights().
    pub(crate) fn at_open(&self) -> (u32, u32) { self.opened }

    fn from_fd(fd: RawFd, path: PathBuf) -> FenceResult<(Self, libc::stat)> {
        let mut dir = Self { fd, path, opened: (0, 0), is_passage: false };
        let st = fstat_fd(fd)?;
        if stat_parts(&st).0 != EntryKind::Dir {
            return Err(fe(ErrorKind::CustodyEscape, "goodfence-child-not-dir", "not a dir"));
        }
        dir.opened = (st.st_uid, mode_bits(st.st_mode));
        Ok((dir, st))
    }

    /// Like `open_root`, but also the folder of another user: who calls this decides about the owner.
    pub(crate) fn open_anyones(_: Permit, path: &Path) -> FenceResult<Self> {
        #[cfg(all(test, feature = "failpoints"))]
        crate::failpoints::hit(&format!("open_root:{}", path.display()));
        paths::reject_hostile_os_path(path)?;
        let c = cstr(path.as_os_str().as_bytes())?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = done(unsafe { libc::open(c.as_ptr(), flags) }).map_err(|e| {
            let err = open_err("open_root", path, &e);
            if err.kind != ErrorKind::CustodyEscape && lstat_posix(path).is_ok_and(|s| (s.mode & 0o170_000) == 0o120_000) {
                return fe(ErrorKind::CustodyEscape, "goodfence-nofollow-escape", "open_root: symlink");
            }
            err
        })?;
        let (mut h, st) = Self::from_fd(fd, PathBuf::new())?;
        let canon = std::fs::canonicalize(path)
            .map_err(|e| fe(ErrorKind::IoRefusal, "goodfence-canon", e.to_string()))?;
        let lst = lstat_posix(&canon)?;
        if lst.dev != device(st.st_dev) || lst.ino != st.st_ino {
            return Err(fe(ErrorKind::CustodyEscape, "goodfence-root-swap", "root swapped"));
        }
        h.path = canon;
        Ok(h)
    }
    pub(crate) fn path(&self) -> &Path { &self.path }
    /// The rights of the folder that is open, whatever lies at its path by now.
    pub(crate) fn rights(&self) -> FenceResult<PosixStatInfo> { Ok(posix_info(&fstat_fd(self.fd)?, None, self.fd)) }
    /// A fresh open file description of the same directory: `flock` is per description, so each lock needs its own.
    pub(crate) fn reopen(&self) -> FenceResult<Self> {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let fd = done(unsafe { libc::openat(self.fd, c".".as_ptr(), flags) })
            .map_err(|e| refusal(&e, &self.path, ErrorKind::IoRefusal, "goodfence-reopen"))?;
        Self::from_fd(fd, self.path.clone()).map(|(dir, _)| dir)
    }
    /// Non-blocking exclusive `flock` on the directory descriptor (the lock Python takes in `safeio._flock`).
    pub(crate) fn try_flock(&self) -> FenceResult<bool> {
        loop {
            if unsafe { libc::flock(self.fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 { return Ok(true); }
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::EWOULDBLOCK) => return Ok(false),
                Some(libc::EINTR) => {}
                _ => return Err(last_e("goodfence-flock")),
            }
        }
    }
    pub(crate) fn funlock(&self) { unsafe { libc::flock(self.fd, libc::LOCK_UN); } }
    /// Remove one entry relative to this descriptor, then make the removal durable.
    pub(crate) fn unlink_child(&self, name: &str) -> FenceResult<()> {
        paths::validate_single_component(name)?;
        let c = cstr(name.as_bytes())?;
        if unsafe { libc::unlinkat(self.fd, c.as_ptr(), 0) } != 0 { return Err(last_e("goodfence-unlink")); }
        if unsafe { libc::fsync(self.fd) } != 0 { return Err(last_e("goodfence-dir-fsync")); }
        Ok(())
    }
    /// The rights of one entry. Its identity only says whether it can be run, as Git does.
    pub(crate) fn child_rights(&self, name: &str) -> FenceResult<u32> {
        Ok(mode_bits(fstat_fd(self.open_child_file(name, None)?.0.fd)?.st_mode) & 0o777)
    }
    pub(crate) fn dir_identity(&self) -> FenceResult<FileIdentity> { Ok(stat_parts(&fstat_fd(self.fd)?).1) }
    pub(crate) fn stat_child(&self, name: &str) -> FenceResult<DirEntryMeta> {
        self.lookup_child(name)?.ok_or_else(|| fe(ErrorKind::ConcurrentChurn, "goodfence-fstatat", "entry not found"))
    }
    pub(crate) fn lookup_child(&self, name: &str) -> FenceResult<Option<DirEntryMeta>> {
        paths::validate_single_component(name)?;
        let (c, mut st) = (cstr(name.as_bytes())?, unsafe { std::mem::zeroed::<libc::stat>() });
        match done(unsafe { libc::fstatat(self.fd, c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(refusal(&e, &self.path.join(name), ErrorKind::ConcurrentChurn, "goodfence-fstatat")),
            Ok(_) => {}
        }
        let (kind, identity) = stat_parts(&st);
        Ok(Some(DirEntryMeta { raw_name: name.as_bytes().to_vec(), kind, reparse_tag: 0, identity }))
    }
    pub(crate) fn readlink_child(&self, _: Permit, name: &str) -> FenceResult<PathBuf> {
        paths::validate_single_component(name)?;
        let (c, mut buf) = (cstr(name.as_bytes())?, [0u8; 4096]);
        let n = unsafe { libc::readlinkat(self.fd, c.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 || n as usize >= buf.len() {
            return Err(fe(ErrorKind::CustodyEscape, "goodfence-readlink", "readlinkat failed"));
        }
        Ok(PathBuf::from(OsStr::from_bytes(&buf[..n as usize])))
    }
    /// For a name that was read from the disk and need not be UTF-8.
    pub(crate) fn open_raw_dir(&self, _: Permit, name: &[u8]) -> FenceResult<Self> {
        self.open_dir_at(name, libc::O_RDONLY)
    }
    /// The same for a folder on the way to another one. This user may have the right to search it, but not to list it.
    pub(crate) fn pass_raw_dir(&self, permit: Permit, name: &[u8]) -> FenceResult<Self> {
        match self.open_raw_dir(permit, name) {
            Err(e) if e.code == NO_ACCESS => {
                let mut dir = self.open_dir_at(name, PASSAGE)?;
                dir.is_passage = true;
                Ok(dir)
            }
            other => other,
        }
    }
    pub(crate) fn is_passage(&self) -> bool { self.is_passage }
    /// The end of a way has to be a folder that this user may list.
    pub(crate) fn listed(self) -> FenceResult<Self> { if self.is_passage { self.reopen() } else { Ok(self) } }
    fn open_dir_at(&self, name: &[u8], access: libc::c_int) -> FenceResult<Self> {
        if matches!(name, b"" | b"." | b"..") || name.contains(&b'/') {
            return Err(fe(ErrorKind::UnsafePathName, "goodfence-unsafe-component", "not the name of one folder"));
        }
        let flags = access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let c = cstr(name)?;
        let fd = done(unsafe { libc::openat(self.fd, c.as_ptr(), flags) }).map_err(|e| {
            let err = open_err("open_child_dir", &self.path.join(OsStr::from_bytes(name)), &e);
            if err.kind != ErrorKind::CustodyEscape && str::from_utf8(name).is_ok_and(|name| self.stat_child(name).is_ok_and(|m| m.kind == EntryKind::Symlink)) {
                return fe(ErrorKind::CustodyEscape, "goodfence-nofollow-escape", "open_child_dir: symlink");
            }
            err
        })?;
        Self::from_fd(fd, self.path.join(OsStr::from_bytes(name))).map(|(dir, _)| dir)
    }
    pub(crate) fn open_checked(
        &self, _: Permit, name: &str, expected: Option<&FileIdentity>, check: impl FnOnce(u32, u32, &dyn Fn() -> PosixStatInfo) -> FenceResult<()>,
    ) -> FenceResult<(SafeFileHandle, FileIdentity)> {
        paths::validate_single_component(name)?;
        #[cfg(all(test, feature = "failpoints"))]
        crate::failpoints::hit(&format!("open_file:{name}"));
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let c = cstr(name.as_bytes())?;
        let fd = done(unsafe { libc::openat(self.fd, c.as_ptr(), flags) }).map_err(|e| open_err("open_child_file", &self.path.join(name), &e))?;
        let h = SafeFileHandle { fd };
        let st = fstat_fd(h.fd)?;
        let (kind, id) = stat_parts(&st);
        if kind != EntryKind::File {
            return Err(fe(ErrorKind::CustodyEscape, "goodfence-child-not-file", "not a file"));
        }
        metadata::check_expected_identity(&id, expected)?;
        check(st.st_uid, mode_bits(st.st_mode), &|| posix_info(&st, None, fd))?;
        Ok((h, id))
    }
    pub(crate) fn verify_single_link(&self, name: &str, expected: &FileIdentity) -> FenceResult<()> {
        let (h, _) = self.open_child_file(name, Some(expected))?;
        if fstat_fd(h.fd)?.st_nlink != 1 {
            return Err(fe(ErrorKind::UnsafeAcl, "goodfence-hardlink", "expected a single-link file"));
        }
        Ok(())
    }
    /// The names alone, so no file that is gone by now ends the list.
    pub(crate) fn read_dir_names(&self) -> FenceResult<Vec<Vec<u8>>> {
        let dup = unsafe { libc::fcntl(self.fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 { return Err(last_e("goodfence-dup")); }
        let dirp = unsafe { libc::fdopendir(dup) };
        if dirp.is_null() {
            let err = last_e("goodfence-fdopendir");
            unsafe { libc::close(dup); }
            return Err(err);
        }
        unsafe { libc::rewinddir(dirp); }
        let (mut out, mut err) = (Vec::new(), None);
        loop {
            let ent = unsafe { clear_errno(); libc::readdir(dirp) };
            if ent.is_null() {
                if io::Error::last_os_error().raw_os_error().unwrap_or(0) != 0 {
                    err = Some(last_e("goodfence-readdir"));
                }
                break;
            }
            let raw = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            if matches!(raw.to_bytes(), b"." | b"..") { continue; }
            out.push(raw.to_bytes().to_vec());
        }
        unsafe { libc::closedir(dirp); }
        err.map_or(Ok(out), Err)
    }
    /// The entry with exactly this name. Nothing is asked about the others: another program may be renaming its temporary
    /// file in the same folder.
    pub(crate) fn listed_child(&self, name: &str) -> FenceResult<Option<DirEntryMeta>> {
        if !self.read_dir_names()?.iter().any(|listed| listed == name.as_bytes()) { return Ok(None); }
        self.stat_child(name).map(Some)
    }
    pub fn read_dir_entries(&self) -> FenceResult<Vec<DirEntryMeta>> {
        let mut out = Vec::new();
        for raw_name in self.read_dir_names()? {
            let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
            let c = cstr(&raw_name)?;
            done(unsafe { libc::fstatat(self.fd, c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) })
                .map_err(|e| refusal(&e, &self.path, ErrorKind::ConcurrentChurn, "goodfence-enum-stat"))?;
            let (kind, identity) = stat_parts(&st);
            out.push(DirEntryMeta { raw_name, kind, reparse_tag: 0, identity });
        }
        out.sort_by(|a, b| a.raw_name.cmp(&b.raw_name));
        Ok(out)
    }
    pub fn canonical_root_key(&self) -> FenceResult<CanonicalRootKey> {
        metadata::format_unix_root_key(u128::from(device(fstat_fd(self.fd)?.st_dev)), &self.path)
    }
}

impl SafeFileHandle {
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> FenceResult<usize> {
        if buf.is_empty() { return Ok(0); }
        let off = libc::off_t::try_from(offset)
            .map_err(|_| fe(ErrorKind::IoRefusal, "goodfence-offset", "offset overflow"))?;
        loop {
            let n = unsafe { libc::pread(self.fd, buf.as_mut_ptr().cast(), buf.len(), off) };
            if n >= 0 { return Ok(n as usize); }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return Err(last_e("goodfence-pread"));
            }
        }
    }
    pub fn identity(&self) -> FenceResult<FileIdentity> { Ok(stat_parts(&fstat_fd(self.fd)?).1) }
}

pub(crate) fn atomic_write_checked_with(
    dir: &SafeDirHandle, name: &str, data: &[u8], _budget: WriteBudget,
    check: impl Fn() -> FenceResult<()>,
) -> FenceResult<()> {
    atomic_write(dir, name, data, 0o600, Access::Usual, check)
}

/// With exactly these rights, whatever the umask says.
pub(crate) fn atomic_write_mode(
    dir: &SafeDirHandle, name: &str, data: &[u8], mode: u32,
    check: impl Fn() -> FenceResult<()>,
) -> FenceResult<()> {
    atomic_write(dir, name, data, 0o600, Access::Exact(mode), check)
}

/// Replaces a file, and nobody else can read or change the new one: it has the owner, the group and the access list of
/// the old one, and exactly these rights. If one of them cannot be kept, the old file stays.
pub(crate) fn atomic_write_like(
    dir: &SafeDirHandle, name: &str, data: &[u8], mode: u32,
    check: impl Fn() -> FenceResult<()>,
) -> FenceResult<()> {
    atomic_write(dir, name, data, 0o600, Access::Like(mode), check)
}

pub(crate) fn atomic_write_profile_with(
    dir: &SafeDirHandle, name: &str, data: &[u8], _budget: WriteBudget,
    check: impl Fn() -> FenceResult<()>,
) -> FenceResult<()> {
    atomic_write(dir, name, data, 0o644, Access::Usual, check)
}

/// As a shell makes a new file: the umask alone decides who else can write it.
pub(crate) fn atomic_write_by_umask(
    dir: &SafeDirHandle, name: &str, data: &[u8],
    check: impl Fn() -> FenceResult<()>,
) -> FenceResult<()> {
    atomic_write(dir, name, data, 0o666, Access::Usual, check)
}

/// Who can use a new file.
#[derive(Clone, Copy)]
enum Access {
    /// What the umask leaves.
    Usual,
    Exact(u32),
    /// As the file that it replaces, with these rights.
    Like(u32),
}

/// Gives the open file `new` the owner, the group and the access list of `name`.
fn keep_access(dir: &SafeDirHandle, name: &str, new: RawFd) -> FenceResult<()> {
    let failed = |e: String| fe(ErrorKind::UnsafeAcl, "goodfence-keep-access", format!(
        "the new `{name}` could not keep the owner, the group and the access list of the old one ({e}), so the old one stays"
    ));
    let (old, _) = dir.open_child_file(name, None).map_err(|e| failed(e.message))?;
    let (was, is) = (fstat_fd(old.fd)?, fstat_fd(new)?);
    if (was.st_uid, was.st_gid) != (is.st_uid, is.st_gid) && unsafe { libc::fchown(new, was.st_uid, was.st_gid) } != 0 {
        return Err(failed(io::Error::last_os_error().to_string()));
    }
    copy_access_list(old.fd, new).map_err(|e| failed(e.to_string()))
}

#[cfg(target_os = "linux")]
fn copy_access_list(old: RawFd, new: RawFd) -> io::Result<()> {
    const NAME: &CStr = c"system.posix_acl_access";
    // A file without a list, or a disk that has none.
    let is_none = |e: &io::Error| matches!(e.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP));
    let mut list = vec![0u8; 1 << 16];
    let size = unsafe { libc::fgetxattr(old, NAME.as_ptr(), list.as_mut_ptr().cast(), list.len()) };
    let done = if let Ok(size) = usize::try_from(size) {
        unsafe { libc::fsetxattr(new, NAME.as_ptr(), list.as_ptr().cast(), size, 0) }
    } else {
        Some(io::Error::last_os_error()).filter(|e| !is_none(e)).map_or(Ok(()), Err)?;
        // The folder can give every new file a list.
        unsafe { libc::fremovexattr(new, NAME.as_ptr()) }
    };
    if done == 0 {
        return Ok(());
    }
    Some(io::Error::last_os_error()).filter(|e| size >= 0 || !is_none(e)).map_or(Ok(()), Err)
}

#[cfg(target_os = "macos")]
fn copy_access_list(old: RawFd, new: RawFd) -> io::Result<()> {
    if unsafe { libc::fcopyfile(old, new, std::ptr::null_mut(), libc::COPYFILE_ACL) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn atomic_write(
    dir: &SafeDirHandle, name: &str, data: &[u8], mode: libc::c_uint, access: Access,
    check: impl Fn() -> FenceResult<()>,
) -> FenceResult<()> {
    paths::validate_single_component(name)?;
    let dst = cstr(name.as_bytes())?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let (tmp, fd) = loop {
        let cand = cstr(super::temp::next_temp_name().as_bytes())?;
        let fd = unsafe { libc::openat(dir.fd, cand.as_ptr(), flags, mode) };
        if fd >= 0 { break (cand, fd); }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            return Err(last_e("goodfence-tmp-create"));
        }
    };
    let mut off = 0usize;
    let res: FenceResult<()> = (|| {
        while off < data.len() {
            let n = unsafe { libc::write(fd, data[off..].as_ptr().cast(), data.len() - off) };
            if n < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted { continue; }
                return Err(last_e("goodfence-tmp-write"));
            }
            off += n as usize;
        }
        if let Access::Like(_) = access { keep_access(dir, name, fd)?; }
        if let Access::Exact(mode) | Access::Like(mode) = access && unsafe { libc::fchmod(fd, mode as libc::mode_t) } != 0 { return Err(last_e("goodfence-tmp-mode")); }
        if unsafe { libc::fsync(fd) } != 0 { return Err(last_e("goodfence-tmp-fsync")); }
        Ok(())
    })();
    unsafe { libc::close(fd); }
    let publication = res.and_then(|()| {
        crate::failpoints::hit("atomic_write_before_rename");
        check()?;
        if unsafe { libc::renameat(dir.fd, tmp.as_ptr(), dir.fd, dst.as_ptr()) } != 0 {
            return Err(last_e("goodfence-atomic-rename"));
        }
        Ok(())
    });
    if let Err(e) = publication {
        unsafe { libc::unlinkat(dir.fd, tmp.as_ptr(), 0); }
        return Err(e);
    }
    // Until then a power cut can bring the old file back.
    if unsafe { libc::fsync(dir.fd) } != 0 { return Err(last_e("goodfence-dir-fsync")); }
    crate::failpoints::hit("atomic_write_folder_synced");
    Ok(())
}

pub(crate) fn verify_private_state_dir(dir: &SafeDirHandle) -> FenceResult<()> {
    let st = fstat_fd(dir.fd)?;
    let mode = mode_bits(st.st_mode);
    if st.st_uid != current_euid() || mode & 0o022 != 0 || metadata::is_sticky_temp_mode(mode) {
        return Err(fe(ErrorKind::UnsafeAcl, "goodfence-private-dir", "private state directory required"));
    }
    Ok(())
}

pub(crate) fn verify_private_file_handle(file: &SafeFileHandle) -> FenceResult<()> {
    let st = fstat_fd(file.fd)?;
    if st.st_uid != current_euid() || mode_bits(st.st_mode) & 0o170_077 != 0o100_000 {
        return Err(fe(ErrorKind::UnsafeAcl, "goodfence-private-file", "owner-only regular file required"));
    }
    Ok(())
}

/// Owner-only regular file with a single link, the Python `private_leaf` contract for local counts.
pub(crate) fn verify_private_leaf(file: &SafeFileHandle) -> FenceResult<()> {
    verify_private_file_handle(file)?;
    if fstat_fd(file.fd)?.st_nlink != 1 {
        return Err(fe(ErrorKind::UnsafeAcl, "goodfence-private-file", "single-link file required"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
