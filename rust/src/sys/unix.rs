use crate::custody::{metadata, paths};
use crate::types::{CanonicalRootKey, DirEntryMeta, EntryKind, ErrorKind, FenceError, FenceResult, FileIdentity};
use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::unix::{ffi::OsStrExt, io::RawFd};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug)]
pub(crate) struct PosixStatInfo { pub mode: u32, pub uid: u32, pub gid: u32, pub dev: u64, pub ino: u64 }
pub struct SafeDirHandle { pub(super) fd: RawFd, path: PathBuf }
pub struct SafeFileHandle { pub(super) fd: RawFd }

impl Drop for SafeDirHandle { fn drop(&mut self) { unsafe { libc::close(self.fd); } } }
impl Drop for SafeFileHandle { fn drop(&mut self) { unsafe { libc::close(self.fd); } } }

fn fe(k: ErrorKind, c: &'static str, m: impl Into<String>) -> FenceError { FenceError::new(k, c, m) }
fn last_e(c: &'static str) -> FenceError { fe(ErrorKind::IoRefusal, c, io::Error::last_os_error().to_string()) }
fn cstr(b: &[u8]) -> FenceResult<CString> {
    CString::new(b).map_err(|_| fe(ErrorKind::UnsafePathName, "goodfence-nul-path", "NUL in path"))
}
fn open_err(op: &str) -> FenceError {
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::ELOOP) {
        fe(ErrorKind::CustodyEscape, "goodfence-nofollow-escape", format!("{op}: symlink"))
    } else {
        fe(ErrorKind::IoRefusal, "goodfence-io-open", format!("{op}: {e}"))
    }
}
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
pub(crate) fn lstat_posix(path: &Path) -> FenceResult<PosixStatInfo> {
    let (c, mut st) = (cstr(path.as_os_str().as_bytes())?, unsafe { std::mem::zeroed::<libc::stat>() });
    if unsafe { libc::lstat(c.as_ptr(), &mut st) } != 0 { return Err(last_e("goodfence-lstat")); }
    Ok(PosixStatInfo { mode: mode_bits(st.st_mode), uid: st.st_uid, gid: st.st_gid, dev: device(st.st_dev), ino: st.st_ino })
}
#[cfg(target_os = "linux")]
unsafe fn clear_errno() { unsafe { *libc::__errno_location() = 0; } }
#[cfg(target_os = "macos")]
unsafe fn clear_errno() { unsafe { *libc::__error() = 0; } }

pub(super) fn verify_root_owner(st: &libc::stat) -> FenceResult<()> {
    if st.st_uid != current_euid() && st.st_uid != 0 && !metadata::is_sticky_temp_mode(mode_bits(st.st_mode)) {
        return Err(fe(ErrorKind::UnsafeAcl, "goodfence-root-owner", "untrusted uid"));
    }
    Ok(())
}

impl SafeDirHandle {
    pub fn open_root(path: &Path) -> FenceResult<Self> {
        #[cfg(all(test, feature = "failpoints"))]
        crate::failpoints::hit(&format!("open_root:{}", path.display()));
        paths::reject_hostile_os_path(path)?;
        let c = cstr(path.as_os_str().as_bytes())?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = unsafe { libc::open(c.as_ptr(), flags) };
        if fd < 0 {
            let err = open_err("open_root");
            if err.kind != ErrorKind::CustodyEscape && lstat_posix(path).is_ok_and(|s| (s.mode & 0o170_000) == 0o120_000) {
                return Err(fe(ErrorKind::CustodyEscape, "goodfence-nofollow-escape", "open_root: symlink"));
            }
            return Err(err);
        }
        let (mut h, st) = (Self { fd, path: PathBuf::new() }, fstat_fd(fd)?);
        verify_root_owner(&st)?;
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
    /// A fresh open file description of the same directory: `flock` is per description, so each lock needs its own.
    pub(crate) fn reopen(&self) -> FenceResult<Self> {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(self.fd, c".".as_ptr(), flags) };
        if fd < 0 { return Err(last_e("goodfence-reopen")); }
        Ok(Self { fd, path: self.path.clone() })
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
        if unsafe { libc::unlinkat(self.fd, cstr(name.as_bytes())?.as_ptr(), 0) } != 0 { return Err(last_e("goodfence-unlink")); }
        if unsafe { libc::fsync(self.fd) } != 0 { return Err(last_e("goodfence-dir-fsync")); }
        Ok(())
    }
    pub(crate) fn dir_identity(&self) -> FenceResult<FileIdentity> { Ok(stat_parts(&fstat_fd(self.fd)?).1) }
    pub(crate) fn stat_child(&self, name: &str) -> FenceResult<DirEntryMeta> {
        self.lookup_child(name)?.ok_or_else(|| fe(ErrorKind::ConcurrentChurn, "goodfence-fstatat", "entry not found"))
    }
    pub(crate) fn lookup_child(&self, name: &str) -> FenceResult<Option<DirEntryMeta>> {
        paths::validate_single_component(name)?;
        let (c, mut st) = (cstr(name.as_bytes())?, unsafe { std::mem::zeroed::<libc::stat>() });
        if unsafe { libc::fstatat(self.fd, c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::NotFound { return Ok(None); }
            return Err(fe(ErrorKind::ConcurrentChurn, "goodfence-fstatat", e.to_string()));
        }
        let (kind, identity) = stat_parts(&st);
        Ok(Some(DirEntryMeta { raw_name: name.as_bytes().to_vec(), kind, reparse_tag: 0, identity }))
    }
    pub(crate) fn readlink_child(&self, name: &str) -> FenceResult<PathBuf> {
        paths::validate_single_component(name)?;
        let (c, mut buf) = (cstr(name.as_bytes())?, [0u8; 4096]);
        let n = unsafe { libc::readlinkat(self.fd, c.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 || n as usize >= buf.len() {
            return Err(fe(ErrorKind::CustodyEscape, "goodfence-readlink", "readlinkat failed"));
        }
        Ok(PathBuf::from(OsStr::from_bytes(&buf[..n as usize])))
    }
    pub fn open_child_dir(&self, name: &str) -> FenceResult<Self> {
        paths::validate_single_component(name)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(self.fd, cstr(name.as_bytes())?.as_ptr(), flags) };
        if fd < 0 {
            let err = open_err("open_child_dir");
            if err.kind != ErrorKind::CustodyEscape && self.stat_child(name).is_ok_and(|m| m.kind == EntryKind::Symlink) {
                return Err(fe(ErrorKind::CustodyEscape, "goodfence-nofollow-escape", "open_child_dir: symlink"));
            }
            return Err(err);
        }
        let h = Self { fd, path: self.path.join(name) };
        if stat_parts(&fstat_fd(h.fd)?).0 != EntryKind::Dir {
            return Err(fe(ErrorKind::CustodyEscape, "goodfence-child-not-dir", "not a dir"));
        }
        Ok(h)
    }
    pub fn open_child_file(&self, name: &str, expected: Option<&FileIdentity>) -> FenceResult<(SafeFileHandle, FileIdentity)> {
        paths::validate_single_component(name)?;
        #[cfg(all(test, feature = "failpoints"))]
        crate::failpoints::hit(&format!("open_file:{name}"));
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let fd = unsafe { libc::openat(self.fd, cstr(name.as_bytes())?.as_ptr(), flags) };
        if fd < 0 { return Err(open_err("open_child_file")); }
        let h = SafeFileHandle { fd };
        let (kind, id) = stat_parts(&fstat_fd(h.fd)?);
        if kind != EntryKind::File {
            return Err(fe(ErrorKind::CustodyEscape, "goodfence-child-not-file", "not a file"));
        }
        metadata::check_expected_identity(&id, expected)?;
        Ok((h, id))
    }
    pub(crate) fn verify_single_link(&self, name: &str, expected: &FileIdentity) -> FenceResult<()> {
        let (h, _) = self.open_child_file(name, Some(expected))?;
        if fstat_fd(h.fd)?.st_nlink != 1 {
            return Err(fe(ErrorKind::UnsafeAcl, "goodfence-hardlink", "expected a single-link file"));
        }
        Ok(())
    }
    pub fn read_dir_entries(&self) -> FenceResult<Vec<DirEntryMeta>> {
        let dup = unsafe { libc::fcntl(self.fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 { return Err(last_e("goodfence-dup")); }
        let dirp = unsafe { libc::fdopendir(dup) };
        if dirp.is_null() { unsafe { libc::close(dup); } return Err(last_e("goodfence-fdopendir")); }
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
            let mut st = unsafe { std::mem::zeroed::<libc::stat>() };
            if unsafe { libc::fstatat(self.fd, raw.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                err = Some(fe(ErrorKind::ConcurrentChurn, "goodfence-enum-stat", io::Error::last_os_error().to_string()));
                break;
            }
            let (kind, identity) = stat_parts(&st);
            out.push(DirEntryMeta { raw_name: raw.to_bytes().to_vec(), kind, reparse_tag: 0, identity });
        }
        unsafe { libc::closedir(dirp); }
        if let Some(e) = err { return Err(e); }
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

pub fn atomic_write_private(dir: &SafeDirHandle, name: &str, data: &[u8]) -> FenceResult<()> {
    atomic_write(dir, name, data, 0o600, || Ok(()))
}

pub(crate) fn atomic_write_private_checked(dir: &SafeDirHandle, name: &str, data: &[u8], check: impl Fn() -> FenceResult<()>) -> FenceResult<()> {
    atomic_write(dir, name, data, 0o600, check)
}

pub(crate) fn atomic_write_profile(dir: &SafeDirHandle, name: &str, data: &[u8], check: impl Fn() -> FenceResult<()>) -> FenceResult<()> {
    atomic_write(dir, name, data, 0o666, check)
}

fn atomic_write(dir: &SafeDirHandle, name: &str, data: &[u8], mode: libc::c_uint, check: impl Fn() -> FenceResult<()>) -> FenceResult<()> {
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
    if unsafe { libc::fsync(dir.fd) } != 0 { return Err(last_e("goodfence-dir-fsync")); }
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
