use crate::custody::{metadata, paths};
use crate::types::{CanonicalRootKey, DirEntryMeta, EntryKind, ErrorKind, FenceError, FenceResult, FileIdentity};
use std::{fs::File, io::Write, os::windows::{fs::OpenOptionsExt, io::{AsRawHandle, FromRawHandle}}};
use std::{ffi::OsStr, mem::{offset_of, size_of, zeroed}, os::windows::ffi::OsStrExt, path::{Path, PathBuf}, ptr::{null, null_mut}, time::Duration};
use windows_sys::Wdk::{Foundation::OBJECT_ATTRIBUTES, Storage::FileSystem::*};
use windows_sys::Win32::{Foundation::*, Security::{ACE_HEADER, Authorization::*, *}, Storage::FileSystem::*, System::IO::*, System::Threading::*};
#[cfg(test)]
mod tests;
const _: () = assert!(offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileName) == 88);
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
use metadata::windows_acl::{DIR_MASK, WRITE_MASK, WinAclInfo};
const DIR_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
pub struct SafeDirHandle { handle: HANDLE, path: PathBuf, volume_id: u128 }
pub struct SafeFileHandle { pub(super) handle: HANDLE }
impl Drop for SafeDirHandle { fn drop(&mut self) { unsafe { CloseHandle(self.handle); } } }
impl Drop for SafeFileHandle { fn drop(&mut self) { unsafe { CloseHandle(self.handle); } } }
fn fe(k: ErrorKind, c: &'static str, m: impl Into<String>) -> FenceError { FenceError::new(k, c, m) }
fn we(c: &'static str) -> FenceError { fe(ErrorKind::IoRefusal, c, format!("err={}", unsafe { GetLastError() })) }
fn wide(s: &OsStr) -> Vec<u16> { s.encode_wide().chain(Some(0)).collect() }
fn nt_open_rel(parent: HANDLE, name: &str, access: u32, opts: u32) -> FenceResult<HANDLE> {
    let mut u16s: Vec<u16> = name.encode_utf16().collect();
    let bytes = u16::try_from(u16s.len().saturating_mul(2))
        .map_err(|_| fe(ErrorKind::UnsafePathName, "goodfence-name-len", "name too long"))?;
    let ustr = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: u16s.as_mut_ptr() };
    let oa = OBJECT_ATTRIBUTES { Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: parent, ObjectName: &ustr, Attributes: OBJ_CASE_INSENSITIVE, ..Default::default() };
    let (mut h, mut iosb) = (null_mut(), IO_STATUS_BLOCK::default());
    let st = unsafe { NtOpenFile(&mut h, access, &oa, &mut iosb, SHARE_ALL, opts | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT) };
    if st < 0 || h.is_null() { return Err(fe(ErrorKind::IoRefusal, "goodfence-ntopen", format!("0x{:08x}", st as u32))); }
    Ok(h)
}
fn query_info(h: HANDLE) -> FenceResult<(FileIdentity, u32, bool)> {
    let (mut b, mut s, mut f): (FILE_BASIC_INFO, FILE_STANDARD_INFO, FILE_ID_INFO) = unsafe { (zeroed(), zeroed(), zeroed()) };
    let ok = unsafe {
        GetFileInformationByHandleEx(h, FileBasicInfo, (&mut b as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) != 0
            && GetFileInformationByHandleEx(h, FileStandardInfo, (&mut s as *mut FILE_STANDARD_INFO).cast(), size_of::<FILE_STANDARD_INFO>() as u32) != 0
            && GetFileInformationByHandleEx(h, FileIdInfo, (&mut f as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) != 0
    };
    if !ok { return Err(we("goodfence-fileinfo")); }
    let mode = if s.Directory { 0o040_000 } else if b.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 { 0o120_000 } else { 0o100_644 };
    Ok((FileIdentity {
        volume_id: u128::from(f.VolumeSerialNumber), file_id: u128::from_le_bytes(f.FileId.Identifier),
        change_time_ns: metadata::win_filetime_to_unix_ns(b.ChangeTime), mtime_ns: metadata::win_filetime_to_unix_ns(b.LastWriteTime),
        size: u64::try_from(s.EndOfFile).unwrap_or(0), mode,
    }, b.FileAttributes, s.Directory))
}
fn final_path(h: HANDLE, flags: u32) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, flags) } as usize;
    (n > 0 && n < buf.len()).then(|| String::from_utf16(&buf[..n]).ok()).flatten()
}
impl SafeDirHandle {
    pub fn open_root(path: &Path) -> FenceResult<Self> {
        paths::reject_hostile_os_path(path)?;
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        let h = unsafe { CreateFileW(wide(path.as_os_str()).as_ptr(), DIR_ACCESS, SHARE_ALL, null(), OPEN_EXISTING, flags, null_mut()) };
        if h == INVALID_HANDLE_VALUE || h.is_null() { return Err(we("goodfence-open-root")); }
        let mut dh = Self { handle: h, path: path.to_path_buf(), volume_id: 0 };
        let (id, attrs, is_dir) = query_info(dh.handle)?;
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Err(fe(ErrorKind::CustodyEscape, "goodfence-reparse-root", "root is reparse")); }
        if !is_dir { return Err(fe(ErrorKind::IoRefusal, "goodfence-not-dir", "not a dir")); }
        dh.volume_id = id.volume_id;
        Ok(dh)
    }
    pub(crate) fn path(&self) -> &Path { &self.path }
    /// Remove one entry of this directory (no descriptor-relative unlink exists here; the name is a single component).
    pub(crate) fn unlink_child(&self, name: &str) -> FenceResult<()> {
        paths::validate_single_component(name)?;
        std::fs::remove_file(self.path.join(name))
            .map_err(|e| FenceError::new(ErrorKind::IoRefusal, "goodfence-unlink", e.to_string()))
    }
    pub(crate) fn dir_identity(&self) -> FenceResult<FileIdentity> { Ok(query_info(self.handle)?.0) }
    pub(crate) fn stat_child(&self, name: &str) -> FenceResult<DirEntryMeta> {
        paths::validate_single_component(name)?;
        let g = SafeFileHandle { handle: nt_open_rel(self.handle, name, FILE_READ_ATTRIBUTES | SYNCHRONIZE, 0)? };
        let (identity, a, d) = query_info(g.handle)?;
        let kind = if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 { EntryKind::ReparseOther } else if d { EntryKind::Dir } else { EntryKind::File };
        Ok(DirEntryMeta { raw_name: name.as_bytes().to_vec(), kind, reparse_tag: 0, identity })
    }
    pub fn open_child_dir(&self, name: &str) -> FenceResult<Self> {
        paths::validate_single_component(name)?;
        let dh = Self { handle: nt_open_rel(self.handle, name, DIR_ACCESS, FILE_DIRECTORY_FILE)?, path: self.path.join(name), volume_id: self.volume_id };
        let mut info = FILE_BASIC_INFO::default();
        if unsafe { GetFileInformationByHandleEx(dh.handle, FileBasicInfo, (&mut info as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) } == 0 { return Err(we("goodfence-fileinfo")); }
        if info.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != FILE_ATTRIBUTE_DIRECTORY {
            return Err(fe(ErrorKind::CustodyEscape, "goodfence-child-reparse", "reparse/non-dir")); }
        Ok(dh)
    }
    pub fn open_child_file(&self, name: &str, expected: Option<&FileIdentity>) -> FenceResult<(SafeFileHandle, FileIdentity)> {
        paths::validate_single_component(name)?;
        let fh = SafeFileHandle { handle: nt_open_rel(self.handle, name, FILE_GENERIC_READ | SYNCHRONIZE, FILE_NON_DIRECTORY_FILE)? };
        let (id, a, d) = query_info(fh.handle)?;
        if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 || d { return Err(fe(ErrorKind::CustodyEscape, "goodfence-file-reparse", "reparse/dir")); }
        metadata::check_expected_identity(&id, expected)?;
        Ok((fh, id))
    }
    pub fn read_dir_entries(&self) -> FenceResult<Vec<DirEntryMeta>> { self.read_dir_entries_with_buf(&mut [0; 8192]) }
    pub(crate) fn read_dir_entries_with_buf(&self, buf: &mut [u64; 8192]) -> FenceResult<Vec<DirEntryMeta>> {
        let (mut out, mut restart) = (Vec::new(), true);
        loop {
            let mut iosb = IO_STATUS_BLOCK::default();
            let st = unsafe { NtQueryDirectoryFile(
                    self.handle, null_mut(), None, null(), &mut iosb, buf.as_mut_ptr().cast(),
                    (buf.len() * 8) as u32, FileIdExtdDirectoryInformation, false, null(), restart,
            ) };
            restart = false;
            if st == STATUS_NO_MORE_FILES { break; }
            if st < 0 { return Err(fe(ErrorKind::IoRefusal, "goodfence-ntquerydir", format!("0x{:08x}", st as u32))); }
            let slice = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), iosb.Information.min(buf.len() * 8)) };
            out.extend(metadata::parse_win_dir_info_buffer(slice, self.volume_id)?);
        }
        out.sort_by(|a, b| a.raw_name.cmp(&b.raw_name));
        Ok(out)
    }
    pub(crate) fn readlink_child(&self, name: &str) -> FenceResult<PathBuf> {
        paths::validate_single_component(name)?;
        let g = SafeFileHandle { handle: nt_open_rel(self.handle, name, FILE_READ_ATTRIBUTES | SYNCHRONIZE, 0)? };
        let (mut buf, mut n) = ([0u8; 16384], 0);
        let ok = unsafe { DeviceIoControl(g.handle, 0x0009_00A8, null(), 0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n, null_mut()) };
        if ok == 0 { return Err(we("goodfence-readlink")); }
        metadata::parse_win_symlink_reparse_buffer(&buf[..n as usize]).map(PathBuf::from)
    }
    pub fn canonical_root_key(&self) -> FenceResult<CanonicalRootKey> {
        if let Some(p) = final_path(self.handle, VOLUME_NAME_GUID | FILE_NAME_NORMALIZED) && p.starts_with(r"\\?\Volume{") {
            return metadata::canonicalize_windows_path_key(&p, None);
        }
        let dos = final_path(self.handle, VOLUME_NAME_DOS | FILE_NAME_NORMALIZED)
            .ok_or_else(|| fe(ErrorKind::ForbiddenAlias, "goodfence-sec03-volume-guid", "finalpath failed"))?;
        let mut vb = [0u16; 128];
        let vol = dos.strip_prefix(r"\\?\").unwrap_or(&dos).get(..3).map(|r| wide(OsStr::new(r))).and_then(|mp| {
            let ok = unsafe { GetVolumeNameForVolumeMountPointW(mp.as_ptr(), vb.as_mut_ptr(), vb.len() as u32) } != 0;
            ok.then(|| String::from_utf16_lossy(&vb[..vb.iter().position(|&c| c == 0).unwrap_or(vb.len())]))
        });
        metadata::canonicalize_windows_path_key(&dos, vol.as_deref())
    }
}
impl SafeFileHandle {
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> FenceResult<usize> {
        if buf.is_empty() { return Ok(0); }
        let (mut ov, mut read) = (OVERLAPPED::default(), 0u32);
        ov.Anonymous.Anonymous.Offset = offset as u32;
        ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
        if unsafe { ReadFile(self.handle, buf.as_mut_ptr(), buf.len().min(u32::MAX as usize) as u32, &mut read, &mut ov) } == 0 {
            return if unsafe { GetLastError() } == ERROR_HANDLE_EOF { Ok(0) } else { Err(we("goodfence-readfile")) };
        }
        Ok(read as usize)
    }
    pub fn identity(&self) -> FenceResult<FileIdentity> { Ok(query_info(self.handle)?.0) }
}
pub fn atomic_write_private(dir: &SafeDirHandle, name: &str, data: &[u8]) -> FenceResult<()> {
    paths::validate_single_component(name)?;
    let (mut sd, mut sd_len, sddl): (PSECURITY_DESCRIPTOR, u32, _) = (null_mut(), 0, wide(OsStr::new("D:P(A;;FA;;;OW)")));
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, &mut sd_len) } == 0 {
        return Err(fe(ErrorKind::UnsafeAcl, "goodfence-sddl", "private DACL failed"));
    }
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
    let (tmp_w, dst_w) = (wide(dir.path.join(super::temp::next_temp_name()).as_os_str()), wide(dir.path.join(name).as_os_str()));
    let flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT;
    let h = unsafe { CreateFileW(tmp_w.as_ptr(), FILE_GENERIC_WRITE, 0, &sa, CREATE_NEW, flags, null_mut()) };
    unsafe { LocalFree(sd.cast()); }
    if h == INVALID_HANDLE_VALUE || h.is_null() { return Err(we("goodfence-tmp-create")); }
    // CREATE_NEW returned an owned, synchronous handle. Close it before replacing.
    let mut file = unsafe { File::from_raw_handle(h) };
    let result = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = result {
        unsafe { DeleteFileW(tmp_w.as_ptr()); }
        return Err(fe(ErrorKind::IoRefusal, "goodfence-tmp-write", e.to_string()));
    }
    crate::failpoints::hit("atomic_write_before_rename");
    const MAX_ATTEMPTS: u32 = 24;
    let mut attempt = 1;
    loop {
        if unsafe { MoveFileExW(tmp_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) } != 0 {
            let _ = unsafe { FlushFileBuffers(dir.handle) };
            return Ok(());
        }
        let e = unsafe { GetLastError() };
        let transient = matches!(e, ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_FILE_NOT_FOUND);
        if !transient || attempt == MAX_ATTEMPTS || unsafe { GetFileAttributesW(tmp_w.as_ptr()) } == INVALID_FILE_ATTRIBUTES {
            unsafe { DeleteFileW(tmp_w.as_ptr()); }
            return Err(fe(ErrorKind::IoRefusal, "goodfence-movefile", format!("err={e}")));
        }
        std::thread::sleep(Duration::from_millis(2 << (attempt - 1).min(4)));
        attempt += 1;
    }
}
fn sid_text(sid: PSID) -> FenceResult<String> {
    let mut text = null_mut();
    if sid.is_null() || unsafe { ConvertSidToStringSidA(sid, &mut text) } == 0 {
        return Err(we("goodfence-sid"));
    }
    // Conversion returns a null-terminated ASCII SID allocated by LocalAlloc.
    let s = unsafe { std::ffi::CStr::from_ptr(text.cast()) }.to_string_lossy().into_owned();
    unsafe { LocalFree(text.cast()); }
    Ok(s)
}
fn eval_sd(owner: PSID, dacl: *mut ACL, mask: u32) -> FenceResult<WinAclInfo> {
    let (mut tok, mut len, mut buf) = (null_mut(), 0, [0u64; 32]);
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 { return Err(we("goodfence-token")); }
    let ok = unsafe { GetTokenInformation(tok, TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut len) };
    unsafe { CloseHandle(tok); }
    if ok == 0 { return Err(we("goodfence-token-user")); }
    let user = sid_text(unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid })?;
    let owner = sid_text(owner)?;
    let mut info = WinAclInfo::new(&owner, &user, !dacl.is_null());
    let count = if dacl.is_null() { 0 } else { unsafe { (*dacl).AceCount } };
    for i in 0..u32::from(count) {
        let mut ptr = null_mut();
        if unsafe { GetAce(dacl, i, &mut ptr) } == 0 { return Err(we("goodfence-ace")); }
        let hdr = unsafe { &*ptr.cast::<ACE_HEADER>() };
        let sid;
        let grant = if hdr.AceType == 0 && usize::from(hdr.AceSize) >= size_of::<ACCESS_ALLOWED_ACE>() {
            let ace = unsafe { &*ptr.cast::<ACCESS_ALLOWED_ACE>() };
            sid = sid_text((&raw const ace.SidStart).cast_mut().cast())?;
            Some((ace.Mask, sid.as_str()))
        } else { None };
        info.observe(hdr.AceType, hdr.AceFlags, mask, grant, &owner, &user);
    }
    Ok(info)
}
pub(crate) fn inspect_win_acl_handle(dir: &SafeDirHandle) -> FenceResult<WinAclInfo> { inspect(dir.handle, DIR_MASK) }
pub(crate) fn verify_private_state_dir(dir: &SafeDirHandle) -> FenceResult<()> { inspect(dir.handle, WRITE_MASK)?.verify_private(false) }
pub(crate) fn verify_private_file_handle(file: &SafeFileHandle) -> FenceResult<()> { inspect(file.handle, WRITE_MASK)?.verify_private(true) }
pub(crate) fn verify_lease_file_handle(file: &SafeFileHandle) -> FenceResult<()> {
    let mut s = FILE_STANDARD_INFO::default();
    if unsafe { GetFileInformationByHandleEx(file.handle, FileStandardInfo, (&raw mut s).cast(), size_of_val(&s) as u32) } == 0 {
        return Err(we("goodfence-fileinfo"));
    }
    if s.Directory || s.NumberOfLinks != 1 || s.DeletePending || file.identity()?.mode != 0o100_644 {
        return Err(fe(ErrorKind::UnsafeAcl, "goodfence-lease-acl", "expected a single-link regular lease"));
    }
    inspect(file.handle, WRITE_MASK)?.evaluate("lease", true, true)?;
    Ok(())
}
fn inspect(handle: HANDLE, mask: u32) -> FenceResult<WinAclInfo> {
    let (mut owner, mut dacl, mut sd) = (null_mut(), null_mut(), null_mut());
    let sec = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let rc = unsafe { GetSecurityInfo(handle, SE_FILE_OBJECT, sec, &mut owner, null_mut(), &mut dacl, null_mut(), &mut sd) };
    if rc != ERROR_SUCCESS { return Err(fe(ErrorKind::UnsafeAcl, "goodfence-secinfo", format!("security info query failed rc={rc}"))); }
    let res = eval_sd(owner, dacl, mask);
    unsafe { LocalFree(sd.cast()); }
    Ok(res?.bind_volume(|| {
        final_path(handle, VOLUME_NAME_GUID | FILE_NAME_NORMALIZED)
            .filter(|p| p.starts_with(r"\\?\Volume{"))
            .and_then(|p| metadata::canonicalize_windows_path_key(&p, None).ok())
            .is_some_and(|key| key.components.is_empty())
    }))
}
pub(crate) fn inspect_win_acl_path(path: &Path) -> FenceResult<WinAclInfo> {
    let file = File::options().access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(path)
        .map_err(|e| fe(ErrorKind::UnsafeAcl, "goodfence-acl-open", e.to_string()))?;
    let (_, attrs, dir) = query_info(file.as_raw_handle())?;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Err(fe(ErrorKind::CustodyEscape, "goodfence-acl-reparse", "reparse")); }
    inspect(file.as_raw_handle(), if dir { DIR_MASK } else { WRITE_MASK })
}
