use super::budget::WriteBudget;
use crate::custody::{metadata, paths};
use crate::custody::metadata::Permit;
use crate::types::{CanonicalRootKey, DirEntryMeta, ErrorKind, FenceError, FenceResult, FileIdentity};
use std::{fs::File, io::Write, os::windows::{fs::OpenOptionsExt, io::{AsRawHandle, FromRawHandle}}};
use std::{ffi::OsStr, mem::{offset_of, size_of, zeroed}, os::windows::ffi::OsStrExt, path::{Path, PathBuf}, ptr::{null, null_mut}};
use windows_sys::Wdk::{Foundation::OBJECT_ATTRIBUTES, Storage::FileSystem::*};
use windows_sys::Win32::{Foundation::*, Security::{ACE_HEADER, Authorization::*, *}, Storage::FileSystem::*, System::IO::*, System::Threading::*};
mod admission;
#[cfg(test)]
use super::publication_trace as trace;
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
/// What Windows answers, for a person. The number stays, so that it can be looked up.
fn status(st: NTSTATUS) -> String {
    let what = match st {
        STATUS_SHARING_VIOLATION | STATUS_FILE_LOCK_CONFLICT => paths::HELD,
        STATUS_ACCESS_DENIED => "another program has it open, or its rights forbid it",
        _ => return format!("0x{:08x}", st as u32),
    };
    format!("{what} (0x{:08x})", st as u32)
}
fn wide(s: &OsStr) -> Vec<u16> { s.encode_wide().chain(Some(0)).collect() }
const PRIVATE_FILE: &str = "D:P(A;;FA;;;OW)";
const PRIVATE_DIR: &str = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

enum RelativeOpen {
    Existing { access: u32, options: u32 },
    Directory(Option<&'static str>),
    Lock,
    Temporary(Option<&'static str>),
}

fn nt_open_rel(parent: HANDLE, name: &str, access: u32, options: u32) -> FenceResult<HANDLE> {
    nt_create_rel(parent, name, RelativeOpen::Existing { access, options })
}

fn nt_create_rel(parent: HANDLE, name: &str, op: RelativeOpen) -> FenceResult<HANDLE> {
    try_create_rel(parent, name, op)?.ok_or_else(|| fe(ErrorKind::IoRefusal, "goodfence-ntopen", "entry not found"))
}

fn try_create_rel(parent: HANDLE, name: &str, op: RelativeOpen) -> FenceResult<Option<HANDLE>> {
    paths::validate_single_component(name)?;
    let (access, options, share, disposition, sddl) = match op {
        RelativeOpen::Existing { access, options } => (access, options, SHARE_ALL, FILE_OPEN, None),
        RelativeOpen::Directory(sddl) => (DIR_ACCESS, FILE_DIRECTORY_FILE, SHARE_ALL, FILE_OPEN_IF, sddl),
        // LockFileEx accepts either generic read or write. Read alone also
        // permits locking a legacy session file without mutating its data.
        RelativeOpen::Lock => (FILE_GENERIC_READ, FILE_NON_DIRECTORY_FILE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN_IF, Some(PRIVATE_FILE)),
        RelativeOpen::Temporary(sddl) => (FILE_GENERIC_WRITE | DELETE, FILE_NON_DIRECTORY_FILE | FILE_WRITE_THROUGH,
            FILE_SHARE_READ, FILE_CREATE, sddl),
    };
    let mut u16s: Vec<u16> = name.encode_utf16().collect();
    let bytes = u16::try_from(u16s.len().saturating_mul(2))
        .map_err(|_| fe(ErrorKind::UnsafePathName, "goodfence-name-len", "name too long"))?;
    let ustr = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: u16s.as_mut_ptr() };
    let mut sd = null_mut();
    if let Some(sddl) = sddl {
        let text = wide(OsStr::new(sddl));
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), 1, &mut sd, null_mut()) } == 0 {
            return Err(fe(ErrorKind::UnsafeAcl, "goodfence-sddl", "private DACL failed"));
        }
    }
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: parent, ObjectName: &ustr,
        Attributes: OBJ_CASE_INSENSITIVE, SecurityDescriptor: sd.cast(), ..Default::default()
    };
    let (mut h, mut iosb) = (null_mut(), IO_STATUS_BLOCK::default());
    let is_dir = options & FILE_DIRECTORY_FILE != 0;
    // The parent is borrowed. The counted name and optional DACL live through
    // this synchronous call. Never follow or request recall of the final entry.
    // NT rejects FILE_OPEN_NO_RECALL combined with FILE_DIRECTORY_FILE (STATUS_INVALID_PARAMETER).
    let no_recall = if is_dir { 0 } else { FILE_OPEN_NO_RECALL };
    let file_attrs = if is_dir { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_NORMAL };
    let flags = options | FILE_OPEN_REPARSE_POINT | no_recall | FILE_SYNCHRONOUS_IO_NONALERT;
    let st = unsafe { NtCreateFile(&mut h, access | SYNCHRONIZE, &oa, &mut iosb, null(),
        file_attrs, share, disposition, flags, null(), 0) };
    #[cfg(test)]
    trace::mark("created", st as u32 as u64);
    if !sd.is_null() { unsafe { LocalFree(sd.cast()); } }
    if st == STATUS_OBJECT_NAME_NOT_FOUND { return Ok(None); }
    if st < 0 || h.is_null() { return Err(fe(ErrorKind::IoRefusal, "goodfence-ntopen", status(st))); }
    Ok(Some(h))
}
fn query_info(h: HANDLE) -> FenceResult<(FileIdentity, u32, FILE_STANDARD_INFO)> {
    let (mut b, mut s, mut f): (FILE_BASIC_INFO, FILE_STANDARD_INFO, FILE_ID_INFO) = unsafe { (zeroed(), zeroed(), zeroed()) };
    let ok = unsafe {
        GetFileInformationByHandleEx(h, FileBasicInfo, (&mut b as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) != 0
            && GetFileInformationByHandleEx(h, FileStandardInfo, (&mut s as *mut FILE_STANDARD_INFO).cast(), size_of::<FILE_STANDARD_INFO>() as u32) != 0
            && GetFileInformationByHandleEx(h, FileIdInfo, (&mut f as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) != 0
    };
    if !ok { return Err(we("goodfence-fileinfo")); }
    let (_, _, mode) = metadata::win_entry(b.FileAttributes, 0);
    Ok((FileIdentity {
        volume_id: u128::from(f.VolumeSerialNumber), file_id: u128::from_le_bytes(f.FileId.Identifier),
        change_time_ns: metadata::win_filetime_to_unix_ns(b.ChangeTime), mtime_ns: metadata::win_filetime_to_unix_ns(b.LastWriteTime),
        size: u64::try_from(s.EndOfFile).unwrap_or(0), mode,
    }, b.FileAttributes, s))
}
fn final_path(h: HANDLE, flags: u32) -> Option<String> {
    metadata::bounded_final_path(|buf| unsafe {
        GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, flags) as usize
    })
}
impl SafeDirHandle {
    pub fn open_root(path: &Path) -> FenceResult<Self> {
        paths::reject_hostile_os_path(path)?;
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        let h = unsafe { CreateFileW(wide(path.as_os_str()).as_ptr(), DIR_ACCESS, SHARE_ALL, null(), OPEN_EXISTING, flags, null_mut()) };
        if h == INVALID_HANDLE_VALUE || h.is_null() { return Err(we("goodfence-open-root")); }
        let mut dh = Self { handle: h, path: path.to_path_buf(), volume_id: 0 };
        let (id, attrs, info) = query_info(dh.handle)?;
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Err(fe(ErrorKind::CustodyEscape, "goodfence-reparse-root", "root is reparse")); }
        if !info.Directory { return Err(fe(ErrorKind::IoRefusal, "goodfence-not-dir", "not a dir")); }
        dh.volume_id = id.volume_id;
        Ok(dh)
    }
    pub(crate) fn path(&self) -> &Path { &self.path }
    pub(crate) fn unlink_child(&self, name: &str) -> FenceResult<()> {
        let file = SafeFileHandle { handle: nt_open_rel(self.handle, name,
            DELETE | FILE_READ_ATTRIBUTES, FILE_NON_DIRECTORY_FILE)? };
        reject_reparse_file(file.handle)?;
        dispose(file.handle)
    }
    pub(crate) fn open_lock_file(&self, name: &str) -> FenceResult<File> {
        let (file, acl) = self.lock_with_acl(name)?;
        acl.verify_private(true)?;
        Ok(file)
    }
    pub(crate) fn open_session_lock(&self, name: &str) -> FenceResult<File> {
        verify_private_state_dir(self)?;
        let (file, acl) = self.lock_with_acl(name)?;
        acl.verify_session_lock()?;
        Ok(file)
    }
    fn lock_with_acl(&self, name: &str) -> FenceResult<(File, WinAclInfo)> {
        let handle = nt_create_rel(self.handle, name, RelativeOpen::Lock)?;
        // Transfer ownership before any fallible validation. Keep this exact
        // handle (without FILE_SHARE_DELETE) from FILE_OPEN_IF through unlock.
        let file = unsafe { File::from_raw_handle(handle) };
        let info = reject_reparse_file(handle)?;
        if info.NumberOfLinks != 1 || info.DeletePending {
            return Err(fe(ErrorKind::UnsafeAcl, "goodfence-state-lock-acl", "expected a single-link lock file"));
        }
        Ok((file, inspect(handle, WRITE_MASK)?))
    }
    pub(crate) fn dir_identity(&self) -> FenceResult<FileIdentity> { Ok(query_info(self.handle)?.0) }
    pub(crate) fn stat_child(&self, name: &str) -> FenceResult<DirEntryMeta> {
        self.lookup_child(name)?.ok_or_else(|| fe(ErrorKind::IoRefusal, "goodfence-ntopen", "entry not found"))
    }
    /// What a listed file is now, asked by its name alone. That costs a part of what opening it does. `None` if Windows
    /// cannot say it that way, or if another file has the name now.
    pub(crate) fn state_by_name(&self, name: &str, listed: &FileIdentity) -> Option<FileIdentity> {
        paths::validate_single_component(name).ok()?;
        let mut u16s: Vec<u16> = name.encode_utf16().collect();
        let bytes = u16::try_from(u16s.len().checked_mul(2)?).ok()?;
        let ustr = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: u16s.as_mut_ptr() };
        let oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: self.handle, ObjectName: &ustr,
            Attributes: OBJ_CASE_INSENSITIVE, ..Default::default()
        };
        let (mut now, mut iosb) = (FILE_STAT_INFORMATION::default(), IO_STATUS_BLOCK::default());
        let st = unsafe { NtQueryInformationByName(&oa, &mut iosb, (&raw mut now).cast(),
            size_of_val(&now) as u32, FileStatInformation) };
        // This number has 64 bits, and a file system with longer ones is asked in the other way.
        let same = st >= 0 && u128::from(now.FileId as u64) == listed.file_id;
        if !same || now.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return None;
        }
        Some(FileIdentity {
            change_time_ns: metadata::win_filetime_to_unix_ns(now.ChangeTime), mtime_ns: metadata::win_filetime_to_unix_ns(now.LastWriteTime),
            size: u64::try_from(now.EndOfFile).ok()?, mode: metadata::win_entry(now.FileAttributes, 0).2, ..*listed
        })
    }
    pub(crate) fn lookup_child(&self, name: &str) -> FenceResult<Option<DirEntryMeta>> {
        let op = RelativeOpen::Existing { access: FILE_READ_ATTRIBUTES, options: 0 };
        let Some(handle) = try_create_rel(self.handle, name, op)? else { return Ok(None) };
        let g = SafeFileHandle { handle };
        let (mut identity, attrs, _) = query_info(g.handle)?;
        let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            if unsafe { GetFileInformationByHandleEx(g.handle, FileAttributeTagInfo,
                (&raw mut tag).cast(), size_of_val(&tag) as u32) } == 0 {
                return Err(we("goodfence-reparse-tag"));
            }
            if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
                return Err(fe(ErrorKind::ConcurrentChurn, "goodfence-reparse-churn", "reparse point changed"));
            }
        }
        let (kind, reparse_tag, mode) = metadata::win_entry(attrs, tag.ReparseTag);
        identity.mode = mode;
        Ok(Some(DirEntryMeta { raw_name: name.as_bytes().to_vec(), kind, reparse_tag, identity }))
    }
    pub fn open_child_dir(&self, name: &str) -> FenceResult<Self> {
        self.checked_child_dir(name, nt_open_rel(self.handle, name, DIR_ACCESS, FILE_DIRECTORY_FILE)?)
    }
    pub(crate) fn ensure_child_dir(&self, name: &str) -> FenceResult<Self> {
        self.checked_child_dir(name, nt_create_rel(self.handle, name, RelativeOpen::Directory(Some(PRIVATE_DIR)))?)
    }
    pub(crate) fn ensure_profile_dir(&self, name: &str) -> FenceResult<Self> {
        self.checked_child_dir(name, nt_create_rel(self.handle, name, RelativeOpen::Directory(None))?)
    }
    fn checked_child_dir(&self, name: &str, handle: HANDLE) -> FenceResult<Self> {
        let dh = Self { handle, path: self.path.join(name), volume_id: self.volume_id };
        let mut info = FILE_BASIC_INFO::default();
        if unsafe { GetFileInformationByHandleEx(dh.handle, FileBasicInfo, (&mut info as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) } == 0 { return Err(we("goodfence-fileinfo")); }
        if info.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != FILE_ATTRIBUTE_DIRECTORY {
            return Err(fe(ErrorKind::CustodyEscape, "goodfence-child-reparse", format!("`{}` is a junction or a link, and goodfence follows none here: use the folder behind it", dh.path.display()))); }
        Ok(dh)
    }
    pub(crate) fn open_checked(&self, _: Permit, name: &str, expected: Option<&FileIdentity>) -> FenceResult<(SafeFileHandle, FileIdentity)> {
        let fh = SafeFileHandle { handle: nt_open_rel(self.handle, name, FILE_GENERIC_READ | SYNCHRONIZE, FILE_NON_DIRECTORY_FILE)? };
        let (id, a, info) = query_info(fh.handle)?;
        if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.Directory { return Err(fe(ErrorKind::CustodyEscape, "goodfence-file-reparse", "reparse/dir")); }
        metadata::check_expected_identity(&id, expected)?;
        Ok((fh, id))
    }
    /// A file has no rights of the kind that Unix has.
    pub(crate) fn child_rights(&self, _: &str) -> FenceResult<u32> { Ok(0o755) }
    pub(crate) fn verify_single_link(&self, name: &str, expected: &FileIdentity) -> FenceResult<()> {
        let (fh, _) = self.open_child_file(name, Some(expected))?;
        let (_, _, info) = query_info(fh.handle)?;
        if info.NumberOfLinks != 1 || info.DeletePending {
            return Err(fe(ErrorKind::UnsafeAcl, "goodfence-hardlink", "expected a single-link file"));
        }
        Ok(())
    }
    pub(crate) fn read_dir_names(&self) -> FenceResult<Vec<Vec<u8>>> {
        Ok(self.read_dir_entries()?.into_iter().map(|entry| entry.raw_name).collect())
    }
    pub(crate) fn listed_child(&self, name: &str) -> FenceResult<Option<DirEntryMeta>> {
        Ok(self.read_dir_entries()?.into_iter().find(|entry| entry.raw_name == name.as_bytes()))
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
            if st < 0 { return Err(fe(ErrorKind::IoRefusal, "goodfence-ntquerydir", status(st))); }
            let slice = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), iosb.Information.min(buf.len() * 8)) };
            out.extend(metadata::parse_win_dir_info_buffer(slice, self.volume_id)?);
        }
        out.sort_by(|a, b| a.raw_name.cmp(&b.raw_name));
        Ok(out)
    }
    pub(crate) fn readlink_child(&self, _: Permit, name: &str) -> FenceResult<PathBuf> {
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
fn reject_reparse_file(h: HANDLE) -> FenceResult<FILE_STANDARD_INFO> {
    let (_, attrs, info) = query_info(h)?;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.Directory {
        return Err(fe(ErrorKind::CustodyEscape, "goodfence-file-reparse", "reparse/dir"));
    }
    Ok(info)
}

fn with_legacy_info(status: NTSTATUS, retry: impl FnOnce() -> NTSTATUS) -> NTSTATUS {
    match status {
        STATUS_INVALID_INFO_CLASS | STATUS_INVALID_PARAMETER | STATUS_NOT_SUPPORTED => retry(),
        _ => status,
    }
}

fn dispose(h: HANDLE) -> FenceResult<()> {
    let info = FILE_DISPOSITION_INFORMATION_EX { Flags: FILE_DISPOSITION_DELETE };
    let mut iosb = IO_STATUS_BLOCK::default();
    let st = unsafe { NtSetInformationFile(h, &mut iosb, (&raw const info).cast(),
        size_of_val(&info) as u32, FileDispositionInformationEx) };
    let st = with_legacy_info(st, || {
        let legacy = FILE_DISPOSITION_INFORMATION { DeleteFile: true };
        // Class 13 expects a single BOOLEAN instead of the Ex flags.
        unsafe { NtSetInformationFile(h, &mut iosb, (&raw const legacy).cast(),
            size_of_val(&legacy) as u32, FileDispositionInformation) }
    });
    if st < 0 { return Err(fe(ErrorKind::IoRefusal, "goodfence-unlink", status(st))); }
    Ok(())
}

// FILE_RENAME_INFORMATION ends in a variable-length WCHAR array. A fixed
// NTFS component bound keeps the buffer aligned without raw pointer arithmetic.
#[repr(C)]
struct Rename {
    flags: u32,
    #[cfg(target_pointer_width = "64")]
    _pad: u32,
    root: HANDLE,
    bytes: u32,
    name: [u16; 255],
}
const _: () = assert!(offset_of!(Rename, name) == offset_of!(FILE_RENAME_INFORMATION, FileName));

impl Rename {
    fn new(dir: &SafeDirHandle, name: &str) -> FenceResult<Self> {
        paths::validate_single_component(name)?;
        let mut info = Self {
            flags: FILE_RENAME_REPLACE_IF_EXISTS,
            #[cfg(target_pointer_width = "64")]
            _pad: 0,
            root: dir.handle,
            bytes: 0,
            name: [0; 255],
        };
        for (i, unit) in name.encode_utf16().enumerate() {
            *info.name.get_mut(i).ok_or_else(|| fe(ErrorKind::UnsafePathName, "goodfence-name-len", "name too long"))? = unit;
            info.bytes += 2;
        }
        Ok(info)
    }

    fn publish(&self, file: &File, check: impl Fn() -> FenceResult<()>,
        mut private: Option<admission::Destination>, budget: WriteBudget) -> FenceResult<Option<admission::Turn>> {
        let size = (offset_of!(Rename, name) + self.bytes as usize).max(size_of::<FILE_RENAME_INFORMATION>());
        let mut iosb = IO_STATUS_BLOCK::default();
        let mut attempt = 0;
        let mut schedule = admission::Schedule::new(budget, std::time::Instant::now());
        let mut last = None;
        loop {
            // A sharing violation may have delayed us long enough for a
            // user edit. Revalidate on each attempt, including the first.
            check()?;
            #[cfg(test)]
            trace::mark("attempt", attempt as u64);
            let turn = match &mut private {
                None => None,
                Some(dest) => Some(dest.enter(&mut schedule).ok_or_else(|| {
                    let status = last.map_or_else(|| "none".to_owned(), |s| format!("0x{s:08x}"));
                    fe(ErrorKind::IoRefusal, "goodfence-rename-wait", format!("publication wait expired, last rename: {status}"))
                })?),
            };
            #[cfg(test)]
            tests::ATTEMPTS.set(tests::ATTEMPTS.get() + 1);
            // The synchronous file and target directory remain open on every
            // retry. FileNameLength counts bytes, excluding any terminator.
            // Class 10 has the same layout. Our sole flag (1) occupies
            // its ReplaceIfExists byte and leaves the padding zero.
            let mut rename = |class| {
                #[cfg(test)]
                if !tests::SHARING_FOR.get().is_zero() { return STATUS_SHARING_VIOLATION; }
                unsafe { NtSetInformationFile(file.as_raw_handle(), &mut iosb,
                    std::ptr::from_ref(self).cast(), size as u32, class) }
            };
            #[cfg(test)]
            trace::mark("rename", 0);
            let st = with_legacy_info(rename(FileRenameInformationEx), || rename(FileRenameInformation));
            #[cfg(test)]
            trace::mark("status", st as u32 as u64);
            if st >= 0 { return Ok(turn); }
            drop(turn);
            if matches!(st, STATUS_ACCESS_DENIED | STATUS_SHARING_VIOLATION | STATUS_OBJECT_NAME_NOT_FOUND) {
                #[cfg(test)]
                if let Some(pause) = tests::BEFORE_RETRY.take() { pause(); }
                if let Some(delay) = schedule.backoff(attempt, std::time::Instant::now()) {
                    last = Some(st as u32);
                    #[cfg(test)]
                    {
                        trace::mark("retry", trace::ns(delay));
                        tests::SHARING_FOR.set(tests::SHARING_FOR.get().saturating_sub(delay));
                    }
                    std::thread::sleep(delay);
                    attempt += 1;
                    continue;
                }
            }
            return Err(fe(ErrorKind::IoRefusal, "goodfence-rename", status(st)));
        }
    }
}

pub(crate) fn atomic_write_checked_with(
    dir: &SafeDirHandle, name: &str, data: &[u8], budget: WriteBudget,
    check: impl Fn() -> FenceResult<()>,
) -> FenceResult<()> {
    atomic_write(dir, name, data, Some(PRIVATE_FILE), budget, check)
}

pub(crate) fn atomic_write_profile_with(
    dir: &SafeDirHandle, name: &str, data: &[u8], budget: WriteBudget,
    check: impl Fn() -> FenceResult<()>,
) -> FenceResult<()> {
    atomic_write(dir, name, data, None, budget, check)
}

/// A file inherits its rights from the folder; the bits of Unix mean nothing here.
pub(crate) fn atomic_write_mode(
    dir: &SafeDirHandle, name: &str, data: &[u8], _mode: u32,
    check: impl Fn() -> FenceResult<()>,
) -> FenceResult<()> {
    atomic_write(dir, name, data, None, WriteBudget::Patient, check)
}

/// Windows has no umask: here too the folder decides.
pub(crate) fn atomic_write_by_umask(
    dir: &SafeDirHandle, name: &str, data: &[u8],
    check: impl Fn() -> FenceResult<()>,
) -> FenceResult<()> {
    atomic_write(dir, name, data, None, WriteBudget::Patient, check)
}

/// Replaces a file. The new one inherits its rights from the folder, so an old one with rights of its own stays: somebody
/// may have closed it.
pub(crate) fn atomic_write_like(
    dir: &SafeDirHandle, name: &str, data: &[u8], _mode: u32,
    check: impl Fn() -> FenceResult<()>,
) -> FenceResult<()> {
    let (old, _) = dir.open_child_file(name, None)?;
    if has_own_rights(old.handle)? {
        return Err(fe(ErrorKind::UnsafeAcl, "goodfence-keep-access", format!(
            "the new `{name}` could not keep the access list of the old one, so the old one stays; let it inherit its rights from the folder, or change it by hand"
        )));
    }
    drop(old);
    atomic_write(dir, name, data, None, WriteBudget::Patient, check)
}

/// Whether the access list has an entry that does not come from the folder, or keeps those of the folder out.
fn has_own_rights(handle: HANDLE) -> FenceResult<bool> {
    let (mut dacl, mut sd) = (null_mut::<ACL>(), null_mut());
    let rc = unsafe { GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), &mut dacl, null_mut(), &mut sd) };
    if rc != ERROR_SUCCESS { return Err(fe(ErrorKind::UnsafeAcl, "goodfence-secinfo", format!("security info query failed rc={rc}"))); }
    let count = if dacl.is_null() { 0 } else { u32::from(unsafe { (*dacl).AceCount }) };
    let is_inherited = |i| {
        let mut ptr = null_mut();
        // INHERITED_ACE
        unsafe { GetAce(dacl, i, &mut ptr) != 0 && (*ptr.cast::<ACE_HEADER>()).AceFlags & 0x10 != 0 }
    };
    // A disk without access lists has no list at all. A list without an entry lets nobody in.
    let own = !dacl.is_null() && (count == 0 || !(0..count).all(is_inherited));
    unsafe { LocalFree(sd.cast()); }
    Ok(own)
}

fn atomic_write(
    dir: &SafeDirHandle, name: &str, data: &[u8],
    sddl: Option<&'static str>, budget: WriteBudget,
    check: impl Fn() -> FenceResult<()>,
) -> FenceResult<()> {
    let target = Rename::new(dir, name)?;
    let private = if sddl.is_some() {
        let id = dir.dir_identity()?;
        Some(admission::Destination::new(id.volume_id, id.file_id, name))
    } else { None };
    #[cfg(test)]
    trace::mark("creating", 0);
    let h = nt_create_rel(dir.handle, &super::temp::next_temp_name(), RelativeOpen::Temporary(sddl))?;
    // FILE_CREATE gave us a unique synchronous write-through handle with DELETE.
    // Flush the writable file before publication. Never reopen the temporary.
    // After a successful rename, this same file still denies replacement until
    // close. Declare the turn first so the file also closes first on unwind.
    let mut turn = None;
    let mut file = unsafe { File::from_raw_handle(h) };
    let result = file.write_all(data).and_then(|()| file.sync_all())
        .map_err(|e| fe(ErrorKind::IoRefusal, "goodfence-tmp-write", e.to_string()))
        .and_then(|()| {
            crate::failpoints::hit("atomic_write_before_rename");
            turn = target.publish(&file, check, private, budget)?;
            Ok(())
        });
    #[cfg(test)]
    trace::mark("disposing", u64::from(result.is_err()));
    if result.is_err() { let _ = dispose(h); }
    #[cfg(test)]
    if result.is_ok() && let Some(pause) = tests::BEFORE_CLOSE.take() { pause(); }
    #[cfg(test)]
    trace::mark("close", 0);
    drop(file);
    #[cfg(test)]
    trace::mark("closed", 0);
    drop(turn);
    result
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
    let (id, _, s) = query_info(file.handle)?;
    if s.Directory || s.NumberOfLinks != 1 || s.DeletePending || id.mode != 0o100_644 {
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
    let (_, attrs, info) = query_info(file.as_raw_handle())?;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return Err(fe(ErrorKind::CustodyEscape, "goodfence-acl-reparse", "reparse")); }
    inspect(file.as_raw_handle(), if info.Directory { DIR_MASK } else { WRITE_MASK })
}
