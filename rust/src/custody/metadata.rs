#![forbid(unsafe_code)]
//! Pure file metadata and path decoding shared by the handle backends and custody checks.
use crate::custody::paths;
use crate::types::{CanonicalRootKey, DirEntryMeta, EntryKind, ErrorKind, FenceError, FenceResult, FileIdentity};
#[cfg(unix)]
use std::path::Path;

/// The platform modules accept raw opens only from custody. The source guard confines calls to its reader.
pub(crate) struct Permit(pub(super) ());

const WIN_FILE_ID_EXTD_FIXED_BYTES: usize = 88;
const WIN_ATTR_DIRECTORY: u32 = 0x10;
const WIN_ATTR_REPARSE_POINT: u32 = 0x400;
const WIN_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(kind, code, msg)
}

/// Generalized sticky temp directory bit test: `(st_mode & 0o1002) == 0o1002` (D5).
pub fn is_sticky_temp_mode(mode: u32) -> bool {
    let ft = mode & 0o170_000;
    (ft == 0 || ft == 0o040_000) && (mode & 0o1002) == 0o1002
}

#[cfg(unix)]
pub(crate) fn classify_posix_mode(raw_mode: u32) -> (EntryKind, u32) {
    match raw_mode & 0o170_000 {
        0o040_000 => (EntryKind::Dir, 0o040_000),
        0o120_000 => (EntryKind::Symlink, 0o120_000),
        0o100_000 => (EntryKind::File, if raw_mode & 0o111 != 0 { 0o100_755 } else { 0o100_644 }),
        _ => (EntryKind::Special, raw_mode),
    }
}

pub(crate) fn check_expected_identity(actual: &FileIdentity, expected: Option<&FileIdentity>) -> FenceResult<()> {
    if let Some(exp) = expected
        && (actual.volume_id != exp.volume_id || actual.file_id != exp.file_id || actual.mode != exp.mode)
    {
        return Err(err(ErrorKind::ConcurrentChurn, "goodfence-open-identity-drift", "file identity changed before open"));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn format_unix_root_key(st_dev: u128, canonical_path: &Path) -> FenceResult<CanonicalRootKey> {
    let mut components = Vec::new();
    for comp in canonical_path.components() {
        if let std::path::Component::Normal(seg) = comp {
            let s = seg.to_str().ok_or_else(|| err(ErrorKind::UnsafePathName, "goodfence-non-utf8-root", "non-UTF-8 root path"))?;
            components.push(s.to_owned());
        }
    }
    Ok(CanonicalRootKey { volume_guid: format!("dev:{st_dev}"), components })
}

fn norm_vol(vol: &str) -> String {
    let mut s = vol.trim().to_ascii_lowercase();
    if s.starts_with(r"\\?\") && !s.ends_with('\\') {
        s.push('\\');
    }
    s
}

fn checked_guid(volume: &str) -> FenceResult<String> {
    let vol = norm_vol(volume);
    let root = vol.strip_prefix(r"\\?\").and_then(|s| s.strip_suffix('\\'));
    if root.is_some_and(paths::is_volume_guid) {
        return Ok(vol);
    }
    Err(err(ErrorKind::ForbiddenAlias, "goodfence-sec03-volume-guid", "unresolved local volume GUID"))
}

fn parse_unc_tail(unc_rest: &str) -> FenceResult<(String, &str)> {
    let mut segs = unc_rest.splitn(3, '\\');
    let (host, share, sub) = (segs.next().unwrap_or(""), segs.next().unwrap_or(""), segs.next().unwrap_or(""));
    if host.is_empty() || share.is_empty() {
        return Err(err(ErrorKind::ForbiddenAlias, "goodfence-sec03-unc", "incomplete UNC path"));
    }
    Ok((format!(r"\\?\unc\{}\{}\", host.to_ascii_lowercase(), share.to_ascii_lowercase()), sub))
}

/// Normalize Windows canonical paths (`\\?\Volume{...}\...`, `\\?\C:\...`, `\\?\UNC\...`, `subst`/`mountvol`)
/// into `(volume_guid, canonical_components)` for SEC-03 confinement.
pub fn canonicalize_windows_path_key(final_path: &str, resolved_volume_guid: Option<&str>) -> FenceResult<CanonicalRootKey> {
    let norm = final_path.replace('/', "\\");
    let drive_vol = || checked_guid(resolved_volume_guid.unwrap_or_default());
    let (volume_guid, tail) = if let Some(rest) = norm.strip_prefix(r"\\?\") {
        let low = rest.to_ascii_lowercase();
        if low.starts_with("volume{") {
            let split = rest.find('\\').unwrap_or(rest.len());
            (checked_guid(&norm[..4 + split])?, &rest[split..])
        } else if low.starts_with("unc\\") {
            parse_unc_tail(&rest[4..])?
        } else if rest.len() >= 2 && rest.as_bytes()[0].is_ascii_alphabetic() && rest.as_bytes()[1] == b':' {
            (drive_vol()?, &rest[2..])
        } else {
            return Err(err(ErrorKind::ForbiddenAlias, "goodfence-sec03-path", format!("unsupported Windows path: {final_path}")));
        }
    } else if norm.len() >= 2 && norm.as_bytes()[0].is_ascii_alphabetic() && norm.as_bytes()[1] == b':' {
        (drive_vol()?, &norm[2..])
    } else if let Some(unc_rest) = norm.strip_prefix(r"\\") {
        parse_unc_tail(unc_rest)?
    } else {
        return Err(err(ErrorKind::ForbiddenAlias, "goodfence-sec03-path", format!("non-absolute Windows path: {final_path}")));
    };
    let mut components = Vec::new();
    for part in tail.split('\\').filter(|p| !p.is_empty()) {
        if part == "." || part == ".." {
            return Err(err(ErrorKind::ForbiddenAlias, "goodfence-sec03-traversal", "traversal component in canonical path"));
        }
        components.push(paths::fold_key(part));
    }
    Ok(CanonicalRootKey { volume_guid, components })
}

/// SEC-03 same-volume confinement check: fails closed if `target` is inside or aliases any `forbidden` root.
pub fn assert_confined(target: &CanonicalRootKey, forbidden: &[CanonicalRootKey]) -> FenceResult<()> {
    let t_vol = norm_vol(&target.volume_guid);
    let win_ci = t_vol.starts_with(r"\\?\");
    for forb in forbidden {
        if norm_vol(&forb.volume_guid) != t_vol || target.components.len() < forb.components.len() {
            continue;
        }
        let prefix_match = forb.components.iter().zip(target.components.iter()).all(|(f, t)| {
            if win_ci { paths::fold_key(f) == paths::fold_key(t) } else { f == t }
        });
        if prefix_match {
            return Err(err(
                ErrorKind::ForbiddenAlias,
                "goodfence-sec03-confined",
                format!("target ({}, {:?}) aliases/enters forbidden ({}, {:?})", target.volume_guid, target.components, forb.volume_guid, forb.components),
            ));
        }
    }
    Ok(())
}

/// Both FileAttributeTagInfo and FileIdExtdDirectoryInformation expose these
/// tags. Never infer a normal file from a missing or unknown reparse tag.
pub(crate) fn win_entry(attrs: u32, tag: u32) -> (EntryKind, u32, u32) {
    if attrs & WIN_ATTR_REPARSE_POINT == 0 {
        return if attrs & WIN_ATTR_DIRECTORY == 0 {
            (EntryKind::File, 0, 0o100_644)
        } else {
            (EntryKind::Dir, 0, 0o040_000)
        };
    }
    let kind = match tag {
        WIN_REPARSE_TAG_SYMLINK => EntryKind::Symlink,
        0xA000_0003 => EntryKind::ReparseMountPoint,
        // IO_REPARSE_TAG_CLOUD through IO_REPARSE_TAG_CLOUD_F.
        t if t & !0xF000 == 0x9000_001A => EntryKind::ReparseCloud,
        _ => EntryKind::ReparseOther,
    };
    (kind, tag, 0o120_000)
}

/// Pure-safe validator & decoder for Windows `NtQueryDirectoryFile(FileIdExtdDirectoryInformation)` buffers.
pub fn parse_win_dir_info_buffer(buf: &[u8], volume_id: u128) -> FenceResult<Vec<DirEntryMeta>> {
    let (mut out, mut off) = (Vec::new(), 0usize);
    while off < buf.len() {
        if off + WIN_FILE_ID_EXTD_FIXED_BYTES > buf.len() {
            return Err(err(ErrorKind::IoRefusal, "goodfence-dir-record-trunc", "truncated FileIdExtdDirectoryInformation"));
        }
        let r = &buf[off..];
        let next = u32::from_le_bytes([r[0], r[1], r[2], r[3]]) as usize;
        let last_write = i64::from_le_bytes(r[24..32].try_into().unwrap());
        let change_time = i64::from_le_bytes(r[32..40].try_into().unwrap());
        let end_of_file = i64::from_le_bytes(r[40..48].try_into().unwrap());
        let attrs = u32::from_le_bytes([r[56], r[57], r[58], r[59]]);
        let name_len = u32::from_le_bytes([r[60], r[61], r[62], r[63]]) as usize;
        let reparse_tag = u32::from_le_bytes([r[68], r[69], r[70], r[71]]);
        let file_id_bytes: [u8; 16] = r[72..88].try_into().unwrap();
        if !name_len.is_multiple_of(2) || off + WIN_FILE_ID_EXTD_FIXED_BYTES + name_len > buf.len() {
            return Err(err(ErrorKind::IoRefusal, "goodfence-dir-name-bounds", "invalid FileNameLength in dir record"));
        }
        let u16s: Vec<u16> = r[WIN_FILE_ID_EXTD_FIXED_BYTES..WIN_FILE_ID_EXTD_FIXED_BYTES + name_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        let name = String::from_utf16(&u16s).map_err(|_| err(ErrorKind::UnsafePathName, "goodfence-utf16", "invalid UTF-16 entry name"))?;
        if name != "." && name != ".." {
            let (kind, reparse_tag, mode) = win_entry(attrs, reparse_tag);
            out.push(DirEntryMeta {
                raw_name: name.into_bytes(),
                kind,
                reparse_tag,
                identity: FileIdentity {
                    volume_id,
                    file_id: u128::from_le_bytes(file_id_bytes),
                    change_time_ns: win_filetime_to_unix_ns(change_time),
                    mtime_ns: win_filetime_to_unix_ns(last_write),
                    size: u64::try_from(end_of_file).unwrap_or(0),
                    mode,
                },
            });
        }
        if next == 0 { break; }
        if next < WIN_FILE_ID_EXTD_FIXED_BYTES + name_len || off + next > buf.len() {
            return Err(err(ErrorKind::IoRefusal, "goodfence-dir-next-bounds", "corrupt NextEntryOffset in dir record"));
        }
        off += next;
    }
    Ok(out)
}

pub(crate) fn win_filetime_to_unix_ns(ft_100ns: i64) -> i128 {
    i128::from(ft_100ns).saturating_sub(116_444_736_000_000_000).saturating_mul(100)
}

#[cfg(any(windows, test))]
pub(crate) fn parse_win_symlink_reparse_buffer(buf: &[u8]) -> FenceResult<String> {
    let bad = || err(ErrorKind::CustodyEscape, "goodfence-reparse-link", "invalid symlink reparse data");
    let header = buf.first_chunk::<20>().ok_or_else(bad)?;
    let short = |i: usize| usize::from(u16::from_le_bytes([header[i], header[i + 1]]));
    if header[..4] != WIN_REPARSE_TAG_SYMLINK.to_le_bytes() || short(4) + 8 != buf.len() {
        return Err(bad());
    }
    if header[16] & 1 == 0 {
        return Err(err(ErrorKind::CustodyEscape, "goodfence-abs-symlink", "absolute symlink rejected"));
    }
    let (start, len) = (20 + short(8), short(10));
    if len == 0 || !(start | len).is_multiple_of(2) {
        return Err(bad());
    }
    let raw = buf.get(start..start + len).ok_or_else(bad)?;
    let units = raw.as_chunks::<2>().0.iter().copied().map(u16::from_le_bytes);
    let target = char::decode_utf16(units).collect::<Result<String, _>>().map_err(|_| bad())?;
    paths::reject_absolute_link(&target)?;
    if target.contains([':', '\0']) {
        return Err(bad());
    }
    Ok(target.replace('\\', "/"))
}

#[cfg(any(windows, test))]
pub(crate) mod windows_acl {
    use crate::types::{ErrorKind, FenceResult};
    use crate::custody::metadata::{err, evaluate_windows_acl};

    pub const DIR_MASK: u32 = 0x500D_0152; // 0x04 adds subdirectories, but appends to files.
    pub const WRITE_MASK: u32 = DIR_MASK | 0x04;
    const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    fn trusted(sid: &str) -> bool {
        matches!(sid, "S-1-5-32-544" | "S-1-5-18" | TRUSTED_INSTALLER)
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum ForeignWrite { None, AuthenticatedUsers, Other }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct WinAclInfo {
        pub owner_ok: bool,
        foreign_write: ForeignWrite,
        private: bool,
        explicit_foreign: bool,
        deny: bool,
    }

    impl WinAclInfo {
        pub fn new(owner: &str, user: &str, present: bool) -> Self {
            Self {
                owner_ok: owner == user || trusted(owner),
                foreign_write: if present { ForeignWrite::None } else { ForeignWrite::Other },
                private: present,
                explicit_foreign: false,
                deny: false,
            }
        }

        /// Only ordinary allows have a decoded mask and trustee. A deny can
        /// never cancel an allow, regardless of ACE order or inheritance.
        pub fn observe(&mut self, kind: u8, flags: u8, mask: u32, grant: Option<(u32, &str)>, owner: &str, user: &str) {
            if flags & 0x08 != 0 { return; } // INHERIT_ONLY_ACE
            if matches!(kind, 1 | 6 | 10 | 12) { // Deny, object deny and both callback denies.
                self.deny = true;
                return;
            }
            let Some((access, sid)) = grant.filter(|_| kind == 0) else {
                self.private = false;
                self.foreign_write = ForeignWrite::Other;
                return;
            };
            if sid == owner || sid == user || sid == "S-1-3-4" || trusted(sid) { return; }
            self.private = false;
            self.explicit_foreign |= flags & 0x10 == 0; // INHERITED_ACE
            if access & mask == 0 { return; }
            let write = if sid == "S-1-5-11" { ForeignWrite::AuthenticatedUsers } else { ForeignWrite::Other };
            self.foreign_write = self.foreign_write.max(write);
        }

        // A drive letter can alias a subdirectory. Confirm the handle resolves
        // to the volume itself before granting the Authenticated Users exception.
        pub fn bind_volume(mut self, is_root: impl FnOnce() -> bool) -> Self {
            if self.foreign_write == ForeignWrite::AuthenticatedUsers && !is_root() {
                self.foreign_write = ForeignWrite::Other;
            }
            self
        }

        pub fn evaluate(self, path: &str, leaf: bool, strict: bool) -> FenceResult<Option<String>> {
            evaluate_windows_acl(path, self.owner_ok, self.foreign_write == ForeignWrite::AuthenticatedUsers,
                self.foreign_write == ForeignWrite::Other, leaf, strict)
        }

        pub fn verify(self, require_private_grants: bool) -> FenceResult<()> {
            if self.owner_ok && self.foreign_write == ForeignWrite::None && (!require_private_grants || self.private) {
                return Ok(());
            }
            Err(err(ErrorKind::UnsafeAcl, "goodfence-private-acl", "private state ACL required"))
        }

        // Older Stop versions created empty locks with the parent's
        // inherited ACL. Permit inherited read grants only on those locks.
        pub fn verify_session_lock(self) -> FenceResult<()> {
            self.verify_private(self.explicit_foreign)
        }

        pub fn verify_private(self, require_private_grants: bool) -> FenceResult<()> {
            if self.deny {
                return Err(err(ErrorKind::UnsafeAcl, "goodfence-private-acl", "deny ACE in private state ACL"));
            }
            self.verify(require_private_grants)
        }
    }
}

pub fn format_icacls_guidance(dir_display: &str) -> String {
    format!(
        "S-1-5-11 (Authenticated Users) write access on `{dir_display}`; verify retained owner access first (never auto-applied):\n  icacls \"{dir_display}\"\n  icacls \"{dir_display}\" /inheritancelevel:d\n  icacls \"{dir_display}\" /remove:g *S-1-5-11"
    )
}

fn drive_root(path: &str) -> bool {
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    matches!(path.as_bytes(), [drive, b':', b'\\' | b'/'] if drive.is_ascii_alphabetic())
}

/// Only a volume root may warn for an Authenticated Users grant.
pub fn evaluate_windows_acl(
    path_display: &str,
    owner_ok: bool,
    auth_write: bool,
    other_foreign_write: bool,
    is_sensitive_leaf: bool,
    strict_host: bool,
) -> FenceResult<Option<String>> {
    if !owner_ok {
        return Err(err(ErrorKind::UnsafeAcl, "goodfence-win-acl-owner", format!("untrusted owner on `{path_display}`")));
    }
    if other_foreign_write {
        return Err(err(ErrorKind::UnsafeAcl, "goodfence-win-acl-write", format!("foreign write DACL on `{path_display}`")));
    }
    if auth_write {
        let guidance = format_icacls_guidance(path_display);
        if strict_host || is_sensitive_leaf || !drive_root(path_display) {
            return Err(err(ErrorKind::UnsafeAcl, "goodfence-win-acl-s1511", guidance));
        }
        return Ok(Some(guidance));
    }
    Ok(None)
}

/// GetFinalPathNameByHandleW returns a count including the NUL on overflow
/// and excluding it on success. Bound retries even if an ancestor keeps moving.
#[cfg(any(windows, test))]
pub(crate) fn bounded_final_path(mut query: impl FnMut(&mut [u16]) -> usize) -> Option<String> {
    const LIMIT: usize = 32_768;
    let mut buf = vec![0; 512];
    loop {
        let n = query(&mut buf);
        if n == 0 || n > LIMIT { return None; }
        if n < buf.len() { return String::from_utf16(&buf[..n]).ok(); }
        if buf.len() == LIMIT { return None; }
        buf.resize(n.max(buf.len() * 2).min(LIMIT), 0);
    }
}

#[test]
fn final_path_retries_with_space_for_terminator() {
    let path = "x".repeat(1025);
    let result = bounded_final_path(|buf| {
        if buf.len() <= path.len() { return path.len() + 1; }
        buf[..path.len()].fill(u16::from(b'x'));
        path.len()
    });
    assert_eq!(result, Some(path));
}

#[test]
fn final_path_handles_changing_sizes_utf16_and_errors() {
    let path = format!(r"\\?\C:\{}", "🌲".repeat(1200));
    let units: Vec<_> = path.encode_utf16().collect();
    let mut sizes = Vec::new();
    let value = bounded_final_path(|buf| {
        sizes.push(buf.len());
        if sizes.len() == 1 { return buf.len(); }
        if buf.len() <= units.len() { return units.len() + 1; }
        buf[..units.len()].copy_from_slice(&units);
        units.len()
    });
    assert_eq!(value, Some(path));
    assert_eq!(sizes, [512, 1024, units.len() + 1]);
    assert_eq!(bounded_final_path(|_| 0), None);
    assert_eq!(bounded_final_path(|b| { b[0] = 0xd800; 1 }), None);
    assert_eq!(bounded_final_path(|_| 32_769), None);
    assert_eq!(bounded_final_path(|b| b.len()), None);
    let limit = bounded_final_path(|b| {
        if b.len() < 32_768 { return 32_768; }
        b.fill(65);
        32_767
    });
    assert_eq!(limit.unwrap().len(), 32_767);
}
