#![allow(unsafe_code)]
//! Sole module permitted `unsafe`. Budgets for OS primitives: Windows <= 450 LOC, Unix <= 250 LOC.
mod private_dir;
pub(crate) use private_dir::{open_judged_dir, open_profile_dir, private_builder};
#[cfg(unix)]
pub(crate) use private_dir::behind_system_link;
pub use private_dir::{create_private_dir, open_private_dir};
#[cfg(unix)]
pub(crate) use private_dir::{verify_lease_file_handle, verify_lease_parent};
mod temp;
pub(crate) use temp::is_left_behind;
#[cfg(all(test, windows))]
pub(crate) mod publication_trace;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(all(test, not(windows)))]
#[path = "windows/admission.rs"]
mod admission;
#[cfg(unix)]
pub(crate) use unix::{
    atomic_write_by_umask, atomic_write_checked_with, atomic_write_like, atomic_write_mode, atomic_write_profile_with,
    PosixStatInfo, can_pass, current_euid, lstat_posix,
    verify_private_file_handle, verify_private_leaf, verify_private_state_dir,
};
#[cfg(unix)]
pub use unix::{SafeDirHandle, SafeFileHandle};
#[cfg(windows)]
pub use windows::{SafeDirHandle, SafeFileHandle};
#[cfg(windows)]
pub(crate) use windows::{
    atomic_write_by_umask, atomic_write_checked_with, atomic_write_like, atomic_write_mode, atomic_write_profile_with,
    inspect_win_acl_handle, inspect_win_acl_path,
    verify_lease_file_handle, verify_private_file_handle, verify_private_state_dir,
};
#[cfg(windows)]
pub(crate) use windows::verify_private_file_handle as verify_private_leaf;

pub(crate) use private_dir::StateLock;

use crate::types::FenceResult;

mod budget;
pub use budget::WriteBudget;

pub fn atomic_write_private(dir: &SafeDirHandle, name: &str, data: &[u8]) -> FenceResult<()> {
    atomic_write_private_with(dir, name, data, WriteBudget::Legacy)
}

pub fn atomic_write_private_with(
    dir: &SafeDirHandle, name: &str, data: &[u8], budget: WriteBudget,
) -> FenceResult<()> {
    atomic_write_checked_with(dir, name, data, budget, || Ok(()))
}

impl SafeDirHandle {
    /// Take the lock without waiting. `Ok(None)` means another holder has it.
    pub(crate) fn try_state_lock(&self) -> crate::types::FenceResult<Option<StateLock<'_>>> {
        #[cfg(unix)]
        return Ok(if self.try_flock()? { Some(StateLock::Directory(self)) } else { None });
        #[cfg(windows)]
        return self.try_private_lock();
    }

    /// Poll until `deadline` (20 ms steps, as `safeio._flock` does).
    pub(crate) fn state_lock_until(&self, deadline: std::time::Instant) -> crate::types::FenceResult<StateLock<'_>> {
        loop {
            if let Some(lock) = self.try_state_lock()? { return Ok(lock); }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(crate::types::FenceError::new(
                    crate::types::ErrorKind::IoRefusal, "goodfence-state-lock-timeout", "timed out acquiring state lock"));
            }
            std::thread::sleep(left.min(std::time::Duration::from_millis(20)));
        }
    }
}
pub(crate) mod last_word;
pub mod proc;

/// Owner actions require a console. In particular, MSYS pty pipes and
/// redirected input are not evidence of an interactive Windows console.
pub fn stdin_is_interactive_tty() -> bool {
    #[cfg(unix)]
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
    #[cfg(windows)]
    {
        use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE, System::Console::*};
        // GetStdHandle returns a borrowed handle owned by the process.
        let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut mode = 0;
        !input.is_null() && input != INVALID_HANDLE_VALUE && unsafe { GetConsoleMode(input, &mut mode) != 0 }
    }
}

// SAFETY: these own kernel handles, never pointers to Rust data. A handle
// belongs to the process, so any thread may use and close it. Shared callers
// use positional reads and parent-relative opens. Closing requires exclusive
// ownership. Directory enumeration still has a single walker.
#[cfg(windows)]
unsafe impl Send for SafeDirHandle {}
#[cfg(windows)]
unsafe impl Sync for SafeDirHandle {}
#[cfg(windows)]
unsafe impl Send for SafeFileHandle {}
#[cfg(windows)]
unsafe impl Sync for SafeFileHandle {}

#[cfg(target_os = "linux")]
mod accounts {
    use std::ffi::CStr;
    use std::ptr::null_mut;

    // Copy NSS strings while the caller-owned lookup buffer is still live.
    unsafe fn name(ptr: *const libc::c_char) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().ok()?;
        (!s.is_empty()).then(|| s.to_owned())
    }

    fn user(uid: u32) -> Option<(String, u32)> {
        let mut buf = [0; 16384];
        let mut entry = unsafe { std::mem::zeroed::<libc::passwd>() };
        let mut found = null_mut();
        // Both an error (including ERANGE) and a successful miss refuse relief.
        let rc = unsafe { libc::getpwuid_r(uid, &mut entry, buf.as_mut_ptr(), buf.len(), &mut found) };
        if rc != 0 || found.is_null() || entry.pw_uid != uid {
            return None;
        }
        Some((unsafe { name(entry.pw_name) }?, entry.pw_gid))
    }

    fn group(gid: u32) -> Option<(String, Vec<String>)> {
        let mut buf = [0; 16384];
        let mut entry = unsafe { std::mem::zeroed::<libc::group>() };
        let mut found = null_mut();
        let rc = unsafe { libc::getgrgid_r(gid, &mut entry, buf.as_mut_ptr(), buf.len(), &mut found) };
        if rc != 0 || found.is_null() || entry.gr_gid != gid || entry.gr_mem.is_null() {
            return None;
        }
        let mut members = Vec::new();
        // getgrgid_r returns a null-terminated array of member names.
        let mut p = entry.gr_mem;
        unsafe {
            while !(*p).is_null() {
                members.push(name(*p)?);
                p = p.add(1);
            }
            Some((name(entry.gr_name)?, members))
        }
    }

    fn verified(
        uid: u32,
        gid: u32,
        user: impl FnOnce(u32) -> Option<(String, u32)>,
        group: impl FnOnce(u32) -> Option<(String, Vec<String>)>,
        passwd: impl FnOnce() -> Option<String>,
    ) -> bool {
        let Some((owner, primary)) = user(uid) else {
            return false;
        };
        let Some((name, members)) = group(gid) else {
            return false;
        };
        if primary != gid || owner != name || members.iter().any(|m| m != &owner) {
            return false;
        }
        // A local scan cannot establish exclusivity for an NSS-only account.
        let Some(entries) = passwd() else { return false };
        let mut found = false;
        for line in entries.lines().filter(|s| !s.is_empty() && !s.starts_with('#')) {
            let mut fields = line.split(':');
            let Some(login) = fields.next() else { return false };
            let Some(u) = fields.nth(1).and_then(|s| s.parse::<u32>().ok()) else {
                return false;
            };
            let Some(g) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
                return false;
            };
            if fields.count() != 3 || login.is_empty() {
                return false;
            }
            if u == uid || g == gid || login == owner {
                if found || u != uid || g != gid || login != owner {
                    return false;
                }
                found = true;
            }
        }
        found
    }

    pub(crate) fn is_upg_group(uid: u32, gid: u32) -> bool {
        verified(uid, gid, user, group, || std::fs::read_to_string("/etc/passwd").ok())
    }

    #[test]
    fn private_group_requires_both_lookups_and_a_unique_local_owner() {
        let user = |_| Some(("pat".into(), 42));
        let group = |_| Some(("pat".into(), vec!["pat".into()]));
        let local = || Some("pat:x:42:42::/:/bin/sh".into());
        assert!(verified(42, 42, user, group, local));
        assert!(verified(7, 42, user, group, || Some("pat:x:7:42::/:/bin/sh".into())));
        assert!(!verified(42, 42, |_| None, group, local));
        assert!(!verified(42, 42, user, |_| None, local));
        assert!(!verified(42, 42, user, group, || None));
        assert!(!verified(42, 42, user, group, || Some(String::new())));
        assert!(!verified(42, 42, |_| Some(("pat".into(), 7)), group, local));
        assert!(!verified(42, 42, user, |_| Some(("dev".into(), vec![])), local));
        assert!(!verified(
            42,
            42,
            user,
            |_| Some(("pat".into(), vec!["bob".into()])),
            local
        ));
        for extra in ["bob:x:8:42::/:/bin/sh", "bob:x:42:42::/:/bin/sh", "malformed"] {
            assert!(!verified(42, 42, user, group, || Some(format!(
                "{}\n{extra}",
                local().unwrap()
            ))));
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use accounts::is_upg_group;

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn is_upg_group(_: u32, _: u32) -> bool {
    false
}

#[cfg(unix)]
impl PosixStatInfo {
    /// Whether what the group may do, only the owner may do.
    pub(crate) fn has_own_group(&self) -> bool {
        !self.has_list && is_upg_group(self.uid, self.gid)
    }
}

/// A folder that is always there and that only the system changes. A program that gets every path in full starts there.
pub(crate) fn system_folder() -> std::path::PathBuf {
    if cfg!(windows) { std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).into() } else { "/".into() }
}

/// The home folder of this account by the user database of the system.
#[cfg(unix)]
pub(crate) fn account_home_dir() -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let uid = unsafe { libc::geteuid() };
    let mut buf = [0; 16384];
    let mut entry = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut found = std::ptr::null_mut();
    let rc = unsafe { libc::getpwuid_r(uid, &mut entry, buf.as_mut_ptr(), buf.len(), &mut found) };
    if rc != 0 || found.is_null() || entry.pw_dir.is_null() {
        return None;
    }
    let dir = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) }.to_bytes()));
    dir.is_absolute().then_some(dir)
}

#[cfg(windows)]
pub(crate) fn account_home_dir() -> Option<std::path::PathBuf> {
    let mut dir = std::env::var_os("HOMEDRIVE").filter(|v| !v.is_empty())?;
    dir.push(std::env::var_os("HOMEPATH").filter(|v| !v.is_empty())?);
    let path = std::path::PathBuf::from(dir);
    path.is_absolute().then_some(path)
}
