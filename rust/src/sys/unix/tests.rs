//! A file that takes the place of another one is open to nobody else.
use super::*;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    sync::atomic::{AtomicU32, Ordering},
};

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("gf-like-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("a"), "old").unwrap();
        fs::set_permissions(dir.join("a"), fs::Permissions::from_mode(0o600)).unwrap();
        Self(dir)
    }

    fn replace(&self) -> fs::Metadata {
        let dir = SafeDirHandle::open_root(&self.0).unwrap();
        atomic_write_like(&dir, "a", b"new", dir.child_rights("a").unwrap(), || Ok(())).unwrap();
        assert_eq!(fs::read(self.0.join("a")).unwrap(), b"new");
        fs::metadata(self.0.join("a")).unwrap()
    }
}

#[test]
fn the_names_come_from_the_open_folder_and_not_from_its_path() {
    let (folder, other) = (Folder::new(), Folder::new());
    let dir = SafeDirHandle::open_root(&folder.0).unwrap();
    let away = Folder(folder.0.with_extension("away"));
    fs::rename(&folder.0, &away.0).unwrap();
    // The path leads to another folder now, by a link that `open_root` would refuse.
    fs::write(other.0.join("b"), "").unwrap();
    std::os::unix::fs::symlink(&other.0, &folder.0).unwrap();
    let names = [dir.read_dir_names().unwrap(), dir.read_dir_names().unwrap()];
    fs::remove_file(&folder.0).unwrap();
    assert_eq!(names, [[b"a"], [b"a"]]);
}

/// All clones of a user share one folder for what the owner accepted.
#[test]
fn a_file_is_found_while_others_in_its_folder_come_and_go() {
    use std::sync::atomic::AtomicBool;
    let folder = Folder::new();
    let (dir, over) = (SafeDirHandle::open_root(&folder.0).unwrap(), AtomicBool::new(false));
    let find = |name: &str| crate::git::entry(&dir, name).map(|found| found.map(|found| found.kind));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !over.load(Ordering::Relaxed) {
                fs::write(folder.0.join("temporary"), "").unwrap();
                fs::rename(folder.0.join("temporary"), folder.0.join("b")).unwrap();
            }
        });
        let found: Vec<_> = (0..4000).map(|_| (find("a"), find("A"))).collect();
        over.store(true, Ordering::Relaxed);
        // An error is no answer, and a file that is there is never told as absent.
        let wrong: Vec<_> = found.iter().filter(|found| !matches!(found, (Ok(Some(EntryKind::File)), Ok(None)))).collect();
        assert!(wrong.is_empty(), "{} of {}: {:?}", wrong.len(), found.len(), wrong[0]);
    });
    fs::remove_file(folder.0.join("a")).unwrap();
    assert!(matches!(find("a"), Ok(None)));
}

#[test]
fn a_new_file_keeps_the_group_of_the_old_one() {
    let mut groups = [0; 64];
    let count = unsafe { libc::getgroups(64, groups.as_mut_ptr()) };
    let own = unsafe { libc::getegid() };
    let Some(&other) = groups[..usize::try_from(count).unwrap_or(0)].iter().find(|group| **group != own) else {
        eprintln!("this account is in one group only, so no file can have another one");
        return;
    };
    let folder = Folder::new();
    std::os::unix::fs::chown(folder.0.join("a"), None, Some(other)).unwrap();
    fs::set_permissions(folder.0.join("a"), fs::Permissions::from_mode(0o660)).unwrap();
    let new = folder.replace();
    assert_eq!((new.gid(), new.mode() & 0o777), (other, 0o660));
}

/// Lets the user 65534 read, beside an owner who can read and write.
#[cfg(target_os = "linux")]
const LIST: [u8; 44] = [
    2, 0, 0, 0, 1, 0, 6, 0, 255, 255, 255, 255, 2, 0, 4, 0, 254, 255, 0, 0, 4, 0, 0, 0, 255, 255, 255, 255, 16, 0, 4, 0, 255, 255, 255, 255, 32, 0, 0, 0,
    255, 255, 255, 255,
];

#[cfg(target_os = "linux")]
fn list(path: &Path) -> Option<Vec<u8>> {
    let (path, mut found) = (cstr(path.as_os_str().as_bytes()).unwrap(), vec![0u8; 256]);
    let size = unsafe { libc::getxattr(path.as_ptr(), c"system.posix_acl_access".as_ptr(), found.as_mut_ptr().cast(), found.len()) };
    found.truncate(usize::try_from(size).ok()?);
    Some(found)
}

#[cfg(target_os = "linux")]
#[test]
fn a_new_file_has_the_access_list_of_the_old_one_and_no_other() {
    let give = |path: &Path, name: &CStr| {
        let path = cstr(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::setxattr(path.as_ptr(), name.as_ptr(), LIST.as_ptr().cast(), LIST.len(), 0) }, 0, "{}", io::Error::last_os_error());
    };
    let folder = Folder::new();
    let file = folder.0.join("a");
    give(&file, c"system.posix_acl_access");
    assert_eq!(folder.replace().mode() & 0o777, 0o640);
    assert_eq!(list(&file), Some(LIST.to_vec()));

    // A folder can have a list for its new files. The old file has none, so the new one gets none either.
    let folder = Folder::new();
    give(&folder.0, c"system.posix_acl_default");
    assert_eq!(folder.replace().mode() & 0o777, 0o600);
    assert_eq!(list(&folder.0.join("a")), None);
}

/// The rights of a named user show as those of the group. So the group is that of the owner alone, and yet others write.
#[cfg(target_os = "linux")]
#[test]
fn an_access_list_opens_a_folder_whose_group_is_only_the_owner() {
    // The user 4242 may write, the group and all others may not.
    const WRITER: [u8; 44] = [
        2, 0, 0, 0, 1, 0, 7, 0, 255, 255, 255, 255, 2, 0, 7, 0, 146, 16, 0, 0, 4, 0, 5, 0, 255, 255, 255, 255, 16, 0, 7, 0, 255, 255, 255, 255, 32, 0, 5, 0,
        255, 255, 255, 255,
    ];
    let folder = Folder::new();
    fs::set_permissions(&folder.0, fs::Permissions::from_mode(0o775)).unwrap();
    let judge = || {
        let st = lstat_posix(&folder.0).unwrap();
        assert_eq!(st.mode & 0o777, 0o775);
        let open = SafeDirHandle::open_root(&folder.0).unwrap();
        [
            crate::supervisor::verify_own_dir(&folder.0).is_ok(), crate::supervisor::only_ours(&open).is_ok(),
            crate::custody::acl::check_posix_bits(&folder.0, &st, Some(&folder.0)).is_ok(), crate::custody::acl::only_adds_names(&st),
        ]
    };
    // The group counts as closed only if the system says that it is.
    let st = lstat_posix(&folder.0).unwrap();
    assert_eq!(judge(), [crate::sys::is_upg_group(st.uid, st.gid); 4]);
    let path = cstr(folder.0.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::setxattr(path.as_ptr(), c"system.posix_acl_access".as_ptr(), WRITER.as_ptr().cast(), WRITER.len(), 0) }, 0, "{}", io::Error::last_os_error());
    assert_eq!(judge(), [false; 4]);
}

#[test]
fn a_file_of_somebody_else_is_not_replaced_by_one_of_ours() {
    use std::os::fd::AsRawFd;
    if current_euid() == 0 {
        return; // Root can give a file to anybody.
    }
    let folder = Folder::new();
    let new = fs::File::create(folder.0.join("b")).unwrap();
    // It is a link on macOS.
    let etc = fs::canonicalize("/etc").unwrap();
    let refused = keep_access(&SafeDirHandle::open_root(&etc).unwrap(), "passwd", new.as_raw_fd()).unwrap_err();
    assert!(refused.message.contains("the new `passwd` could not keep the owner, the group") && refused.message.ends_with("so the old one stays"), "{refused}");
}

#[test]
fn only_a_missing_right_says_that_a_folder_cannot_be_passed() {
    let folder = Folder::new();
    assert!(can_pass(&folder.0).unwrap());
    assert!(!passes(Err(io::Error::from_raw_os_error(libc::EACCES))).unwrap());
    for other in [libc::EPERM, libc::EIO, libc::ENOENT] {
        let error = passes(Err(io::Error::from_raw_os_error(other))).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(other));
    }
}
