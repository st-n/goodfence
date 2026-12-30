use super::*;
use crate::sys::{atomic_write_private, atomic_write_private_with};

#[test]
fn system_owned_profile_accepts_full_control_for_process_user() {
    // Model the profile ACL in memory so the test never needs to set SYSTEM ownership.
    let mut token = null_mut();
    let mut user = [0u64; 32];
    let mut system = [0u32; 17];
    let mut acl = [0u32; 32];
    let mut len = 0;
    let owner = system.as_mut_ptr().cast();
    let dacl = acl.as_mut_ptr().cast();
    // The aligned buffers hold the token data, owner SID and ACL until eval_sd returns.
    unsafe {
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token),
            0
        );
        let ok = GetTokenInformation(
            token,
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of_val(&user) as u32,
            &mut len,
        );
        CloseHandle(token);
        assert_ne!(ok, 0);
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        len = size_of_val(&system) as u32;
        assert_ne!(
            CreateWellKnownSid(WinLocalSystemSid, null_mut(), owner, &mut len),
            0
        );
        assert_ne!(
            InitializeAcl(dacl, size_of_val(&acl) as u32, ACL_REVISION),
            0
        );
        assert_ne!(
            AddAccessAllowedAce(dacl, ACL_REVISION, FILE_ALL_ACCESS, sid),
            0
        );
    }
    eval_sd(owner, dacl, DIR_MASK)
        .unwrap()
        .verify(false)
        .unwrap();
}

#[test]
fn authenticated_users_can_add_subdirectories_only_on_state_parents() {
    let path = std::env::temp_dir().join(crate::sys::temp::next_temp_name());
    let sddl = wide(OsStr::new("D:P(A;;FA;;;OW)(A;;0x00000004;;;AU)"));
    let mut sd = null_mut();
    // Both strings are terminated and the descriptor is held until creation finishes.
    unsafe {
        assert_ne!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                null_mut()
            ),
            0
        );
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let created = CreateDirectoryW(wide(path.as_os_str()).as_ptr(), &attrs);
        LocalFree(sd.cast());
        assert_ne!(created, 0);
    }
    let dir = SafeDirHandle::open_root(&path).unwrap();
    let handle = inspect_win_acl_handle(&dir).and_then(|info| info.verify(false));
    let leaf = verify_private_state_dir(&dir);
    inspect_win_acl_path(&path).unwrap().verify(false).unwrap();
    drop(dir);
    std::fs::remove_dir(path).unwrap();
    handle.unwrap();
    assert_eq!(leaf.unwrap_err().kind, ErrorKind::UnsafeAcl);
}

#[test]
fn only_unsupported_ex_classes_retry_with_legacy_information() {
    for status in [STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED] {
        assert_eq!(with_legacy_info(status, || STATUS_ACCESS_DENIED), STATUS_ACCESS_DENIED);
    }
    for status in [STATUS_SUCCESS, STATUS_SHARING_VIOLATION, STATUS_ACCESS_DENIED] {
        assert_eq!(with_legacy_info(status, || panic!("unexpected fallback")), status);
    }
}

#[test]
fn readers_can_open_a_published_file_before_the_writer_closes() {
    let path = std::env::temp_dir().join(crate::sys::temp::next_temp_name());
    std::fs::create_dir(&path).unwrap();
    {
        let dir = SafeDirHandle::open_root(&path).unwrap();
        let h = nt_create_rel(dir.handle, "temp", RelativeOpen::Temporary(Some(PRIVATE_FILE))).unwrap();
        // Take sole ownership of the fresh temporary just as the writer does.
        let mut writer = unsafe { File::from_raw_handle(h) };
        writer.write_all(b"complete").unwrap();
        writer.sync_all().unwrap();
        Rename::new(&dir, "published").unwrap().publish(&writer, || Ok(()), None, WriteBudget::Legacy).unwrap();
        let (reader, _) = dir.open_child_file("published", None).unwrap();
        assert_eq!(reader.read_all_bounded(8).unwrap().0, b"complete");
        drop(writer);
    }
    let _ = std::fs::remove_dir_all(path);
}

// Dedicated worker threads keep the rendezvous local to this test.
use std::{cell::Cell, sync::mpsc, time::Duration};
thread_local! {
    // Count scheduled sleep so a slow runner cannot turn a Legacy failure into success.
    pub(super) static SHARING_FOR: Cell<Duration> = const { Cell::new(Duration::ZERO) };
    pub(super) static ATTEMPTS: Cell<usize> = const { Cell::new(0) };
    pub(super) static BEFORE_CLOSE: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
    pub(super) static BEFORE_RETRY: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
    pub(super) static WAITING: Cell<Option<mpsc::Sender<()>>> = const { Cell::new(None) };
}

#[test]
fn same_destination_waits_for_writer_close() {
    const LIMIT: Duration = Duration::from_secs(15);
    let path = std::env::temp_dir().join(crate::sys::temp::next_temp_name());
    std::fs::create_dir(&path).unwrap();
    let root = path.as_path();
    let (published, ready) = mpsc::channel();
    let (release, hold) = mpsc::channel();
    let (waiting, queued) = mpsc::channel();
    let (waited, result, attempts) = std::thread::scope(|scope| {
        let first = scope.spawn(move || {
            let dir = SafeDirHandle::open_root(root).unwrap();
            BEFORE_CLOSE.set(Some(Box::new(move || {
                published.send(()).unwrap();
                hold.recv_timeout(LIMIT).expect("winner never released");
            })));
            atomic_write_private(&dir, "target", b"first").unwrap();
        });
        ready.recv_timeout(LIMIT).expect("winner never published");
        let next = scope.spawn(move || {
            let dir = SafeDirHandle::open_root(root).unwrap();
            WAITING.set(Some(waiting));
            let result = atomic_write_private(&dir, "target", b"next");
            (result, ATTEMPTS.get())
        });
        // If the contender exits without waiting, its sender disconnects.
        let waited = queued.recv_timeout(LIMIT);
        let dir = SafeDirHandle::open_root(root).unwrap();
        atomic_write_private(&dir, "other", b"independent").unwrap();
        assert_eq!(std::fs::read(root.join("target")).unwrap(), b"first");
        release.send(()).unwrap();
        first.join().unwrap();
        let (result, attempts) = next.join().unwrap();
        (waited, result, attempts)
    });
    let target = std::fs::read(root.join("target")).unwrap();
    let other = std::fs::read(root.join("other")).unwrap();
    let files = std::fs::read_dir(root).unwrap().count();
    std::fs::remove_dir_all(root).unwrap();
    assert_eq!(files, 2, "a temporary file survived");
    assert_eq!(other, b"independent");
    assert!(waited.is_ok(), "no wait, {attempts} attempts, {result:?}");
    result.unwrap();
    assert_eq!(attempts, 1, "local contention spent a rename retry");
    assert_eq!(target, b"next");
}

#[test]
fn external_reader_preserves_all_retries_and_unpublished_cleanup() {
    let path = std::env::temp_dir().join(crate::sys::temp::next_temp_name());
    std::fs::create_dir(&path).unwrap();
    let dir = SafeDirHandle::open_root(&path).unwrap();
    let target = path.join("prior");
    atomic_write_private(&dir, "prior", b"old").unwrap();
    let reader = File::options().read(true).share_mode(FILE_SHARE_READ).open(&target).unwrap();
    ATTEMPTS.set(0);
    let failure = atomic_write_private(&dir, "prior", b"failed").unwrap_err();
    assert_eq!(failure.code, "goodfence-rename");
    assert_eq!(ATTEMPTS.get(), 24);
    assert_eq!(std::fs::read(&target).unwrap(), b"old");
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 1);
    drop(reader);
    atomic_write_private(&dir, "prior", b"new").unwrap();
    assert_eq!(std::fs::read(target).unwrap(), b"new");
    drop(dir);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn stalled_private_winner_times_out_its_peer_without_touching_the_target() {
    let path = std::env::temp_dir().join(crate::sys::temp::next_temp_name());
    std::fs::create_dir(&path).unwrap();
    let dir = SafeDirHandle::open_root(&path).unwrap();
    let peer = SafeDirHandle::open_root(&path).unwrap();
    BEFORE_CLOSE.set(Some(Box::new(move || {
        ATTEMPTS.set(0);
        let err = atomic_write_private(&peer, "HELD", b"discard").unwrap_err();
        assert_eq!(err.code, "goodfence-rename-wait");
        assert_eq!(ATTEMPTS.get(), 0);
    })));
    atomic_write_private(&dir, "held", b"winner").unwrap();
    assert_eq!(std::fs::read(path.join("held")).unwrap(), b"winner");
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 1);
    atomic_write_private(&dir, "held", b"recovered").unwrap();
    drop(dir);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_stalled_winner_outlasts_fifteen_peers_that_each_wait_in_full() {
    let path = std::env::temp_dir().join(crate::sys::temp::next_temp_name());
    std::fs::create_dir(&path).unwrap();
    let dir = SafeDirHandle::open_root(&path).unwrap();
    let root = path.clone();
    // The winner keeps its turn until this returns, after every peer has.
    BEFORE_CLOSE.set(Some(Box::new(move || {
        let capture = trace::Capture::new();
        std::thread::scope(|scope| {
            for peer in 0..15 {
                let (root, capture) = (&root, &capture);
                scope.spawn(move || {
                    let _worker = capture.begin(peer);
                    let dir = SafeDirHandle::open_root(root).unwrap();
                    let err = atomic_write_private(&dir, "held", b"peer").unwrap_err();
                    assert_eq!(err.code, "goodfence-rename-wait");
                    // A peer that ever got the turn would have tried to rename.
                    assert_eq!(ATTEMPTS.get(), 0);
                    assert!(err.message.ends_with("last rename: none"), "{err:?}");
                    let waited = trace::waited().expect("no expiry recorded");
                    assert!(waited >= Duration::from_millis(638), "gave up after {waited:?}");
                });
            }
        });
    })));
    atomic_write_private(&dir, "held", b"winner").unwrap();
    assert_eq!(std::fs::read(path.join("held")).unwrap(), b"winner");
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 1, "a temporary file survived");
    atomic_write_private(&dir, "held", b"next").unwrap();
    assert_eq!(std::fs::read(path.join("held")).unwrap(), b"next");
    drop(dir);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_denied_attempt_releases_its_turn_before_backoff() {
    let path = std::env::temp_dir().join(crate::sys::temp::next_temp_name());
    std::fs::create_dir(&path).unwrap();
    let dir = SafeDirHandle::open_root(&path).unwrap();
    let peer = SafeDirHandle::open_root(&path).unwrap();
    let target = path.join("busy");
    atomic_write_private(&dir, "busy", b"old").unwrap();
    let reader = File::options().read(true).share_mode(FILE_SHARE_READ).open(&target).unwrap();
    BEFORE_RETRY.set(Some(Box::new(move || {
        drop(reader);
        atomic_write_private(&peer, "busy", b"between attempts").unwrap();
    })));
    ATTEMPTS.set(0);
    atomic_write_private(&dir, "busy", b"retried").unwrap();
    assert!(ATTEMPTS.get() >= 3);
    assert_eq!(std::fs::read(target).unwrap(), b"retried");
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 1);
    drop(dir);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn only_patient_waits_out_a_900ms_close() {
    let path = std::env::temp_dir().join(crate::sys::temp::next_temp_name());
    std::fs::create_dir(&path).unwrap();
    let dir = SafeDirHandle::open_root(&path).unwrap();
    for budget in [WriteBudget::Legacy, WriteBudget::Patient] {
        let (waiting, queued) = mpsc::channel();
        let (published, ready) = mpsc::channel();
        let root = path.as_path();
        let result = std::thread::scope(|scope| {
            scope.spawn(move || {
                let holder = SafeDirHandle::open_root(root).unwrap();
                BEFORE_CLOSE.set(Some(Box::new(move || {
                    published.send(()).unwrap();
                    queued.recv_timeout(Duration::from_secs(15)).unwrap();
                    std::thread::sleep(Duration::from_millis(900));
                })));
                atomic_write_private(&holder, "slow", b"holder").unwrap();
            });
            ready.recv_timeout(Duration::from_secs(15)).unwrap();
            WAITING.set(Some(waiting));
            atomic_write_private_with(&dir, "slow", b"waiter", budget)
        });
        let contents = std::fs::read(path.join("slow")).unwrap();
        if matches!(budget, WriteBudget::Legacy) {
            assert_eq!(result.unwrap_err().code, "goodfence-rename-wait");
            assert_eq!(contents, b"holder");
        } else {
            result.unwrap();
            assert_eq!(contents, b"waiter");
        }
    }
    drop(dir);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn patient_retries_through_900ms_of_sharing_violations() {
    let path = std::env::temp_dir().join(crate::sys::temp::next_temp_name());
    std::fs::create_dir(&path).unwrap();
    let dir = SafeDirHandle::open_root(&path).unwrap();
    let publish = |budget| {
        ATTEMPTS.set(0);
        SHARING_FOR.set(Duration::from_millis(900));
        let result = atomic_write_private_with(&dir, "busy", b"done", budget);
        SHARING_FOR.take();
        result
    };
    let expired = publish(WriteBudget::Until(std::time::Instant::now())).unwrap_err();
    assert_eq!(ATTEMPTS.get(), 1);
    assert_eq!(expired.code, "goodfence-rename");
    let number = format!("0x{:08x}", STATUS_SHARING_VIOLATION as u32);
    assert!(expired.message.starts_with(paths::HELD) && expired.message.contains(&number), "{}", expired.message);
    let failure = publish(WriteBudget::Legacy).unwrap_err();
    assert_eq!(failure.code, "goodfence-rename");
    assert_eq!(failure.message, expired.message);
    assert_eq!(ATTEMPTS.get(), 24);
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
    publish(WriteBudget::Patient).unwrap();
    // 30 + 28 * 32 = 926 ms across 32 sleeps before the first possible success.
    assert!(ATTEMPTS.get() >= 33);
    assert_eq!(std::fs::read(path.join("busy")).unwrap(), b"done");
    drop(dir);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
#[cfg(feature = "windows-soak")]
fn patient_close_soak() {
    let path = std::env::temp_dir().join(crate::sys::temp::next_temp_name());
    std::fs::create_dir(&path).unwrap();
    let dir = SafeDirHandle::open_root(&path).unwrap();
    for seed in [17_u64, 41, 73] {
        let dir = &dir;
        let start = std::sync::Barrier::new(16);
        std::thread::scope(|scope| {
            for writer in 0..16 {
                let start = &start;
                scope.spawn(move || {
                    let mut rng = seed * 16 + writer;
                    start.wait();
                    for turn in 0..1_000 {
                        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                        if (rng >> 32) % 20 == 0 {
                            let delay = Duration::from_millis(480 + (rng & 0xffff) % 421);
                            BEFORE_CLOSE.set(Some(Box::new(move || std::thread::sleep(delay))));
                        }
                        atomic_write_private_with(dir, "shared", b"complete", WriteBudget::Patient)
                            .unwrap_or_else(|e| panic!("seed {seed}, writer {writer}, turn {turn}: {e:?}"));
                    }
                });
            }
        });
        assert_eq!(std::fs::read(path.join("shared")).unwrap(), b"complete");
        assert_eq!(std::fs::read_dir(&path).unwrap().count(), 1);
    }
    drop(dir);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_file_asked_by_name_tells_the_same_as_an_open_one() {
    let path = std::env::temp_dir().join(crate::sys::temp::next_temp_name());
    std::fs::create_dir_all(path.join("folder")).unwrap();
    std::fs::write(path.join("file"), b"one").unwrap();
    std::fs::write(path.join("other"), b"one").unwrap();
    std::fs::hard_link(path.join("file"), path.join("twin")).unwrap();
    let dir = SafeDirHandle::open_root(&path).unwrap();
    let opened = |name: &str| dir.lookup_child(name).unwrap().unwrap().identity;
    let listed = opened("file");
    std::fs::write(path.join("twin"), b"longer than before").unwrap();
    let now = dir.state_by_name("file", &listed).unwrap();
    assert_eq!((now, now.size), (opened("file"), 18));
    assert_ne!(now, listed);
    assert_eq!(dir.state_by_name("other", &listed), None, "another file");
    assert_eq!(dir.state_by_name("gone", &listed), None);
    assert_eq!(dir.state_by_name("folder", &opened("folder")), None);
    drop(dir);
    std::fs::remove_dir_all(path).unwrap();
}
