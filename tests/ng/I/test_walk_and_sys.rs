#![forbid(unsafe_code)]

use crate::custody::ng_i_tests::TempDirGuard;
use crate::custody::walk::parse_win_dir_info_buffer;
#[cfg(unix)]
use crate::custody::walk::walk_worktree;
use crate::sys::{SafeDirHandle, atomic_write_private};
use crate::types::{EntryKind, ErrorKind, FenceError};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

#[test]
fn safe_handles_read_at_bounded_and_nofollow() {
    let tmp = TempDirGuard::new("sys_handles");
    let sub = tmp.path.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("hello.txt"), b"0123456789abcdef").unwrap();

    let root = SafeDirHandle::open_root(&tmp.path).unwrap();
    let child_dir = root.open_child_dir("sub").unwrap();
    let entries = child_dir.read_dir_entries().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].raw_name, b"hello.txt");
    assert_eq!(entries[0].kind, EntryKind::File);

    let (fh, id) = child_dir.open_child_file("hello.txt", Some(&entries[0].identity)).unwrap();
    let mut part = [0u8; 4];
    assert_eq!(fh.read_at(4, &mut part).unwrap(), 4);
    assert_eq!(&part, b"4567");
    assert_eq!(fh.read_at(0, &mut part).unwrap(), 4);
    assert_eq!(&part, b"0123");

    let (all, after) = fh.read_all_bounded(64).unwrap();
    assert_eq!(all, b"0123456789abcdef");
    assert_eq!(id, after);
    assert_eq!(fh.read_all_bounded(8).unwrap_err().kind, ErrorKind::IoRefusal);

    #[cfg(unix)]
    {
        let link = tmp.path.join("escape_link");
        std::os::unix::fs::symlink(&sub, &link).unwrap();
        assert_eq!(SafeDirHandle::open_root(&link).err().unwrap().kind, ErrorKind::CustodyEscape);
        assert_eq!(root.open_child_dir("escape_link").err().unwrap().kind, ErrorKind::CustodyEscape);
    }
}

#[test]
fn parse_win_dir_info_buffer_validates_records_and_reparse_tags() {
    fn encode_rec(next: u32, attrs: u32, tag: u32, file_id: u128, name: &str, pad: usize) -> Vec<u8> {
        let name_u16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes: Vec<u8> = name_u16.iter().flat_map(|u| u.to_le_bytes()).collect();
        let mut rec = vec![0u8; 88 + name_bytes.len() + pad];
        rec[0..4].copy_from_slice(&next.to_le_bytes());
        rec[24..32].copy_from_slice(&1234i64.to_le_bytes()); // LastWriteTime
        rec[32..40].copy_from_slice(&5678i64.to_le_bytes()); // ChangeTime
        rec[40..48].copy_from_slice(&42i64.to_le_bytes());   // EndOfFile
        rec[56..60].copy_from_slice(&attrs.to_le_bytes());
        rec[60..64].copy_from_slice(&(name_bytes.len() as u32).to_le_bytes());
        rec[68..72].copy_from_slice(&tag.to_le_bytes());
        rec[72..88].copy_from_slice(&file_id.to_le_bytes());
        rec[88..88 + name_bytes.len()].copy_from_slice(&name_bytes);
        rec
    }

    let r1 = encode_rec(0, 0x20, 0, 0xABCD_1234, "a.rs", 0);
    let r1_len = r1.len() as u32;
    let mut buf = encode_rec(r1_len, 0x20, 0, 0xABCD_1234, "a.rs", 0);
    let r2 = encode_rec(0, 0x410, 0xA000_0003, 0xDEAD_BEEF, "junc", 0); // junction mount point
    let r2_len = r2.len() as u32;
    buf.extend_from_slice(&encode_rec(r2_len, 0x410, 0xA000_0003, 0xDEAD_BEEF, "junc", 0));
    buf.extend_from_slice(&encode_rec(0, 0x400, 0xA000_000C, 0xCAFE_BABE, "sym", 0));

    let parsed = parse_win_dir_info_buffer(&buf, 99).expect("valid Win32 dir buffer");
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].kind, EntryKind::File);
    assert_eq!(parsed[0].identity.file_id, 0xABCD_1234);
    assert_eq!(parsed[0].identity.change_time_ns, 567_800 - 11_644_473_600_000_000_000);
    assert_eq!(parsed[1].kind, EntryKind::ReparseMountPoint);
    assert_eq!(parsed[1].reparse_tag, 0xA000_0003);
    assert_eq!(parsed[2].kind, EntryKind::Symlink);
    assert_eq!(parsed[2].reparse_tag, 0xA000_000C);

    // The cloud family reserves only bits 12..15. Unknown providers
    // (including adjacent tags) must never turn into ordinary files.
    for attrs in [0x400, 0x410] {
        for variant in 0..16 {
            let tag = 0x9000_001A | (variant << 12);
            let rec = encode_rec(0, attrs, tag, 1, "cloud", 0);
            let entry = parse_win_dir_info_buffer(&rec, 1).unwrap().pop().unwrap();
            assert_eq!((entry.kind, entry.reparse_tag), (EntryKind::ReparseCloud, tag));
        }
        for tag in [0, 0x9000_001B, 0x9001_001A, 0x8000_001A, 0xDEAD_BEEF] {
            let rec = encode_rec(0, attrs, tag, 1, "unknown", 0);
            let entry = parse_win_dir_info_buffer(&rec, 1).unwrap().pop().unwrap();
            assert_eq!((entry.kind, entry.reparse_tag), (EntryKind::ReparseOther, tag));
        }
    }
    let rec = encode_rec(0, 0x10, 0x9000_001A, 1, "plain", 0);
    let entry = parse_win_dir_info_buffer(&rec, 1).unwrap().pop().unwrap();
    assert_eq!((entry.kind, entry.reparse_tag), (EntryKind::Dir, 0));

    // Truncated record rejected.
    assert_eq!(parse_win_dir_info_buffer(&buf[..40], 99).unwrap_err().kind, ErrorKind::IoRefusal);
    // Odd FileNameLength rejected.
    let mut bad_odd = encode_rec(0, 0x20, 0, 1, "a", 2);
    bad_odd[60..64].copy_from_slice(&3u32.to_le_bytes());
    assert_eq!(parse_win_dir_info_buffer(&bad_odd, 99).unwrap_err().kind, ErrorKind::IoRefusal);
    // Corrupt NextEntryOffset (smaller than record size) rejected.
    let bad_next = encode_rec(16, 0x20, 0, 1, "a.rs", 0);
    assert_eq!(parse_win_dir_info_buffer(&bad_next, 99).unwrap_err().kind, ErrorKind::IoRefusal);
}

#[cfg(unix)]
#[test]
fn walk_prunes_ignored_dirs_and_rejects_escaping_symlinks() {
    let tmp = TempDirGuard::new("walk_prune");
    let repo = tmp.path.join("repo");
    let outside = tmp.path.join("outside_sentinel");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("ignored_dir")).unwrap();
    std::fs::write(repo.join("src/main.rs"), b"fn main() {}\n").unwrap();
    std::fs::write(&outside, b"TOP_SECRET_SENTINEL").unwrap();
    // Put an escaping symlink AND bad name inside `ignored_dir` — pre-descent pruning must never enter it.
    std::os::unix::fs::symlink(&outside, repo.join("ignored_dir/escape")).unwrap();
    std::os::unix::fs::symlink("main.rs", repo.join("src/internal_link")).unwrap();

    let root = SafeDirHandle::open_root(&repo).unwrap();
    let walked = walk_worktree(&root, |rel| rel != "ignored_dir").expect("clean walk with pruning");
    let names: Vec<&str> = walked.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(names, vec!["src/internal_link", "src/main.rs"]);
    assert_eq!(walked[0].1.mode, 0o120_000); // internal symlink stays opaque

    // Unpruned escaping symlink MUST fail closed with CustodyEscape.
    std::os::unix::fs::symlink(&outside, repo.join("src/abs_escape")).unwrap();
    assert_eq!(walk_worktree(&root, |rel| rel != "ignored_dir").unwrap_err().kind, ErrorKind::CustodyEscape);
    std::fs::remove_file(repo.join("src/abs_escape")).unwrap();

    std::os::unix::fs::symlink("../../outside_sentinel", repo.join("src/rel_escape")).unwrap();
    assert_eq!(walk_worktree(&root, |rel| rel != "ignored_dir").unwrap_err().kind, ErrorKind::CustodyEscape);
}

#[cfg(all(unix, feature = "failpoints"))]
#[test]
fn failpoint_barriers_catch_mid_walk_swaps_with_clean_twin() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let _guard = crate::failpoints::SERIAL.lock().unwrap_or_else(|e| e.into_inner());

    let test_tid = std::thread::current().id();
    for barrier_name in ["walk_enum", "walk_open", "walk_recheck"] {
        let tmp = TempDirGuard::new(&format!("fp_{barrier_name}"));
        let repo_file = tmp.path.join("repo_file");
        let repo_dir = tmp.path.join("repo_dir");
        let outside = tmp.path.join("outside_sentinel.txt");
        let outside_dir = tmp.path.join("outside_dir");
        std::fs::create_dir_all(&repo_file).unwrap();
        std::fs::create_dir_all(repo_dir.join("sub")).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(repo_file.join("target.rs"), b"clean\n").unwrap();
        std::fs::write(repo_dir.join("sub/nested.rs"), b"nested\n").unwrap();
        std::fs::write(&outside, b"SENTINEL_NEVER_READ").unwrap();
        std::fs::write(outside_dir.join("secret.rs"), b"SECRET_DIR").unwrap();

        // Clean twins first: pass without fault.
        crate::failpoints::clear_all();
        let root_f = SafeDirHandle::open_root(&repo_file).unwrap();
        let root_d = SafeDirHandle::open_root(&repo_dir).unwrap();
        assert_eq!(walk_worktree(&root_f, |_| true).expect("clean file twin").len(), 1);
        assert_eq!(walk_worktree(&root_d, |_| true).expect("clean dir twin").len(), 1);

        // Injected fault (file swap): swap `target.rs` -> symlink to outside sentinel at exact barrier.
        let fired = Arc::new(AtomicUsize::new(0));
        let fired_c = Arc::clone(&fired);
        let target_path = repo_file.join("target.rs");
        let outside_c = outside.clone();
        crate::failpoints::install(
            barrier_name,
            Box::new(move |_| {
                if std::thread::current().id() != test_tid { return; }
                if fired_c.fetch_add(1, Ordering::SeqCst) == 0 {
                    let _ = std::fs::remove_file(&target_path);
                    std::os::unix::fs::symlink(&outside_c, &target_path).expect("swap file symlink");
                }
            }),
        );
        let err = walk_worktree(&root_f, |_| true)
            .err()
            .unwrap_or_else(|| panic!("file swap at {barrier_name} must fail closed"));
        crate::failpoints::clear_all();
        assert_eq!(fired.load(Ordering::SeqCst), 1, "fault_fired == 1 required for file {barrier_name}");
        assert_eq!(err.kind, ErrorKind::CustodyEscape, "expected CustodyEscape at file {barrier_name}, got {err}");

        // Injected fault (dir swap): swap `sub` -> symlink to outside_dir at exact barrier.
        let fired_dir = Arc::new(AtomicUsize::new(0));
        let fired_dir_c = Arc::clone(&fired_dir);
        let sub_path = repo_dir.join("sub");
        let outside_dir_c = outside_dir.clone();
        crate::failpoints::install(
            barrier_name,
            Box::new(move |_| {
                if std::thread::current().id() != test_tid { return; }
                if fired_dir_c.fetch_add(1, Ordering::SeqCst) == 0 {
                    let _ = std::fs::remove_dir_all(&sub_path);
                    std::os::unix::fs::symlink(&outside_dir_c, &sub_path).expect("swap dir symlink");
                }
            }),
        );
        let dir_err = walk_worktree(&root_d, |_| true)
            .err()
            .unwrap_or_else(|| panic!("dir swap at {barrier_name} must fail closed"));
        crate::failpoints::clear_all();
        assert_eq!(fired_dir.load(Ordering::SeqCst), 1, "fault_fired == 1 required for dir {barrier_name}");
        assert_eq!(dir_err.kind, ErrorKind::CustodyEscape, "expected CustodyEscape at dir {barrier_name}, got {dir_err}");
    }

    // Verify `atomic_write_before_rename` failpoint fires while temp is 0o600 and target still holds old bytes.
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDirGuard::new("fp_atomic");
    let dir = SafeDirHandle::open_root(&tmp.path).unwrap();
    atomic_write_private(&dir, "witness.bin", b"old_v1").unwrap();
    let fired = Arc::new(AtomicUsize::new(0));
    let fired_c = Arc::clone(&fired);
    let dir_path = tmp.path.clone();
    crate::failpoints::install(
        "atomic_write_before_rename",
        Box::new(move |_| {
            if std::thread::current().id() != test_tid { return; }
            fired_c.fetch_add(1, Ordering::SeqCst);
            assert_eq!(std::fs::read(dir_path.join("witness.bin")).unwrap(), b"old_v1");
            let temps: Vec<_> = std::fs::read_dir(&dir_path)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().starts_with(".gf-tmp-"))
                .collect();
            assert_eq!(temps.len(), 1);
            assert_eq!(temps[0].metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }),
    );
    atomic_write_private(&dir, "witness.bin", b"new_v2").unwrap();
    crate::failpoints::clear_all();
    assert_eq!(fired.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::read(tmp.path.join("witness.bin")).unwrap(), b"new_v2");
}

#[cfg(unix)]
#[test]
fn stock_race_soak_100_iterations_never_escapes() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDirGuard::new("race_soak_100");
    let repo = tmp.path.join("repo");
    let outside = tmp.path.join("outside_sentinel");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(&outside, b"OUTSIDE_SENTINEL").unwrap();
    let victim = repo.join("racy.rs");
    std::fs::write(&victim, b"safe").unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let victim_c = victim.clone();
    let outside_c = outside.clone();
    let mutator = std::thread::spawn(move || {
        let mut toggle = false;
        while !stop_c.load(Ordering::Relaxed) {
            toggle = !toggle;
            let _ = std::fs::remove_file(&victim_c);
            if toggle {
                let _ = std::os::unix::fs::symlink(&outside_c, &victim_c);
            } else {
                let _ = std::fs::write(&victim_c, b"safe");
            }
        }
    });

    let root = SafeDirHandle::open_root(&repo).unwrap();
    for _ in 0..100 {
        match walk_worktree(&root, |_| true) {
            Ok(entries) => {
                // Any clean walk result must never report the escaping symlink as a symlink entry.
                for (p, id) in &entries {
                    assert_ne!(id.mode, 0o120_000, "escaping symlink slipped through on {p}");
                }
            }
            Err(err) => {
                assert!(
                    matches!(err.kind, ErrorKind::CustodyEscape | ErrorKind::ConcurrentChurn | ErrorKind::IoRefusal),
                    "unexpected error kind during soak: {err}"
                );
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    mutator.join().unwrap();
}

/// Best-effort writes promise to wait 638 ms for a stalled winner, not to outlast it.
/// Only the Windows queue refuses this way, and only a full wait earns the refusal.
fn is_earned_refusal(windows: bool, error: &FenceError, waited: Option<Duration>) -> bool {
    windows
        && error.code == "goodfence-rename-wait"
        && waited.is_some_and(|w| w >= Duration::from_millis(638))
}

/// A write that reported success, with the times just before and just after the call.
struct Landed {
    payload: String,
    began: Instant,
    ended: Instant,
}

/// The file must hold one successful payload in full, and no other success
/// may have begun after that one ended.
fn is_newest_success(landed: &[Landed], contents: &[u8]) -> bool {
    landed.iter().any(|kept| {
        kept.payload.as_bytes() == contents && landed.iter().all(|other| other.began <= kept.ended)
    })
}

#[test]
fn writer_race_checks_reject_early_expiry_and_lost_or_torn_writes() {
    let wait = |ms| Some(Duration::from_millis(ms));
    let refusal = FenceError::new(ErrorKind::IoRefusal, "goodfence-rename-wait", "expired");
    let denied = FenceError::new(ErrorKind::IoRefusal, "goodfence-rename", "denied");
    assert!(is_earned_refusal(true, &refusal, wait(638)));
    assert!(!is_earned_refusal(true, &refusal, wait(637)));
    assert!(!is_earned_refusal(true, &refusal, None));
    assert!(!is_earned_refusal(true, &denied, wait(638)));
    assert!(!is_earned_refusal(false, &refusal, wait(638)));

    let start = Instant::now();
    let landed = |payload: &str, began, ended| Landed {
        payload: payload.to_owned(),
        began: start + Duration::from_millis(began),
        ended: start + Duration::from_millis(ended),
    };
    // The last two overlap, so either may survive. The first cannot.
    let writes = [landed("first", 0, 1), landed("second", 2, 4), landed("third", 3, 5)];
    assert!(is_newest_success(&writes, b"second"));
    assert!(is_newest_success(&writes, b"third"));
    for wrong in ["first", "refused", "thi", "third+", ""] {
        assert!(!is_newest_success(&writes, wrong.as_bytes()), "accepted {wrong:?}");
    }
    assert!(!is_newest_success(&[], b""));
}

#[test]
fn atomic_write_private_16_writer_race_and_durability() {
    let tmp = TempDirGuard::new("atomic_16w");
    let dir_path = tmp.path.clone();
    let barrier = Arc::new(Barrier::new(16));
    #[cfg(windows)]
    use crate::sys::publication_trace::{Capture, mark, waited};
    #[cfg(not(windows))]
    let waited = || None;
    #[cfg(windows)]
    let capture = Capture::new();
    // A partial spawn must not strand the first workers at a 16-party barrier.
    let started = Arc::new(std::sync::OnceLock::<bool>::new());
    let mut handles = Vec::with_capacity(16);
    let mut spawn_error = None;
    for wid in 0..16usize {
        let p = dir_path.clone();
        let b = Arc::clone(&barrier);
        let ready = started.clone();
        #[cfg(windows)]
        let recorder = capture.clone();
        let worker = std::thread::Builder::new().spawn(move || {
            let opened = std::panic::catch_unwind(|| SafeDirHandle::open_root(&p));
            #[cfg(windows)]
            let traced = std::panic::catch_unwind(|| recorder.begin(wid));
            let mut landed = Vec::new();
            if !*ready.wait() { return landed; }
            b.wait();
            #[cfg(windows)]
            let _worker = traced.unwrap();
            let dir = opened.unwrap().unwrap();
            for iter in 0..8usize {
                let payload = format!("HEADER:{wid:02}:{iter:02}:{}:END", "X".repeat(256));
                #[cfg(windows)]
                mark("start", iter as u64);
                let began = Instant::now();
                let result = atomic_write_private(&dir, "witness.dat", payload.as_bytes());
                let ended = Instant::now();
                #[cfg(windows)]
                mark(if result.is_ok() { "ok" } else { "err" }, iter as u64);
                match result {
                    Ok(()) => landed.push(Landed { payload, began, ended }),
                    Err(error) => {
                        let waited = waited();
                        assert!(is_earned_refusal(cfg!(windows), &error, waited), "{error:?} after {waited:?}");
                    }
                }
            }
            landed
        });
        let Ok(handle) = worker else {
            spawn_error = worker.err();
            break;
        };
        handles.push(handle);
    }
    let count = handles.len();
    started.set(count == 16).unwrap();
    let mut failed = 0u16;
    let mut landed = Vec::new();
    for (wid, worker) in handles.into_iter().enumerate() {
        match worker.join() {
            Ok(writes) => landed.extend(writes),
            Err(_) => failed |= 1 << wid,
        }
    }
    // The directory stays live through every join, including a failed writer.
    #[cfg(windows)]
    let _failure = capture.on_failure(count, failed);
    assert_eq!(count, 16, "could not start every writer: {spawn_error:?}");
    assert_eq!(failed, 0, "atomic writer failure bitmask");
    assert!(!landed.is_empty(), "no write succeeded");
    let final_bytes = std::fs::read(dir_path.join("witness.dat")).unwrap();
    assert!(
        is_newest_success(&landed, &final_bytes),
        "lost or torn write: {:?}", String::from_utf8_lossy(&final_bytes)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir_path.join("witness.dat")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "atomic_write_private must enforce 0600 permissions");
    }
    let leftover: Vec<_> = std::fs::read_dir(&dir_path)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".gf-tmp-"))
        .collect();
    assert!(leftover.is_empty(), "leftover temp files: {leftover:?}");
}

#[cfg(feature = "failpoints")]
#[test]
fn missing_private_temp_never_reports_success() {
    let _guard = crate::failpoints::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDirGuard::new("missing_temp");
    let dir = SafeDirHandle::open_root(&tmp.path).unwrap();
    atomic_write_private(&dir, "state", b"old").unwrap();
    let parent = tmp.path.clone();
    let writer = std::thread::current().id();
    crate::failpoints::install("atomic_write_before_rename", Box::new(move |_| {
        if std::thread::current().id() == writer {
            let pending = std::fs::read_dir(&parent).unwrap().map(Result::unwrap)
                .find(|e| e.file_name().to_string_lossy().starts_with(".gf-tmp-")).unwrap();
            let removed = std::fs::remove_file(pending.path());
            #[cfg(unix)]
            removed.unwrap();
            #[cfg(windows)]
            assert_eq!(removed.unwrap_err().raw_os_error(), Some(32)); // ERROR_SHARING_VIOLATION
        }
    }));
    let result = atomic_write_private(&dir, "state", b"lost");
    crate::failpoints::clear("atomic_write_before_rename");
    #[cfg(unix)]
    {
        assert_eq!(result.unwrap_err().kind, ErrorKind::IoRefusal);
        assert_eq!(std::fs::read(tmp.path.join("state")).unwrap(), b"old");
    }
    #[cfg(windows)]
    {
        // The writer shares reads but denies deletion through publication.
        result.unwrap();
        assert_eq!(std::fs::read(tmp.path.join("state")).unwrap(), b"lost");
    }
    atomic_write_private(&dir, "state", b"new").unwrap();
    assert_eq!(std::fs::read(tmp.path.join("state")).unwrap(), b"new");
}

#[cfg(windows)]
#[test]
fn real_directory_handle_supports_acl_queries() {
    let tmp = TempDirGuard::new("acl_query");
    let dir = SafeDirHandle::open_root(&tmp.path).unwrap();
    assert!(crate::sys::inspect_win_acl_handle(&dir).unwrap().owner_ok);
}

#[test]
fn windows_epoch_and_subsecond_precision() {
    use crate::custody::metadata::win_filetime_to_unix_ns;
    assert_eq!(win_filetime_to_unix_ns(116_444_736_000_000_000), 0);
    // 2026-01-01 UTC plus 1234567 ticks.
    assert_eq!(win_filetime_to_unix_ns(134_116_992_001_234_567), 1_767_225_600_123_456_700);
}

#[test]
fn windows_relative_symlink_reparse_data() {
    use crate::custody::metadata::parse_win_symlink_reparse_buffer as parse;
    fn buffer(name: &str) -> Vec<u8> {
        let mut b = vec![0; 22];
        b.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        let len = b.len() as u16;
        b[..4].copy_from_slice(&0xa000_000cu32.to_le_bytes());
        b[4..6].copy_from_slice(&(len - 8).to_le_bytes());
        b[8] = 2;
        b[10..12].copy_from_slice(&(len - 22).to_le_bytes());
        b[16] = 1;
        b
    }
    let buf = buffer(r"docs\AGENTS.md");
    assert_eq!(parse(&buf).unwrap(), "docs/AGENTS.md");
    for i in 0..buf.len() {
        assert!(parse(&buf[..i]).is_err());
    }
    for (offset, value) in [(0, 3), (8, 254), (8, 1), (10, 3), (10, 250), (16, 0), (23, 0xd8)] {
        let mut bad = buf.clone();
        bad[offset] = value;
        assert_eq!(parse(&bad).unwrap_err().kind, ErrorKind::CustodyEscape);
    }
    for bad in ["", r"\\host\share", "/tmp", r"C:\path", "x:y", "x\0y"] {
        assert!(parse(&buffer(bad)).is_err());
    }
}

#[test]
fn private_state_components_are_safe_and_reusable() {
    let tmp = TempDirGuard::new("private");
    let base = tmp.path.join("state");
    let leaf = base.join("session");
    let dir = crate::sys::create_private_dir(&leaf).unwrap();
    let reopened = crate::sys::create_private_dir(&leaf).unwrap();
    assert_eq!(dir.dir_identity().unwrap(), reopened.dir_identity().unwrap());
    crate::sys::verify_private_state_dir(&dir).unwrap();
    crate::sys::verify_private_state_dir(&SafeDirHandle::open_root(&base).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        for path in [&base, &leaf] {
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o700);
        }
        let alias = tmp.path.join("alias");
        symlink(&base, &alias).unwrap();
        assert!(crate::sys::create_private_dir(&alias.join("hidden")).is_err());
        assert!(!base.join("hidden").exists());
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(crate::sys::create_private_dir(&base.join("unsafe-parent")).is_err());
        assert!(!base.join("unsafe-parent").exists());
    }
}

#[cfg(windows)]
#[test]
fn git_accepts_canonical_drive_paths_only() {
    use crate::git::admin::{anchor, local};
    use std::path::Path;
    let tmp = TempDirGuard::new("drive");
    anchor(&tmp.path.canonicalize().unwrap()).unwrap();
    for path in [r"\\host\share", r"\\?\UNC\host\share", r"\\.\pipe\test", r"\\?\GLOBALROOT\test", "/??/C:/"] {
        assert!(local(Path::new(path)).is_err());
    }
}

#[test]
fn held_directory_controls_publication_deletion_and_private_children_after_swap() {
    use std::fs;
    let tmp = TempDirGuard::new("held");
    let root = SafeDirHandle::open_root(&tmp.path).unwrap();
    let held = root.ensure_child_dir("state").unwrap();
    let old = tmp.path.join("state");
    let moved = tmp.path.join("moved");
    atomic_write_private(&held, "remove", b"held").unwrap();
    fs::rename(&old, &moved).unwrap();
    fs::create_dir(&old).unwrap();
    fs::write(old.join("remove"), b"keep").unwrap();

    let leaf = "café.json";
    atomic_write_private(&held, leaf, b"one").unwrap();
    atomic_write_private(&held, leaf, b"two").unwrap();
    held.unlink_child("remove").unwrap();
    held.create_private_child("child").unwrap();
    let lock = held.try_private_lock().unwrap().expect("lock on held parent");
    assert!(held.try_private_lock().unwrap().is_none());
    assert!(moved.join(".lock").is_file() && moved.join("child").is_dir());
    assert_eq!(fs::read(moved.join(leaf)).unwrap(), b"two");
    assert!(!moved.join("remove").exists());
    assert_eq!(fs::read(old.join("remove")).unwrap(), b"keep");
    assert_eq!(fs::read_dir(&old).unwrap().count(), 1);
    drop(lock);
    assert!(held.try_private_lock().unwrap().is_some());

    // A directory destination must fail without leaving a staged sibling.
    let error = atomic_write_private(&held, "child", b"cannot replace a directory").unwrap_err();
    assert_eq!(error.code, if cfg!(windows) { "goodfence-rename" } else { "goodfence-atomic-rename" });
    assert!(held.read_dir_entries().unwrap().iter().all(|e| !e.raw_name.starts_with(b".gf-tmp-")));
}

#[test]
fn private_lock_has_one_winner_across_sixteen_independent_opens() {
    let tmp = TempDirGuard::new("lock_contenders");
    let barrier = Barrier::new(16);
    let winners = std::thread::scope(|scope| {
        let attempts: Vec<_> = (0..16).map(|_| scope.spawn(|| {
            let dir = SafeDirHandle::open_root(&tmp.path).unwrap();
            barrier.wait();
            let held = dir.try_private_lock();
            barrier.wait();
            held.unwrap().is_some()
        })).collect();
        attempts.into_iter().map(|t| usize::from(t.join().unwrap())).sum::<usize>()
    });
    assert_eq!(winners, 1);
    assert!(SafeDirHandle::open_root(&tmp.path).unwrap().try_private_lock().unwrap().is_some());
}

#[test]
fn a_nonfile_lock_is_an_error_even_at_an_expired_deadline() {
    let tmp = TempDirGuard::new("bad_lock");
    let dir = SafeDirHandle::open_root(&tmp.path).unwrap();
    std::fs::create_dir(tmp.path.join(".lock")).unwrap();
    let failure = dir.try_private_lock().err().expect("invalid lock must fail");
    assert_ne!(failure.code, "goodfence-state-lock-timeout");
    #[cfg(windows)]
    {
        let error = dir.state_lock_until(std::time::Instant::now()).err().expect("invalid lock");
        assert_eq!(error.code, failure.code);
    }
}

#[cfg(windows)]
#[test]
fn windows_lock_refuses_deletion_until_the_last_holder_closes() {
    use std::fs;
    let tmp = TempDirGuard::new("winlock");
    let dir = SafeDirHandle::open_root(&tmp.path).unwrap();
    let lock = dir.try_state_lock().unwrap().unwrap();
    let path = tmp.path.join(".lock");
    assert!(path.is_file());
    assert!(dir.unlink_child(".lock").is_err());
    assert!(fs::remove_file(&path).is_err());
    assert!(fs::rename(&path, tmp.path.join("old")).is_err());
    assert!(fs::File::create_new(&path).is_err());
    assert!(dir.try_state_lock().unwrap().is_none());
    drop(lock);
    dir.unlink_child(".lock").unwrap();
    assert!(!path.exists());
    assert!(dir.try_state_lock().unwrap().is_some());
}

#[cfg(windows)]
#[test]
fn windows_nt_component_refusals_leave_no_files_or_streams() {
    let tmp = TempDirGuard::new("win_component");
    let dir = SafeDirHandle::open_root(&tmp.path).unwrap();
    for name in ["x:y", "CON.toml", "leaf.", "leaf ", "LPT1", r"\\host\share", &"🌲".repeat(128)] {
        assert_eq!(atomic_write_private(&dir, name, b"x").unwrap_err().kind, ErrorKind::UnsafePathName);
        assert!(dir.unlink_child(name).is_err());
        assert!(dir.open_lock_file(name).is_err());
        assert!(dir.open_child_dir(name).is_err());
    }
    assert!(dir.read_dir_entries().unwrap().is_empty());
}

#[cfg(windows)]
#[test]
fn windows_extended_local_directory_key_and_writes_beyond_1024_units() {
    use std::os::windows::ffi::OsStrExt;
    let tmp = TempDirGuard::new("extended");
    let mut dir = SafeDirHandle::open_root(&tmp.path.canonicalize().unwrap()).unwrap();
    for i in 0..12 {
        dir = dir.ensure_child_dir(&format!("{i}-{}", "é".repeat(96))).unwrap();
    }
    assert!(dir.path().as_os_str().encode_wide().count() > 1024);
    let key = dir.canonical_root_key().unwrap();
    assert_eq!(key.components.last().unwrap(), &format!("11-{}", "é".repeat(96)));
    let reopened = SafeDirHandle::open_root(dir.path()).unwrap();
    assert_eq!(reopened.canonical_root_key().unwrap(), key);
    atomic_write_private(&dir, "private", b"data").unwrap();
    let (file, _) = reopened.open_child_file("private", None).unwrap();
    crate::sys::verify_private_file_handle(&file).unwrap();
    assert_eq!(file.read_all_bounded(4).unwrap().0, b"data");
    drop(file);
    reopened.unlink_child("private").unwrap();
    assert!(dir.read_dir_entries().unwrap().is_empty());
}

#[cfg(windows)]
#[test]
fn windows_stat_matches_enumeration_for_file_and_directory_links() {
    use std::os::windows::fs::{symlink_dir, symlink_file};
    let tmp = TempDirGuard::new("links");
    let root = SafeDirHandle::open_root(&tmp.path).unwrap();
    let target = tmp.path.join("target");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("data"), b"original").unwrap();
    symlink_file(target.join("data"), tmp.path.join("file-link")).unwrap();
    symlink_dir(&target, tmp.path.join("dir-link")).unwrap();

    let listed = root.read_dir_entries().unwrap();
    for name in ["file-link", "dir-link"] {
        let direct = root.stat_child(name).unwrap();
        let entry = listed.iter().find(|e| e.raw_name == name.as_bytes()).unwrap();
        assert_eq!((direct.kind, direct.reparse_tag), (EntryKind::Symlink, 0xA000_000C));
        assert_eq!((entry.kind, entry.reparse_tag), (direct.kind, direct.reparse_tag));
        assert!(root.open_child_file(name, None).is_err());
        assert!(root.open_child_dir(name).is_err());
        assert!(root.open_lock_file(name).is_err());
        assert!(root.unlink_child(name).is_err());
    }
    assert_eq!(std::fs::read(target.join("data")).unwrap(), b"original");
}
