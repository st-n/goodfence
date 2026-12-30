#![forbid(unsafe_code)]

//! Stop session pairing seed (`P3.1`): first denial wins, terminal halts never pair, clears pair once, locks nest.

use super::{TempDirGuard, init_team_repo};
use crate::git::admin::Admin;
use crate::stop::SessionStore;
use std::time::{Duration, Instant};

const SOON: Duration = Duration::from_secs(5);

fn store(tmp: &TempDirGuard) -> SessionStore {
    let repo = init_team_repo(&tmp.path);
    let admin = Admin::open(&repo).unwrap();
    SessionStore::open_with_base(&admin, Some(&tmp.path.join("state"))).unwrap()
}

fn seed(rule: &str, lang: &str) -> Option<[String; 2]> { Some([rule.to_owned(), lang.to_owned()]) }

fn block(s: &SessionStore, sess: &str, digest: &str, new_turn: bool, seed: Option<[String; 2]>) -> (u64, u64) {
    let c = s.record_block(sess, digest, new_turn, (3, 6), Instant::now() + SOON, seed).unwrap();
    (c.identical_blocks, c.total_blocks)
}

fn session_text(s: &SessionStore, sess: &str) -> String {
    std::fs::read_to_string(s.dir_path().join(SessionStore::session_file_name(sess))).unwrap()
}

#[test]
fn the_first_denial_is_kept_and_a_clear_takes_it_once() {
    let tmp = TempDirGuard::new("pair_first");
    let s = store(&tmp);
    assert_eq!(block(&s, "s", "d1", false, seed("goodfence-cycle-new", "rust")), (1, 1));
    assert_eq!(block(&s, "s", "d2", false, seed("goodfence-clone-new", "python")), (1, 2));
    assert!(session_text(&s, "s").contains(r#""impact":["goodfence-cycle-new","rust"]"#), "{}", session_text(&s, "s"));
    let taken = s.reset_session("s", Instant::now() + SOON).unwrap();
    assert_eq!(taken, seed("goodfence-cycle-new", "rust"));
    assert_eq!(s.reset_session("s", Instant::now() + SOON).unwrap(), None);
    assert_eq!(session_text(&s, "s").trim(), "{}");
}

#[test]
fn a_clear_without_a_counted_denial_never_pairs() {
    let tmp = TempDirGuard::new("pair_none");
    let s = store(&tmp);
    assert_eq!(s.reset_session("never-blocked", Instant::now() + SOON).unwrap(), None);
    assert_eq!(block(&s, "s", "d", false, None), (1, 1));
    assert_eq!(s.reset_session("s", Instant::now() + SOON).unwrap(), None); // Denied, but not attributable.
}

#[test]
fn clean_resets_preserve_absent_and_empty_session_files() {
    let tmp = TempDirGuard::new("clean_session");
    let s = store(&tmp);
    let path = s.dir_path().join(SessionStore::session_file_name("s"));
    let reset = || s.reset_session("s", Instant::now() + SOON);
    for _ in 0..2 {
        assert_eq!(reset().unwrap(), None);
        assert!(!path.try_exists().unwrap());
    }
    block(&s, "s", "d", false, None);
    reset().unwrap();
    assert_eq!(session_text(&s, "s").trim(), "{}");
    std::fs::File::options().write(true).open(&path).unwrap().set_modified(std::time::UNIX_EPOCH).unwrap();
    let modified = path.metadata().unwrap().modified().unwrap();
    for _ in 0..2 {
        assert_eq!(reset().unwrap(), None);
        assert_eq!(path.metadata().unwrap().modified().unwrap(), modified);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(reset().unwrap_err().kind, crate::types::ErrorKind::UnsafeAcl);
    }
}

#[test]
fn terminal_halts_end_the_cycle_without_a_pairable_denial() {
    let tmp = TempDirGuard::new("pair_halt");
    let s = store(&tmp);
    for n in 1..=3 {
        assert_eq!(block(&s, "ident", "same", false, seed("goodfence-cycle-new", "rust")).0, n);
    }
    assert_eq!(block(&s, "ident", "same", false, seed("goodfence-cycle-new", "rust")), (4, 4)); // Over the identical cap.
    assert!(!session_text(&s, "ident").contains("impact"));
    assert_eq!(s.reset_session("ident", Instant::now() + SOON).unwrap(), None);
    for n in 1..=7 {
        block(&s, "total", &format!("d{n}"), false, seed("goodfence-cycle-new", "rust"));
    }
    assert!(!session_text(&s, "total").contains("impact")); // The seventh distinct denial exceeds the total cap.
    assert_eq!(s.reset_session("total", Instant::now() + SOON).unwrap(), None);
}

#[test]
fn a_new_turn_starts_a_new_cycle_and_forgets_the_old_seed() {
    let tmp = TempDirGuard::new("pair_turn");
    let s = store(&tmp);
    block(&s, "s", "a", false, seed("goodfence-cycle-new", "rust"));
    assert_eq!(block(&s, "s", "b", true, seed("goodfence-clone-new", "python")), (1, 1));
    assert_eq!(s.reset_session("s", Instant::now() + SOON).unwrap(), seed("goodfence-clone-new", "python"));
    block(&s, "t", "a", false, seed("goodfence-cycle-new", "rust"));
    assert_eq!(block(&s, "t", "b", true, None), (1, 1));
    assert_eq!(s.reset_session("t", Instant::now() + SOON).unwrap(), None);
}

#[cfg(unix)]
#[test]
fn directory_and_hash_locks_both_exclude_a_writer() {
    let tmp = TempDirGuard::new("pair_locks");
    let s = store(&tmp);
    block(&s, "s", "d", false, None);
    let short = || Instant::now() + Duration::from_millis(150);
    let attempt = |s: &SessionStore| s.record_block("s", "d", false, (3, 6), short(), None);
    let dir = std::fs::File::open(s.dir_path()).unwrap();
    dir.lock().unwrap(); // The same flock Python takes on the session directory.
    assert_eq!(attempt(&s).unwrap_err().code, "goodfence-state-lock-timeout");
    dir.unlock().unwrap();
    let hash = s.dir_path().join(format!("{}.lock", SessionStore::session_file_name("s").trim_end_matches(".json")));
    let held = std::fs::File::open(&hash).unwrap();
    held.lock().unwrap(); // What a still-running v0.13.0 binary holds.
    assert_eq!(attempt(&s).unwrap_err().code, "goodfence-state-lock-timeout");
    held.unlock().unwrap();
    assert!(attempt(&s).is_ok());
}

/// Hold the lock of the store for longer than one stop may stand still. `moving` holders change it like an update.
#[cfg(unix)]
fn count_behind_a_holder(tag: &str, moving: bool) -> (u64, bool) {
    use super::{fn_runner, verdict_raw};
    use crate::stop::{StopArgs, supervise_stop_with_state_base};
    let tmp = TempDirGuard::new(tag);
    let repo = init_team_repo(&tmp.path);
    let base = tmp.path.join("state");
    let s = SessionStore::open_with_base(&Admin::open(&repo).unwrap(), Some(&base)).unwrap();
    assert_eq!(block(&s, "s", "earlier", false, None), (1, 1));
    let (dir, path) = (std::fs::File::open(s.dir_path()).unwrap(), s.dir_path().join("another"));
    dir.lock().unwrap();
    let started = Instant::now();
    let holder = std::thread::spawn(move || {
        while started.elapsed() < Duration::from_secs(5) {
            if moving { std::fs::write(&path, "").and_then(|()| std::fs::remove_file(&path)).unwrap(); }
            std::thread::sleep(Duration::from_millis(100));
        }
        drop(dir);
    });
    let runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, Some("goodfence-clone-new"))));
    let args = StopArgs { root: repo, host: None, deadline_ms: 15_000 };
    let out = supervise_stop_with_state_base(&args, &runner, Some(br#"{"session_id":"s"}"#), Some(&base));
    let waited_for_it = started.elapsed() >= Duration::from_secs(5);
    holder.join().unwrap();
    assert!(out.stderr_summary.contains("goodfence-clone-new"), "{}", out.stderr_summary);
    let stored: serde_json::Value = serde_json::from_str(&session_text(&s, "s")).unwrap();
    (stored["total_blocks"].as_u64().unwrap(), waited_for_it)
}

#[cfg(unix)]
#[test]
fn a_stop_waits_while_others_get_on_and_not_for_a_holder_that_is_stuck() {
    let stuck = std::thread::spawn(|| count_behind_a_holder("pair_stuck", false));
    assert_eq!(count_behind_a_holder("pair_queue", true), (2, true), "the count behind a moving queue is lost");
    assert_eq!(stuck.join().unwrap(), (1, false), "the findings waited for a stuck holder");
}
