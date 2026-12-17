#![forbid(unsafe_code)]
//! Unit tests for attribution, the counts store, vetoes, locking and the never-overwrite rules.

use super::counts::{COUNT_MAX, RULES};
use super::state::{self, COUNTS, ENABLED, MARKER, Recorded};
use super::{attribute, extension, file_lang};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("gf-impact-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir.join("root")).unwrap();
        Self(dir) // Private like a real state parent: the walk refuses group- or world-writable ancestors.
    }
    fn root(&self) -> PathBuf { self.0.join("root") }
    fn base(&self) -> PathBuf { self.0.join("state").join("goodfence") }
    fn impact(&self) -> PathBuf { self.base().join("impact") }
    /// Create the private state directory and optionally grant consent.
    fn state(&self, consent: bool) {
        let dir = state::open_state_in(&self.base(), None, true).unwrap();
        if consent { crate::sys::atomic_write_private(&dir, ENABLED, b"1\n").unwrap(); }
    }
    fn counts(&self) -> Option<String> { std::fs::read_to_string(self.impact().join(COUNTS)).ok() }
    fn bump(&self, now: i64) -> crate::types::FenceResult<Recorded> {
        state::bump_in(&self.base(), &self.root(), "python", RULES[6], "blocked", now)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

const NOW: i64 = 2026 * 12 + 11;

#[test]
fn attribution_takes_the_first_exact_rule_and_unknown_for_conflicts() {
    let rows = |v: &[(&'static str, &'static str)]| attribute(v.iter().copied());
    assert_eq!(rows(&[]), None);
    assert_eq!(rows(&[("not-a-rule", "a.py")]), None);
    assert_eq!(rows(&[(RULES[6], "pkg/a.py")]), Some((RULES[6], "python")));
    // Rule order wins over row order.
    assert_eq!(rows(&[(RULES[7], "a.rs"), (RULES[1], "b.py")]), Some((RULES[1], "python")));
    assert_eq!(rows(&[(RULES[3], "a.rs"), (RULES[3], "b.py")]), Some((RULES[3], "unknown")));
    assert_eq!(rows(&[(RULES[3], "a.rs"), (RULES[3], "dir/b.RS")]), Some((RULES[3], "rust")));
    assert_eq!(rows(&[(RULES[3], "x/Cargo.toml")]), Some((RULES[3], "rust")));
    assert_eq!(rows(&[(RULES[3], "Cargo.toml.bak")]), Some((RULES[3], "unknown")));
}

#[test]
fn extension_follows_posix_splitext() {
    for (path, ext) in [("a.py", ".py"), (".bashrc", ""), ("a/.b", ""), ("a.b/c", ""), ("a..py", ".py"), ("..x", ""), ("a.", "."), ("", "")] {
        assert_eq!(extension(path), ext, "{path:?}");
    }
    assert_eq!(file_lang("x.\u{212a}ts"), "kotlin"); // KELVIN SIGN lowercases to `k`, as in Python
    assert_eq!(file_lang("src/shader.WGSL"), "wgsl");
    assert_eq!(file_lang("noext"), "unknown");
}

#[test]
fn unconsented_and_vetoed_runs_write_nothing() {
    let scratch = Scratch::new();
    assert!(scratch.bump(NOW).is_err()); // No state directory at all.
    scratch.state(false);
    assert_eq!(scratch.bump(NOW).unwrap(), Recorded::Declined);
    assert_eq!(scratch.counts(), None);
    scratch.state(true);
    std::fs::write(scratch.root().join(MARKER), "").unwrap();
    assert_eq!(scratch.bump(NOW).unwrap(), Recorded::Declined);
    std::fs::remove_file(scratch.root().join(MARKER)).unwrap();
    assert_eq!(scratch.bump(NOW).unwrap(), Recorded::Counted);
    assert_eq!(scratch.counts().unwrap(), format!("[[\"2026-12\",1,\"python\",\"{}\",\"blocked\",1]]\n", RULES[6]));
}

#[test]
fn consent_is_exactly_one_newline_and_the_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new();
    scratch.state(true);
    let consent = scratch.impact().join(ENABLED);
    for bad in [&b"1"[..], b"1\r\n", b"11\n", b"", b"0\n"] {
        std::fs::write(&consent, bad).unwrap();
        std::fs::set_permissions(&consent, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(scratch.bump(NOW).unwrap(), Recorded::Declined, "{bad:?}");
    }
    std::fs::write(&consent, b"1\n").unwrap();
    std::fs::set_permissions(&consent, std::fs::Permissions::from_mode(0o644)).unwrap(); // Group/other bits: not private.
    assert_eq!(scratch.bump(NOW).unwrap(), Recorded::Declined);
    std::fs::set_permissions(&consent, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(scratch.bump(NOW).unwrap(), Recorded::Counted);
    let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(scratch.impact().join(COUNTS)), mode(scratch.impact())), (0o600, 0o700));
}

#[test]
fn window_keeps_twelve_months_and_drops_the_future() {
    let scratch = Scratch::new();
    scratch.state(true);
    let rows = ["2025-11", "2025-12", "2026-01", "2026-12", "2027-01"]
        .map(|m| format!("[\"{m}\",1,\"cpp\",\"{}\",\"fixed\",2]", RULES[0]))
        .join(",");
    std::fs::write(scratch.impact().join(COUNTS), format!("[{rows}]\n")).unwrap();
    std::fs::set_permissions(scratch.impact().join(COUNTS), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    assert_eq!(scratch.bump(NOW).unwrap(), Recorded::Counted);
    let kept = scratch.counts().unwrap();
    let months: Vec<_> = ["2025-11", "2025-12", "2026-01", "2026-12", "2027-01"].map(|m| kept.contains(m)).into();
    assert_eq!(months, [false, false, true, true, false], "{kept}"); // Twelve months: 2026-01 through 2026-12.
}

#[test]
fn overflow_and_malformed_files_are_never_overwritten() {
    let scratch = Scratch::new();
    scratch.state(true);
    let path = scratch.impact().join(COUNTS);
    let full = format!("[[\"2026-12\",1,\"python\",\"{}\",\"blocked\",{COUNT_MAX}]]\n", RULES[6]);
    for text in [full.as_str(), "[]", "{}\n", "[[\"2026-12\",1,\"python\"]]\n", " []\n", "[]\n\n"] {
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        assert!(scratch.bump(NOW).is_err(), "{text:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", &path).unwrap();
    assert!(scratch.bump(NOW).is_err()); // A planted link is refused, not followed.
}

#[test]
fn a_held_lock_drops_the_count_instead_of_waiting() {
    let scratch = Scratch::new();
    scratch.state(true);
    let holder = state::open_state_in(&scratch.base(), None, false).unwrap();
    let lock = holder.state_lock_until(std::time::Instant::now() + std::time::Duration::from_secs(1)).unwrap();
    let started = std::time::Instant::now();
    assert_eq!(scratch.bump(NOW).unwrap(), Recorded::Contended);
    assert!(started.elapsed() < std::time::Duration::from_millis(500));
    assert_eq!(scratch.counts(), None);
    drop(lock);
    assert_eq!(scratch.bump(NOW).unwrap(), Recorded::Counted);
}

#[test]
fn state_inside_the_checked_root_or_a_git_directory_is_refused() {
    let scratch = Scratch::new();
    let inside = scratch.root().join("state").join("goodfence");
    // Creation is legal without a checked root (administration); with one, the same directory must be refused.
    assert!(state::open_state_in(&inside, None, true).is_ok());
    assert!(state::open_state_in(&inside, Some(&scratch.root()), false).is_err());
    assert!(state::open_state_in(&scratch.base(), Some(&scratch.root()), true).is_ok());
    let in_git = scratch.0.join("repo");
    std::fs::create_dir_all(in_git.join(".git")).unwrap();
    assert!(state::open_state_in(&in_git.join(".git").join("goodfence"), None, true).is_err());
    assert!(state::open_state_in(&in_git.join("state").join("goodfence"), None, true).is_err());
}

#[test]
fn allowlists_are_enforced_before_any_io() {
    let scratch = Scratch::new();
    scratch.state(true);
    for (lang, rule, event) in [("cobol", RULES[0], "blocked"), ("rust", "nope", "blocked"), ("rust", RULES[0], "ignored")] {
        assert!(state::bump_in(&scratch.base(), &scratch.root(), lang, rule, event, NOW).is_err());
    }
    assert_eq!(scratch.counts(), None);
}

fn source(rel: &str) -> String { std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).unwrap() }

#[test]
fn enable_copy_is_the_locked_text_and_appears_verbatim_in_the_python_engine() {
    // FABLE_CONSENT_LOCKED s3(a), typed out here so neither engine can drift from it alone.
    let locked = "Local impact counts are on: agent blocks and paired clears, stored only on this machine.\n\
                  These counts are never uploaded. Turn off anytime: goodfence impact --disable-local\n\
                  The public CI Scoreboard is separate and stays off unless you set it up in a repository.";
    assert_eq!(super::cli::ENABLE_COPY.join("\n"), locked);
    let py = source("../src/goodfence/impact.py");
    for line in locked.lines() { assert!(py.contains(&format!("    \"{line}\",\n")), "impact.py lacks {line:?}"); }
}

#[test]
fn local_impact_has_no_network_code_path() {
    // FABLE_CONSENT_LOCKED s1: `--enable-local` has no network code path, now or later.
    let banned = [
        "std::net", "TcpStream", "TcpListener", "UdpSocket", "ToSocketAddrs", "reqwest", "ureq", "hyper", "isahc", "curl",
        "tokio", "async_std", "rustls", "native_tls", "openssl", "socket", "connect(", "getaddrinfo", "std::process",
        "Command::new", "http://", "https://",
    ];
    for file in ["mod.rs", "cli.rs", "counts.rs", "state.rs"] {
        let text = source(&format!("src/impact/{file}"));
        for token in banned { assert!(!text.contains(token), "src/impact/{file} mentions {token:?}"); }
    }
}
