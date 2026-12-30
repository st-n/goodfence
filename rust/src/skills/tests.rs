#![forbid(unsafe_code)]

use super::*;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

pub(super) struct Home(pub(super) PathBuf);

impl Home {
    pub(super) fn new(clients: &[&str]) -> Self {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-skills-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        for c in clients {
            let rel = match *c {
                "antigravity" => ".gemini/config",
                "opencode" => ".config/opencode",
                other => {
                    std::fs::create_dir_all(dir.join(format!(".{other}"))).unwrap();
                    continue;
                }
            };
            std::fs::create_dir_all(dir.join(rel)).unwrap();
        }
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    pub(super) fn skill(&self, client: &str) -> PathBuf {
        match client {
            "codex" => self.0.join(".agents/skills/goodfence"),
            "antigravity" => self.0.join(".gemini/config/skills/goodfence"),
            "opencode" => self.0.join(".config/opencode/skills/goodfence"),
            other => self.0.join(format!(".{other}/skills/goodfence")),
        }
    }
    fn run(&self, dry: bool) -> Vec<String> { install(&self.0, SKILL_MD, dry).unwrap() }
}

impl Drop for Home {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

pub(super) fn manifest(rel: &str) -> String { std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).unwrap() }

#[test]
fn embedded_skill_and_next_steps_match_the_python_sources() {
    assert_eq!(SKILL_MD, manifest("../src/goodfence/_data/skills/goodfence/SKILL.md"));
    let rendered = crate::supervisor::test_python()
        .args(["-I", "-B", "-S", "-c", "import sys\nsys.path.insert(0, sys.argv[1])\n\
                from goodfence.agent.next_steps import next_steps_text\nsys.stdout.buffer.write(next_steps_text().encode())"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../src"))
        .output().expect("Python is required to render next_steps_text()");
    assert!(rendered.status.success(), "{}", String::from_utf8_lossy(&rendered.stderr));
    assert_eq!(rendered.stdout, NEXT_STEPS.as_bytes());
    assert_eq!(
        NEXT_STEPS,
        "goodfence next steps\n  Stop hook:      goodfence hook stop-config --host <claude-code|codex|antigravity>\n\
         \x20 Pre-push gate:  see `goodfence attach --help` (--pre-push)\n  Local counts:   goodfence impact --enable-local\n\
         \x20                 optional, off by default, never uploaded; a person must run it in a terminal\n"
    );
    let mut seen = SHIPPED.to_vec();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), SHIPPED.len());
    assert!(!SHIPPED.contains(&sha256_hex(SKILL_MD.as_bytes()).as_str()), "the current text is not a historical hash");
}

#[test]
fn installs_copies_with_a_version_marker_and_is_idempotent() {
    let home = Home::new(&["claude", "codex"]);
    let lines = home.run(false);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("claude: installed ") && lines[1].starts_with("codex: installed "));
    assert!(!home.skill("gemini").exists(), "clients without a config directory are skipped");
    for c in ["claude", "codex"] {
        let dir = home.skill(c);
        assert!(dir.symlink_metadata().unwrap().is_dir() && dir.join(SKILL_NAME).symlink_metadata().unwrap().is_file(), "a real copy, not a link");
        assert_eq!(std::fs::read_to_string(dir.join("SKILL.md")).unwrap(), SKILL_MD);
        assert_eq!(std::fs::read_to_string(dir.join(MARKER_NAME)).unwrap(), marker_text(&sha256_hex(SKILL_MD.as_bytes())));
    }
    assert!(home.run(false).iter().all(|l| l.contains(": unchanged ")));
    assert!(std::fs::read_dir(home.skill("claude")).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
}

#[test]
fn dry_run_reports_without_writing() {
    let home = Home::new(&["claude"]);
    let lines = home.run(true);
    assert!(lines[0].starts_with("[dry-run] claude: installed "), "{lines:?}");
    assert!(!home.skill("claude").exists());
    assert!(install(&Home::new(&[]).0, SKILL_MD, false).unwrap()[0].starts_with("no client config directories found under "));
}

#[test]
fn only_shipped_content_is_overwritten() {
    let home = Home::new(&["claude"]);
    home.run(false);
    let skill = home.skill("claude").join("SKILL.md");
    std::fs::write(&skill, "my own notes\n").unwrap();
    let lines = home.run(false);
    assert!(lines[0].starts_with("[skip] claude: user-edited SKILL.md preserved at "), "{lines:?}");
    assert_eq!(std::fs::read_to_string(&skill).unwrap(), "my own notes\n");
    std::fs::write(&skill, SKILL_MD.replace("goodfence", "goodfence ")).unwrap();
    assert!(home.run(false)[0].starts_with("[skip]"), "any byte difference counts as an edit");
    assert!(std::fs::read_to_string(home.skill("claude").join(MARKER_NAME)).is_ok(), "marker from the first install stays");
}

#[test]
fn a_pristine_earlier_release_is_updated_in_place() {
    let home = Home::new(&["claude"]);
    let (dir, old) = (home.skill("claude"), "older shipped skill\n");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("SKILL.md"), old).unwrap();
    let client = sys::open_profile_dir(&home.0.join(".claude")).unwrap();
    let shipped = [sha256_hex(old.as_bytes())];
    let shipped: Vec<&str> = shipped.iter().map(String::as_str).collect();
    assert!(matches!(install_one(&client, SKILL_MD, &shipped, true).unwrap(), Outcome::Updated));
    assert_eq!(std::fs::read_to_string(dir.join("SKILL.md")).unwrap(), old, "dry run writes nothing");
    assert!(matches!(install_one(&client, SKILL_MD, &shipped, false).unwrap(), Outcome::Updated));
    assert_eq!(std::fs::read_to_string(dir.join("SKILL.md")).unwrap(), SKILL_MD);
    assert!(matches!(install_one(&client, SKILL_MD, &shipped, false).unwrap(), Outcome::Unchanged));
    // Without the hash in the shipped list the same bytes are treated as the user's own.
    std::fs::write(dir.join("SKILL.md"), old).unwrap();
    assert!(matches!(install_one(&client, SKILL_MD, &[], false).unwrap(), Outcome::Preserved(_)));
}

#[test]
fn the_historical_v0_18_0_skill_is_recognized_as_shipped() {
    // sha256 of the v0.18.0 SKILL.md; a pristine v0.18.0 copy must be upgraded in place.
    assert!(SHIPPED.contains(&"28bb1e8964469f14126f6b0f78ebddf7f8ad4cace7ebda149172300b62f4a099"));
}

#[test]
fn the_historical_v0_17_0_skill_is_recognized_as_shipped() {
    // sha256 of the v0.17.0 SKILL.md (git show v0.17.0:src/goodfence/_data/skills/goodfence/SKILL.md); a pristine v0.17.0 copy must be upgraded in place.
    assert!(SHIPPED.contains(&"a12fd47f647eb1a71584b94b65f1a1a60ff47f65c07868ea8868c1099efa5ff2"));
}

#[test]
fn the_historical_v0_16_0_skill_is_recognized_as_shipped() {
    // sha256 of the v0.16.0 SKILL.md (git show cb81545:src/goodfence/_data/skills/goodfence/SKILL.md); a pristine v0.16.0 copy must be upgraded in place.
    assert!(SHIPPED.contains(&"11c68d7a1c42515bf7d10df95bf14c4b1db66a94d63b6d99900de156df8bdbb5"));
}

#[test]
fn the_historical_v0_14_2_skill_is_recognized_as_shipped() {
    // sha256 of the v0.14.0-v0.14.2 SKILL.md (git show c48eee7:src/goodfence/_data/skills/goodfence/SKILL.md); a pristine v0.14.2 copy must be upgraded in place.
    assert!(SHIPPED.contains(&"cb8865e38a1e4f09fb397762c7155f56bf75010e34e9b63a7a7a4e58bec9339d"));
}

#[test]
fn the_historical_v0_13_0_skill_is_recognized_as_shipped() {
    // sha256 of the v0.13.0 SKILL.md (git show 8230f45:src/goodfence/_data/skills/goodfence/SKILL.md); a pristine v0.13.0 copy must be upgraded in place.
    assert!(SHIPPED.contains(&"7b3831fc35b4db3e95bdd03ddd7af585971cba7055d804170e0bd28d33a91a50"));
}

#[cfg(unix)]
#[test]
fn links_and_other_entries_are_preserved_never_followed() {
    let home = Home::new(&["claude", "codex", "gemini"]);
    let outside = home.0.join("elsewhere");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(home.0.join(".claude/skills")).unwrap();
    std::os::unix::fs::symlink(&outside, home.skill("claude")).unwrap();
    std::fs::create_dir_all(home.0.join(".agents/skills")).unwrap();
    std::fs::write(home.skill("codex"), "a file where the directory goes").unwrap();
    std::fs::create_dir_all(home.skill("gemini")).unwrap();
    std::os::unix::fs::symlink(outside.join("target.md"), home.skill("gemini").join("SKILL.md")).unwrap();
    let lines = home.run(false);
    assert!(lines.iter().all(|l| l.starts_with("[skip] ") && l.contains("unrelated entry preserved")), "{lines:?}");
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "nothing was written through the link");
    assert!(!outside.join("target.md").exists());
    assert_eq!(std::fs::read_to_string(home.skill("codex")).unwrap(), "a file where the directory goes");
}

#[cfg(unix)]
#[test]
fn a_symlinked_or_foreign_skills_parent_is_preserved_never_written_through() {
    // Wave 8c K-1: `skills/` itself is a link (or a file), so `skills/goodfence` would land in the link target.
    let home = Home::new(&["claude", "codex", "gemini"]);
    let outside = home.0.join("elsewhere");
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, home.0.join(".claude/skills")).unwrap();
    std::fs::create_dir_all(home.0.join(".agents")).unwrap();
    std::fs::write(home.0.join(".agents/skills"), "a file where the directory goes").unwrap();
    for dry in [true, false] {
        let lines = home.run(dry);
        let skipped: Vec<_> = lines.iter().filter(|l| l.starts_with("[skip] ")).collect();
        assert_eq!(skipped.len(), 2, "{lines:?}");
        assert!(skipped.iter().all(|l| l.contains("unrelated entry preserved at ")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("gemini: ") && !l.starts_with("[skip]")), "a plain `skills/` parent is still served: {lines:?}");
    }
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "nothing was written through the link");
    assert_eq!(std::fs::read_to_string(home.0.join(".agents/skills")).unwrap(), "a file where the directory goes");
    assert!(home.skill("gemini").join(SKILL_NAME).symlink_metadata().unwrap().is_file());
}

#[test]
fn only_install_with_its_options_is_native() {
    for args in [&["install", "--source"][..], &["install", "--dry-run", "x"], &["uninstall"], &[]] {
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(run(&args), None, "{args:?}");
    }
}

#[test]
fn marker_repairs_are_visible_in_dry_run_without_rewriting_the_skill() {
    let home = Home::new(&["claude"]);
    home.run(false);
    let dir = home.skill("claude");
    let marker = dir.join(MARKER_NAME);
    let held = SafeDirHandle::open_root(&dir).unwrap();
    let skill = held.stat_child(SKILL_NAME).unwrap();
    for old in [None, Some("stale")] {
        match old {
            None => std::fs::remove_file(&marker).unwrap(),
            Some(text) => std::fs::write(&marker, text).unwrap(),
        }
        assert!(home.run(true)[0].starts_with("[dry-run] claude: updated "));
        assert_eq!(std::fs::read_to_string(&marker).ok().as_deref(), old);
        assert!(home.run(false)[0].starts_with("claude: updated "));
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), marker_text(&sha256_hex(SKILL_MD.as_bytes())));
        assert_eq!(held.stat_child(SKILL_NAME).unwrap(), skill);
        assert!(home.run(true)[0].starts_with("[dry-run] claude: unchanged "));
    }
}

#[test]
fn oversized_skill_or_marker_preserves_both_files_and_serves_the_next_client() {
    let home = Home::new(&["claude", "codex", "gemini"]);
    for (client, name) in [("claude", SKILL_NAME), ("codex", MARKER_NAME)] {
        let dir = home.skill(client);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::File::create_new(dir.join(name)).unwrap().set_len(MAX_SKILL_BYTES + 1).unwrap();
    }
    for dry in [true, false] {
        let lines = home.run(dry);
        assert!(lines[..2].iter().all(|l| l.starts_with("[skip]") && l.contains("user-edited")), "{lines:?}");
        assert!(lines[2].contains("gemini: installed "));
        assert!(!home.skill("claude").join(MARKER_NAME).exists());
        assert!(!home.skill("codex").join(SKILL_NAME).exists());
        assert_eq!(home.skill("codex").join(MARKER_NAME).metadata().unwrap().len(), MAX_SKILL_BYTES + 1);
    }
}

#[test]
fn windows_spelling_check_requires_one_match_for_the_opened_file() {
    let home = Home::new(&["codex"]);
    home.run(false);
    let dir = SafeDirHandle::open_root(&home.skill("codex")).unwrap();
    let snapshot = Snapshot::read(&dir, SKILL_NAME).unwrap();
    let exact = dir.stat_child(SKILL_NAME).unwrap();
    let mut other = exact.clone();
    other.raw_name = b"skill.MD".to_vec();
    assert!(snapshot.unambiguous(std::slice::from_ref(&other)));
    assert!(!snapshot.unambiguous(&[other.clone(), exact]));
    other.identity.file_id ^= 1;
    assert!(!snapshot.unambiguous(&[other]));
    assert!(!snapshot.unambiguous(&[]));
}

#[cfg(unix)]
#[test]
fn missing_destination_does_not_bypass_profile_ancestor_validation() {
    let home = Home::new(&[]);
    let target = home.0.join("target");
    std::fs::create_dir_all(target.join("profile/.claude")).unwrap();
    let link = home.0.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    for dry in [true, false] {
        assert!(install(&link.join("profile"), SKILL_MD, dry).is_err());
        assert!(!target.join("profile/.claude/skills").exists());
    }
}

#[cfg(feature = "failpoints")]
#[test]
fn both_publications_stay_with_a_moved_skill_directory() {
    let _guard = crate::failpoints::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let home = Home::new(&["codex"]);
    let dir = home.skill("codex");
    let moved = home.0.join("moved");
    let original = dir.clone();
    let bound = moved.clone();
    let writer = std::thread::current().id();
    crate::failpoints::install("skills_before_publish", Box::new(move |_| {
        if std::thread::current().id() == writer {
            std::fs::rename(&original, &bound).unwrap();
            std::fs::create_dir(&original).unwrap();
        }
    }));
    let result = install(&home.0, SKILL_MD, false);
    crate::failpoints::clear("skills_before_publish");
    result.unwrap();
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
    assert_eq!(std::fs::read_to_string(moved.join(SKILL_NAME)).unwrap(), SKILL_MD);
    assert!(moved.join(MARKER_NAME).is_file());
}

#[cfg(feature = "failpoints")]
#[test]
fn concurrent_edit_before_skill_rename_preserves_the_edit_and_restores_the_marker() {
    let _guard = crate::failpoints::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let home = Home::new(&["codex"]);
    let dir = home.skill("codex");
    std::fs::create_dir_all(&dir).unwrap();
    for old in [None, Some("old marker")] {
        if let Some(data) = old { std::fs::write(dir.join(MARKER_NAME), data).unwrap(); }
        let skill = dir.join(SKILL_NAME);
        let writer = std::thread::current().id();
        let seq = AtomicU32::new(0);
        crate::failpoints::install("atomic_write_before_rename", Box::new(move |_| {
            if std::thread::current().id() == writer && seq.fetch_add(1, Ordering::Relaxed) == 1 {
                std::fs::write(&skill, "edited").unwrap();
            }
        }));
        let result = install(&home.0, SKILL_MD, false);
        crate::failpoints::clear("atomic_write_before_rename");
        assert_eq!(result.unwrap_err().kind, ErrorKind::ConcurrentChurn);
        assert_eq!(std::fs::read_to_string(dir.join(SKILL_NAME)).unwrap(), "edited");
        assert_eq!(std::fs::read_to_string(dir.join(MARKER_NAME)).ok().as_deref(), old);
        std::fs::remove_file(dir.join(SKILL_NAME)).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), usize::from(old.is_some()));
    }
}

#[test]
fn rollback_keeps_a_pair_completed_by_another_writer() {
    let home = Home::new(&["codex"]);
    let dir = home.skill("codex");
    std::fs::create_dir_all(&dir).unwrap();
    let held = SafeDirHandle::open_root(&dir).unwrap();
    let old = Snapshot::read(&held, MARKER_NAME).unwrap();
    home.run(false);
    let expected = marker_text(&sha256_hex(SKILL_MD.as_bytes()));
    restore_marker(&held, &old, SKILL_MD.as_bytes(), expected.as_bytes()).unwrap();
    assert_eq!(std::fs::read_to_string(dir.join(MARKER_NAME)).unwrap(), expected);
}

#[cfg(windows)]
#[test]
fn a_sharing_violation_rechecks_the_destination_before_retrying() {
    use std::cell::Cell;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    let home = Home::new(&["codex"]);
    home.run(false);
    let dir = home.skill("codex");
    let held = SafeDirHandle::open_root(&dir).unwrap();
    let file = dir.join(SKILL_NAME);
    let _deny_delete = std::fs::File::options().read(true).share_mode(FILE_SHARE_READ).open(&file).unwrap();
    let checked = Cell::new(false);
    let result = sys::atomic_write_profile_with(&held, SKILL_NAME, b"replacement", sys::WriteBudget::Legacy, || {
        if checked.replace(true) { Err(churn()) } else { Ok(()) }
    });
    assert_eq!(result.unwrap_err().kind, ErrorKind::ConcurrentChurn);
    assert_eq!(std::fs::read_to_string(file).unwrap(), SKILL_MD);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
}
