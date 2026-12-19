#![forbid(unsafe_code)]

use super::*;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

struct Home(PathBuf);

impl Home {
    fn new(clients: &[&str]) -> Self {
        let dir = std::env::temp_dir().join(format!("gf-skills-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        for c in clients { std::fs::create_dir_all(dir.join(format!(".{c}"))).unwrap(); }
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn skill(&self, client: &str) -> PathBuf { self.0.join(format!(".{client}/skills/goodfence")) }
    fn run(&self, dry: bool) -> Vec<String> { install(&self.0, SKILL_MD, dry).unwrap() }
}

impl Drop for Home {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

fn manifest(rel: &str) -> String { std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).unwrap() }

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
        assert!(is_plain(&dir, true) && is_plain(&dir.join("SKILL.md"), false), "a real copy, not a link");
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
    let shipped = [sha256_hex(old.as_bytes())];
    let shipped: Vec<&str> = shipped.iter().map(String::as_str).collect();
    assert!(matches!(install_one(&dir, SKILL_MD, &shipped, true).unwrap(), Outcome::Updated));
    assert_eq!(std::fs::read_to_string(dir.join("SKILL.md")).unwrap(), old, "dry run writes nothing");
    assert!(matches!(install_one(&dir, SKILL_MD, &shipped, false).unwrap(), Outcome::Updated));
    assert_eq!(std::fs::read_to_string(dir.join("SKILL.md")).unwrap(), SKILL_MD);
    assert!(matches!(install_one(&dir, SKILL_MD, &shipped, false).unwrap(), Outcome::Unchanged));
    // Without the hash in the shipped list the same bytes are treated as the user's own.
    std::fs::write(dir.join("SKILL.md"), old).unwrap();
    assert!(matches!(install_one(&dir, SKILL_MD, &[], false).unwrap(), Outcome::Preserved(_)));
}

#[test]
fn pristine_v0142_upgrades_with_the_real_shipped_list() {
    let home = Home::new(&["codex"]);
    let old = SKILL_MD.replace(
        "claude-code`, `goodfence hook stop-config --host codex`, or `goodfence hook stop-config --host antigravity`",
        "claude-code` or `goodfence hook stop-config --host codex`",
    );
    assert_eq!(sha256_hex(old.as_bytes()), "cb8865e38a1e4f09fb397762c7155f56bf75010e34e9b63a7a7a4e58bec9339d");
    install(&home.0, &old, false).unwrap();
    assert!(home.run(false)[0].starts_with("codex: updated "));
    let dir = home.skill("codex");
    assert_eq!(std::fs::read(dir.join("SKILL.md")).unwrap(), SKILL_MD.as_bytes());
    assert_eq!(std::fs::read_to_string(dir.join(MARKER_NAME)).unwrap(), marker_text(&sha256_hex(SKILL_MD.as_bytes())));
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
    std::fs::create_dir_all(home.0.join(".codex/skills")).unwrap();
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
    std::fs::write(home.0.join(".codex/skills"), "a file where the directory goes").unwrap();
    for dry in [true, false] {
        let lines = home.run(dry);
        let skipped: Vec<_> = lines.iter().filter(|l| l.starts_with("[skip] ")).collect();
        assert_eq!(skipped.len(), 2, "{lines:?}");
        assert!(skipped.iter().all(|l| l.contains("unrelated entry preserved at ")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("gemini: ") && !l.starts_with("[skip]")), "a plain `skills/` parent is still served: {lines:?}");
    }
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "nothing was written through the link");
    assert_eq!(std::fs::read_to_string(home.0.join(".codex/skills")).unwrap(), "a file where the directory goes");
    assert!(is_plain(&home.skill("gemini").join("SKILL.md"), false));
}

#[test]
fn only_install_and_dry_run_are_native() {
    for args in [&["install", "--source", "x"][..], &["install", "--dry-run", "x"], &["uninstall"], &[]] {
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(run(&args), None, "{args:?}");
    }
}
