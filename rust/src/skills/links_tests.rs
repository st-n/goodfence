#![forbid(unsafe_code)]

use super::{links, tests::{Home, manifest}, *};
use std::os::unix::fs::{PermissionsExt, symlink};

fn copy(home: &Home) -> PathBuf {
    home.0.join(".config/goodfence/skills").join(env!("CARGO_PKG_VERSION"))
}

fn run(home: &Home, dry: bool) -> Vec<String> {
    links::install(&home.0, None, dry).unwrap()
}

#[test]
fn every_client_gets_a_link_and_a_hint_once() {
    assert!(manifest("../src/goodfence/agent/skills.py").contains(&HINT.lines().nth(1).unwrap()[..70]), "the same hint as in Python");
    let home = Home::new(&["claude", "codex", "antigravity"]);
    std::fs::write(home.0.join(".claude/CLAUDE.md"), "# mine\r\n").unwrap();
    std::fs::set_permissions(home.0.join(".claude/CLAUDE.md"), std::fs::Permissions::from_mode(0o600)).unwrap();

    let lines = run(&home, true);
    assert!(lines.iter().all(|line| line.starts_with("[dry-run] ")), "{lines:?}");
    assert!(!home.0.join(".config").exists() && !home.skill("claude").exists() && !home.0.join(".codex/AGENTS.md").exists());

    let lines = run(&home, false);
    assert_eq!(lines[0], format!("claude: linked {} -> {}", home.skill("claude").display(), copy(&home).display()));
    assert_eq!(lines[1], format!("claude: snippet inserted in {}", home.0.join(".claude/CLAUDE.md").display()));
    for link in [home.skill("claude"), home.skill("codex"), home.0.join(".codex/skills/goodfence"), home.skill("antigravity")] {
        assert_eq!(std::fs::read_link(&link).unwrap(), copy(&home), "{}", link.display());
    }
    assert_eq!(std::fs::read_to_string(home.skill("claude").join("SKILL.md")).unwrap(), SKILL_MD);
    let text = std::fs::read_to_string(home.0.join(".claude/CLAUDE.md")).unwrap();
    assert_eq!(text, format!("# mine\r\n\r\n{}\r\n", HINT.replace('\n', "\r\n")));
    assert_eq!(home.0.join(".claude/CLAUDE.md").metadata().unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read_to_string(home.0.join(".codex/AGENTS.md")).unwrap(), format!("{HINT}\n"));

    let again = run(&home, false);
    assert!(again.iter().all(|line| line.contains(": already linked ") || line.contains(": snippet unchanged in ")), "{again:?}");
    assert!(scan_installed_skills(&home.0).unwrap().iter().all(|found| found.state == "current"));
}

#[test]
fn an_update_moves_our_links_and_no_others() {
    let home = Home::new(&["claude", "codex", "gemini"]);
    let older = home.0.join(".config/goodfence/skills/0.17.0");
    let other = home.0.join("other/0.17.0");
    for dir in [&older, &other] {
        std::fs::create_dir_all(dir).unwrap();
    }
    for (client, to) in [("claude", &older), ("codex", &other)] {
        std::fs::create_dir_all(home.skill(client).parent().unwrap()).unwrap();
        symlink(to, home.skill(client)).unwrap();
    }
    std::fs::create_dir_all(home.skill("gemini")).unwrap();
    let states = || scan_installed_skills(&home.0).unwrap().into_iter().map(|found| (found.client, found.state)).collect::<Vec<_>>();
    assert_eq!(states(), [("claude", "stale"), ("codex", "symlinked"), ("gemini", "missing")]);
    std::fs::remove_dir(&older).unwrap();
    assert_eq!(states()[0], ("claude", "broken"));

    let lines = run(&home, false);
    assert!(lines[0].starts_with("claude: updated link "), "{lines:?}");
    assert_eq!(std::fs::read_link(home.skill("claude")).unwrap(), copy(&home));
    assert_eq!(std::fs::read_link(home.skill("codex")).unwrap(), other);
    assert!(lines.contains(&format!("[skip] codex: unrelated entry preserved at {}", home.skill("codex").display())), "{lines:?}");
    assert!(lines.contains(&format!("[skip] gemini: unrelated entry preserved at {}", home.skill("gemini").display())), "{lines:?}");
}

#[test]
fn what_somebody_edited_stays() {
    let home = Home::new(&["claude"]);
    run(&home, false);
    let hint = home.0.join(".claude/CLAUDE.md");
    let edited = std::fs::read_to_string(&hint).unwrap().replace("ask the owner", "ask me");
    std::fs::write(&hint, &edited).unwrap();
    assert!(run(&home, false)[1].starts_with("claude: snippet edited snippet preserved in "));
    assert_eq!(std::fs::read_to_string(&hint).unwrap(), edited);
    std::fs::write(copy(&home).join("SKILL.md"), "mine\n").unwrap();
    assert!(links::install(&home.0, None, false).unwrap_err().message.contains("preserving edited managed SKILL.md"));
}

#[test]
fn a_client_folder_that_is_a_link_to_the_dotfiles_is_followed() {
    let home = Home::new(&[]);
    let dotfiles = home.0.join("dotfiles/claude");
    std::fs::create_dir_all(&dotfiles).unwrap();
    symlink(&dotfiles, home.0.join(".claude")).unwrap();
    run(&home, false);
    assert!(home.0.join(".claude").is_symlink() && dotfiles.join("CLAUDE.md").is_file());
    assert_eq!(std::fs::read_link(dotfiles.join("skills/goodfence")).unwrap(), copy(&home));
}

#[test]
fn an_own_source_is_linked_as_it_is() {
    let home = Home::new(&["claude"]);
    let source = home.0.join("my-skill");
    std::fs::create_dir_all(&source).unwrap();
    assert!(links::install(&home.0, Some(&source), false).unwrap_err().message.contains("has no SKILL.md"));
    std::fs::write(source.join("SKILL.md"), "mine\n").unwrap();
    links::install(&home.0, Some(&source), false).unwrap();
    assert_eq!(std::fs::read_link(home.skill("claude")).unwrap(), source);
    assert!(!home.0.join(".config").exists());
}

#[test]
fn nothing_is_written_if_one_client_cannot_be_served() {
    let home = Home::new(&["claude", "codex", "gemini"]);
    let instructions = home.0.join(".codex/AGENTS.md");
    let untouched = || !home.0.join(".config").exists() && !home.skill("claude").exists() && !home.0.join(".claude/CLAUDE.md").exists();
    std::fs::write(&instructions, b"caf\xe9\n").unwrap();
    for dry in [true, false] {
        assert!(links::install(&home.0, None, dry).unwrap_err().message.ends_with("AGENTS.md is not UTF-8"));
        assert!(untouched());
    }
    std::fs::remove_file(&instructions).unwrap();
    let set = |mode| std::fs::set_permissions(home.0.join(".codex"), std::fs::Permissions::from_mode(mode)).unwrap();
    set(0o555);
    let refused = links::install(&home.0, None, false);
    set(0o755);
    assert!(refused.unwrap_err().message.starts_with("cannot write to ") && untouched());
    run(&home, false);
    assert!(home.skill("claude").is_symlink() && instructions.is_file());
}

#[test]
fn an_older_program_leaves_the_link_of_a_newer_one() {
    let home = Home::new(&["claude"]);
    let newer = home.0.join(".config/goodfence/skills/999.0.0");
    std::fs::create_dir_all(&newer).unwrap();
    std::fs::write(newer.join("SKILL.md"), "newer\n").unwrap();
    std::fs::create_dir_all(home.skill("claude").parent().unwrap()).unwrap();
    symlink(&newer, home.skill("claude")).unwrap();
    assert_eq!(run(&home, false), [format!("[skip] claude: link of a newer goodfence preserved at {}", home.skill("claude").display())]);
    assert_eq!(std::fs::read_link(home.skill("claude")).unwrap(), newer);
    assert_eq!(scan_installed_skills(&home.0).unwrap()[0].state, "current");
    // One that leads nowhere is replaced.
    std::fs::remove_file(newer.join("SKILL.md")).unwrap();
    assert!(run(&home, false)[0].starts_with("claude: updated link "));
    let sorted = ["0.9.0", "0.18.0rc1", "0.18.0rc10", "0.18.0", "0.19.0", "1.0"];
    assert!(sorted.windows(2).all(|pair| links::order(pair[0]) < links::order(pair[1])));
}

/// Whoever is cut off right behind the new file never comes back to its rights.
#[cfg(feature = "failpoints")]
#[test]
fn instructions_have_their_rights_before_they_are_in_place() {
    use crate::failpoints;
    use std::sync::{Arc, Mutex};
    let _serial = failpoints::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let home = Home::new(&["claude"]);
    let folder = home.0.join(".claude");
    let file = folder.join("CLAUDE.md");
    std::fs::write(&file, "mine\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    let (seen, me) = (Arc::new(Mutex::new(Vec::new())), std::thread::current().id());
    for step in ["ready", "done"] {
        let (seen, folder) = (seen.clone(), folder.clone());
        failpoints::install(format!("attach_{step}:CLAUDE.md"), Box::new(move |_| {
            if std::thread::current().id() != me {
                return;
            }
            for entry in std::fs::read_dir(&folder).unwrap().map(Result::unwrap).filter(|entry| entry.metadata().unwrap().is_file()) {
                seen.lock().unwrap().push((step, entry.file_name() == "CLAUDE.md", entry.metadata().unwrap().permissions().mode() & 0o777));
            }
        }));
    }
    run(&home, false);
    for step in ["ready", "done"] {
        failpoints::clear(&format!("attach_{step}:CLAUDE.md"));
    }
    let mut seen = seen.lock().unwrap().clone();
    seen.sort_unstable();
    assert_eq!(seen, [("done", true, 0o640), ("ready", false, 0o640), ("ready", true, 0o640)]);
}

#[test]
fn a_copy_of_ours_goes_and_an_edited_one_stays() {
    let home = Home::new(&["claude"]);
    let spec = crate::hosts::get_host("claude-code").unwrap();
    install(&home.0, SKILL_MD, false).unwrap();
    let file = home.skill("claude").join(SKILL_NAME);
    std::fs::write(&file, "mine").unwrap();
    let kept: Vec<_> = copied(&home.0, spec).unwrap().iter().map(|found| found.unread.is_some()).collect();
    assert_eq!(kept, [true]);
    std::fs::write(&file, SKILL_MD).unwrap();
    let ours = copied(&home.0, spec).unwrap();
    assert!(ours.len() == 2 && ours.iter().all(|found| found.unread.is_none()));
    // Somebody edits it after it was shown.
    std::fs::write(&file, "mine").unwrap();
    assert!(remove(&ours[0].path, &ours[0].before, None, false).is_err() && file.exists());
    std::fs::write(&file, SKILL_MD).unwrap();
    for found in &ours {
        remove(&found.path, &found.before, None, false).unwrap();
    }
    assert_eq!(std::fs::read_dir(home.skill("claude")).unwrap().count(), 0);
}
