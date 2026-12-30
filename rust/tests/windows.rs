#![cfg(windows)]
//! What only Windows does with files: another program keeps one for itself, junctions, and folders that do not know what
//! happened to a file under its other name.

#[path = "support/git_place.rs"]
mod support;

use std::{
    fs::{self, File},
    io::Write,
    os::windows::fs::OpenOptionsExt,
    path::Path,
    process::Stdio,
};
use support::{Place, SKIP, place};

const FOUND: &str = "goodfence-test-skip-added tests/test_a.py";

fn check(place: &Place) -> (i32, String) {
    place.run("repo", &["check"])
}

fn keep(path: &Path) -> File {
    File::options().read(true).share_mode(0).open(path).unwrap()
}

#[test]
fn a_file_that_another_program_keeps_is_named_beside_the_other_findings() {
    let place = place();
    place.write("tests/test_a.py", SKIP);
    place.write("tests/test_b.py", SKIP);
    let kept = keep(&place.root.join("repo/tests/test_a.py"));
    let (code, shown) = check(&place);
    assert!(code == 1 && shown.contains("goodfence-entry-unreadable tests/test_a.py"), "{shown}");
    assert!(shown.contains("another program keeps it open") && shown.contains("goodfence-test-skip-added tests/test_b.py"), "{shown}");
    drop(kept);
    let (code, shown) = check(&place);
    assert!(code == 1 && shown.contains(FOUND), "{shown}");
}

#[test]
fn an_index_that_another_program_keeps_is_not_to_be_deleted() {
    let place = place();
    let kept = keep(&place.root.join("repo/.git/index"));
    let (code, shown) = check(&place);
    assert!(code == 2 && shown.contains("`.git/index`: another program keeps it open") && !shown.contains("delete it"), "{shown}");
    drop(kept);
    assert_eq!(check(&place).0, 0);
}

#[test]
fn a_change_through_another_hard_link_is_seen() {
    let place = place();
    let twin = place.root.join("twin");
    fs::hard_link(place.root.join("repo/tests/test_a.py"), &twin).unwrap();
    assert_eq!(check(&place).0, 0);
    fs::write(&twin, SKIP).unwrap();
    let (code, shown) = check(&place);
    assert!(code == 1 && shown.contains(FOUND), "{shown}");
}

#[test]
fn a_junction_is_named_and_not_followed() {
    let place = place();
    fs::create_dir(place.root.join("outside")).unwrap();
    let made = place.command("cmd", "repo", &["/c", "mklink", "/J", "dep", "..\\outside"]).output().unwrap();
    assert!(made.status.success(), "{made:?}");
    let (code, shown) = check(&place);
    assert!(code == 2 && shown.contains("`dep` is a junction"), "{shown}");
    place.write(".gitignore", "dep\n");
    assert_eq!(check(&place).0, 0);
    fs::remove_dir(place.root.join("repo/dep")).unwrap();
}

#[test]
fn a_link_with_a_full_path_is_refused_with_its_name() {
    let place = place();
    let outside = place.root.join("outside.py");
    fs::write(&outside, SKIP).unwrap();
    std::os::windows::fs::symlink_file(&outside, place.root.join("repo/tests/far.py")).unwrap();
    let (code, shown) = check(&place);
    assert!(code == 2 && shown.contains("`tests/far.py` is a link with a full path"), "{shown}");
}

/// An account that may write there could have left a note that says that the agent was told.
#[test]
fn notes_that_another_account_can_write_silence_no_warning() {
    let place = place();
    place.git(&["config", "diff.external", "none"]);
    let stop = || {
        let mut hook = place.command(env!("CARGO_BIN_EXE_goodfence"), "repo", &["hook", "stop", "--host", "antigravity"]);
        let mut child = hook.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let message = format!("{{\"conversationId\": \"c\", \"cwd\": \"{}\"}}", place.at("repo"));
        child.stdin.take().unwrap().write_all(message.as_bytes()).unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
    };
    let told = |answer: &str| answer.contains("this work was NOT checked");
    let (first, second) = (stop(), stop());
    assert!(told(&first) && second.trim() == "{}", "{first}{second}");
    let open = place.command("icacls", "", &["state", "/grant", "*S-1-1-0:(OI)(CI)M"]).output().unwrap();
    assert!(open.status.success(), "{open:?}");
    let (third, fourth) = (stop(), stop());
    assert!(told(&third) && fourth.trim() == "{}", "{third}{fourth}");
}

/// The folder for temporary files can lie on another drive, behind a junction of the user.
#[test]
fn the_hook_is_tested_in_a_temporary_folder_behind_a_junction() {
    let mut place = place();
    fs::create_dir(place.root.join("elsewhere")).unwrap();
    let made = place.command("cmd", "", &["/c", "mklink", "/J", "way", "elsewhere"]).output().unwrap();
    assert!(made.status.success(), "{made:?}");
    let way = place.root.join("way").display().to_string();
    place.env = vec![("TEMP", way.clone()), ("TMP", way)];
    let (code, said) = place.run("repo", &["hook", "test", "--host", "codex", "--preview"]);
    assert_eq!(code, 0, "{said}");
}

/// A junction needs no rights of an administrator. Whoever may write in its folder can put another in its place.
#[test]
fn a_junction_that_others_can_turn_leads_to_no_program() {
    let mut place = place();
    place.git(&["switch", "-qc", "moved", "origin/main"]);
    place.write("target", "x\n");
    place.commit("target");
    place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    place.git(&["switch", "-q", "topic"]);
    // This is neither a Git nor a shell. A command that takes it for one fails.
    fs::create_dir(place.root.join("tools")).unwrap();
    for name in ["git.exe", "cmd.exe"] {
        fs::copy(env!("CARGO_BIN_EXE_goodfence"), place.root.join("tools").join(name)).unwrap();
    }
    for folder in ["own", "shared"] {
        fs::create_dir(place.root.join(folder)).unwrap();
        let made = place.command("cmd", folder, &["/c", "mklink", "/J", "way", "..\\tools"]).output().unwrap();
        assert!(made.status.success(), "{made:?}");
    }
    let open = place.command("icacls", "", &["shared", "/grant", "*S-1-1-0:(OI)(CI)M"]).output().unwrap();
    assert!(open.status.success(), "{open:?}");
    let system = std::env::var("PATH").unwrap();
    let answers = ["own", "shared"].map(|folder| {
        let way = place.root.join(folder).join("way");
        place.env = vec![("PATH", format!("{};{system}", way.display()))];
        let (merge, merged) = place.ci();
        place.env = vec![("ComSpec", way.join("cmd.exe").display().to_string())];
        let (hook, tried) = place.run("repo", &["hook", "test", "--host", "codex", "--preview"]);
        ((merge, hook == 0), format!("{folder}: {merged} {tried}"))
    });
    assert_eq!([answers[0].0, answers[1].0], [(2, false), (0, true)], "{answers:?}");
}

/// The variables that name a shell are asked as `PATH` is. A project chooses none, also if its `.git` is damaged.
#[test]
fn no_junction_of_the_project_leads_to_the_shell_of_a_variable() {
    let mut place = place();
    place.write("sub/.git", "damaged\n");
    for folder in ["own", "tools/Git/bin"] {
        fs::create_dir_all(place.root.join(folder)).unwrap();
    }
    // These are no shells. A test of the hook that starts one fails.
    for shell in ["cmd.exe", "Git/bin/bash.exe"] {
        fs::copy(env!("CARGO_BIN_EXE_goodfence"), place.root.join("tools").join(shell)).unwrap();
    }
    for folder in ["own", "repo"] {
        let made = place.command("cmd", folder, &["/c", "mklink", "/J", "way", "..\\tools"]).output().unwrap();
        assert!(made.status.success(), "{made:?}");
    }
    // Without the one of the variable, `PATH` gives the shell. Git for Windows brings a bash.
    let git = std::path::PathBuf::from(place.command("git", "repo", &["--exec-path"]).output().map(|out| String::from_utf8(out.stdout).unwrap()).unwrap().trim());
    let bash = git.ancestors().map(|dir| dir.join("bin")).find(|dir| dir.join("bash.exe").is_file()).unwrap();
    let path = format!("{};{}", bash.display(), std::env::var("PATH").unwrap());
    for dir in ["repo", "repo/sub"] {
        let started = ["own", "repo"].map(|folder| {
            let way = place.root.join(folder).join("way");
            // Windows fills `ProgramFiles` of a new program from `ProgramW6432`, so both have to name the folder.
            let comspec = ("ComSpec", "ComSpec", way.join("cmd.exe"), "cmd");
            [comspec, ("ProgramFiles", "ProgramW6432", way, "git-bash")].map(|(name, source, value, shell)| {
                place.env = [name, source].map(|name| (name, value.display().to_string())).into();
                place.env.push(("PATH", path.clone()));
                let (code, said) = place.run(dir, &["hook", "test", "--host", "codex", "--preview", "--shell", shell]);
                (code != 0, said)
            })
        });
        // Nobody can tell what belongs to the damaged one, so no variable names a shell there, and no `PATH` does.
        let is_damaged = dir == "repo/sub";
        let started = started.map(|row| row.map(|(failed, said)| (failed, said.contains("no trusted `"))));
        assert_eq!(started, [[(true, is_damaged); 2], [(is_damaged, is_damaged); 2]], "{dir}");
    }
}
