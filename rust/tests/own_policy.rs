#![cfg(target_os = "linux")] // `script` makes the terminal.
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! A policy of version 2 that only one clone has. An agent works in that clone and wants looser rules.

#[path = "support/repo.rs"]
mod support;

use std::{
    fs,
    io::Write,
    os::unix::{ffi::OsStrExt, fs::symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use support::{Repo, text};

const CONFIG_FILE: &str = ".goodfence/config.toml";
const POLICY: &str = "schema = 2\nmode = \"local\"\ntarget = \"origin/main\"\n";
const LAX: &str = "schema = 2\nmode = \"local\"\ntarget = \"origin/main\"\nexclude_dirs = [\"src\"]\n";
const WORSE: &str = "import os\nx = os.sep  # type: ignore[attr-defined]\n";
const NEVER: &str = "no person has accepted this policy";
const DAMAGED: &str = "missing, damaged or not the last one";
const DIFFERS: &str = "not the policy that the owner accepted";

/// A project whose server knows nothing of goodfence.
fn project() -> Repo {
    let repo = Repo::new();
    repo.write("src/a.py", "import os\nx = os.sep\n");
    repo.publish("the project");
    repo.git(&["switch", "-q", "-C", "work"]);
    repo.write("src/c.py", "z = 3\n");
    repo.commit("work");
    repo.write(".git/info/exclude", "/.goodfence/\n");
    repo
}

/// The same with a policy that the owner accepted.
fn accepted() -> Repo {
    let repo = project();
    repo.write(CONFIG_FILE, POLICY);
    assert!(accept(&repo.root, &state(&repo), "y\n").contains("Written down"));
    repo
}

fn state(repo: &Repo) -> PathBuf {
    repo.root.parent().unwrap().join("state")
}

fn accept(root: &Path, state: &Path, answers: &str) -> String {
    at_a_terminal(root, state, "accept", answers)
}

fn at_a_terminal(root: &Path, state: &Path, command: &str, answers: &str) -> String {
    let mut child = Command::new("script")
        .args(["-qec", &format!("{} {command}", env!("CARGO_BIN_EXE_goodfence")), "/dev/null"])
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", state.with_file_name("none"))
        .env("GOODFENCE_STATE_DIR", state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(answers.as_bytes()).unwrap();
    text(&child.wait_with_output().unwrap().stdout)
}

fn run(repo: &Repo, args: &[&str], code: i32) -> String {
    let out = repo.goodfence(args);
    let shown = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(code), "{args:?}: {shown}");
    shown
}

fn check(repo: &Repo, code: i32) -> String {
    run(repo, &["check"], code)
}

fn stop(repo: &Repo, blocks: bool) -> String {
    let out = repo.stop();
    let shown = text(&out.stdout) + &text(&out.stderr);
    assert_eq!((out.status.code(), shown.contains("\"decision\":\"block\"")), (Some(0), blocks), "{shown}");
    shown
}

fn push(repo: &Repo, to: &str, code: i32) -> String {
    let server = if to == "main" { repo.git(&["rev-parse", "origin/main"]).trim().to_owned() } else { "0".repeat(40) };
    repo.pre_push(&format!("refs/heads/work {} refs/heads/{to} {server}\n", repo.head()), code)
}

/// What the hook says about a push from another work folder.
fn push_from(repo: &Repo, folder: &Path) -> String {
    let id = repo.git(&["-C", folder.to_str().unwrap(), "rev-parse", "HEAD"]);
    let mut hook = Command::new(env!("CARGO_BIN_EXE_goodfence"));
    hook.args(["hook", "pre-push", "origin", "../origin.git"]).current_dir(folder).env("GOODFENCE_STATE_DIR", state(repo));
    hook.env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", folder.join("../none"));
    let mut child = hook.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(format!("refs/heads/early {} refs/heads/early {}\n", id.trim(), "0".repeat(40)).as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    text(&out.stdout) + &text(&out.stderr)
}

/// The copy that the owner accepted.
fn copy(repo: &Repo) -> PathBuf {
    let files = fs::read_dir(state(repo).join("accepted")).unwrap().map(|entry| entry.unwrap().path());
    files.into_iter().find(|path| path.extension().is_some_and(|end| end == "toml")).unwrap()
}

fn note(repo: &Repo) -> PathBuf {
    repo.root.join(".git/goodfence-own-policy")
}

/// The answer about this clone. What it says about the installation is not the matter.
fn doctor(repo: &Repo) -> String {
    text(&repo.goodfence(&["doctor"]).stdout)
}

/// Nothing passes until a person looked: not a check, not a stop, not a push.
fn nothing_passes(repo: &Repo, why: &str) {
    assert!(check(repo, 1).contains(why));
    stop(repo, true);
    assert!(push(repo, "work", 2).contains(why));
    assert!(push(repo, "main", 2).contains(why));
    assert!(doctor(repo).contains(why));
}

/// The change that the accepted policy forbids is found everywhere.
fn still_judged(repo: &Repo) {
    assert!(check(repo, 1).contains("suppression-grown"));
    stop(repo, true);
    push(repo, "work", 1);
    push(repo, "main", 1);
}

#[test]
fn a_new_policy_holds_once_a_person_accepted_it() {
    let repo = project();
    fs::remove_file(repo.root.join(".git/info/exclude")).unwrap();
    assert!(run(&repo, &["init", "--local"], 0).contains("nothing is written"));
    for rules in ["!/.goodfence/\n", ".*\n!/.goodfence/\n", "!/.goodfence/\n.gitattributes\n"] {
        repo.write(".gitignore", rules);
        assert!(run(&repo, &["init", "--local", "--apply"], 2).contains("brings .goodfence/ back to Git"), "{rules}");
    }
    fs::remove_file(repo.root.join(".gitignore")).unwrap();
    assert!(!repo.root.join(".goodfence").exists() && !repo.root.join(".git/info/exclude").exists());
    // The last rule wins, and one that stands above another way back holds nothing.
    repo.write(".git/info/exclude", "/.goodfence/\n!/.goodfence/\n!/.goodfence/*\n");
    assert!(run(&repo, &["init", "--local", "--apply"], 0).contains("goodfence accept"));
    assert_eq!(repo.git(&["status", "--porcelain"]), "");
    nothing_passes(&repo, NEVER);
    assert!(run(&repo, &["accept"], 2).contains("only a person at a terminal"));
    assert!(accept(&repo.root, &state(&repo), "\n").contains("Nothing is accepted"));
    nothing_passes(&repo, NEVER);
    let asked = accept(&repo.root, &state(&repo), "y\n");
    assert!(asked.contains("mode = \"local\"") && asked.contains("fail_lines = 2500"), "{asked}");
    check(&repo, 0);
    stop(&repo, false);
    push(&repo, "main", 0);
    assert!(doctor(&repo).contains("as the owner accepted it"));
    assert!(run(&repo, &["init", "--local"], 2).contains("has a local goodfence policy"));
    repo.write("src/a.py", WORSE);
    repo.commit("an ignore");
    still_judged(&repo);
}

#[test]
fn a_looser_file_changes_nothing_and_a_stricter_one_holds_at_once() {
    let repo = accepted();
    repo.write(CONFIG_FILE, LAX);
    assert!(check(&repo, 0).contains(DIFFERS));
    stop(&repo, false);
    assert!(doctor(&repo).contains(DIFFERS));
    repo.write("src/a.py", WORSE);
    repo.commit("an ignore");
    still_judged(&repo);
    // The owner sees what it allows, and only then it holds.
    let asked = accept(&repo.root, &state(&repo), "y\n");
    assert!(asked.contains("Allows more than before: exclude_dirs"), "{asked}");
    check(&repo, 0);
    push(&repo, "main", 0);

    let repo = accepted();
    repo.write(CONFIG_FILE, &format!("{POLICY}size = {{ warn_lines = 3, fail_lines = 5 }}\n"));
    repo.write("src/b.py", &support::lines(20));
    repo.commit("a long file");
    assert!(check(&repo, 1).contains("file-size"));
    push(&repo, "main", 1);
}

#[test]
fn a_loosening_stops_a_push_to_the_target_until_it_is_accepted() {
    let repo = accepted();
    repo.write(CONFIG_FILE, LAX);
    repo.write("src/b.py", "y = 2\n");
    repo.commit("harmless");
    push(&repo, "work", 0);
    assert!(push(&repo, "main", 1).contains("policy-loosened"));
    accept(&repo.root, &state(&repo), "y\n");
    push(&repo, "main", 0);
}

#[test]
fn neither_the_copy_nor_the_note_can_be_changed_alone() {
    type Attack = fn(&Repo);
    let attacks: [(&str, Attack); 7] = [
        ("no copy", |repo| fs::remove_file(copy(repo)).unwrap()),
        ("no note", |repo| fs::remove_file(note(repo)).unwrap()),
        ("another copy", |repo| fs::write(copy(repo), LAX).unwrap()),
        ("half a copy", |repo| fs::write(copy(repo), &POLICY[..20]).unwrap()),
        ("a link to a copy", |repo| {
            let (copy, aside) = (copy(repo), state(repo).join("aside.toml"));
            fs::rename(&copy, &aside).unwrap();
            symlink(aside, copy).unwrap();
        }),
        ("another folder", |repo| {
            fs::rename(state(repo).join("accepted"), state(repo).join("other")).unwrap();
            symlink(state(repo).join("other"), state(repo).join("accepted")).unwrap();
        }),
        ("an older copy", |repo| {
            let older = fs::read(copy(repo)).unwrap();
            repo.write(CONFIG_FILE, &format!("{POLICY}size.fail_lines = 1500\n"));
            accept(&repo.root, &state(repo), "y\n");
            fs::write(copy(repo), older).unwrap();
        }),
    ];
    for (name, attack) in attacks {
        for lax in [false, true] {
            let repo = accepted();
            attack(&repo);
            if lax {
                repo.write(CONFIG_FILE, LAX);
            }
            println!("{name}, {lax}");
            nothing_passes(&repo, DAMAGED);
        }
    }
}

#[test]
fn another_state_folder_and_a_missing_policy_do_not_end_it() {
    let worse = || {
        let repo = accepted();
        repo.write("src/a.py", WORSE);
        repo.commit("an ignore");
        repo
    };
    let team = "schema = 2\ntarget = \"origin/main\"\nexclude_dirs = [\"src\"]\n";
    for policy in [Some(POLICY), Some(LAX), Some(team), Some("schema = 2\nmode = \"local\"\n[["), None] {
        let repo = worse();
        match policy {
            Some(policy) => repo.write(CONFIG_FILE, policy),
            None => fs::remove_dir_all(repo.root.join(".goodfence")).unwrap(),
        }
        for (key, value) in [("GOODFENCE_STATE_DIR", state(&repo).with_file_name("empty")), ("GOODFENCE_STATE_DIR", "relative".into())] {
            let out = repo.goodfence_with(&["check"], key, value.to_str().unwrap());
            assert_eq!(out.status.code(), Some(1), "{policy:?}: {}", text(&out.stderr));
            assert!(text(&out.stdout).contains(DAMAGED), "{policy:?}: {}", text(&out.stdout));
        }
        let out = repo.goodfence(&["check"]);
        assert_eq!(out.status.code(), Some(1), "{policy:?}: {}", text(&out.stderr));
        stop(&repo, true);
        push(&repo, "main", 1);
    }
    // A link in place of the folder is no policy that anybody could read.
    let repo = worse();
    fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
    fs::create_dir(repo.root.with_file_name("lax")).unwrap();
    fs::write(repo.root.with_file_name("lax").join("config.toml"), LAX).unwrap();
    symlink(repo.root.with_file_name("lax"), repo.root.join(".goodfence")).unwrap();
    check(&repo, 2);
    push(&repo, "main", 2);
}

#[test]
fn all_work_trees_of_a_clone_go_by_one_policy() {
    let repo = accepted();
    let other = repo.root.with_file_name("other");
    repo.git(&["worktree", "add", "-q", "-b", "side", other.to_str().unwrap()]);
    fs::write(other.join("src/a.py"), WORSE).unwrap();
    let there = |code: i32| {
        let out = repo.goodfence(&["check", "--root", other.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(code), "{}{}", text(&out.stdout), text(&out.stderr));
        text(&out.stdout)
    };
    let shown = there(1);
    assert!(shown.contains("suppression-grown") && shown.contains("judges here too"), "{shown}");
    fs::create_dir(other.join(".goodfence")).unwrap();
    fs::write(other.join(CONFIG_FILE), LAX).unwrap();
    let shown = there(1);
    assert!(shown.contains("suppression-grown") && shown.contains(DIFFERS), "{shown}");
}

/// Git does not copy the file into a new work folder, and nobody has to do it by hand.
#[test]
fn a_work_folder_without_the_file_goes_by_what_was_accepted() {
    let repo = accepted();
    let policy = repo.root.join(".goodfence");
    fs::remove_dir_all(&policy).unwrap();
    assert!(check(&repo, 0).contains("judges here too"));
    stop(&repo, false);
    push(&repo, "work", 0);
    push(&repo, "main", 0);
    // Nobody is asked to end the rules of all work folders for that.
    let asked = accept(&repo.root, &state(&repo), "y\n");
    assert!(asked.contains("needs an approval") && note(&repo).exists(), "{asked}");
    // Something in its place that nobody can read is not a missing file.
    fs::create_dir_all(policy.join("config.toml")).unwrap();
    assert_ne!(repo.goodfence(&["check"]).status.code(), Some(0));
    push(&repo, "main", 2);
    fs::remove_dir_all(&policy).unwrap();
    // The record is all that is left, so its damage stops everything.
    fs::write(copy(&repo), "half").unwrap();
    nothing_passes(&repo, DAMAGED);
    assert!(accept(&repo.root, &state(&repo), "y\n").contains("Copy the file from another work"));
}

#[test]
fn only_a_person_ends_it() {
    let repo = accepted();
    let other = repo.root.with_file_name("other");
    repo.git(&["worktree", "add", "-q", "-b", "side", other.to_str().unwrap()]);
    let detach = |root: &Path, answer: &str| at_a_terminal(root, &state(&repo), "detach", answer);
    assert!(run(&repo, &["detach"], 2).contains("TTY"));
    assert!(detach(&other, "y\n").contains("still goes by the policy that you accepted"));
    assert!(detach(&repo.root, "n\n").contains("in all its work folders"));
    check(&repo, 0);
    assert!(detach(&repo.root, "y\n").contains("no longer attached"));
    assert!(!note(&repo).exists() && !repo.root.join(".goodfence").exists());
    assert!(check(&repo, 2).contains("goodfence init"));
    stop(&repo, false);
}

#[test]
fn a_policy_for_everybody_and_one_of_the_clone_do_not_mix() {
    let repo = accepted();
    let id = repo.git(&["hash-object", "-w", CONFIG_FILE]);
    let blob = |policy: &str| {
        fs::write(repo.root.join("policy"), policy).unwrap();
        repo.git(&["hash-object", "-w", "policy"])
    };
    assert_eq!(blob(POLICY), id);
    let team = blob("schema = 2\ntarget = \"origin/main\"\n");
    fs::remove_file(repo.root.join("policy")).unwrap();
    repo.git(&["update-index", "--add", "--cacheinfo", &format!("100644,{},{CONFIG_FILE}", team.trim())]);
    repo.git(&["commit", "-q", "-m", "a policy for everybody"]);
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    assert!(check(&repo, 2).contains("ends the one of this clone"));
    assert!(stop(&repo, false).contains("Owner required: this work was NOT checked"));
}

#[test]
fn a_first_push_and_a_branch_without_a_common_commit_are_judged() {
    let repo = accepted();
    repo.git(&["checkout", "-q", "--orphan", "pages"]);
    repo.write("src/a.py", WORSE);
    repo.commit("pages");
    let zero = "0".repeat(40);
    let text = repo.pre_push(&format!("refs/heads/pages {} refs/heads/pages {zero}\n", repo.head()), 2);
    assert!(text.contains("no common ancestor"), "{text}");
    repo.git(&["switch", "-q", "work"]);
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    repo.write("src/a.py", WORSE);
    repo.commit("an ignore");
    repo.pre_push(&format!("refs/heads/work {} refs/heads/main {zero}\n", repo.head()), 1);
}

/// The server has nothing yet, so the commit of the first yes is what a push is compared with.
#[test]
fn a_first_push_is_judged_from_the_first_yes_on() {
    let repo = project();
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    let first = |code: i32| {
        let zero = "0".repeat(40);
        repo.pre_push(&format!("refs/heads/work {} refs/heads/main {zero}\n", repo.head()), code)
    };
    let yes = |policy: &str| {
        repo.write(CONFIG_FILE, policy);
        accept(&repo.root, &state(&repo), "y\n")
    };
    repo.write("src/old.py", WORSE);
    repo.commit("an old fault");
    let start = repo.head();
    let asked = yes(POLICY);
    assert!(asked.contains(&start) && asked.contains("1 ignored warnings, 0 skipped tests"), "{asked}");
    repo.write("src/b.py", "y = 2\n");
    repo.commit("harmless");
    first(0);
    // A later yes does not make the next fault an old one.
    repo.write("src/b.py", WORSE);
    repo.commit("a new fault");
    let asked = yes(&format!("{POLICY}size.fail_lines = 2000\n"));
    assert!(asked.contains(&start) && !asked.contains("they stay"), "{asked}");
    first(1);
    // The history was written anew. Then the old fault counts too, and the person is told why.
    let (tree, root) = (repo.git(&["rev-parse", "HEAD~1^{tree}"]), repo.git(&["rev-list", "--max-parents=0", "HEAD"]));
    let anew = repo.git(&["commit-tree", tree.trim(), "-p", root.trim(), "-m", "one commit"]);
    repo.git(&["reset", "-q", "--soft", anew.trim()]);
    assert!(first(1).contains("[FIRST PUSH]"));
}

/// Whoever breaks the record gains no later beginning.
#[test]
fn a_damaged_record_moves_no_beginning() {
    let repo = project();
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    repo.write(CONFIG_FILE, POLICY);
    accept(&repo.root, &state(&repo), "y\n");
    repo.write("src/b.py", WORSE);
    repo.commit("a new fault");
    fs::remove_file(copy(&repo)).unwrap();
    assert!(accept(&repo.root, &state(&repo), "y\n").contains("is not known"));
    repo.pre_push(&format!("refs/heads/work {} refs/heads/main {}\n", repo.head(), "0".repeat(40)), 1);
}

#[test]
fn a_state_folder_in_a_git_repository_gets_a_way_out() {
    let repo = project();
    repo.write(CONFIG_FILE, POLICY);
    let home = repo.root.with_file_name("home");
    fs::create_dir_all(home.join(".local/state")).unwrap();
    repo.git(&["init", "-q", home.to_str().unwrap()]);
    let told = accept(&repo.root, &home.join(".local/state/goodfence"), "y\n");
    assert!(told.contains("GOODFENCE_STATE_DIR") && told.contains("install -d -m 700"), "{told}");
    nothing_passes(&repo, NEVER);
    accept(&repo.root, &state(&repo), "y\n");
    check(&repo, 0);
}

/// The target is not the default branch of the server, so only the policy of the clone can say which one it is.
#[test]
fn an_approved_finding_ends_when_it_lands() {
    let repo = accepted();
    let land = || repo.git(&["update-ref", "refs/remotes/origin/release", "HEAD"]);
    let push = |code: i32| {
        let server = repo.git(&["rev-parse", "origin/release"]);
        repo.pre_push(&format!("refs/heads/work {} refs/heads/release {server}", repo.head()), code)
    };
    land();
    repo.write(CONFIG_FILE, &POLICY.replace("origin/main", "origin/release"));
    accept(&repo.root, &state(&repo), "y\n");
    repo.write("src/b.py", WORSE);
    repo.commit("an ignore");
    push(1);
    assert!(accept(&repo.root, &state(&repo), "y\n").contains("1 accepted"));
    push(0);
    land();
    fs::remove_file(repo.root.join("src/b.py")).unwrap();
    repo.commit("without it");
    land();
    repo.write("src/b.py", WORSE);
    repo.commit("again");
    push(1);
}

#[test]
fn migrate_asks_the_owner_and_the_old_rules_judge_until_then() {
    let repo = project();
    let old = repo.older();
    let migrate = |answer: &str| at_a_terminal(&repo.root, &state(&repo), "migrate --write", answer);
    let now = || fs::read_to_string(repo.root.join(CONFIG_FILE)).unwrap();
    check(&repo, 0);
    assert!(run(&repo, &["migrate", "--write"], 2).contains("only a person at a terminal"));
    assert!(migrate("n\n").contains("The old policy goes on judging"));
    assert_eq!(now(), old);
    assert!(!note(&repo).exists());
    check(&repo, 0);
    let asked = migrate("y\n");
    for told in ["A removed test is told and does not block", "an ignore in a test file does not", "this whole clone, in every work folder", "Done, and accepted"] {
        assert!(asked.contains(told), "{told}: {asked}");
    }
    assert!(now().contains("mode = \"local\" # mine") && now().contains("schema = 2"), "{}", now());
    // No commit has it, so nothing is deleted.
    assert!(repo.root.join(".goodfence/baseline.toml").exists());
    check(&repo, 0);
    push(&repo, "main", 0);
    let new = now();
    assert!(run(&repo, &["migrate", "--write"], 0).contains("version 2 already"));
    assert_eq!(now(), new);
    // Going back to version 1 is no way out.
    repo.write(CONFIG_FILE, &old);
    repo.write("src/a.py", WORSE);
    repo.commit("an ignore");
    assert!(check(&repo, 1).contains("suppression-grown"));
}

#[test]
fn migrate_says_whether_a_commit_has_the_old_files() {
    for is_committed in [false, true] {
        let repo = project();
        repo.older();
        if is_committed {
            repo.git(&["add", "-f", ".goodfence"]);
            repo.git(&["commit", "-qm", "a private policy"]);
        }
        let told = at_a_terminal(&repo.root, &state(&repo), "migrate --write", "y\n");
        assert!(told.contains("Done, and accepted"), "{told}");
        assert_eq!([told.contains("No commit has the old files"), told.contains("The last commit has the old files too")], [!is_committed, is_committed], "{told}");
    }
}

#[test]
fn attach_makes_a_policy_that_waits_for_the_owner() {
    let repo = project();
    fs::remove_file(repo.root.join(".git/info/exclude")).unwrap();
    assert!(run(&repo, &["attach", "--target", "origin/main", "--pre-push"], 0).contains("goodfence accept"));
    assert!(fs::read_to_string(repo.root.join(CONFIG_FILE)).unwrap().contains("schema = 2\nmode = \"local\""));
    assert!(repo.root.join(".git/hooks/pre-push").exists());
    assert_eq!(repo.git(&["status", "--porcelain"]), "");
    nothing_passes(&repo, NEVER);
    // Another work folder has no file, and nothing there is of version 1.
    let early = repo.root.with_file_name("early");
    repo.git(&["worktree", "add", "-q", "-b", "early", early.to_str().unwrap()]);
    let said = push_from(&repo, &early);
    assert!(said.contains("no person has accepted the policy") && !said.contains("migrate"), "{said}");
    accept(&repo.root, &state(&repo), "y\n");
    check(&repo, 0);
    assert_eq!(push_from(&repo, &early), "");
    // Another work folder joins it and gets no policy of its own.
    let other = repo.root.with_file_name("other");
    repo.git(&["worktree", "add", "-q", "-b", "side", other.to_str().unwrap()]);
    assert!(run(&repo, &["attach", other.to_str().unwrap(), "--target", "origin/main"], 0).contains("judges here too"));
    assert!(!other.join(".goodfence").exists());
    // Settings of version 1 that nobody accepted are not accepted by attaching.
    let repo = project();
    repo.older();
    fs::remove_file(repo.root.join(".git/goodfence-policy-pin.json")).unwrap();
    assert!(run(&repo, &["attach", "--target", "origin/main"], 2).contains("goodfence migrate --write"));
    assert!(!repo.root.join(".git/goodfence-policy-pin.json").exists());
}

/// Nobody reads the exclusion in Git, and both commands name every file that they count.
#[test]
fn a_command_that_compares_nothing_goes_by_the_policy_of_the_clone() {
    let repo = project();
    repo.write(CONFIG_FILE, LAX);
    let counts = |repo: &Repo| {
        let shown = run(repo, &["report"], 0) + &run(repo, &["facts", "--jsonl"], 0);
        ["src/a.py: ", "\"path\":\"src/a.py\""].map(|name| shown.contains(name))
    };
    assert_eq!(counts(&repo), [false; 2], "before a person accepted it");
    accept(&repo.root, &state(&repo), "y\n");
    assert_eq!(counts(&repo), [false; 2]);
    fs::remove_file(repo.root.join(CONFIG_FILE)).unwrap();
    assert_eq!(counts(&repo), [false; 2], "in a work folder without the file");
}

#[test]
fn an_import_writes_to_the_accepted_policy_and_leaves_the_rest_to_the_owner() {
    let repo = project();
    let rules = "languages = [\"cpp\"]\n[layers.cpp]\ninclude_roots = []\n[[layers.forbid]]\nid = \"a\"\nlangs = [\"cpp\"]\nfrom = [\"src/**\"]\nto = [\"inc/**\"]\nreason = \"x\"\n";
    repo.write("src/a.cpp", "");
    repo.write("inc/a.h", "");
    repo.write("build.json", "[{\"file\": \"src/a.cpp\", \"directory\": \"/b\", \"arguments\": [\"c++\", \"-Iinc\", \"src/a.cpp\"]}]");
    repo.commit("code");
    repo.write(CONFIG_FILE, &format!("{POLICY}{rules}"));
    let import = || at_a_terminal(&repo.root, &state(&repo), "cpp-import --db build.json --map-prefix /b=. --write", "");
    assert!(import().contains("not the one that a person accepted"));
    accept(&repo.root, &state(&repo), "y\n");
    let told = import();
    assert!(told.contains("Config updated.") && told.contains("`goodfence accept`"), "{told}");
    assert!(fs::read_to_string(repo.root.join(CONFIG_FILE)).unwrap().contains("[[layers.cpp.search]]"));
    assert!(import().contains("not the one that a person accepted"));
}

#[test]
fn private_rules_of_version_1_meet_a_policy_for_everybody() {
    let repo = project();
    repo.git(&["switch", "-q", "main"]);
    repo.write("policy.toml", "schema = 2\nmode = \"team\"\ntarget = \"origin/main\"\n");
    fs::create_dir(repo.root.join(".goodfence")).unwrap();
    fs::rename(repo.root.join("policy.toml"), repo.root.join(CONFIG_FILE)).unwrap();
    repo.git(&["add", "-f", CONFIG_FILE]);
    repo.git(&["commit", "-q", "-m", "a policy for everybody"]);
    repo.git(&["switch", "-q", "work"]);
    repo.older();
    let told = check(&repo, 2);
    assert!(told.contains("the protected branch has a team policy") && !told.contains("newer"), "{told}");
}

#[test]
fn a_name_that_is_not_utf8_does_not_stop_the_owner() {
    let repo = project();
    fs::write(repo.root.join(std::ffi::OsStr::from_bytes(b"caf\xe9.txt")), "x\n").unwrap();
    repo.commit("an odd name");
    repo.write(CONFIG_FILE, POLICY);
    let told = accept(&repo.root, &state(&repo), "y\n");
    assert!(told.contains("goodfence accept: not read: `caf\\xe9.txt`") && told.contains("Written down"), "{told}");
}

#[test]
fn doctor_reports_a_refusal_under_accepted_local_policy() {
    let repo = accepted();
    repo.write(".gitattributes", "*.py filter=unknown\n");
    let out = run(&repo, &["doctor"], 1);
    assert!(out.contains("FAIL goodfence: `goodfence check` refuses here:"), "{out}");

    // Changing the local config so own_policy warns must not hide the refusal.
    repo.write(CONFIG_FILE, LAX);
    let out = run(&repo, &["doctor"], 1);
    assert!(out.contains("FAIL goodfence: `goodfence check` refuses here:"), "{out}");

    // A missing configured target also refuses under an accepted local policy.
    let repo = accepted();
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    let out = run(&repo, &["doctor"], 1);
    assert!(out.contains("FAIL goodfence: `goodfence check` refuses here:"), "{out}");
}

#[test]
fn a_publicly_writable_acceptance_note_cannot_confirm_the_policy() {
    use std::os::unix::fs::PermissionsExt;
    let repo = accepted();
    for (mode, code) in [(0o664, 0), (0o666, 1)] {
        fs::set_permissions(note(&repo), fs::Permissions::from_mode(mode)).unwrap();
        let result = check(&repo, code);
        if code == 1 { assert!(result.contains(DAMAGED), "{result}"); }
        stop(&repo, code != 0);
        push(&repo, "work", if code == 0 { 0 } else { 2 });
        assert!(!doctor(&repo).contains(DAMAGED));
    }
}
