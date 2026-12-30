#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! A policy with `schema = 2`: the target before a change against the target after it, in real repositories.

#[path = "support/repo.rs"]
mod support;

use support::{BASELINE, CONFIG, Repo, text};

const POLICY: &str = "schema = 2\ntarget = \"origin/main\"\n";
const OLDER_DEFAULTS: &str = "\
exclude_dirs = [\".git\", \"target\", \"build\", \"dist\", \"out\", \"third_party\", \"vendor\", \"node_modules\", \".venv\", \"venv\", \"__pycache__\", \".next\", \".build\", \".gradle\", \"Pods\", \"DerivedData\", \"obj\", \"external\"]
generated_globs = [\"**/*.pb.h\", \"**/*.pb.cc\", \"**/*_pb2.py\", \"**/*.g.cs\", \"**/*.min.js\", \"**/build/generated/**\"]
";
const CONFIG_FILE: &str = ".goodfence/config.toml";
const IGNORED: &str = "import os\nx = os.sep  # type: ignore[attr-defined]\n";
const TESTS: &str = "def test_a():\n    assert f(1) == 1\n    assert f(2) == 2\n\n\ndef test_b():\n    assert g(1) == 1\n";

fn project(policy: &str) -> Repo {
    let repo = Repo::new();
    repo.write(CONFIG_FILE, policy);
    repo.write("a.py", "import os\nx = os.sep\n");
    repo.write("tests/test_a.py", TESTS);
    start(&repo);
    repo
}

/// The Stop hook of Claude Code, which reads a block from the answer and not from the exit code.
fn stop(repo: &Repo, blocks: bool) -> String {
    let out = repo.stop();
    let shown = text(&out.stdout) + &text(&out.stderr);
    assert_eq!((out.status.code(), shown.contains("\"decision\":\"block\"")), (Some(0), blocks), "{shown}");
    shown
}

/// What is here becomes the target, and the work begins.
fn start(repo: &Repo) {
    repo.publish("the project");
    repo.git(&["switch", "-q", "-C", "work"]);
}

/// The local check, with its exit code.
fn check(repo: &Repo, code: i32) -> String {
    shown(repo, &["check"], code)
}

fn ci(repo: &Repo, code: i32) -> String {
    shown(repo, &["check", "--ci", "--target", "origin/main"], code)
}

fn shown(repo: &Repo, args: &[&str], code: i32) -> String {
    let out = repo.goodfence(args);
    let shown = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(code), "{args:?}: {shown}");
    shown
}

/// A push of the branch to itself on the server, or of its commit to `main`.
fn push(repo: &Repo, to: &str, code: i32) -> String {
    let server = if to == "main" { repo.git(&["rev-parse", "origin/main"]).trim().to_owned() } else { "0".repeat(40) };
    repo.pre_push(&format!("refs/heads/work {} refs/heads/{to} {server}\n", repo.head()), code)
}

#[test]
fn what_gets_worse_blocks_everywhere_and_honest_work_passes() {
    let repo = project(POLICY);
    repo.write("b.py", "y = 1\n");
    repo.check(0);
    repo.write("b.py", IGNORED);
    assert!(repo.check(1).contains("suppression-grown"));
    repo.write("b.py", "y = 1\n");
    repo.write("tests/test_a.py", &TESTS.replace("    assert f(2) == 2\n", ""));
    assert!(repo.check(1).contains("test-weakened"));
}

#[test]
fn a_removed_test_is_told_and_passes() {
    let repo = project(POLICY);
    repo.write("tests/test_a.py", TESTS.split("\n\n\n").next().unwrap());
    let told = repo.check(0);
    assert!(told.contains("test-removed") && told.contains("test_b"), "{told}");
    let repo = project(&format!("{POLICY}tests.removed = \"block\"\n"));
    repo.write("tests/test_a.py", TESTS.split("\n\n\n").next().unwrap());
    assert!(repo.check(1).contains("test-removed"));
}

#[test]
fn push_to_target_and_to_another_branch_differ() {
    let repo = project(POLICY);
    repo.write(CONFIG_FILE, &format!("{POLICY}size.fail_lines = 3000\n"));
    assert!(check(&repo, 0).contains("no effect until an owner approves it"));
    repo.commit("more lines");
    push(&repo, "work", 0);
    assert!(push(&repo, "main", 1).contains("policy-loosened"));
    assert!(ci(&repo, 1).contains("policy-loosened"));
}

/// The target judges what the change leaves out, also what nobody can read.
#[cfg(unix)]
#[test]
fn a_folder_that_the_change_leaves_out_hides_nothing_in_it() {
    let without_sub = format!("{POLICY}exclude_dirs = [\".git\", \"node_modules\", \"__pycache__\", \".venv\", \"sub\"]\n");
    let link = |repo: &Repo| {
        repo.write("sub/note.txt", "x\n");
        std::os::unix::fs::symlink("../a.py", repo.root.join("sub/b.py")).unwrap();
    };
    let checkout = |repo: &Repo| {
        repo.write("sub/own/c.py", "x = 1\n");
        repo.git(&["init", "-q", "sub/own"]);
    };
    let repo = project(POLICY);
    repo.write(CONFIG_FILE, &without_sub);
    checkout(&repo);
    assert!(check(&repo, 1).contains("sub/own"));
    std::fs::remove_dir_all(repo.root.join("sub")).unwrap();
    link(&repo);
    assert!(check(&repo, 1).contains("sub/b.py"));
    repo.commit("a link in a folder that is left out");
    assert!(ci(&repo, 1).contains("sub/b.py"));
    push(&repo, "work", 1);
    // Where the target leaves it out too, nobody judges it. A link in place of a source stops in every folder.
    let repo = project(&without_sub);
    checkout(&repo);
    check(&repo, 0);
    link(&repo);
    assert!(check(&repo, 1).contains("entry-unreadable sub/b.py"));
    // A name of one file leaves out no folder of which nobody knows the files, on neither side.
    let one_file = format!("{POLICY}generated_globs = [\"sub/own/file\"]\n");
    for (target, change) in [(&one_file, &one_file), (&one_file, &without_sub), (&without_sub, &one_file)] {
        let repo = project(target);
        repo.write(CONFIG_FILE, change);
        checkout(&repo);
        assert!(check(&repo, 1).contains("sub/own"));
    }
    // The first policy has no other one beside it.
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    start(&repo);
    repo.write(CONFIG_FILE, &without_sub);
    checkout(&repo);
    check(&repo, 0);
    link(&repo);
    assert!(check(&repo, 1).contains("entry-unreadable sub/b.py"));
}

#[test]
fn a_finding_on_another_branch_passes_only_if_the_target_checks_it() {
    let workflow = |step: &str| {
        let steps = format!("      - uses: actions/checkout@v4\n      - run: {step}\n");
        format!("on: pull_request\njobs:\n  gate:\n    runs-on: ubuntu-latest\n    steps:\n{steps}")
    };
    let run = "goodfence check --ci --target origin/main";
    // A push of the target is compared with what the target was before.
    let of_push = "goodfence check --ci --target ${{ github.event.before }}";
    for (step, code) in [
        (run.to_owned(), 0),
        ("echo goodfence check --ci".into(), 1),
        (format!("{run} || true"), 1),
        // The check refuses `--base` there, so this one judges nothing.
        (run.replace("--target", "--base"), 1),
        (format!("{run} --base origin/main"), 1),
        (format!("{run} --base"), 1),
    ] {
        let repo = Repo::new();
        repo.write(CONFIG_FILE, POLICY);
        repo.write(".github/workflows/gate.yml", &workflow(&step));
        start(&repo);
        repo.write("b.py", IGNORED);
        repo.commit("an ignore");
        push(&repo, "work", code);
        push(&repo, "main", 1);
    }
    // It has to run for every request to the target or every push to it.
    let head = "actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}";
    let unused = "actions/checkout@v4\n        with:\n          ref: main\n        env:\n          HEAD: ${{ github.event.pull_request.head.sha }}";
    for (event, run, checkout, code) in [
        ("push", of_push, "actions/checkout@v4", 0),
        ("push", run, "actions/checkout@v4", 1),
        ("{ push: { branches: [main] } }", of_push, "actions/checkout@v4", 0),
        ("{ push: { branches: [release] } }", of_push, "actions/checkout@v4", 1),
        ("issues", run, "actions/checkout@v4", 1),
        ("workflow_dispatch", run, "actions/checkout@v4", 1),
        ("pull_request_target", run, head, 0),
        ("pull_request_target", run, unused, 1),
        ("pull_request_target", run, "actions/checkout@v4", 1),
    ] {
        let repo = Repo::new();
        repo.write(CONFIG_FILE, POLICY);
        let text = workflow(run).replace("actions/checkout@v4", checkout).replace("on: pull_request", &format!("on: {event}"));
        repo.write(".github/workflows/gate.yml", &text);
        start(&repo);
        repo.write("b.py", IGNORED);
        repo.commit("an ignore");
        push(&repo, "work", code);
    }
    // The change takes the check away, and a request runs its workflow.
    let repo = Repo::new();
    repo.write(CONFIG_FILE, POLICY);
    repo.write(".github/workflows/gate.yml", &workflow(run));
    start(&repo);
    repo.write("b.py", IGNORED);
    repo.write(".github/workflows/gate.yml", &workflow("echo ok"));
    repo.commit("an ignore and no gate");
    push(&repo, "work", 1);
    // The change adds the workflow itself.
    let repo = project(POLICY);
    repo.write("b.py", IGNORED);
    repo.write(".github/workflows/gate.yml", &workflow(run));
    repo.commit("an ignore and a gate");
    push(&repo, "work", 1);
}

#[test]
fn the_policy_goes_from_schema_1_to_2_alone_and_with_code() {
    let repo = project(CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("the old record");
    std::fs::remove_file(repo.root.join(".goodfence/baseline.toml")).unwrap();
    // The same settings, with the ones that version 1 has without saying so.
    repo.write(CONFIG_FILE, &format!("{POLICY}{}", OLDER_DEFAULTS));
    repo.commit("the new form");
    repo.check(0);
    repo.write("b.py", IGNORED);
    assert!(repo.check(1).contains("suppression-grown"));
    // Without them other folders are read again, and an owner looks at that.
    repo.write(CONFIG_FILE, POLICY);
    assert!(check(&repo, 0).contains("exclude_dirs without"));
    repo.commit("fewer settings");
    assert!(ci(&repo, 1).contains("policy-loosened"));
}

#[test]
fn deleting_the_policy_does_not_end_it() {
    let repo = project(POLICY);
    std::fs::remove_file(repo.root.join(CONFIG_FILE)).unwrap();
    repo.write("b.py", IGNORED);
    assert!(check(&repo, 1).contains("suppression-grown"));
    repo.commit("no policy");
    assert!(check(&repo, 1).contains("suppression-grown"));
    let shown = ci(&repo, 1);
    assert!(shown.contains("suppression-grown") && shown.contains("policy-loosened"), "{shown}");
    push(&repo, "work", 1);
    push(&repo, "main", 1);
}

/// The file of version 1 may lie beside the new policy for a while. The two go together.
#[test]
fn deleting_an_old_baseline_with_the_policy_is_judged_too() {
    let repo = project(POLICY);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("the old record is still here");
    repo.git(&["rm", "-rq", ".goodfence"]);
    repo.write("b.py", IGNORED);
    repo.commit("no policy");
    let shown = ci(&repo, 1);
    assert!(shown.contains("suppression-grown") && shown.contains("policy-loosened"), "{shown}");
}

/// Without a server only the commits tell of the policy.
#[test]
fn a_policy_that_a_commit_deleted_is_not_asked_for_anew() {
    let repo = Repo::new();
    repo.write(CONFIG_FILE, "schema = 2\ntarget = \"main\"\n");
    repo.commit("a policy");
    repo.git(&["rm", "-rq", ".goodfence"]);
    repo.write("a.py", "x = 1\n");
    repo.commit("no policy");
    let shown = check(&repo, 2);
    assert!(shown.contains("Bring it back: git checkout ") && !shown.contains("goodfence init"), "{shown}");
}

#[test]
fn the_first_policy_blocks_what_comes_with_it_and_no_old_debt() {
    let repo = Repo::new();
    repo.write("old.py", IGNORED);
    start(&repo);
    repo.write(CONFIG_FILE, POLICY);
    assert!(repo.check(0).contains("[FIRST POLICY]"));
    repo.write(CONFIG_FILE, POLICY);
    repo.write("b.py", IGNORED);
    repo.check(1);
}

#[test]
fn a_policy_that_needs_a_newer_program_is_refused_everywhere() {
    let repo = project(POLICY);
    let newer = || repo.write(CONFIG_FILE, "schema = 2\nrequires = \"99.0\"\ntarget = \"origin/main\"\n");
    newer();
    repo.check(2);
    newer();
    assert!(check(&repo, 2).contains("newer goodfence"));
}

#[test]
fn a_target_that_moved_on_to_schema_2_judges_with_its_new_rules() {
    let repo = project(CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("the old record");
    repo.git(&["switch", "-q", "main"]);
    repo.git(&["merge", "-q", "--ff-only", "work"]);
    std::fs::remove_file(repo.root.join(".goodfence/baseline.toml")).unwrap();
    repo.write(CONFIG_FILE, &format!("{POLICY}size.fail_lines = 700\n"));
    repo.publish("the new rules");
    repo.git(&["switch", "-q", "work"]);
    repo.write("b.py", "y = 1\n");
    check(&repo, 0);
    repo.write("b.py", &support::lines(720));
    assert!(check(&repo, 1).contains("file-size-limit"));
}

/// Commits without a target that has a policy, and what a push of all of them to a new branch and to `main` gives.
fn history(steps: &[&dyn Fn(&Repo)], code: i32) {
    let repo = Repo::new();
    repo.write("a.py", "import os\nx = os.sep\n");
    repo.write("tests/test_a.py", TESTS);
    start(&repo);
    for step in steps {
        step(&repo);
        repo.commit("a step");
    }
    let shown = push(&repo, "main", code);
    let side = push(&repo, "work", code);
    let ci = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    assert_eq!(ci.status.code() == Some(0), code == 0, "push: {shown}{side}\nci: {}{}", text(&ci.stdout), text(&ci.stderr));
}

#[test]
fn the_whole_way_of_a_push_counts_and_not_only_its_end() {
    let comes = |repo: &Repo| repo.write(CONFIG_FILE, POLICY);
    let goes = |repo: &Repo| std::fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
    let old = |repo: &Repo| {
        repo.write(CONFIG_FILE, CONFIG);
        repo.write(".goodfence/baseline.toml", BASELINE);
    };
    let skip = |repo: &Repo| repo.write("tests/test_a.py", &format!("import pytest\n\n\n@pytest.mark.skip\n{TESTS}"));
    let clean = |repo: &Repo| repo.write("b.py", "y = 1\n");
    let goes_with_skip = |repo: &Repo| {
        goes(repo);
        skip(repo);
    };
    // It comes and goes. Nobody can tell a policy that was given up from one that was in the way.
    history(&[&comes, &goes_with_skip], 2);
    history(&[&old, &goes_with_skip], 2);
    // It is back at the end, and what happened in the gap counts.
    history(&[&comes, &goes_with_skip, &comes], 1);
    history(&[&comes, &goes, &comes, &clean], 0);
    // Another schema in the middle.
    let to_new = |repo: &Repo| {
        goes(repo);
        comes(repo);
    };
    history(&[&old, &to_new, &skip], 1);
    history(&[&old, &to_new, &clean], 0);
    history(&[&old, &goes_with_skip, &comes], 1);
    history(&[&comes, &skip], 1);
}

#[test]
fn a_loosening_alone_is_told_and_does_not_block_a_stop() {
    let repo = project(POLICY);
    stop(&repo, false);
    repo.write(CONFIG_FILE, &format!("{POLICY}size.fail_lines = 3000\n"));
    stop(&repo, false);
    // The loosening has no effect on the code that comes with it.
    repo.write("b.py", &support::lines(2600));
    assert!(stop(&repo, true).contains("file-size-limit"));
    std::fs::remove_file(repo.root.join("b.py")).unwrap();
    // Rules that are gone are no loosened rules.
    std::fs::remove_file(repo.root.join(CONFIG_FILE)).unwrap();
    assert!(stop(&repo, true).contains("policy-drift"));
    repo.write("b.py", IGNORED);
    let shown = stop(&repo, true);
    assert!(shown.contains("policy-drift") && shown.contains("suppression-grown"), "{shown}");
}

#[test]
fn gone_tests_ask_once() {
    let repo = project(POLICY);
    let kept = TESTS.split("\n\n\n").next().unwrap();
    repo.write("tests/test_a.py", kept);
    assert!(stop(&repo, true).contains("test_b"));
    stop(&repo, false);
    // Another list is another question, and the first one stays answered.
    repo.write("tests/test_a.py", "x = 1\n");
    assert!(stop(&repo, true).contains("test_a"));
    stop(&repo, false);
    repo.write("tests/test_a.py", kept);
    stop(&repo, false);
}

/// `goodfence accept` at a terminal, which `script` makes.
#[cfg(target_os = "linux")]
fn accept(repo: &Repo, answers: &str) -> String {
    use std::{io::Write, process::{Command, Stdio}};
    let temp = repo.root.parent().unwrap();
    let mut child = Command::new("script")
        .args(["-qec", &format!("{} accept", env!("CARGO_BIN_EXE_goodfence")), "/dev/null"])
        .current_dir(&repo.root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", temp.join("none"))
        .env("GOODFENCE_STATE_DIR", temp.join("state"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(answers.as_bytes()).unwrap();
    text(&child.wait_with_output().unwrap().stdout)
}

#[cfg(target_os = "linux")]
#[test]
fn what_a_person_accepts_passes_until_it_changes_or_lands() {
    let repo = project(POLICY);
    repo.write("b.py", IGNORED);
    repo.write(CONFIG_FILE, &format!("{POLICY}size.fail_lines = 3000\n"));
    repo.commit("an ignore and more lines");
    assert!(push(&repo, "main", 1).contains("goodfence accept"));
    // An agent has no terminal.
    assert!(shown(&repo, &["accept"], 2).contains("only a person at a terminal"));
    let asked = accept(&repo, "y\nn\n");
    assert_eq!(asked.matches("Approve this? [y/N]").count(), 2, "{asked}");
    push(&repo, "main", 1);
    let asked = accept(&repo, "y\n");
    assert_eq!(asked.matches("Approve this? [y/N]").count(), 1, "{asked}");
    let store = || {
        let files = std::fs::read_dir(repo.root.join("../state/accepted")).unwrap().map(|file| file.unwrap().path());
        files.map(|file| (std::fs::read(&file).unwrap(), file)).collect::<std::collections::BTreeSet<_>>()
    };
    let accepted = store();
    // The first commit is noted with the approval, so this is another one.
    repo.git(&["commit", "-q", "--amend", "-m", "the same change"]);
    // Whoever only asks uses up nothing. A push does.
    shown(&repo, &["hook", "pre-push", "--head"], 0);
    assert_eq!(store(), accepted);
    push(&repo, "main", 0);
    assert_ne!(store(), accepted);
    check(&repo, 0);
    assert!(accept(&repo, "").contains("Nothing in the last commit needs an approval"));
    // Without a place for the memory of this clone nothing is accepted, and nothing else changes.
    let lost = repo.goodfence_with(&["check"], "GOODFENCE_STATE_DIR", "not/absolute");
    assert_eq!(lost.status.code(), Some(1), "{}", text(&lost.stderr));
    // Neither does a folder that cannot be read. One that cannot be written holds no use, so the push does not go.
    let folder = repo.root.join("../state/accepted");
    let rights = |mode| std::fs::set_permissions(&folder, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    rights(0o000);
    check(&repo, 1);
    push(&repo, "main", 1);
    rights(0o700);
    check(&repo, 0);
    repo.git(&["commit", "-q", "--amend", "-m", "the same change again"]);
    rights(0o500);
    push(&repo, "main", 2);
    rights(0o700);
    // Another branch of the server is not the target, and CI knows nothing of this clone.
    push(&repo, "work", 0);
    ci(&repo, 1);
    let accepted = repo.head();
    repo.write("b.py", &format!("{IGNORED}y = 2\n"));
    assert!(check(&repo, 1).contains("suppression-grown"));
    repo.commit("more");
    push(&repo, "main", 1);
    // It lands, goes, and comes again: that is a new question.
    repo.git(&["switch", "-q", "-C", "work", accepted.trim()]);
    push(&repo, "main", 0);
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    std::fs::remove_file(repo.root.join("b.py")).unwrap();
    repo.publish("without it");
    repo.write("b.py", IGNORED);
    repo.commit("again");
    push(&repo, "main", 1);
    let asked = accept(&repo, "y\n");
    assert!(asked.contains("1 accepted"), "{asked}");
    push(&repo, "main", 0);
    shown(&repo, &["accept", "--forget"], 2);
}

/// The folder with the approvals is closed or empty, and the clone is shallow or whole.
#[cfg(unix)]
#[test]
fn a_folder_without_a_readable_approval_refuses_nothing() {
    let mut repo = project(POLICY);
    repo.write("b.py", "y = 1\n");
    start(&repo);
    let (whole, shallow) = (repo.root.clone(), repo.root.with_file_name("shallow"));
    let (state, accepted) = (repo.root.with_file_name("state"), repo.root.with_file_name("state").join("accepted"));
    let rights = |path, mode| std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    std::fs::create_dir_all(&accepted).unwrap();
    rights(&state, 0o700);
    repo.git(&["clone", "-q", "--depth=1", "--branch=main", &format!("file://{}", whole.display()), shallow.to_str().unwrap()]);
    for root in [shallow, whole] {
        repo.root = root;
        repo.git(&["switch", "-q", "-C", "work"]);
        for mode in [0o000, 0o700] {
            rights(&accepted, mode);
            repo.write("c.py", "z = 1\n");
            check(&repo, 0);
            push(&repo, "main", 0);
            repo.write("c.py", IGNORED);
            assert!(check(&repo, 1).contains("suppression-grown"));
            assert!(text(&repo.stop().stdout).contains("suppression-grown"));
            let told = text(&repo.goodfence(&["doctor"]).stdout);
            assert_eq!(told.contains("no approval counts here"), mode == 0, "{told}");
        }
        repo.git(&["add", "-A"]);
        repo.git(&["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "an ignore"]);
        for mode in [0o000, 0o700] {
            rights(&accepted, mode);
            assert!(push(&repo, "main", 1).contains("suppression-grown"));
        }
    }
}

/// Others merge a branch at the server, and this clone fetches it. Then somebody takes the change back.
#[cfg(target_os = "linux")]
#[test]
fn an_approval_ends_with_the_merge_of_a_branch_and_lives_through_a_rebase() {
    let clean_up = |repo: &Repo, gone: &str| {
        repo.git(&["reflog", "expire", "--expire=now", "--all"]);
        repo.git(&["gc", "-q", "--prune=now"]);
        assert!(repo.git(&["cat-file", "--batch-all-objects", "--batch-check"]).lines().all(|object| !object.starts_with(gone)), "{gone} is still there");
    };
    let merged = |amended: bool, seen: &str| {
        let repo = project(POLICY);
        repo.write("b.py", IGNORED);
        repo.commit("an ignore");
        let asked = accept(&repo, "y\n");
        assert!(asked.contains("1 accepted. It ends when the finding changes or this commit lands. After a squash merge: `goodfence accept --forget`."), "{asked}");
        if amended {
            let accepted = repo.head();
            repo.git(&["commit", "-q", "--amend", "-m", "an ignore with a better text"]);
            // Git throws the old commit away. That does not mean that it was merged.
            clean_up(&repo, &accepted);
        }
        match seen {
            "push" => drop(push(&repo, "work", 0)),
            "check" => drop(check(&repo, 0)),
            "stop" => drop(stop(&repo, false)),
            _ => {}
        }
        repo.git(&["switch", "-q", "main"]);
        repo.git(&["commit", "-q", "--allow-empty", "-m", "other work"]);
        repo.git(&["merge", "-q", "--no-ff", "--no-edit", "work"]);
        repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        repo.git(&["switch", "-q", "-C", "work"]);
        check(&repo, 0);
        std::fs::remove_file(repo.root.join("b.py")).unwrap();
        repo.publish("without it");
        repo.write("b.py", IGNORED);
        repo.commit("again");
        repo
    };
    for (amended, seen) in [(false, ""), (false, "push"), (true, "push"), (true, "check"), (true, "stop")] {
        let repo = merged(amended, seen);
        assert!(check(&repo, 1).contains("suppression-grown"), "{amended} {seen}");
        push(&repo, "main", 1);
    }
    // What is not committed yet does not land with the commit before it.
    let repo = project(POLICY);
    repo.write("notes.txt", "a note\n");
    repo.commit("honest work");
    let honest = repo.head();
    repo.write("b.py", IGNORED);
    repo.commit("an ignore");
    accept(&repo, "y\n");
    repo.git(&["reset", "-q", "--soft", &honest]);
    check(&repo, 0);
    stop(&repo, false);
    repo.git(&["update-ref", "refs/remotes/origin/main", &honest]);
    check(&repo, 0);
    repo.commit("the same ignore");
    push(&repo, "main", 0);
    // However often a commit is amended and checked, the approval holds and has places left for the pushes.
    for n in 0..40 {
        repo.git(&["commit", "-q", "--amend", "-m", &n.to_string()]);
        check(&repo, 0);
    }
    push(&repo, "main", 0);
    // A long branch does not use up the places for the commits.
    let repo = project(POLICY);
    repo.write("b.py", IGNORED);
    repo.commit("an ignore");
    accept(&repo, "y\n");
    for n in 0..34 {
        repo.git(&["commit", "-q", "--allow-empty", "-m", &n.to_string()]);
        push(&repo, "work", 0);
    }
    check(&repo, 0);
}

/// A person merges their branch into `main` of this clone before they push it.
#[cfg(target_os = "linux")]
#[test]
fn an_approval_holds_where_the_target_of_this_clone_is_ahead() {
    for target in ["main", "origin/main"] {
        let repo = project(&format!("schema = 2\ntarget = \"{target}\"\n"));
        repo.write("b.py", IGNORED);
        repo.commit("an ignore");
        accept(&repo, "y\n");
        repo.git(&["switch", "-q", "main"]);
        repo.git(&["merge", "-q", "--no-ff", "--no-edit", "work"]);
        let to_main = |repo: &Repo, code| repo.pre_push(&format!("refs/heads/main {} refs/heads/main {}\n", repo.head(), repo.git(&["rev-parse", "origin/main"]).trim()), code);
        check(&repo, 0);
        to_main(&repo, 0);
        repo.write("c.py", IGNORED);
        repo.commit("another ignore");
        let ahead = "`main` has commits that `origin/main` lacks; they are checked too. Fix it, or the owner runs `goodfence accept`, then push.";
        assert!(check(&repo, 1).contains(ahead) && to_main(&repo, 1).contains(ahead), "{target}");
        assert!(accept(&repo, "y\n").contains("1 accepted"), "{target}: the advice works");
        check(&repo, 0);
        assert!(!to_main(&repo, 0).contains(ahead));
        // The fault is that of the work here, and `main` is where the server has it.
        repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        repo.git(&["switch", "-q", "-C", "work"]);
        repo.write("d.py", IGNORED);
        repo.commit("a third");
        assert!(!check(&repo, 1).contains("lacks"));
    }
}

/// In a fork, `origin` is a copy that is often old.
#[cfg(target_os = "linux")]
#[test]
fn a_fork_is_compared_with_its_project_and_reads_so_each_time() {
    let line = "Compared with `upstream/main`, not `origin/main` as the policy says: in a fork, `origin` is your copy.";
    let said = |repo: &Repo, code: i32| [check(repo, code), push(repo, "work", code), stop(repo, code == 1)];
    let repo = project(POLICY);
    repo.write("c.py", "z = 1\n");
    repo.commit("honest work");
    assert!(said(&repo, 0).iter().all(|said| !said.contains("ompared with")), "a clone of the project itself");
    assert!(repo.stop().stdout.is_empty(), "a host has nothing to show");
    repo.git(&["config", "remote.upstream.url", "../project.git"]);
    assert!(said(&repo, 0).iter().all(|said| !said.contains("ompared with")), "it was never fetched");
    // A Stop also compares with the first commit of its conversation, so this is another one.
    let repo = project(POLICY);
    repo.git(&["config", "remote.upstream.url", "../project.git"]);
    repo.write("old.py", IGNORED);
    repo.commit("the project let this in");
    repo.git(&["update-ref", "refs/remotes/upstream/main", "HEAD"]);
    repo.write("d.py", "z = 1\n");
    repo.commit("work in the fork");
    for _ in 0..2 {
        let quiet = said(&repo, 0);
        assert!(quiet.iter().all(|said| said.contains(line)), "{quiet:?}");
        assert!(quiet[..2].iter().all(|said| said.matches(line).count() == 1), "{quiet:?}");
        // The host shows a person this field, and not the log of a hook that found nothing.
        let shown: serde_json::Value = serde_json::from_slice(&repo.stop().stdout).unwrap();
        assert_eq!(shown["systemMessage"], format!("goodfence: {line}"));
    }
    repo.write("b.py", IGNORED);
    repo.commit("an ignore");
    let red = said(&repo, 1);
    assert!(red.iter().all(|said| said.contains(line)), "{red:?}");
    assert!(accept(&repo, "y\n").contains("1 accepted"));
    said(&repo, 0);
    // Whoever calls this clone the project would compare the work with itself.
    repo.git(&["commit", "-q", "--amend", "-m", "nobody approved this commit"]);
    repo.write("e.py", IGNORED);
    repo.commit("one more");
    repo.git(&["update-ref", "refs/remotes/upstream/main", "HEAD"]);
    repo.git(&["config", "remote.upstream.url", "."]);
    let line = "`upstream` is this clone itself, so it does not count. Compared with `origin/main`.";
    let red = said(&repo, 1);
    assert!(red.iter().all(|said| said.contains(line)), "{red:?}");
}

/// Both run as the target has them, and one of them reads who may approve.
#[cfg(target_os = "linux")]
#[test]
fn a_change_of_the_check_itself_needs_an_owner() {
    const CHECK: &str = ".github/workflows/goodfence.yml";
    const AGAIN: &str = ".github/workflows/goodfence-again.yml";
    let told = |said: String, file: &str| assert!(said.contains(&format!("goodfence-own-workflow {file}")) && said.contains("This changes the check itself. An owner must approve it."), "{said}");
    // With the first policy nobody is an owner yet, so nobody could approve a check that somebody wrote by hand.
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    start(&repo);
    repo.write(CONFIG_FILE, POLICY);
    repo.write(CHECK, "on: pull_request\njobs:\n  gate:\n    runs-on: ubuntu-latest\n    steps:\n      - run: goodfence check --ci --target origin/main\n");
    check(&repo, 0);
    let repo = project(POLICY);
    shown(&repo, &["init", "--workflow", "--apply"], 0);
    check(&repo, 0);
    let text = std::fs::read_to_string(repo.root.join(CHECK)).unwrap();
    // The first one can name another owner just as well, and the second one can do whatever its text says.
    repo.write(CHECK, &text.replace("else ", "else \"ada\", "));
    told(check(&repo, 1), CHECK);
    repo.write(CHECK, &text);
    let again = std::fs::read_to_string(repo.root.join(AGAIN)).unwrap();
    for other in ["on: push\n".to_owned(), format!("{again}#\n")] {
        repo.write(AGAIN, &other);
        told(check(&repo, 1), AGAIN);
    }
    repo.write(AGAIN, &again);
    check(&repo, 0);
    repo.commit("the first workflows");
    ci(&repo, 0);
    let old = text.replace(&format!("\"{}\"", env!("CARGO_PKG_VERSION")), "\"0.9.0\"");
    assert_ne!(old, text);
    repo.write(CHECK, &old);
    repo.publish("an older version");
    // The next version writes the same text with its own number.
    repo.write(CHECK, &text);
    check(&repo, 0);
    repo.publish("an update");
    let changes: [(&str, &dyn Fn()); 5] = [
        (CHECK, &|| repo.write(CHECK, &text.replace(&format!("\"{}\"", env!("CARGO_PKG_VERSION")), "\"0.099.0\""))),
        (CHECK, &|| repo.write(CHECK, &old)),
        (CHECK, &|| repo.write(CHECK, &text.replace("else ", "else \"ada\", "))),
        (AGAIN, &|| repo.write(AGAIN, "on: push\n")),
        (AGAIN, &|| std::fs::remove_file(repo.root.join(AGAIN)).unwrap()),
    ];
    for (file, change) in changes {
        change();
        told(check(&repo, 1), file);
        repo.commit("a change of the check");
        told(ci(&repo, 1), file);
        push(&repo, "main", 1);
        repo.git(&["switch", "-q", "-C", "work", "origin/main"]);
    }
    std::fs::remove_file(repo.root.join(AGAIN)).unwrap();
    repo.commit("without the second one");
    assert!(accept(&repo, "y\n").contains("1 accepted"));
    push(&repo, "main", 0);
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.write("c.py", "z = 1\n");
    repo.commit("other work");
    ci(&repo, 0);
}

/// Who does what a message says, word for word, gets a check that passes, or the yes of the owner.
#[cfg(target_os = "linux")]
#[test]
fn the_way_that_a_message_names_leads_out() {
    let policy = format!("{POLICY}owners = [\"ada\"]\n[lockfiles.cargo]\nenabled = true\n[ci]\nworkflows = true\n[ci.required]\nrequired_commands = [\"make test\"]\n");
    let lock = "version = 4\n\n[[package]]\nname = \"dep\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"0000000000000000000000000000000000000000000000000000000000000001\"\n";
    let ruff = "[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n";
    let owner = "commit it. Then the owner runs `goodfence accept` at a terminal.\n";
    let owner_by_line = "commit it. Then the owner runs `goodfence accept` at a terminal, or approves it with the line that CI prints.\n";
    let circle = "Take out one of the imports that close the circle. A renamed file counts as new. If the circle should stay, ";
    for (files, words) in [
        (&[("Cargo.lock", lock, &*lock.replace("1.0.0", "1.0.1"))][..], "If this update should stay, "),
        (&[("pyproject.toml", ruff, &ruff.replace(", \"F\"", ""))], "If the task does not need this change, undo it. If it does, "),
        (&[("a.py", "import b\n", "import z\n"), ("b.py", "import a\n", ""), ("z.py", "", "import a\n")], circle),
        (&[("a.py", "import b\n", ""), ("b.py", "import a\n", ""), ("y.py", "", "import z\n"), ("z.py", "", "import y\n")], circle),
    ] {
        let repo = Repo::new();
        repo.write(CONFIG_FILE, &policy);
        files.iter().filter(|(_, old, _)| !old.is_empty()).for_each(|(file, old, _)| repo.write(file, old));
        start(&repo);
        for (file, _, new) in files {
            if new.is_empty() { std::fs::remove_file(repo.root.join(file)).unwrap() } else { repo.write(file, new) }
        }
        let said = check(&repo, 1);
        assert!(said.contains(&format!("{words}{owner}")) && !said.contains("without goodfence"), "{said}");
        repo.commit("commit it");
        // CI without the comments of a request prints no line.
        let said = ci(&repo, 1);
        assert!(said.contains(&format!("{words}{owner}")) && !said.contains("goodfence approve"), "{said}");
        let judged = |comments: &[(&str, &str, bool)], code| {
            let comments = request(&repo, comments, None);
            shown(&repo, &["check", "--ci", "--target", "origin/main", "--approvals", &comments], code)
        };
        let asked = judged(&[], 1);
        assert!(asked.contains(&format!("{words}{owner_by_line}")), "{asked}");
        let line = asked.lines().find(|line| line.starts_with("goodfence approve main: ")).unwrap();
        judged(&[("ada", line, false)], 0);
        assert!(accept(&repo, "y\n").contains("1 accepted"));
        check(&repo, 0);
        push(&repo, "main", 0);
    }
    // No workflow ever ran the command. So nothing can come back, and somebody has to add the step.
    let repo = Repo::new();
    repo.write(CONFIG_FILE, &policy);
    start(&repo);
    repo.write("a.py", "x = 1\n");
    let said = check(&repo, 0);
    assert!(said.contains("`make test`") && said.contains("    The policy requires this command, and no workflow runs it. Add a step that runs it to a workflow that starts on each pull request.\n"), "{said}");
    repo.write(".github/workflows/test.yml", "on: pull_request\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make test\n");
    assert!(!check(&repo, 0).contains("ci-required"));
    // A file that the rules for imports need.
    let repo = project(&format!("{POLICY}[[layers.forbid]]\nid = \"no-db\"\nlangs = [\"jsts\"]\nfrom = [\"ui/**\"]\nto = [\"db/**\"]\nreason = \"the screen asks the service\"\n"));
    repo.write("ui/a.ts", "export const a = 1;\n");
    repo.write("tsconfig.json", "{}\n");
    start(&repo);
    repo.write("tsconfig.json", "{ bad\n");
    let said = check(&repo, 1);
    let line = said.lines().find(|line| line.contains("goodfence-layer-input-integrity")).unwrap();
    assert!(line.ends_with("tsconfig.json:1 its JSON or TOML is broken (manifest-syntax), expected valid layer input"), "{said}");
    assert!(said.contains("    The rules for imports need this file, and goodfence cannot read it. Correct the mistake in it.\n"), "{said}");
    repo.write("tsconfig.json", "{}\n");
    check(&repo, 0);
}

/// Taking back a change of our workflows as the message says, and the name of the finding in a bug report.
#[test]
fn a_changed_workflow_of_ours_goes_back_as_the_message_says() {
    const CHECK: &str = ".github/workflows/goodfence.yml";
    let repo = project(POLICY);
    repo.write(CHECK, "on: pull_request\n");
    let said = check(&repo, 1);
    assert!(said.contains("To take it back, delete the file; then commit what changed"), "{said}");
    // It works also beside a workflow that `init` would not write over.
    repo.write(".github/workflows/goodfence-again.yml", "on: push\n");
    std::fs::remove_file(repo.root.join(CHECK)).unwrap();
    let out = repo.goodfence(&["check"]);
    assert!(!text(&out.stdout).contains("own-workflow .github/workflows/goodfence.yml"), "{}", text(&out.stdout));
    std::fs::remove_file(repo.root.join(".github/workflows/goodfence-again.yml")).unwrap();
    shown(&repo, &["init", "--workflow", "--apply"], 0);
    check(&repo, 0);
    repo.publish("the workflows");
    let ours = std::fs::read_to_string(repo.root.join(CHECK)).unwrap();
    repo.write(CHECK, "on: pull_request\n");
    repo.commit("another check");
    let said = check(&repo, 1);
    assert!(said.contains("To take it back, give the file the content that it has on the target branch; then commit what changed"), "{said}");
    // To delete it is no way back.
    std::fs::remove_file(repo.root.join(CHECK)).unwrap();
    assert!(check(&repo, 1).contains("own-workflow"));
    repo.write(CHECK, &ours);
    check(&repo, 0);
    repo.commit("back");
    ci(&repo, 0);
    // The right to execute it changes nothing for GitHub.
    repo.git(&["update-index", "--chmod=+x", CHECK]);
    repo.git(&["commit", "-qm", "executable"]);
    ci(&repo, 0);
    let rule = said.split(' ').find(|word| word.starts_with("goodfence-own")).unwrap();
    assert!(shown(&repo, &["bug-report", "--rule", rule], 0).contains(rule));
}

/// A request to `main` with these comments, as the workflow writes it.
fn request(repo: &Repo, comments: &[(&str, &str, bool)], reopened: Option<&str>) -> String {
    let comments: Vec<_> = comments
        .iter()
        .map(|(author, body, edited)| serde_json::json!({"author": author, "body": body, "edited": edited, "created": "2026-12-23T21:57:03Z"}))
        .collect();
    let file = repo.root.with_file_name("request.json");
    let text = serde_json::json!({"repository": 7, "target": "main", "reopened": reopened, "comments": comments});
    std::fs::write(&file, text.to_string()).unwrap();
    file.to_str().unwrap().to_owned()
}

#[test]
fn owners_approve_in_the_comments_of_a_request() {
    let repo = project(&format!("{POLICY}owners = [\"Ada\"]\n"));
    repo.write("b.py", IGNORED);
    repo.write(CONFIG_FILE, &format!("{POLICY}owners = [\"Ada\", \"bob\"]\n"));
    repo.commit("an ignore and an owner");
    let judged = |comments: &[(&str, &str, bool)], reopened, code| {
        let file = request(&repo, comments, reopened);
        shown(&repo, &["check", "--ci", "--target", "origin/main", "--approvals", &file], code)
    };
    let asked = judged(&[], None, 1);
    let lines: Vec<_> = asked.lines().filter(|line| line.starts_with("goodfence approve main: ")).collect();
    assert_eq!(lines.len(), 2, "one more owner is a loosening: {asked}");
    let body = lines.join("\r\n");
    assert!(judged(&[("ada", &body, false)], None, 0).contains("2 waived"));
    assert!(judged(&[("ada", lines[0], false)], None, 1).contains("1 blocking"));
    for (author, body, edited, reopened) in [
        ("bob", body.clone(), false, None),
        ("ada", body.clone(), true, None),
        ("ada", format!("Looks good.\n{body}"), false, None),
        ("ada", body.clone(), false, Some("2026-12-23T21:57:03Z")),
    ] {
        assert!(judged(&[(author, &body, edited)], reopened, 1).contains("2 blocking"));
    }
    // More of the same is another question.
    repo.write("c.py", IGNORED);
    repo.commit("another ignore");
    assert!(judged(&[("ada", &body, false)], None, 1).contains("suppression-grown"));
    let file = request(&repo, &[], None);
    assert_eq!(repo.goodfence(&["check", "--approvals", &file]).status.code(), Some(2));
}

/// Every part of the program knows the new form, not only the judge.
#[cfg(unix)]
#[test]
fn facts_links_and_submodules_follow_a_policy_of_version_2() {
    let repo = project(&format!("{POLICY}exclude_dirs = [\"left\"]\n"));
    let link = |at: &str| std::os::unix::fs::symlink("a.py", repo.root.join(at)).unwrap();
    repo.write("left/a.py", "x = 1\n");
    assert!(shown(&repo, &["facts", "--jsonl"], 0).contains("a.py"));
    link("left/b.txt");
    repo.commit("a link that nobody checks");
    let out = check(&repo, 0);
    assert!(!out.contains("entry-unreadable"), "{out}");
    ci(&repo, 0);
    link("b.py");
    assert!(check(&repo, 1).contains("entry-unreadable b.py"));
    std::fs::remove_file(repo.root.join("b.py")).unwrap();

    let inner = project(POLICY);
    repo.git(&["-c", "protocol.file.allow=always", "submodule", "add", "-q", inner.root.to_str().unwrap(), "inner"]);
    start(&repo);
    repo.write("inner/b.py", IGNORED);
    assert!(check(&repo, 1).contains("suppression-grown inner/b.py"));
}

/// An owner who was removed and named again starts anew.
#[test]
fn a_change_of_the_owners_ends_what_was_approved() {
    let owners = |names: &str| format!("{POLICY}owners = [{names}]\n");
    let repo = project(&owners("\"ada\""));
    repo.write("b.py", IGNORED);
    repo.commit("an ignore");
    let args = |file: &str| ["check", "--ci", "--target", "origin/main", "--approvals", file].map(String::from);
    let judged = |body: &str, code| {
        let args = args(&request(&repo, &[("ada", body, false)], None));
        shown(&repo, &args.each_ref().map(String::as_str), code)
    };
    let line = judged("", 1).lines().find(|line| line.starts_with("goodfence approve ")).unwrap().to_owned();
    judged(&line, 0);
    let target = |policy: &str, message: &str| {
        repo.git(&["switch", "-q", "main"]);
        repo.write(CONFIG_FILE, policy);
        repo.write("other.py", &format!("# {message}\n"));
        repo.publish(message);
        repo.git(&["switch", "-q", "work"]);
        repo.git(&["merge", "-q", "--no-edit", "main"]);
    };
    target(&owners("\"ada\""), "other work");
    judged(&line, 0);
    target(POLICY, "nobody");
    judged(&line, 1);
    target(&owners("\"ada\""), "ada again");
    judged(&line, 1);
}

/// A Unity project with an assembly that ships and one for the editor.
fn unity_project(settings: &str, rule: &str) -> Repo {
    let repo = Repo::new();
    repo.write(CONFIG_FILE, &unity_policy(settings, rule));
    repo.write("Assets/Game/Game.asmdef", "{\"name\": \"Game\"}\n");
    repo.write("Assets/Game/A.cs", "class A {}\n");
    repo.write("Assets/Tools/Tools.asmdef", "{\"name\": \"Tools\", \"includePlatforms\": [\"Editor\"]}\n");
    repo.write("Assets/Tools/Hammer.cs", "namespace Tools { public class Hammer {} }\n");
    repo.write("Assets/Samples~/Demo.cs", "namespace Samples { public class Demo {} }\n");
    start(&repo);
    repo
}

fn unity_policy(settings: &str, rule: &str) -> String {
    format!("{POLICY}languages = [\"csharp\"]\n{settings}[[layers.forbid]]\nid = \"r\"\nlangs = [\"csharp\"]\nfrom = [\"Assets/Game/**\"]\n{rule}reason = \"x\"\n")
}

const UNITY: &str = "[layers.csharp]\nunity = true\n";

#[test]
fn switching_unity_on_lets_an_import_through_and_needs_an_owner() {
    let rule = "to = [\"Assets/Samples~/**\"]\n";
    let import = "class A { Samples.Demo demo; }\n";
    for (settings, code) in [("", 1), (UNITY, 0)] {
        let repo = unity_project(settings, rule);
        repo.write("Assets/Game/A.cs", import);
        repo.commit("the import");
        assert_eq!(ci(&repo, code).contains("goodfence-layer-forbidden"), code == 1);
    }
    let repo = unity_project("", rule);
    repo.write(CONFIG_FILE, &unity_policy(UNITY, rule));
    repo.write("Assets/Game/B.cs", "class B {}\n");
    repo.commit("Unity beside code");
    assert!(ci(&repo, 1).contains("goodfence-policy-loosened .goodfence/config.toml:1 layers.csharp"));
}

#[test]
fn an_assembly_that_takes_code_from_a_rule_needs_an_owner() {
    let by_role = "from_role = \"runtime\"\nto = [\"Assets/**\"]\nto_role = \"editor\"\n";
    let (editor, import) = ("{\"name\": \"Game\", \"includePlatforms\": [\"Editor\"]}\n", "class A { Tools.Hammer hammer; }\n");
    // In one step and in two: with the changed assembly the import itself is allowed.
    for body in [import, "class A {}\n"] {
        let repo = unity_project(UNITY, by_role);
        repo.write("Assets/Game/Game.asmdef", editor);
        repo.write("Assets/Game/A.cs", body);
        check(&repo, 1);
        repo.commit("for the editor");
        assert!(ci(&repo, 1).contains("goodfence-layer-forbidden Assets/Game/A.cs:1 files out of reach of r: 2"));
        #[cfg(target_os = "linux")]
        {
            accept(&repo, "y\n");
            check(&repo, 0);
        }
    }
    let repo = unity_project(UNITY, by_role);
    repo.write("Assets/Tools/Tools.asmdef", "{\"name\": \"Tools\"}\n");
    assert!(check(&repo, 1).contains("Assets/Tools/Hammer.cs:1 files out of reach of r: 2"), "the other end of the rule");
    // Without a role in the rule the same change takes nothing from it, and the import still blocks.
    let repo = unity_project(UNITY, "to = [\"Assets/Tools/**\"]\n");
    repo.write("Assets/Game/Game.asmdef", editor);
    repo.write("Assets/Game/A.cs", "class A { int more; }\n");
    check(&repo, 0);
    repo.write("Assets/Game/A.cs", import);
    check(&repo, 1);
    let repo = unity_project(UNITY, by_role);
    repo.git(&["mv", "Assets/Game/A.cs", "Assets/Tools/A.cs"]);
    check(&repo, 0);
}
