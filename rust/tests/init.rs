#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! `goodfence init` as a person or an agent runs it.

#[path = "support/repo.rs"]
mod support;

use std::fs;
use support::{ANCHORS, Repo, lines, text};

/// Code with one suppression, one skipped test, one file over the limit and one workflow that cannot be read.
fn unattached() -> Repo {
    let repo = Repo::new();
    repo.write("big.py", &lines(2600));
    repo.write("small.py", "import os  # noqa: F401\n");
    repo.write("tests/test_a.py", "import pytest\n\n\n@pytest.mark.skip\ndef test_a():\n    assert 1 + 1 == 2\n\n\ndef test_b():\n    assert abs(-1) == 1\n");
    repo.write(".github/workflows/odd.yml", ANCHORS);
    repo.publish("old code");
    repo
}

/// What the work tree holds beside `.git`, to see that a refusal or a preview changed nothing.
fn policy_files(repo: &Repo) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(repo.root.join(".goodfence"))
        .map(|dir| dir.map(|e| e.unwrap().file_name().into_string().unwrap()).collect())
        .unwrap_or_default();
    names.sort();
    names
}

fn init(repo: &Repo, args: &[&str], code: i32) -> String {
    let out = repo.goodfence(&[&["init"], args].concat());
    let shown = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(code), "{args:?}: {shown}");
    shown
}

fn refused(repo: &Repo, args: &[&str], reason: &str) {
    let before = policy_files(repo);
    let out = init(repo, args, 2);
    assert!(out.contains(reason), "expected {reason:?} in {out}");
    assert_eq!(policy_files(repo), before);
}

const ALL: [&str; 2] = [".gitattributes", "config.toml"];

#[test]
fn the_preview_shows_what_is_there_and_writes_nothing() {
    let repo = unattached();
    let out = init(&repo, &["--target", "origin/main"], 0);
    for part in [
        "preview, nothing is written",
        "Protected branch: origin/main",
        "muted lint warnings       1\n",
        "skipped tests             1\n",
        "files over 2500   lines   1\n      big.py (2600 lines)",
        "workflows not checked     1\n      .github/workflows/odd.yml (it uses YAML anchors)",
        "What would block today: nothing",
        "goodfence init --target origin/main --apply",
    ] {
        assert!(out.contains(part), "expected {part:?} in {out}");
    }
    assert!(policy_files(&repo).is_empty());
    assert_eq!(repo.git(&["status", "--porcelain"]), "");
}

#[test]
fn old_code_passes_from_the_first_policy_on_and_growth_blocks() {
    let repo = unattached();
    repo.git(&["switch", "-q", "-c", "add-goodfence"]);
    let out = init(&repo, &["--apply"], 0);
    assert!(out.contains("git push -u origin add-goodfence") && !out.contains("git switch -c"), "{out}");
    assert_eq!(policy_files(&repo), ALL);
    // The policy is judged like any other change, before and after the commit.
    let passes = |args: &[&str]| {
        let out = repo.goodfence(args);
        assert!(out.status.success(), "{args:?}: {}{}", text(&out.stdout), text(&out.stderr));
    };
    passes(&["check"]);
    repo.commit("the policy");
    passes(&["check", "--ci", "--target", "origin/main"]);
    repo.git(&["switch", "-q", "main"]);
    repo.git(&["merge", "-q", "add-goodfence"]);
    repo.git(&["update-ref", "refs/remotes/origin/main", "main"]);
    repo.git(&["switch", "-q", "-c", "work"]);

    repo.write("other.py", "x = 1\n");
    repo.check(0);
    repo.write("big.py", &lines(2601));
    assert!(repo.check(0).contains("this file was too long before and grew by 1 line;"));
    repo.write("big.py", &lines(4000));
    assert!(repo.check(1).contains("goodfence-file-size-limit"));
    repo.write("other.py", "import sys  # noqa: F401\n");
    assert!(repo.check(1).contains("goodfence-suppression-grown"));
}

#[test]
fn the_steps_after_it_fit_the_branch() {
    let repo = unattached();
    let out = init(&repo, &["--apply"], 0);
    assert!(out.contains("  git switch -c add-goodfence\n  git add .goodfence\n  git commit -m \"Add the goodfence policy\"\n"), "{out}");
    assert!(out.contains("not in force yet") && out.contains("goodfence setup --apply"), "{out}");
    // Windows PowerShell has no `&&`.
    assert!(!out.contains("&&") && !out.contains("uv tool"), "{out}");
}

#[test]
fn changes_that_are_not_committed_are_named() {
    let repo = unattached();
    repo.write("small.py", "x = 2\n");
    refused(&repo, &["--apply"], "\n      small.py");
    repo.git(&["add", "small.py"]);
    refused(&repo, &["--apply"], "\n      small.py");
    repo.git(&["commit", "-q", "-m", "small"]);
    repo.write("new.py", "x = 2\n");
    refused(&repo, &["--apply"], "\n      new.py");
    fs::remove_file(repo.root.join("new.py")).unwrap();
    // The program itself may lie in the folder: nothing measures it.
    repo.write("goodfence.exe", "MZ");
    init(&repo, &["--apply"], 0);
}

#[test]
fn a_policy_that_exists_is_never_replaced() {
    let repo = unattached();
    let old = repo.git(&["rev-parse", "HEAD"]);
    init(&repo, &["--apply"], 0);
    refused(&repo, &["--apply"], "config.toml exists already, and init never replaces it");
    repo.publish("the policy");
    refused(&repo, &["--apply"], "there is a policy already");
    refused(&repo, &["--force"], "init never replaces a policy");

    // The work tree without it, a commit without it, an older branch, and another target.
    fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
    refused(&repo, &["--apply"], "there is a policy already");
    repo.git(&["switch", "-q", "-c", "away"]);
    repo.commit("without the policy");
    refused(&repo, &["--apply"], "there is a policy already, in `origin/main`");
    repo.git(&["branch", "old", old.trim()]);
    repo.git(&["switch", "-q", "old"]);
    refused(&repo, &["--apply", "--target", "old"], "there is a policy already, in `main`");
    // The same when only the server's branch still has it, packed and with another name.
    repo.git(&["update-ref", "refs/remotes/origin/develop", "origin/main"]);
    repo.git(&["update-ref", "refs/remotes/origin/main", old.trim()]);
    repo.git(&["branch", "-q", "-D", "main", "away"]);
    refused(&repo, &["--apply"], "there is a policy already, in `origin/develop`");
    repo.git(&["pack-refs", "--all"]);
    refused(&repo, &["--apply"], "there is a policy already, in `origin/develop`");
}

#[test]
fn a_policy_of_this_clone_alone_is_not_replaced_either() {
    let repo = unattached();
    let exclude = repo.root.join(".git/info/exclude");
    fs::create_dir_all(exclude.parent().unwrap()).unwrap();
    fs::write(&exclude, "/.goodfence/\n").unwrap();
    refused(&repo, &["--apply"], "`.git/info/exclude`");
    fs::write(&exclude, "").unwrap();
    fs::write(repo.root.join(".git/goodfence-policy-pin.json"), "{}").unwrap();
    refused(&repo, &["--apply"], "local goodfence policy");
}

#[test]
fn the_branch_on_the_server_is_preferred_and_the_own_branch_gets_a_warning() {
    let repo = unattached();
    let warning = "WARNING: the protected branch `main` is the one that is checked out";
    assert!(!init(&repo, &[], 0).contains(warning));
    let out = init(&repo, &["--target", "main"], 0);
    assert!(out.contains("Protected branch: main") && out.contains(warning) && out.contains("--target origin/main"), "{out}");
    repo.git(&["branch", "side"]);
    let out = init(&repo, &["--target", "side"], 0);
    assert!(out.contains("`side` is only in this clone") && out.contains("--target origin/main"), "{out}");
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    assert!(init(&repo, &[], 0).contains(warning));
    repo.git(&["switch", "-q", "-c", "work"]);
    let out = init(&repo, &["--apply"], 0);
    assert!(!out.contains(warning) && out.contains("merge this branch into `main`"), "{out}");
}

#[test]
fn a_target_must_be_a_branch_whose_commits_are_here() {
    let repo = unattached();
    for wrong in ["nothing", "HEAD", "../x", "origin/\"x"] {
        refused(&repo, &["--target", wrong], "there is no branch");
    }
    let oid = repo.git(&["rev-parse", "HEAD"]);
    refused(&repo, &["--target", oid.trim()], "there is no branch");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("small.py", "x = 5\n");
    repo.git(&["switch", "-q", "main"]);
    repo.publish("a commit that the branch lacks");
    repo.git(&["switch", "-q", "work"]);
    repo.git(&["branch", "-q", "-f", "behind", "main~1"]);
    repo.git(&["switch", "-q", "behind"]);
    refused(&repo, &["--apply"], "`origin/main` has commits that are not here");
}

#[test]
fn line_ends_of_windows_change_neither_the_answer_nor_the_policy() {
    let repo = unattached();
    let numbers = |out: String| out.split("Created:").next().unwrap().split("This is there today").nth(1).unwrap().to_owned();
    let here = numbers(init(&repo, &["--target", "origin/main", "--apply"], 0));
    let expected = fs::read(repo.root.join(".goodfence/config.toml")).unwrap();
    fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
    let clone = repo.clone_with("core.autocrlf=true");
    assert!(fs::read(clone.root.join("small.py")).unwrap().ends_with(b"\r\n"));
    assert_eq!(numbers(init(&clone, &["--target", "origin/main", "--apply"], 0)), here);
    assert_eq!(fs::read(clone.root.join(".goodfence/config.toml")).unwrap(), expected);
}

#[test]
fn an_interrupted_run_can_be_repeated_and_own_files_stay() {
    let repo = unattached();
    init(&repo, &["--apply"], 0);
    // The rules come last.
    fs::remove_file(repo.root.join(".goodfence/config.toml")).unwrap();
    init(&repo, &["--apply"], 0);
    assert_eq!(policy_files(&repo), ALL);
    for (file, reason) in [("config.toml", "config.toml exists already"), ("baseline.toml", "baseline.toml exists already"), (".gitattributes", "other content")] {
        fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
        repo.write(&format!(".goodfence/{file}"), "languages = \"auto\"\n");
        refused(&repo, &["--apply"], reason);
    }
}

#[test]
fn it_writes_the_policy_without_numbers_and_leaves_out_four_folders() {
    let repo = unattached();
    repo.write("vendor/old.py", "import os  # noqa: F401\n");
    repo.publish("a copy of other code");
    let shown = init(&repo, &["--apply"], 0);
    assert!(shown.contains("muted lint warnings       2\n"));
    assert!(shown.contains("A deleted test is only told") && shown.contains("`removed = \"block\"`"), "{shown}");
    let config = fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap();
    assert!(config.starts_with("schema = 2\ntarget = \"origin/main\"\n"), "{config}");
    assert!(config.contains("exclude_dirs = [\".git\", \"node_modules\", \"__pycache__\", \".venv\"]\n"), "{config}");
    assert!(config.contains("[tests]\n") && config.contains("removed = \"notice\"\n"), "{config}");
    repo.publish("the policy");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("vendor/new.py", "x = 1\n");
    repo.check(0);
    repo.write("vendor/new.py", "import os  # noqa: F401\n");
    assert!(repo.check(1).contains("goodfence-suppression-grown vendor/new.py"));
}

#[cfg(unix)]
#[test]
fn links_are_named_with_what_they_hide_and_do_not_stop_it() {
    let link = |repo: &Repo, to: &str, at: &str| std::os::unix::fs::symlink(to, repo.root.join(at)).unwrap();
    let repo = unattached();
    repo.write("node_modules/x/a.js", "let a = 1;\n");
    repo.write("notes.txt", "x\n");
    repo.git(&["add", "-A"]);
    for (to, at) in [
        ("tests", "folder"), ("tests/", "slash"), (".", "top"), ("../tests", "tests/up"), ("tests/../small.py", "way.py"),
        ("node_modules/x", "left"), ("/usr/share", "abs"), ("../../far", "out"), ("nowhere", "gone"), ("notes.txt", "text"),
    ] {
        link(&repo, to, at);
    }
    repo.publish("links");
    repo.git(&["switch", "-q", "-c", "work"]);
    let out = init(&repo, &["--apply"], 0);
    let checked = "its files are checked where they are";
    let outside = "not in this repository, so nobody checks what is there";
    for (row, what) in [
        ("folder -> tests", checked), ("slash -> tests/", checked), ("top -> .", checked), ("tests/up -> ../tests", checked),
        ("way.py -> tests/../small.py", checked), ("left -> node_modules/x", "a folder that is not checked"),
        ("abs -> /usr/share", outside), ("out -> ../../far", outside), ("gone -> nowhere", outside),
    ] {
        assert!(out.contains(&format!("      {row} ({what})\n")), "{row}: {out}");
    }
    assert!(out.contains("links                     9\n") && !out.contains("text ->"), "{out}");
    assert!(out.contains("What would block today: nothing"), "{out}");
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-q", "-m", "the policy", "--", ".goodfence"]);
    let ci = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    assert!(ci.status.success(), "{}", text(&ci.stdout));
    // A link can hide no tests that were there.
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["switch", "-q", "-C", "next"]);
    fs::remove_dir_all(repo.root.join("tests")).unwrap();
    link(&repo, "/usr/share", "tests");
    assert!(repo.check(1).contains("goodfence-entry-unreadable tests"));
}

#[test]
fn the_limit_for_new_files_has_bounds() {
    let repo = unattached();
    for wrong in ["0", "1199", "100001", "many"] {
        refused(&repo, &["--fail-lines", wrong], "from 1200 to 100000");
    }
    let out = init(&repo, &["--fail-lines=5000", "--apply"], 0);
    assert!(out.contains("files over 5000   lines   0"), "{out}");
    assert!(fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap().contains("fail_lines = 5000"));
}

#[test]
fn a_folder_that_cannot_have_a_policy_says_why() {
    let repo = Repo::new();
    refused(&repo, &[], "no commit yet");
    repo.write("a.py", "x = 1\n");
    repo.publish("one");
    repo.git(&["config", "diff.external", "more"]);
    refused(&repo, &[], "diff.external");
    fs::remove_dir_all(repo.root.join(".git")).unwrap();
    refused(&repo, &[], "not in a Git repository");
}

#[test]
fn help_lists_every_command_and_sends_nobody_away_for_them() {
    let repo = Repo::new();
    let all = text(&repo.goodfence(&["--help"]).stdout);
    for name in ["init", "check", "hook", "setup", "doctor", "lease-check", "facts", "migrate", "impact", "upgrade", "skills"] {
        assert!(all.contains(&format!("\n  {name:<12} ")), "{name}: {all}");
        let out = repo.goodfence(&[name, "--help"]);
        assert_eq!(out.status.code(), Some(0), "{name}: {}", text(&out.stderr));
        let one = text(&out.stdout);
        assert!(one.contains(&format!("goodfence {name}")) && !one.contains("Python"), "{one}");
    }
    assert!(all.contains("A new repository: goodfence init") && !all.contains("uv tool"), "{all}");
    // Installers of hooks tell from this failure what a program supports.
    for name in ["unknown", "pre-push"] {
        assert_eq!(repo.goodfence(&["hook", name, "--help"]).status.code(), Some(2), "{name}");
    }
}

#[test]
fn what_is_there_already_blocks_no_change() {
    let repo = unattached();
    repo.write("ci/broken.sh", "echo 'never closed\n");
    repo.publish("a script that cannot be read");
    let out = init(&repo, &["--apply"], 0);
    assert!(out.contains("What would block today: nothing"), "{out}");
    let config = fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap();
    repo.write(".goodfence/config.toml", &config.replace("languages = \"auto\"", "languages = [\"python\", \"shell\"]"));
    repo.publish("the policy");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("other.py", "x = 1\n");
    repo.check(0);
    repo.write("ci/broken.sh", "echo 'still not closed\n");
    repo.check(1);
}

#[test]
fn a_policy_in_force_is_not_sent_away() {
    let repo = unattached();
    init(&repo, &["--apply"], 0);
    repo.publish("the policy");
    let out = init(&repo, &[], 2);
    assert!(out.contains("and it is in force; run `goodfence check`") && !out.contains("deletes"), "{out}");
}

#[test]
fn the_preview_judges_the_whole_branch_as_ci_will() {
    let repo = unattached();
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("new.py", &lines(2501).replace('v', "w"));
    repo.write("small.py", "import os  # noqa: F401\nx = 1\n");
    repo.commit("a new file that is too long");
    let out = init(&repo, &["--apply"], 0);
    assert!(out.contains("WARNING: 1 thing(s) would block") && out.contains("new.py:1") && !out.contains("big.py:1"), "{out}");
    repo.commit("the policy");
    let ci = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    assert_eq!(ci.status.code(), Some(1), "{}", text(&ci.stdout));
}

#[test]
fn a_file_that_git_would_leave_out_is_named() {
    for (file, rule) in [(".gitignore", "config.toml\n"), (".gitignore", ".goodfence/.*\n"), (".git/info/exclude", "/.goodfence/*.toml\n")] {
        let repo = unattached();
        repo.write(file, rule);
        if file == ".gitignore" {
            repo.publish("a rule");
        }
        refused(&repo, &["--apply"], if rule.contains(".*") { ".goodfence/.gitattributes" } else { ".goodfence/config.toml" });
    }
    let repo = unattached();
    repo.write(".gitignore", "*.toml\n!.goodfence/*.toml\n");
    repo.publish("an exception");
    init(&repo, &["--apply"], 0);
}

#[test]
fn another_file_in_the_folder_is_no_policy() {
    let repo = unattached();
    repo.write(".goodfence/README", "soon\n");
    repo.publish("a note");
    repo.git(&["switch", "-q", "-c", "add-goodfence"]);
    init(&repo, &["--apply"], 0);
    assert_eq!(repo.check(0).matches("HARD FAIL").count(), 0);
    assert!(repo.root.join(".goodfence/README").exists());
}

#[test]
fn the_steps_work_from_a_subfolder() {
    let repo = unattached();
    repo.write("sub folder/a.py", "x = 1\n");
    repo.publish("a folder");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_goodfence")).args(["init"]).current_dir(repo.root.join("sub folder")).output().unwrap();
    let out = text(&out.stdout);
    assert!(out.contains("goodfence init --apply"), "{out}");
    let shown = init(&repo, &["--root", "sub folder", "--apply"], 0);
    assert!(!shown.contains("  cd "), "{shown}");
    fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_goodfence")).args(["init", "--apply"]).current_dir(repo.root.join("sub folder")).output().unwrap();
    let out = text(&out.stdout);
    assert!(out.contains(&format!("  cd {}\n", repo.root.display())), "{out}");
}

#[test]
fn a_branch_that_cannot_be_read_is_a_refusal() {
    let repo = unattached();
    let head = repo.git(&["rev-parse", "HEAD"]);
    let deep = "d/".repeat(40) + "end";
    init(&repo, &["--apply"], 0);
    repo.git(&["switch", "-q", "-c", &deep]);
    repo.commit("a policy on a branch far down");
    repo.git(&["switch", "-q", "main"]);
    refused(&repo, &["--apply"], "there is a policy already, in `d/d/");
    repo.git(&["branch", "-q", "-D", &deep]);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let odd = repo.root.join(".git/refs/heads").join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
        if cfg!(target_os = "macos") {
            assert_eq!(fs::write(odd, &head).unwrap_err().raw_os_error(), Some(92), "this disk stores no such name");
        } else {
            fs::write(odd, &head).unwrap();
            refused(&repo, &["--apply"], "is not UTF-8; rename it");
        }
    }
    let _ = head;
}

/// Running the same command again, which helps after a change, gives no rights.
#[cfg(unix)]
#[test]
fn a_folder_without_the_right_to_open_it_is_named() {
    use std::os::unix::fs::PermissionsExt;
    let repo = unattached();
    let mode = |bits| fs::set_permissions(repo.root.join("tests"), fs::Permissions::from_mode(bits)).unwrap();
    mode(0o600);
    let out = text(&repo.goodfence(&["init"]).stderr);
    mode(0o755);
    assert!(out.contains("goodfence may not open `") && out.contains("/tests`"), "{out}");
}

#[test]
fn a_failed_write_leaves_nothing_and_the_same_command_works_again() {
    let repo = unattached();
    repo.write(".goodfence/README", "soon\n");
    repo.publish("a note");
    init(&repo, &["--fail-lines", "3000", "--target", "origin/main", "--apply"], 0);
    assert!(fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap().contains("fail_lines = 3000"));
    let left: Vec<_> = fs::read_dir(&repo.root).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n.starts_with(".goodfence-")).collect();
    assert!(left.is_empty(), "{left:?}");
    fs::remove_file(repo.root.join(".goodfence/config.toml")).unwrap();
    fs::create_dir(repo.root.join(".goodfence-init-1-1")).unwrap();
    assert!(init(&repo, &["--apply"], 0).contains("interrupted. If no other `goodfence init` runs now, delete:\n      .goodfence-init-1-1\n"));
}

#[test]
fn two_runs_at_once_leave_the_files_of_one() {
    for round in 0..8 {
        let repo = unattached();
        let results: Vec<_> = std::thread::scope(|s| {
            ["3000", "4000"].map(|n| s.spawn(|| repo.goodfence(&["init", "--fail-lines", n, "--apply"]))).map(|t| t.join().unwrap()).into()
        });
        let won: Vec<_> = results.iter().filter(|o| o.status.success()).collect();
        assert_eq!(won.len(), 1, "{round}: {results:?}");
        let limit = if results[0].status.success() { "3000" } else { "4000" };
        assert!(fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap().contains(limit), "{round}");
        assert_eq!(policy_files(&repo), ALL);
    }
}

#[test]
fn a_clone_without_all_objects_says_so() {
    let repo = unattached();
    let part = repo.root.with_file_name("part");
    repo.git(&["config", "uploadpack.allowFilter", "true"]);
    let url = format!("file://{}", repo.root.display());
    repo.git(&["clone", "-q", "--no-checkout", "--filter=tree:0", &url, part.to_str().unwrap()]);
    let out = repo.goodfence(&["init", "--root", part.to_str().unwrap()]);
    let shown = text(&out.stderr);
    assert!(out.status.code() == Some(2) && shown.contains("without `--filter`"), "{shown}");
}

#[test]
fn old_settings_without_numbers_give_way_to_a_new_policy() {
    for target_has_it in [false, true] {
        let repo = unattached();
        repo.write(".goodfence/config.toml", support::CONFIG);
        if target_has_it {
            repo.publish("only the settings");
        }
        repo.git(&["switch", "-q", "-c", "work"]);
        if !target_has_it {
            repo.commit("only the settings");
        }
        let ci = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
        assert_eq!(ci.status.code(), Some(1), "{}", text(&ci.stderr));
        assert!(text(&ci.stdout).contains("run `goodfence migrate --write`"), "{}", text(&ci.stdout));
        refused(&repo, &["--apply"], "delete the folder .goodfence/ to begin again");
        fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
        init(&repo, &["--apply"], 0);
        assert_eq!(policy_files(&repo), ALL);
        assert_eq!(repo.goodfence(&["check"]).status.code(), Some(0));
        repo.commit("a new policy");
        // The old settings left out more folders. That these are read again is for the owner to see.
        let ci = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
        assert_eq!(ci.status.code(), Some(i32::from(target_has_it)), "{}", text(&ci.stdout));
        assert_eq!(text(&ci.stdout).contains("goodfence-policy-loosened"), target_has_it);
    }
}

#[test]
fn a_branch_that_deleted_the_policy_in_force_gets_it_back() {
    let repo = unattached();
    init(&repo, &["--apply"], 0);
    repo.publish("the policy");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.git(&["rm", "-rq", ".goodfence"]);
    repo.commit("without the policy");
    refused(&repo, &["--apply"], "Bring it back here: git checkout origin/main -- .goodfence");
    repo.git(&["checkout", "-q", "origin/main", "--", ".goodfence"]);
    repo.check(0);
}

/// A policy on a branch of this clone alone was accepted by nobody, and neither was its end.
#[test]
fn a_policy_that_was_deleted_here_is_not_measured_again() {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.commit("code");
    init(&repo, &["--apply"], 0);
    repo.commit("the policy");
    let last = repo.head();
    repo.git(&["rm", "-rq", ".goodfence"]);
    repo.write("a.py", "import os  # noqa: F401\n");
    repo.commit("without the policy");
    refused(&repo, &["--apply"], &format!("git checkout {} -- .goodfence", &last[..12]));
    repo.git(&["checkout", "-q", &last, "--", "."]);
    repo.commit("as before");
    let latest = repo.head();
    repo.git(&["rm", "-rq", ".goodfence"]);
    repo.commit("without it again");
    refused(&repo, &["--apply"], &format!("git checkout {} -- .goodfence", &latest[..12]));
    // What the server accepted is over: a new one may begin there.
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    init(&repo, &["--apply"], 0);
}

#[test]
fn the_ignore_file_of_the_person_is_read_too() {
    let repo = unattached();
    let settings = repo.root.with_file_name("settings");
    let ignore = settings.join("git").join("ignore");
    fs::create_dir_all(settings.join("git")).unwrap();
    fs::write(&ignore, "config.toml\n").unwrap();
    refused(&repo, &["--apply"], &format!("{} tells Git to leave out .goodfence/config.toml", ignore.display()));
    // The rules of the repository win.
    repo.write(".gitignore", "!.goodfence/*\n");
    repo.publish("an exception");
    init(&repo, &[], 0);
    // Another file by name.
    fs::remove_file(repo.root.join(".gitignore")).unwrap();
    repo.publish("no exception");
    let own = settings.join("own");
    fs::write(&own, "config.toml\n").unwrap();
    // In a file of settings, a backslash begins an escape.
    let written = own.display().to_string().replace('\\', "\\\\");
    fs::write(repo.root.with_file_name("none"), format!("[core]\n\texcludesFile = {written}\n")).unwrap();
    refused(&repo, &["--apply"], &format!("{} tells Git to leave out .goodfence/config.toml", own.display()));
}

#[cfg(unix)]
#[test]
fn the_steps_work_in_a_folder_with_an_odd_name() {
    for odd in ["bob's repo", "my café $HOME `x`", "a;b&c", "plain"] {
        let repo = unattached();
        let home = repo.root.with_file_name(odd);
        repo.write("sub/a.py", "x = 1\n");
        repo.publish("a folder");
        fs::rename(&repo.root, &home).unwrap();
        let out = std::process::Command::new(std::env::var("GOODFENCE_TEST_BIN").unwrap_or(env!("CARGO_BIN_EXE_goodfence").into()))
            .args(["init", "--apply"])
            .current_dir(home.join("sub"))
            .output()
            .unwrap();
        let out = text(&out.stdout);
        let step = out.lines().find(|l| l.starts_with("  cd ")).unwrap_or_else(|| panic!("{out}"));
        let shell = std::process::Command::new("sh").args(["-c", &format!("{step} && pwd")]).output().unwrap();
        assert_eq!(text(&shell.stdout).trim(), home.display().to_string(), "{step}: {}", text(&shell.stderr));
        fs::rename(&home, &repo.root).unwrap();
    }
}

#[cfg(feature = "failpoints")]
#[test]
fn a_run_that_was_overtaken_leaves_the_files_of_the_other() {
    let repo = unattached();
    repo.write(".goodfence/README", "soon\n");
    repo.publish("a note");
    let slow = std::thread::scope(|s| {
        let slow = s.spawn(|| repo.goodfence_with(&["init", "--apply"], "GOODFENCE_FAILPOINT_SPEC", "init_before_link=sleep:1000"));
        while !repo.root.join(".goodfence/.gitattributes").exists() {
            assert!(!slow.is_finished());
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        init(&repo, &["--apply"], 0);
        slow.join().unwrap()
    });
    assert_eq!(slow.status.code(), Some(0), "{}", text(&slow.stderr));
    assert_eq!(policy_files(&repo).len(), ALL.len() + 1);
}

#[test]
fn the_workflows_are_shown_and_written_only_when_asked() {
    let repo = unattached();
    let files = [".github/workflows/goodfence.yml", ".github/workflows/goodfence-again.yml"];
    let read = || files.map(|file| fs::read_to_string(repo.root.join(file)).ok());
    let shown = init(&repo, &["--workflow"], 0);
    assert!(shown.contains("nothing is written") && shown.contains("pull_request_target:") && shown.contains("issue_comment:"), "{shown}");
    assert_eq!((read(), policy_files(&repo).len()), ([None, None], 0));
    refused(&repo, &["--workflow", "--target", "origin/main"], "do not go with it");

    let done = init(&repo, &["--workflow", "--apply"], 0);
    assert!(done.contains("owners = [") && policy_files(&repo).is_empty(), "{done}");
    let [Some(check), Some(again)] = read() else { panic!("{done}") };
    assert!(shown.contains(&check) && shown.contains(&again) && check.contains(&format!("VERSION: \"{}\"", env!("CARGO_PKG_VERSION"))), "{check}");
    assert!(init(&repo, &["--workflow", "--apply"], 0).contains("are there already"));
    // One that somebody changed stops both.
    fs::remove_file(repo.root.join(files[0])).unwrap();
    repo.write(files[1], "on: push\n");
    refused(&repo, &["--workflow", "--apply"], "init never replaces it");
    assert_eq!(read(), [None, Some("on: push\n".into())]);
    // A policy that comes later says that goodfence can read them.
    repo.write(files[0], &check);
    repo.write(files[1], &again);
    repo.publish("the workflows");
    let policy = init(&repo, &["--apply"], 0);
    assert!(policy.contains("workflows not checked     1\n") && policy.contains("goodfence init --workflow"), "{policy}");
}

#[cfg(unix)]
#[test]
fn the_workflow_never_goes_through_a_link() {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    let outside = repo.root.with_file_name("outside");
    fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, repo.root.join(".github")).unwrap();
    repo.publish("a link");
    init(&repo, &["--workflow", "--apply"], 2);
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn test_files_are_not_listed_as_oversized_unless_imported_by_code() {
    let body = format!("def test_ok():\n    assert len('ok') == 2\n{}", lines(2600));
    let repo = Repo::new();
    repo.write("tests/test_big.py", &body);
    repo.publish("long test");
    let shown = init(&repo, &["--apply"], 0);
    assert!(shown.contains("files over 2500   lines   0") && !shown.contains("tests/test_big.py"), "{shown}");
    repo.publish("policy");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("tests/test_big.py", &format!("{body}{}", lines(500).replace('v', "w")));
    repo.write("tests/test_big2.py", &format!("def test_two():\n    assert len('two') == 3\n{}", lines(3000).replace('v', "z")));
    repo.commit("grow tests");
    let ci = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    assert_eq!(ci.status.code(), Some(0), "{}{}", text(&ci.stdout), text(&ci.stderr));

    // A test file imported by production code counts as code and stays listed.
    let imported = Repo::new();
    imported.write("tests/__init__.py", "");
    imported.write("tests/test_big.py", &body);
    imported.write("app.py", "from tests import test_big\nVALUE = test_big.v0\n");
    imported.publish("imported test");
    let shown = init(&imported, &[], 0);
    assert!(shown.contains("files over 2500   lines   1") && shown.contains("tests/test_big.py"), "{shown}");
    // Another test that loads a long one does not make it code.
    imported.write("tests/test_long.py", &body.replace('v', "w"));
    imported.write("tests/test_other.py", "from tests import test_long\n\n\ndef test_other():\n    assert test_long.w0 == 0\n");
    imported.write("web/tests/big.js", &format!("export const x = 1;\n{}", "x;\n".repeat(2600)));
    imported.write("web/app.js", "import { x } from './tests/big.js';\nconsole.log(x);\n");
    imported.publish("more long files");
    let shown = init(&imported, &["--apply"], 0);
    assert!(shown.contains("files over 2500   lines   2") && !shown.contains("test_long.py"), "{shown}");
    assert!(shown.contains("tests/test_big.py (") && shown.contains("web/tests/big.js ("), "{shown}");
    // The list says what the check stops.
    imported.publish("policy");
    for (path, code) in [("tests/test_big.py", 1), ("tests/test_long.py", 0)] {
        imported.git(&["switch", "-q", "-C", "work", "main"]);
        let old = fs::read_to_string(imported.root.join(path)).unwrap();
        imported.write(path, &format!("{old}{}", lines(500).replace('v', "z")));
        imported.commit("grow");
        let ci = imported.goodfence(&["check", "--ci", "--target", "origin/main"]);
        assert_eq!(ci.status.code(), Some(code), "{path}: {}{}", text(&ci.stdout), text(&ci.stderr));
    }
}

/// The branch that `attach` noted.
fn noted(repo: &Repo) -> String {
    let note = fs::read_to_string(repo.root.join(".git/goodfence-attached.json")).unwrap();
    serde_json::from_str::<serde_json::Value>(&note).unwrap()["target"].as_str().unwrap().to_owned()
}

#[test]
fn a_policy_from_a_fork_attaches_a_clone_that_names_the_server_differently() {
    for name in ["upstream", "github"] {
        let author = Repo::new();
        author.write("a.py", "x = 1\n");
        author.publish("code");
        author.git(&["remote", "add", name, "../project.git"]);
        author.git(&["update-ref", &format!("refs/remotes/{name}/main"), "HEAD"]);
        if name == "github" {
            author.git(&["remote", "remove", "origin"]);
        }
        init(&author, &["--apply"], 0);
        let config = fs::read_to_string(author.root.join(".goodfence/config.toml")).unwrap();
        assert!(config.contains(&format!("target = \"{name}/main\"")), "{config}");
        author.commit("policy");

        let colleague = author.clone_with("core.autocrlf=false");
        let attach = |args: &[&str], code: i32| {
            let out = colleague.goodfence(&[&["attach"], args].concat());
            let shown = text(&out.stdout) + &text(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{name} {args:?}: {shown}");
            shown
        };
        attach(&[], 0);
        assert_eq!(noted(&colleague), "refs/remotes/origin/main");
        assert!(colleague.goodfence(&["check"]).status.success(), "{name}");
        // Whoever names a branch means that one.
        assert!(attach(&["--target", "upstream/gone"], 2).contains("does not exist here"));

        // The rules of a change do not choose what it is measured against.
        colleague.git(&["switch", "-q", "-c", "work"]);
        colleague.write(".goodfence/config.toml", &config.replace(&format!("{name}/main"), "work"));
        colleague.git(&["-c", "user.name=a", "-c", "user.email=a@example.invalid", "commit", "-qam", "my own branch"]);
        attach(&[], 0);
        assert_eq!(noted(&colleague), "refs/remotes/origin/main");
    }

    // Rules of version 1 are judged against the name that they give, so a missing one is no other branch.
    let older = Repo::new();
    older.write("a.py", "x = 1\n");
    older.write(".goodfence/config.toml", &support::CONFIG.replace("origin/main", "upstream/main"));
    older.write(".goodfence/baseline.toml", support::BASELINE);
    older.publish("code and a policy");
    let out = older.goodfence(&["attach"]);
    assert!(out.status.code() == Some(2) && text(&out.stderr).contains("target `upstream/main` does not exist here"), "{}", text(&out.stderr));
}

#[test]
fn a_policy_that_waits_for_its_owner_does_not_stop_the_setup() {
    let repo = unattached();
    let attach = |repo: &Repo, code: i32| {
        let out = repo.goodfence(&["attach"]);
        assert_eq!(out.status.code(), Some(code), "{}{}", text(&out.stdout), text(&out.stderr));
    };
    let said = init(&repo, &["--local", "--apply", "--target", "main"], 0);
    assert!(said.contains("Better take the branch of the server: --target origin/main"), "{said}");
    refused(&repo, &["--local"], "`goodfence detach` ends it");
    refused(&repo, &[], "the owner removes it before a policy for everybody can begin");
    attach(&repo, 0);
    assert_eq!(noted(&repo), "main");

    // An edit that turns the policy of everybody into one of this clone chooses no other branch.
    let team = unattached();
    init(&team, &["--apply"], 0);
    team.publish("policy");
    attach(&team, 0);
    let noted_before = noted(&team);
    team.git(&["switch", "-q", "-c", "work"]);
    team.write(".goodfence/config.toml", "schema = 2\nmode = \"local\"\ntarget = \"work\"\n");
    attach(&team, 2);
    team.commit("my own branch");
    attach(&team, 2);
    assert_eq!(noted(&team), noted_before);
}

/// Runs `goodfence` and gives what it says.
fn says(repo: &Repo, args: &[&str], code: i32) -> String {
    let out = repo.goodfence(args);
    let shown = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(code), "{args:?}: {shown}");
    shown
}

#[test]
fn a_branch_from_before_the_policy_is_judged_by_that_of_the_server() {
    for server in ["github/main", "origin/develop"] {
        let repo = Repo::new();
        repo.write("a.py", "x = 1\n");
        repo.commit("code");
        let (remote, _) = server.split_once('/').unwrap();
        if remote != "origin" {
            repo.git(&["remote", "rename", "origin", remote]);
        }
        repo.git(&["update-ref", &format!("refs/remotes/{server}"), "HEAD"]);
        repo.git(&["switch", "-q", "-c", "old"]);
        assert!(says(&repo, &["check"], 2).contains("no policy yet: run `goodfence init`"), "{server}");

        repo.git(&["switch", "-q", "main"]);
        repo.write(".goodfence/config.toml", &format!("schema = 2\ntarget = \"{server}\"\n"));
        repo.commit("policy");
        repo.git(&["update-ref", &format!("refs/remotes/{server}"), "HEAD"]);
        repo.git(&["switch", "-q", "old"]);
        repo.git(&["branch", "-q", "-D", "main"]);
        says(&repo, &["check"], 0);
        // Whoever stays on such a branch does not get around the rules.
        repo.write("b.py", "import os  # noqa: F401\n");
        repo.commit("an ignore");
        assert!(says(&repo, &["check"], 1).contains("suppression-grown"), "{server}");
    }
}

#[test]
fn among_two_servers_of_other_names_init_and_attach_refuse_as_check_does() {
    let sentence = "several remotes and none is called `origin` or `upstream`: rename the one that you merge into, for example `git remote rename NAME upstream`";
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.commit("code");
    repo.git(&["remote", "rename", "origin", "github"]);
    repo.git(&["remote", "add", "gitlab", "../gitlab.git"]);
    for remote in ["github", "gitlab"] {
        repo.git(&["update-ref", &format!("refs/remotes/{remote}/main"), "HEAD"]);
    }
    // To name a branch does not help, because no later check would go by it.
    for args in [&["--apply"][..], &["--target", "github/main", "--apply"], &["--local", "--apply"]] {
        refused(&repo, args, sentence);
    }
    assert!(says(&repo, &["attach"], 2).contains(sentence));
    assert!(says(&repo, &["attach", "--mode", "team", "--target", "github/main"], 2).contains(sentence));
    // A policy for this clone alone is judged against the branch that it names.
    init(&repo, &["--local", "--target", "github/main"], 0);

    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write(".goodfence/config.toml", "schema = 2\ntarget = \"github/main\"\n");
    repo.commit("a policy by hand");
    for args in [&["check"][..], &["attach"], &["attach", "--target", "github/main"]] {
        assert!(says(&repo, args, 2).contains(sentence), "{args:?}");
    }
    assert!(!repo.root.join(".git/goodfence-attached.json").exists());
    repo.git(&["remote", "rename", "github", "upstream"]);
    says(&repo, &["check"], 0);
    says(&repo, &["attach"], 0);
    assert_eq!(noted(&repo), "refs/remotes/upstream/main");
}

/// What `detach` will read to tell our files and lines from those of the owner.
fn made(git: &std::path::Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(git.join("goodfence-attach-made.json")).unwrap()).unwrap()
}

#[test]
fn a_second_local_setup_still_knows_which_line_is_its_own() {
    let exclude = |repo: &Repo| fs::read_to_string(repo.root.join(".git/info/exclude")).unwrap_or_default();
    let count = |repo: &Repo| exclude(repo).lines().filter(|line| *line == "/.goodfence/").count();
    // Whoever made the first one, and also if that run was cut off before the policy was there.
    for first in [&["attach"][..], &["init", "--local", "--apply"]] {
        let repo = unattached();
        assert!(repo.goodfence(first).status.success());
        fs::remove_dir_all(repo.root.join(".goodfence")).unwrap();
        init(&repo, &["--local", "--apply"], 0);
        let note = made(&repo.root.join(".git"));
        assert!(note["line"] == true && count(&repo) == 1, "{first:?}: {note} {}", exclude(&repo));
    }

    // A line of the owner is never ours, however often the setup runs.
    let owned = unattached();
    owned.write(".git/info/exclude", "/.goodfence/\n");
    for _ in 0..2 {
        init(&owned, &["--local", "--apply"], 0);
        assert!(made(&owned.root.join(".git"))["line"] == false && count(&owned) == 1);
        fs::remove_dir_all(owned.root.join(".goodfence")).unwrap();
    }

    // One that a later line takes back holds nothing, so ours comes below it.
    owned.write(".git/info/exclude", "/.goodfence/\n!/.goodfence/\n");
    init(&owned, &["--local", "--apply"], 0);
    assert!(made(&owned.root.join(".git"))["line"] == true && exclude(&owned).ends_with("!/.goodfence/\n/.goodfence/\n"));
    assert_eq!(owned.git(&["status", "--porcelain"]), "");
}

#[test]
fn a_local_policy_in_a_linked_worktree_leaves_the_shared_exclude_file_alone() {
    let repo = unattached();
    let shared = || fs::read(repo.root.join(".git/info/exclude")).unwrap_or_default();
    let before = shared();
    let linked = repo.root.parent().unwrap().join("linked");
    let path = linked.to_str().unwrap();
    repo.git(&["worktree", "add", "-q", "-b", "side", path]);
    init(&repo, &["--root", path, "--local", "--apply"], 0);
    assert_eq!(shared(), before);
    // Git sees nothing of it there either, also not by `git add`.
    repo.git(&["-C", path, "add", "-A"]);
    assert_eq!(repo.git(&["-C", path, "status", "--porcelain"]), "");
    let note = made(&repo.root.join(".git/worktrees/linked"));
    assert!(note["line"] == true && note["files"].get(".goodfence/.gitignore").is_some(), "{note}");
    // The rest of the clone can begin with a policy for everybody.
    init(&repo, &["--apply"], 0);
}

/// A folder that Git tracks for another reason must not carry the policy of one clone to everybody.
#[test]
fn a_local_policy_beside_a_tracked_file_stays_out_of_git() {
    let repo = unattached();
    repo.write(".goodfence/README", "notes\n");
    repo.publish("notes");
    init(&repo, &["--local", "--apply"], 0);
    repo.git(&["add", "-A"]);
    assert_eq!(repo.git(&["status", "--porcelain"]), "");
}

#[cfg(target_os = "linux")]
#[test]
fn local_init_then_detach_lets_team_init_succeed_and_keeps_owner_exclude() {
    use std::{io::Write, process::{Command, Stdio}};
    let detach = |repo: &Repo| {
        let bin = std::env::var("GOODFENCE_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_goodfence").into());
        let mut child = Command::new("script")
            .args(["-qec", &format!("'{bin}' detach"), "/dev/null"])
            .current_dir(&repo.root)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", repo.root.with_file_name("none"))
            .env("GOODFENCE_STATE_DIR", repo.root.with_file_name("state"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"y\n").unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", text(&out.stdout));
        text(&out.stdout)
    };

    let repo = unattached();
    init(&repo, &["--local", "--apply"], 0);
    let out = detach(&repo);
    assert!(out.contains("no longer attached") && !out.contains("stays, because"), "{out}");
    let exclude = fs::read_to_string(repo.root.join(".git/info/exclude")).unwrap();
    assert!(!exclude.contains("/.goodfence/"), "{exclude}");
    assert!(!repo.root.join(".goodfence").exists());
    init(&repo, &["--apply"], 0);

    // An exclude line already written by the owner before `init --local --apply` stays on detach.
    let owned = unattached();
    owned.write(".git/info/exclude", "mine\n/.goodfence/\n");
    init(&owned, &["--local", "--apply"], 0);
    let out = detach(&owned);
    assert!(out.contains("stays, because"), "{out}");
    assert_eq!(fs::read_to_string(owned.root.join(".git/info/exclude")).unwrap(), "mine\n/.goodfence/\n");
    assert!(!owned.root.join(".goodfence").exists());
}

#[cfg(unix)]
#[test]
fn links_to_unchecked_targets_are_not_reported_as_checked() {
    let link = |repo: &Repo, to: &str, at: &str| {
        let dst = repo.root.join(at);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(to, dst).unwrap();
    };
    let repo = Repo::new();
    repo.write("small.py", "x = 1\n");
    repo.write("ci_real.yml", "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n");
    repo.write(".github/workflows/real.yml", "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n");
    repo.write("README.txt", "hello\n");
    repo.write("scripts/s.sh", "#!/bin/sh\necho hi\n");
    repo.write("foo_pb2.py", "x = 1\n");
    repo.write("notes/a.txt", "hello\n");
    repo.write("notesb/a.py", "x = 1\n");
    repo.write("mixed/a.txt", "hello\n");
    repo.write("mixed/deep/b.py", "x = 1\n");
    link(&repo, "../../ci_real.yml", ".github/workflows/ci.yml");
    link(&repo, "../README.txt", "src/l.py");
    link(&repo, "../scripts/s.sh", "src/s.py");
    link(&repo, "../foo_pb2.py", "src/gen.py");
    link(&repo, "mid.py", "src/chain.py");
    link(&repo, "../README.txt", "src/mid.py");
    link(&repo, "../small.py", "src/ok.py");
    link(&repo, "real.yml", ".github/workflows/link.yml");
    link(&repo, "notes", "link_notes");
    link(&repo, "mixed", "link_mixed");
    repo.publish("links to unchecked and checked files");

    let out = init(&repo, &[], 0);
    let unchecked = "a file that is not checked";
    let checked = "its files are checked where they are";
    for (row, what) in [
        (".github/workflows/ci.yml -> ../../ci_real.yml", unchecked),
        ("src/l.py -> ../README.txt", unchecked),
        ("src/s.py -> ../scripts/s.sh", unchecked),
        ("src/gen.py -> ../foo_pb2.py", unchecked),
        ("src/chain.py -> mid.py", unchecked),
        ("src/ok.py -> ../small.py", checked),
        (".github/workflows/link.yml -> real.yml", checked),
        ("link_notes -> notes", "a folder that is not checked"),
        ("link_mixed -> mixed", checked),
    ] {
        assert!(out.contains(&format!("      {row} ({what})\n")), "{row}: {out}");
    }
}

#[cfg(unix)]
#[test]
fn workflow_preview_apply_hint_keeps_root_and_quotes_odd_paths() {
    let bin = std::env::var("GOODFENCE_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_goodfence").into());
    for (dir_name, equals) in [("plain", false), ("bob's $HOME repo", true)] {
        let repo = unattached();
        let parent = repo.root.parent().unwrap().to_owned();
        let target = parent.join(dir_name);
        fs::rename(&repo.root, &target).unwrap();
        let args: Vec<String> = if equals {
            vec!["init".into(), format!("--root={}", target.display()), "--workflow".into()]
        } else {
            vec!["init".into(), "--root".into(), target.display().to_string(), "--workflow".into()]
        };
        let preview = std::process::Command::new(&bin)
            .args(&args)
            .current_dir(&parent)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", parent.join("none"))
            .output()
            .unwrap();
        assert_eq!(preview.status.code(), Some(0), "{}", text(&preview.stderr));
        let shown = text(&preview.stdout);
        let hint = shown.split_once("Next, if this is right:\n  ").unwrap().1.lines().next().unwrap();
        let cmd = hint.replacen("goodfence", &format!("'{bin}'"), 1);
        let applied = std::process::Command::new("sh")
            .args(["-c", &cmd])
            .current_dir(&parent)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", parent.join("none"))
            .output()
            .unwrap();
        assert_eq!(applied.status.code(), Some(0), "{hint}: {}{}", text(&applied.stdout), text(&applied.stderr));
        assert!(target.join(".github/workflows/goodfence.yml").is_file(), "{hint}");
        assert!(target.join(".github/workflows/goodfence-again.yml").is_file(), "{hint}");
        fs::rename(&target, &repo.root).unwrap();
    }
}

#[test]
fn only_remote_named_github_is_chosen_and_self_remote_is_ignored() {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.commit("code");
    repo.git(&["remote", "remove", "origin"]);
    repo.git(&["remote", "add", "github", "../gh.git"]);
    repo.git(&["update-ref", "refs/remotes/github/main", "HEAD"]);
    let out = init(&repo, &["--apply"], 0);
    assert!(out.contains("Protected branch: github/main\n") && !out.contains("WARNING: the protected branch"), "{out}");
    assert!(fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap().contains("target = \"github/main\""));
    repo.commit("policy");
    repo.git(&["update-ref", "refs/remotes/github/main", "HEAD"]);
    let check = repo.goodfence(&["check"]);
    let shown = text(&check.stdout) + &text(&check.stderr);
    assert_eq!(check.status.code(), Some(0), "{shown}");
    assert!(!shown.contains("Compared with"), "{shown}");

    // A remote pointing back to this clone itself is not trusted as a server branch.
    let self_ref = Repo::new();
    self_ref.write("a.py", "x = 1\n");
    self_ref.commit("code");
    self_ref.git(&["remote", "remove", "origin"]);
    self_ref.git(&["remote", "add", "github", "."]);
    self_ref.git(&["update-ref", "refs/remotes/github/main", "HEAD"]);
    let out = init(&self_ref, &[], 0);
    assert!(out.contains("Protected branch: main\n") && out.contains("WARNING: the protected branch `main`"), "{out}");
}
