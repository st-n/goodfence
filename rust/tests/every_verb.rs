#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! Every command of the help reads the policy that our own setup writes. A new command needs a row here.

#[path = "support/repo.rs"]
mod support;

use std::{fs, io::Write, path::Path, process::{Command, Stdio}};
use support::{BASELINE, CONFIG, Repo, text};

/// `upgrade` goes by the folder that the program lies in, and that is not the matter here.
const ANY: i32 = -1;

/// How each command is asked, and its exit code in a project where nothing is wrong. `accept` and `detach` want a
/// terminal, and `init` finds the policy. `skills install` would write to the home folder, so `skills` stands alone.
const VERBS: &[(&str, &[&str], i32)] = &[
    ("init", &[], 2),
    ("check", &[], 0),
    ("check", &["--ci", "--target", "origin/main"], 0),
    ("hook", &["pre-push", "--head"], 0),
    ("accept", &[], 2),
    ("setup", &[], 0),
    ("attach", &[], 0),
    ("detach", &[], 2),
    ("doctor", &[], 0),
    ("lease-check", &["--lease", "../task/lease.toml"], 0),
    ("report", &[], 0),
    ("report", &["--json"], 0),
    ("bug-report", &[], 0),
    ("facts", &["--jsonl"], 0),
    ("facts", &["--jsonl", "--check"], 0),
    ("migrate", &[], 0),
    ("impact", &[], 0),
    ("cpp-import", &["--db", "compile_commands.json"], 0),
    ("unity-import", &[], 0),
    ("upgrade", &[], ANY),
    ("review", &["pack", "--dry-run", "--target", "origin/main"], 0),
    ("allowlist-hash", &[], 0),
    ("skills", &[], 2),
];

fn project() -> Repo {
    let repo = Repo::new();
    repo.write("src/a.py", "import os\nx = os.sep\n");
    repo.write("src/a.cpp", "int a;\n");
    repo.write("compile_commands.json", "[{\"file\": \"src/a.cpp\", \"directory\": \".\", \"arguments\": [\"c++\", \"src/a.cpp\"]}]");
    repo.write("Assets/Game.asmdef", "{\"name\": \"Game\"}");
    repo.write("Packages/manifest.json", "{\"dependencies\": {}}");
    repo.write("ProjectSettings/ProjectVersion.txt", "m_EditorVersion: 6000.0.1f1\n");
    repo.publish("the project");
    repo
}

fn done(repo: &Repo, args: &[&str]) {
    let out = repo.goodfence(args);
    assert!(out.status.success(), "{args:?}: {}{}", text(&out.stdout), text(&out.stderr));
}

/// Changes a file on a branch, asks every command, and gives those that ended in another way.
fn others(repo: &Repo) -> Vec<String> {
    repo.git(&["switch", "-q", "-C", "work"]);
    repo.write("src/b.py", "y = 2\n");
    repo.git(&["add", "src"]);
    repo.git(&["commit", "-q", "-m", "work"]);
    let task = repo.root.parent().unwrap().join("task");
    fs::create_dir(&task).unwrap();
    let base = repo.git(&["rev-parse", "origin/main"]);
    fs::write(task.join("lease.toml"), format!("schema = 1\nbase = \"{}\"\nallow_globs = [\"src/**\"]\n", base.trim())).unwrap();
    let mut others = Vec::new();
    for &(verb, options, code) in VERBS {
        let task = task.join("lease.toml");
        let options: Vec<&str> = options.iter().map(|word| if word.ends_with("lease.toml") { path(&task) } else { word }).collect();
        let out = repo.goodfence(&[&[verb], &options[..]].concat());
        let said = text(&out.stdout) + &text(&out.stderr);
        if code != ANY && out.status.code() != Some(code) || said.contains("newer goodfence") {
            others.push(format!("{verb} {options:?} -> {:?}: {said}", out.status.code()));
        }
    }
    others
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn every_command_of_the_help_has_a_row() {
    let help = text(&Repo::new().goodfence(&["--help"]).stdout);
    let listed: Vec<&str> = help.lines().filter_map(|line| line.strip_prefix("  ")?.split(' ').next()).collect();
    let mut rows: Vec<&str> = VERBS.iter().map(|row| row.0).collect();
    rows.dedup();
    assert_eq!(listed, rows);
}

#[test]
fn every_command_reads_what_init_writes() {
    let repo = project();
    done(&repo, &["init", "--target", "origin/main", "--apply"]);
    repo.publish("policy");
    assert_eq!(others(&repo), [""; 0]);
}

#[test]
fn every_command_reads_what_migrate_writes() {
    let repo = project();
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("policy");
    done(&repo, &["migrate", "--write"]);
    repo.publish("version 2");
    assert_eq!(others(&repo), [""; 0]);
}

#[test]
fn every_command_reads_a_policy_of_version_1() {
    let repo = project();
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("policy");
    assert_eq!(others(&repo), [""; 0]);
}

/// A closed pipe ends every command that only tells something with exit 2, and never panics.
#[test]
fn every_command_ends_with_2_on_a_closed_pipe() {
    let repo = project();
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("policy");
    repo.git(&["switch", "-q", "-C", "work"]);
    repo.write("src/b.py", "y = 2\n");
    repo.commit("work");
    let top = repo.root.parent().unwrap();
    let home = top.join("home_\u{e9}");
    fs::create_dir_all(home.join(".claude")).unwrap();
    let task = top.join("task");
    fs::create_dir(&task).unwrap();
    let lease = task.join("lease.toml");
    let base = repo.git(&["rev-parse", "origin/main"]);
    fs::write(&lease, format!("schema = 1\nbase = \"{}\"\nallow_globs = [\"src/**\"]\n", base.trim())).unwrap();

    let bin = std::env::var("GOODFENCE_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_goodfence").into());
    let run = |exe: &Path, cwd: &Path, args: &[&str], stdin_data: Option<&[u8]>, closed: bool| {
        let mut cmd = Command::new(exe);
        cmd.args(args)
            .current_dir(cwd)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("XDG_CONFIG_HOME", top.join("cfg"))
            .env("XDG_STATE_HOME", top.join("state"))
            .env("GOODFENCE_STATE_DIR", top.join("state"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", top.join("none"))
            .env_remove("CI")
            .stderr(Stdio::piped());
        if closed {
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            cmd.stdout(Stdio::from(writer));
        } else {
            cmd.stdout(Stdio::piped());
        }
        if let Some(bytes) = stdin_data {
            cmd.stdin(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            let _ = child.stdin.take().unwrap().write_all(bytes);
            child.wait_with_output().unwrap()
        } else {
            cmd.stdin(Stdio::null()).output().unwrap()
        }
    };

    let exe = Path::new(&bin);
    let lease_str = path(&lease);
    type Case<'a> = (&'a Path, Vec<&'a str>, Option<&'a [u8]>);
    let mut cases: Vec<Case<'_>> = vec![
        (repo.root.as_path(), vec!["--version"], None),
        (repo.root.as_path(), vec!["-V"], None),
        (repo.root.as_path(), vec!["--help"], None),
        (repo.root.as_path(), vec!["hook", "stop-config", "--host", "claude-code"], None),
        (repo.root.as_path(), vec!["setup", "--host", "claude-code", "--json"], None),
        (repo.root.as_path(), vec!["setup", "--host", "claude-code"], None),
        (repo.root.as_path(), vec!["doctor", "--install"], None),
        (repo.root.as_path(), vec!["doctor", "--install", "--json"], None),
        (repo.root.as_path(), vec!["impact", "--json"], None),
        (repo.root.as_path(), vec!["skills", "install", "--dry-run"], None),
    ];
    for &(verb, options, _) in VERBS {
        // `attach` has done its work by then.
        if matches!(verb, "init" | "upgrade" | "skills" | "hook" | "attach") {
            continue;
        }
        let mut argv = vec![verb];
        argv.extend(options.iter().map(|word| if word.ends_with("lease.toml") { lease_str } else { word }));
        let stdin = (verb == "allowlist-hash").then_some(&b"AKIAIOSFODNN7EXAMPLE\n"[..]);
        cases.push((repo.root.as_path(), argv, stdin));
    }
    let fresh = project();
    cases.push((fresh.root.as_path(), vec!["init"], None));

    for (cwd, argv, stdin) in &cases {
        let out = run(exe, cwd, argv, *stdin, true);
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{argv:?}: {err}");
        assert!(!err.contains("panicked"), "{argv:?}: {err}");
    }

    // A pack is the answer, and what is printed about it only a summary. Without a pack, the summary is all there is.
    let pack = top.join("pack");
    let written = ["review", "pack", "--target", "origin/main", "--out", path(&pack)];
    let dry = run(exe, &repo.root, &[&written[..], &["--dry-run"]].concat(), None, true);
    assert!(dry.status.code() == Some(2) && !pack.exists(), "{}", text(&dry.stderr));
    let out = run(exe, &repo.root, &written, None, true);
    assert_eq!((out.status.code(), text(&out.stderr)), (Some(0), String::new()));
    assert!(["MANIFEST.json", "patch"].iter().all(|name| pack.join(name).is_file()));
    let again = run(exe, &repo.root, &written, None, true);
    assert!(again.status.code() == Some(2) && text(&again.stderr).contains("refusing to overwrite"), "{}", text(&again.stderr));
    fs::write(repo.root.join("src/c.py"), b"\xff\n").unwrap();
    repo.commit("a file that nobody can read");
    let refused = run(exe, &repo.root, &["review", "pack", "--target", "origin/main", "--out", path(&top.join("none"))], None, true);
    assert!(refused.status.code() == Some(3) && text(&refused.stderr).contains("REFUSED"), "{}", text(&refused.stderr));

    // `upgrade` checks the binary path, so copy it outside any Git repository.
    let standalone_dir = top.join("standalone");
    fs::create_dir_all(&standalone_dir).unwrap();
    let standalone = standalone_dir.join(format!("goodfence{}", std::env::consts::EXE_SUFFIX));
    fs::copy(exe, &standalone).unwrap();
    let up = run(&standalone, &repo.root, &["upgrade"], None, true);
    assert!(up.status.code() == Some(2) && !text(&up.stderr).contains("panicked"), "upgrade: {}", text(&up.stderr));

    // JSON of `setup` and `doctor --install` stays pure ASCII even with a non-ASCII HOME.
    for argv in [&["setup", "--host", "claude-code", "--json"][..], &["doctor", "--install", "--json"]] {
        let out = run(exe, &repo.root, argv, None, false);
        assert!(out.status.code().is_some_and(|c| c == 0 || c == 1), "{argv:?}: {}", text(&out.stderr));
        assert!(out.stdout.is_ascii(), "{argv:?} printed non-ASCII JSON: {}", text(&out.stdout));
    }
}

/// Which of the two outputs nobody takes.
type Lost = (bool, bool);
const LOST: [Lost; 3] = [(true, false), (false, true), (true, true)];

/// Runs the program below `home`. An output that is lost is a pipe without a reader, or on Linux also a full disk.
fn unheard(repo: &Repo, args: &[&str], (stdout, stderr): Lost, full: bool) -> (Option<i32>, String) {
    let top = repo.root.parent().unwrap();
    let bin = std::env::var("GOODFENCE_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_goodfence").into());
    let end = |lost: bool| match (lost, full) {
        (false, _) => Stdio::piped(),
        (true, true) => fs::OpenOptions::new().write(true).open("/dev/full").unwrap().into(),
        (true, false) => std::io::pipe().unwrap().1.into(),
    };
    let mut command = Command::new(bin);
    command.args(args).current_dir(&repo.root).env_remove("CI").stdin(Stdio::null()).stdout(end(stdout)).stderr(end(stderr));
    for (name, folder) in [("HOME", "home"), ("USERPROFILE", "home"), ("XDG_CONFIG_HOME", "settings"), ("XDG_STATE_HOME", "state"), ("GOODFENCE_STATE_DIR", "state"), ("GIT_CONFIG_GLOBAL", "none")] {
        command.env(name, top.join(folder));
    }
    let out = command.env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
    (out.status.code(), text(&out.stdout) + &text(&out.stderr))
}

/// The project, with a policy of version 1 if a command needs one, and a home folder with an agent in it.
fn place(has_policy: bool) -> Repo {
    let repo = project();
    if has_policy {
        repo.write(".goodfence/config.toml", CONFIG);
        repo.write(".goodfence/baseline.toml", BASELINE);
        repo.publish("policy");
    }
    fs::create_dir_all(repo.root.parent().unwrap().join("home/.claude")).unwrap();
    repo
}

/// A script would stop, and for some commands a second try is refused because all of it is there.
#[test]
fn work_that_is_done_is_no_failure_if_nobody_reads_about_it() {
    // The command, whether there is a policy before, what is there after it, and how it is asked for its plan.
    let rows: &[(&[&str], bool, &str, &[&str])] = &[
        (&["setup", "--host", "claude-code", "--apply", "--accept-plan", "PLAN"], false, "home/.claude/settings.json", &["setup", "--host", "claude-code"]),
        (&["setup", "--host", "claude-code", "--json", "--apply", "--accept-plan", "PLAN"], false, "home/.claude/settings.json", &["setup", "--host", "claude-code", "--apply", "--plan"]),
        (&["init", "--apply"], false, "repo/.goodfence/config.toml", &["init"]),
        (&["init", "--workflow", "--apply"], false, "repo/.github/workflows", &["init", "--workflow"]),
        (&["attach"], true, "repo/.git/goodfence-attached.json", &[]),
        (&["attach", "--mode", "team"], false, "repo/.goodfence/config.toml", &[]),
        (&["migrate", "--write"], true, "repo/.goodfence/config.toml", &["migrate"]),
        (&["skills", "install"], false, "home/.claude/skills/goodfence", &["skills", "install", "--dry-run"]),
    ];
    let fulls: &[bool] = if cfg!(target_os = "linux") { &[false, true] } else { &[false] };
    for (args, has_policy, made, plan) in rows {
        for (lost, &full) in LOST.iter().flat_map(|lost| fulls.iter().map(move |full| (*lost, full))) {
            let repo = place(*has_policy);
            let top = repo.root.parent().unwrap();
            let made = top.join(made);
            let before = fs::read(&made).ok();
            if !plan.is_empty() {
                // A plan that nobody could read is no answer, and nothing came of it.
                let (code, said) = unheard(&repo, plan, (true, lost.1), full);
                assert_eq!(code, Some(2), "{plan:?} {lost:?} {full}: {said}");
                assert!(fs::read(&made).ok() == before && (before.is_some() || !made.exists()), "{plan:?} wrote");
            }
            let shown = unheard(&repo, &["setup", "--host", "claude-code"], (false, false), false).1;
            let sum = shown.split_once("plan-sha256: ").unwrap().1.lines().next().unwrap();
            let args: Vec<&str> = args.iter().map(|word| if *word == "PLAN" { sum } else { word }).collect();
            let (code, said) = unheard(&repo, &args, lost, full);
            assert_eq!(code, Some(0), "{args:?} {lost:?} {full}: {said}");
            assert!(made.exists() && (before.is_none() || fs::read(&made).ok() != before), "{args:?} {lost:?} {full}: not done");
            assert!(!said.contains("goodfence-output"), "{args:?} {lost:?}: {said}");
        }
    }
}

/// Findings, refusals and wrong options keep their code whether stderr takes the reason or not.
#[test]
fn no_command_ends_with_101_if_nobody_reads_stderr() {
    let repo = place(true);
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("tests/test_a.py", "import pytest\n@pytest.mark.skip\ndef test_a():\n    assert abs(-1) == 1\n");
    fs::write(repo.root.join("src/c.py"), b"\xff\n").unwrap();
    repo.commit("a finding, and a file that nobody can read");
    let pack = ["review", "pack", "--target", "origin/main", "--out", "../pack"];
    let rows: &[(&[&str], i32)] = &[
        (&["check"], 1),
        (&["check", "--nonsense"], 2),
        (&["check", "--target", "nowhere"], 2),
        (&["hook", "pre-push", "--nonsense"], 2),
        (&["init", "--apply"], 2),
        (&["migrate", "--nonsense"], 2),
        (&["attach", "nowhere"], 2),
        (&["accept"], 2),
        (&["accept", "x"], 2),
        (&["detach"], 2),
        (&["setup", "--host", "claude-code", "--apply"], 2),
        (&["setup", "--nonsense"], 2),
        (&["doctor", "--nonsense"], 2),
        (&["report", "--nonsense"], 2),
        (&["bug-report", "--nonsense"], 2),
        (&["facts", "--nonsense"], 2),
        (&["impact", "--nonsense"], 2),
        (&["impact", "--enable-local"], 2),
        (&["lease-check"], 2),
        (&["skills", "nonsense"], 2),
        (&["upgrade", "x"], 2),
        (&["rekey"], 2),
        (&["nonsense"], 2),
        (&["review"], 2),
        (&pack, 3),
        (&["unity-import", "--write"], 2),
        (&["cpp-import"], 2),
        // The lines about it are a part of the proposal.
        (&["unity-import"], 2),
        (&["cpp-import", "--db", "compile_commands.json"], 2),
    ];
    for (args, code) in rows {
        for lost in [(false, true), (true, true)] {
            let (got, said) = unheard(&repo, args, lost, false);
            let expected = if *args == ["check"] && lost.0 { 2 } else { *code };
            assert_eq!(got, Some(expected), "{args:?} {lost:?}: {said}");
        }
    }
    assert!(!repo.root.parent().unwrap().join("pack/MANIFEST.json").exists());
}
