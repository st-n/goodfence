#![cfg(unix)] // Windows cannot store most of these names.
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! Commits that try to start a program, to leave the repository or to stop the pushes of others.

#[path = "support/repo.rs"]
mod support;

use std::{fs, os::unix::fs::PermissionsExt};
use support::{BASELINE, CONFIG, Repo, lines, text};

const SKIP: &str = "import pytest\n\n\n@pytest.mark.skip\ndef test_a():\n    assert 1 + 1 == 2\n";

/// The policy is on the server. The work is on `topic`.
fn repo() -> Repo {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.write("a.py", "x = 1\n");
    repo.write("notes.txt", &lines(30));
    repo.publish("start");
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo
}

/// A commit after `topic` whose tree has a row that `git add` would refuse, on no branch.
fn with_row(repo: &Repo, mode: &str, name: &str, object: &str) -> String {
    let tree = repo.git(&["hash-object", "-t", "tree", "-w", "--literally", &raw_tree(repo, mode, name, object)]);
    repo.git(&["commit-tree", tree.trim(), "-p", "topic", "-m", "a row"]).trim().to_owned()
}

/// A file with the tree of `topic` and one more row, in the form in which Git stores it.
fn raw_tree(repo: &Repo, mode: &str, name: &str, object: &str) -> String {
    let id = |hex: &str| (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>();
    let listed = repo.git(&["ls-tree", "-z", "topic"]);
    let mut rows: Vec<(String, Vec<u8>)> = vec![];
    let known = listed.split_terminator('\0').map(|row| {
        let (head, name) = row.split_once('\t').unwrap();
        let mut head = head.split(' ');
        (head.next().unwrap().trim_start_matches('0').to_owned(), name.to_owned(), head.nth(1).unwrap().to_owned())
    });
    for (mode, name, object) in known.chain([(mode.to_owned(), name.to_owned(), object.to_owned())]) {
        let key = if mode == "40000" { format!("{name}/") } else { name.clone() };
        rows.push((key, [format!("{mode} {name}\0").as_bytes(), &id(&object)].concat()));
    }
    rows.sort();
    let path = repo.root.join("../tree");
    fs::write(&path, rows.into_iter().flat_map(|(_, row)| row).collect::<Vec<_>>()).unwrap();
    path.to_str().unwrap().to_owned()
}

fn blob(repo: &Repo) -> String {
    repo.git(&["rev-parse", "topic:a.py"]).trim().to_owned()
}

/// Everybody has the branches of the server after a `git fetch`.
#[test]
fn a_branch_of_somebody_else_stops_no_push() {
    let repo = repo();
    let policy = repo.git(&["rev-parse", "topic:.goodfence"]);
    let rows = [
        ("100644", "aux.py", blob(&repo)),
        ("100644", "A.py", blob(&repo)),
        ("40000", "..", policy.trim().to_owned()),
        ("40000", ".git", policy.trim().to_owned()),
        ("40000", ".GoodFence", policy.trim().to_owned()),
        ("100644", "x\u{202e}y.py", blob(&repo)),
    ];
    for (i, (mode, name, object)) in rows.iter().enumerate() {
        let commit = with_row(&repo, mode, name, object);
        repo.git(&["update-ref", &format!("refs/remotes/origin/odd{i}"), &commit]);
    }
    repo.write("b.py", "y = 1\n");
    repo.commit("work");
    repo.push(&["topic"], 0);
    repo.write("tests/test_a.py", SKIP);
    repo.commit("a skip");
    assert!(repo.push(&["topic"], 1).contains("goodfence-test-skip-added"));
}

#[test]
fn a_broken_branch_is_named_with_a_way_out() {
    let repo = repo();
    repo.write("b.py", "y = 1\n");
    repo.commit("work");
    fs::write(repo.root.join(".git/refs/remotes/origin/gone"), "1".repeat(40) + "\n").unwrap();
    let out = repo.push(&["topic"], 2);
    let way = "git update-ref -d refs/remotes/origin/gone";
    assert!(out.contains(way), "{out}");
    repo.git(&way.split(' ').skip(1).collect::<Vec<_>>());
    repo.push(&["topic"], 0);
}

#[test]
fn a_commit_that_leaves_the_repository_is_not_pushed() {
    let repo = repo();
    let policy = repo.git(&["rev-parse", "topic:.goodfence"]).trim().to_owned();
    let start = repo.git(&["rev-parse", "topic"]);
    for (mode, name, object) in [
        ("40000", "..", policy.clone()),
        ("40000", ".git", policy.clone()),
        ("100644", "../../outside.py", blob(&repo)),
        ("100644", "a.py", blob(&repo)),
    ] {
        let commit = with_row(&repo, mode, name, &object);
        repo.git(&["update-ref", "refs/heads/odd", &commit]);
        let out = repo.push(&["odd"], 2);
        assert!(out.contains(&format!("{name:?}")), "{name}: {out}");
    }
    let commit = with_row(&repo, "40000", ".GoodFence", &policy);
    repo.git(&["update-ref", "refs/heads/odd", &commit]);
    let out = repo.push(&["odd"], 2);
    assert!(out.contains("`.GoodFence/baseline.toml`: on Windows and macOS this is the same as `.goodfence`. Only `.goodfence` may stay, and it must have the settings"), "{out}");
    assert_eq!(repo.git(&["rev-parse", "topic"]), start);
}

#[test]
fn names_with_control_characters_are_judged_like_any_other() {
    let repo = repo();
    for name in ["test_t\tab.py", "test_\nHARD FAIL x.py", "test_\u{1b}[2J.py"] {
        repo.write(&format!("tests/{name}"), &SKIP.replace("@pytest.mark.skip\n", ""));
    }
    repo.commit("clean tests");
    repo.push(&["topic"], 0);
    for name in ["test_t\tab.py", "test_\nHARD FAIL x.py", "test_\u{1b}[2J.py"] {
        repo.write(&format!("tests/{name}"), SKIP);
        repo.commit("a skip");
        let out = repo.push(&["topic"], 1);
        assert!(out.contains("goodfence-test-skip-added") && !out.contains(['\t', '\u{1b}']), "{out:?}");
        for args in [&["check", "--json"][..], &["check", "--json", "--ci", "--target", "origin/main"]] {
            let out = repo.goodfence(args);
            let json = text(&out.stdout);
            let written = name.replace('\t', "\\t").replace('\n', "\\n").replace('\u{1b}', "\\u001b");
            assert!(out.status.code() == Some(1) && json.contains(&written), "{json}");
        }
        repo.git(&["reset", "-q", "--soft", "HEAD~1"]);
        repo.write(&format!("tests/{name}"), &SKIP.replace("@pytest.mark.skip\n", ""));
        repo.git(&["add", "-A"]);
    }
}

/// The target has moved on, so pre-push starts Git for the merge. Git must start nothing in turn.
#[test]
fn no_setting_attribute_or_submodule_starts_a_program() {
    let repo = repo();
    let sign = repo.root.join("../started");
    let program = repo.root.join("../program");
    fs::write(&program, format!("#!/bin/sh\necho \"$0 $*\" >> {}\ncat\n", sign.display())).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    let program = program.canonicalize().unwrap().to_str().unwrap().to_owned();
    repo.git(&["switch", "-q", "main"]);
    repo.write("notes.txt", &format!("top\n{}", lines(30)));
    repo.publish("work of others");
    repo.git(&["switch", "-q", "topic"]);
    repo.write(".gitattributes", "*.txt filter=x diff=x\n*.py diff=x\n");
    repo.write(".gitmodules", &format!("[submodule \"../../x\"]\n\tpath = ../../outside\n\turl = ext::{program}\n\tupdate = !{program}\n"));
    repo.write("notes.txt", &format!("{}end\n", lines(30)));
    repo.write("tests/test_a.py", SKIP);
    repo.commit("work");
    let hooks = repo.root.join("../hooks");
    fs::create_dir(&hooks).unwrap();
    for hook in ["post-index-change", "reference-transaction", "pre-auto-gc", "post-checkout"] {
        std::os::unix::fs::symlink(&program, hooks.join(hook)).unwrap();
    }
    repo.git(&["config", "core.hooksPath", hooks.canonicalize().unwrap().to_str().unwrap()]);
    for key in [
        "filter.x.clean", "filter.x.smudge", "filter.x.process", "diff.x.textconv", "diff.x.command", "core.pager",
        "core.sshCommand", "core.askPass", "core.gitProxy", "credential.helper", "gpg.program", "core.alternateRefsCommand",
    ] {
        repo.git(&["config", key, &program]);
    }
    // The program is alive, and Git would start it.
    let _ = repo.git(&["diff", "HEAD~1"]);
    assert!(sign.exists());
    fs::remove_file(&sign).unwrap();
    assert!(repo.push(&["topic"], 1).contains("goodfence-test-skip-added"));
    assert!(!sign.exists(), "started: {}", fs::read_to_string(&sign).unwrap());
}

#[test]
fn a_shallow_clone_is_told_what_to_do() {
    let repo = repo();
    repo.write("b.py", "y = 1\n");
    repo.commit("work");
    fs::write(repo.root.join(".git/shallow"), repo.git(&["rev-parse", "topic"])).unwrap();
    assert!(repo.push(&["topic"], 2).contains("git fetch --unshallow"));
}

/// The rest of the change is judged beside a link, except for one in the place of a policy.
#[test]
fn a_link_in_the_place_of_a_file_is_named_and_can_go_again() {
    for (name, code) in [("pkg/code.ps1", 1), (".goodfence/waivers.toml", 2), ("proj.uplugin", 1)] {
        let repo = repo();
        fs::create_dir_all(repo.root.join("pkg")).unwrap();
        std::os::unix::fs::symlink("a.py", repo.root.join(name)).unwrap();
        repo.commit("a link");
        repo.push(&["topic"], code);
        repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        fs::remove_file(repo.root.join(name)).unwrap();
        repo.commit("it goes");
        repo.push(&["topic"], 0);
    }
}

#[test]
fn a_link_that_leads_to_a_bare_cr_is_refused() {
    let repo = repo();
    for (to, code) in [("clean-target", 0), ("a\rb", 1)] {
        let _ = fs::remove_file(repo.root.join("NOTES"));
        std::os::unix::fs::symlink(to, repo.root.join("NOTES")).unwrap();
        repo.commit("a link");
        assert_eq!(repo.push(&["topic"], code).contains("goodfence-bare-cr"), code == 1);
    }
}

/// Neither side is too long, and the merge is.
#[test]
fn a_new_mode_does_not_hide_the_length_of_the_merge() {
    let repo = repo();
    repo.write(".goodfence/config.toml", &format!("{CONFIG}[size]\nwarn_lines = 9\nfail_lines = 10\n"));
    repo.write("m.py", &lines(8));
    repo.publish("start");
    repo.git(&["switch", "-q", "-C", "main"]);
    repo.write("m.py", &format!("a = 1\nb = 1\n{}", lines(8)));
    repo.publish("two lines above");
    repo.git(&["switch", "-q", "-C", "topic", "HEAD~1"]);
    repo.write("m.py", &format!("{}y = 1\nz = 1\n", lines(8)));
    fs::set_permissions(repo.root.join("m.py"), fs::Permissions::from_mode(0o755)).unwrap();
    repo.commit("two lines below");
    assert!(repo.push(&["topic"], 1).contains("goodfence-file-size-limit"));
}
