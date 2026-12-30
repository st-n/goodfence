#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! A check, a Stop and a push compare the same work with the same commit.

#[path = "support/repo.rs"]
mod support;

use std::collections::BTreeSet;
use support::{BASELINE, CONFIG, Repo, text};

/// Each stands on one branch of the server. So what is reported as new says which branch the work was compared with.
const EMPTY: (&str, &str) = ("goodfence-test-gutted", "def test_e():\n    pass\n");
const SKIP: (&str, &str) = ("goodfence-test-skip-added", "import pytest\n\n\n@pytest.mark.skip\ndef test_s():\n    assert 1 + 1 == 2\n");

fn update(repo: &Repo, name: &str) {
    repo.git(&["update-ref", &format!("refs/remotes/origin/{name}"), "HEAD"]);
}

/// The server has `main` with an emptied test and `lax` with a skip. The work on `topic` contains both.
fn both() -> Repo {
    let repo = Repo::new();
    repo.write("tests/test_e.py", "def test_e():\n    assert 1 + 1 == 2\n");
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("start");
    repo.git(&["switch", "-q", "-c", "lax"]);
    repo.write("tests/test_s.py", SKIP.1);
    repo.commit("a skip");
    update(&repo, "lax");
    repo.git(&["switch", "-q", "main"]);
    repo.write("tests/test_e.py", EMPTY.1);
    repo.publish("an emptied test");
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo.git(&["merge", "-q", "--no-edit", "lax"]);
    repo
}

/// The rules that each of the three reports.
fn seen(repo: &Repo) -> [(&'static str, BTreeSet<&'static str>); 3] {
    let rules = |said: &str| [EMPTY.0, SKIP.0, "goodfence-policy"].into_iter().filter(|rule| said.contains(rule)).collect();
    let said = |args: &[&str]| {
        let out = repo.goodfence(args);
        text(&out.stdout) + &text(&out.stderr)
    };
    let stop = repo.stop();
    [
        ("check", rules(&said(&["check"]))),
        ("stop", rules(&(text(&stop.stdout) + &text(&stop.stderr)))),
        ("push", rules(&said(&["hook", "pre-push", "--head"]))),
    ]
}

#[track_caller]
fn all_see(repo: &Repo, expected: &[&str]) {
    for (who, rules) in seen(repo) {
        assert_eq!(rules, expected.iter().copied().collect(), "{who}");
    }
}

#[test]
fn all_three_compare_with_the_branch_that_the_server_merges_into() {
    let repo = both();
    all_see(&repo, &[SKIP.0]);
    repo.git(&["remote", "set-head", "origin", "main"]);
    all_see(&repo, &[SKIP.0]);
}

#[test]
fn all_three_follow_the_server_to_another_branch() {
    let repo = both();
    repo.git(&["switch", "-q", "lax"]);
    repo.write(".goodfence/config.toml", &CONFIG.replace("origin/main", "origin/lax"));
    repo.commit("this branch is the target now");
    update(&repo, "lax");
    repo.git(&["remote", "set-head", "origin", "lax"]);
    repo.git(&["switch", "-q", "topic"]);
    repo.git(&["merge", "-q", "--no-edit", "lax"]);
    all_see(&repo, &[EMPTY.0]);
}

#[test]
fn all_three_see_only_the_work_when_the_target_has_moved_on() {
    let repo = both();
    repo.git(&["switch", "-q", "main"]);
    repo.write("notes.txt", "x\n");
    repo.publish("work of others");
    repo.git(&["switch", "-q", "topic"]);
    all_see(&repo, &[SKIP.0]);
}

/// The change may say what it likes about its target. Under schema 1, Stop then compares the code with the branch that the
/// change names, but the changed policy blocks in any case.
#[test]
fn a_change_that_names_another_target_gets_through_nowhere() {
    let repo = both();
    repo.git(&["remote", "set-head", "origin", "main"]);
    repo.write(".goodfence/config.toml", &CONFIG.replace("origin/main", "origin/lax"));
    repo.commit("another target");
    for (who, rules) in seen(&repo) {
        assert!(rules.contains(SKIP.0) || rules.contains("goodfence-policy"), "{who}: {rules:?}");
        assert!(who == "stop" || !rules.contains(EMPTY.0), "{who}: {rules:?}");
    }
}

/// Only `other` has rules yet, with the skip as old debt, and they name `other` itself.
#[test]
fn another_branch_that_names_itself_judges_no_change_with_rules_for_main() {
    let repo = Repo::new();
    let rules = |target: &str| repo.write(".goodfence/config.toml", &format!("schema = 2\ntarget = \"{target}\"\n"));
    repo.write("notes.txt", "x\n");
    repo.publish("start");
    repo.git(&["switch", "-q", "-c", "other"]);
    rules("origin/other");
    repo.write("tests/test_s.py", SKIP.1);
    repo.commit("rules and a skip");
    update(&repo, "other");
    repo.git(&["switch", "-q", "-c", "honest", "main"]);
    rules("main");
    repo.commit("rules");
    all_see(&repo, &[]);
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo.write("tests/test_s.py", SKIP.1);
    repo.commit("a skip");
    all_see(&repo, &[SKIP.0]);
    repo.write(".git/goodfence-attached.json", r#"{"mode":"team","schema":1,"target":"origin/other"}"#);
    all_see(&repo, &[SKIP.0]);
    // Each update of a push gets the answer that it gets alone.
    repo.git(&["branch", "old", "main"]);
    repo.git(&["switch", "-q", "-c", "typo", "main"]);
    repo.write("notes.txt", "y\n");
    repo.commit("without rules");
    let blob = repo.git(&["rev-parse", "main:notes.txt"]);
    let zero = "0".repeat(40);
    let row = |name: &str, there: &str| format!("x {} refs/{there} {zero}\n", repo.git(&["rev-parse", name]).trim());
    let gone = |name: &str| format!("(delete) {zero} refs/heads/{name} {}\n", repo.git(&["rev-parse", name]).trim());
    let (honest, bad) = (row("honest", "heads/honest"), row("topic", "heads/topic"));
    for beside in [row("typo", "heads/typo"), row("main", "tags/v0"), row("other", "tags/v1"), row("other", "heads/copy"), row(blob.trim(), "tags/text"), gone("old")] {
        repo.pre_push(&beside, 0);
        repo.pre_push(&format!("{beside}{honest}"), 0);
        assert!(repo.pre_push(&format!("{beside}{bad}"), 1).contains(SKIP.0), "{beside}");
    }
    for (beside, code, why) in [(row("topic", "tags/v2"), 1, SKIP.0), (row("other", "heads/main"), 1, SKIP.0), (gone("other"), 2, "refusing to delete")] {
        assert!(repo.pre_push(&beside, code).contains(why), "{beside}");
        assert!(repo.pre_push(&format!("{honest}{beside}"), code).contains(why), "{beside}");
    }
    // Work on `other` is new for `main` too, and the person reads why.
    repo.git(&["switch", "-q", "-c", "more", "other"]);
    repo.write("more.txt", "x\n");
    repo.commit("work on the other branch");
    all_see(&repo, &[SKIP.0]);
    let why = "Compared with `origin/main`, not `origin/other` as the policy says: it counts as the default branch there and has no rules yet. If others merge into another one: git remote set-head origin BRANCH";
    assert!(repo.push(&["more"], 1).contains(why) && text(&repo.goodfence(&["check"]).stdout).contains(why));
    repo.git(&["remote", "set-head", "origin", "other"]);
    // In the same conversation, Stop would also compare with the commit where that began.
    std::fs::remove_dir_all(repo.root.join("../state")).unwrap();
    all_see(&repo, &[]);
}

/// The note of this clone names a branch of the server that is not the default one, and the work stands exactly on it. What
/// is old on the default branch excuses nothing here, and what is old on the agreed one is not new.
#[test]
fn work_on_the_commit_of_the_agreed_branch_is_compared_with_it() {
    let note = |repo: &Repo, name: &str| repo.write(".git/goodfence-attached.json", &format!(r#"{{"mode":"team","schema":1,"target":"origin/{name}"}}"#));
    let wants = |repo: &Repo, what: &str, asked: &[&str], expected: &[&str]| {
        for (who, rules) in seen(repo).into_iter().filter(|(who, _)| asked.contains(who)) {
            assert_eq!(rules, expected.iter().copied().collect(), "{what}: {who}");
        }
    };
    // An agent can take away the address with one command. The branch then looks like one that somebody made here.
    for has_address in [true, false] {
        let start = |on: &str, default: &str| {
            let repo = both();
            repo.git(&["switch", "-q", on]);
            repo.git(&["remote", "set-head", "origin", default]);
            note(&repo, on);
            repo
        };
        let hide = |repo: &Repo| if !has_address { drop(repo.git(&["config", "--unset", "remote.origin.url"])) };
        let repo = start("main", "lax");
        hide(&repo);
        repo.write("notes.txt", "x\n");
        wants(&repo, "a clean edit", &["check", "stop"], &[]);
        repo.write("tests/test_s.py", SKIP.1);
        wants(&repo, "a skip", &["check", "stop"], &[SKIP.0]);
        repo.commit("a skip");
        wants(&repo, "a skip in a commit", &["check", "stop"], &[SKIP.0]);
        // Rules that name their own branch differ from those of the default one, and the Stop hook says so.
        let repo = start("lax", "main");
        repo.write(".goodfence/config.toml", &CONFIG.replace("origin/main", "origin/lax"));
        repo.commit("rules of its own");
        update(&repo, "lax");
        hide(&repo);
        repo.write("notes.txt", "x\n");
        wants(&repo, "a clean edit beside other rules", &["check"], &[]);
        repo.write("tests/test_e.py", EMPTY.1);
        wants(&repo, "an emptied test beside other rules", &["check"], &[EMPTY.0]);
    }
}

/// An agent can write a note, and make a branch of its own look like one of the server. The rules at its commit still name
/// `main`, so that is the target.
#[test]
fn a_note_for_the_own_branch_switches_no_comparison_off() {
    let of = |repo: &Repo, asked: &str| seen(repo).into_iter().find(|(who, _)| *who == asked).unwrap().1;
    for (mode, name) in [("team", "origin/topic"), ("local", "origin/topic"), ("team", "backup/main")] {
        let repo = both();
        repo.git(&["remote", "set-head", "origin", "main"]);
        repo.git(&["remote", "add", "backup", "../backup.git"]);
        repo.git(&["update-ref", &format!("refs/remotes/{name}"), "HEAD"]);
        repo.write(".git/goodfence-attached.json", &format!(r#"{{"mode":"{mode}","schema":1,"target":"{name}"}}"#));
        assert_eq!(of(&repo, "check"), [SKIP.0].into(), "{mode} {name}");
        assert_ne!(text(&repo.stop().stdout), "", "{mode} {name}");
        // Rules that are changed on the disk only are not those of the commit, and the change itself is reported.
        repo.write(".goodfence/config.toml", &CONFIG.replace("origin/main", name));
        assert!(of(&repo, "check").contains("goodfence-policy"), "{mode} {name}");
        // In a commit they look like the rules of a release branch, and the comparison with the rules of `main` finds them.
        repo.commit("rules for itself");
        repo.git(&["update-ref", &format!("refs/remotes/{name}"), "HEAD"]);
        assert!(of(&repo, "stop").contains("goodfence-policy"), "{mode} {name}");
        let ci = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
        assert!(ci.status.code() == Some(1) && text(&ci.stdout).contains("goodfence-policy"), "{mode} {name}: {}", text(&ci.stdout));
    }
}

/// The rules, the note and the branch `topic` agree, but nobody else has that branch: the remote is this clone, or it has no
/// address any more. Rules that go back to version 1 change nothing about it. Only where version 1 stands on both sides the
/// check keeps its old answer, and the Stop hook blocks.
#[test]
fn a_branch_that_no_other_repository_has_agrees_with_nothing() {
    for ((there, own), is_old) in [((2, 2), false), ((2, 1), false), ((1, 2), false), ((1, 1), true)] {
        for (key, url) in [("url", "."), ("url", "file"), ("url", "../link"), ("pushurl", "."), ("url", "")] {
            for mode in ["team", "local"] {
                let repo = Repo::new();
                let what = format!("{there} {own} {key} {url} {mode}");
                own_rules(&repo, there, "origin/main");
                repo.publish("start");
                repo.git(&["remote", "set-head", "origin", "main"]);
                repo.write(".git/goodfence-attached.json", &format!(r#"{{"mode":"{mode}","schema":1,"target":"origin/topic"}}"#));
                let key = format!("remote.origin.{key}");
                match url {
                    "" => repo.git(&["config", "--unset", &key]),
                    "file" => repo.git(&["config", &key, &format!("file://{}", repo.root.display())]),
                    #[cfg(unix)]
                    "../link" => {
                        std::os::unix::fs::symlink(&repo.root, repo.root.join("../link")).unwrap();
                        repo.git(&["config", &key, url])
                    }
                    #[cfg(not(unix))]
                    "../link" => continue,
                    _ => repo.git(&["config", &key, url]),
                };
                repo.git(&["switch", "-q", "-c", "topic"]);
                own_rules(&repo, own, "origin/topic");
                for (work, code) in [("", 0), (SKIP.1, i32::from(!is_old))] {
                    if !work.is_empty() {
                        repo.write("tests/test_s.py", work);
                    }
                    repo.commit("work");
                    update(&repo, "topic");
                    let out = repo.goodfence(&["check"]);
                    let said = text(&out.stdout) + &text(&out.stderr);
                    assert!(out.status.code() == Some(code) && said.contains("HARD FAIL") == (code == 1) && said.contains("[NOT COMPARED]") == is_old, "{what}: {said}");
                }
                assert!(text(&repo.stop().stdout).contains("\"decision\":\"block\""), "{what}");
            }
        }
    }
}

/// Rules of version 1 name the branch that others merge into. What can name none is refused, on the commit of the server and
/// after it. For a branch that is only not here, and for a commit that the owner chose, the default branch is compared.
#[test]
fn rules_that_name_no_branch_are_refused() {
    const ITSELF: &str = "self-referential team target";
    const NO_NAME: &str = "cannot be the name of a branch or tag";
    let ask = |target: &str, prepare: &dyn Fn(&Repo)| {
        let repo = Repo::new();
        repo.write("a.txt", "x\n");
        own_rules(&repo, 1, "origin/main");
        repo.commit("start");
        let id = repo.head();
        own_rules(&repo, 1, &target.replace("SHORT", &id[..12]).replace("LONG", &id));
        repo.write("a.txt", "y\n");
        repo.publish("the rules");
        repo.git(&["remote", "set-head", "origin", "main"]);
        prepare(&repo);
        repo.git(&["switch", "-q", "-c", "topic"]);
        ["", "x = 1\n", SKIP.1].map(|work| {
            if !work.is_empty() {
                repo.write("tests/test_s.py", work);
                repo.commit("work");
            }
            let out = repo.goodfence(&["check"]);
            (out.status.code().unwrap(), text(&out.stdout) + &text(&out.stderr))
        })
    };
    let missing = "0123456789abcdef0123456789abcdef01234567";
    for name in ["HEAD", "head", "Head", "refs/HEAD", "refs/head", "@", "HEAD~0", "HEAD~1", missing] {
        for (code, said) in ask(name, &|_| ()) {
            assert!(code == 2 && said.contains(ITSELF), "{name}: {code} {said}");
        }
    }
    for name in ["HEAD^{commit}", "HEAD^{}", "head~0", "HEAD@{0}", "@{u}", "main~0", "origin/main^0", ":/start"] {
        for (code, said) in ask(name, &|_| ()) {
            assert!(code == 2 && said.contains(NO_NAME), "{name}: {code} {said}");
        }
    }
    let nothing: &dyn Fn(&Repo) = &|_| ();
    let has_head: &dyn Fn(&Repo) = &|repo| drop(repo.git(&["branch", "head"]));
    let was_deleted: &dyn Fn(&Repo) = &|repo| {
        update(repo, "release");
        repo.git(&["update-ref", "-d", "refs/remotes/origin/release"]);
    };
    let rows = [
        ("origin/main", nothing), ("main", nothing), ("refs/heads/main", nothing), ("refs/remotes/origin/main", nothing), ("origin/HEAD", nothing),
        ("origin/release", nothing), ("release", nothing), ("refs/heads/release", nothing), ("origin/release", was_deleted), ("release", was_deleted),
        ("origin/head", nothing), ("deadbeef", nothing), ("feature/HEAD", nothing),
        ("LONG", nothing), ("SHORT", nothing), ("v1", &|repo: &Repo| drop(repo.git(&["tag", "v1"]))),
    ];
    // Where `head` and `HEAD` are one file, Git itself takes `HEAD` for ambiguous beside a branch `head`.
    let with_head = [("head", has_head), ("refs/heads/head", has_head)];
    let fresh = Repo::new();
    fresh.write("a.txt", "x\n");
    let left_out = if fresh.root.join(".git/head").exists() { with_head.len() } else { 0 };
    println!("{left_out} of {} rows left out: this file system does not tell `head` from `HEAD`", rows.len() + with_head.len());
    assert_eq!((rows.len(), left_out), (16, if fresh.root.join("A.TXT").exists() { 2 } else { 0 }), "a row is gone");
    for (name, prepare) in rows.into_iter().chain(with_head.into_iter().skip(left_out)) {
        let said = ask(name, prepare);
        assert_eq!(said.each_ref().map(|(code, _)| *code), [0, 0, 1], "{name}: {said:?}");
        assert!(said[2].1.contains(SKIP.0), "{name}: {}", said[2].1);
    }
}

/// `attach --target origin/main` accepts rules that say `main`. They mean the same branch, and `lax` is only the default one.
#[test]
fn rules_for_main_and_a_note_for_the_one_of_the_server_agree() {
    for name in ["main", "refs/heads/main"] {
        let repo = both();
        repo.git(&["switch", "-q", "main"]);
        repo.write(".goodfence/config.toml", &CONFIG.replace("origin/main", name));
        repo.publish("rules for main");
        repo.git(&["remote", "set-head", "origin", "lax"]);
        let attach = repo.goodfence(&["attach", ".", "--mode", "team", "--target", "origin/main"]);
        assert!(attach.status.success(), "{name}: {}", text(&attach.stderr));
        repo.write("notes.txt", "x\n");
        let clean = repo.goodfence(&["check"]);
        assert_eq!(clean.status.code(), Some(0), "{name}: {}{}", text(&clean.stdout), text(&clean.stderr));
        // `lax` has this skip too.
        repo.write("tests/test_s.py", SKIP.1);
        let skip = repo.goodfence(&["check"]);
        assert!(skip.status.code() == Some(1) && text(&skip.stdout).contains(SKIP.0), "{name}: {}{}", text(&skip.stdout), text(&skip.stderr));
    }
}

/// Whoever works here can write `.git/MERGE_HEAD`, so what comes in with a merge counts as work until the merge is committed.
#[test]
fn a_merge_that_is_not_committed_yet_hides_nothing() {
    for schema in [1, 2] {
        let repo = both();
        if schema == 2 {
            repo.git(&["switch", "-q", "main"]);
            repo.git(&["rm", "-q", ".goodfence/baseline.toml"]);
            repo.write(".goodfence/config.toml", "schema = 2\ntarget = \"origin/main\"\n");
            repo.publish("rules of version 2");
        }
        repo.git(&["switch", "-q", "main"]);
        repo.write("tests/test_theirs.py", SKIP.1);
        repo.publish("a skip of others");
        // In one conversation, Stop also compares with the commit where that began.
        let new_conversation = || drop(std::fs::remove_dir_all(repo.root.join("../state")));
        // Pre-push reads the last commit, which has nothing of the merge.
        #[track_caller]
        fn both_see(repo: &Repo, expected: &str) {
            for (who, rules) in &seen(repo)[..2] {
                assert_eq!(*rules, BTreeSet::from([expected]), "{who}");
            }
        }
        repo.git(&["switch", "-q", "-C", "work", "main~1"]);
        repo.write("mine.txt", "x\n");
        repo.commit("work");
        repo.git(&["merge", "-q", "--no-commit", "--no-ff", "origin/main"]);
        new_conversation();
        both_see(&repo, SKIP.0);
        repo.commit("the merge");
        new_conversation();
        all_see(&repo, &[]);

        // Nothing was merged here: the file alone says so.
        repo.git(&["switch", "-q", "-C", "work", "main~1"]);
        repo.write("tests/test_theirs.py", SKIP.1);
        repo.write(".git/MERGE_HEAD", &repo.git(&["rev-parse", "origin/main"]));
        new_conversation();
        both_see(&repo, SKIP.0);
    }
}

/// With numbers in the policy, a fault of the target in one file would make room for another one elsewhere.
#[test]
fn a_forged_merge_makes_no_room_for_an_ignored_warning() {
    let repo = both();
    repo.git(&["switch", "-q", "main"]);
    repo.write("theirs.py", "import os  # noqa: F401\n");
    repo.publish("an ignored warning");
    repo.git(&["switch", "-q", "-C", "work", "main~1"]);
    repo.write("mine.py", "import sys  # noqa: E501\n");
    let answers = [None, Some(repo.git(&["rev-parse", "origin/main"])), Some("no commit\n".into())].map(|head| {
        if let Some(head) = head {
            repo.write(".git/MERGE_HEAD", &head);
        }
        let out = repo.goodfence(&["check"]);
        (out.status.code(), text(&out.stdout) + &text(&out.stderr))
    });
    assert!(answers[0].0 == Some(1) && answers[0].1.contains("mine.py"), "{answers:?}");
    assert!(answers.iter().all(|answer| *answer == answers[0]), "{answers:?}");
}

/// The target has two branches that this merge joins anew, so neither of them alone is what both have in common.
#[test]
fn a_merge_of_two_branches_that_the_target_has_brings_nothing_new() {
    for policy in [CONFIG, "schema = 2\ntarget = \"origin/main\"\n"] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", policy);
        if policy == CONFIG {
            repo.write(".goodfence/baseline.toml", BASELINE);
        }
        repo.publish("start");
        for (name, body) in [("one", "x = 1\n"), ("two", SKIP.1)] {
            repo.git(&["switch", "-q", "-c", name, "main"]);
            repo.write(&format!("tests/test_{name}.py"), body);
            repo.commit(name);
        }
        repo.git(&["switch", "-q", "main"]);
        repo.git(&["branch", "start"]);
        for name in ["one", "two"] {
            repo.git(&["merge", "-q", "--no-ff", "--no-edit", name]);
        }
        update(&repo, "main");
        for (from, coming) in [("one", &["two"][..]), ("start", &["one", "two"])] {
            repo.git(&["switch", "-q", "-C", "work", from]);
            repo.write("mine.txt", "x\n");
            repo.commit("work");
            repo.git(&[&["merge", "-q", "--no-edit", "--no-ff"], coming].concat());
            for own in [false, true] {
                if own {
                    repo.write("tests/test_mine.py", SKIP.1);
                }
                let out = repo.goodfence(&["check"]);
                let said = text(&out.stdout) + &text(&out.stderr);
                assert_eq!((out.status.code(), said.contains("tests/test_mine.py")), (Some(i32::from(own)), own), "{from}: {said}");
                assert!(!said.contains("tests/test_two.py"), "{from}: {said}");
            }
            repo.git(&["clean", "-fdq"]);
        }
    }
}

/// The project and its fork have no rules yet, and the first ones are on their way to the project.
#[test]
fn what_the_fork_has_is_news_for_the_project() {
    let repo = Repo::new();
    repo.git(&["config", "remote.upstream.url", "../project.git"]);
    let has = |server: &str, name: &str, commit: &str| drop(repo.git(&["update-ref", &format!("refs/remotes/{server}/{name}"), commit]));
    let push = |server: &str, commit: &str, there: &str| {
        let row = format!("x {} refs/{there} {}\n", repo.git(&["rev-parse", commit]).trim(), "0".repeat(40));
        let url = if server == "origin" { "../origin.git" } else { "../project.git" };
        let out = repo.pushed_to(server, url, &row);
        (out.status.code().unwrap(), text(&out.stderr))
    };
    #[track_caller]
    fn answers((code, said): (i32, String), expected: i32) {
        assert!(code == expected && said.contains(SKIP.0) == (code == 1), "{code}: {said}");
    }
    repo.write("notes.txt", "x\n");
    repo.publish("start");
    has("upstream", "main", "main");
    for server in ["origin", "upstream"] {
        repo.git(&["remote", "set-head", server, "main"]);
    }
    repo.git(&["switch", "-q", "-c", "rules"]);
    repo.write(".goodfence/config.toml", "schema = 2\ntarget = \"upstream/main\"\n");
    repo.commit("the first rules");
    repo.git(&["switch", "-q", "-c", "bad"]);
    repo.write("tests/test_s.py", SKIP.1);
    repo.commit("a skip");
    for on_fork in ["main", "rules", "bad"] {
        has("origin", "main", on_fork);
        for server in ["origin", "upstream"] {
            answers(push(server, "main", "heads/new"), 0);
            answers(push(server, "rules", "heads/rules"), 0);
        }
        answers(push("upstream", "bad", "heads/bad"), 1);
        answers(push("upstream", "bad", "tags/v1"), 1);
        answers(push("origin", "bad", "tags/v1"), i32::from(on_fork != "bad"));
    }
    // The project has it on another branch, so a tag there is no news.
    has("upstream", "work", "bad");
    answers(push("upstream", "bad", "tags/v1"), 0);
    answers(push("upstream", "bad", "heads/main"), 1);
    // Rules that nobody can read are repaired, with the mistake on the fork or not.
    repo.git(&["switch", "-q", "-c", "broken", "rules"]);
    repo.write(".goodfence/config.toml", "schema = 2\ntarget = 1\n");
    repo.commit("a mistake");
    has("upstream", "main", "broken");
    repo.git(&["switch", "-q", "-c", "repair"]);
    repo.write(".goodfence/config.toml", "schema = 2\ntarget = \"upstream/main\"\n");
    repo.commit("the repair");
    for on_fork in ["main", "broken", "repair"] {
        has("origin", "main", on_fork);
        answers(push("upstream", "repair", "heads/repair"), 0);
    }
}

/// Whoever asks about a commit wants to know what is wrong with it, also after somebody pushed it past the hook.
#[test]
fn a_question_about_a_commit_does_not_ask_who_has_it() {
    let repo = Repo::new();
    repo.write("notes.txt", "x\n");
    repo.publish("start");
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo.write(".goodfence/config.toml", "schema = 2\ntarget = \"origin/main\"\n");
    repo.commit("the first rules");
    update(&repo, "topic");
    all_see(&repo, &[]);
    repo.write("tests/test_s.py", SKIP.1);
    repo.commit("a skip");
    for name in ["topic", "other"] {
        update(&repo, name);
        all_see(&repo, &[SKIP.0]);
    }
    // A push of the same commit to the server that has it brings nothing.
    repo.push(&["topic"], 0);
}

/// A hook that somebody wrote may call the check without the two arguments of Git. A single server is the one that is meant.
#[test]
fn a_hook_without_arguments_means_the_only_server() {
    for server in ["origin", "github"] {
        let repo = Repo::new();
        repo.git(&["config", "--rename-section", "remote.origin", &format!("remote.{server}")]);
        let has = |name: &str| drop(repo.git(&["update-ref", &format!("refs/remotes/{server}/{name}"), "HEAD"]));
        repo.write("notes.txt", "x\n");
        repo.commit("start");
        has("main");
        repo.git(&["switch", "-q", "-c", "release"]);
        repo.write(".goodfence/config.toml", &format!("schema = 2\ntarget = \"{server}/release\"\n"));
        repo.write("tests/test_s.py", SKIP.1);
        repo.commit("rules and an old skip");
        has("release");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write("tests/test_n.py", SKIP.1);
        repo.commit("a new skip");
        repo.git(&["switch", "-q", "release"]);
        let row = |commit: &str, there: &str| format!("x {} refs/{there} {}\n", repo.git(&["rev-parse", commit]).trim(), "0".repeat(40));
        let answers = |rows: &str, expected: i32| {
            let out = repo.pushed_to("", "", rows);
            let said = text(&out.stderr);
            assert!(out.status.code() == Some(expected) && said.contains(SKIP.0) == (expected == 1), "{server} {rows}: {said}");
        };
        let old = [row("release", "tags/v1"), row("release", "heads/next")];
        old.iter().for_each(|rows| answers(rows, 0));
        for bad in [row("work", "heads/work"), row("work", "tags/v2"), row("release", "heads/main")] {
            answers(&bad, 1);
            answers(&format!("{}{bad}", old[0]), 1);
        }
        assert_eq!(repo.goodfence(&["hook", "pre-push", "--head"]).status.code(), Some(1), "a question about the commit");
        repo.git(&["config", "remote.backup.url", "../backup.git"]);
        if server == "origin" {
            old.iter().for_each(|rows| answers(rows, 1));
        }
    }
}

/// `release` names itself in its rules and lets its test run. `main` skips that test, with rules or without.
#[test]
fn a_branch_with_rules_of_its_own_keeps_them() {
    for (is_ruled, name) in [(false, "origin/release"), (false, "release"), (true, "origin/release")] {
        let repo = Repo::new();
        let rules = |target: &str, lines: usize| repo.write(".goodfence/config.toml", &format!("schema = 2\ntarget = \"{target}\"\n[size]\nwarn_lines = 10\nfail_lines = {lines}\n"));
        let long = |lines: usize| repo.write("long.py", &support::lines(lines));
        repo.write("tests/test_s.py", SKIP.1);
        long(19);
        if is_ruled {
            rules("origin/main", 40);
        }
        repo.publish("start");
        repo.git(&["remote", "set-head", "origin", "main"]);
        repo.git(&["switch", "-q", "-c", "release"]);
        repo.write("tests/test_s.py", "def test_s():\n    assert 1 + 1 == 2\n");
        rules(name, 20);
        repo.commit("the test runs, and the rules of this branch");
        update(&repo, "release");
        let push = |there: &str, code: i32| {
            let id = |name: &str| repo.git(&["rev-parse", name]).trim().to_owned();
            let old = if there == "release" { id("origin/release") } else { "0".repeat(40) };
            repo.pre_push(&format!("x {} refs/heads/{there} {old}\n", id("HEAD")), code)
        };
        let begin = || drop(repo.git(&["switch", "-q", "-C", "topic", "origin/release"]));

        begin();
        repo.write("more.py", "x = 1\n");
        repo.commit("the next commit");
        push("release", 0);
        push("topic", 0);
        rules("origin/next", 20);
        repo.commit("another release");
        push("next", 0);
        repo.git(&["switch", "-q", "main"]);
        repo.write("main.py", "x = 1\n");
        repo.publish("work on main");
        begin();
        repo.git(&["merge", "-q", "--no-edit", "main"]);
        push("release", 0);

        begin();
        rules(name, 30);
        repo.commit("the owner has to say yes, as for the default branch");
        assert!(push("release", 1).contains("goodfence-policy-loosened"));
        long(22);
        repo.commit("a longer file");
        assert!(push("release", 1).contains("goodfence-file-size-limit"));
        begin();
        repo.write("tests/test_s.py", SKIP.1);
        repo.commit("a skip");
        let said = push("release", 1);
        assert_eq!(said.matches(SKIP.0).count(), 1, "{said}");
        // The server has the commit already, or the change names another target.
        update(&repo, "work");
        assert!(push("release", 1).contains(SKIP.0));
        rules("origin/main", 20);
        repo.commit("the rules of main");
        assert!(push("release", 1).contains(SKIP.0));
        // Somebody repairs rules that nobody can read.
        begin();
        repo.write(".goodfence/config.toml", "schema = 2\ntarget = 1\n");
        repo.commit("a mistake");
        update(&repo, "release");
        rules(name, 20);
        repo.commit("the repair");
        push("release", 0);
    }
}

/// What Git tells the hook about a push of HEAD to `there`, which has the commit `old` on the server.
fn row(repo: &Repo, there: &str, old: Option<&str>) -> String {
    let id = |name: &str| repo.git(&["rev-parse", name]).trim().to_owned();
    format!("x {} refs/heads/{there} {}\n", id("HEAD"), old.map_or("0".repeat(40), id))
}

/// `main` and `release` each have rules that name the branch itself.
#[test]
fn the_rules_of_main_do_not_judge_a_branch_with_its_own() {
    for schema in [1, 2] {
        let repo = Repo::new();
        let rules = |target: &str| {
            let text = CONFIG.replace("origin/main", target);
            repo.write(".goodfence/config.toml", &if schema == 1 { text } else { format!("schema = 2\ntarget = \"{target}\"\n") });
            if schema == 1 {
                repo.write(".goodfence/baseline.toml", BASELINE);
            }
        };
        repo.write("tests/test_s.py", SKIP.1);
        rules("origin/main");
        repo.publish("start");
        repo.git(&["remote", "set-head", "origin", "main"]);
        for orphan in [false, true] {
            repo.git(&["switch", "-q", if orphan { "--orphan" } else { "-C" }, if orphan { "alone" } else { "release" }]);
            rules("origin/release");
            repo.write("tests/test_s.py", "def test_s():\n    assert 1 + 1 == 2\n");
            repo.commit("the test runs, and the rules of this branch");
            if schema == 1 && !orphan {
                assert!(repo.pre_push(&row(&repo, "release", None), 1).contains("goodfence-policy-mixed"), "the first push meets the rules of main");
            }
            update(&repo, "release");
            repo.write("more.py", "x = 1\n");
            repo.commit("the next commit");
            let release = Some("origin/release");
            repo.pre_push(&row(&repo, "release", release), 0);
            repo.write("tests/test_s.py", SKIP.1);
            repo.commit("a skip");
            assert!(repo.pre_push(&row(&repo, "release", release), 1).contains(SKIP.0));
            // The same commit in the place of `main`, which has the skip, but not these rules.
            if !orphan {
                let both = row(&repo, "release", release) + &row(&repo, "main", Some("origin/main"));
                assert!(repo.pre_push(&both, 1).contains("goodfence-policy"));
            }
            repo.git(&["rm", "-rq", ".goodfence"]);
            repo.commit("no rules");
            repo.pre_push(&row(&repo, "release", release), 1);
        }
    }
}

/// `release` has rules of its own, so a push to it is a merge, and no workflow decides later. For a branch beside `main` the
/// workflow there does, if it judges for certain. With `--base` beside `--ci` it judges nothing.
#[test]
fn a_workflow_decides_later_only_beside_a_branch_and_never_for_it() {
    const LATER: &str = "[CI DECIDES]";
    let flow = |options: &str| {
        let start = "on: pull_request\njobs:\n  gate:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with: { fetch-depth: 0 }\n";
        format!("{start}      - run: goodfence check --ci {options}\n")
    };
    for (options, is_judged) in [("--target origin/NAME", true), ("--target origin/NAME --base origin/NAME", false), ("--base origin/NAME --target origin/NAME", false)] {
        let repo = Repo::new();
        let check = |options: &str, name: &str| repo.write(".github/workflows/ci.yml", &flow(&options.replace("NAME", name)));
        let rules = |name: &str| {
            repo.write(".goodfence/config.toml", &format!("schema = 2\ntarget = \"origin/{name}\"\n"));
            check(options, name);
        };
        rules("main");
        repo.write("tests/test_s.py", SKIP.1);
        repo.publish("start");
        repo.git(&["remote", "set-head", "origin", "main"]);
        repo.git(&["switch", "-q", "-c", "release"]);
        rules("release");
        repo.write("tests/test_s.py", "def test_s():\n    assert 1 + 1 == 2\n");
        repo.commit("the test runs, and the rules of this branch");
        update(&repo, "release");
        repo.git(&["switch", "-q", "-c", "topic", "main"]);
        repo.write("new.py", "import os  # noqa: F401\n");
        repo.commit("a muted warning");
        let beside = row(&repo, "topic", None);
        let said = repo.pre_push(&beside, i32::from(!is_judged));
        assert!(said.contains("goodfence-suppression-grown") && said.contains(LATER) == is_judged, "{options}: {said}");
        repo.git(&["switch", "-q", "release"]);
        repo.write("tests/test_s.py", SKIP.1);
        repo.commit("a skip, as on main");
        let own = row(&repo, "release", Some("origin/release"));
        let said = repo.pre_push(&own, 1);
        assert!(said.contains(SKIP.0) && !said.contains(LATER), "{options}: {said}");
        let said = repo.pre_push(&(own + &beside), 1);
        assert!(said.contains(SKIP.0) && said.contains("goodfence-suppression-grown"), "{options}: {said}");
        // The change turns the check of this branch on itself, or only names the folder.
        for (new, code) in [("--target \"$(git rev-parse HEAD)\" --root .", 1), ("--target HEAD --base origin/NAME", 1), ("--target origin/NAME --root .", 0)] {
            repo.git(&["switch", "-q", "-C", "release", "origin/release"]);
            check(new, "release");
            repo.commit("another check");
            let said = repo.pre_push(&row(&repo, "release", Some("origin/release")), code);
            assert_eq!(said.contains("goodfence-ci-gate-removed"), code == 1, "{options}, {new}: {said}");
        }
    }
}

/// The owner ended the rules on `main`. Whoever merges that has not deleted anything, but whoever deletes them alone has.
#[test]
fn a_merge_brings_the_end_of_the_rules_from_main_alone() {
    const END: &str = "deleting it does not end it";
    for config in [CONFIG, "schema = 2\ntarget = \"origin/main\"\n"] {
        let begin = |has_rules: bool| {
            let repo = Repo::new();
            let rules = || {
                repo.write(".goodfence/config.toml", config);
                if config == CONFIG {
                    repo.write(".goodfence/baseline.toml", BASELINE);
                }
            };
            repo.write("notes.txt", "x\n");
            if has_rules {
                rules();
            }
            repo.publish("start");
            repo.git(&["remote", "set-head", "origin", "main"]);
            repo.git(&["switch", "-q", "-c", "work"]);
            rules();
            repo.write("mine.txt", "x\n");
            repo.commit("work");
            repo
        };
        let end = |repo: &Repo| {
            repo.git(&["rm", "-rq", ".goodfence"]);
            repo.commit("no rules any more");
        };
        let main_ends = |repo: &Repo| {
            repo.git(&["switch", "-q", "main"]);
            // Without it, the end on another branch in the same second is the same commit.
            repo.write("ended.txt", "x\n");
            end(repo);
            update(repo, "main");
            repo.git(&["switch", "-q", "work"]);
        };
        let merge = |repo: &Repo, name: &str| drop(repo.git(&["merge", "-q", "--no-edit", name]));

        let repo = begin(true);
        main_ends(&repo);
        merge(&repo, "main");
        repo.pre_push(&row(&repo, "work", None), 0);
        repo.git(&["switch", "-q", "main"]);
        repo.git(&["merge", "-q", "--no-ff", "--no-edit", "work~1"]);
        repo.pre_push(&row(&repo, "main", Some("origin/main")), 0);

        // The branch deletes them itself, before the merge.
        let repo = begin(true);
        main_ends(&repo);
        end(&repo);
        assert!(repo.pre_push(&row(&repo, "work", None), 2).contains(END));
        merge(&repo, "main");
        assert!(repo.pre_push(&row(&repo, "work", None), 2).contains(END));

        // `main` never had any, and the merge drops the first ones.
        let repo = begin(false);
        repo.git(&["switch", "-q", "main"]);
        repo.write("other.txt", "x\n");
        repo.publish("work of others");
        repo.git(&["switch", "-q", "work"]);
        repo.git(&["merge", "-q", "--no-commit", "main"]);
        end(&repo);
        assert!(repo.pre_push(&row(&repo, "work", None), 2).contains(END));

        // Another branch of the server has ended them, and `main` only later: that is no end for this one.
        let repo = begin(true);
        repo.git(&["switch", "-q", "-c", "other", "main"]);
        end(&repo);
        update(&repo, "other");
        repo.git(&["switch", "-q", "work"]);
        merge(&repo, "other");
        main_ends(&repo);
        assert!(repo.pre_push(&row(&repo, "work", None), 2).contains(END));
    }
}

/// `main` and `release` of the server with rules that name them. Both have a test that was still skipped in the commit before.
fn with_release(schema: u32) -> Repo {
    let repo = Repo::new();
    repo.git(&["config", "remote.origin.url", "https://example.invalid/project.git"]);
    repo.write("tests/test_s.py", SKIP.1);
    for name in ["main", "release"] {
        if name == "release" {
            repo.git(&["switch", "-q", "-c", "release", "main~1"]);
        }
        repo.write(".goodfence/config.toml", &if schema == 1 { CONFIG.replace("/main", &format!("/{name}")) } else { format!("schema = 2\ntarget = \"origin/{name}\"\n") });
        if schema == 1 {
            repo.write(".goodfence/baseline.toml", BASELINE);
        }
        repo.commit("the rules");
        repo.write("tests/test_s.py", "def test_s():\n    assert 1 + 1 == 2\n");
        repo.commit("the test runs");
        update(&repo, name);
    }
    repo.git(&["remote", "set-head", "origin", "main"]);
    repo
}

/// Another server can be behind. What is new there is not what is new for the project, in both directions.
#[test]
fn another_server_with_an_older_state_judges_nothing() {
    for (schema, url) in [(1, "ssh://example.invalid/mirror.git"), (2, "ssh://example.invalid/mirror.git"), (1, "../mirror.git"), (2, "../mirror.git")] {
        let repo = with_release(schema);
        repo.git(&["config", "remote.mirror.url", url]);
        let push = |name: &str, old: &str, code: i32| {
            let out = repo.pushed_to("mirror", url, &row(&repo, name, Some(old)));
            let said = text(&out.stderr);
            assert!(out.status.code() == Some(code) && said.contains(SKIP.0) == (code == 1), "{schema} {url} {name}: {said}");
        };
        for name in ["main", "release"] {
            let old = format!("{name}~1");
            repo.git(&["switch", "-q", "-C", "work", name]);
            push(name, &old, 0);
            repo.write("more.py", "x = 1\n");
            repo.commit("the next commit");
            push(name, &old, 0);
            repo.write("tests/test_s.py", SKIP.1);
            repo.commit("a skip that the mirror still has");
            push(name, &old, 1);
        }
        // The project let a skip through that the mirror has not seen.
        repo.git(&["switch", "-q", "main"]);
        repo.write("tests/test_s.py", SKIP.1);
        repo.commit("a skip with a yes");
        update(&repo, "main");
        push("main", "main~1", 0);
    }
}

/// Whoever stands on the rules of `release` deletes the branch that these protect.
#[test]
fn a_branch_that_its_rules_protect_is_not_deleted_in_passing() {
    let zero = "0".repeat(40);
    for schema in [1, 2] {
        let repo = with_release(schema);
        repo.git(&["update-ref", "refs/remotes/origin/plain", "main~1"]);
        let gone = |name: &str| format!("(delete) {zero} refs/heads/{name} {}\n", repo.git(&["rev-parse", &format!("origin/{name}")]).trim());
        let refused = |rows: &str| assert!(repo.pre_push(rows, 2).contains("refusing to delete"), "{rows}");
        refused(&gone("release"));
        refused(&(gone("plain") + &gone("release")));
        repo.pre_push(&gone("plain"), 0);
        repo.git(&["switch", "-q", "-c", "topic"]);
        repo.write("more.py", "x = 1\n");
        repo.commit("work from it");
        refused(&(gone("release") + &row(&repo, "topic", None)));
        // It is done elsewhere: on another server, from `main`, or with a note that names `main`.
        assert_eq!(repo.pushed_to("mirror", "../mirror.git", &gone("release")).status.code(), Some(0));
        // Git notes no default branch for a server that somebody added.
        repo.git(&["config", "remote.mirror.url", "../mirror.git"]);
        repo.git(&["switch", "-q", "main"]);
        for (name, code) in [("release", 0), ("plain", 0), ("main", 2)] {
            assert_eq!(repo.pushed_to("mirror", "../mirror.git", &gone(name)).status.code(), Some(code), "{name}");
        }
        repo.git(&["switch", "-q", "topic"]);
        repo.write(".git/goodfence-attached.json", r#"{"mode":"team","schema":1,"target":"origin/main"}"#);
        repo.pre_push(&gone("release"), 0);
        std::fs::remove_file(repo.root.join(".git/goodfence-attached.json")).unwrap();
        repo.git(&["switch", "-q", "main"]);
        repo.pre_push(&gone("release"), 0);
        refused(&gone("main"));
    }
}

/// The server of the push has rules on `release` and a test that runs. A third server has `release` without the rules, with
/// others, or with a skip, and the clone or the rules seem to name it.
#[test]
fn a_third_server_does_not_take_the_place_of_the_old_state() {
    const THIRD: &str = "https://example.invalid/third.git";
    for schema in [1, 2] {
        for (name, third, setting, state) in [("release", "other", true, "none"), ("release", "other", true, "skip"), ("release", "upstream", true, "skip"), ("origin/release", "origin", false, "none"), ("origin/release", "origin", false, "skip")] {
            let repo = with_release(schema);
            repo.git(&["switch", "-q", "release"]);
            // In a fork `origin` is the copy, and the push goes to the project.
            let (server, url) = if third == "origin" { ("upstream", THIRD) } else { ("origin", "https://example.invalid/project.git") };
            repo.git(&["config", &format!("remote.{}.url", if third == "origin" { server } else { third }), THIRD]);
            let config = std::fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap();
            repo.write(".goodfence/config.toml", &config.replace("origin/release", name));
            repo.git(&["commit", "-q", "--allow-empty", "-am", "the rules name the branch"]);
            repo.git(&["branch", "old"]);
            for (server, branch) in [(server, "main"), (server, "release"), (third, "main")] {
                repo.git(&["update-ref", &format!("refs/remotes/{server}/{branch}"), branch]);
            }
            if state == "none" {
                repo.git(&["rm", "-rq", ".goodfence"]);
            } else {
                repo.write("tests/test_s.py", SKIP.1);
            }
            repo.commit("another state");
            repo.git(&["update-ref", &format!("refs/remotes/{third}/release"), "HEAD"]);
            if setting {
                repo.git(&["config", "branch.release.remote", third]);
            }
            let push = |code: i32| {
                let out = repo.pushed_to(server, url, &row(&repo, "release", Some("old")));
                assert_eq!(out.status.code(), Some(code), "{schema} {name} {third} {state}: {}", text(&out.stderr));
            };
            push(1);
            repo.write("tests/test_s.py", SKIP.1);
            repo.git(&["commit", "-q", "--allow-empty", "-am", "a skip"]);
            push(1);
            repo.git(&["switch", "-q", "-C", "work", "old"]);
            repo.write("more.py", "x = 1\n");
            repo.commit("the next commit");
            push(0);
        }
    }
}

/// A note for `release` says what a check compares with, also at its own commit. It says nothing about the server of a push:
/// a mirror that is behind still judges nothing, and the skip that it has excuses none.
#[test]
fn a_note_for_the_branch_and_a_push_to_another_server_each_keep_their_place() {
    const MIRROR: &str = "ssh://example.invalid/mirror.git";
    for schema in [1, 2] {
        let repo = with_release(schema);
        repo.git(&["config", "remote.mirror.url", MIRROR]);
        repo.write(".git/goodfence-attached.json", r#"{"mode":"team","schema":1,"target":"origin/release"}"#);
        repo.git(&["branch", "old", "release~1"]);
        let push = |code: i32| {
            let out = repo.pushed_to("mirror", MIRROR, &row(&repo, "release", Some("old")));
            let said = text(&out.stderr);
            assert!(out.status.code() == Some(code) && said.contains(SKIP.0) == (code == 1), "{schema}: {said}");
        };
        // In version 2 no note counts.
        let check = |code: i32| assert!(schema == 2 || repo.goodfence(&["check"]).status.code() == Some(code), "{code}");
        repo.write("notes.txt", "x\n");
        check(0);
        push(0);
        repo.commit("the next commit");
        check(0);
        push(0);
        repo.write("tests/test_s.py", SKIP.1);
        check(1);
        repo.commit("a skip that the mirror still has");
        check(1);
        push(1);
    }
}

/// The rules of each branch of the server, in this order: `main`, `release`, and whether `main` changed its own since.
const OWN: [(u32, u32, bool); 5] = [(1, 1, false), (2, 2, false), (1, 2, false), (2, 1, false), (2, 2, true)];

fn own_rules(repo: &Repo, schema: u32, name: &str) {
    let config = repo.root.join(".goodfence");
    drop(std::fs::remove_file(config.join("baseline.toml")));
    repo.write(".goodfence/config.toml", &if schema == 1 { CONFIG.replace("origin/main", name) } else { format!("schema = 2\ntarget = \"{name}\"\n") });
    if schema == 1 {
        repo.write(".goodfence/baseline.toml", BASELINE);
    }
}

/// Work on a topic from `release`, which has rules of its own.
fn for_release(schemas: (u32, u32, bool), name: &str) -> Repo {
    let repo = Repo::new();
    repo.write("a.txt", "x\n");
    own_rules(&repo, schemas.0, "origin/main");
    repo.publish("start");
    repo.git(&["remote", "set-head", "origin", "main"]);
    repo.git(&["switch", "-q", "-c", "release"]);
    own_rules(&repo, schemas.1, name);
    repo.commit("rules of its own");
    update(&repo, "release");
    if schemas.2 {
        repo.git(&["switch", "-q", "main"]);
        repo.write(".goodfence/config.toml", "schema = 2\ntarget = \"origin/main\"\n# more\n");
        repo.publish("main goes on");
        repo.git(&["switch", "-q", "release"]);
    }
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo.write("more.txt", "x\n");
    repo.commit("work");
    repo
}

/// What `check`, a Stop and a push to `there` say, and how they end.
fn said(repo: &Repo, there: &str, old: Option<&str>) -> [(String, String); 3] {
    let both = |out: std::process::Output, has_answer: bool| {
        let (told, err) = (text(&out.stdout), text(&out.stderr));
        let answer = ["\"decision\":\"block\"", "\"continue\":false"].into_iter().find(|answer| has_answer && told.contains(answer)).unwrap_or_default();
        (format!("{}{answer}", out.status.code().unwrap()), told + &err)
    };
    [both(repo.goodfence(&["check"]), false), both(repo.stop(), true), both(repo.pushed(&row(repo, there, old)), false)]
}

/// The message changes no answer. What it names is what a person writes, word by word, and then nothing is left to say.
#[test]
fn work_for_a_branch_with_rules_of_its_own_hears_the_way_out() {
    const WAY: &str = "Compared with `origin/main`. If this work is for `release` under its own rules: `goodfence check --target origin/release`; for the hooks `git remote set-head origin release` in this clone";
    const NOTE: &str = ", and delete .git/goodfence-attached.json";
    const BLOCK: &str = "0\"decision\":\"block\"";
    for (schemas, name) in OWN.map(|own| (own, "origin/release")).into_iter().chain([((2, 2, false), "release"), ((1, 1, false), "refs/heads/release")]) {
        let repo = for_release(schemas, name);
        let codes = |said: &[(String, String); 3]| said.clone().map(|(code, _)| code);
        let heard = said(&repo, "topic", None);
        let expected = match schemas {
            (2, _, false) => ["0", "0", "0"],
            (2, _, true) => ["2", "0\"continue\":false", "0"],
            _ => ["1", BLOCK, "1"],
        };
        assert_eq!(codes(&heard), expected, "{schemas:?} {name}: {heard:?}");
        for (_, text) in &heard {
            assert!(text.contains(&format!("{WAY}.")), "{schemas:?} {name}: {text}");
        }
        // A push to `release` itself is compared with that, and so is a check that names it.
        let [.., own] = said(&repo, "release", Some("origin/release"));
        assert!(own.0 == "0" && !own.1.contains("Compared with"), "{schemas:?} {name}: {}", own.1);
        let both = repo.pushed(&(row(&repo, "release", Some("origin/release")) + &row(&repo, "topic", None)));
        assert!(text(&both.stderr).contains(WAY), "{schemas:?} {name}: {}", text(&both.stderr));
        let words: Vec<_> = WAY.split('`').filter(|word| word.starts_with("git") || word.starts_with("goodfence")).map(|line| line.split(' ').skip(1).collect::<Vec<_>>()).collect();
        let check = repo.goodfence(&words[0]);
        assert!(check.status.success() && !text(&check.stdout).contains("Compared with"), "{schemas:?} {name}: {}", text(&check.stdout));
        repo.git(&words[1]);
        repo.stop(); // This conversation hears once that the rules changed.
        let after = said(&repo, "topic", None);
        assert!(codes(&after) == ["0"; 3] && after.iter().all(|(_, text)| !text.contains("Compared with")), "{schemas:?} {name}: {after:?}");
        // For the whole clone: work on `main` hears the other direction only where its rules name `main`, and the way back works.
        repo.git(&["switch", "-q", "main"]);
        repo.write("other.txt", "x\n");
        repo.commit("work on main");
        let back = repo.goodfence(&["check"]);
        assert!((text(&back.stdout) + &text(&back.stderr)).contains("`git remote set-head origin main`"), "{schemas:?} {name}");
        repo.git(&["remote", "set-head", "origin", "main"]);
        repo.stop();
        let main = said(&repo, "topic", None);
        assert!(codes(&main) == ["0"; 3] && main.iter().all(|(_, text)| !text.contains("Compared with")), "{schemas:?} {name}: {main:?}");
    }
    // In version 1 a note of the clone holds before the default branch.
    for note in ["origin/main", "origin/release"] {
        for schemas in [(1, 1, false), (2, 2, false)] {
            let repo = for_release(schemas, "origin/release");
            repo.write(".git/goodfence-attached.json", &format!(r#"{{"mode":"team","schema":1,"target":"{note}"}}"#));
            let end = if schemas.0 == 1 { NOTE } else { "." };
            let stop = text(&repo.stop().stderr);
            assert!(stop.contains(&format!("{WAY}{end}")), "{schemas:?} {note}: {stop}");
        }
    }
}

/// The message is for a branch of the server with rules that name itself, and only for a name that a shell takes as it is.
#[test]
fn other_work_hears_of_no_way_out() {
    for (schema, there, rules) in [(1, "", ""), (2, "", ""), (1, "release", "origin/main"), (2, "release", "origin/main"), (1, "a$(b)", "origin/a$(b)"), (2, "a$(b)", "origin/a$(b)")] {
        let repo = for_release((schema, schema, false), "origin/release");
        repo.git(&["update-ref", "-d", "refs/remotes/origin/release"]);
        if there != "release" && !there.is_empty() {
            own_rules(&repo, schema, rules);
            repo.commit("another name");
        }
        if !there.is_empty() {
            repo.git(&["switch", "-q", "--detach"]);
            own_rules(&repo, schema, rules);
            repo.git(&["add", "-A"]);
            repo.git(&["commit", "-q", "--allow-empty", "-m", "the branch"]);
            update(&repo, there);
            repo.git(&["switch", "-q", "topic"]);
        }
        for (_, text) in said(&repo, "topic", None) {
            assert!(!text.contains("If this work is for"), "{schema} {there} {rules}: {text}");
        }
    }
}
