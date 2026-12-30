#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! A push is measured by what the server has accepted. Nothing that the person who pushes can write alone names
//! something weaker: no commit, no note in the clone, no address and no missing ref.

#[path = "support/repo.rs"]
mod support;

use std::{
    io::Write,
    process::{Command, Stdio},
};
use support::{BASELINE, CONFIG, Repo, text};

const TEST: &str = "def test_a():\n    assert 1 + 1 == 2\n";
const SKIP: &str = "import pytest\n\n\n@pytest.mark.skip\ndef test_a():\n    assert 1 + 1 == 2\n";
const ZERO: &str = "0000000000000000000000000000000000000000";
const HERE: (&str, &str) = ("origin", "../origin.git");

/// Exit code and text of the hook for a push to `remote`. Each row is a local commit, a branch there and what it has now.
fn push(repo: &Repo, remote: (&str, &str), rows: &[(&str, &str, &str)]) -> (i32, String) {
    let id = |name: &str| if name == ZERO { name.to_owned() } else { repo.git(&["rev-parse", &format!("{name}^{{commit}}")]).trim().to_owned() };
    let input: String = rows.iter().map(|(new, branch, old)| format!("{} {} refs/heads/{branch} {}\n", if *new == ZERO { "(delete)" } else { "refs/heads/x" }, id(new), id(old))).collect();
    push_lines(repo, remote, &input, None)
}

/// The same with the lines that Git writes, and with a variable of the environment.
fn push_lines(repo: &Repo, remote: (&str, &str), input: &str, variable: Option<(&str, &str)>) -> (i32, String) {
    let program = std::env::var("GOODFENCE_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_goodfence").into());
    let mut child = Command::new(program)
        .args(["hook", "pre-push", remote.0, remote.1])
        .current_dir(&repo.root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", repo.root.join("../none"))
        .env("GOODFENCE_STATE_DIR", repo.root.join("../state"))
        .envs(variable)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (out.status.code().unwrap(), text(&out.stdout) + &text(&out.stderr))
}

/// The push does not go through, and the text says why.
#[track_caller]
fn stops((code, said): (i32, String), why: &str) {
    assert!(code != 0 && said.contains(why), "exit {code}: {said}");
}

fn policy(repo: &Repo, config: &str) {
    repo.write(".goodfence/config.toml", config);
    repo.write(".goodfence/baseline.toml", BASELINE);
}

fn track(repo: &Repo, name: &str) {
    repo.git(&["update-ref", &format!("refs/remotes/{name}"), "HEAD"]);
}

fn weaken(repo: &Repo) {
    repo.write("tests/test_a.py", SKIP);
    repo.commit("a skip");
}

/// `main` of the server has a test and no policy.
fn without_policy() -> Repo {
    let repo = Repo::new();
    repo.write("tests/test_a.py", TEST);
    repo.publish("start");
    repo
}

/// `main` of the server has a test and a policy. The work is on `topic`.
fn protected() -> Repo {
    let repo = Repo::new();
    repo.write("tests/test_a.py", TEST);
    policy(&repo, CONFIG);
    repo.publish("start");
    repo.git(&["remote", "set-head", "origin", "main"]);
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo
}

/// Only `develop` has a policy, and the push deletes it. Neither the branch that is checked out nor the default branch
/// of the server can make that a repository without a policy.
#[test]
fn a_policy_on_one_branch_is_not_lost_through_another() {
    for (default, head) in [(false, "schema = 2\n"), (true, "schema = 2\n"), (true, CONFIG)] {
        let repo = without_policy();
        if default {
            repo.git(&["remote", "set-head", "origin", "main"]);
        }
        repo.git(&["switch", "-q", "-c", "develop"]);
        policy(&repo, &CONFIG.replace("origin/main", "origin/develop"));
        repo.commit("a policy");
        track(&repo, "origin/develop");
        repo.git(&["switch", "-q", "-c", "topic"]);
        repo.git(&["rm", "-rq", ".goodfence"]);
        weaken(&repo);
        repo.git(&["switch", "-q", "-c", "other", "develop"]);
        repo.write(".goodfence/config.toml", head);
        repo.git(&["commit", "-q", "--allow-empty", "-am", "what is checked out"]);
        // The coming schema is refused as a whole until the program knows it.
        stops(push(&repo, HERE, &[("topic", "topic", ZERO)]), if head == CONFIG { "goodfence-baseline-invalid" } else { "" });
    }
}

/// The project has no policy, its fork has one.
#[test]
fn a_policy_of_the_fork_is_not_lost_through_the_project() {
    let repo = without_policy();
    repo.git(&["config", "remote.upstream.url", "../project.git"]);
    track(&repo, "upstream/main");
    policy(&repo, CONFIG);
    repo.publish("a policy");
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo.git(&["rm", "-rq", ".goodfence"]);
    weaken(&repo);
    repo.git(&["switch", "-q", "-c", "other", "main"]);
    repo.write(".goodfence/config.toml", "schema = 2\n");
    repo.commit("what is checked out");
    stops(push(&repo, HERE, &[("topic", "topic", ZERO)]), "");
}

/// The branch `lax` of the server has the skip already.
#[test]
fn a_note_in_the_clone_cannot_name_another_target() {
    let repo = protected();
    weaken(&repo);
    track(&repo, "origin/lax");
    repo.write(".git/goodfence-attached.json", r#"{"mode":"team","schema":1,"target":"origin/lax"}"#);
    let rows = [("topic", "topic", ZERO)];
    stops(push(&repo, HERE, &rows), "delete .git/goodfence-attached.json");
    repo.git(&["remote", "set-head", "origin", "--delete"]);
    stops(push(&repo, HERE, &rows), "delete .git/goodfence-attached.json");
    repo.write(".git/goodfence-attached.json", r#"{"mode":"team","schema":1,"target":"origin/main"}"#);
    stops(push(&repo, HERE, &rows), "goodfence-test-skip-added");
}

/// Git tells the hook an address that a setting of the person has rewritten, or one that only looks different.
#[test]
fn another_address_of_the_server_does_not_open_the_target_branch() {
    for (known, used) in [
        ("https://github.com/o/r.git", "https://github.com./o/r.git"),
        ("work:o/r.git", "https://github.com/o/r.git"),
        ("https://github.com/o/r.git", "git@work:o/r.git"),
    ] {
        let repo = protected();
        repo.git(&["config", "remote.origin.url", known]);
        weaken(&repo);
        repo.write("tests/test_a.py", TEST);
        repo.commit("the skip is gone");
        repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        stops(push(&repo, (used, used), &[(ZERO, "main", "topic")]), "refusing to delete");
        stops(push(&repo, (used, used), &[("topic~1", "main", "topic")]), "goodfence-test-skip-added");
    }
}

/// `main` of a fork is not the target. Two folders on this computer show that they are two repositories; an address on a
/// network never does. The folder of the target stays closed in every form that Git accepts for it.
#[test]
fn only_a_proven_fork_may_lose_its_main_branch() {
    let repo = protected();
    let base = repo.head();
    repo.write("a.py", "x = 1\n");
    policy(&repo, &format!("{CONFIG}[size]\nwarn_lines = 5\nfail_lines = 10\n"));
    repo.commit("a stricter policy");
    track(&repo, "origin/main");
    for name in ["origin", "fork", "store"] {
        repo.git(&["init", "-q", "--bare", &format!("../{name}.git")]);
    }
    let delete = |url: &str| push(&repo, (url, url), &[(ZERO, "main", "topic")]);
    let rewind = |url: &str| push(&repo, (url, url), &[(&base, "main", "topic")]);
    for url in ["../fork.git", "../fork"] {
        assert_eq!(delete(url), (0, String::new()), "{url}");
        assert_eq!(rewind(url), (0, String::new()), "{url}");
    }
    repo.git(&["config", "remote.fork.url", "../fork.git"]);
    assert_eq!(push(&repo, ("fork", "../fork.git"), &[(ZERO, "main", "topic")]), (0, String::new()));

    // `checkout/.git` is a folder of the server itself, `pointer/.git` a file that leads to it.
    let place = repo.root.parent().unwrap();
    std::fs::create_dir_all(place.join("pointer")).unwrap();
    std::fs::write(place.join("pointer/.git"), "gitdir: ../origin.git\n").unwrap();
    std::fs::create_dir_all(place.join("plain")).unwrap();
    let file = format!("file://{}{}", if cfg!(windows) { "/" } else { "" }, place.join("origin.git").display()).replace('\\', "/");
    let mut same = vec![file.as_str(), "../origin.git", "../origin", "../origin.git/", "../pointer", "../plain", "../missing.git", "https://github.com/o/r.git", "work:o/r.git"];
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("origin.git", place.join("alias")).unwrap();
        std::fs::create_dir_all(place.join("checkout")).unwrap();
        symlink("../origin.git", place.join("checkout/.git")).unwrap();
        // The branches of this one are those of the server.
        std::fs::remove_dir_all(place.join("store.git/refs")).unwrap();
        symlink("../origin.git/refs", place.join("store.git/refs")).unwrap();
        // Git finds nothing behind this link and goes on to the server. The fork is only beside the place where it leads.
        std::fs::create_dir_all(place.join("far/empty")).unwrap();
        repo.git(&["init", "-q", "--bare", "../far/empty.git"]);
        repo.git(&["init", "-q", "--bare", "../far/fork.git"]);
        symlink("far/empty", place.join("near")).unwrap();
        symlink("origin.git", place.join("near.git")).unwrap();
        // Git does not take a `HEAD` for one that leads to a file.
        repo.git(&["init", "-q", "--bare", "../headed"]);
        std::fs::write(place.join("headed/other"), "ref: refs/heads/main\n").unwrap();
        std::fs::remove_file(place.join("headed/HEAD")).unwrap();
        symlink("other", place.join("headed/HEAD")).unwrap();
        symlink("origin.git", place.join("headed.git")).unwrap();
        // `..` behind a link is the folder around the place where it leads.
        symlink("../origin.git", place.join("far/server.git")).unwrap();
        repo.git(&["init", "-q", "--bare", "../server.git"]);
        same.extend(["../alias", "../checkout", "../checkout/.git", "../store.git", "../near", "../headed", "../near/../server.git"]);
    }
    for url in same {
        for (answer, why) in [(delete(url), "refusing to delete"), (rewind(url), "goodfence-policy-mixed")] {
            assert!(answer.0 != 0 && answer.1.contains(why), "{url}, {why}: {answer:?}");
        }
    }
    // A linked checkout has the branches of its main one.
    repo.git(&["worktree", "add", "-q", "../linked", "-b", "linked"]);
    repo.git(&["config", "remote.origin.url", "."]);
    for url in ["../linked", "../repo/.git", "../repo"] {
        stops(delete(url), "refusing to delete");
    }
    assert_eq!(delete("../fork.git"), (0, String::new()));
    // One of the addresses of the target is somewhere else, so nothing is proven.
    repo.git(&["config", "--add", "remote.origin.url", "https://github.com/o/r.git"]);
    stops(delete("../fork.git"), "refusing to delete");
    repo.git(&["config", "--replace-all", "remote.origin.url", "https://github.com/o/r.git"]);
    stops(delete("../fork.git"), "refusing to delete");
}

/// An address that may be the server of the target opens its branch to no looser setting. A proven fork has a `main` of its own.
#[test]
fn a_looser_setting_reaches_the_target_under_no_other_address() {
    let repo = Repo::new();
    let law = |lines: u32| format!("schema = 2\ntarget = \"origin/main\"\n[size]\nfail_lines = {lines}\n");
    repo.write(".goodfence/config.toml", &law(500));
    repo.write("src/a.py", "x = 1\n");
    repo.publish("start");
    for name in ["origin", "fork"] {
        repo.git(&["init", "-q", "--bare", &format!("../{name}.git")]);
    }
    std::fs::write(repo.root.join("../pointer.git"), "gitdir: origin.git\n").unwrap();
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo.write(".goodfence/config.toml", &law(5000));
    repo.write("src/a.py", "x = 2\n");
    repo.commit("looser");
    let (main, topic) = (("topic", "main", "main"), ("topic", "topic", ZERO));
    for url in ["../origin.git", "../pointer.git", "../pointer", "https://github.com/o/r.git"] {
        for rows in [&[main][..], &[topic, main], &[("topic", "main", ZERO)]] {
            stops(push(&repo, (url, url), rows), "goodfence-policy-loosened");
        }
        assert_eq!(push(&repo, (url, url), &[topic]).0, 0, "{url}");
    }
    assert_eq!(push(&repo, ("../fork.git", "../fork.git"), &[main]).0, 0);
}

/// The branch behind such an address can have stricter rules that nobody here has fetched.
#[test]
fn a_push_forward_takes_no_stricter_rules_back() {
    let repo = Repo::new();
    let law = |lines: u32| format!("schema = 2\ntarget = \"origin/main\"\n[size]\nfail_lines = {lines}\n");
    repo.write(".goodfence/config.toml", &law(500));
    repo.write("src/a.py", "x = 1\n");
    repo.publish("start");
    repo.git(&["switch", "-q", "-c", "topic"]);
    for (text, name) in [("x = 2\n", "others"), ("x = 3\n", "work")] {
        repo.write("src/a.py", text);
        repo.commit(name);
    }
    let url = ("https://github.com/o/r.git", "https://github.com/o/r.git");
    let (code, said) = push(&repo, url, &[("topic", "main", "topic~1")]);
    assert_eq!(code, 0, "the rules stay: {said}");
    repo.write(".goodfence/config.toml", &law(10));
    repo.commit("stricter");
    repo.write(".goodfence/config.toml", &law(500));
    repo.commit("as before");
    stops(push(&repo, url, &[("topic", "main", "topic~1")]), "goodfence-policy-loosened");
    // The target has this commit, and the comparison with it is enough.
    assert_eq!(push(&repo, url, &[("topic", "main", "main")]).0, 0);
}

/// The commit with the policy goes to the server too, so the one that deletes it is a change like any other.
#[test]
fn a_policy_that_comes_and_goes_in_one_push_still_counts() {
    for seen in [true, false] {
        let repo = without_policy();
        if !seen {
            repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
        }
        repo.git(&["switch", "-q", "-c", "topic"]);
        policy(&repo, CONFIG);
        repo.commit("a policy");
        let with = repo.head();
        repo.git(&["rm", "-rq", ".goodfence"]);
        weaken(&repo);
        let way = format!("git checkout {} -- .goodfence", &with[..12]);
        for branch in ["topic", "main"] {
            stops(push(&repo, HERE, &[("topic", branch, ZERO)]), &way);
        }
        // Neither does it help that a first push has brought the policy already.
        repo.git(&["update-ref", "refs/remotes/origin/topic", &with]);
        stops(push(&repo, HERE, &[("topic", "topic", &with)]), if seen { &way } else { "" });
        repo.git(&["update-ref", "-d", "refs/remotes/origin/topic"]);
        // What a fork has taken is not accepted here.
        repo.git(&["config", "remote.fork.url", "../fork.git"]);
        track(&repo, "fork/topic");
        repo.git(&["remote", "set-head", "fork", "topic"]);
        for branch in ["topic", "main"] {
            stops(push(&repo, HERE, &[("topic", branch, ZERO)]), &way);
            stops(push(&repo, ("../origin.git", "../origin.git"), &[("topic", branch, ZERO)]), &way);
        }
        repo.git(&["update-ref", "--no-deref", "-d", "refs/remotes/fork/HEAD"]);
        repo.git(&["update-ref", "-d", "refs/remotes/fork/topic"]);
        // Another branch that has the policy changes nothing.
        repo.git(&["branch", "other", &with]);
        stops(push(&repo, HERE, &[("topic", "topic", ZERO)]), &way);
        stops(push(&repo, HERE, &[("topic", "main", ZERO)]), &way);
    }
}

/// The project that a fork came from accepts with its default branch, and only its HEAD says which one that is.
#[test]
fn only_the_default_branch_of_the_project_accepts() {
    let fork = ("fork", "../fork.git");
    for (project, to) in [("upstream", HERE), ("origin", fork)] {
        let repo = without_policy();
        repo.git(&["config", &format!("remote.{}.url", if project == "origin" { "fork" } else { project }), "../fork.git"]);
        let start = repo.head();
        repo.git(&["switch", "-q", "-c", "topic"]);
        policy(&repo, CONFIG);
        repo.commit("a policy");
        let way = format!("git checkout {} -- .goodfence", &repo.head()[..12]);
        repo.git(&["rm", "-rq", ".goodfence"]);
        weaken(&repo);
        repo.git(&["update-ref", &format!("refs/remotes/{project}/trunk"), &start]);
        for head in [true, false] {
            if head {
                repo.git(&["remote", "set-head", project, "trunk"]);
            } else {
                repo.git(&["remote", "set-head", project, "--delete"]);
            }
            for branch in ["topic", "main", "master"] {
                track(&repo, &format!("{project}/{branch}"));
                for goal in ["topic", "main"] {
                    stops(push(&repo, to, &[("topic", goal, ZERO)]), &way);
                }
                repo.git(&["update-ref", "-d", &format!("refs/remotes/{project}/{branch}")]);
            }
        }
        // What the default branch has taken is accepted, whatever its name is.
        track(&repo, &format!("{project}/trunk"));
        repo.git(&["remote", "set-head", project, "trunk"]);
        assert_eq!(push(&repo, to, &[("topic", "topic", ZERO)]), (0, String::new()), "{project}");
    }
}

/// In a clone with a single branch the target is missing. If the clone is shallow too, more than that branch is missing.
#[test]
fn a_shallow_clone_without_the_target_is_named() {
    let repo = protected();
    repo.write("a.py", "x = 1\n");
    repo.commit("work");
    repo.git(&["update-ref", "-d", "refs/remotes/origin/HEAD"]);
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    let (code, said) = push(&repo, HERE, &[("topic", "topic", ZERO)]);
    assert!(code == 2 && said.contains("fetch it or push it first") && !said.contains("shallow"), "{code}: {said}");
    repo.write(".git/shallow", &format!("{}\n", repo.head()));
    let (code, said) = push(&repo, HERE, &[("topic", "topic", ZERO)]);
    assert!(code == 2 && said.contains("shallow") && said.contains("git fetch --unshallow"), "{code}: {said}");
}

/// The path only shows where to look.
#[test]
fn a_deep_folder_does_not_fill_the_screen() {
    let repo = protected();
    let blob = repo.git(&["rev-parse", "HEAD:tests/test_a.py"]);
    let deep = format!("{}x", ".GoodFence/".repeat(300));
    repo.git(&["update-index", "--add", "--cacheinfo", &format!("100644,{},{deep}", blob.trim())]);
    repo.git(&["commit", "-qm", "a deep folder"]);
    let (code, said) = push(&repo, HERE, &[("topic", "topic", ZERO)]);
    assert!(code == 2 && said.contains("`.GoodFence/") && said.len() < 1000, "{code}, {} bytes", said.len());
}

/// Whoever works with Git as usual hears nothing at all.
#[test]
fn an_ordinary_push_is_silent() {
    let clean = |repo: &Repo, name: &str| {
        repo.write(&format!("{name}.py"), "x = 1\n");
        repo.commit(name);
    };
    let silent = |what: &str, repo: &Repo, remote: (&str, &str), rows: &[(&str, &str, &str)]| {
        assert_eq!(push(repo, remote, rows), (0, String::new()), "{what}");
    };
    let fork = ("fork", "../fork.git");

    let repo = protected();
    clean(&repo, "one");
    silent("a new branch", &repo, HERE, &[("topic", "topic", ZERO)]);
    clean(&repo, "two");
    silent("more commits on a branch", &repo, HERE, &[("topic", "topic", "topic~1")]);
    repo.git(&["commit", "-q", "--amend", "-m", "in other words"]);
    silent("a branch that was written anew", &repo, HERE, &[("topic", "topic", "topic@{1}")]);
    silent("straight to the target", &repo, HERE, &[("topic", "main", "main")]);
    silent("a branch without a commit of its own", &repo, HERE, &[("main", "empty", ZERO)]);
    silent("a branch that goes away", &repo, HERE, &[(ZERO, "topic", "topic")]);
    silent("two branches at once", &repo, HERE, &[("topic", "topic", ZERO), ("main", "again", ZERO)]);
    silent("by address", &repo, ("../origin.git", "../origin.git"), &[("topic", "topic", ZERO)]);
    repo.git(&["remote", "set-head", "origin", "--delete"]);
    silent("without a default branch", &repo, HERE, &[("topic", "topic", ZERO)]);
    repo.write(".git/goodfence-attached.json", r#"{"mode":"team","schema":1,"target":"origin/main"}"#);
    silent("with a note that names the target", &repo, HERE, &[("topic", "topic", ZERO)]);

    let repo = protected();
    repo.git(&["config", "remote.fork.url", "../fork.git"]);
    let old = repo.head();
    repo.git(&["update-ref", "refs/remotes/fork/main", &old]);
    repo.git(&["switch", "-q", "main"]);
    clean(&repo, "others");
    track(&repo, "origin/main");
    silent("a fork that catches up", &repo, fork, &[("main", "main", &old)]);
    repo.git(&["switch", "-q", "topic"]);
    clean(&repo, "one");
    silent("a branch behind the target", &repo, HERE, &[("topic", "topic", ZERO)]);
    silent("a new branch on a fork", &repo, fork, &[("topic", "topic", ZERO)]);
    silent("work on the main branch of a fork", &repo, fork, &[("topic", "main", &old)]);
    silent("a fork that is new", &repo, fork, &[("main", "main", ZERO)]);
    repo.git(&["merge", "-q", "--no-edit", "main"]);
    silent("a branch that took in the target", &repo, HERE, &[("topic", "topic", "topic~1")]);

    let repo = without_policy();
    repo.git(&["switch", "-q", "-c", "topic"]);
    clean(&repo, "one");
    silent("a project without a policy", &repo, HERE, &[("topic", "topic", ZERO)]);
    assert!(repo.goodfence(&["init", "--apply"]).status.success());
    repo.commit("a policy");
    silent("the first policy", &repo, HERE, &[("topic", "topic", ZERO)]);
    track(&repo, "origin/topic");
    repo.write("notes.txt", "x\n");
    repo.commit("notes");
    silent("work after the first policy", &repo, HERE, &[("topic", "topic", "topic~1")]);
    repo.git(&["update-ref", "-d", "refs/remotes/origin/topic"]);
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    silent("the first push of all", &repo, HERE, &[("topic", "main", ZERO)]);

    // The owners gave the policy up, and that is on the server.
    let repo = protected();
    repo.git(&["switch", "-q", "main"]);
    repo.git(&["rm", "-rq", ".goodfence"]);
    repo.publish("without a policy");
    repo.git(&["switch", "-q", "-C", "topic"]);
    clean(&repo, "one");
    silent("a project that gave its policy up", &repo, HERE, &[("topic", "topic", ZERO)]);
    repo.git(&["remote", "set-head", "origin", "--delete"]);
    repo.git(&["update-ref", "refs/remotes/origin/trunk", "main"]);
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    silent("the same with another name of the branch", &repo, HERE, &[("topic", "topic", ZERO)]);
    // That holds for a fork too, by its name or its address, and for a project whose fork is `origin`.
    repo.git(&["config", "remote.fork.url", "../fork.git"]);
    repo.git(&["update-ref", "refs/remotes/origin/main", "main"]);
    repo.git(&["remote", "set-head", "origin", "main"]);
    silent("a fork of such a project", &repo, fork, &[("topic", "topic", ZERO)]);
    silent("the same by address", &repo, ("../fork.git", "../fork.git"), &[("topic", "topic", ZERO)]);
    repo.git(&["config", "remote.upstream.url", "../project.git"]);
    repo.git(&["update-ref", "refs/remotes/upstream/main", "main"]);
    repo.git(&["remote", "set-head", "upstream", "main"]);
    repo.git(&["remote", "set-head", "origin", "--delete"]);
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    repo.git(&["update-ref", "-d", "refs/remotes/origin/trunk"]);
    silent("a project whose fork is behind", &repo, HERE, &[("topic", "topic", ZERO)]);
}

/// A repository can keep its folders and still have the branches of the server: Git follows a link wherever it stores a
/// branch.
#[cfg(unix)]
#[test]
fn a_link_to_the_branches_of_the_server_proves_no_fork() {
    use std::{fs, os::unix::fs::symlink};
    let repo = protected();
    let place = repo.root.parent().unwrap();
    let (server, fork) = (place.join("origin.git"), place.join("fork.git"));
    let main = repo.head();
    for target in ["main", "release/v1"] {
        policy(&repo, &CONFIG.replace("origin/main", &format!("origin/{target}")));
        repo.git(&["commit", "-q", "--allow-empty", "-am", "the target"]);
        track(&repo, &format!("origin/{target}"));
        repo.git(&["remote", "set-head", "origin", target]);
        let delete = || push(&repo, ("../fork.git", "../fork.git"), &[(ZERO, target, "topic")]);
        let start = || {
            for folder in [&server, &fork] {
                let _ = fs::remove_dir_all(folder);
                repo.git(&["init", "-q", "--bare", folder.to_str().unwrap()]);
                fs::create_dir_all(folder.join("refs/heads/release")).unwrap();
                fs::write(folder.join("refs/heads").join(target), format!("{main}\n")).unwrap();
                fs::write(folder.join("packed-refs"), format!("{main} refs/heads/{target}\n")).unwrap();
            }
        };
        start();
        assert_eq!(delete(), (0, String::new()), "{target}: a fork of its own");
        let mut links = vec!["packed-refs".to_owned(), "reftable".into(), "reftable/tables.list".into(), format!("refs/heads/{target}")];
        links.extend(target.contains('/').then(|| "refs/heads/release".into()));
        for link in links {
            start();
            for folder in [&server, &fork].into_iter().filter(|_| link.contains("reftable/")) {
                fs::create_dir(folder.join("reftable")).unwrap();
            }
            let at = fork.join(&link);
            let _ = fs::remove_dir_all(&at).or_else(|_| fs::remove_file(&at));
            symlink(server.join(&link), &at).unwrap();
            stops(delete(), "refusing to delete");
        }
        // Later versions of Git take the place of the branches from the settings.
        for (text, code) in [
            ("[extensions]\n\trefStorage = files", 0),
            ("[extensions]\n\trefStorage = \"reftable\" # as Git writes it", 0),
            ("# refStorage = files://../origin.git", 0),
            ("[remote \"refstorage\"]\n\turl = ../refstorage.git\n\trefStorage = no", 0),
            ("[extensions]\n\trefStorage = files://../origin.git", 2),
            ("[extensions]\n\trefStorage = \"reftable:/\"/../origin.git", 2),
            ("[Extensions] REFSTORAGE = files\\\n://../origin.git", 2),
            ("[extensions]\n\trefStorage = files\n[extensions]\n\trefStorage = files://../origin.git", 2),
            ("[extensions\n\trefStorage = files", 2),
        ] {
            start();
            fs::write(fork.join("config"), format!("[core]\n\tbare = true\n{text}\n")).unwrap();
            assert_eq!(delete().0, code, "{text}");
        }
    }
}

/// Git goes past a damaged repository to the next name, which can be the server.
#[cfg(unix)]
#[test]
fn a_damaged_folder_beside_the_server_proves_no_fork() {
    use std::{fs, os::unix::fs::symlink};
    let repo = protected();
    let place = repo.root.parent().unwrap();
    repo.git(&["init", "-q", "--bare", "../origin.git"]);
    symlink("origin.git", place.join("near.git")).unwrap();
    let near = place.join("near");
    let delete = || push(&repo, ("../near", "../near"), &[(ZERO, "main", "topic")]);
    let start = || {
        let _ = fs::remove_dir_all(&near);
        repo.git(&["init", "-q", "--bare", "../near"]);
    };
    start();
    assert_eq!(delete(), (0, String::new()), "whole");
    for head in ["", "refs/heads/main\n", "ref: heads/main\n", "ref:\u{a0}refs/heads/main\n", "0123\n"] {
        fs::write(near.join("HEAD"), head).unwrap();
        stops(delete(), "refusing to delete");
    }
    for part in ["objects", "refs"] {
        start();
        fs::remove_dir_all(near.join(part)).unwrap();
        stops(delete(), "refusing to delete");
        fs::write(near.join(part), "").unwrap();
        stops(delete(), "refusing to delete");
    }
    // The other way around: Git takes this folder for its link, though the link leads nowhere, and its branches are the server's.
    start();
    fs::remove_file(place.join("near.git")).unwrap();
    repo.git(&["init", "-q", "--bare", "../near.git"]);
    for (link, to) in [("HEAD", "refs/heads/gone"), ("refs", "../origin.git/refs")] {
        let _ = fs::remove_dir_all(near.join(link)).or_else(|_| fs::remove_file(near.join(link)));
        symlink(to, near.join(link)).unwrap();
    }
    stops(delete(), "refusing to delete");
}

/// Somebody else made the branch, and nobody here ever fetched it.
#[test]
fn a_branch_that_was_never_fetched_can_be_deleted() {
    const FAR: &str = "1234567890123456789012345678901234567890";
    let raw = |repo: &Repo, rows: &[(&str, &str, &str)]| {
        let lines: String = rows.iter().map(|(new, branch, old)| format!("{} {new} refs/heads/{branch} {old}\n", if *new == ZERO { "(delete)" } else { "refs/heads/x" })).collect();
        repo.pushed(&lines)
    };
    let repo = protected();
    let head = repo.head();
    assert_eq!(raw(&repo, &[(ZERO, "far", FAR)]).status.code(), Some(0));
    // The target stays, whatever it has there, and so does everything that another branch would lose or bring.
    for rows in [&[(ZERO, "main", FAR)][..], &[(ZERO, "far", FAR), (ZERO, "main", FAR)], &[(&head, "far", FAR)]] {
        assert_eq!(raw(&repo, rows).status.code(), Some(2), "{rows:?}");
    }
    weaken(&repo);
    let skip = repo.head();
    assert_eq!(raw(&repo, &[(ZERO, "far", FAR), (&skip, "work", ZERO)]).status.code(), Some(1));
    // Without a policy elsewhere the branch may be the one that has it.
    let out = raw(&without_policy(), &[(ZERO, "far", FAR)]);
    assert!(out.status.code() == Some(2) && text(&out.stderr).contains("fetch first"), "{}", text(&out.stderr));
}

/// Whoever names a branch cannot write to the terminal of whoever pushes. The policy can have any character in a name, and
/// Git takes the longer control characters.
#[cfg(unix)]
#[test]
fn a_branch_name_reaches_no_terminal_with_its_control_characters() {
    let repo = without_policy();
    let quiet = |said: &str, shown: &str| {
        assert!(!said.contains(|c: char| c.is_control() && c != '\n') && said.contains(shown), "{said:?}");
    };
    let name = "m\u{9b}31m";
    repo.git(&["switch", "-q", "-c", name]);
    repo.write(".goodfence/config.toml", &format!("schema = 2\ntarget = \"{name}\"\n"));
    repo.commit("policy");
    track(&repo, &format!("origin/{name}"));
    repo.git(&["symbolic-ref", "refs/remotes/origin/HEAD", &format!("refs/remotes/origin/{name}")]);
    weaken(&repo);
    let (code, said) = push(&repo, HERE, &[("HEAD", name, &format!("origin/{name}"))]);
    assert_eq!(code, 1, "{said}");
    quiet(&said, "`m\\x9b31m` has commits that `origin/m\\x9b31m` lacks");

    let repo = without_policy();
    repo.write(".goodfence/config.toml", "schema = 2\ntarget = \"m\\u001b[31m\"\n");
    repo.publish("policy");
    repo.git(&["config", "remote.upstream.url", "../project.git"]);
    track(&repo, "upstream/main");
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo.write("b.py", "x = 1\n");
    repo.commit("work");
    let (code, said) = push(&repo, HERE, &[("HEAD", "topic", ZERO)]);
    assert_eq!(code, 0, "{said}");
    quiet(&said, "not `origin/m\\x1b[31m` as the policy says");
}

/// Every branch is new on a server without them, and so is a target that was deleted there.
#[test]
fn a_deleted_target_can_be_made_again() {
    let repo = protected();
    repo.write(".goodfence/baseline.toml", "schema=1\ndetector=\"goodfence/2\"\n[suppressions]\n\"python:pkg\"=5\n");
    repo.write("pkg/a.py", "x = 2  # noqa: E501\n");
    repo.commit("looser, with code");
    let again = || push(&repo, HERE, &[("topic", "main", ZERO)]);
    stops(again(), "goodfence-policy-mixed");
    repo.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    assert_eq!(again().0, 0);
}

/// Of two rules of the same length, Git takes the one whose address stands first in the settings, also with another rule.
#[test]
fn the_address_behind_a_short_name_is_the_one_that_git_takes() {
    let repo = protected();
    for name in ["one", "two"] {
        repo.git(&["init", "-q", "--bare", &format!("../{name}/r.git")]);
    }
    let path = repo.root.join(".git/config");
    let rules = [("one", "zz:"), ("two", "al:"), ("one", "al:")].map(|(to, short)| format!("[url \"../{to}/\"]\n\tinsteadOf = {short}\n")).concat();
    std::fs::write(&path, std::fs::read_to_string(&path).unwrap().replace("../origin.git", "al:r.git") + &rules).unwrap();
    assert_eq!(repo.git(&["remote", "get-url", "--push", "origin"]).trim(), "../one/r.git");
    stops(push(&repo, ("../one/r.git", "../one/r.git"), &[(ZERO, "main", "topic")]), "refusing to delete");
    assert_eq!(push(&repo, ("../two/r.git", "../two/r.git"), &[(ZERO, "main", "topic")]).0, 0);
}

/// More than 16 MiB of tags are ordinary. Branches have a limit.
#[test]
fn many_packed_tags_pass_and_too_many_branches_do_not() {
    let repo = protected();
    let head = repo.head();
    let pad = "x".repeat(60);
    let tags: String = (0..150_000).map(|i| format!("{head} refs/tags/{i:08}-{pad}\n")).collect();
    let branches: String = (0..100_001).map(|i| format!("{head} refs/heads/b{i:08}\n")).collect();
    assert!(tags.len() > 16 << 20);
    for (packed, code) in [(tags, 0), (branches, 2)] {
        repo.write(".git/packed-refs", &packed);
        assert_eq!(push(&repo, HERE, &[("topic", "topic", ZERO)]).0, code);
    }
}

/// With a walk for each tag this takes minutes.
#[test]
fn tags_on_old_commits_of_the_target_pass_and_a_new_commit_is_judged() {
    let repo = protected();
    let tree = repo.git(&["rev-parse", "main^{tree}"]);
    let old: String = (0..5_000).map(|i| format!("commit refs/heads/main\ncommitter t <t@example.invalid> {} +0000\ndata 1\nx\n{}M 040000 {} \n\n", 1_700_000_000 + i, if i == 0 { "from refs/heads/main^0\n" } else { "" }, tree.trim())).collect();
    let mut import = Command::new("git").args(["fast-import", "--quiet"]).current_dir(&repo.root).stdin(Stdio::piped()).spawn().unwrap();
    import.stdin.take().unwrap().write_all(old.as_bytes()).unwrap();
    assert!(import.wait().unwrap().success());
    repo.git(&["update-ref", "refs/remotes/origin/main", "main"]);
    let line = |id: &str| format!("HEAD {id} refs/tags/t{id} {ZERO}\n");
    let tags: String = repo.git(&["rev-list", "--max-count=2000", "main"]).lines().map(line).collect();
    assert_eq!(push_lines(&repo, HERE, &tags, None).0, 0);
    weaken(&repo);
    assert_eq!(push_lines(&repo, HERE, &(tags + &line(&repo.head())), None).0, 1);
}

#[test]
fn a_push_has_a_limit_and_takes_no_objects_from_elsewhere() {
    let repo = protected();
    let good = repo.head();
    weaken(&repo);
    std::fs::remove_file(repo.root.join(".git/index")).unwrap();
    let bad = format!("HEAD {} refs/heads/topic {ZERO}\n", repo.head());
    let twice = push_lines(&repo, HERE, &(bad.clone() + &bad.replace("heads/topic", "tags/also")), None);
    assert!(twice.0 == 1 && twice.1.matches("rc=1").count() == 1, "{twice:?}");
    let full: String = (0..65_536).map(|i| format!("HEAD {good} refs/heads/h{i} {ZERO}\n")).collect();
    assert_eq!(push_lines(&repo, HERE, &full, None).0, 0);
    stops(push_lines(&repo, HERE, &(full + &bad), None), "too many");
    for name in ["alternates", "http-alternates"] {
        let path = format!(".git/objects/info/{name}");
        repo.write(&path, "/nonexistent\n");
        assert_eq!(push_lines(&repo, HERE, &bad, None).0, 2, "{name}");
        std::fs::remove_file(repo.root.join(path)).unwrap();
    }
    assert_eq!(push_lines(&repo, HERE, &bad, Some(("GIT_ALTERNATE_OBJECT_DIRECTORIES", "/nonexistent"))).0, 2);
}

/// The branch began before the target got stricter.
#[test]
fn the_rules_of_the_target_count_with_a_conflict_too() {
    let repo = protected();
    repo.git(&["switch", "-q", "main"]);
    repo.write("readme", "one\ntwo\nthree\n");
    repo.commit("start");
    repo.git(&["switch", "-q", "-C", "topic"]);
    repo.git(&["switch", "-q", "main"]);
    policy(&repo, &format!("{CONFIG}[size]\nwarn_lines = 5\nfail_lines = 10\n"));
    repo.write("readme", "target\ntwo\nthree\n");
    repo.publish("stricter");
    repo.git(&["switch", "-q", "topic"]);
    for (readme, conflict) in [("one\ntwo\nend\n", false), ("topic\ntwo\nend\n", true)] {
        repo.write("readme", readme);
        for (lines, code) in [(1, 0), (15, 1)] {
            repo.write("pkg/a.py", &support::lines(lines));
            repo.commit("work");
            let (found, said) = push(&repo, HERE, &[("topic", "topic", ZERO)]);
            assert!(found == code && said.contains("checked against target policy") == conflict, "{found}: {said}");
            assert_eq!(said.contains("goodfence-file-size-limit"), code == 1, "{said}");
        }
    }
}

#[test]
fn missing_objects_and_another_repository_in_the_environment_are_refused() {
    let repo = protected();
    let line = format!("HEAD {} refs/heads/topic {ZERO}\n", repo.head());
    for missing in [line.replace(&repo.head(), &"f".repeat(40)), line.replace(ZERO, &"e".repeat(40))] {
        stops(push_lines(&repo, HERE, &missing, None), "object unavailable, fetch first");
    }
    for (name, own) in [("GIT_DIR", ".git"), ("GIT_COMMON_DIR", ".git"), ("GIT_WORK_TREE", "."), ("GIT_OBJECT_DIRECTORY", ".git/objects")] {
        assert_eq!(push_lines(&repo, HERE, &line, Some((name, own))).0, 0, "{name}");
        stops(push_lines(&repo, HERE, &line, Some((name, ".."))), "Git environment does not match");
    }
}

/// Only where it would be the measure, or in the push itself.
#[test]
fn a_broken_policy_elsewhere_stops_no_push() {
    let repo = protected();
    repo.git(&["remote", "set-head", "origin", "--delete"]);
    let start = repo.head();
    let work = || push(&repo, HERE, &[(&start, "topic", ZERO)]).0;
    for (name, text) in [("config", "["), ("config", "schema = 1\n[hooks]\nunknown = true\n"), ("baseline", "[")] {
        repo.write(&format!(".goodfence/{name}.toml"), text);
        repo.commit("broken");
        let broken = repo.head();
        track(&repo, "origin/other");
        assert_eq!(work(), 2, "{name}: checked out");
        repo.git(&["switch", "-q", "-C", "topic", &start]);
        assert_eq!(work(), 0, "{name}: on another branch of the server");
        assert_eq!(push(&repo, HERE, &[(&broken, "topic", ZERO)]).0, 2, "{name}: pushed");
        repo.git(&["remote", "set-head", "origin", "other"]);
        assert_eq!(work(), 2, "{name}: on the default branch");
        repo.git(&["remote", "set-head", "origin", "--delete"]);
        repo.git(&["update-ref", "refs/remotes/origin/main", &broken]);
        assert_eq!(work(), 2, "{name}: on the target");
        repo.git(&["update-ref", "refs/remotes/origin/main", &start]);
    }
}

#[test]
fn a_target_with_two_meanings_is_refused_and_one_behind_head_is_kept() {
    let repo = protected();
    policy(&repo, &CONFIG.replace("origin/main", "main"));
    repo.publish("a target without a remote");
    weaken(&repo);
    let work = || push(&repo, HERE, &[("topic", "topic", ZERO)]).0;
    repo.git(&["tag", "main"]);
    assert_eq!(work(), 2);
    repo.git(&["tag", "-d", "main"]);
    assert_eq!(work(), 1);
    policy(&repo, &CONFIG.replace("origin/main", "origin/HEAD"));
    repo.publish("the default branch");
    stops(push(&repo, HERE, &[(ZERO, "main", "topic")]), "refusing to delete");
}

/// Parts of an ID as Git takes them, loose and packed.
#[test]
fn a_target_can_be_a_part_of_an_id() {
    let repo = protected();
    let id = |spec: &str| repo.git(&["rev-parse", spec]).trim().to_owned();
    let start = id("HEAD");
    repo.git(&["tag", "-am", "start", "v1"]);
    let (short, tag, blob) = (&start[..7], &id("v1")[..9], &id("HEAD:tests/test_a.py")[..8]);
    repo.write("pkg/a.py", "x = 1\n");
    repo.commit("work");
    let ci = |target: &str| repo.goodfence(&["check", "--ci", "--target", target, "--no-cache"]).status.code().unwrap();
    for (target, code) in [(short, 0), (&short.to_uppercase(), 0), (&start[..3], 2), (tag, 0), (blob, 2)] {
        assert_eq!(ci(target), code, "{target}");
    }
    repo.git(&["branch", short]);
    // Two texts whose IDs begin with the same four digits. No commit does, so the branch is meant.
    for text in ["142", "784"] {
        repo.write("../text", text);
        assert_eq!(repo.git(&["hash-object", "-w", "../text"])[..4], *"8324");
    }
    repo.git(&["branch", "8324", &start]);
    for packed in [false, true] {
        if packed {
            repo.git(&["gc", "--quiet"]);
        }
        for (target, code) in [("8324", 0), (tag, 0), (short, 2), (&start[..11], 0)] {
            assert_eq!(ci(target), code, "{target}, packed: {packed}");
        }
    }
    repo.git(&["rm", "-qr", ".goodfence"]);
    repo.commit("no policy");
    repo.git(&["clone", "-q", "--bare", ".", "../ci.git"]);
    std::fs::remove_file(repo.root.join(".git/index")).unwrap();
    assert_eq!(ci(&start), 1);
    assert_eq!(repo.goodfence(&["check", "--root", "../ci.git", "--ci", "--target", &start, "--no-cache"]).status.code(), Some(1), "bare");
}

/// The tools would read another text than the one that is judged.
#[test]
fn a_source_that_git_rewrites_is_not_pushed() {
    for (path, rules, code) in [
        ("pkg/.gitattributes", "*.py converted\n", 2),
        ("pkg/.gitattributes", "*.py working-tree-encoding=UTF-8\n", 2),
        ("pkg/.gitattributes", "*.py -filter -working-tree-encoding\n", 0),
        (".git/info/attributes", "*.py filter=x\n", 2),
        (".gitattributes", "\u{feff}*.py filter=x\n", 2),
        ("-sub/.gitattributes", "*.py filter=x\n", 2),
    ] {
        let repo = protected();
        repo.write(".gitattributes", "[attr]converted filter=x\n*.py -filter\n");
        for source in ["pkg/a.py", "-sub/a.py"] {
            repo.write(source, "x = 1\n");
        }
        repo.write(path, rules);
        repo.commit("rules");
        assert_eq!(push(&repo, HERE, &[("topic", "topic", ZERO)]).0, code, "{path}: {rules}");
    }
}

/// `origin/main` would be whatever the branch here is.
#[test]
fn a_target_that_leads_to_a_branch_of_this_clone_is_refused() {
    let repo = protected();
    repo.git(&["symbolic-ref", "refs/remotes/origin/main", "refs/heads/main"]);
    weaken(&repo);
    assert_eq!(push(&repo, HERE, &[("topic", "main", ZERO)]).0, 2);
}

#[test]
fn a_file_in_the_place_of_a_folder_is_a_conflict_and_stops_no_push() {
    let repo = protected();
    repo.write("df/s.py", "x = 1\n");
    repo.commit("a folder");
    repo.git(&["switch", "-q", "main"]);
    repo.write("df", "x\n");
    repo.publish("a file");
    let (code, said) = push(&repo, HERE, &[("topic", "topic", ZERO)]);
    assert!(code == 0 && said.contains("conflicts with target"), "{code}: {said}");
}

#[test]
fn a_new_rule_for_scripts_leaves_the_old_ones_alone() {
    let repo = protected();
    repo.write("ci.sh", "#!/bin/bash\npytest || true\n");
    repo.publish("an old script");
    policy(&repo, &CONFIG.replace("'auto'", "['python', 'shell']"));
    repo.commit("a rule");
    assert_eq!(push(&repo, HERE, &[("topic", "topic", ZERO)]).0, 0);
    repo.write("new.sh", "#!/bin/bash\npytest || true\n");
    repo.commit("a new script");
    assert_eq!(push(&repo, HERE, &[("topic", "topic", ZERO)]).0, 1);
}

#[test]
fn a_policy_with_a_number_or_a_depth_out_of_bounds_is_refused() {
    let deep = format!("x = {}{}\n", "[".repeat(5000), "]".repeat(5000));
    for text in ["[size]\nwarn_lines = 9000\nfail_lines = 99999999999999999999\n", &deep] {
        let repo = protected();
        policy(&repo, &format!("{CONFIG}{text}"));
        repo.commit("a policy");
        assert_eq!(push(&repo, HERE, &[("topic", "topic", ZERO)]).0, 2);
    }
}

#[test]
fn a_skip_in_a_language_that_the_policy_leaves_out_is_found() {
    let repo = protected();
    policy(&repo, &CONFIG.replace("'auto'", "['python']"));
    repo.publish("Python only");
    repo.write("pkg/a_test.cpp", "#include <gtest/gtest.h>\nTEST(A, B) {\n  GTEST_SKIP();\n}\n");
    repo.commit("a skip");
    stops(push(&repo, HERE, &[("topic", "topic", ZERO)]), "goodfence-test-skip-added");
}
