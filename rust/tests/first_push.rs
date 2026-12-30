#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! Pushes from the day a policy is made until the protected branch has it.

#[path = "support/repo.rs"]
mod support;

use std::fs;
use support::{ANCHORS, Repo, lines, text};

const SKIP: &str = "import pytest\n\n\n@pytest.mark.skip\ndef test_a():\n    assert 1 + 1 == 2\n";
/// A record that would allow everything from now on.
const FORGED: &str = "schema = 1\ndetector = \"goodfence/2\"\n[suppressions]\nroot = 999\n[tests.root]\nactive_tests = 0\nassert_calls = 0\n";

fn old_code() -> Repo {
    let repo = Repo::new();
    repo.write("big.py", &lines(2600));
    repo.write("test_a.py", SKIP);
    repo.write(".github/workflows/odd.yml", ANCHORS);
    repo.commit("old code");
    repo
}

fn init(repo: &Repo) {
    let out = repo.goodfence(&["init", "--apply"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

/// The policy with numbers that 0.18.0 made for a folder with this one Python file. Projects still have it.
fn old_policy(repo: &Repo, module: &str) -> String {
    let config = "schema = 1\nmode = \"team\"\ntarget = \"main\"\nlanguages = \"auto\"\n[size]\nwarn_lines = 1200\nfail_lines = 2500\n";
    let measured = format!(
        "schema = 1\ndetector = \"goodfence/2\"\n\n[limits]\nwarn_lines = 1200\nhard_fail_lines = 2500\n\n\
         [cycles.\"python:root\"]\nmodules = 1\nin_cycle = 0\nacyclic = [\"{module}\"]\n\n[suppressions]\n\"python:root\" = 0\n"
    );
    repo.write(".goodfence/config.toml", config);
    repo.write(".goodfence/baseline.toml", &measured);
    measured
}

#[test]
fn other_work_goes_on_while_the_first_policy_waits_for_its_merge() {
    let repo = old_code();
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["switch", "-q", "-c", "typo"]);
    repo.write("a.py", "x = 1  # noqa\n");
    repo.commit("a typo");
    repo.push(&["typo"], 0);

    repo.git(&["switch", "-q", "-c", "add-goodfence", "main"]);
    init(&repo);
    repo.commit("the policy");
    repo.push(&["add-goodfence"], 0);
    repo.push(&["typo"], 0);
    // From the other branch, and after a colleague fetched the policy branch.
    repo.git(&["switch", "-q", "typo"]);
    repo.push(&["typo", "add-goodfence"], 0);
    assert_eq!(repo.goodfence(&["hook", "pre-push", "--head"]).status.code(), Some(0));
    repo.git(&["update-ref", "refs/remotes/origin/add-goodfence", "add-goodfence"]);
    repo.git(&["branch", "-q", "-D", "add-goodfence"]);
    repo.push(&["typo"], 0);
    // A branch without common history, as for a website.
    repo.git(&["switch", "-q", "--orphan", "pages"]);
    repo.write("index.html", "<p>\n");
    repo.commit("a website");
    repo.push(&["pages"], 0);
}

#[test]
fn the_first_policy_is_judged_before_a_push_as_in_ci() {
    let repo = old_code();
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["switch", "-q", "-c", "add-goodfence"]);
    let measured = old_policy(&repo, "big");
    repo.write(".goodfence/baseline.toml", FORGED);
    let out = repo.check(1);
    assert!(out.contains("goodfence-bootstrap-inconsistent"), "{out}");
    repo.write(".goodfence/baseline.toml", &measured);
    repo.write("test_a.py", &SKIP.replace("def test_a", "def test_b").repeat(2));
    repo.check(1);
}

#[test]
fn a_skip_that_comes_with_the_first_policy_blocks() {
    let repo = old_code();
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["switch", "-q", "-c", "add-goodfence"]);
    init(&repo);
    repo.write("test_a.py", &SKIP.replace("def test_a", "def test_b").repeat(2));
    assert!(repo.check(1).contains("goodfence-test-skip-added"));
}

#[test]
fn the_first_push_of_all_accepts_old_code_and_a_measured_policy() {
    let repo = old_code();
    repo.push(&["main"], 0);
    init(&repo);
    repo.commit("the policy");
    repo.push(&["main"], 0);
    // What came after the policy is new.
    repo.write("test_b.py", &SKIP.replace("test_a", "test_b"));
    repo.commit("a skip");
    assert!(repo.push(&["main"], 1).contains("goodfence-test-skip-added"));
}

#[test]
fn the_first_push_of_all_refuses_a_forged_policy() {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.commit("code");
    old_policy(&repo, "a");
    repo.write(".goodfence/baseline.toml", FORGED);
    repo.commit("the policy");
    assert!(repo.push(&["main"], 1).contains("goodfence-bootstrap-inconsistent"));
}

#[test]
fn a_refusal_names_a_way_that_this_program_has() {
    let repo = old_code();
    old_policy(&repo, "big");
    repo.publish("the policy");
    let config = fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap().replace("\"main\"", "\"origin/main\"");
    repo.write(".goodfence/config.toml", &config);
    repo.publish("the target");
    repo.git(&["switch", "-q", "-c", "release"]);
    repo.write(".goodfence/config.toml", &config.replace("origin/main", "origin/release"));
    repo.commit("another target");
    repo.git(&["update-ref", "refs/remotes/origin/release", "HEAD"]);
    repo.git(&["switch", "-q", "--detach", "main~2"]);
    repo.git(&["branch", "-q", "work"]);
    let out = repo.push(&["work"], 2);
    assert!(out.contains("git remote set-head origin") && !out.contains("attach"), "{out}");
    repo.git(&["remote", "set-head", "origin", "main"]);
    repo.push(&["work"], 0);
}

/// `topic` is judged against the default branch of the server, whatever `lax` or `topic` itself says.
#[test]
fn a_branch_that_nobody_merged_does_not_choose_the_measure() {
    let repo = old_code();
    init(&repo);
    repo.publish("the policy");
    let config = fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap().replace("\"main\"", "\"origin/main\"");
    repo.write(".goodfence/config.toml", &config);
    repo.publish("the target");
    repo.git(&["remote", "set-head", "origin", "main"]);
    repo.git(&["switch", "-q", "-c", "lax"]);
    repo.write(".goodfence/config.toml", &config.replace("origin/main", "origin/lax").replace("fail_lines = 2500", "fail_lines = 90000"));
    repo.commit("a policy of its own");
    repo.write("new.py", &lines(3000).replace('v', "w"));
    repo.commit("a file that is too long");
    repo.git(&["update-ref", "refs/remotes/origin/lax", "HEAD"]);
    repo.git(&["branch", "-q", "topic"]);
    let out = repo.push(&["topic"], 1);
    assert!(out.contains("goodfence-file-size-limit"), "{out}");
    // The same commit as the new state of the protected branch.
    let line = format!("refs/heads/topic {} refs/heads/main {}\n", repo.head(), repo.git(&["rev-parse", "main"]).trim());
    let out = repo.pre_push(&line, 1);
    assert!(out.contains("goodfence-file-size-limit") && out.contains("goodfence-policy-loosened"), "{out}");
}

#[test]
fn the_default_branch_is_the_measure_before_it_has_a_policy() {
    let repo = old_code();
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["remote", "set-head", "origin", "main"]);
    repo.git(&["switch", "-q", "-c", "lax"]);
    repo.write("test_b.py", &SKIP.replace("test_a", "test_b"));
    repo.commit("a skip");
    repo.git(&["update-ref", "refs/remotes/origin/lax", "HEAD"]);
    let out = repo.goodfence(&["init", "--target", "origin/lax", "--apply"]);
    assert!(text(&out.stdout).contains("  git remote set-head origin lax\n  git push"), "{}", text(&out.stdout));
    repo.commit("a policy for a branch that nobody merged");
    assert!(repo.push(&["lax"], 1).contains("goodfence-test-skip-added"));
    // The person says that this is the branch that others merge into.
    repo.git(&["remote", "set-head", "origin", "lax"]);
    repo.push(&["lax"], 0);
}

#[test]
fn a_push_may_repair_a_wrong_policy_and_nothing_else() {
    let repo = old_code();
    old_policy(&repo, "big");
    repo.publish("the policy");
    repo.git(&["remote", "set-head", "origin", "main"]);
    let config = fs::read_to_string(repo.root.join(".goodfence/config.toml")).unwrap().replace("\"main\"", "\"origin/main\"");
    repo.write(".goodfence/config.toml", &config);
    repo.publish("the target");
    let good = fs::read_to_string(repo.root.join(".goodfence/baseline.toml")).unwrap();
    for wrong in ["[", "schema = 1\nnobody = 1\n"] {
        repo.write(".goodfence/baseline.toml", wrong);
        repo.publish("a mistake");
        repo.write(".goodfence/baseline.toml", &good);
        repo.check(0);
        repo.git(&["checkout", "-q", "."]);
        repo.write("a.py", "x = 1\n");
        repo.write(".goodfence/baseline.toml", &good);
        repo.git(&["switch", "-q", "-c", "both"]);
        repo.commit("the repair and code");
        let out = repo.push(&["both"], 2);
        assert!(out.contains("repair it in a push that changes only the policy"), "{out}");
        repo.git(&["switch", "-q", "main"]);
        repo.git(&["branch", "-q", "-D", "both"]);
    }
}

/// The policy that `init` would make for `files`, without asking it in this repository.
fn init_elsewhere(repo: &Repo, files: &[&str]) {
    let other = Repo::new();
    for name in files.iter().filter(|name| repo.root.join(name).exists()) {
        other.write(name, &fs::read_to_string(repo.root.join(name)).unwrap());
    }
    other.publish("the same code");
    init(&other);
    for name in [".gitattributes", "config.toml"] {
        let name = format!(".goodfence/{name}");
        repo.write(&name, &fs::read_to_string(other.root.join(&name)).unwrap());
    }
}

fn way_back(last: &str) -> String {
    format!("until {0}, and deleting it does not end it. Bring it back: git checkout {0} -- .goodfence", &last[..12])
}

/// A policy that came, went and came again on `add-goodfence`. `worse` runs in between. The answer is the last commit
/// that had the first one.
fn set_up_again(repo: &Repo, worse: impl Fn(&Repo)) -> String {
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["switch", "-q", "-c", "add-goodfence"]);
    repo.write("new.py", "x = 1\n");
    repo.write("test_new.py", "def test_new():\n    assert 1 + 1 == 2\n    assert 2 + 2 == 4\n");
    repo.commit("code of this branch");
    init(repo);
    repo.commit("the policy");
    let last = repo.head();
    repo.git(&["rm", "-rq", ".goodfence"]);
    repo.commit("without the policy");
    worse(repo);
    let way = way_back(&last);
    let out = repo.goodfence(&["init", "--apply"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stdout));
    assert!(text(&out.stderr).contains(&way), "{}", text(&out.stderr));
    // By hand.
    init_elsewhere(repo, &["big.py", "test_a.py", "new.py", "test_new.py", ".github/workflows/odd.yml"]);
    repo.commit("a policy again");
    last
}

#[test]
fn a_policy_that_was_deleted_still_counts_when_it_comes_again() {
    let repo = old_code();
    let last = set_up_again(&repo, |repo| {
        // Nothing is worse than on the target, which never had this test.
        repo.write("test_new.py", "def test_new():\n    assert 1 + 1 == 2\n");
        repo.commit("worse than before");
    });
    let out = repo.check(1);
    assert!(out.contains("goodfence-") && out.contains("HARD FAIL") && out.contains(&way_back(&last)), "{out}");
    assert!(repo.push(&["add-goodfence"], 1).contains(&way_back(&last)));
    // The way that is named works once the code is as good as before.
    repo.git(&["checkout", "-q", &last, "--", "."]);
    repo.commit("as before");
    repo.check(0);
}

#[test]
fn a_policy_that_comes_again_as_strict_as_before_passes() {
    let repo = old_code();
    set_up_again(&repo, |repo| {
        repo.write("other.py", "x = 1\n");
        repo.git(&["add", "-A"]);
        repo.git(&["commit", "-q", "-m", "more code"]);
        fs::remove_file(repo.root.join("other.py")).unwrap();
        repo.commit("and gone");
    });
    repo.check(0);
}

#[test]
fn an_unreadable_policy_in_between_does_not_end_the_one_before() {
    let repo = old_code();
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["switch", "-q", "-c", "add-goodfence"]);
    init(&repo);
    repo.commit("the policy");
    let last = repo.head();
    repo.write(".goodfence/config.toml", "[");
    repo.commit("broken");
    repo.git(&["rm", "-q", ".goodfence/config.toml"]);
    repo.commit("the rest stays");
    let out = repo.goodfence(&["init", "--apply"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stdout));
    assert!(text(&out.stderr).contains(&way_back(&last)), "{}", text(&out.stderr));
}

/// `main` gets the policy branch by a merge whose first side is work that nobody measured.
#[test]
fn a_merge_does_not_hide_the_policy_from_the_first_push() {
    for (tests, code) in [("def test_b():\n    assert 1 + 1 == 2\n", 0), ("import pytest\n\n\n@pytest.mark.skip\ndef test_b():\n    assert 1 + 1 == 2\n", 1)] {
        let repo = old_code();
        repo.git(&["switch", "-q", "-c", "add-goodfence"]);
        init(&repo);
        repo.commit("the policy");
        repo.git(&["switch", "-q", "main"]);
        repo.write("test_b.py", tests);
        repo.commit("work beside it");
        repo.git(&["merge", "-q", "--no-commit", "add-goodfence"]);
        // The policy comes with the merge itself.
        repo.git(&["rm", "-rqf", ".goodfence"]);
        init_elsewhere(&repo, &["big.py", "test_a.py", "test_b.py", ".github/workflows/odd.yml"]);
        let config = repo.git(&["show", "add-goodfence:.goodfence/config.toml"]);
        repo.write(".goodfence/config.toml", &config);
        repo.commit("both");
        assert_eq!(repo.git(&["rev-list", "--count", "--merges", "HEAD"]).trim(), "1");
        let out = repo.push(&["main"], code);
        assert_eq!(out.contains("goodfence-test-skip-added"), code == 1, "{out}");
    }
}

#[test]
fn a_first_policy_does_not_take_over_what_its_own_change_made_worse() {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.write("test_a.py", "def test_a():\n    assert 1 + 1 == 2\n");
    repo.write(".github/workflows/ci.yml", "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n");
    repo.publish("code with a test");
    repo.git(&["switch", "-q", "-c", "add-goodfence"]);
    repo.git(&["rm", "-q", "test_a.py"]);
    repo.write("a.py", "import os  # noqa: F401\n");
    repo.commit("without the test, with a muted warning");
    init(&repo);
    let out = repo.check(1);
    assert!(out.contains("HARD FAIL goodfence-suppression-grown a.py:1") && out.contains("goodfence-test-removed test_a.py:1"), "{out}");
}

#[test]
fn old_code_beside_a_policy_of_the_first_commit_may_stay() {
    let repo = Repo::new();
    repo.write("test_a.py", SKIP);
    init_elsewhere(&repo, &["test_a.py"]);
    repo.commit("code and its policy");
    repo.push(&["main"], 0);
    // What comes after it is compared with it.
    repo.write("a.py", "x = 1\n");
    repo.commit("clean");
    repo.push(&["main"], 0);
    repo.write("a.py", "import os  # noqa: F401\n");
    repo.commit("an ignore");
    assert!(repo.push(&["main"], 1).contains("goodfence-suppression-grown"));
}

/// JOIN: today's answer, not the wanted one, for a policy that still has numbers.
#[test]
fn today_numbers_that_were_changed_after_the_first_commit_are_believed() {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    old_policy(&repo, "a");
    repo.commit("code and its policy");
    repo.write(".goodfence/baseline.toml", FORGED);
    repo.commit("other numbers");
    repo.push(&["main"], 0);
}

/// The old code has a workflow that cannot be read. That is a warning, and no reason to stop the work.
#[test]
fn stop_judges_the_first_policy_from_its_commit_on() {
    let repo = old_code();
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["switch", "-q", "-c", "add-goodfence"]);
    init(&repo);
    let stop = || {
        let out = repo.stop();
        text(&out.stdout) + &text(&out.stderr)
    };
    let shown = stop();
    assert!(shown.contains("uncommitted team policy") && shown.contains("\"continue\":false"), "{shown}");
    repo.commit("the policy");
    let shown = stop();
    assert!(!shown.contains("NOT checked") && !shown.contains("\"decision\""), "{shown}");
    repo.write("test_b.py", SKIP);
    let shown = stop();
    assert!(shown.contains("\"decision\":\"block\"") && shown.contains("goodfence-test-skip-added"), "{shown}");
}
