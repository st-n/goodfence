#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! A policy with a baseline whose numbers an earlier release counted. This release reads more, and what it finds on the
//! target too is not the work of a change.

#[path = "support/repo.rs"]
mod support;

use support::Repo;

const BASELINE: &str = "schema = 1\ndetector = \"goodfence/2\"\n";
const RULE: &str = "[[layers.forbid]]\nid = \"a-b\"\nlangs = [\"python\"]\nfrom = [\"a/**\"]\nto = [\"b/**\"]\nreason = \"a stands alone\"\n";
const UNKNOWN: &str = "from .gone import x\n";

/// The project as it stands on the target, with the numbers that its policy stores.
fn project(numbers: &str) -> Repo {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", &format!("schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n{RULE}"));
    repo.write(".goodfence/baseline.toml", &format!("{BASELINE}{numbers}"));
    repo.write("a/__init__.py", "");
    repo.write("a/one.py", "import os  # noqa: F401\nfrom . import two\n");
    repo.write("a/two.py", "from . import one\n");
    repo.write("a/old.py", UNKNOWN);
    repo.write("b/__init__.py", "");
    repo.write("tests/test_a.py", "def test_a():\n    assert f(1) == 1\n\n\ndef test_b():\n    assert g(1) == 1\n");
    repo.publish("the project");
    repo.git(&["switch", "-q", "-C", "work"]);
    repo
}

/// The stored numbers say less than there is: one ignore, a circle of two modules and two tests too few.
fn older_numbers() -> Repo {
    project(
        "[suppressions]\n\"python:a\" = 0\n[cycles.\"python:a\"]\nmodules = 4\nin_cycle = 0\nacyclic = [\"a\", \"a.old\", \"a.one\", \"a.two\"]\n\
         [tests.\"python:tests\"]\nactive_tests = 4\nassert_calls = 4\n",
    )
}

#[test]
fn an_update_alone_blocks_nobody() {
    let repo = older_numbers();
    repo.check(0);
    repo.write("a/three.py", "x = 1\n");
    repo.write("tests/test_c.py", "def test_c():\n    assert h(1) == 1\n");
    repo.check(0);
}

#[test]
fn what_a_change_adds_to_the_target_still_blocks() {
    let worse: [(&str, &str, &str); 5] = [
        ("a/three.py", "import os  # noqa: F401\n", "suppression-grown"),
        ("a/old.py", "from .gone import x\nfrom . import one\nfrom . import two\n", ""),
        ("a/two.py", "from . import one\nfrom . import old\n", ""),
        ("a/new.py", UNKNOWN, "layer-unresolved"),
        ("tests/test_a.py", "def test_a():\n    assert f(1) == 1\n", "test-surface-dropped"),
    ];
    for (path, body, rule) in worse {
        let repo = older_numbers();
        repo.write(path, body);
        let told = repo.check(i32::from(!rule.is_empty()));
        assert!(told.contains(rule), "{path}: {told}");
    }
    let repo = older_numbers();
    repo.write("a/two.py", "from . import one\nfrom . import old\n");
    repo.write("a/old.py", "from . import two\n");
    assert!(repo.check(1).contains("cycle-new"));
}

#[test]
fn a_number_that_the_change_writes_itself_counts() {
    let repo = older_numbers();
    repo.write(".goodfence/baseline.toml", &format!("{BASELINE}[tests.\"python:tests\"]\nactive_tests = 5\nassert_calls = 5\n"));
    assert!(repo.check(1).contains("test-surface-dropped"));
}

#[test]
fn numbers_of_the_older_counting_name_the_way_out() {
    let rows = |detector: &str, tokens: &str| {
        let row = "[[clone_family]]\nid = \"cf-old\"\nmembers = [\"a/one.py::f\", \"a/two.py::f\"]\n";
        format!("schema = 1\ndetector = \"{detector}\"\n{row}tokens = {tokens}\n")
    };
    let on_target = |baseline: &str| {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n");
        repo.write(".goodfence/baseline.toml", baseline);
        repo.publish("the project");
        repo.git(&["switch", "-q", "-C", "work"]);
        repo
    };
    // From the work tree, in CI and before a push, which cannot read the policy that names its target.
    let answers = |repo: &Repo, change: &str| {
        repo.write(".goodfence/baseline.toml", change);
        let live = repo.goodfence(&["check"]);
        repo.commit("change");
        let ci = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
        let push = repo.goodfence(&["hook", "pre-push", "--head"]);
        [(live, 1), (ci, 1), (push, 2)].map(|(out, code)| {
            let told = support::text(&out.stdout) + &support::text(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{told}");
            told
        })
    };
    let (older, newer) = (rows("goodfence/1", "200"), rows("goodfence/2", "200"));
    for (target, change) in [(older.as_str(), newer.as_str()), (BASELINE, older.as_str())] {
        let told = answers(&on_target(target), change);
        assert!(told.iter().all(|told| told.contains("run `goodfence migrate")), "{told:?}");
        assert!(told[..2].iter().all(|told| told.contains("goodfence-detector-migration")), "{told:?}");
    }
    // Between two states of one counting, or in a text that nobody can read, somebody did make a mistake.
    for (target, change) in [(BASELINE, newer), (older.as_str(), rows("goodfence/2", "many"))] {
        let told = answers(&on_target(target), &change);
        assert!(told[..2].iter().all(|told| told.contains("goodfence-baseline-invalid")), "{told:?}");
    }
    let repo = on_target(&older);
    repo.write("a.py", "x = 1\n");
    repo.check(2);
    assert!(support::text(&repo.goodfence(&["check"]).stderr).contains("run `goodfence migrate --write`"));
    // The way out is open.
    let done = repo.goodfence(&["migrate", "--write"]);
    assert!(done.status.success(), "{}", support::text(&done.stderr));
    repo.check(0);
}
