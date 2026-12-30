#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! A repository that is older than its policy: what is there may stay, what is added must fit.

#[path = "support/repo.rs"]
mod support;

use std::fs;
use support::{ANCHORS, BASELINE, CONFIG, Repo, lines, text};

/// Old code with a policy that came later, and a branch for the next change.
fn old_code() -> Repo {
    let repo = Repo::new();
    repo.write("big.py", &lines(2600));
    repo.write("small.py", "x = 1\n");
    repo.write(".github/workflows/odd.yml", ANCHORS);
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("old code and a policy");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo
}

#[test]
fn an_old_file_over_the_limit_may_stay_but_not_grow() {
    let repo = old_code();
    repo.write("small.py", "x = 2\n");
    let out = repo.check(0);
    assert!(out.contains("WARN goodfence-file-size-warn big.py:1 2600 lines"), "{out}");

    repo.write("big.py", &lines(2590));
    repo.check(0);
    repo.write("big.py", &lines(2601));
    let out = repo.check(1);
    assert!(out.contains("HARD FAIL goodfence-file-size-limit big.py:1 2601 lines, expected <= 2600 lines"), "{out}");
}

#[test]
fn a_new_file_over_the_limit_blocks() {
    let repo = old_code();
    repo.write("other.py", &lines(2600).replace('v', "w"));
    let out = repo.check(1);
    assert!(out.contains("goodfence-file-size-limit other.py:1 2600 lines, expected <= 2500 lines"), "{out}");
    // A copy is new as well: the old file is still there.
    repo.write("copy.py", &lines(2600));
    repo.check(1);
}

#[test]
fn a_rename_keeps_the_line_count_when_git_calls_it_one() {
    let repo = old_code();
    let renamed = |body: String| {
        repo.git(&["mv", "big.py", "moved.py"]);
        repo.write("moved.py", &body);
    };
    renamed(lines(2600));
    repo.check(0);
    renamed(lines(2600).replacen("v7 = 7\n", "seven = 7\n", 1));
    repo.check(0);
    renamed(lines(2601));
    repo.check(1);
    // Every fifth line is different: Git at 90 % sees a new file.
    renamed((0..2600).map(|i| if i % 5 == 0 { format!("w{i} = -{i}\n") } else { format!("v{i} = {i}\n") }).collect());
    repo.check(1);
}

#[test]
fn a_tighter_limit_does_not_block_the_files_it_finds() {
    let repo = old_code();
    repo.write("mid.py", &lines(1500));
    repo.merge("a file under the limit");
    repo.write(".goodfence/config.toml", &format!("{CONFIG}[size]\nwarn_lines=1000\nfail_lines=1400\n"));
    repo.check(0);
}

#[test]
fn a_folder_that_the_policy_did_not_cover_may_bring_old_large_files() {
    let repo = old_code();
    repo.write("lib/old.py", &lines(2700));
    repo.write(".goodfence/config.toml", &format!("{CONFIG}vendor_globs=['lib/**']\n"));
    repo.merge("a folder without checks");
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write("lib/old.py", &lines(2690));
    repo.check(0);
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write("lib/old.py", &lines(2701));
    let out = repo.check(1);
    assert!(out.contains("lib/old.py:1 2701 lines, expected <= 2700 lines"), "{out}");
}

#[test]
fn an_invalid_policy_can_be_repaired_beside_old_large_files() {
    let repo = old_code();
    repo.write(".goodfence/baseline.toml", "schema=1\ndetector='goodfence/2'\nnonsense=1\n");
    repo.merge("a wrong policy");
    repo.write(".goodfence/baseline.toml", BASELINE);
    let out = repo.goodfence(&["check"]);
    assert!(out.status.success(), "{}{}", text(&out.stdout), text(&out.stderr));
}

/// A Unity project with a rule for its own code.
const UNITY: &str = "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\nlanguages = [\"python\", \"csharp\"]\n\
    [layers.csharp]\nunity = true\n[[layers.forbid]]\nid = \"manual\"\nlangs = [\"csharp\"]\nfrom = [\"Assets/**\"]\n\
    to = [\"Tools/**\"]\nreason = \"r\"\n";

#[test]
fn a_rule_that_this_program_cannot_read_is_not_taken_out_as_a_repair() {
    let later = format!("requires = \"99.0\"\n{CONFIG}");
    let table = format!("{CONFIG}[layers.cpp]\ninclude_roots = [\"src\"]\n[[layers.forbid]]\nid = \"c\"\nlangs = [\"cpp\"]\n\
        from = [\"src/**\"]\nto = [\"lib/**\"]\nreason = \"r\"\n");
    for before in [UNITY, &table, &later] {
        let repo = old_code();
        // Without this folder the project is none of Unity, and that alone would be a finding.
        repo.write("Assets/A.cs", "class A {}\n");
        repo.write("Assets/A.cs.meta", "fileFormatVersion: 2\nguid: 0123456789abcdef0123456789abcdef\n");
        repo.write(".goodfence/config.toml", before);
        repo.merge("a policy of another release");
        // A program that reads the rule names its removal, and one that does not refuses. Nothing in between.
        let unread = repo.goodfence(&["check"]).status.code().unwrap();
        assert!(unread == 2 || unread == 0 && before != later, "{unread} {before}");
        repo.write(".goodfence/config.toml", CONFIG);
        repo.commit("without it");
        for args in [&["check"][..], &["check", "--ci", "--target", "origin/main"], &["hook", "pre-push", "--head"]] {
            let out = repo.goodfence(args);
            let said = text(&out.stdout) + &text(&out.stderr);
            assert_eq!(out.status.code(), Some(unread), "{args:?} {before}: {said}");
            assert!(unread == 2 || said.contains("policy-only loosening: "), "{args:?} {before}: {said}");
        }
    }
}

#[test]
fn a_limit_that_blocks_may_become_a_warning_and_the_change_is_named() {
    let repo = old_code();
    repo.write(".goodfence/config.toml", &format!("{CONFIG}[size]\ncompression = \"fail\"\n"));
    repo.merge("a limit that blocks");
    repo.write(".goodfence/config.toml", &format!("{CONFIG}[size]\ncompression = \"warn\"\n"));
    repo.commit("only a warning");
    let out = repo.goodfence(&["check"]);
    let said = text(&out.stdout) + &text(&out.stderr);
    assert!(out.status.success() && said.contains("size.compression changed (fail -> warn)"), "{said}");
}

#[test]
fn an_unreadable_workflow_may_stay_but_not_change() {
    let repo = old_code();
    repo.write("small.py", "x = 2\n");
    let out = repo.check(0);
    assert!(out.contains("WARN goodfence-parse-limit .github/workflows/odd.yml:8 not checked: it uses YAML anchors (yaml-merge-key)"), "{out}");

    let way_out = "undo the change, or let the owner merge it without goodfence";
    repo.write(".github/workflows/odd.yml", &format!("{ANCHORS}# more\n"));
    let out = repo.check(1);
    assert!(out.contains("HARD FAIL goodfence-parse-limit") && out.contains(way_out), "{out}");
    // Readable now, but nobody can say which steps went away.
    repo.write(".github/workflows/odd.yml", "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n");
    assert!(repo.check(1).contains(way_out));
    fs::remove_file(repo.root.join(".github/workflows/odd.yml")).unwrap();
    assert!(repo.check(1).contains(way_out));
    repo.write(".github/workflows/second.yml", ANCHORS);
    let out = repo.check(1);
    assert!(out.contains("goodfence-parse-limit .github/workflows/second.yml"), "{out}");
}

#[test]
fn an_unreadable_workflow_does_not_hide_a_removed_gate_in_another() {
    let repo = old_code();
    let steps = "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n";
    repo.write(".github/workflows/ci.yml", steps);
    repo.merge("a workflow with a gate");
    repo.write(".github/workflows/ci.yml", &steps.replace("cargo test", "echo ok"));
    let out = repo.check(1);
    assert!(out.contains("goodfence-ci-gate-removed"), "{out}");
}

#[test]
fn old_code_stays_old_when_git_writes_windows_line_ends() {
    let origin = old_code();
    let repo = origin.clone_with("core.autocrlf=true");
    assert!(fs::read(repo.root.join(".github/workflows/odd.yml")).unwrap().ends_with(b"\r\n"));
    repo.write("small.py", "x = 2\r\n");
    let check = |code: i32| {
        let out = repo.goodfence(&["check"]);
        assert_eq!(out.status.code(), Some(code), "{}{}", text(&out.stdout), text(&out.stderr));
    };
    check(0);
    repo.write(".github/workflows/odd.yml", &format!("{ANCHORS}# more\n").replace('\n', "\r\n"));
    check(1);
}

#[test]
fn a_long_file_from_a_place_without_rules_is_new() {
    let repo = old_code();
    repo.write(".goodfence/config.toml", &format!("{CONFIG}generated_globs=['**/*_pb2.py']\n"));
    repo.write("vendor/huge.py", &lines(2700));
    repo.write("gen_pb2.py", &lines(2700));
    repo.write("huge.sh", &"echo\n".repeat(2700));
    repo.merge("long files that nobody judges");
    for old in ["vendor/huge.py", "gen_pb2.py", "huge.sh"] {
        repo.git(&["mv", old, "src.py"]);
        let out = repo.check(1);
        assert!(out.contains("goodfence-file-size-limit src.py:1 2700 lines, expected <= 2500 lines"), "{old}: {out}");
    }
}

#[test]
fn many_deleted_files_without_rules_do_not_hide_a_rename() {
    let repo = old_code();
    for i in 0..1001 {
        repo.write(&format!("vendor/f{i}.py"), "x = 1\n");
    }
    repo.merge("foreign code");
    fs::remove_dir_all(repo.root.join("vendor")).unwrap();
    repo.git(&["mv", "big.py", "moved.py"]);
    repo.check(0);
}

#[test]
fn every_line_end_counts_the_same() {
    let repo = old_code();
    repo.write("legacy/mac.py", &lines(2600).replace('\n', "\r"));
    repo.write(".goodfence/config.toml", &format!("{CONFIG}vendor_globs=['legacy/**']\n"));
    repo.merge("an old file with old line ends");
    // In one change, so that nothing has counted the old file yet.
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write("legacy/mac.py", &lines(2600));
    repo.check(0);
}

#[test]
fn a_lone_carriage_return_at_the_end_of_a_workflow_is_a_change() {
    let repo = old_code();
    repo.write(".github/workflows/odd.yml", &format!("{ANCHORS}\r"));
    assert!(repo.check(1).contains("HARD FAIL goodfence-parse-limit"));
}
