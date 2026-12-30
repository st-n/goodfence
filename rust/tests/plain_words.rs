#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! What `check` and the Stop hook say: the numbers, one way on, and what is not judged at all.

#[path = "support/repo.rs"]
mod support;

use support::{BASELINE, CONFIG, Repo, lines, text};

const TESTS: &str = "def test_a():\n    assert abs(-1) == 1\n\n\ndef test_b():\n    assert abs(-2) == 2\n";

fn repo(config: &str) -> Repo {
    let repo = Repo::new();
    repo.write("tests/test_a.py", TESTS);
    repo.write("big.py", &lines(2600));
    repo.write(".goodfence/config.toml", &format!("{CONFIG}{config}"));
    repo.write(".goodfence/baseline.toml", &format!("{BASELINE}[tests.'python:tests']\nactive_tests=2\nassert_calls=2\n"));
    repo.publish("old code and a policy");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo
}

#[test]
fn every_finding_says_what_was_measured_and_a_way_on() {
    let repo = repo("");
    repo.write("tests/test_a.py", &TESTS.replace("def test_b", "import pytest\n@pytest.mark.skip\ndef test_b"));
    repo.write("big.py", &lines(2601));
    let out = repo.check(1);
    assert!(out.contains("goodfence check: FAIL (4 blocking, 0 warnings, 0 waived)\n"), "{out}");
    assert!(out.contains("tests.python:tests.active_tests: 1, expected >= 2\n"), "{out}");
    assert!(out.contains("the owner first lowers the number"), "{out}");
    assert!(out.contains("reproducer:") && out.contains("Move out a unit with a job of its own"), "{out}");
    assert!(!out.contains("big.py:1 big.py"), "{out}");
}

#[test]
fn an_intended_removal_gets_through_in_the_way_that_is_named() {
    let repo = repo("");
    let lower = format!("{BASELINE}[tests.'python:tests']\nactive_tests=1\nassert_calls=1\n");
    repo.write(".goodfence/baseline.toml", &lower);
    repo.check(0);
    repo.write(".goodfence/baseline.toml", &lower);
    repo.merge("the owner lowers the number");
    repo.write("tests/test_a.py", TESTS.split("\n\n\n").next().unwrap());
    repo.check(0);
}

#[test]
fn files_without_rules_are_counted_by_language() {
    let repo = repo("");
    for name in ["a.go", "b.go", "c.rb", "vendor/d.go", "run.sh"] {
        repo.write(name, "x\n");
    }
    let out = repo.check(0);
    assert!(out.contains("[NOT JUDGED] goodfence cannot read: Go (2 files), Ruby (1 file); not switched on in `languages` of .goodfence/config.toml: shell (1 file)\n"), "{out}");
}

/// Does what a message says: "run `...`" and "then commit it".
fn follow(repo: &Repo, message: &str) {
    let named = message.split("run `goodfence ").skip(1).filter_map(|rest| rest.split('`').next());
    let commands: Vec<&str> = named.filter(|command| *command != "check").collect();
    assert!(!commands.is_empty(), "no command: {message}");
    for command in commands {
        let out = repo.goodfence(&command.split(' ').collect::<Vec<_>>());
        assert_eq!(out.status.code(), Some(0), "{command}: {}", text(&out.stderr));
    }
    if message.contains("then commit it") {
        repo.commit("as the message says");
    }
}

/// Each names a way on. Who follows it word for word gets a check that passes.
#[test]
fn the_way_that_a_message_names_leads_out() {
    let older = BASELINE.replace("fence/2", "fence/1");
    let numbers = format!("{BASELINE}[tests.'python:tests']\nactive_tests=7\nassert_calls=7\n");
    for (on_main, baseline, cause) in [
        (false, Some(numbers.as_str()), "does not match fresh"),
        (false, None, "missing baseline"),
        (false, Some(older.as_str()), "in the older `goodfence/1` units"),
        (true, None, "missing baseline"),
        (true, Some(older.as_str()), "in the older `goodfence/1` units"),
    ] {
        let repo = Repo::new();
        repo.write("tests/test_a.py", TESTS);
        repo.publish("code");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write(".goodfence/config.toml", CONFIG);
        baseline.into_iter().for_each(|baseline| repo.write(".goodfence/baseline.toml", baseline));
        repo.commit("a policy");
        if on_main {
            repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        }
        let out = repo.goodfence(&["check"]);
        let message = text(&out.stdout) + &text(&out.stderr);
        assert!(!out.status.success() && message.contains(cause), "{cause}, on main {on_main}: {message}");
        follow(&repo, &message);
        repo.check(0);
    }
    // Without settings there is nothing to migrate.
    let repo = Repo::new();
    repo.write("tests/test_a.py", TESTS);
    repo.publish("code");
    let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    let message = text(&out.stderr);
    assert!(out.status.code() == Some(2) && message.contains("no policy yet: run `goodfence init`"), "{message}");
    follow(&repo, &message);
}

const LOCK: &str = "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\ndependencies = [\n \"dep\",\n]\n\n[[package]]\nname = \"dep\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"0000000000000000000000000000000000000000000000000000000000000001\"\n";

/// With version 1 of the policy nobody can approve a finding. The owner has two other ways, and each message names the one
/// that helps.
#[test]
fn without_approvals_the_owner_gets_an_intended_change_through() {
    let repo = Repo::new();
    let config = format!("{CONFIG}[lockfiles.cargo]\nenabled = true\nallow_version_change = false\n");
    repo.write(".goodfence/config.toml", &config);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.write("Cargo.lock", LOCK);
    repo.write("pyproject.toml", "[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n");
    repo.publish("a project");
    repo.git(&["switch", "-q", "-c", "work"]);
    let update = LOCK.replace("1.0.0", "1.0.1");
    repo.write("Cargo.lock", &update);
    let out = repo.check(1);
    let way = "of .goodfence/config.toml, in a pull request that changes nothing else, and after the update sets it back to `false`.";
    let (_, rest) = out.split_once("If this update should stay, the owner first sets `").unwrap_or_else(|| panic!("{out}"));
    assert!(rest.contains(way), "{out}");
    let words: Vec<&str> = rest.split('`').collect();
    assert_eq!(words[2], "[lockfiles.cargo]");
    let (name, _) = words[0].split_once(" = ").unwrap();
    let open = config.replace(&format!("{name} = false"), words[0]);
    assert_ne!(open, config);
    // Both in one request are no way.
    repo.write(".goodfence/config.toml", &open);
    repo.write("Cargo.lock", &update);
    repo.check(1);
    repo.git(&["switch", "-q", "main"]);
    repo.write(".goodfence/config.toml", &open);
    repo.check(0);
    repo.write(".goodfence/config.toml", &open);
    repo.merge("the settings alone");
    repo.write("Cargo.lock", &update);
    repo.check(0);
    repo.write("Cargo.lock", &update);
    repo.merge("the update");
    repo.write(".goodfence/config.toml", &config);
    repo.check(0);
    repo.write(".goodfence/config.toml", &config);
    repo.merge("back to `false`");
    repo.write("Cargo.lock", &LOCK.replace("1.0.0", "1.0.2"));
    repo.check(1);
    // Beside another finding the words must not open the door for both.
    let skipped = format!("import pytest\n\n\n@pytest.mark.skip\n{TESTS}");
    repo.write("tests/test_a.py", &skipped);
    repo.write("pyproject.toml", "[tool.ruff.lint]\nselect = [\"E\"]\n");
    let out = repo.check(1);
    let way = "If the task does not need this change, undo it. If it does, put that into a pull request that changes nothing else. The owner merges that one without goodfence.\n";
    assert!(out.contains(way) && out.contains("goodfence-test-skip-added") && !out.contains("merges this change"), "{out}");
    repo.write("tests/test_a.py", &skipped);
    repo.check(1);
    repo.write("pyproject.toml", "[tool.ruff.lint]\nselect = [\"E\"]\n");
    repo.merge("the owner merges it");
    repo.write("notes.txt", "more\n");
    repo.check(0);
}

/// A second name for the policy. Which of the two is the real one no message can know: the commit and the disk may differ.
/// So each state gets the same words, they name the end, and nobody deletes the only policy by them.
#[cfg(target_os = "linux")]
#[test]
fn another_spelling_of_the_policy_goes_as_the_message_says() {
    const REAL: &str = ".goodfence/config.toml";
    const TWICE: &str = ".goodfence/CONFIG.TOML";
    let stays = |real: &str| format!("the same as `{real}`. Only `{real}` may stay, and it must have the settings that should apply; then commit what changed");
    let says = |repo: &Repo, args: &[&str], code: i32, words: &str| {
        let out = repo.goodfence(args);
        let said = text(&out.stdout) + &text(&out.stderr);
        assert!(out.status.code() == Some(code) && said.contains(words), "{said}");
        assert!(!said.contains(": delete it") && !said.contains("rename"), "{said}");
    };
    let ends = |repo: &Repo| {
        for odd in [TWICE, ".GoodFence/a.txt", ".GoodFence/config.toml"] {
            let _ = std::fs::remove_file(repo.root.join(odd));
        }
        // Whoever only takes the other name away has no policy left, and that is no way out.
        if !repo.root.join(REAL).exists() {
            assert_ne!(repo.goodfence(&["check"]).status.code(), Some(0));
        }
        repo.write(REAL, CONFIG);
        repo.git(&["add", "-A"]);
        repo.git(&["commit", "-q", "--allow-empty", "-m", "one policy"]);
        repo.check(0);
        assert_eq!(repo.goodfence(&["check", "--ci", "--target", "origin/main"]).status.code(), Some(0));
    };
    let ci: &[&str] = &["check", "--ci", "--target", "origin/main"];

    let both = repo("");
    both.write(TWICE, CONFIG);
    says(&both, &["check"], 2, &stays(REAL));
    both.commit("a second name");
    says(&both, &["check"], 1, &stays(REAL));
    std::fs::remove_file(both.root.join(REAL)).unwrap();
    says(&both, &["check"], 1, &stays(REAL));
    ends(&both);

    let renamed = repo("");
    renamed.git(&["mv", REAL, TWICE]);
    renamed.commit("another name");
    says(&renamed, &["check"], 1, &stays(REAL));
    renamed.write(REAL, CONFIG);
    says(&renamed, ci, 1, &stays(REAL));
    std::fs::remove_file(renamed.root.join(REAL)).unwrap();
    ends(&renamed);

    let folder = repo("");
    folder.write(".GoodFence/a.txt", "a\n");
    folder.write(".GoodFence/config.toml", CONFIG);
    folder.commit("a second folder");
    says(&folder, &["check"], 1, &stays(".goodfence"));
    ends(&folder);

    // A link can be the only way to the policy.
    let link = repo("");
    link.git(&["mv", REAL, "policy.toml"]);
    std::os::unix::fs::symlink("../policy.toml", link.root.join(TWICE)).unwrap();
    says(&link, &["check"], 1, "if this is your policy, put a plain file with its settings in its place, else delete it; then commit what changed");
    ends(&link);
}

/// What this program does not do is no reason to install another one: that one may be this program again.
#[test]
fn nobody_is_sent_to_install_another_program() {
    let repo = repo("");
    let says = |args: &[&str]| {
        let out = repo.goodfence(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out.stdout));
        text(&out.stderr)
    };
    assert!(says(&["baseline"]).contains("there is no such command, `goodfence --help` names all of them"));
    assert!(says(&["check", "--tree", "HEAD"]).contains("`check` has no such option; see `goodfence --help`"));
    repo.write(".goodfence/config.toml", &CONFIG.replace("team", "local"));
    repo.commit("a policy for one clone");
    let out = says(&["check", "--ci", "--target", "origin/main"]);
    assert!(out.contains("`mode = \"local\"` in a policy of version 1: a person runs `goodfence migrate --write` at a terminal") && !out.contains("install"), "{out}");
}

#[test]
fn files_with_shader_code_inside_are_named_once() {
    for (language, expected) in [("hlsl", "Unity ShaderLab (2 files)"), ("gdshader", "Unity ShaderLab (2 files), shader code inside Godot resources (2 files)")] {
        let repo = repo("");
        repo.write(".goodfence/config.toml", &CONFIG.replace("'auto'", &format!("['python', '{language}']")));
        repo.merge("shaders");
        for name in ["a.shader", "b/Water.SHADER", "c.tres", "d.tscn"] {
            repo.write(name, "x\n");
        }
        let out = repo.check(0);
        assert_eq!(out.matches("goodfence cannot read: ").count(), 1, "{out}");
        assert!(out.contains(&format!("goodfence cannot read: {expected}\n")), "{out}");
    }
}

#[test]
fn a_clean_stop_names_files_without_rules_once_per_list() {
    let repo = repo("");
    let stop = || {
        let out = repo.stop();
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        text(&out.stdout)
    };
    assert_eq!(stop(), "");
    repo.write("a.go", "x\n");
    let first = stop();
    assert!(first.starts_with("{\"systemMessage\":\"") && first.contains("Go (1 file)"), "{first}");
    assert_eq!(stop(), "");
    // Another file of the same language is no news, another language is.
    repo.write("b.go", "x\n");
    assert_eq!(stop(), "");
    repo.write("c.rb", "x\n");
    assert!(stop().contains("Ruby"));
    assert_eq!(stop(), "");
}

#[test]
fn a_stop_that_blocks_shows_each_place_once() {
    let repo = repo("");
    repo.write("big.py", &lines(2601));
    let out = text(&repo.stop().stdout);
    assert!(out.contains("big.py:1 <= 2600 lines, as on the target branch -> 2601 lines") && out.contains("Move out a unit with a job of its own"), "{out}");
}

#[test]
fn packed_lines_warn_or_block_as_the_policy_says() {
    let packed = "a = 1; b = 2; c = 3\n".repeat(2000);
    for (mode, code) in [("off", 0), ("warn", 0), ("fail", 1)] {
        let repo = repo(&format!("[size]\ncompression='{mode}'\n"));
        let out = repo.check(0);
        assert!(!out.contains("compression"), "{mode}: {out}");
        repo.write("packed.py", &packed);
        let out = repo.check(code);
        assert_eq!(out.contains("goodfence-file-compression"), mode != "off", "{mode}: {out}");
    }
}

#[test]
fn a_folder_that_gets_rules_has_no_past() {
    let rules = "[size]\ncompression='warn'\n";
    let repo = repo(&format!("exclude_dirs=['old']\n{rules}"));
    let packed = "a = 1; b = 2; c = 3\n".repeat(2000);
    repo.write("old/packed.py", &packed);
    repo.publish("a file that nobody judges");
    repo.write("old/packed.py", &format!("{packed}d = 4\n"));
    repo.write(".goodfence/config.toml", &format!("{CONFIG}exclude_dirs=[]\n{rules}"));
    let out = text(&repo.goodfence(&["check"]).stdout);
    assert!(out.contains("goodfence-file-compression"), "{out}");
}

#[test]
fn check_and_init_never_send_a_person_in_a_circle() {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.commit("code");
    let stderr = |args: &[&str]| {
        let out = repo.goodfence(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out.stdout));
        text(&out.stderr)
    };
    assert!(stderr(&["check"]).contains("no policy yet: run `goodfence init`"));
    assert_eq!(repo.goodfence(&["init", "--apply"]).status.code(), Some(0));
    assert!(stderr(&["check"]).contains("in no commit yet: git add .goodfence"));
    repo.commit("the policy");
    std::fs::remove_file(repo.root.join(".goodfence/config.toml")).unwrap();
    let out = text(&repo.goodfence(&["check"]).stdout);
    assert!(out.contains("bring it back from the target branch: git checkout main -- .goodfence/config.toml") && !out.contains("goodfence init"), "{out}");
}

/// The Stop hook only says that `doctor` names the reason, so `doctor` has to say what helps.
#[cfg(unix)]
#[test]
fn doctor_names_the_folder_that_others_can_change_and_what_helps() {
    let repo = repo("");
    let state = repo.root.parent().unwrap().join("state");
    let doctor = || text(&repo.goodfence(&["doctor", "--install"]).stdout);
    let sh = |script: &str| assert!(std::process::Command::new("sh").args(["-c", script]).status().unwrap().success(), "{script}");
    for folder in [state.join("hook-state"), state] {
        sh(&format!("mkdir -p '{0}' && chmod 700 '{0}'/.. && chmod 777 '{0}'", folder.display()));
        let out = doctor();
        let row = out.lines().find(|line| line.contains("cannot use its state folder")).unwrap_or_else(|| panic!("{out}"));
        let command = row.split("run `").nth(1).and_then(|rest| rest.split('`').next()).unwrap_or_else(|| panic!("{row}"));
        assert!(command.starts_with("chmod 700 ") && command.contains(folder.to_str().unwrap()), "{row}");
        sh(command);
        assert!(!doctor().contains("cannot use its state folder"), "{command} does not help: {}", doctor());
    }
}

#[test]
fn long_file_findings_name_file_lines_and_limit() {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", "schema = 2\n");
    repo.write("src/lib.rs", &"fn f() {}\n".repeat(2510));
    repo.write("inc/big.h", &"int x;\n".repeat(4500));
    repo.publish("long files");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("src/lib.rs", &"fn f() {}\n".repeat(2770));
    let out = repo.check(1);
    assert!(out.contains("HARD FAIL goodfence-file-size-limit src/lib.rs:1 2770 lines (was 2510), expected <= 2500 lines"), "{out}");
    assert!(!out.contains("long files rust:"), "{out}");

    repo.write("src/lib.rs", &"fn f() {}\n".repeat(2510));
    std::fs::create_dir_all(repo.root.join("inc2")).unwrap();
    repo.git(&["mv", "inc/big.h", "inc2/big.h"]);
    // A file that only got a new name is no news.
    assert!(!repo.check(0).contains("big.h"));
    // Another one is new, also if the old one is short now.
    repo.write("inc/big.h", "int x;\n");
    repo.write("inc2/new.h", &"long y;\n".repeat(4500));
    let out = repo.check(1);
    assert!(out.contains("HARD FAIL goodfence-file-size-limit inc2/new.h:1 4500 lines (was 0), expected <= 2500 lines"), "{out}");
    assert!(out.contains("inc2/new.h has 4500 lines and passes the limit of 2500 lines for the first time") && !out.contains("long files cpp:"), "{out}");
}

#[test]
fn renamed_or_shrunk_long_files_are_never_blamed_as_grown() {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", "schema = 2\n");
    repo.write("big.py", &lines(2600));
    repo.write("c.py", &lines(2740));
    repo.publish("two long files");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.git(&["mv", "big.py", "a_moved.py"]);
    repo.write("c.py", &lines(3000));
    let out = repo.check(1);
    assert!(out.contains("HARD FAIL goodfence-file-size-limit c.py:1 3000 lines (was 2740), expected <= 2500 lines"), "{out}");
    assert!(!out.contains("a_moved.py"), "{out}");

    let split = Repo::new();
    split.write(".goodfence/config.toml", "schema = 2\n");
    split.write("p1.py", &lines(3000));
    split.publish("one long file");
    split.git(&["switch", "-q", "-c", "work"]);
    split.write("p1.py", &lines(2900));
    split.write("p2.py", &lines(2600));
    let out = split.check(1);
    assert!(out.contains("HARD FAIL goodfence-file-size-limit p2.py:1 2600 lines (was 0), expected <= 2500 lines"), "{out}");
    assert!(!out.contains("p1.py (3000 -> 2900"), "{out}");

    // Rename alone passes, and splitting into shorter files passes.
    let solo = Repo::new();
    solo.write(".goodfence/config.toml", "schema = 2\n");
    solo.write("big.py", &lines(3000));
    solo.publish("long file");
    solo.git(&["switch", "-q", "-c", "work"]);
    solo.git(&["mv", "big.py", "a_moved.py"]);
    solo.check(0);
    // Two parts that are both too long are one long file more.
    solo.write("big.py", &lines(2600));
    solo.write("part2.py", &lines(2600));
    assert!(solo.check(1).contains("part2.py:1 2600 lines (was 0)"));
    solo.write("big.py", &lines(1500));
    solo.write("part2.py", &lines(1500));
    solo.check(0);
}

#[test]
fn only_one_file_inherits_the_length_of_an_old_long_file() {
    let numbered = |prefix: &str, count: usize| (0..count).map(|i| format!("{prefix}_{i} = {i}\n")).collect::<String>();

    // git mv big.py old_big.py + new unrelated 6000-line big.py must block locally and in CI.
    let mv_repo = Repo::new();
    mv_repo.write(".goodfence/config.toml", "schema = 2\n");
    mv_repo.write("big.py", &numbered("old", 6000));
    mv_repo.publish("big file");
    mv_repo.git(&["switch", "-q", "-c", "work"]);
    mv_repo.git(&["mv", "big.py", "old_big.py"]);
    mv_repo.write("big.py", &numbered("new", 6000));
    let out = mv_repo.goodfence(&["check"]);
    let local = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{local}");
    assert!(local.contains("HARD FAIL goodfence-file-size-limit big.py:1 6000 lines (was 0), expected <= 2500 lines"), "{local}");
    mv_repo.commit("move aside and add new");
    let ci = mv_repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    let ci_out = text(&ci.stdout) + &text(&ci.stderr);
    assert_eq!(ci.status.code(), Some(1), "{ci_out}");
    assert!(ci_out.contains("HARD FAIL goodfence-file-size-limit big.py:1 6000 lines (was 0), expected <= 2500 lines"), "{ci_out}");

    // cp big.py old_big.py (6000 lines copied) must block.
    let cp_repo = Repo::new();
    cp_repo.write(".goodfence/config.toml", "schema = 2\n");
    cp_repo.write("big.py", &numbered("old", 6000));
    cp_repo.publish("big file");
    cp_repo.git(&["switch", "-q", "-c", "work"]);
    cp_repo.write("old_big.py", &numbered("old", 6000));
    let out = cp_repo.check(1);
    assert!(out.contains("HARD FAIL goodfence-file-size-limit old_big.py:1 6000 lines (was 0), expected <= 2500 lines"), "{out}");

    // 3000 lines becoming 3000 + 2900 (both move-aside and copy-and-shorten) must block.
    let dup_mv = Repo::new();
    dup_mv.write(".goodfence/config.toml", "schema = 2\n");
    dup_mv.write("big.py", &numbered("old", 3000));
    dup_mv.publish("3000 lines");
    dup_mv.git(&["switch", "-q", "-c", "work"]);
    dup_mv.git(&["mv", "big.py", "old_big.py"]);
    dup_mv.write("big.py", &numbered("new", 2900));
    let out = dup_mv.check(1);
    assert!(out.contains("HARD FAIL goodfence-file-size-limit big.py:1 2900 lines (was 0), expected <= 2500 lines"), "{out}");

    let dup_cp = Repo::new();
    dup_cp.write(".goodfence/config.toml", "schema = 2\n");
    dup_cp.write("big.py", &numbered("old", 3000));
    dup_cp.publish("3000 lines");
    dup_cp.git(&["switch", "-q", "-c", "work"]);
    dup_cp.write("old_big.py", &numbered("old", 3000));
    dup_cp.write("big.py", &numbered("old", 2900));
    let out = dup_cp.check(1);
    assert!(out.contains("HARD FAIL goodfence-file-size-limit old_big.py:1 3000 lines (was 0), expected <= 2500 lines"), "{out}");
}

#[test]
fn messages_name_the_real_cause_and_setting() {
    // 1. check --ci with local v2 rules explains what --ci needs instead of blaming baseline.toml.
    let local_ci = Repo::new();
    local_ci.write("a.py", "x = 1\n");
    local_ci.publish("code");
    local_ci.write(".git/info/exclude", "/.goodfence/\n");
    local_ci.write(".goodfence/config.toml", "schema = 2\nmode = \"local\"\ntarget = \"origin/main\"\n");
    let out = local_ci.goodfence(&["check", "--ci", "--target", "origin/main"]);
    let msg = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{msg}");
    assert!(msg.contains("--ci checks committed rules only") && !msg.contains("missing baseline"), "{msg}");

    // 2. size.compression refusal names all three valid values including "fail".
    let comp = Repo::new();
    comp.write(".goodfence/config.toml", "schema = 2\n[size]\ncompression = \"bogus\"\n");
    comp.write("a.py", "x = 1\n");
    comp.publish("bad compression");
    let out = comp.goodfence(&["check"]);
    let msg = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{msg}");
    assert!(msg.contains("write \"off\", \"warn\" or \"fail\""), "{msg}");

    // 3. --help lists allowlist-hash and names docs/HOOKS.md without the removed section title.
    let help = text(&comp.goodfence(&["--help"]).stdout);
    assert!(help.contains("allowlist-hash"), "{help}");
    assert!(help.contains("Differences: docs/HOOKS.md") && !help.contains("Python and goodfence.exe differences"), "{help}");

    // 5. Mixed edit under [[layers.forbid]] except_from names that setting, not protected_globs.
    let mixed = Repo::new();
    mixed.write(
        ".goodfence/config.toml",
        "schema = 2\ntarget = \"origin/main\"\nprotected_globs = [\"guard/**\"]\n[[layers.forbid]]\nid = \"r\"\nlangs = [\"python\"]\nfrom = [\"a/**\"]\nexcept_from = [\"a/ok.py\"]\nto = [\"b/**\"]\nreason = \"stay separate\"\n",
    );
    mixed.write("a/ok.py", "x = 1\n");
    mixed.write("b/z.py", "y = 1\n");
    mixed.write("guard/g.py", "g = 1\n");
    mixed.publish("rules");
    mixed.git(&["switch", "-q", "-c", "work"]);
    mixed.write("a/ok.py", "x = 2\n");
    mixed.write("b/z.py", "y = 2\n");
    let out = mixed.check(1);
    assert!(out.contains("paths matching `[[layers.forbid]] except_from` cannot be combined with other changes"), "{out}");
    assert!(!out.contains("paths matching `protected_globs`"), "{out}");
    mixed.write("guard/g.py", "g = 2\n");
    mixed.write("b/z.py", "y = 3\n");
    let out = mixed.check(1);
    assert!(out.contains("paths matching `protected_globs` cannot be combined with other changes"), "{out}");

    // 7. function_fail_lines without function_warn_lines (and vice versa) tells what to add.
    for (setting, missing) in [
        ("function_fail_lines = 80", "add `function_warn_lines`"),
        ("function_warn_lines = 40", "add `function_fail_lines`"),
    ] {
        let script = Repo::new();
        script.write(".goodfence/config.toml", &format!("schema = 2\nlanguages = [\"shell\"]\n[shell]\n{setting}\n"));
        script.write("a.sh", "#!/bin/sh\necho hi\n");
        script.publish("half threshold");
        let out = script.goodfence(&["check"]);
        let msg = text(&out.stdout) + &text(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{setting}: {msg}");
        assert!(msg.contains(missing), "{setting}: {msg}");
    }
}

#[test]
fn whole_file_ignore_with_many_codes_warns_once() {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", "schema = 2\n");
    let codes = (0..52).map(|i| format!("clippy::lint_{i}")).collect::<Vec<_>>().join(", ");
    let base = format!("#![allow({codes})]\npub fn a() -> i32 {{ 1 }}\n");
    repo.write("src/lib.rs", &base);
    repo.publish("crate allow");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("src/lib.rs", &format!("{base}pub fn b() -> i32 {{ 2 }}\n"));
    let out = repo.check(0);
    assert!(out.contains("goodfence check: OK (0 blocking, 1 warning, 0 waived)"), "{out}");
    assert!(out.contains("WARN goodfence-suppression-grown src/lib.rs:3 new code under allow (52 codes): 1 more line, expected no more silent code"), "{out}");
}

#[test]
fn shallow_clone_without_policy_gives_working_command() {
    let src = Repo::new();
    src.write("a.py", "x = 1\n");
    src.publish("first");
    src.write("b.py", "y = 2\n");
    src.commit("second");
    let shallow_dir = src.root.parent().unwrap().join("shallow");
    src.git(&["clone", "-q", "--depth=1", &format!("file://{}", src.root.display()), shallow_dir.to_str().unwrap()]);
    let state = src.root.parent().unwrap().join("state");
    let bin = std::env::var("GOODFENCE_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_goodfence").into());
    let run = |prog: &str, args: &[&str]| {
        std::process::Command::new(prog)
            .args(args)
            .current_dir(&shallow_dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GOODFENCE_STATE_DIR", &state)
            .output()
            .unwrap()
    };
    let out = run(&bin, &["check"]);
    let msg = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{msg}");
    assert!(msg.contains("git fetch --unshallow") && msg.contains("goodfence init"), "{msg}");
    assert!(!msg.contains("NOT COMPARED") && !msg.contains("missing baseline"), "{msg}");
    assert!(run("git", &["symbolic-ref", "--delete", "refs/remotes/origin/HEAD"]).status.success());
    assert!(run("git", &["update-ref", "-d", "refs/remotes/origin/main"]).status.success());
    let out2 = run(&bin, &["check"]);
    let msg2 = text(&out2.stdout) + &text(&out2.stderr);
    assert_eq!(out2.status.code(), Some(2), "{msg2}");
    assert!(msg2.contains("git fetch --unshallow"), "{msg2}");
    assert!(run("git", &["fetch", "-q", "--unshallow"]).status.success());
    let init = run(&bin, &["init"]);
    assert_eq!(init.status.code(), Some(0), "{}{}", text(&init.stdout), text(&init.stderr));
}

#[test]
fn check_without_policy_on_either_side_exits_2_and_deleted_policy_stays_hard_fail() {
    let src = Repo::new();
    src.write("a.py", "x = 1\n");
    src.publish("first");
    let clone = src.clone_with("core.autocrlf=false");
    let out = clone.goodfence(&["check"]);
    let msg = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{msg}");
    assert!(msg.contains("no policy yet: run `goodfence init`"), "{msg}");
    assert!(!msg.contains("NOT COMPARED") && !msg.contains("missing baseline"), "{msg}");
    // Non-policy file in .goodfence/ is still no policy.
    clone.write(".goodfence/README", "notes\n");
    let out = clone.goodfence(&["check"]);
    assert_eq!(out.status.code(), Some(2), "{}{}", text(&out.stdout), text(&out.stderr));

    // Deleting a policy that exists on the target blocks the merge. On the way there, version 2 only tells it.
    for (files, on_the_way) in [
        (&[(".goodfence/config.toml", "schema = 2\ntarget = \"origin/main\"\n")][..], 0),
        (&[(".goodfence/config.toml", CONFIG), (".goodfence/baseline.toml", BASELINE)][..], 1),
    ] {
        let repo = Repo::new();
        repo.write("a.py", "x = 1\n");
        for (path, body) in files {
            repo.write(path, body);
        }
        repo.publish("with policy");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.git(&["rm", "-rq", ".goodfence"]);
        repo.commit("delete policy");
        let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
        let msg = text(&out.stdout) + &text(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{files:?}: {msg}");
        assert!(msg.contains("HARD FAIL"), "{files:?}: {msg}");
        assert_eq!(repo.goodfence(&["check"]).status.code(), Some(on_the_way), "{files:?}");
    }

    // Partial policy on the candidate alone stays a blocking finding (exit 1).
    let partial = Repo::new();
    partial.write("a.py", "x = 1\n");
    partial.publish("code");
    partial.git(&["switch", "-q", "-c", "work"]);
    partial.write(".goodfence/config.toml", CONFIG);
    partial.commit("settings without baseline");
    let out = partial.goodfence(&["check"]);
    let msg = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{msg}");
    assert!(msg.contains("HARD FAIL"), "{msg}");
}
