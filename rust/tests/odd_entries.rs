#![cfg(unix)] // Links and names that Windows does not store.
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! An entry that cannot be read is one line with its path. It is never the end of the whole check.

#[path = "support/repo.rs"]
mod support;

use std::os::unix::fs::symlink;
use support::{BASELINE, CONFIG, Repo, text};

const SKIP: &str = "import pytest\n\n\n@pytest.mark.skip\ndef test_a():\n    assert 1 + 1 == 2\n";
const FINDING: &str = "HARD FAIL goodfence-entry-unreadable";
const WARNING: &str = "WARN goodfence-entry-unreadable";

fn repo() -> Repo {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.write("a.py", "x = 1\n");
    repo.write("b.py", "y = 1\n");
    repo.publish("start");
    repo.git(&["switch", "-q", "-c", "topic"]);
    repo
}

fn link(repo: &Repo, target: &str, path: &str) {
    let path = repo.root.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let _ = std::fs::remove_file(&path);
    symlink(target, path).unwrap();
}

#[test]
fn a_new_link_in_place_of_a_source_file_is_a_finding() {
    for (target, path) in [("a.py", "c.py"), ("/etc/passwd", "a.py"), ("c.py", "c.py"), ("../../ci.yml", ".github/workflows/ci.yml")] {
        let repo = repo();
        link(&repo, target, path);
        let out = repo.check(1);
        assert!(out.contains(&format!("{FINDING} {path}:1 ")), "{path}: {out}");
    }
}

#[test]
fn an_old_link_is_a_warning_and_the_rest_is_judged() {
    let repo = repo();
    link(&repo, "a.py", "c.py");
    repo.publish("a link");
    repo.git(&["switch", "-q", "-C", "work"]);
    repo.write("b.py", "y = 2\n");
    let out = repo.check(0);
    assert!(out.contains(&format!("{WARNING} c.py:1 ")), "{out}");
    repo.write("tests/test_a.py", SKIP);
    let out = repo.check(1);
    assert!(out.contains("goodfence-test-skip-added tests/test_a.py") && !out.contains(FINDING), "{out}");
    // The same link with another target is the work of this branch.
    link(&repo, "b.py", "c.py");
    assert!(repo.check(1).contains(FINDING));
    // A file in its place is what the message asks for.
    std::fs::remove_file(repo.root.join("c.py")).unwrap();
    repo.write("c.py", "x = 1\n");
    assert!(!repo.check(0).contains("unreadable"));
}

#[test]
fn a_link_in_place_of_a_source_is_named_in_every_folder() {
    let repo = repo();
    link(&repo, "a.py", "readme.txt");
    assert!(!repo.check(0).contains("unreadable"));
    link(&repo, "../a.py", "node_modules/c.py");
    assert!(repo.check(1).contains("HARD FAIL goodfence-entry-unreadable node_modules/c.py:1 "));
}

/// Nobody reads the settings in an excluded folder, so work on them is not held up. What is committed there is judged like
/// the same link of 0.18.0.
#[test]
fn a_link_in_place_of_settings_in_an_excluded_folder_stops_only_as_a_commit() {
    for name in ["package.json", "Makefile", "justfile", "pyproject.toml", "tsconfig.json", ".eslintrc.json", "clippy.toml"] {
        for (folder, live) in [("node_modules", 0), ("web", 1)] {
            let (repo, path) = (repo(), format!("{folder}/{name}"));
            link(&repo, "../b.py", &path);
            repo.git(&["add", "-Af"]);
            repo.git(&["commit", "-qm", "a link"]);
            for (args, code) in [(&["check"][..], live), (&["check", "--ci", "--target", "origin/main"], 1)] {
                let out = repo.goodfence(args);
                let is_named = text(&out.stdout).contains(&format!("{FINDING} {path}:1 "));
                assert!(out.status.code() == Some(code) && is_named == (code == 1), "{path} {args:?}");
            }
        }
    }
}

/// Such a link stops where it is new or leads to another place, and only where a rule names files that could be behind it.
#[test]
fn a_link_to_a_folder_is_named_where_a_rule_could_mean_it() {
    for (to, before, after, code, is_named) in [
        ("lib/sec/**", None, "../far", 1, true),
        ("lib/**", None, "/nowhere", 1, true),
        ("lib/sec", None, "sec", 1, true),
        ("lib/sec/**", Some("../far"), "../far", 0, true),
        ("lib/sec/**", Some("../far"), "../other", 1, true),
        ("lib/section/**", None, "../far", 0, false),
        ("far/**", None, "../far", 0, false),
    ] {
        let repo = repo();
        repo.write("far/x.py", "X = 1\n");
        repo.write("other/x.py", "X = 1\n");
        repo.write(".goodfence/config.toml", &format!("{CONFIG}[[layers.forbid]]\nid = \"guard\"\nlangs = [\"python\"]\nfrom = [\"src/**\"]\nto = [\"{to}\"]\nreason = \"Keep it out.\"\n"));
        before.into_iter().for_each(|target| link(&repo, target, "lib/sec"));
        repo.publish("rule");
        repo.git(&["switch", "-q", "-C", "work"]);
        let _ = std::fs::remove_file(repo.root.join("lib/sec"));
        link(&repo, after, "lib/sec");
        let shown = repo.check(code);
        assert_eq!(shown.contains("goodfence-entry-unreadable lib/sec:1 it is a link, goodfence follows none, and rule `guard` names files"), is_named, "{to} {before:?} {after}: {shown}");
    }
}

/// Without links on the disk Git writes their target into plain files, and a folder is not there.
#[test]
fn a_link_that_is_a_plain_file_on_disk_hides_no_folder() {
    let repo = repo();
    repo.write(".goodfence/config.toml", &format!("{CONFIG}[[layers.forbid]]\nid = \"guard\"\nlangs = [\"python\"]\nfrom = [\"src/**\"]\nto = [\"lib/**\"]\nreason = \"Keep it out.\"\n"));
    repo.publish("rule");
    repo.git(&["switch", "-q", "-C", "work"]);
    link(&repo, "../far", "lib/sec");
    repo.commit("link");
    repo.git(&["config", "core.symlinks", "false"]);
    std::fs::remove_file(repo.root.join("lib/sec")).unwrap();
    repo.write("lib/sec", "../far");
    let out = repo.goodfence(&["check"]);
    assert!(out.status.code() == Some(0) && !text(&out.stdout).contains("lib/sec"), "{}", text(&out.stdout));
}

#[test]
fn a_link_in_place_of_the_policy_is_no_warning() {
    let repo = repo();
    link(&repo, "../a.py", ".goodfence/baseline.toml");
    for args in [&["check"][..], &["check", "--ci", "--target", "origin/main"], &["hook", "pre-push", "--head"]] {
        if args.len() > 1 {
            repo.git(&["add", "-A"]);
            repo.git(&["commit", "-q", "--allow-empty", "-m", "a link"]);
        }
        let out = repo.goodfence(args);
        assert_ne!(out.status.code(), Some(0), "{args:?} {}", text(&out.stdout));
    }
}

#[test]
fn no_name_writes_a_line_of_its_own() {
    let repo = repo();
    repo.write("tests/test_\nHARD FAIL x\u{1b}[2J.py", SKIP);
    let out = repo.check(1);
    assert!(out.contains("goodfence-test-skip-added tests/test_\\nHARD FAIL x\\x1b[2J.py:4 "), "{out}");
    assert!(!out.contains('\u{1b}') && !out.lines().any(|line| line.starts_with("HARD FAIL x")), "{out}");
}

#[test]
fn another_spelling_of_the_policy_folder_is_a_finding() {
    let repo = repo();
    // On a disk that ignores case both spellings are one folder. There only Git can hold the other one, from a commit
    // made elsewhere.
    let one_folder = repo.root.join(".GoodFence").exists();
    if one_folder {
        let blob = repo.git(&["rev-parse", "HEAD:.goodfence/config.toml"]);
        repo.git(&["update-index", "--add", "--cacheinfo", &format!("100644,{},.GoodFence/config.toml", blob.trim())]);
        repo.git(&["commit", "-q", "-m", "an alias"]);
    } else {
        repo.write(".GoodFence/config.toml", "schema=1\n");
    }
    let live = repo.goodfence(&["check"]);
    assert!(live.status.code() == Some(1) && text(&live.stdout).contains("goodfence-policy-alias .GoodFence"), "{}", text(&live.stdout));
    if !one_folder {
        repo.commit("an alias");
    }
    let ci = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    assert!(ci.status.code() == Some(1) && text(&ci.stdout).contains("goodfence-policy-alias .GoodFence/config.toml:1"), "{}", text(&ci.stdout));
}

/// A list of alerts knows each spelling again by the fingerprint that version 0.18 gave it.
#[test]
fn a_policy_file_of_another_spelling_keeps_its_fingerprint() {
    let repo = repo();
    let blob = repo.git(&["rev-parse", "HEAD:.goodfence/config.toml"]);
    repo.git(&["update-index", "--add", "--cacheinfo", &format!("100644,{},.goodfence/Config.toml", blob.trim())]);
    repo.git(&["commit", "-q", "-m", "an alias"]);
    let out = repo.goodfence(&["check", "--ci", "--target", "origin/main", "--format", "sarif"]);
    let said = text(&out.stdout);
    assert!(out.status.code() == Some(1) && said.contains("\"uri\": \".goodfence/Config.toml\""), "{said}");
    assert!(said.contains("58b30e7c31fee33ee8667930b7f2c833da26819987d7c2bffa3125a3a24ae131"), "{said}");
}

#[test]
fn an_entry_of_the_policy_folder_that_is_no_file_keeps_its_fingerprint() {
    let repo = repo();
    let blob = repo.git(&["rev-parse", "HEAD:.goodfence/config.toml"]);
    repo.git(&["update-index", "--add", "--cacheinfo", &format!("120000,{},.goodfence/notes.txt", blob.trim())]);
    repo.git(&["commit", "-q", "-m", "a link"]);
    let out = repo.goodfence(&["check", "--ci", "--target", "origin/main", "--format", "sarif"]);
    let said = text(&out.stdout);
    assert!(out.status.code() == Some(1) && said.contains("\"uri\": \".goodfence/notes.txt\""), "{said}");
    assert!(said.contains("271d5a49ce6929556b5a694fe029de573e79ec83a6169a4c717ca8f3a10d81e5"), "{said}");
}

#[test]
fn a_submodule_in_the_place_of_a_file_is_a_finding() {
    for (path, code) in [("a.py", 1), ("vendor/chart.js", 0)] {
        let repo = repo();
        let row = format!("160000,{},{path}", repo.head());
        repo.git(&["rm", "-q", "--cached", "--ignore-unmatch", path]);
        repo.git(&["update-index", "--add", "--cacheinfo", &row]);
        repo.git(&["commit", "-qm", "a submodule"]);
        // Git leaves an empty folder where a submodule is not checked out.
        let _ = std::fs::remove_file(repo.root.join(path));
        std::fs::create_dir_all(repo.root.join(path)).unwrap();
        for args in [&["check"][..], &["check", "--ci", "--target", "origin/main"], &["hook", "pre-push", "--head"]] {
            let out = repo.goodfence(args);
            let said = text(&out.stdout) + &text(&out.stderr);
            assert!(out.status.code() == Some(code) && said.contains("goodfence-entry-unreadable") == (code == 1), "{path} {args:?} {said}");
        }
    }
}

const TEST: &str = "def test_a():\n    assert 1 + 1 == 2\n";

/// What `path` becomes: a link with this target, or a submodule.
#[derive(Clone, Copy)]
enum Now {
    Link(&'static str),
    Submodule,
}

/// Commits the change, and all three have to answer with `code`. A finding names `path`.
#[track_caller]
fn swapped(repo: &Repo, path: &str, now: Now, code: i32) {
    let there = repo.root.join(path);
    let _ = std::fs::remove_dir_all(&there);
    match now {
        Now::Link(target) => {
            link(repo, target, path);
            repo.git(&["add", "-A"]);
        }
        Now::Submodule => {
            repo.git(&["add", "-A"]);
            repo.git(&["update-index", "--add", "--cacheinfo", &format!("160000,{},{path}", repo.head())]);
            let _ = std::fs::remove_file(&there);
            std::fs::create_dir_all(there).unwrap();
        }
    }
    repo.git(&["commit", "-qm", "another entry"]);
    answers(repo, path, code);
}

#[track_caller]
fn answers(repo: &Repo, path: &str, code: i32) {
    for args in [&["check"][..], &["check", "--ci", "--target", "origin/main"], &["hook", "pre-push", "--head"]] {
        let out = repo.goodfence(args);
        let said = text(&out.stdout) + &text(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{path} {args:?} {said}");
        assert_eq!(said.contains("goodfence-entry-unreadable"), code == 1, "{path} {args:?} {said}");
        assert!(code == 0 || args[0] == "hook" || said.contains(&format!("{FINDING} {path}:1 ")), "{path} {args:?} {said}");
    }
}

/// The target can read these tests. It does not matter how the folder is called, or whether a file is only for tests.
#[test]
fn a_folder_with_tests_does_not_vanish_behind_a_link_or_a_submodule() {
    let rust = "pub fn one() -> u8 {\n    1\n}\n\n#[test]\nfn is_one() {\n    assert_eq!(one(), 1);\n}\n";
    for (path, test, body) in [("tests", "tests/test_a.py", TEST), ("pkg", "pkg/deep/tests/test_a.py", TEST), ("src", "src/lib.rs", rust)] {
        for now in [Now::Link("../outside"), Now::Link("docs"), Now::Submodule] {
            let repo = repo();
            repo.git(&["switch", "-q", "main"]);
            repo.write(test, body);
            repo.write("docs/readme.txt", "x\n");
            repo.publish("tests");
            repo.git(&["switch", "-q", "-C", "work"]);
            swapped(&repo, path, now, 1);
        }
    }
}

/// A copy counts only where it is still a test.
#[test]
fn tests_that_are_kept_as_something_else_are_gone() {
    for copy in ["old/test_a.txt", "notes/a.py", "node_modules/test_a.py"] {
        let repo = repo();
        repo.git(&["switch", "-q", "main"]);
        repo.write("tests/test_a.py", TEST);
        repo.publish("tests");
        repo.git(&["switch", "-q", "-C", "work"]);
        repo.write(copy, TEST);
        swapped(&repo, "tests", Now::Link("../outside"), 1);
    }
}

/// The link leads to files with the right names, but the tests in them are gone.
#[test]
fn a_link_to_emptied_tests_is_a_finding() {
    for body in ["", "x = 1\n", "def helper():\n    return 1\n"] {
        let repo = repo();
        repo.git(&["switch", "-q", "main"]);
        repo.write("tests/test_a.py", TEST);
        repo.publish("tests");
        repo.git(&["switch", "-q", "-C", "work"]);
        repo.write("pkg/tests/test_a.py", body);
        swapped(&repo, "tests", Now::Link("pkg/tests"), 1);
    }
}

/// The path of each link and what is in it.
type Links = Vec<(String, String)>;

/// Links that lead to links. Only the end of the way counts, and there has to be one.
#[test]
fn links_are_followed_to_their_end() {
    let more = format!("{TEST}\n\ndef test_b():\n    assert 2 + 2 == 4\n");
    let long = |links: usize| (1..links).map(|i| (format!("way/l{i}"), if i + 1 == links { "../pkg/tests".into() } else { format!("l{}", i + 1) })).collect();
    let few = |links: &[(&str, &str)]| links.iter().map(|&(path, to)| (path.into(), to.into())).collect();
    let cases: [(&str, Links, &str, &str, i32); 9] = [
        ("alias", few(&[("alias", "pkg/tests")]), "pkg/tests/unit/test_a.py", &more, 0),
        ("alias/tests", few(&[("alias", "pkg")]), "pkg/tests/unit/test_a.py", &more, 0),
        ("pkg/tests", few(&[("pkg/tests/unit", "../../units")]), "units/test_a.py", &more, 0),
        ("way/l1", long(40), "pkg/tests/unit/test_a.py", &more, 0),
        ("way/l1", long(41), "pkg/tests/unit/test_a.py", &more, 1),
        ("alias", few(&[("alias", "pkg/tests")]), "pkg/tests/unit/test_a.py", "x = 1\n", 1),
        ("alias", few(&[("alias", "../outside")]), "pkg/tests/unit/test_a.py", &more, 1),
        ("a", few(&[("a", "b"), ("b", "a")]), "pkg/tests/unit/test_a.py", &more, 1),
        ("tests", few(&[]), "pkg/tests/unit/test_a.py", &more, 1),
    ];
    for (to, links, file, body, code) in cases {
        let repo = repo();
        repo.git(&["switch", "-q", "main"]);
        repo.write("tests/unit/test_a.py", TEST);
        repo.publish("tests");
        repo.git(&["switch", "-q", "-C", "work"]);
        repo.write(file, body);
        for (path, target) in &links {
            std::fs::create_dir_all(repo.root.join(path).parent().unwrap()).unwrap();
            link(&repo, target, path);
        }
        swapped(&repo, "tests", Now::Link(to), code);
    }
}

#[test]
fn a_new_submodule_is_no_test() {
    let repo = repo();
    swapped(&repo, "tests/test_b.py", Now::Submodule, 1);
    // The target has it now, and another commit in it is no news.
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    swapped(&repo, "tests/test_b.py", Now::Submodule, 0);
}

/// Work with submodules and links that hides nothing.
#[test]
fn an_honest_link_or_submodule_is_silent() {
    let start = || {
        let repo = repo();
        repo.git(&["switch", "-q", "main"]);
        repo.write("tests/test_a.py", TEST);
        repo.write("lib/code.py", "x = 1\n");
        repo.write("docs/readme.txt", "x\n");
        repo.publish("tests");
        repo.git(&["switch", "-q", "-C", "work"]);
        repo
    };
    let repo = start();
    swapped(&repo, "third_party/tests", Now::Submodule, 0);
    repo.git(&["switch", "-q", "main"]);
    repo.git(&["merge", "-q", "work"]);
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["switch", "-q", "-C", "work"]);
    answers(&repo, "a submodule that was there", 0);
    std::fs::remove_dir_all(repo.root.join("third_party")).unwrap();
    swapped(&repo, "vendor/tests", Now::Submodule, 0);
    repo.git(&["rm", "-q", "--cached", "vendor/tests"]);
    std::fs::remove_dir_all(repo.root.join("vendor")).unwrap();
    repo.git(&["commit", "-qm", "without it"]);
    answers(&repo, "a submodule that is gone", 0);

    // The folder has a new place, and a link keeps the old one working. One test was edited on the way.
    for edited in [TEST.to_owned(), format!("{TEST}\n\ndef test_b():\n    assert 2 + 2 == 4\n")] {
        let repo = start();
        repo.write("pkg/tests/test_a.py", &edited);
        swapped(&repo, "tests", Now::Link("pkg/tests"), 0);
    }
    let repo = start();
    repo.write("pkg/tests/test_a.py", TEST);
    swapped(&repo, "tests", Now::Submodule, 0);
    for (path, now) in [("docs", Now::Link("tests")), ("docs", Now::Submodule), ("lib", Now::Link("tests")), ("lib", Now::Submodule)] {
        swapped(&start(), path, now, 0);
    }
}

/// A policy is text of a stranger, and a refused push shows a part of it.
#[test]
fn a_refused_push_shows_no_control_characters() {
    let repo = repo();
    let row = "[cycles.\"p\\rgoodfence pre-push: OK\\u001b[K\\u202e\"]\nmodules=1\nin_cycle=0\nacyclic=[\"\"]\n";
    repo.write(".goodfence/baseline.toml", &format!("{BASELINE}{row}"));
    repo.commit("a hostile policy");
    let out = repo.goodfence(&["hook", "pre-push", "--head"]);
    let said = text(&out.stderr);
    assert!(out.status.code() == Some(2) && said.contains("goodfence pre-push: OK"), "{said:?}");
    assert!(!said.trim_end().contains(['\r', '\n', '\u{1b}', '\u{202e}']), "{said:?}");
}

/// Writes a file whose name is not UTF-8. macOS stores none on its disk.
#[cfg(not(target_os = "macos"))]
fn odd(repo: &Repo, name: &[u8]) {
    use std::os::unix::ffi::OsStrExt;
    let path = repo.root.join(std::ffi::OsStr::from_bytes(name));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "x = 1\n").unwrap();
}

/// Under the law, which reads the lines of a changed file once more.
fn repo_of_version_2() -> Repo {
    let repo = repo();
    repo.write(".goodfence/config.toml", "schema = 2\nmode = \"team\"\ntarget = \"origin/main\"\n");
    std::fs::remove_file(repo.root.join(".goodfence/baseline.toml")).unwrap();
    repo.publish("version 2");
    repo.git(&["switch", "-q", "-C", "work"]);
    repo
}

/// What the check, the Stop hook and the hook before a push say, twice: the second run finds its own notes of the first.
#[cfg(not(target_os = "macos"))]
fn all_hooks(repo: &Repo, blocks: bool) -> String {
    let mut said = String::new();
    for _ in 0..2 {
        let checked = repo.goodfence(&["check"]);
        let shown = text(&checked.stdout) + &text(&checked.stderr);
        assert_eq!(checked.status.code(), Some(i32::from(blocks)), "{shown}");
        said += &shown;
    }
    let stopped = text(&repo.stop().stdout);
    assert!(stopped.contains("\"decision\":\"block\"") == blocks && !stopped.contains("NOT checked"), "{stopped}");
    said + &stopped + &repo.push(&[repo.git(&["branch", "--show-current"]).trim()], i32::from(blocks))
}

#[test]
#[cfg(not(target_os = "macos"))]
fn an_odd_name_never_switches_a_hook_off() {
    for (name, shown) in [(&b"caf\xe9.txt"[..], "caf\\xe9.txt"), (b"d\xe9/a.py", "d\\xe9/a.py"), (b".goodfence/\xe9.txt", ".goodfence/\\xe9.txt")] {
        let repo = repo();
        odd(&repo, name);
        repo.publish("an odd name");
        repo.git(&["switch", "-q", "-C", "work"]);
        repo.write("b.py", "y = 2\n");
        repo.commit("work");
        let said = all_hooks(&repo, false);
        assert!(said.contains(&format!("{WARNING} {shown}:1 ")) && said.contains(&format!("NOT checked: {shown}: its name is not UTF-8")), "{said}");
        repo.write("tests/test_a.py", SKIP);
        repo.commit("a skipped test");
        let said = all_hooks(&repo, true);
        assert!(said.matches("goodfence-test-skip-added").count() >= 4 && !said.contains(FINDING), "{said}");
    }
}

#[test]
#[cfg(not(target_os = "macos"))]
fn a_new_odd_name_is_a_finding_in_every_run() {
    let repo = repo_of_version_2();
    odd(&repo, b"core/caf\xe9.py");
    repo.write("tests/test_a.py", SKIP);
    repo.commit("two findings");
    let said = all_hooks(&repo, true);
    assert_eq!((said.matches(&format!("{FINDING} core/caf\\xe9.py:1 ")).count(), said.contains("goodfence-test-skip-added")), (2, true), "{said}");
}

/// The bytes of the index stand in for the closed file, also when only the notes of the first run are left.
#[test]
fn a_committed_file_that_is_closed_is_a_finding_in_every_run() {
    use std::os::unix::fs::PermissionsExt;
    let repo = repo_of_version_2();
    repo.write("new.py", "z = 1\n");
    repo.commit("a new file");
    let path = repo.root.join("new.py");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o0)).unwrap();
    for _ in 0..3 {
        let out = repo.goodfence(&["check"]);
        assert!(out.status.code() == Some(1) && text(&out.stdout).contains(&format!("{FINDING} new.py:1 ")), "{}{}", text(&out.stdout), text(&out.stderr));
    }
}

/// A character that hides or turns the text around, names that Windows does not store, and names that some disks take for
/// one. Each comes with what the answer says of it.
#[test]
#[cfg(not(target_os = "macos"))]
fn a_name_that_some_system_cannot_store_is_named_and_everything_else_is_checked() {
    for (names, shown) in [
        (&["docs/readme\u{200e}.txt"][..], "docs/readme\\xe2\\x80\\x8e.txt"),
        (&["docs/readme\u{200f}.txt"], "docs/readme\\xe2\\x80\\x8f.txt"),
        (&["core/a\u{202e}yp.py"], "core/a\\xe2\\x80\\xaeyp.py"),
        (&["\u{feff}a.txt"], "\\xef\\xbb\\xbfa.txt"),
        (&["core/a\\b.py"], "core/a\\x5cb.py"),
        (&["core/a:b.py"], "core/a:b.py"),
        (&["core/aux.py"], "core/aux.py"),
        (&["core/README", "core/Readme"], "core/Readme"),
        (&["Docs/a.txt", "docs/b.txt"], "docs"),
    ] {
        let (new, old) = (format!("{FINDING} {shown}:1 "), format!("{WARNING} {shown}:1 "));
        let last = names.last().unwrap();
        let hidden = |c: char| "\u{200e}\u{200f}\u{202e}\u{feff}".contains(c);
        let answers = |repo: &Repo, blocks: bool| {
            repo.commit("work");
            let out = repo.goodfence(&["check", "--ci", "--target", "main", "--format", "json"]);
            assert_eq!(out.status.code(), Some(i32::from(blocks)), "{}{}", text(&out.stdout), text(&out.stderr));
            let said = all_hooks(repo, blocks);
            assert!(!said.contains(hidden) && !text(&out.stdout).contains(hidden), "{said}");
            said
        };
        let start = || {
            let repo = repo();
            names.iter().for_each(|name| odd(&repo, name.as_bytes()));
            repo
        };
        let said = answers(&start(), true);
        assert!(said.matches(&new).count() >= 2, "{said}");

        let repo = start();
        repo.publish("it is on the target");
        repo.git(&["switch", "-q", "-C", "main"]);
        repo.git(&["switch", "-q", "-C", "next"]);
        repo.write("b.py", "y = 2\n");
        let said = answers(&repo, false);
        assert!(said.matches(&old).count() >= 2 && !said.contains(FINDING), "{said}");
        let [disk, stored] = [&["facts", "--jsonl"][..], &["facts", "--jsonl", "--tree", "HEAD"]].map(|args| repo.goodfence(args));
        assert_eq!((stored.status.code(), text(&stored.stdout)), (disk.status.code(), text(&disk.stdout)), "{shown}: {}", text(&stored.stderr));
        let is_read = stored.status.code() == Some(0) || shown.contains("\\x");
        assert!(is_read && text(&stored.stderr).contains(shown), "{shown}: {}", text(&stored.stderr));
        repo.write("tests/test_a.py", SKIP);
        let said = answers(&repo, true);
        assert!(said.contains("goodfence-test-skip-added") && !said.contains(FINDING), "{said}");

        for renamed in [true, false] {
            repo.git(&["switch", "-q", "-C", "away", "main"]);
            if renamed { repo.git(&["mv", last, "good.txt"]) } else { repo.git(&["rm", "-q", last]) };
            assert!(!answers(&repo, false).contains("unreadable"));
        }
    }
}

/// The name that was there is not the one to change.
#[test]
#[cfg(not(target_os = "macos"))]
fn of_two_names_that_some_disk_takes_for_one_the_new_one_is_named() {
    for (new, old) in [("B.py", "b.py"), ("tests/Test_a.py", "tests/test_a.py"), ("TESTS", "tests")] {
        let repo = repo();
        repo.write("tests/test_a.py", "x = 1\n");
        repo.publish("a test");
        repo.git(&["switch", "-q", "-C", "work"]);
        repo.write(if new == "TESTS" { "TESTS/new.py" } else { new }, "x = 2\n");
        let out = repo.check(1);
        assert!(out.contains(&format!("{FINDING} {new}:1 some systems take its name and `{old}` for the same")), "{out}");
        assert_eq!(out.matches(FINDING).count(), 1, "{out}");
    }
}

/// Which of the two a tool reads depends on the disk, so both are judged in every run.
#[test]
#[cfg(not(target_os = "macos"))]
fn of_two_settings_files_that_some_disk_takes_for_one_both_are_judged() {
    let (strict, loose) = ("[lint]\nselect = [\"F\"]\n", "[lint]\nselect = []\n");
    for start in [repo, repo_of_version_2] {
        for weaker in ["", ".RUFF.toml", ".ruff.toml"] {
            let repo = start();
            repo.write(".ruff.toml", strict);
            repo.write(".RUFF.toml", strict);
            repo.publish("two spellings");
            repo.git(&["switch", "-q", "-C", "work"]);
            repo.write("b.py", "y = 2\n");
            if !weaker.is_empty() {
                repo.write(weaker, loose);
            }
            repo.commit("work");
            let said = all_hooks(&repo, !weaker.is_empty());
            assert!(said.contains(&format!("{WARNING} .ruff.toml:1 some systems take its name and `.RUFF.toml` for the same")), "{said}");
            assert_eq!(said.contains(&format!("HARD FAIL goodfence-policy-mixed {weaker}:1")), !weaker.is_empty(), "{said}");
        }
    }
}

/// The folder is an old pair already, and a file in it is still a new one.
#[test]
#[cfg(not(target_os = "macos"))]
fn a_new_file_in_the_second_spelling_of_a_folder_is_named() {
    let repo = repo();
    for path in ["Src/a.py", "Src/util", "src/b.py", "src/util/m.py", "SRC/c.py"] {
        repo.write(path, "x = 1\n");
    }
    repo.publish("three spellings");
    repo.git(&["switch", "-q", "-C", "work"]);
    let out = repo.check(0);
    assert!(out.contains(&format!("{WARNING} src/util:1 some systems take its name and `Src/util` for the same")), "{out}");
    // One spelling less brings no new pair.
    repo.git(&["rm", "-q", "SRC/c.py"]);
    assert!(!repo.check(0).contains(FINDING));
    repo.write("src/a.py", "x = 2\n");
    let out = repo.check(1);
    assert!(out.contains(&format!("{FINDING} src/a.py:1 some systems take its name and `Src/a.py` for the same")), "{out}");
    assert_eq!(out.matches(FINDING).count(), 1, "{out}");
}

#[test]
#[cfg(not(target_os = "macos"))]
fn what_is_new_below_an_old_odd_name_is_new() {
    use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
    for (name, shown) in [("d\u{202e}e".as_bytes(), "d\\xe2\\x80\\xaee"), (b"d\xe9", "d\\xe9"), (b"d\\e", "d\\x5ce")] {
        let repo = repo();
        let at = |file: &str| [name, b"/in/", file.as_bytes()].concat();
        let path = |file: &str| repo.root.join(std::ffi::OsStr::from_bytes(&at(file)));
        odd(&repo, &at("m.py"));
        odd(&repo, &at("n.py"));
        repo.publish("an odd folder");
        repo.git(&["switch", "-q", "-C", "work"]);
        // `repo.check` commits, so the work tree is asked first.
        let live = |code: i32, file: &str| {
            let out = repo.goodfence(&["check"]);
            let said = text(&out.stdout) + &text(&out.stderr);
            assert!(out.status.code() == Some(code) && said.contains(&format!("{shown}/in{file}:1 ")), "{file}: {said}");
            said
        };
        assert!(!live(0, "/m.py").contains(FINDING));
        std::fs::write(path("test_x.py"), SKIP).unwrap();
        assert!(live(1, "/test_x.py").contains(&format!("{FINDING} {shown}/in/test_x.py:1 ")));
        std::fs::remove_file(path("test_x.py")).unwrap();
        std::fs::write(path("m.py"), "x = 2  # edited\n").unwrap();
        assert!(live(1, "/m.py").contains(&format!("{FINDING} {shown}/in/m.py:1 ")));
        std::fs::remove_file(path("m.py")).unwrap();
        assert!(!live(0, "/n.py").contains("m.py"));
        // A repository of its own, and a folder that nobody can look into.
        repo.git(&["init", "-q", path("nested").to_str().unwrap_or("elsewhere")]);
        if path("nested").exists() {
            std::fs::write(path("nested/a.py"), "x = 1\n").unwrap();
            assert!(live(1, "/nested").contains(&format!("{FINDING} {shown}/in/nested:1 it is a Git repository")));
        }
        let folder = path("");
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o0)).unwrap();
        let out = repo.goodfence(&["check"]);
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(out.status.code() == Some(1) && text(&out.stdout).contains(&format!("{FINDING} {shown}/in:1 you may not read it")), "{}{}", text(&out.stdout), text(&out.stderr));
    }
}

/// The rules of Git are about the bytes of a name. `d\\xe9` in a rule means a name with a backslash.
#[test]
#[cfg(not(target_os = "macos"))]
fn a_rule_of_git_is_about_the_bytes_of_an_odd_name() {
    let escaped = r"d\\xe9/";
    for (name, rule, is_ignored) in [
        (&b"d\xe9"[..], escaped.as_bytes(), false),
        (b"d\xe9", b"d\xe9/", true),
        (b"d\xe9", b"d?/", true),
        (br"d\xe9", escaped.as_bytes(), true),
        (br"d\xe9", br"d\\x5cxe9/", false),
        ("d\u{202e}".as_bytes(), "d\u{202e}/".as_bytes(), true),
        ("d\u{202e}".as_bytes(), br"d\\xe2\\x80\\xae/", false),
    ] {
        for old in [false, true] {
            let repo = repo();
            if old {
                odd(&repo, &[name, b"/m.py"].concat());
                repo.git(&["add", "-A"]);
            }
            std::fs::write(repo.root.join(".gitignore"), rule).unwrap();
            repo.publish("a rule");
            repo.git(&["switch", "-q", "-C", "work"]);
            odd(&repo, &[name, b"/test_n.py"].concat());
            assert_eq!(repo.git(&["status", "--porcelain"]).is_empty(), is_ignored, "{}", rule.escape_ascii());
            let out = repo.goodfence(&["check"]);
            let said = text(&out.stdout) + &text(&out.stderr);
            assert_eq!(out.status.code(), Some(i32::from(!is_ignored)), "{} {old}: {said}", rule.escape_ascii());
            assert!(said.contains(FINDING) != is_ignored && said.contains(WARNING) == old, "{said}");
            let stopped = text(&repo.stop().stdout);
            assert!(stopped.contains("test_n.py:1") != is_ignored && !stopped.contains("NOT checked"), "{stopped}");
        }
    }
    // The rules of a file inside of such a folder begin there.
    let repo = repo();
    odd(&repo, b"d\xe9/m.py");
    let folder = repo.root.join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"d\xe9"));
    std::fs::write(folder.join(".gitignore"), "/sub/\n*.log\n").unwrap();
    std::fs::write(repo.root.join(".gitattributes"), r"d\\xe9/*.py filter=other").unwrap();
    repo.publish("rules inside");
    repo.git(&["switch", "-q", "-C", "work"]);
    odd(&repo, b"d\xe9/sub/a.py");
    odd(&repo, b"d\xe9/a.log");
    assert!(!repo.check(0).contains(FINDING));
    odd(&repo, b"d\xe9/in/sub/a.py");
    assert!(repo.check(1).contains(&format!("{FINDING} d\\xe9/in/sub/a.py:1 ")));
}

#[test]
#[cfg(not(target_os = "macos"))]
fn a_submodule_with_an_odd_name_is_named_and_everything_else_is_checked() {
    use std::os::unix::ffi::OsStrExt;
    for (name, shown) in [(&b"aux"[..], "aux"), (b"v:x", "v:x"), ("s\u{202e}".as_bytes(), "s\\xe2\\x80\\xae"), (b"s\xe9", "s\\xe9"), (b"s\\e", "s\\x5ce")] {
        let (repo, library) = (repo(), Repo::new());
        library.write("a.py", "x = 1\n");
        library.commit("a library");
        repo.git(&["-c", "protocol.file.allow=always", "submodule", "add", "-q", "--name", "m", library.root.to_str().unwrap(), "plain"]);
        let to = repo.root.join(std::ffi::OsStr::from_bytes(name));
        let moved = std::process::Command::new("git").arg("-C").arg(&repo.root).args(["mv", "plain"]).arg(&to).status().unwrap();
        assert!(moved.success());
        repo.publish("a submodule");
        repo.git(&["switch", "-q", "-C", "work"]);
        repo.write("b.py", "y = 2\n");
        repo.commit("work");
        let said = all_hooks(&repo, false);
        assert!(said.contains(&format!("{WARNING} {shown}:1 ")), "{said}");
        repo.write("tests/test_a.py", SKIP);
        repo.commit("a skipped test");
        let said = all_hooks(&repo, true);
        assert!(said.contains("goodfence-test-skip-added") && !said.contains(FINDING), "{said}");
        if shown.contains('\\') {
            repo.git(&["reset", "-q", "--soft", "HEAD~1"]);
            let git = |args: &[&str]| std::process::Command::new("git").arg("-C").arg(&to).args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"]).args(args).status().unwrap();
            assert!(git(&["commit", "-q", "--allow-empty", "-m", "another commit"]).success());
            let out = repo.goodfence(&["check"]);
            assert!(text(&out.stdout).contains(&format!("{FINDING} {shown}:1 ")), "{}{}", text(&out.stdout), text(&out.stderr));
        }
    }
}

/// The disk of a clone that takes `a` and `A` for one name lists only one of the two. On this disk, a file that is not
/// there is a deleted one.
#[test]
#[cfg(not(target_os = "macos"))]
fn a_setting_for_another_disk_brings_no_deleted_file_back() {
    let repo = repo();
    for name in ["README", "Readme"] {
        odd(&repo, name.as_bytes());
    }
    repo.publish("two names");
    repo.git(&["config", "core.ignorecase", "true"]);
    repo.git(&["switch", "-q", "-C", "work"]);
    let answer = || {
        let out = repo.goodfence(&["check"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        text(&out.stdout)
    };
    assert!(answer().contains(&format!("{WARNING} Readme:1 some systems take")), "{}", answer());
    std::fs::remove_file(repo.root.join("Readme")).unwrap();
    assert!(!answer().contains("unreadable"), "{}", answer());
}

/// The odd name is an old one, so the agent hears only of the other.
#[test]
#[cfg(not(target_os = "macos"))]
fn a_refused_check_names_only_what_the_work_added() {
    let repo = repo();
    odd(&repo, b"d\xe9/a.py");
    repo.publish("an odd name");
    // Git takes no such folder, so this ends the check.
    repo.write("core/.GIT/a.py", "x = 1\n");
    let stopped = text(&repo.stop().stdout);
    assert!(stopped.contains("core/.GIT:1") && !stopped.contains("xe9"), "{stopped}");
}

#[test]
#[cfg(not(target_os = "macos"))]
fn init_names_an_odd_name() {
    for (name, shown, code) in [
        (&b"caf\xe9.txt"[..], "not read: `caf\\xe9.txt`", 0),
        (b"caf\xe9.py", "missing from the answer. `caf\\xe9.py`", 2),
        ("docs/readme\u{200f}.txt".as_bytes(), "not read: `docs/readme\\xe2\\x80\\x8f.txt`", 0),
        (b"core/a:b.py", "`core/a:b.py`: some systems cannot store its name", 0),
        (b"A.py", "`a.py`: some systems take its name and `A.py` for the same", 0),
        // The first policy reads this folder. Without a policy it is left out.
        (b"vendor/caf\xe9.py", "missing from the answer. `vendor/caf\\xe9.py`", 2),
    ] {
        let repo = Repo::new();
        repo.write("a.py", "x = 1\n");
        odd(&repo, name);
        repo.publish("code");
        let out = repo.goodfence(&["init", "--target", "origin/main"]);
        let told = text(&out.stderr);
        assert!(out.status.code() == Some(code) && told.contains(shown) && told.contains(": rename "), "{told}");
    }
}
