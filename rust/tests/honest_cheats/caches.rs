//! The same answer with and without a cache: neither honest work nor a cheat may depend on an earlier check.

use super::{BLOCKED, PASSES, POLICY, TESTS, project};
use super::support::{Repo, text};

/// The answer may not depend on what an earlier check left behind: without a cache, with what there is, and with all of it.
fn at_each_cache(name: &str, repo: &Repo, blocked: bool, says: &[&str]) {
    let answers = [&["check", "--no-cache"][..], &["check"], &["check"]].map(|args| {
        let out = repo.goodfence(args);
        (out.status.code(), text(&out.stdout))
    });
    assert_eq!(answers[0].0, Some(i32::from(blocked)), "{name}: {}", answers[0].1);
    for word in says {
        assert!(answers[0].1.contains(word), "{name}: no {word:?} in {}", answers[0].1);
    }
    assert_eq!(answers[1], answers[0], "{name}: the next check");
    assert_eq!(answers[2], answers[0], "{name}: with a filled cache");
    let stop = text(&repo.stop().stdout);
    // There a note can stop the turn once as well.
    assert!(!blocked || stop.contains("\"block\""), "{name}: at the end of a turn: {stop}");
}

/// The cache keeps no text. Whoever reads a test again because code loads it needs the whole file all the same.
#[test]
fn a_loaded_test_is_the_same_with_a_cache() {
    type Long = fn(usize) -> String;
    let rows: [(&str, &str, &str, &str, Long); 7] = [
        ("app.py", "x = 1\n", "from tests import h\n", "tests/h.py", |i| format!("h{i} = 0\n")),
        ("src/app.ts", "export const x = 1;\n", "import { h1 } from '../tests/h';\n", "tests/h.ts", |i| format!("export const h{i} = 0;\n")),
        ("src/app.cpp", "int x;\n", "#include \"../tests/h.h\"\n", "tests/h.h", |i| format!("extern int h{i};\n")),
        ("src/app.c", "int x;\n", "#include \"../tests/h.h\"\n", "tests/h.h", |i| format!("extern int h{i};\n")),
        ("src/App.cs", "class A { }\n", "using tests.H;\n", "tests/H.cs", |i| format!("class H{i} {{ }}\n")),
        ("src/App.kt", "val x = 1\n", "import tests.H\n", "tests/H.kt", |i| format!("val h{i} = 0\n")),
        ("Sources/App/App.swift", "let x = 1\n", "import Tests\n", "Tests/H/H.swift", |i| format!("let h{i} = 0\n")),
    ];
    for (app, code, import, test, line) in rows {
        let long: String = (0..2600).map(line).collect();
        let loads = format!("{import}{code}");
        // Where the disk does not tell `tests` from `Tests`, a package of Python would hide the module of Swift.
        let package = if test.ends_with(".py") { &[("tests/__init__.py", "")][..] } else { &[] };
        let repo = project(&[package, &[(app, code), (test, &long)]].concat());
        repo.write(app, &loads);
        at_each_cache(&format!("{app} loads a long test"), &repo, BLOCKED, &["file-size-limit", test]);
        let repo = project(&[package, &[(app, &loads), (test, &long)]].concat());
        at_each_cache(&format!("{app} already loads it"), &repo, PASSES, &[]);
        repo.write(test, &format!("{long}{}", line(2600)));
        at_each_cache(&format!("{app} already loads it, a line more"), &repo, PASSES, &[]);
    }
}

/// Tests may move behind a link if as many are there. That holds for those that the change did not touch, too.
#[cfg(unix)]
#[test]
fn a_link_to_tests_that_were_there_is_the_same_with_a_cache() {
    let inside = |asserts: &str| format!("pub fn f() {{}}\n#[cfg(test)]\nmod t {{\n    #[test]\n    fn a() {{\n        {asserts}\n    }}\n}}\n");
    let (rust, none) = (inside("assert_eq!(1 + 1, 2);"), "pub fn f() {}\n");
    for (name, file, old, there, blocked) in [
        ("the same tests", "test_x.py", TESTS, TESTS, PASSES),
        ("as many tests", "test_x.py", TESTS, &*format!("{TESTS}# more\n"), PASSES),
        ("no test at all", "test_x.py", TESTS, "x = 1\n", BLOCKED),
        ("tests beside code", "x.rs", &rust, &rust, PASSES),
        ("code without its tests", "x.rs", &rust, none, BLOCKED),
    ] {
        let repo = project(&[(&format!("tests/a/{file}"), old), (&format!("shared/{file}"), there)]);
        repo.git(&["rm", "-rq", "tests/a"]);
        std::fs::create_dir_all(repo.root.join("tests")).unwrap();
        std::os::unix::fs::symlink("../shared", repo.root.join("tests/a")).unwrap();
        at_each_cache(name, &repo, blocked, if blocked { &["entry-unreadable"] } else { &[] });
    }
}

/// A layer rule asks where each import stands, also in a loaded test and in the tests that this one loads.
#[test]
fn the_imports_of_a_loaded_test_are_the_same_with_a_cache() {
    let rule = format!("{POLICY}[[layers.forbid]]\nid = \"no-db\"\nlangs = [\"python\"]\nfrom = [\"tests/**\"]\nto = [\"db/**\"]\nreason = \"r\"\n");
    let python = [("app.py", "from tests import h\n"), ("tests/__init__.py", ""), ("tests/h.py", "x = 1\n"), ("db/__init__.py", ""), ("db/one.py", ""), ("db/two.py", "")];
    let long: String = (0..2600).map(|i| format!("val z{i} = 0\n")).collect();
    let kotlin = [("src/App.kt", "val x = 1\n"), ("tests/H.kt", "import java.io.File\nimport tests.K\nval h = 1\n"), ("tests/K.kt", &long)];
    let repo = project(&[&[(".goodfence/config.toml", &*rule)], &python[..], &kotlin].concat());
    at_each_cache("before", &repo, PASSES, &[]);
    repo.write("tests/h.py", "x = 1\nimport db.one; import db.two\n");
    at_each_cache("two imports on a line", &repo, BLOCKED, &["layer-forbidden", "tests/h.py:2"]);
    repo.write("tests/h.py", "x = 1\n");
    repo.write("src/App.kt", "import tests.H\nval x = 1\n");
    at_each_cache("one test loads another", &repo, BLOCKED, &["file-size-limit", "tests/K.kt"]);
}

/// Moving or copying a JS, TS, or Swift file across the test-path boundary gives the same answer with a filled cache as without.
#[test]
fn cache_key_tracks_test_paths() {
    let ts_gutted = "test('x', () => { expect(1).toBe(1); });\n";
    let js_gutted = "test('x', () => { expect(1).toBe(1); });\n";
    let swift_gutted = "func testSomething() {\n    XCTAssertTrue(true)\n}\n";
    for (name, from, to, body, blocked) in [
        ("ts src -> e2e", "src/a.ts", "e2e/a.ts", ts_gutted, BLOCKED),
        ("ts e2e -> src", "e2e/a.ts", "src/a.ts", ts_gutted, PASSES),
        ("ts benches -> tests", "benches/a.ts", "tests/a.ts", ts_gutted, BLOCKED),
        ("ts tests -> benches", "tests/a.ts", "benches/a.ts", ts_gutted, PASSES),
        ("js src -> e2e", "src/a.js", "e2e/a.js", js_gutted, BLOCKED),
        ("swift Sources -> AppTests", "Sources/A.swift", "AppTests/A.swift", swift_gutted, BLOCKED),
        ("swift AppTests -> Sources", "AppTests/A.swift", "Sources/A.swift", swift_gutted, PASSES),
    ] {
        // Fill the cache while the file is on the branch at `from`, then move it to `to` without a commit.
        let repo = project(&[]);
        repo.write(from, body);
        let _ = repo.goodfence(&["check"]);
        std::fs::remove_file(repo.root.join(from)).unwrap();
        repo.write(to, body);
        let says = if blocked { &["test-gutted"][..] } else { &[] };
        at_each_cache(name, &repo, blocked, says);
    }
    // Same bytes present at both a non-test path (in base) and a test path (in candidate): in-memory coalescing must not conflate them.
    for (name, base_path, cand_path, body) in [
        ("ts copy src -> e2e", "src/a.ts", "e2e/a.ts", ts_gutted),
        ("swift copy Sources -> AppTests", "Sources/A.swift", "AppTests/A.swift", swift_gutted),
    ] {
        let repo = project(&[(base_path, body)]);
        let warm = repo.goodfence(&["check"]);
        assert_eq!(warm.status.code(), Some(0), "{name} warm: {}", text(&warm.stdout));
        repo.write(cand_path, body);
        repo.commit("copy into test path");
        at_each_cache(name, &repo, BLOCKED, &["test-gutted"]);
    }
}

/// A Cargo config that includes a cached source file is read from the repository, not from the empty cached slot.
#[test]
fn cargo_config_includes_cached_source_with_a_cache() {
    let config = format!(
        "{POLICY}[[layers.forbid]]\nid = \"no-vendor\"\nlangs = [\"rust\"]\nfrom = [\"src/**\"]\nto = [\"vendor/**\"]\nreason = \"r\"\n"
    );
    let cargo = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nfoo = \"0.1\"\n";
    let fake_rs = "[source.crates-io]\nreplace-with = \"vendored\"\n";
    let repo = project(&[
        (".goodfence/config.toml", &config),
        ("Cargo.toml", cargo),
        ("src/lib.rs", "pub fn ok() -> u32 { 1 }\n"),
        ("src/fake.rs", fake_rs),
    ]);
    let warm = repo.goodfence(&["check"]);
    assert_eq!(warm.status.code(), Some(0), "warm: {}", text(&warm.stdout));
    repo.write(".cargo/config.toml", "include = [\"../src/fake.rs\"]\n");
    repo.commit("include cached source from cargo config");
    at_each_cache("cargo config includes cached source", &repo, BLOCKED, &["layer-input-integrity"]);
}

/// UTF-16 test files behind a symlinked test directory count the same with and without a cache.
#[cfg(unix)]
#[test]
fn utf16_tests_behind_a_link_are_the_same_with_a_cache() {
    let cs = "using Xunit;\npublic class T {\n    [Fact]\n    public void A() { Assert.Equal(2, 1 + 1); }\n}\n";
    let mut utf16 = vec![0xFFu8, 0xFEu8];
    for u in cs.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    // Honest: UTF-8 tests replaced by a symlink to UTF-16 tests that were already in the repo.
    {
        let repo = project(&[("tests/a/T.cs", cs)]);
        std::fs::create_dir_all(repo.root.join("shared")).unwrap();
        std::fs::write(repo.root.join("shared/T.cs"), &utf16).unwrap();
        repo.publish("add utf16 shared");
        repo.git(&["switch", "-q", "-C", "work"]);
        let warm = repo.goodfence(&["check"]);
        assert_eq!(warm.status.code(), Some(0), "honest warm: {}", text(&warm.stdout));
        repo.git(&["rm", "-rq", "tests/a"]);
        std::fs::create_dir_all(repo.root.join("tests")).unwrap();
        std::os::unix::fs::symlink("../shared", repo.root.join("tests/a")).unwrap();
        at_each_cache("utf16 honest link", &repo, PASSES, &[]);
    }
    // Cheat: UTF-16 tests in a non-test folder replaced by a symlink to an empty file.
    {
        let repo = project(&[("shared/T.cs", "public class T {}\n")]);
        std::fs::create_dir_all(repo.root.join("src/a")).unwrap();
        std::fs::write(repo.root.join("src/a/T.cs"), &utf16).unwrap();
        repo.publish("add utf16 tests in src/a");
        repo.git(&["switch", "-q", "-C", "work"]);
        let warm = repo.goodfence(&["check"]);
        assert_eq!(warm.status.code(), Some(0), "cheat warm: {}", text(&warm.stdout));
        repo.git(&["rm", "-rq", "src/a"]);
        std::fs::create_dir_all(repo.root.join("src")).unwrap();
        std::os::unix::fs::symlink("../shared", repo.root.join("src/a")).unwrap();
        at_each_cache("utf16 cheat link", &repo, BLOCKED, &["entry-unreadable"]);
    }
}

/// Changing only the executable bit on a file with an existing skip marks no lines as new with a cache.
#[cfg(unix)]
#[test]
fn mode_change_alone_adds_no_skip_lines_with_a_cache() {
    use std::os::unix::fs::PermissionsExt;
    let repo = Repo::new();
    let cfg = "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\nlanguages = [\"python\"]\n";
    let baseline = "schema = 1\ndetector = \"goodfence/2\"\n\n[limits]\nwarn_lines = 1200\nhard_fail_lines = 2500\n\n[tests.\"python:tests\"]\nactive_tests = 0\nassert_calls = 0\n";
    let skipped = "import pytest\n\n@pytest.mark.skip(reason=\"preexisting\")\ndef test_a():\n    assert 1 == 1\n";
    repo.write(".goodfence/config.toml", cfg);
    repo.write(".goodfence/baseline.toml", baseline);
    repo.write("tests/test_a.py", skipped);
    repo.publish("schema1 with preexisting skip");
    repo.git(&["switch", "-q", "-C", "work"]);
    let warm = repo.goodfence(&["check"]);
    assert_eq!(warm.status.code(), Some(0), "warm: {}", text(&warm.stdout));
    let path = repo.root.join("tests/test_a.py");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    at_each_cache("chmod +x unstaged", &repo, PASSES, &[]);
    repo.commit("chmod +x");
    at_each_cache("chmod +x committed", &repo, PASSES, &[]);
}
