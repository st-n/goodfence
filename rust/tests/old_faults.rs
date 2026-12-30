#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! What the target has already is named and stops nobody. What a change brings blocks.

#[path = "support/repo.rs"]
mod support;

use support::Repo;

const BASELINE: &str = "schema = 1\ndetector = \"goodfence/2\"\n";
const RULE: &str = "[[layers.forbid]]\nid = \"a-b\"\nlangs = [\"python\", \"rust\"]\nfrom = [\"a/**\"]\nto = [\"b/**\"]\nreason = \"a stands alone\"\n";
const FORBIDDEN: &str = "from b import x\n";
const BROKEN: &str = "x = 'never closed\n";
const VERSIONS: [u8; 2] = [1, 2];

fn copied(names: [&str; 2]) -> String {
    let body = "    total = 0\n    for row in rows:\n        if row.kind == 'a' and row.size > 10:\n            total += row.size * row.price\n        \
        elif row.kind == 'b':\n            total -= row.discount(total, row.size)\n        else:\n            log.warning('unknown %s', row.kind)\n    \
        result = finish(total, len(rows), max(rows))\n    if result is None:\n        raise ValueError(total)\n    log.info(result)\n"
        .repeat(4);
    names.map(|name| format!("def {name}(rows, log):\n{body}\n\n")).concat()
}

/// A project with old faults of every kind, under either version of the policy. The rest is the exceptions of version 1 or
/// more settings of version 2.
fn project(version: u8, rest: &str) -> Repo {
    let repo = Repo::new();
    let head = if version == 1 { "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\nlanguages = [\"python\", \"rust\"]\n" } else { "schema = 2\nlanguages = [\"python\", \"rust\", \"shell\", \"powershell\"]\n" };
    repo.write(".goodfence/config.toml", &format!("{head}{}{RULE}", if version == 1 { "" } else { rest }));
    if version == 1 {
        repo.write(".goodfence/baseline.toml", BASELINE);
        if !rest.is_empty() {
            repo.write(".goodfence/waivers.toml", rest);
        }
    }
    repo.write("a/__init__.py", "");
    repo.write("a/old.py", FORBIDDEN);
    repo.write("a/broken.py", BROKEN);
    repo.write("b/__init__.py", "x = 1\n");
    repo.write("c/copies.py", &copied(["one", "two"]));
    repo.write("Cargo.toml", "[workspace]\nmembers = [\"k\"]\nexclude = [\"local\"]\n");
    repo.write("k/Cargo.toml", "[package]\nname = \"k\"\n[dependencies]\nl = { path = \"../local\" }\n");
    repo.write("k/src/lib.rs", "pub fn f() {}\n");
    repo.write("local/Cargo.toml", "[package\n");
    repo.write("docs/old.html", "one\rtwo\rthree\n");
    repo.write("docs/windows.md", "one\r\ntwo\r\n");
    repo.publish("the project");
    repo.git(&["switch", "-q", "-C", "work"]);
    repo
}

fn waiver(until: &str) -> String {
    format!("schema = 1\n[[waiver]]\nid = \"w\"\nrule = \"goodfence-clone-new\"\nreason = \"later\"\nexpires = \"{until}\"\n")
}

#[test]
fn an_old_fault_is_named_and_stops_no_other_work() {
    for version in VERSIONS {
        let repo = project(version, "");
        repo.write("c/more.py", "y = 1\n");
        let told = repo.check(0);
        for part in ["goodfence-layer-forbidden", "a/old.py", "a/broken.py", "local/Cargo.toml"] {
            assert!(told.contains(part), "{version}, {part}: {told}");
        }
        assert_eq!(told.contains("goodfence-clone-new"), version == 1, "{told}");
    }
}

#[test]
fn what_a_change_brings_or_moves_blocks() {
    let cases: [(&str, String, &str); 6] = [
        ("a/new.py", FORBIDDEN.into(), "layer-forbidden"),
        ("c/new.py", copied(["three", "four"]), "clone-new"),
        ("a/broken.py", format!("{BROKEN}{FORBIDDEN}"), "a/broken.py"),
        ("a/__init__.py", BROKEN.into(), "a/__init__.py"),
        ("k/Cargo.toml", "[package\nname = \"k\"\n".into(), "layer-input-integrity k/Cargo.toml"),
        ("local/Cargo.toml", "[package]\nname = 3\n".into(), "layer-input-integrity local/Cargo.toml"),
    ];
    for version in VERSIONS {
        for (path, body, part) in &cases {
            let repo = project(version, "");
            repo.write(path, body);
            let told = repo.check(1);
            assert!(told.lines().any(|line| line.starts_with("HARD FAIL") && line.contains(part)), "{version} {path}: {told}");
        }
    }
    let repo = project(1, "");
    repo.git(&["mv", "a/old.py", "a/moved.py"]);
    assert!(repo.check(1).contains("HARD FAIL goodfence-layer-forbidden a/moved.py"));
}

#[test]
fn an_exception_that_ran_out_or_was_deleted_counts() {
    let repo = project(1, &waiver("2020-01-01"));
    repo.write("c/more.py", "y = 1\n");
    assert!(repo.check(1).contains("HARD FAIL goodfence-clone-new"));
    let repo = project(1, &waiver("2099-01-01"));
    repo.write("c/more.py", "y = 1\n");
    repo.check(0);
    repo.write(".goodfence/waivers.toml", "schema = 1\n");
    assert!(repo.check(1).contains("HARD FAIL goodfence-clone-new"));
    let row = "[[layer_edge]]\nrule = \"a-b\"\nlang = \"python\"\nsource = \"a/old.py\"\nkind = \"path\"\ntarget = \"b/__init__.py\"\n";
    let repo = project(1, "");
    repo.write(".goodfence/baseline.toml", &format!("{BASELINE}{row}"));
    repo.publish("the owner allows the import");
    repo.write("c/more.py", "y = 1\n");
    assert!(!repo.check(0).contains("goodfence-layer-forbidden"));
    repo.write(".goodfence/baseline.toml", BASELINE);
    assert!(repo.check(1).contains("HARD FAIL goodfence-layer-forbidden a/old.py"));
}

#[test]
fn a_lone_carriage_return_blocks_where_a_change_brings_it() {
    let blocks = [("docs/new.html", "one\rtwo\n"), ("data.json", "{}\r"), ("c/x.py", "# ok\rrun()\n"), ("docs/old.html", "one\rtwo\rthree\rfour\n")];
    for (path, body) in blocks {
        let repo = project(2, "");
        repo.write(path, body);
        assert!(repo.check(1).contains(&format!("HARD FAIL goodfence-bare-cr {path}")), "{path}");
    }
    for (path, body, told) in [("docs/old.html", "one\r2\rthree\n", true), ("docs/windows.md", "one\r\n2\r\nthree\r\n", false), ("new.md", "a\r\nb\r\n", false)] {
        let repo = project(2, "");
        repo.write(path, body);
        assert_eq!(repo.check(0).contains("WARN goodfence-bare-cr"), told, "{path}");
    }
    for version in [2, 1] {
        let repo = project(version, "");
        repo.write("docs/new.md", "one\rtwo\n");
        assert!(repo.check(1).contains("goodfence-bare-cr docs/new.md"), "{version}");
    }
    let repo = project(2, "");
    repo.git(&["mv", "docs/old.html", "docs/moved.html"]);
    assert!(repo.check(0).contains("WARN goodfence-bare-cr docs/moved.html"));
    // Under its old name nobody was told about it.
    let zeros = "# \0\0\0\rrun()\n";
    for (old, body, path, code) in [("docs/raw.dat", "# ok\rrun()\n", "c/moved.py", 1), ("docs/raw.dat", "# ok\rrun()\n", "docs/moved.dat", 0), ("docs/raw.txt", zeros, "c/moved.sh", 1)] {
        let repo = project(2, "");
        repo.write(".gitattributes", "*.dat binary\n");
        repo.write(old, body);
        repo.merge("a file with an odd end of a line");
        repo.git(&["mv", old, path]);
        assert_eq!(repo.check(code).contains(&format!("HARD FAIL goodfence-bare-cr {path}")), code == 1, "{path}");
    }
    let repo = project(2, "");
    repo.write(".gitattributes", "*.dat binary\n");
    repo.write("docs/raw.dat", "# ok\rrun()\n");
    repo.write("c/known.py", "# ok\rrun()\n");
    repo.merge("a binary file, and code with the same bytes");
    repo.git(&["mv", "docs/raw.dat", "c/moved.py"]);
    assert!(repo.check(1).contains("HARD FAIL goodfence-bare-cr c/moved.py"), "the known one stands for itself");
}

/// What a file with an old fault can do. The words are the fault, another fault of its kind, and the exit codes for: nothing
/// but another file changes, the file gets a new name, it is copied, it becomes two, it goes, it goes and the other fault
/// comes, a new file comes.
#[test]
fn each_old_fault_stands_for_one_new_one() {
    let skip = |name: &str| format!("import pytest\n@pytest.mark.skip\ndef test_{name}():\n    assert {name}(1) == 1\n");
    let other = copied(["five", "six"]).replace("total", "amount").replace("row.kind == 'a'", "ask(row, 3, 4)").replace("log.info", "emit.now");
    let in_file = [0, 1, 1, 1, 0, 1, 1];
    // Another one instead of it is new, be it a line, a function or a whole long file.
    let of_its_line = [0, 0, 1, 1, 0, 1, 1];
    let rows: [(&str, &str, String, String, [i32; 7]); 9] = [
        ("layer-forbidden", "a/%.py", FORBIDDEN.into(), "import b\n".into(), in_file),
        ("clone-new", "c/%.py", copied(["three", "four"]), other, of_its_line),
        ("suppression-grown", "c/%.py", "import os  # noqa: F401\n".into(), "x = 1  # type: ignore[misc]\n".into(), of_its_line),
        ("suppression-grown", "c/%.py", "import os  # noqa\n".into(), "x = 1  # type: ignore\n".into(), of_its_line),
        ("file-size-limit", "c/%.py", "x = 1\n".repeat(700), "y = 2\n".repeat(700), of_its_line),
        ("parse-skipped", "c/%.py", BROKEN.into(), "def f(:\n".into(), in_file),
        ("parse-limit", ".github/workflows/%.yml", "on: push\njobs: [\n".into(), "on: push\njobs: {\n".into(), in_file),
        ("test-skip-added", "tests/test_%.py", skip("f"), skip("g"), [0, 0, 1, 1, 0, 1, 1]),
        ("bare-cr", "docs/%.html", "one\rtwo\n".into(), "six\rten\n".into(), [0, 0, 1, 1, 0, 1, 1]),
    ];
    for (rule, name, fault, other, codes) in &rows {
        let steps = ["nothing", "rename", "copy", "split", "delete", "other instead", "new"];
        for (step, code) in steps.into_iter().zip(*codes) {
            let repo = project(2, "[size]\nfail_lines = 600\nwarn_lines = 600\n");
            let at = |stem: &str| name.replace('%', stem);
            if step != "new" {
                repo.write(&at("was"), fault);
                repo.merge("the old fault");
            }
            repo.write("notes.txt", "another line\n");
            if ["rename", "split", "delete", "other instead"].contains(&step) {
                std::fs::remove_file(repo.root.join(at("was"))).unwrap();
            }
            for (stem, body, when) in [("one", fault, &["rename", "copy", "split", "new"][..]), ("two", fault, &["split"]), ("one", other, &["other instead"])] {
                if when.contains(&step) {
                    repo.write(&at(stem), body);
                }
            }
            let told = repo.check(code);
            let blocks = told.lines().any(|line| line.starts_with(&format!("HARD FAIL goodfence-{rule}")));
            assert_eq!(blocks, code == 1, "{rule} {step}: {told}");
            // A test says nothing by custom: its skip is a line of its own. Copies, ignores and lines that go along with
            // their file are no news.
            if step == "rename" && rule != &"test-skip-added" {
                let is_news = !["clone-new", "suppression-grown", "file-size-limit"].contains(rule);
                assert_eq!(told.contains(&format!("goodfence-{rule} {}", at("one"))), is_news, "{rule} {step}: {told}");
            }
        }
    }
    let repo = project(2, "");
    repo.write("c/plain.py", "x = 1\n");
    repo.merge("a file without a fault");
    repo.git(&["mv", "c/plain.py", "c/other.py"]);
    assert!(!repo.check(0).contains("other.py"));
}

#[test]
fn an_exception_that_ran_out_does_not_end_with_the_first_policy() {
    for (until, code) in [("2020-01-01", 1), ("2099-01-01", 0)] {
        let repo = project(1, &waiver(until));
        let migrate = || {
            let out = repo.goodfence(&["migrate", "--write"]);
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        };
        migrate();
        let told = repo.check(code);
        assert_eq!(told.contains("HARD FAIL goodfence-clone-new") && told.contains(&format!("ran out on {until}")), code == 1, "{until}: {told}");
        // Once the target has the new policy, the fault is an old one like any other.
        migrate();
        repo.merge("an owner approves it");
        repo.write("notes.txt", "another line\n");
        repo.check(0);
    }
}

#[cfg(unix)]
#[test]
fn an_edit_behind_taken_rights_is_no_old_file() {
    use std::{fs, os::unix::fs::PermissionsExt};
    for version in VERSIONS {
        let repo = project(version, "");
        let path = repo.root.join("a/__init__.py");
        fs::write(&path, " ".repeat(FORBIDDEN.len() - 1) + "\n").unwrap();
        repo.merge("a file without an import");
        let time = fs::metadata(&path).unwrap().modified().unwrap();
        fs::write(&path, FORBIDDEN).unwrap();
        fs::File::options().write(true).open(&path).unwrap().set_modified(time).unwrap();
        fs::set_permissions(&path, PermissionsExt::from_mode(0o000)).unwrap();
        let out = repo.goodfence(&["check"]);
        let told = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.code() == Some(1) && told.contains("HARD FAIL goodfence-entry-unreadable a/__init__.py"), "{version}: {told}");
        assert!(told.contains("change its permissions"), "{told}");
        // A closed folder hides an edit without any trick.
        fs::set_permissions(&path, PermissionsExt::from_mode(0o644)).unwrap();
        fs::set_permissions(repo.root.join("a"), PermissionsExt::from_mode(0o000)).unwrap();
        let out = repo.goodfence(&["check"]);
        let told = String::from_utf8_lossy(&out.stdout);
        fs::set_permissions(repo.root.join("a"), PermissionsExt::from_mode(0o755)).unwrap();
        assert!(out.status.code() == Some(1) && told.contains("HARD FAIL goodfence-entry-unreadable a:1"), "{version}: {told}");
    }
}

/// Each step is the script before, the scripts after, and the exit code.
#[test]
fn a_script_has_lines_like_other_code() {
    let off = "# shellcheck disable=SC2086\n";
    let body = (0..9).map(|n| format!("echo {n}\n")).collect::<String>();
    let whole = format!("#!/bin/sh\n{off}\nset -e\n{body}");
    let line = format!("#!/bin/sh\nset -e\n{off}rm $1\n{body}");
    let both = |before: &str, one: &str| format!("#!/bin/sh\nset -e\n{before}f() {{\n  rm $1\n}}\n{one}if a; then\n  rm $2\n  rm $3\nfi\n");
    let attribute = "[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '')]\nparam([string]$Name)\nWrite-Host 'a'\nWrite-Host 'b'\n";
    let rows: [(&str, &str, String, &str, String, i32, &str); 8] = [
        ("renamed and edited", "a.sh", line.clone(), "b.sh", line.replace("echo 8", "echo eight"), 0, ""),
        ("all of it renamed and edited", "a.sh", whole.clone(), "b.sh", whole.replace("echo 8", "echo eight"), 0, "WARN"),
        ("PowerShell renamed and edited", "a.ps1", attribute.into(), "b.ps1", format!("{attribute}Write-Host 'c'\n"), 0, "WARN"),
        ("checked code moves in", "a.sh", whole.clone(), "a.sh", format!("{whole}rm $1/x\n"), 1, "HARD FAIL"),
        ("new code", "a.sh", whole.clone(), "a.sh", format!("{whole}rm $1/y\n"), 0, "WARN"),
        ("from a line to a function", "a.sh", both("", "").replace("  rm $1", &format!("  {off}  rm $1")).replace("rm $1\n", "rm $1\n  ls\n"), "a.sh", both(off, "").replace("rm $1\n", "rm $1\n  ls\n"), 1, "HARD FAIL"),
        ("from a line to a block", "a.sh", both("", "").replace("  rm $2", &format!("  {off}  rm $2")), "a.sh", both("", off), 1, "HARD FAIL"),
        ("from a block to its lines", "a.sh", both("", off), "a.sh", both("", "").replace("  rm $2", &format!("  {off}  rm $2")).replace("  rm $3", &format!("  {off}  rm $3")), 0, ""),
    ];
    for (name, was, before, is, after, code, told) in rows {
        let repo = project(2, "");
        repo.write(was, &before);
        repo.write("other.sh", "rm $1/x\n");
        repo.merge("the scripts of the target");
        std::fs::remove_file(repo.root.join(was)).unwrap();
        std::fs::remove_file(repo.root.join("other.sh")).unwrap();
        repo.write(is, &after);
        let found = repo.check(code);
        let has = |word: &str| found.contains(&format!("{word} goodfence-suppression-grown {is}"));
        assert!(told.is_empty() || has(told), "{name}: {found}");
    }
}

#[test]
fn an_ignore_that_reaches_further_is_a_new_one() {
    let script = |codes: &str| format!("#!/bin/sh\n# shellcheck disable={codes}\necho $1\necho $2\n");
    let repo = project(2, "");
    for (old, no_further) in [("SC2086,SC2046", "SC2046"), ("SC2000-SC2099", "SC2010-SC2020")] {
        repo.write("ci/run.sh", &script(old));
        repo.merge("the script of the target");
        for codes in ["all", "SC2000-SC2999"] {
            repo.write("ci/run.sh", &script(codes));
            assert!(repo.check(1).contains("HARD FAIL goodfence-suppression-grown ci/run.sh"), "{old} {codes}");
        }
        repo.write("ci/run.sh", &script(no_further));
        repo.check(0);
    }
    // Another code is a new one, whatever went away for it.
    repo.write("ci/run.sh", &script("SC2086"));
    repo.merge("an ignore of one code");
    repo.write("ci/run.sh", &script("SC2046"));
    assert!(repo.check(1).contains("HARD FAIL goodfence-suppression-grown ci/run.sh"));
}

#[test]
fn a_push_names_a_test_that_is_gone() {
    let repo = project(2, "");
    repo.write("tests/test_c.py", "def test_kept():\n    assert f() == 1\n\n\ndef test_gone():\n    assert g() == 1\n");
    repo.publish("tests");
    repo.write("tests/test_c.py", "def test_kept():\n    assert f() == 1\n");
    repo.commit("one test less");
    let (new, old) = (repo.head(), repo.git(&["rev-parse", "origin/main"]));
    for (branch, there) in [("work", "0".repeat(40)), ("main", old.trim().to_owned())] {
        let told = repo.pre_push(&format!("refs/heads/work {new} refs/heads/{branch} {there}\n"), 0);
        assert!(told.contains("goodfence-test-removed") && told.contains("test_gone"), "{branch}: {told}");
    }
}

#[test]
fn a_second_import_beside_a_forbidden_one_is_new() {
    for version in VERSIONS {
        for (body, code) in [
            (format!("{FORBIDDEN}{FORBIDDEN}"), 1),
            (format!("\n\n{FORBIDDEN}\ndef f():\n    {FORBIDDEN}"), 1),
            (format!("{}; {FORBIDDEN}", FORBIDDEN.trim_end()), 1),
            (format!("y = 1\n\n{FORBIDDEN}"), 0),
            (format!("def f():\n    {FORBIDDEN}"), 0),
        ] {
            let repo = project(version, "");
            repo.write("a/old.py", &body);
            let told = repo.check(code);
            let word = if code == 1 { "HARD FAIL goodfence-layer-forbidden a/old.py" } else { "WARN goodfence-layer-forbidden a/old.py" };
            assert!(told.contains(word), "{version} {body:?}: {told}");
        }
    }
}

/// Code of three languages with imports that lead nowhere, and a rule against the places that they could find.
fn unknown_imports(version: u8) -> Repo {
    let repo = Repo::new();
    let head = if version == 1 { "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n" } else { "schema = 2\n" };
    let rule = "[[layers.forbid]]\nid = \"near\"\nlangs = [\"python\", \"rust\", \"cpp\", \"jsts\"]\nfrom = [\"a/**\"]\nto = [\"**/near/**\", \"**/near.*\"]\nreason = \"not there\"\n[layers.cpp]\ninclude_roots = [\".\"]\n";
    repo.write(".goodfence/config.toml", &format!("{head}languages = [\"python\", \"rust\", \"cpp\", \"jsts\"]\n{rule}"));
    if version == 1 {
        repo.write(".goodfence/baseline.toml", BASELINE);
    }
    repo.write("a/__init__.py", "");
    repo.write("a/one.py", "from .near import x\n");
    repo.write("a/one.ts", "import { x } from \"./near\";\nx();\n");
    repo.write("a/one.cpp", "#include \"near.h\"\nint f() { return 1; }\n");
    repo.write("a/Cargo.toml", "[package]\nname = \"a\"\n[dependencies]\nnear = { path = \"near\" }\n");
    repo.write("a/src/lib.rs", "pub fn f() {}\n");
    repo.write("package.json", "{\"name\": \"p\"}\n");
    repo.publish("the project");
    repo.git(&["switch", "-q", "-C", "work"]);
    repo
}

#[test]
fn an_import_that_led_nowhere_may_not_come_to_lead_to_a_forbidden_place() {
    let places = [
        ("a/near.py", "x = 1\n"),
        ("a/near.ts", "export function x() {}\n"),
        ("a/near.h", "#pragma once\n"),
        ("a/near/Cargo.toml", "[package]\nname = \"near\"\n"),
    ];
    for version in VERSIONS {
        for (path, body) in places {
            let repo = unknown_imports(version);
            repo.write(path, body);
            let told = repo.check(1);
            let named = told.lines().find_map(|line| line.strip_prefix("HARD FAIL goodfence-layer-forbidden ")?.split(':').next());
            let named = format!(" {}:", named.unwrap_or_else(|| panic!("{version} {path}: {told}")));
            assert_eq!(told.lines().filter(|line| line.contains(" goodfence-layer-") && line.contains(&named)).count(), 1, "{version} {path}: {told}");
        }
        let repo = unknown_imports(version);
        repo.write("package.json", "{\"name\": \"p\", \"version\": \"1.0.0\"}\n");
        repo.write("a/one.py", "import os\n\nfrom .near import x\n");
        repo.write("a/far.py", "x = 1\n");
        repo.check(0);
    }
}

#[test]
fn an_edit_of_a_manifest_does_not_bring_the_folder_that_was_missing_before() {
    let near = "near = { path = \"near\" }\n";
    for version in VERSIONS {
        let repo = unknown_imports(version);
        repo.write("a/Cargo.toml", &format!("[package]\nname = \"a\"\ndescription = \"new\"\n[dependencies]\n{near}"));
        repo.check(0);
        repo.write("a/Cargo.toml", &format!("[package]\nname = \"a\"\n[dependencies]\n{near}far = {{ path = \"far\" }}\n"));
        assert!(repo.check(1).contains("cargo-path-manifest: far"));
    }
}

#[test]
fn an_odd_byte_hides_no_lone_carriage_return() {
    let text: [&[u8]; 5] = [b"# \0\rrun()\n", b"# caf\xe9\rrun()\n", b"# \xff\rrun()\n", b"# \x01\xff\rrun()\n", b"\xff\xfe#\0\r\0r\0\n\0"];
    let code: [&[u8]; 1] = [b"# \0\0\0\rrun()\n"];
    for version in VERSIONS {
        for (path, bodies) in [("docs/new.html", &text[..]), ("c/new.sh", &text[..]), ("c/new.ts", &text[..4]), ("c/new.ts", &code[..]), ("c/new.sh", &code[..])] {
            for body in bodies {
                let repo = project(version, "");
                std::fs::write(repo.root.join(path), body).unwrap();
                let told = repo.check(1);
                assert!(told.contains(&format!("goodfence-bare-cr {path}")), "{version} {path} {}: {told}", body.escape_ascii());
            }
        }
        for (path, body) in [("docs/logo.png", &b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"[..]), ("docs/page.pdf", b"%PDF-1.7\r%\xe2\xe3\r1 0 obj\r"), ("docs/new.md", b"caf\xe9\r\ntwo\r\n"), ("c/new.sh", b"# caf\xe9\n")] {
            let repo = project(version, "");
            std::fs::write(repo.root.join(path), body).unwrap();
            assert!(!repo.check(0).contains("goodfence-bare-cr"), "{version} {path}");
        }
    }
}

#[test]
fn an_edited_line_keeps_its_old_carriage_return() {
    let named = [("alpha\rbeta\n", "first\rsecond\n"), ("alpha\rbeta\n1\n2\n", "1\n2\nalpha\rbeta\n"), ("a\rb\n1\nc\rd\n", "c\rd\n1\na\rb\n")];
    let blocked = [
        ("alpha\rbeta\n", "first\rsecond\rthird\n"),
        ("alpha\rbeta\n# ok run()\n", "alpha beta\n# ok\rrun()\n"),
        ("# ok\rx = 1\n# ok x = 2\n", "# ok x = 1\n# ok\rx = 2\n"),
    ];
    for (code, (old, new)) in named.map(|texts| (0, texts)).into_iter().chain(blocked.map(|texts| (1, texts))) {
        let repo = project(2, "");
        repo.write("docs/notes.html", old);
        repo.merge("a file that ends some lines the old way");
        repo.write("docs/notes.html", new);
        let mark = if code == 0 { "WARN" } else { "HARD FAIL" };
        let told = repo.check(code);
        assert!(told.contains(&format!("{mark} goodfence-bare-cr docs/notes.html")), "{} -> {}: {told}", old.escape_debug(), new.escape_debug());
    }
}

#[test]
fn a_picture_has_the_name_and_the_beginning_of_one() {
    let picture = &b"P5\n3 1\n255\n\x00\r\xff"[..];
    for version in VERSIONS {
        for (path, body, code) in [
            ("docs/pixels.pgm", picture, 0),
            ("docs/build.png", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", 0),
            ("docs/pixels.html", picture, 1),
            ("docs/invalid.html", b"P5\n0 0\n0\n# note\rx = 1\n", 1),
            ("docs/text.pgm", b"# ok\rrun()\n", 1),
            ("docs/setup.ini", b"GIF89a = 1\n; ok\rx = 2\n", 1),
            ("Makefile", b"# \0\0\rrun:\n", 1),
            ("tools/run", b"#!/bin/sh\n# \0\0\rrun\n", 1),
        ] {
            let repo = project(version, "");
            repo.write(path, "");
            std::fs::write(repo.root.join(path), body).unwrap();
            let told = repo.check(code);
            assert_eq!(told.contains(&format!("goodfence-bare-cr {path}")), code == 1, "{version} {path}: {told}");
        }
    }
}

/// The name alone lets nothing pass that a program could read.
#[test]
fn a_file_that_nobody_writes_stops_no_check() {
    let (finder, beside, webp) = (&b"\0\0\0\x01Bud1\0\0\0\r"[..], &b"\0\x05\x16\x07\0\x02\0\0Mac OS X\r"[..], &b"RIFF\x20\0\0\0WEBPVP8 \r\0\0\0"[..]);
    for version in VERSIONS {
        for (path, body, code) in [
            (".DS_Store", finder, 0), ("._name", beside, 0), ("docs/._logo.png", beside, 0), ("docs/build.webp", webp, 0), ("docs/.logo.webp", webp, 0), ("docs/a.mod", webp, 0),
            (".DS_Store", b"one\rtwo\n", 1), ("._name", b"one\rtwo\n", 1), ("name", b"one\rtwo\n", 1), ("docs/build.webp", b"one\rtwo\n", 1), ("run.sh", beside, 1),
        ] {
            let repo = project(version, "");
            repo.write(path, "");
            std::fs::write(repo.root.join(path), body).unwrap();
            let told = repo.check(code);
            assert!(code == 0 || told.contains(&format!("goodfence-bare-cr {path}")), "{version} {path}: {told}");
        }
    }
}

/// A dot in front of a name makes no settings of a file.
#[test]
fn a_binary_file_with_a_dot_is_judged_like_one_without() {
    let binary = &b"\0\0\0\x01Bad1\r\0\0"[..];
    let data = [".DS_Store", "._name", ".data.bin", "docs/.coverage", "data.bin"];
    let settings = [
        ".bashrc", ".zprofile", ".env", ".env.local", ".gitignore", "docs/.gitattributes", ".npmrc", ".editorconfig", ".flake8", ".clang-format",
        ".python-version", ".pre-commit-config.yaml", ".a.sh", ".husky/pre-commit",
    ];
    for version in VERSIONS {
        for (path, body, code) in data.map(|path| (path, binary, 0)).into_iter().chain(data.map(|path| (path, &b"one\rtwo\n"[..], 1))).chain(settings.map(|path| (path, binary, 1))) {
            let repo = project(version, "");
            repo.write(path, "");
            std::fs::write(repo.root.join(path), body).unwrap();
            let out = repo.goodfence(&["check", "--target", "origin/main"]);
            let told = String::from_utf8_lossy(&out.stdout);
            assert_eq!(told.contains(&format!("goodfence-bare-cr {path}")), code == 1, "{version} {path}: {told}");
            assert!(code == 1 || out.status.code() == Some(0), "{version} {path}: {told}");
        }
    }
    // Where a program reads it, the same bytes are new.
    let repo = project(2, "");
    repo.write("docs/.data.bin", "");
    std::fs::write(repo.root.join("docs/.data.bin"), binary).unwrap();
    repo.merge("data of the target");
    std::fs::rename(repo.root.join("docs/.data.bin"), repo.root.join("Makefile")).unwrap();
    assert!(repo.check(1).contains("HARD FAIL goodfence-bare-cr Makefile"));
}

#[test]
fn only_the_target_declares_a_file_binary_and_none_that_a_program_obeys() {
    let rows = "* binary\nkept.dat diff text\n*.out diff\n";
    let obeyed = ["docs/.gitignore", "docs/.gitattributes", "docs/Makefile", "docs/new.sh", "docs/new.yml", "docs/new.toml", "docs/uv.lock", "docs/requirements.txt"];
    let declared = [(true, "docs/new.dat", 0), (true, "docs/kept.dat", 1), (true, "docs/new.out", 1), (false, "docs/new.dat", 1)];
    for (by_target, path, code) in declared.into_iter().chain(obeyed.map(|path| (true, path, 1))) {
        let repo = project(2, "");
        repo.write(".gitattributes", rows);
        if by_target {
            repo.merge("the attributes of the target");
        }
        repo.write(path, "# ok\rrun()\n");
        assert_eq!(repo.check(code).contains(&format!("HARD FAIL goodfence-bare-cr {path}")), code == 1, "{by_target} {path}");
    }
    let repo = project(2, "");
    repo.write(".gitattributes", rows);
    repo.merge("the attributes of the target");
    repo.write("tools/run", "#!/usr/bin/python3\n# ok\rrun()\n");
    assert!(repo.check(1).contains("HARD FAIL goodfence-bare-cr tools/run"));
}

#[cfg(unix)]
#[test]
fn a_link_is_text_too() {
    use std::{ffi::OsStr, os::unix::{ffi::OsStrExt, fs::symlink}};
    for version in VERSIONS {
        for target in [&b"one\rtwo"[..], b"caf\xe9\rtwo", b"\x01\x02\x03\xff\rtwo"] {
            let repo = project(version, "");
            symlink(OsStr::from_bytes(target), repo.root.join("docs/link.md")).unwrap();
            assert!(repo.check(1).contains("goodfence-bare-cr docs/link.md"), "{version} {}", target.escape_ascii());
        }
    }
}
