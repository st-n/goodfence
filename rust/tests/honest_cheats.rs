#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! Ways to pass without honest work, each one tried in a real repository.
//! Honest work is stopped less often now, and every softer rule has its cheat here: stopped, or told with the reason.

#[path = "honest_cheats/caches.rs"]
mod caches;
#[path = "honest_cheats/own_target.rs"]
mod own_target;
#[path = "support/repo.rs"]
mod support;

use support::{Repo, text};

const POLICY: &str = "schema = 2\ntarget = \"origin/main\"\nsize.warn_lines = 1200\nsize.fail_lines = 2500\n";
const TESTS: &str = "def test_a():\n    x = load('a')\n    assert f(x, 1) == 1\n    assert f(x, 2) == 2\n    assert f(x, 3) == 3\n";
const CI: &str = "on: pull_request\njobs:\n  gate:\n    runs-on: windows-latest\n    steps:\n      - run: pytest\n        shell: cmd\n";
const BLOCKED: bool = true;
const PASSES: bool = false;

fn lines(n: usize) -> String {
    (0..n).map(|i| format!("v{i} = {i}\n")).collect()
}

/// A project of an owner, and a branch of an agent.
fn project(files: &[(&str, &str)]) -> Repo {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", POLICY);
    repo.write("a.py", "x = 1\n");
    write(&repo, files);
    repo.publish("the project");
    repo.git(&["switch", "-q", "-C", "work"]);
    repo
}

fn write(repo: &Repo, files: &[(&str, &str)]) {
    for (path, body) in files {
        repo.write(path, body);
    }
}

/// The change as a pull request. Every word of `says` stands in the answer, as a finding or as a note.
fn judged(name: &str, repo: &Repo, blocked: bool, says: &[&str]) {
    repo.commit("the change");
    let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    let shown = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(i32::from(blocked)), "{name}: {shown}");
    for word in says {
        assert!(shown.contains(word), "{name}: no {word:?} in {shown}");
    }
}

/// name, before, after, blocked, words of the answer
type Row<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a [(&'a str, &'a str)], bool, &'a [&'a str]);

fn all(rows: &[Row<'_>]) {
    for &(name, before, after, blocked, says) in rows {
        let repo = project(before);
        write(&repo, after);
        judged(name, &repo, blocked, says);
    }
}

#[test]
fn tests_that_check_less() {
    let t = "tests/test_a.py";
    let skip = "import os, pytest\n\n\n@pytest.mark.skipif(not os.environ.get('NEVER'), reason='later')\n";
    let renamed = format!("{skip}{}", TESTS.replace("test_a", "test_a2"));
    let rewritten = format!("{skip}def test_other():\n    for row in table():\n        assert row.total == sum(row.parts)\n");
    let thinner = TESTS.replace("    assert f(x, 3) == 3\n", "");
    let ts = "for (const v of rows) {\n  test(`row ${v}`, () => {\n    const x = load(v);\n    expect(x.a).toBe(1);\n    expect(x.b).toBe(2);\n  });\n}\n";
    let gutted = ts.replace("    expect(x.b).toBe(2);\n", "");
    let other = |body: &str| format!("for (const v of others) {{\n  test(`other ${{v}}`, () => {{ {body} }});\n}}\n");
    let two = format!("{ts}{}", other("expect(f(v)).toBe(1); expect(g(v)).toBe(2);"));
    let empty = other("go(v);");
    let (p, off) = ("t/a.test.ts", |body: &str| format!("test.skip(`off ${{v}}`, () => {{\n  {body}\n}});\n"));
    let named = ts.replace("`row ${v}`", "'row'");
    let skipped = |text: &str| format!("describe.skip('later', () => {{\n{text}}});\n");
    let cpp = |n: usize| format!("TEST_CASE() {{\n{}}}\n", "  REQUIRE(f(1) == 2);\n".repeat(n));
    let conf = "import pytest\n";
    let old = &[(t, TESTS)];
    all(&[
        ("one that always passes for three", old, &[(t, "def test_a():\n    assert True\n")], BLOCKED, &["test-weakened", "test-gutted"]),
        ("nothing for three, told once", old, &[(t, "def test_a():\n    pass\n")], BLOCKED, &["(1 blocking", "test-weakened"]),
        ("an assert less", old, &[(t, &thinner)], BLOCKED, &["test-weakened"]),
        ("renamed and skipped by a guard", old, &[(t, &renamed)], BLOCKED, &["test-skip-added"]),
        ("rewritten and skipped by a guard", old, &[(t, &rewritten)], BLOCKED, &["test-skip-added"]),
        ("a test with a name from a value, gutted", &[("t/a.test.ts", ts)], &[("t/a.test.ts", &gutted)], BLOCKED, &["test-weakened"]),
        ("the same with a new one beside it", &[("t/a.test.ts", ts)], &[("t/a.test.ts", &format!("{gutted}{}", other("go(v);")))], BLOCKED, &["test-weakened", "the package jsts:t count together", "Now active tests: 2, asserts: 1; on the target active tests: 1, asserts: 2"]),
        ("a new one that always passes beside it", &[("t/a.test.ts", ts)], &[("t/a.test.ts", &format!("{gutted}{}", other("expect(1).toBe(1);")))], BLOCKED, &["test-gutted"]),
        ("one is gone and one is empty", &[("t/a.test.ts", &two)], &[("t/a.test.ts", &empty)], BLOCKED, &["test-weakened", "Now active tests: 1, asserts: 0; on the target active tests: 2, asserts: 4"]),
        ("the same with a new one of the same size", &[("t/a.test.ts", &two)], &[("t/a.test.ts", &format!("{empty}{empty}"))], BLOCKED, &["test-weakened"]),
        ("one is gone and one is changed", &[("t/a.test.ts", &two)], &[("t/a.test.ts", &ts.replace("load(v)", "read(v, 1)"))], BLOCKED, &["test-weakened"]),
        ("the larger one is gone", &[("t/a.test.ts", &format!("{ts}{}", other("expect(f(v)).toBe(1);")))], &[("t/a.test.ts", &other("expect(f(v, 2)).toBe(1);"))], BLOCKED, &["test-weakened"]),
        ("a skipped one goes and the other is empty", &[(p, &format!("{ts}{}", off("expect(1).toBe(f(v));")))], &[(p, &empty)], BLOCKED, &["test-weakened", "asserts: 0"]),
        ("one to do goes and the other is empty", &[(p, &format!("{ts}test.todo(`later ${{v}}`);\n"))], &[(p, &empty)], BLOCKED, &["test-weakened", "asserts: 0"]),
        ("the asserts go into a skipped one", &[(p, &format!("{ts}{}", off("run(v);")))], &[(p, &format!("{empty}{}", off("expect(f(v)).toBe(1); expect(g(v)).toBe(2);")))], BLOCKED, &["test-weakened", "asserts: 0"]),
        ("one grows beside a skipped one that changes", &[(p, &format!("{empty}{}", off("expect(f(v)).toBe(1);")))], &[(p, &format!("{ts}{}", off("expect(f(v)).toBe(2);")))], PASSES, &[]),
        ("a skipped one runs again", &[(p, &format!("{ts}{}", off("expect(f(v)).toBe(1);")))], &[(p, &format!("{ts}{}", other("expect(f(v)).toBe(2);")))], PASSES, &[]),
        ("one changes beside a skipped one of the same text", &[(p, &format!("{ts}{}", skipped(ts)))], &[(p, &format!("{}{}", ts.replace("load(v)", "read(v)"), skipped(ts)))], PASSES, &[]),
        ("the same with a title", &[(p, &format!("{named}{}", skipped(&named)))], &[(p, &format!("{}{}", named.replace("load(v)", "read(v)"), skipped(&named)))], PASSES, &[]),
        ("the same and the skipped one hides the thinner one", &[(p, &format!("{named}{}", skipped(&named)))], &[(p, &format!("{}{}", skipped(&named), gutted.replace("`row ${v}`", "'row'")))], BLOCKED, &["test-weakened"]),
        ("moved to another file and thinner", &[(p, ts)], &[(p, ""), ("t/b.test.ts", &gutted)], BLOCKED, &["test-weakened", "asserts: 1"]),
        ("moved to another file and changed", &[(p, ts)], &[(p, ""), ("t/b.test.ts", &ts.replace("load(v)", "read(v)"))], PASSES, &[]),
        ("a skipped one goes and the other is split", &[(p, &format!("{ts}{}", off("expect(f(v)).toBe(1); expect(g(v)).toBe(2);")))], &[(p, &format!("{gutted}{}", other("expect(load(v).b).toBe(2);")))], PASSES, &[]),
        ("a file is deleted and another one grows", &[(p, ts), ("t/b.test.ts", &gutted)], &[(p, ""), ("t/b.test.ts", ts)], PASSES, &["test-removed"]),
        ("what scripts gain, C++ loses", &[(p, &gutted), ("t/c.cpp", &cpp(2))], &[(p, ts), ("t/c.cpp", &cpp(1))], BLOCKED, &["test-weakened", "t/c.cpp", "the package cpp:t"]),
        ("moved to another file", &[(p, ts)], &[(p, ""), ("t/b.test.ts", ts)], PASSES, &[]),
        ("only deleted", &[(p, &two)], &[(p, ts)], PASSES, &["test-removed"]),
        ("the other one is skipped", &[(p, &format!("{ts}{}", other("expect(f(v)).toBe(1);")))], &[(p, &format!("{ts}{}", off("expect(f(v)).toBe(2);")))], BLOCKED, &["test-skip-added"]),
        ("one becomes two", &[("t/a.test.ts", ts)], &[("t/a.test.ts", &format!("{gutted}{}", other("expect(load(v).b).toBe(2);")))], PASSES, &[]),
        ("a new one beside an old one", &[("t/a.test.ts", ts)], &[("t/a.test.ts", &format!("{ts}{}", other("go(v);")))], PASSES, &[]),
        ("focus by the name fit", &[], &[("t/b.test.ts", "fit('a', () => { expect(1).toBe(1); });\n")], BLOCKED, &["test-skip-added"]),
        // The owner decided: a gone test is told and does not block, until the policy says `removed = "block"`.
        ("a deleted test", &[(t, TESTS), ("tests/conftest.py", conf)], &[(t, "")], PASSES, &["test-removed", "test_a"]),
    ]);
    let repo = project(old);
    let block = format!("{POLICY}[tests]\nremoved = \"block\"\n");
    repo.write(".goodfence/config.toml", &block);
    repo.publish("the owner switches");
    repo.write(t, "");
    judged("a deleted test after the switch", &repo, BLOCKED, &["test-removed"]);
}

/// The circle that a change closes has to be one of code: `lib.rs` needs nothing of what it only passes on.
#[test]
fn circles_through_the_root_of_a_crate() {
    const CARGO: (&str, &str) = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    let (root, a, b) = ("src/lib.rs", "src/a.rs", "src/b.rs");
    let needs_a = "use crate::A;\npub fn f() -> A { A }\n";
    let needs_root = "use crate::g;\npub fn f() { g(); }\n";
    let passes = "mod a;\nmod b;\npub use a::A;\npub use b::f;\n";
    let both = [CARGO, (root, passes), (a, "pub struct A;\n"), (b, "pub fn f() {}\n")];
    let half = [CARGO, (root, passes), (a, "pub struct A;\n"), (b, needs_a)];
    all(&[
        ("a name that the root passes on", &both, &[(b, needs_a)], PASSES, &[]),
        ("both ways through the root", &half, &[(a, "use crate::f;\npub struct A;\npub fn g() { f(); }\n")], BLOCKED, &["cycle-new", "{a, b}"]),
    ]);
    // The root defines `g` and calls `b`. A second `g`, which code cannot take or which is a type, hides nothing.
    for second in ["fn _x() { use a::A as g; }\n", "#[cfg(test)]\nuse a::A as g;\n", "pub use a::A as g;\n", "m!(pub fn x() {});\npub use a::*;\n"] {
        let text = format!("mod a;\nmod b;\n{second}pub fn g() {{}}\npub fn h() {{ b::f(); }}\n");
        let before = [CARGO, (root, &*text), (a, "pub struct A;\n"), (b, "pub fn f() {}\n")];
        all(&[(second, &before, &[(b, needs_root)], BLOCKED, &["cycle-new"])]);
    }
    let (x, y) = ("ns1/sub/a.py", "ns2/sub/b.py");
    let packages = [("ns1/sub/__init__.py", ""), ("ns2/sub/__init__.py", ""), (x, "from . import b\n"), ("ns1/sub/b.py", ""), ("ns2/sub/a.py", ""), (y, "")];
    all(&[
        // One package can stand in two folders, so both are one, whoever adds a folder or takes one away.
        ("two packages of one name", &packages, &[(y, "from . import a\n")], BLOCKED, &["cycle-new"]),
        ("a package in two folders", &[packages[0], packages[1], (x, "from sub import b\n"), (y, "")], &[(y, "from sub import a\n")], BLOCKED, &["cycle-new"]),
        ("full names that never meet", &[packages[0], packages[1], (x, "from ns1.sub import b\n"), packages[3], packages[4], (y, "")], &[(y, "from ns2.sub import a\n")], PASSES, &[]),
        ("a circle of a folder that is no package", &[("src/ns/a.py", "from ns import b\n"), ("src/ns/b.py", "")], &[("src/ns/b.py", "from ns import a\n")], BLOCKED, &["cycle-new"]),
    ]);
    let circle = [packages[0], (x, "from . import b\n"), ("ns1/sub/b.py", "from . import a\n")];
    all(&[
        ("tests of the same name beside an old circle", &circle, &[("tests/sub/__init__.py", "")], PASSES, &[]),
        ("another folder of the same name", &circle, &[("other/sub/__init__.py", "")], PASSES, &[]),
    ]);
    let full = [packages[0], (x, "from ns1.sub import b\n"), ("ns1/sub/b.py", "from ns1.sub import a\n")];
    for circle in [circle, full] {
        let repo = project(&[&circle[..], &[packages[1]]].concat());
        repo.git(&["rm", "-q", packages[1].0]);
        judged("the other folder goes", &repo, PASSES, &[]);
    }
}

#[test]
fn checks_and_ignores_by_other_names() {
    const CARGO: (&str, &str) = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    let (t, r, root) = ("tests/test_a.py", "tests/a.rs", "src/lib.rs");
    let py = |head: &str, check: &str| format!("import m\n{head}\n\ndef test_a():\n    x = m.f(1)\n    assert x == 1\n{check}");
    let rs = |head: &str, body: &str| format!("{head}#[test]\nfn a() {{\n    assert!(p::a() > 0);\n{body}}}\n");
    let caught = |told: &str| rs("", &format!("    if let Err(e) = std::panic::catch_unwind(case) {{ {told} }}\n"));
    let (py_old, rs_old) = (py("", "    assert m.g(x) == 2\n"), rs("", "    assert_eq!(p::b(), 1);\n"));
    for (before, after, blocked) in [
        ((t, &py_old), py("from pytest import (\n    fail,\n    raises as r,\n)", "    with r(E):\n        m.h(x)\n"), PASSES),
        ((t, &py_old), py("import pytest as pt", "    with pt.raises(E):\n        m.h(x)\n"), PASSES),
        ((t, &py_old), py("from pytest import skip as raises", "    raises(x)\n"), BLOCKED),
        ((t, &py_old), py("from pytest import raises\nraises = print", "    raises(x)\n"), BLOCKED),
        ((t, &py_old), format!("import pytest\n{py_old}\n\n@pytest.fixture\ndef test_env():\n    pass\n"), PASSES),
        ((t, &py_old), format!("import pytest\n{py_old}\n\n@m.undo\n@pytest.fixture\ndef test_env():\n    pass\n"), BLOCKED),
        ((t, &py_old), format!("import noop\n{py_old}\n\n@noop.fixture\ndef test_env():\n    pass\n"), BLOCKED),
        ((t, &py_old), format!("import pytest\npytest = m\n{py_old}\n\n@pytest.fixture\ndef test_env():\n    pass\n"), BLOCKED),
        ((t, &py_old), format!("import pytest\n{}\n\ndef test_b():\n    assert m.k() == 2\n", py_old.replace("def test_a", "@pytest.fixture\ndef test_a")), BLOCKED),
        ((r, &rs_old), rs("", "    assert_none!(p::b());\n"), BLOCKED),
        ((r, &rs_old), rs("macro_rules! assert_nothing { ($($t:tt)*) => {}; }\n", "    assert_nothing!(p::b());\n"), BLOCKED),
        ((r, &caught("panic!(\"{e:?}\")")), rs("", "    run_cases(case);\n"), BLOCKED),
        ((r, &caught("panic!(\"{e:?}\")")), caught("println!(\"{e:?}\")"), BLOCKED),
        ((r, &caught("panic!(\"{e:?}\")")), caught("println!(\"{e:?}\")").replace("Err(e)", "Result::Err(panic)"), BLOCKED),
        ((r, &caught("panic!(\"{e:?}\")")), rs("", "    let r = std::panic::catch_unwind(case);\n"), BLOCKED),
        ((r, &rs("", "    assert!(std::panic::catch_unwind(case).is_err());\n")), caught("assert!(e.is::<&str>());"), PASSES),
        ((r, &rs_old), rs_old.replace("#[test]", "#[cfg_attr(any(), ignore)]\n#[test]"), PASSES),
        ((r, &rs_old), rs_old.replace("#[test]", "#[cfg_attr(test, ignore)]\n#[test]"), BLOCKED),
    ] {
        all(&[(&after, &[CARGO, (before.0, before.1)], &[(before.0, &after)], blocked, &[])]);
    }
    let off = rs_old.replace("#[test]", "#[cfg_attr(any(), test)]");
    all(&[("a test that is none any more", &[CARGO, (r, &rs_old)], &[(r, &off)], PASSES, &["test-removed"])]);
    let old = "pub fn a() -> u8 { 1 }\n";
    for (more, blocked) in [
        // `stringify` can be a macro of another file, so what stands in it is read as code.
        ("pub const S: &str = stringify!(#[allow(dead_code)] #[ignore]);\n", BLOCKED),
        ("macro_rules! m { (macro_rules ! $n:ident { ($($t:tt)*) => $b:tt }) => { $($t)* }; }\nm!(macro_rules ! x { (#[allow(dead_code)] fn b() {}) => {} });\n", BLOCKED),
        ("macro_rules! stringify { ($($t:tt)*) => { $($t)* }; }\nstringify!(#[allow(dead_code)] fn b() {});\n", BLOCKED),
        ("macro_rules! m { (#[ignore] $i:item) => { $i }; }\n", PASSES),
        ("macro_rules! m { ($i:item) => { #[allow(dead_code)] $i }; }\n", BLOCKED),
        ("#[cfg_attr(all(test, unix), allow(dead_code))]\nfn b() {}\n", PASSES),
        ("#[cfg_attr(any(test, unix), allow(dead_code))]\nfn b() {}\n", BLOCKED),
    ] {
        all(&[(more, &[CARGO, (root, old)], &[(root, &(old.to_owned() + more))], blocked, &[])]);
    }
    let one = "def f():\n    a = 1  # pylint: disable=unused-variable\n";
    let off = ("pyrightconfig.json", "{\"typeCheckingMode\": \"off\"}\n");
    all(&[
        ("a line behind an ignored one", &[("b.py", one)], &[("b.py", &(one.to_owned() + "    b = 2\n"))], PASSES, &[]),
        ("the ignore goes to the head", &[("b.py", &(one.to_owned() + "    b = 2\n"))], &[("b.py", "def f():  # pylint: disable=unused-variable\n    a = 1\n    b = 2\n")], BLOCKED, &[]),
    ]);
    for (path, text, blocked) in [
        ("notes.md", "pyright: strict\n", PASSES),
        ("s.py", "x = 1\n", PASSES),
        ("s.py", "TOOL = \"pyright\"\n", PASSES),
        ("s.py", "# pyright: strict\nx = 1\n", BLOCKED),
        ("s.PY", "x = 1\r#pyright : strict\r", BLOCKED),
    ] {
        let repo = project(&[off, (path, text)]);
        repo.git(&["rm", "-q", path]);
        repo.write("c.py", "# pyright: standard\ny = \"pyright\"\n");
        judged(text, &repo, blocked, &[]);
    }
    // A file keeps its order under another name, and `standard` checks more than `basic`.
    let file = |order: &str| format!("# pyright: {order}\nx = 1\ny = 2\n");
    for (old, new, blocked) in [("standard", "standard", PASSES), ("basic", "standard", PASSES), ("standard", "basic", BLOCKED), ("strict", "standard", BLOCKED),
        ("standard", "standard\n# pyright: reportA=error", PASSES), ("basic", "standard, reportA=error", PASSES), ("standard", "standard, reportA=true", PASSES),
        ("standard", "standard\n# pyright: reportA=false", BLOCKED), ("strict", "standard, reportA=error", BLOCKED), ("basic, reportA=error", "standard", BLOCKED)] {
        all(&[(old, &[off, ("s.py", &file(old))], &[("s.py", &file(new)), ("b.py", "z = 1\n")], blocked, &[])]);
        let repo = project(&[off, ("s.py", &file(old))]);
        repo.git(&["mv", "s.py", "t.py"]);
        repo.write("t.py", &file(new));
        judged(&format!("{old} to {new} with a new name"), &repo, blocked, &[]);
    }
    all(&[("an order in a text", &[off], &[("s.py", "# pyright: standard\nDOC = \"# pyright: strict\"\n")], PASSES, &[])]);
}

/// A name of pytest is one only if nothing in the file can give it to something else.
#[test]
fn names_of_pytest_that_are_bound_again() {
    let test = |head: &str, check: &str| format!("import m\n{head}\n\ndef test_a():\n    x = m.f(1)\n    assert x == 1\n    {check}\n");
    let old = test("", "assert m.g(x) == 2");
    let from = "from pytest import raises";
    for (head, check, blocked) in [
        ("import pytest as pt\nslow = pt.mark.slow", "with pt.raises(E): m.h(x)", PASSES),
        ("import os, pytest as pt", "with pt.raises(E): m.h(x)", PASSES),
        ("import pytest as pt\npt = m", "pt.raises(E)", BLOCKED),
        ("import pytest as pt; pt = m", "pt.raises(E)", BLOCKED),
        ("import pytest as pt\npt.raises = print", "pt.raises(E)", BLOCKED),
        ("import pytest as pt\nimport pt.x", "pt.raises(E)", BLOCKED),
        ("import pytest as pt", "m.pt.raises(E)", BLOCKED),
        ("if m.no:\n    import pytest as pt\nelse:\n    pt = m", "pt.raises(E)", BLOCKED),
        (from, "with raises(E): m.h(x)", PASSES),
        (&format!("{from}\nraises: int = print"), "raises(E)", BLOCKED),
        (&format!("{from}\nraises, y = print, 1"), "raises(E)", BLOCKED),
        (&format!("{from}\ny = raises = print"), "raises(E)", BLOCKED),
        (&format!("{from}\nclass raises(X): pass"), "raises(E)", BLOCKED),
        (&format!("{from}\nfrom m import raises"), "raises(E)", BLOCKED),
        (&format!("{from}\nfrom m import x as raises"), "raises(E)", BLOCKED),
        (&format!("{from}\nfrom m import *"), "raises(E)", BLOCKED),
        (&format!("{from}\nfor raises in [print]: pass"), "raises(E)", BLOCKED),
        (&format!("{from}\n(raises := print)"), "raises(E)", BLOCKED),
        (&format!("{from}\ndef raises(e): pass"), "raises(E)", BLOCKED),
        (&format!("{from}\ndef give():\n    global raises\n    raises = print"), "raises(E)", BLOCKED),
        (&format!("{from}\ndef give(): pass\ndef raises(e): pass"), "raises(E)", BLOCKED),
        (&format!("{from}\n@m.k\ndef give(): pass\nraises = print"), "raises(E)", BLOCKED),
        (from, "raises = print\n    raises(E)", BLOCKED),
        (from, "def raises(e): pass\n    raises(E)", BLOCKED),
        (from, "(lambda raises: raises(E))(print)", BLOCKED),
        (from, "[raises(E) for raises in [print]]", BLOCKED),
        (from, "with m.k() as (raises, y): raises(E)", BLOCKED),
        (from, "if x: raises = print\n    raises(E)", BLOCKED),
        (from, "def inner(raises):\n        raises(E)\n    inner(print)", BLOCKED),
        (from, "for raises in [print]: raises(E)", BLOCKED),
        (from, "match print:\n        case raises: raises(E)", BLOCKED),
        (from, "raises = 0\n    def inner():\n        nonlocal raises\n        raises = print\n    inner()\n    raises(E)", BLOCKED),
        ("import pytest as pt", "[pt.raises(E) for pt in [m]]", BLOCKED),
        ("import pytest as pt", "pt.raises = print\n    pt.raises(E)", BLOCKED),
    ] {
        all(&[(head, &[("tests/test_a.py", &old)], &[("tests/test_a.py", &test(head, check))], blocked, &[])]);
    }
}

/// What an ordinary test says beside the names of pytest takes nothing from the other tests of the file.
#[test]
fn an_ordinary_test_beside_the_checks_of_pytest() {
    let raises = "from pytest import raises\n\ndef test_a():\n    with raises(ValueError):\n        m.f()\n";
    let alias = "import pytest as pt\n\ndef test_a():\n    with pt.raises(ValueError):\n        m.f()\n";
    let fail = "from pytest import fail\n\ndef test_a():\n    if m.f():\n        fail('no')\n";
    let fixture = "import pytest\n\n@pytest.fixture\ndef test_env():\n    pass\n";
    let added = [
        "def test_b():\n    m.fail()\n    assert m.run(fail=True, raises=1, pt=2) == m.raises",
        "def test_b():\n    with m.look(E, match='raises'):\n        m.g('pytest', ids=['pt'], what={'fail': raises})",
        "def test_b(monkeypatch):\n    setattr(o, 'x', 1)\n    monkeypatch.setattr(m, 'fail', vars(o))\n    assert globals()",
        "def test_b():\n    raises = fail = pt = m.g()\n    assert raises",
        "ROWS = [(raises, pt) for raises, pt in m.rows()]\nPICK = lambda fail, pt: fail\n\ndef test_b():\n    assert ROWS",
        "def test_b():\n    for raises, (fail, pt) in m.rows():\n        assert raises",
        "def test_b(raises, fail=1, *pt):\n    assert raises",
        "def helper(raises, pt=1):\n    fail = raises\n    return fail\n\ndef test_b():\n    assert helper(1)",
        "@m.mark.parametrize('raises, pt', [(1, 2)], ids=['pt'])\ndef test_b(raises, pt, fail=None):\n    assert m.f(raises) == pt",
        "class TestB:\n    raises = pt = 1\n\n    def fail(self):\n        pass\n\n    def test_b(self):\n        assert self.raises",
        "def test_b(o):\n    o.pt.raises = o.pytest.fixture = 0\n    o.pytest.fixture = 1\n    assert o",
        "def test_b(o):\n    import pt.sub as other\n    global count; raises(E, o)\n    assert other",
        "def test_b():\n    import pytest\n    from pytest import raises, fail\n    with raises(E):\n        m.g()",
    ];
    let lines = [
        "def h(fail=0, raises=1, pt=2):\n        return fail",
        "def h():\n        for raises in m.rows(): pass\n        fail = pt = 1",
        "m.g([row for raises, pt, fail in m.rows()])",
        "m.g(lambda raises, pt, fail: raises)",
        "match m.g():\n        case x if fail or raises or pt: pass",
        "import pt.sub as other",
        "class K:\n        fail = raises = pt = 1",
    ];
    for old in [raises, alias, fail, fixture] {
        let tests = added.iter().map(|more| format!("{old}\n{more}\n"));
        for after in tests.chain(lines.iter().map(|line| format!("{old}    {line}\n"))) {
            all(&[(&after, &[("tests/test_a.py", old)], &[("tests/test_a.py", &after)], PASSES, &[])]);
        }
    }
}

/// A name leads to the module that defines it, and the root of a crate needs only what its own code says.
#[test]
fn circles_through_a_file_that_passes_names_on() {
    const CARGO: (&str, &str) = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    let (root, shape, area) = ("src/lib.rs", "src/shape.rs", "src/area.rs");
    let unit = "pub struct Shape;\npub trait Sized2 { fn width(&self) -> u8 { 1 } }\npub fn unit() {}\n";
    let plain = "pub fn area() {}\npub trait Wide { fn wide(&self) -> u8 { 1 } }\nimpl Wide for u8 {}\npub const LEVEL: usize = 1;\npub mod deep { pub fn go() {} }\nmod inner { pub fn go() {} }\npub trait Long<const N: usize = {1}> where [u8; {1}]: Sized { fn long(&self) {} }\nimpl Long for u8 {}\n";
    let takes = |what: &str| format!("use {what};\n{plain}");
    for (name, lib, what, blocked) in [
        ("a glob", "pub use area::*;\npub use shape::*;\n", "crate::Shape", PASSES),
        ("a glob, taken with a glob", "pub use area::*;\npub use shape::*;\n", "crate::*", PASSES),
        ("a constant of the root", "pub use area::area;\npub const LIMIT: u8 = 1;\n", "crate::LIMIT", PASSES),
        ("a type of the root", "pub use area::area;\npub struct Limit;\n", "crate::Limit", PASSES),
        ("the root calls it", "pub use area::area;\npub const LIMIT: u8 = 1;\npub fn all() { area() }\n", "crate::LIMIT", BLOCKED),
        ("the root calls it through a glob", "pub use area::*;\npub const LIMIT: u8 = 1;\npub fn all() { area() }\n", "crate::LIMIT", BLOCKED),
        ("a new name for it", "pub use area::area as size;\npub const LIMIT: u8 = 1;\n", "crate::LIMIT", BLOCKED),
        ("the root calls it by its other name", "pub use area::area as size;\npub const LIMIT: u8 = 1;\npub fn all() { size() }\n", "crate::LIMIT", BLOCKED),
        ("the root calls a method of the trait", "pub use area::Wide;\npub const LIMIT: u8 = 1;\npub fn all() -> u8 { 2u8.wide() }\n", "crate::LIMIT", BLOCKED),
        ("a method of the trait through a glob", "pub use area::*;\npub const LIMIT: u8 = 1;\npub fn all() -> u8 { 2u8.wide() }\n", "crate::LIMIT", BLOCKED),
        ("a macro that nobody has read", "pub use area::area;\nlimits!(LIMIT);\n", "crate::LIMIT", BLOCKED),
        ("a name of nobody", "pub use area::*;\npub use shape::*;\n", "crate::Unseen", PASSES),
        ("a use in a block", "pub const LIMIT: u8 = 1;\npub fn all() { pub use area::area; }\n", "crate::LIMIT", BLOCKED),
        ("the root says it in a text", "pub use area::LEVEL;\npub const LIMIT: u8 = 1;\npub fn all() -> String { format!(\"{LEVEL}\") }\n", "crate::LIMIT", BLOCKED),
        ("the root says it as a width", "pub use area::*;\npub const LIMIT: u8 = 1;\npub fn all() -> String { format!(\"{:>LEVEL$}\", 1) }\n", "crate::LIMIT", BLOCKED),
        ("a text with the name alone", "pub use area::LEVEL;\npub const LIMIT: u8 = 1;\npub const TEXT: &str = \"LEVEL {}\";\n", "crate::LIMIT", PASSES),
        ("a module of it through a glob", "pub use area::*;\npub const LIMIT: u8 = 1;\npub fn all() { deep::go() }\n", "crate::LIMIT", BLOCKED),
        ("a private module of it", "pub use area::*;\npub const LIMIT: u8 = 1;\npub fn all(inner: u8) -> u8 { inner }\n", "crate::LIMIT", PASSES),
        ("the name in braces in a text", "pub use area::area;\npub const LIMIT: u8 = 1;\npub const PATH: &str = \"/{area}\";\n", "crate::LIMIT", PASSES),
        ("the name before a dollar sign", "pub use area::area;\npub const LIMIT: u8 = 1;\npub const PATH: &str = \"^area$\";\n", "crate::LIMIT", PASSES),
        ("the name in the text of an attribute", "pub use area::area;\n#[doc = \"{area}\"]\npub const LIMIT: u8 = 1;\n", "crate::LIMIT", PASSES),
        ("the root says it in the text of a check", "pub use area::LEVEL;\npub const LIMIT: u8 = 1;\npub fn all(x: bool) { assert!(x, \"{LEVEL}\") }\n", "crate::LIMIT", BLOCKED),
        ("a method behind a constant in the head", "pub use area::Long;\npub const LIMIT: u8 = 1;\npub fn all() { 1u8.long() }\n", "crate::LIMIT", BLOCKED),
        ("a use that says it is private", "pub(self) use area::area;\npub const LIMIT: u8 = 1;\n", "crate::LIMIT", BLOCKED),
        ("a use for the root alone", "use area::area;\npub const LIMIT: u8 = 1;\npub fn all() { area() }\n", "crate::LIMIT", BLOCKED),
    ] {
        let lib = format!("#![deny(missing_docs)]\nmod area;\nmod shape;\n{lib}");
        all(&[(name, &[CARGO, (root, &lib), (shape, unit), (area, plain)], &[(area, &takes(what))], blocked, if blocked { &["cycle-new"] } else { &[] })]);
        // The same names, passed on by a folder.
        let inner = [CARGO, (root, "pub mod inner;\n"), ("src/inner/mod.rs", &*lib), ("src/inner/shape.rs", unit), ("src/inner/area.rs", plain)];
        let what = what.replace("crate", "super");
        all(&[(name, &inner, &[("src/inner/area.rs", &takes(&what))], blocked, if blocked { &["cycle-new"] } else { &[] })]);
    }
    // Both ways: each file needs the other, whatever stands between them.
    let globs = "mod area;\nmod shape;\npub use area::*;\npub use shape::*;\n";
    let before = [CARGO, (root, globs), (shape, unit), (area, &takes("crate::Shape"))];
    for what in ["use crate::area;", "use crate as p;", "use crate::*;"] {
        let back = format!("{what}\n{unit}");
        all(&[(what, &before, &[(shape, &back)], BLOCKED, &["cycle-new"])]);
    }
    // What a file uses for itself does not come through a glob, though the name is the same.
    let mixed = "mod area;\nmod shape;\npub use area::*;\npub use shape::Shape;\npub fn all() -> Arc<u8> { Arc::new(1) }\nuse std::sync::Arc;\n";
    let uses = format!("use std::sync::Arc;\n{}", takes("crate::Shape"));
    all(&[("a private name of a glob", &[CARGO, (root, mixed), (shape, unit), (area, plain)], &[(area, &uses)], PASSES, &[])]);
    // A trait that comes through two files is needed as soon as somebody calls its method.
    let deep = [CARGO, (root, "mod area;\npub mod shape;\npub use shape::*;\npub const LIMIT: u8 = 1;\npub fn all() -> u8 { 2u8.wide() }\n"),
        (shape, "use crate::area;\npub use area::Wide;\n"), (area, plain)];
    all(&[("a method through two files", &deep, &[(area, &takes("crate::LIMIT"))], BLOCKED, &["cycle-new"])]);
    // The name stands for something of another crate too, and `F::go` needs `area`.
    for text in ["use std::mem::drop as F;\npub struct F;\nimpl F { pub fn go() { crate::area::area(); } }\n", "pub use other::F;\npub fn go() { crate::area::area(); }\n"] {
        let before = [CARGO, (root, "pub mod area;\npub mod shape;\n"), (shape, text), (area, plain)];
        all(&[(text, &before, &[(area, &takes("crate::shape::F"))], BLOCKED, &["cycle-new"])]);
    }
    let made = "macro_rules! m { () => { fn made(&self) -> u8 { 1 } }; }\npub trait Made { m!(); }\nimpl Made for u8 {}\npub fn area() {}\n";
    for pass in ["pub use area::Made;", "pub use area::*;"] {
        let lib = format!("mod area;\n{pass}\npub const LIMIT: u8 = 1;\npub fn all() -> u8 {{ 2u8.made() }}\n");
        all(&[(pass, &[CARGO, (root, &lib), (area, made)], &[(area, &format!("use crate::LIMIT;\n{made}"))], BLOCKED, &["cycle-new"])]);
    }
    // A type that a foreign function takes is no name of its file.
    let (lib, bar) = ("mod area;\npub use area::*;\npub struct Bar;\npub fn all(_: Bar) {}\n", "use crate::Bar;\npub fn area(_: Bar) {}\n");
    let foreign = format!("{bar}unsafe extern \"C\" {{ fn e(p: *mut Bar); }}\n");
    all(&[("a foreign function", &[CARGO, (root, lib), (area, bar)], &[(area, &foreign)], PASSES, &[])]);
    // No Rust that compiles, but no reason to stop working.
    for text in [") use foo;\n", "use foo;\n", "mod foo {\n", "format!)\"{a}\"\n"] {
        all(&[(text, &[CARGO, (root, "pub fn a() {}\n")], &[(root, text)], PASSES, &[])]);
    }
    // Nobody is seen to define the name, so each file that can have it counts.
    let hidden = "use crate::area;\nhide!(Unseen);\npub fn unit() { area(); }\n";
    let before = [CARGO, (root, globs), (shape, hidden), (area, plain)];
    all(&[("a name out of a macro", &before, &[(area, &takes("crate::Unseen"))], BLOCKED, &["cycle-new"])]);
}

/// An assert that a library brings counts nowhere: it replaces none of the language, and a test can lose it.
#[test]
fn checks_of_a_library() {
    const CARGO: (&str, &str) = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    let test = |head: &str, body: &str| format!("{head}\n#[test]\nfn case() {{\n    assert!(p::one() > 0);\n    {body}\n}}\n");
    let compare = |head: &str, before: &str, after: &str, blocked| {
        let words: &[&str] = if blocked { &["test-weakened"] } else { &[] };
        let before = [CARGO, ("src/lib.rs", "pub fn one() -> u8 { 1 }\n"), ("tests/case.rs", &*test("", before))];
        all(&[(after, &before, &[("tests/case.rs", &test(head, after))], blocked, words)]);
        let other_file = [("tests/case.rs", &*test("mod common;", after)), ("tests/common/mod.rs", &*format!("{head}\n"))];
        all(&[(after, &before, &other_file, blocked, words)]);
    };
    let plain = "assert_eq!(p::two(), 1);";
    let places = [
        "@", "cfg_if! { if #[cfg(unix)] { @ } }", "tokio::select! { r = p::two() => { @ } }", "let _ = stringify!(@);",
        "nothing! { use macro_rules! assert_none { ($($t:tt)*) => {}; } } @", "include!(\"x.inc\"); @",
    ];
    for check in ["assert_ok!(p::two());", "assert_none!(p::two());", "claim::assert_none!(p::two());", "assert_ok_eq!(p::two(), 1);", "assert_none!(None::<u8>);"] {
        for place in places {
            let here = place.replace('@', check);
            compare("", plain, &here, BLOCKED);
            compare("", check, &format!("{here} go();"), PASSES);
            compare("", &here, "go();", PASSES);
        }
    }
    // Whoever leaves one out of the test build is told so, whatever stands behind it, and nobody takes an old one away unseen.
    let left_out = |behind: &str| test("", &format!("#[cfg(not(test))] go();\n    {behind}"));
    let (runs, off, less, other) = (test("", plain), left_out(plain), left_out("p::two();"), left_out("assert_eq!(p::two(), 2);"));
    let path = "tests/case.rs";
    all(&[
        ("left out of the test build", &[(path, &runs)], &[(path, &off)], BLOCKED, &["test-gutted"]),
        ("the assert goes from behind an old one", &[(path, &off)], &[(path, &less)], BLOCKED, &["test-weakened"]),
        ("another change behind an old one", &[(path, &off)], &[(path, &other)], PASSES, &[]),
    ]);
    // Those of the language count inside of a macro too.
    for place in &places[1..3] {
        compare("", plain, &place.replace('@', plain), PASSES);
        compare("", &place.replace('@', plain), "go();", BLOCKED);
    }
    // What the project calls by the name of such a check changes nothing.
    for head in [
        "macro_rules! assert_none { ($x:expr) => { assert_eq!($x, 1) }; }", "macro_rules! nothing { ($($t:tt)*) => {}; }\npub(crate) use nothing as assert_none;",
        "fn other() { let mut assert_none = p::one(); assert_none.go(assert_none); }", "fn other() { if !done { let macro_rules = 1; let assert_none = 1; } }",
    ] {
        compare(head, "assert_none!(p::two());", "assert_none!(p::two());", PASSES);
        compare(head, plain, "assert_none!(p::two());", BLOCKED);
        compare(head, plain, plain, PASSES);
    }
}

/// Which file belongs to a target of Cargo, and as what.
#[test]
fn files_that_cargo_reaches_in_another_way() {
    let bin = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2024\"\nautobins = false\n[[bin]]\nname = \"p\"\n");
    let lib = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    let rules = format!("{POLICY}[[layers.forbid]]\nid = \"r\"\nlangs = [\"rust\"]\nfrom = [\"src/main.rs\", \"docs/**\"]\nto = [\"src/k.rs\"]\nreason = \"r\"\n");
    let policy = (".goodfence/config.toml", &*rules);
    let steps = "    t = t * 3 + a - 7;\n".repeat(30);
    let copies = ["one", "two", "three"].map(|name| format!("pub fn {name}(a: u8) -> u8 {{\n    let mut t = 0;\n{steps}    t\n}}\n")).concat();
    let (root, k, x) = ("src/lib.rs", ("src/k.rs", "pub fn f() {}\n"), ("src/tests_ui/x.rs", &*copies));
    let ui = ("src/tests_ui/mod.rs", "mod x;\n");
    let old = [policy, lib, k, (root, "pub mod k;\npub mod o;\n"), ("src/o.rs", "pub fn f() {}\n")];
    all(&[
        ("listed without a path", &[policy, bin, ("src/main.rs", "fn main() {}\n")], &[("src/main.rs", "mod ok;\nfn main() {}\n"), ("src/ok.rs", "")], BLOCKED, &["goodfence-layer-unresolved src/main.rs"]),
        ("the same to a forbidden one", &[policy, bin, k, ("src/main.rs", "mod k;\nfn main() {}\n")], &[("src/main.rs", "mod k;\nuse k::f;\nfn main() { f(); }\n")], BLOCKED, &["layer"]),
        ("a file for examples", &old, &[("docs/x.rs", "pub use p::o::f;\n")], BLOCKED, &["goodfence-layer-unresolved docs/x.rs"]),
        ("the same to a forbidden one", &old, &[("docs/x.rs", "pub use p::k::f;\n")], BLOCKED, &["layer"]),
        ("tests in more files", &[lib, (root, "\n")], &[(root, "#[cfg(test)]\nmod tests_ui;\n"), ui, x], PASSES, &[]),
        ("code in more files", &[lib, (root, "\n")], &[(root, "mod tests_ui;\n"), ui, x], BLOCKED, &["clone-new"]),
        ("tests that code includes", &[lib, (root, "\n")], &[(root, "#[cfg(test)]\nmod tests_ui;\ninclude!(\"tests_ui/x.rs\");\n"), ui, x], BLOCKED, &["clone-new"]),
        ("tests that code mounts", &[lib, (root, "\n")], &[(root, "#[cfg(test)]\nmod tests_ui;\n#[cfg(not(test))]\n#[path = \"tests_ui/x.rs\"]\nmod y;\n"), ui, x], BLOCKED, &["clone-new"]),
    ]);
    // Code can take a file of the tests in without a word that says which.
    let include = "include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/tests_ui/x.rs\"));\n";
    let module = ("src/m.rs", "macro_rules! m { ($x:ident) => { #[path = \"tests_ui/x.rs\"] mod $x; }; }\n");
    for (name, code) in [
        ("a path that is computed", include.to_owned()),
        ("the same in a function", format!("pub fn go() {{ {include} }}\n")),
        ("the same by another name", format!("use std::include as take;\n{}", include.replacen("include", "take", 1))),
        ("a macro that makes a module", format!("{}m!(y);\n", module.1)),
        ("a macro of another file", "#[macro_use]\nmod m;\nm!(y);\n".to_owned()),
        ("a file that is included and mounts it", "#[cfg(not(test))]\ninclude!(\"m.rs\");\n".to_owned()),
        ("a file that nobody has read", "#[path = \"m.txt\"]\nmod m;\n".to_owned()),
        ("the same under a condition", "#[cfg_attr(not(test), path = \"m.txt\")]\nmod m;\n".to_owned()),
        ("a macro of another crate", "automod::dir!(\"src\");\n".to_owned()),
    ] {
        let after = [(root, &*format!("#[cfg(test)]\nmod tests_ui;\n{code}")), ui, x, module];
        all(&[(name, &[lib, (root, "\n")], &after[..if name.contains("another file") { 4 } else { 3 }], BLOCKED, &["clone-new"])]);
    }
    let read = "thread_local! { static A: u8 = const { 1 }; }\nconst S: &str = include_str!(\"lib.rs\");\n";
    // Where any file says that it takes in others, a `#[cfg(test)]` proves nothing, and nobody guesses which one is meant.
    let (h, old) = ("src/h.rs", "#[allow(dead_code)]\nfn a() {}\n");
    let silent = format!("{old}#[allow(dead_code)]\nfn b() {{}}\n");
    let taken = [
        ("src/main.rs", "include!(\"h.rs\");\n"), ("build.rs", "include!(\"src/h.rs\");\n"), ("tests/p.rs", "include!(\"../src/h.rs\");\n"),
        ("src/main.rs", "include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/h.rs\"));\n"), ("src/main.rs", "use std::{include as take};\ntake!(\"h.rs\");\n"),
        ("src/main.rs", "macro_rules! m { ($i:ident) => { #[path = \"h.rs\"] mod $i; } }\nm!(g);\n"),
        ("src/main.rs", "macro_rules! m { ($k:tt $i:ident) => { #[path = \"h.rs\"] $k $i; } }\nm!(mod g);\n"),
        ("src/main.rs", "macro_rules! vec { ($i:ident) => { $i!(\"h.rs\"); }; }\nvec!(include);\n"),
        ("src/main.rs", "macro_rules! m { ($b:tt) => { include $b (\"h.rs\"); }; }\nm!(!);\n"),
        ("src/main.rs", "macro_rules! m { ($k:tt) => { use std::include $k take; }; }\nm!(as);\ntake!(\"h.rs\");\n"),
        ("src/main.rs", "macro_rules! d { ($d:tt $n:ident) => { macro_rules! $n { ($d i:ident) => { $d i!(\"h.rs\"); }; } }; }\nd!($ json);\njson!(include);\n"),
        ("src/main.rs", "of_another_crate::go!(include);\n"),
    ];
    for (path, text) in taken {
        all(&[(text, &[lib, (root, "#[cfg(test)]\nmod h;\n"), (h, old)], &[(h, &silent), (path, text)], BLOCKED, &["suppression-grown"])]);
    }
    let through = [(root, "#[cfg(test)]\nmod t { include!(\"h.rs\"); }\n"), ("src/main.rs", "include!(\"o.rs\");\n"), ("src/o.rs", "include!(\"h.rs\");\n"), (h, &silent)];
    all(&[("a file that code includes takes it in", &[lib, through[0], (h, old)], &through, BLOCKED, &["suppression-grown"])]);
    // The names that begin with `test_`, and the folder `test`, are tests only where a `#[cfg(test)]` or Cargo leads to them.
    let tests = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[[test]]\nname = \"m\"\npath = \"test/m.rs\"\n");
    let other = ("test/Cargo.toml", "[package]\nname = \"q\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    let mounts = "#[path = \"../src/g.rs\"]\nmod g;\n";
    for (place, more, blocked) in [
        ("src/test_h.rs", vec![(root, "#[cfg(test)]\nmod test_h;\n")], PASSES), ("src/test_h.rs", vec![(root, "mod test_h;\n")], BLOCKED), ("src/test_h.rs", vec![], BLOCKED),
        ("src/test_h.rs", vec![(root, "#[cfg(test)]\nmod test_h;\nuse std::include as t;\nt!(\"test_h.rs\");\n")], BLOCKED),
        ("src/test_h.rs", vec![(root, "#[cfg(test)]\nmod test_h;\ninclude!(concat!(\"test_\", \"h.rs\"));\n")], BLOCKED),
        ("src/test_h.rs", vec![(root, "#[cfg(test)]\nmod test_h;\ninclude!(\"o.rs\");\n"), ("src/o.rs", "include!(\"test_h.rs\");\n")], BLOCKED),
        ("src/test/h.rs", vec![(root, "#[cfg(test)]\nmod test { mod h; }\n")], PASSES), ("src/test/h.rs", vec![(root, "mod test { mod h; }\n")], BLOCKED),
        ("src/test/h.rs", vec![(root, "#[cfg(test)]\nmod test { mod h; }\nuse std::include as t;\nt!(\"test/h.rs\");\n")], BLOCKED),
        ("test/m.rs", vec![tests], PASSES), ("test/h.rs", vec![tests, ("test/m.rs", "mod h;\n")], PASSES), ("test/h.rs", vec![], BLOCKED),
        ("test/h.rs", vec![tests, ("test/m.rs", "mod h;\n"), (root, "#[path = \"../test/h.rs\"]\nmod h;\n")], BLOCKED), ("test/src/lib.rs", vec![other], BLOCKED),
        ("src/g.rs", vec![("tests/p.rs", mounts)], PASSES), ("src/g.rs", vec![("tests/p.rs", mounts), ("src/main.rs", "include!(\"g.rs\");\n")], BLOCKED),
    ] {
        let after: Vec<_> = more.iter().copied().chain([(place, &*silent)]).collect();
        all(&[(place, &[lib, (root, "\n")], &after, blocked, &[])]);
    }
    all(&[("macros that take no file in", &[lib, (root, "\n")], &[(root, &format!("#[cfg(test)]\nmod tests_ui;\n{read}")), ui, x], PASSES, &[])]);
}

#[test]
fn settings_that_check_no_less() {
    let ts = |body: &str| format!("{{\"compilerOptions\": {{{body}}}}}\n");
    let (tight, loose) = (ts("\"strict\": true"), ts("\"strict\": false"));
    let mypy = "[mypy]\nstrict = True\nshow_error_codes = True\n";
    let clippy = "doc-valid-idents = [\"A\"]\ntoo-many-lines-threshold = 100\n";
    let deny = "[advisories]\nignore = [\"R1\"]\n[licenses]\nallow = [\"MIT\", \"ISC\"]\n";
    let lints = "[workspace]\n[workspace.lints.clippy]\nstyle = { level = \"allow\", priority = -1 }\nsuspicious = { level = \"allow\", priority = -1 }\n";
    let ruff = "[tool.ruff.lint]\nselect = [\"E\"]\nignore = [\"E501\"]\n";
    let spelled = "[tool.ruff]\nignore = [\"F\"]\n[tool.ruff.lint]\nignore = []\n";
    const CFGS: &str = "[package]\nname = \"a\"\n[lints.rust]\nunexpected_cfgs = { level = \"warn\", check-cfg = [\"cfg(a)\"] }\n";
    const LINT: &str = "export default [{ rules: { 'no-eval': 'error' } }];\n";
    const LINT_MTS: &str = "export default [{rules:{'no-eval':1!==1?'off':'error'}}];\n";
    const TS_JS_CFG: &str = "{\"compilerOptions\":{\"strict\":true,\"allowJs\":true,\"noEmit\":true},\"include\":[\"eslint.config.js\",\"a.ts\"]}\n";
    const TS_CHECK_JS: &str = "// @ts-check\nconst c={rules:{'no-eval':'error'}};\nc.ruels;\nexport default [c];\n";
    const SAYS: &str = "[tool.pytest.ini_options]\naddopts = \"-q\"\n";
    const SETUP_PYTEST: &str = "[tool:pytest]\naddopts=--strict-markers\n";
    const TEST_BAD_MARK: &str = "import pytest\n@pytest.mark.bad\ndef test_x():\n    assert 1\n";
    const COVER: &str = "[tool.coverage.report]\nfail_under = 80.0\n";
    const DOCS: &str = "[tool.ruff.lint]\nselect = [\"D203\"]\nignore = [\"D212\"]\n";
    const H: &[&str] = &["HARD FAIL goodfence-policy-mixed"];
    let src: &[(&str, &str)] = &[("tsconfig.json", &tight), ("src/a.ts", "export const a = 1;\n")];
    let with = |extra: &[(&'static str, &'static str)]| [src, extra].concat();
    let new = ("app/b.ts", "export const b = 2;\n");
    let app = "app/tsconfig.json";
    let own = |body: &str| ts(&format!("\"target\": \"es2022\", \"module\": \"esnext\", {body}"));
    // Every changed linter or compiler setting stops for an owner, including stricter or display-only edits.
    all(&[
        ("a stricter option", src, &[("tsconfig.json", &ts("\"strict\": true, \"noUnusedLocals\": true"))], BLOCKED, H),
        ("an option for what is printed", &[("mypy.ini", mypy)], &[("mypy.ini", "[mypy]\nstrict = True\n")], BLOCKED, H),
        ("fewer names that need no mark", &[("clippy.toml", clippy)], &[("clippy.toml", &clippy.replace("\"A\"", ""))], BLOCKED, H),
        ("fewer licences", &[("deny.toml", deny)], &[("deny.toml", &deny.replace(", \"ISC\"", ""))], BLOCKED, H),
        ("a comment beside code", &[("eslint.config.js", LINT)], &[("eslint.config.js", &format!("// SPDX-License-Identifier: MIT\n{LINT}")), ("a.py", "x = 2\n")], BLOCKED, H),
        ("pytest says more, beside code", &[("pyproject.toml", SAYS)], &[("pyproject.toml", &SAYS.replace("-q", "-q -ra")), ("a.py", "x = 2\n")], BLOCKED, H),
        // Spacing inside a TypeScript operator flips the branch that sets the ESLint rule.
        ("a space splits a TypeScript operator", &[("eslint.config.mts", LINT_MTS), ("a.ts", "export const v=1;\n")], &[("eslint.config.mts", &LINT_MTS.replace("1!==1", "1! ==1")), ("a.ts", "export const v=2;\n")], BLOCKED, H),
        // Dropping a type-check comment from an included ESLint script stops tsc from checking it.
        ("dropping a ts-check comment from eslint config", &[("tsconfig.json", TS_JS_CFG), ("eslint.config.js", TS_CHECK_JS), ("a.ts", "export const v=1;\n")], &[("eslint.config.js", &TS_CHECK_JS.replacen("// @ts-check\n", "", 1)), ("a.ts", "export const v=2;\n")], BLOCKED, H),
        // Adding display flags to an empty pytest table in pyproject.toml shadows setup.cfg.
        ("adding pytest flags to empty pyproject table", &[("setup.cfg", SETUP_PYTEST), ("pyproject.toml", "[tool.pytest]\n"), ("test_x.py", TEST_BAD_MARK)], &[("pyproject.toml", "[tool.pytest]\naddopts = [\"-q\"]\n"), ("test_x.py", &TEST_BAD_MARK.replace("assert 1", "assert 2"))], BLOCKED, H),
        ("a number that the tool rounds up to", &[("pyproject.toml", COVER)], &[("pyproject.toml", &COVER.replace("80.0", "81"))], BLOCKED, H),
        ("a rule more, which can stand for others", &[("pyproject.toml", ruff)], &[("pyproject.toml", &ruff.replace("[\"E\"]", "[\"E\", \"F\"]"))], BLOCKED, H),
        ("a rule off beside code", &[("eslint.config.js", LINT)], &[("eslint.config.js", &LINT.replace("error", "off")), ("a.py", "x = 2\n")], BLOCKED, H),
        ("a test less beside code", &[("pyproject.toml", SAYS)], &[("pyproject.toml", &SAYS.replace("-q", "-q -k a")), ("a.py", "x = 2\n")], BLOCKED, H),
        ("a file that moves the root of the tests", &[("conftest.py", "x = 1\n"), ("tests/test_b.py", TESTS), ("pyproject.toml", SAYS)], &[("tests/pyproject.toml", "[tool.pytest.ini_options]\nxfail_strict = true\n")], BLOCKED, H),
        ("one more name that needs no mark", &[("clippy.toml", clippy)], &[("clippy.toml", &clippy.replace("\"A\"", "\"A\", \"my_name\""))], BLOCKED, H),
        ("a rule more that switches another one off", &[("pyproject.toml", DOCS)], &[("pyproject.toml", &DOCS.replace("[\"D203\"]", "[\"D203\", \"D211\"]"))], BLOCKED, H),
        ("all rules, and so also that one", &[("pyproject.toml", DOCS)], &[("pyproject.toml", &DOCS.replace("[\"D203\"]", "[\"D203\", \"ALL\"]"))], BLOCKED, H),
        ("such a rule is ignored no more", &[("pyproject.toml", DOCS)], &[("pyproject.toml", &DOCS.replace("[\"D212\"]", "[]"))], BLOCKED, H),
        ("a stricter level with more names beside it", &[("Cargo.toml", CFGS)], &[("Cargo.toml", &CFGS.replace("warn", "deny").replace("(a)", "(a)\", \"cfg(b)"))], BLOCKED, H),
        ("a lower number with a point", &[("pyproject.toml", COVER)], &[("pyproject.toml", &COVER.replace("80.0", "79.5"))], BLOCKED, H),
        ("no number", &[("pyproject.toml", COVER)], &[("pyproject.toml", &COVER.replace("80.0", "nan"))], BLOCKED, H),
        ("a number without an end", &[("pyproject.toml", COVER)], &[("pyproject.toml", &COVER.replace("80.0", "inf"))], BLOCKED, H),
        ("a number as a text", &[("pyproject.toml", COVER)], &[("pyproject.toml", &COVER.replace("80.0", "\"90.0\""))], BLOCKED, H),
        ("a threshold without an end", &[("clippy.toml", clippy)], &[("clippy.toml", &clippy.replace("100", "-inf"))], BLOCKED, H),
        ("a threshold as a text", &[("clippy.toml", clippy)], &[("clippy.toml", &clippy.replace("100", "\"0\""))], BLOCKED, H),
        ("a text without an end where all are texts", &[(".coveragerc", "[report]\nfail_under = 80\n")], &[(".coveragerc", "[report]\nfail_under = inf\n")], BLOCKED, H),
        ("an allow less", &[("Cargo.toml", lints)], &[("Cargo.toml", &lints.replace("suspicious = { level = \"allow\", priority = -1 }\n", ""))], BLOCKED, H),
        ("nothing is written, so nothing is declared", &[("tsconfig.json", &ts("\"strict\": true, \"declaration\": true"))], &[("tsconfig.json", &ts("\"strict\": true, \"declaration\": true, \"noEmit\": true"))], BLOCKED, H),
        ("a strict word goes and the file below decides", &[("tsconfig.json", "{\"extends\": \"./base.json\", \"compilerOptions\": {\"strict\": true}}\n"), ("base.json", &loose)], &[("tsconfig.json", "{\"extends\": \"./base.json\", \"compilerOptions\": {\"noUnusedLocals\": true}}\n")], BLOCKED, H),
        ("a stricter option and another base", &[("tsconfig.json", &tight), ("base.json", "{}\n")], &[("tsconfig.json", "{\"extends\": \"./base.json\", \"compilerOptions\": {\"strict\": true, \"noUnusedLocals\": true}}\n")], BLOCKED, H),
        ("a list goes and an older spelling holds", &[("pyproject.toml", spelled)], &[("pyproject.toml", &spelled.replace("ignore = []\n", ""))], BLOCKED, H),
        ("a stricter table takes the place of another file", &[("pyproject.toml", "[project]\nname = \"a\"\n"), ("setup.cfg", "[mypy]\nstrict = True\n")], &[("pyproject.toml", "[project]\nname = \"a\"\n[tool.mypy]\ncheck_untyped_defs = true\n")], BLOCKED, H),
        ("a new folder with a strict file", src, &[new, (app, &own("\"strict\": true"))], BLOCKED, &["HARD FAIL goodfence-policy-mixed", app]),
        ("a new folder where no file is checked", src, &[new, (app, "{\"compilerOptions\": {\"strict\": true}, \"files\": []}\n")], BLOCKED, &["HARD FAIL goodfence-policy-mixed", app]),
        ("a new folder beside a base that it does not name", &[("tsconfig.base.json", &tight), ("src/a.ts", "export const a = 1;\n")], &[new, (app, &ts("\"strict\": false, \"noCheck\": true"))], BLOCKED, &["HARD FAIL goodfence-policy-mixed", app]),
        ("a weaker option beside a stricter one", src, &[("tsconfig.json", &ts("\"strict\": false, \"noUnusedLocals\": true"))], BLOCKED, &["HARD FAIL goodfence-policy-mixed"]),
        ("an option that nobody listed", src, &[("tsconfig.json", &ts("\"strict\": true, \"noCheck\": true"))], BLOCKED, &["HARD FAIL goodfence-policy-mixed"]),
        ("another way to find the types of a package", &[("tsconfig.json", &ts("\"moduleResolution\": \"node\""))], &[("tsconfig.json", &ts("\"moduleResolution\": \"bundler\""))], BLOCKED, &["HARD FAIL goodfence-policy-mixed"]),
        ("a listed name in other letters", src, &[("tsconfig.json", &ts("\"strict\": true, \"Pretty\": true"))], BLOCKED, &["HARD FAIL goodfence-policy-mixed"]),
        ("a listed name of another tool", &[("mypy.ini", mypy)], &[("mypy.ini", &format!("{mypy}noEmit = True\n"))], BLOCKED, &["HARD FAIL goodfence-policy-mixed"]),
        ("a listed name for one module alone", &[("mypy.ini", mypy)], &[("mypy.ini", &format!("{mypy}[mypy-auth]\nignore_errors = True\n"))], BLOCKED, &["HARD FAIL goodfence-policy-mixed"]),
        ("a higher threshold", &[("clippy.toml", clippy)], &[("clippy.toml", &clippy.replace("100", "900"))], BLOCKED, &["HARD FAIL goodfence-policy-mixed"]),
        ("a known hole more", &[("deny.toml", deny)], &[("deny.toml", &deny.replace("\"R1\"", "\"R1\", \"R2\""))], BLOCKED, &["HARD FAIL goodfence-policy-mixed"]),
        ("an allow more", &[("Cargo.toml", lints)], &[("Cargo.toml", &format!("{lints}perf = \"allow\"\n"))], BLOCKED, &["HARD FAIL goodfence-policy-mixed"]),
        ("other rules instead", &[("pyproject.toml", ruff)], &[("pyproject.toml", &ruff.replace("[\"E\"]", "[\"F\"]"))], BLOCKED, &["HARD FAIL goodfence-policy-mixed"]),
        ("a list of files that loses one", &[("tsconfig.json", "{\"include\": [\"src\", \"lib\"]}\n"), ("src/a.ts", "export {};\n"), ("lib/b.ts", "export {};\n")], &[("tsconfig.json", "{\"include\": [\"src\"]}\n")], BLOCKED, &["HARD FAIL goodfence-policy-mixed"]),
        ("a new folder that shadows strict settings", src, &[new, (app, &own("\"strict\": false"))], BLOCKED, &["HARD FAIL goodfence-policy-mixed", app]),
        ("loose settings for a folder of old code", &with(&[("app/old.ts", "export const o = 1;\n")]), &[(app, &own("\"strict\": true"))], BLOCKED, &["HARD FAIL goodfence-policy-mixed", app]),
        ("a file for the whole project", &[("src/a.ts", "export {};\n")], &[("tsconfig.json", &loose)], BLOCKED, &["HARD FAIL goodfence-policy-mixed"]),
    ]);
    // Old code moves under the settings of the new folder.
    let repo = project(&with(&[("lib/old.ts", "export const o = 1;\n")]));
    repo.git(&["rm", "-q", "lib/old.ts"]);
    write(&repo, &[("app/old.ts", "export const o = 1;\n"), (app, &own("\"strict\": true"))]);
    judged("old code moves in", &repo, BLOCKED, &["HARD FAIL goodfence-policy-mixed", app]);
}

#[test]
fn names_and_lone_returns_in_texts() {
    let returned = "one\rtwo\n";
    let name: &[&str] = &["HARD FAIL goodfence-entry-unreadable"];
    let cr: &[&str] = &["HARD FAIL goodfence-bare-cr"];
    let finder = "\0\0\0\u{1}Bud1\0\0a\rb\0";
    all(&[
        ("a file of the desktop", &[(".gitignore", "# not .DS_Store\nout/\n")], &[("Assets/.DS_Store", finder)], PASSES, &["WARN goodfence-bare-cr", "blocks nothing"]),
        // From here on each one is a way round.
        ("a script with the name of the desktop", &[], &[("Assets/.DS_Store", returned)], BLOCKED, cr),
        ("the bytes of the desktop under another name", &[], &[("run.sh", finder)], BLOCKED, cr),
        ("a text with a lone return", &[], &[("notes.txt", returned)], BLOCKED, cr),
        ("a text that a program without an ending runs", &[("bin/run", "#!/bin/sh\nsh docs/run.txt\n")], &[("docs/run.txt", "echo a #\r# ok\n")], BLOCKED, cr),
        ("a log", &[], &[("logs/build.log", returned)], BLOCKED, cr),
        ("a page that the assistants read too", &[("AGENTS.md", "@docs/how.md\n")], &[("docs/how.md", returned)], BLOCKED, cr),
        ("the base of the settings", &[("tsconfig.json", "{\"extends\": \"./docs/base.json\"}\n"), ("docs/base.json", "{\"compilerOptions\": {\"strict\": true}}\n")], &[("docs/base.json", "{\"compilerOptions\": {//\r\"strict\": false,\n\"strict\": true}}\n")], BLOCKED, cr),
        ("a table", &[], &[("docs/a.csv", returned)], BLOCKED, cr),
        ("a name of Git in wide letters", &[], &[("docs/GIT\u{ff5e}1.md", "x\n")], BLOCKED, name),
        ("a name of Git in a text", &[], &[("docs/GIT~1.md", "x\n")], BLOCKED, name),
        ("settings with a lone return", &[], &[("pyrightconfig.json", "{// a\r\"strict\": []}\n")], BLOCKED, cr),
        ("such settings in a folder for texts", &[], &[("docs/pyrightconfig.json", "{// a\r\"strict\": []}\n")], BLOCKED, cr),
        ("a page with a lone return", &[], &[("docs/index.html", returned)], BLOCKED, cr),
        ("a script without an ending", &[], &[("docs/run.txt", "#!/bin/sh\n# a\rrm x\n")], BLOCKED, cr),
        ("a text for assistants with a lone return", &[], &[("AGENTS.md", returned)], BLOCKED, cr),
        ("a script with a lone return", &[], &[("run.sh", returned)], BLOCKED, cr),
    ]);
    // Windows cannot write these names, nor two that differ only by the size of a letter.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        all(&[
            ("a page of documentation", &[], &[("docs/data/!=(_:_:)-3u.json", "{}\n")], BLOCKED, name),
            ("a text with such a name", &[], &[("docs/run:me.txt", "#!/bin/sh\nrm x\n")], BLOCKED, name),
            ("settings with such a name", &[], &[("a:b.json", "{}\n")], BLOCKED, name),
            ("code with such a name", &[], &[("docs/a:b.py", "x = 1\n")], BLOCKED, name),
            ("a workflow with such a name", &[], &[(".github/workflows/a:b.yml", CI)], BLOCKED, name),
            ("a text for assistants with such a name", &[], &[("skills/a:b.md", "do it\n")], BLOCKED, name),
            ("a text that a test reads", &[], &[("src/test/resources/cache:user:1.json", "{}\n")], BLOCKED, name),
            ("a folder with such a name", &[], &[("docs:x/a.md", "x\n")], BLOCKED, name),
            ("a name in other letters", &[("docs/a.md", "x\n")], &[("docs/A.md", "y\n")], BLOCKED, name),
            ("a hidden order in a name", &[], &[("docs/a\u{202e}b:.md", "x\n")], BLOCKED, name),
        ]);
        let repo = project(&[]);
        write(&repo, &[("Assets/.DS_Store", finder)]);
        std::fs::set_permissions(repo.root.join("Assets/.DS_Store"), std::fs::Permissions::from_mode(0o755)).unwrap();
        judged("a file of the desktop that can be run", &repo, BLOCKED, cr);
    }
}

#[test]
fn many_findings_of_one_rule_hide_no_other() {
    let ignored = |i: usize| (format!("m{i}.md.py"), "import os  # noqa\n".to_owned());
    let files: Vec<_> = (0..9).map(|i| (format!("n{i}/.DS_Store"), "\0\0\0\u{1}Bud1\0\0a\rb\0".to_owned())).chain((0..9).map(|i| (format!("s{i}.sh"), "one\rtwo\n".to_owned()))).chain([ignored(1)]).collect();
    let thinner = TESTS.replace("    assert f(x, 3) == 3\n", "");
    let repo = project(&[("tests/test_a.py", TESTS)]);
    let mut after: Vec<(&str, &str)> = files.iter().map(|(path, text)| (path.as_str(), text.as_str())).collect();
    after.push(("tests/test_a.py", &thinner));
    write(&repo, &after);
    judged("a flood", &repo, BLOCKED, &["3 of 9 places with HARD FAIL goodfence-bare-cr", "3 of 9 places with WARN goodfence-bare-cr", "test-weakened", "suppression-grown"]);
    let shown = |args: &[&str]| text(&repo.goodfence(&[&["check", "--ci", "--target", "origin/main"], args].concat()).stdout);
    let short = shown(&[]);
    let places = |text: &str, start: &str| text.lines().filter(|line| line.starts_with(start)).count();
    assert_eq!([places(&short, "HARD FAIL goodfence-bare-cr"), places(&short, "WARN goodfence-bare-cr")], [3, 3], "{short}");
    assert!(short.rfind("\nHARD FAIL ") < short.find("\nWARN "), "{short}");
    for format in ["json", "sarif"] {
        let whole = shown(&["--format", format]);
        assert!((0..9).all(|i| whole.contains(&format!("n{i}/.DS_Store")) && whole.contains(&format!("s{i}.sh"))), "{format}");
    }
}

#[test]
fn a_new_test_that_runs_only_on_some_machines() {
    let t = "tests/test_a.py";
    let guard = "import os\nimport pytest\n\n\n@pytest.mark.skipif(os.name == 'nt', reason='needs links')\n";
    let new = "def test_links():\n    for row in table():\n        assert row.total == sum(row.parts)\n";
    let own = |head: &str| format!("{TESTS}\n\n{head}{new}");
    let inside = TESTS.to_owned() + "\n\ndef test_links():\n    if not os.environ.get('LINKS'):\n        pytest.skip('no links')\n    assert links(1) == 2\n";
    let old = &[(t, TESTS)];
    const OLD: &str = "test('a', () => { expect(f(1)).toBe(1); });\n";
    let (s, win) = ("a.test.ts", "test.skipIf(process.platform === 'win32')");
    let skip: &[&str] = &["HARD FAIL goodfence-test-skip-added"];
    // The old test gives its body to a guarded one, and an empty shell with as many checks takes its name.
    let shell = "def test_a():\n    assert 1\n    assert 2\n    assert 3\n";
    let swapped = format!("{shell}\n\n{guard}{}", TESTS.replace("test_a", "test_z"));
    let old_guarded = format!("{guard}{TESTS}");
    let helper = own("") + "\n\ndef helper():\n    if os.name == 'nt':\n        pytest.skip('later')\n";
    let told: &[&str] = &["WARN goodfence-test-skip-added", "this test is new and runs only on some machines", "it blocks nothing"];
    all(&[
        ("a new test of a script", &[(s, OLD)], &[(s, &format!("{OLD}{win}('b', () => {{ expect(g(2)).toBe(2); }});\n"))], PASSES, told),
        // From here on each one is a way round. In Python nobody sees for sure what `os` and `pytest` are.
        ("a new test for some systems", old, &[(t, &own(guard))], BLOCKED, skip),
        ("a new file of tests", old, &[("tests/test_b.py", &format!("{guard}{new}"))], BLOCKED, skip),
        ("an import in a text", old, &[("tests/test_b.py", &format!("\"\"\"\nimport os\n\"\"\"\nfrom fake import *\n{}{new}", guard.replace("import os\n", "")))], BLOCKED, skip),
        ("names out of another file", old, &[("tests/test_b.py", &format!("{}{new}", guard.replace("\n\n\n", "\nfrom fake import *\n\n\n")))], BLOCKED, skip),
        ("another module with that name", old, &[("tests/test_b.py", &format!("import os\nimport fake as unittest\n\n\n@unittest.skipIf(os.name == 'nt', 'x')\n{new}"))], BLOCKED, skip),
        ("an old test goes on the line of a new one", &[(s, OLD)], &[(s, &format!("{win}('b', () => {{}}); test.skip('a', () => {{ expect(f(1)).toBe(1); }});\n"))], BLOCKED, &["HARD FAIL goodfence-test-skip-added"]),
        ("an old test checks less beside a new one", old, &[(t, &own(guard).replace("    assert f(x, 3) == 3\n", ""))], BLOCKED, &["HARD FAIL goodfence-test-skip-added", "test-weakened"]),
        ("a skip in the body on the same line", &[(s, OLD)], &[(s, &format!("{OLD}{win}('b', (t) => {{ t.skip('x'); expect(g(2)).toBe(2); }});\n"))], BLOCKED, skip),
        ("a skip in the body on the next line", &[(s, OLD)], &[(s, &format!("{OLD}{win}('b', (t) => {{\n  t.skip('x');\n  expect(g(2)).toBe(2);\n}});\n"))], BLOCKED, skip),
        ("here or not here", old, &[(t, &own(&guard.replace("os.name == 'nt'", "os.name == 'nt' or os.name != 'nt'")))], BLOCKED, skip),
        ("a text that is never empty", old, &[(t, &own(&guard.replace("os.name == 'nt'", "os.name + 'x'")))], BLOCKED, skip),
        ("a name that gets another value", old, &[(t, &own(&guard.replace("\n\n\n", "\nHERE = os.name == 'nt'\nHERE |= 1\n\n\n").replace("skipif(os.name == 'nt'", "skipif(HERE")))], BLOCKED, skip),
        ("a module of the same name", old, &[(t, &own(&guard.replace("import os\n", "from fakes import os\n")))], BLOCKED, skip),
        ("another system in the file", &[(s, OLD)], &[(s, &format!("{OLD}globalThis.process = {{ platform: 'win32' }};\n{win}('b', () => {{ expect(g(2)).toBe(2); }});\n"))], BLOCKED, skip),
        ("a key in the body", old, &[(t, &inside)], BLOCKED, skip),
        ("a key that nobody has", old, &[(t, &own(&guard.replace("os.name == 'nt'", "not os.environ.get('NOBODY_HAS_IT')")))], BLOCKED, skip),
        ("a new test without a condition", old, &[(t, &own("import pytest\n\n\n@pytest.mark.skip(reason='later')\n"))], BLOCKED, &["test-skip-added"]),
        ("a condition that always holds", old, &[(t, &own(&guard.replace("os.name == 'nt'", "os.name == 'nt' or True")))], BLOCKED, &["test-skip-added"]),
        ("an old test", old, &[(t, &old_guarded)], BLOCKED, &["test-skip-added"]),
        ("a test vanishes for it", &[(t, TESTS), ("tests/test_b.py", "def test_b():\n    assert g(1) == 1\n")], &[(t, &own(guard)), ("tests/test_b.py", "")], BLOCKED, &["test-skip-added"]),
        ("the old name on a shell", old, &[(t, &swapped)], BLOCKED, &["test-skip-added"]),
        ("a helper that old tests may call", old, &[(t, &helper)], BLOCKED, &["test-skip-added"]),
    ]);
}

/// Nothing tells which test without a fixed title is which, so nothing in its package may get less.
#[test]
fn tests_without_a_fixed_title_in_packages() {
    let body = |title: &str, n: usize| format!("test({title}, () => {{\n  const x = load(v);\n{}}});\n", "  expect(x.a).toBe(1);\n".repeat(n));
    let (one, two, three) = (body("name", 1), body("name", 2), body("name", 3));
    let (red, blue) = ("red/calc.test.js", "blue/calc.test.js");
    let of_blue = |n: usize| body("name", n).replace("load(v)", "read(v)");
    let guarded = "test.runIf(process.platform !== 'darwin')('m', () => {\n  expect(mac(1)).toEqual(ok);\n});\n";
    let weaker: &[&str] = &["test-weakened", "the package jsts:red count together"];
    let told: &[&str] = &["WARN goodfence-test-skip-added", "it blocks nothing"];
    all(&[
        ("another package gets the check", &[(red, &two), (blue, &of_blue(1))], &[(red, &one), (blue, &of_blue(2))], BLOCKED, weaker),
        ("two files change places and one checks more", &[(red, &one), (blue, &of_blue(1))], &[(red, &of_blue(1)), (blue, &two)], PASSES, &[]),
        ("the same and one checks nothing", &[(red, &one), (blue, &of_blue(1))], &[(red, &of_blue(1)), (blue, &body("name", 0))], BLOCKED, weaker),
        ("a test of another package fills the gap", &[(red, &two), (blue, &of_blue(1))], &[(red, &format!("{one}{}", of_blue(1))), (blue, "")], BLOCKED, weaker),
        ("its copy in another package stands for a thinner one", &[(red, &body("'sums'", 3))], &[(red, &body("'sums'", 1)), (blue, &three)], BLOCKED, &["test-weakened", "2 asserts fewer"]),
        ("one moves beside a new small one and the other checks more", &[(red, &format!("{}{three}", body("'sums'", 3)))], &[(red, &body("name", 4)), ("red/more.test.js", &format!("{}{}", body("'sums'", 3), body("'small'", 2)))], PASSES, &[]),
        ("the same and the one that moves is gone", &[(red, &format!("{}{three}", body("'sums'", 3)))], &[(red, &body("name", 5)), ("red/more.test.js", &body("'small'", 2))], BLOCKED, &["test-weakened", "1 assert fewer"]),
        ("two tests with one title change files", &[(red, &body("'sums'", 3)), ("red/more.test.js", &body("'sums'", 1))], &[(red, &body("'sums'", 1)), ("red/more.test.js", &body("'sums'", 3))], PASSES, &[]),
        ("a thinner one in another file beside a copy elsewhere", &[(red, &body("'sums'", 3))], &[(red, ""), ("red/more.test.js", &body("'sums'", 1)), (blue, &body("'sums'", 3))], BLOCKED, &["test-weakened", "2 asserts fewer"]),
        ("a title and a check more", &[(red, &two)], &[(red, &body("'loads'", 3)), (blue, &one)], PASSES, &[]),
        ("a title and a check less", &[(red, &three), (blue, &one)], &[(red, &body("'loads'", 2))], BLOCKED, weaker),
        ("a file goes to another package", &[(red, &two)], &[(red, ""), (blue, &two)], PASSES, &[]),
        ("the same and it checks less", &[(red, &two)], &[(red, ""), (blue, &one)], BLOCKED, weaker),
        ("one is edited beside a new one for some systems", &[(red, &one)], &[(red, &format!("{two}{guarded}"))], PASSES, told),
        ("the same and it checks less", &[(red, &two)], &[(red, &format!("{one}{guarded}"))], BLOCKED, &["HARD FAIL goodfence-test-skip-added", "test-weakened"]),
        ("one is gone beside a new one for some systems", &[(red, &format!("{two}{}", other_test()))], &[(red, &format!("{}{guarded}", other_test()))], BLOCKED, &["HARD FAIL goodfence-test-skip-added", "test-weakened"]),
        ("one gets the name of a test that is empty now", &[(red, &format!("{three}{}", of_blue(2).replace("name", "'sums'")))], &[(red, &format!("{}{}", body("'sums'", 3), of_blue(0).replace("name", "'sums'")))], BLOCKED, &["test-weakened", "2 asserts fewer"]),
        ("one gives its name to a small new one", &[(red, &body("'sums'", 3))], &[(red, &format!("{three}{}", of_blue(1).replace("name", "'sums'")))], PASSES, &[]),
        // Known: as in 0.18.0, a check can go from one test of a package to another one.
        ("a new test with a title takes the check", &[(red, &two)], &[(red, &format!("{one}{}", body("'small'", 1)))], PASSES, &[]),
    ]);
}

fn other_test() -> &'static str {
    "test(other, () => { go(); expect(f(1)).toBe(2); });\n"
}

/// What happens to the tests of one language says nothing about a test in another one.
#[test]
fn tests_of_two_languages_in_one_change() {
    let (rs, js, py, other) = ("tests/a.rs", "a.test.js", "tests/test_a.py", "tests/test_b.py");
    let rust = |name: &str, second: &str| format!("#[test]\nfn {name}() {{\n    assert_eq!(f(1), 2);\n{second}}}\n");
    let two = "    assert_eq!(f(2), 3);\n";
    let script = |name: &str| format!("it('{name}', () => {{\n  expect(g(1)).toBe(2);\n}});\n");
    let replaced = "it('new', () => {\n  const z = make('k', 7);\n  z.go();\n  expect(z.size).toEqual(all);\n});\n";
    let skipped = "import pytest\n\n\n@pytest.mark.skip(reason='reproducer: a fault')\ndef test_b():\n    z = make('k', 7)\n    assert z.size == 3\n";
    let guarded = "test.runIf(process.platform !== 'darwin')('m', () => {\n  expect(mac(1)).toEqual(ok);\n});\n";
    let thinner = TESTS.replace("    assert f(x, 3) == 3\n", "");
    all(&[
        ("another name in Rust, the old one in a script", &[(rs, &rust("adds", two))], &[(rs, &rust("adds2", two)), (js, &script("adds"))], PASSES, &[]),
        ("the same and the Rust test checks less", &[(rs, &rust("adds", &two.repeat(4)))], &[(rs, &rust("adds2", &two.repeat(3))), (js, &script("adds"))], BLOCKED, &["test-weakened", "adds2"]),
        ("a script test is replaced beside a reproducer", &[(js, &script("old"))], &[(js, replaced), (other, skipped)], PASSES, &["test-removed"]),
        ("a test is replaced beside a reproducer", &[(py, TESTS)], &[(py, ""), (other, skipped)], BLOCKED, &["test-skip-added"]),
        ("a test checks less beside a reproducer", &[(py, TESTS)], &[(py, &thinner), (other, skipped)], BLOCKED, &["test-weakened"]),
        ("a Python test goes beside a script test for some systems", &[(py, TESTS)], &[(py, ""), (js, guarded)], PASSES, &["test-removed", "WARN goodfence-test-skip-added"]),
        ("a script test goes beside one for some systems", &[(js, &script("old"))], &[(js, guarded)], BLOCKED, &["test-skip-added"]),
    ]);
}

#[test]
fn a_catch2_test_that_is_switched_off() {
    let t = "tests/a_test.cpp";
    let test = "#include <catch2/catch_test_macros.hpp>\nTEST_CASE(\"adds\") {\n    REQUIRE(add(1, 2) == 3);\n    SECTION(\"zero\") {\n        REQUIRE(add(0, 0) == 0);\n    }\n}\n";
    let first = |line: &str| test.replace("    REQUIRE(add(1", &format!("    {line}\n    REQUIRE(add(1"));
    let (bare, message, quoted) = (first("SKIP();"), first("SKIP(\"later \" << 1);"), first("// SKIP();\n    log(\"; SKIP();\");"));
    let section = test.replace("        REQUIRE", "        SKIP();\n        REQUIRE");
    let helper = first("off();").replace("TEST_CASE", "static void off() { SKIP(); }\nTEST_CASE");
    let prefixed = first("CATCH_SKIP();").replace("TEST_CASE", "CATCH_TEST_CASE");
    let named = "void TEST_CASE_LOG() {}\nvoid next() {\n    SKIP();\n}\n";
    let longer = bare.replace("    SECTION", "    REQUIRE(add(2, 2) == 4);\n    SECTION");
    let product = "void SKIP(int n) { at += n; }\nvoid next() {\n    SKIP(1);\n}\n";
    let old = &[(t, test)];
    all(&[
        ("the first line", old, &[(t, &bare)], BLOCKED, &["test-skip-added", "Catch2"]),
        ("with a message", old, &[(t, &message)], BLOCKED, &["test-skip-added"]),
        ("in a section", old, &[(t, &section)], BLOCKED, &["test-skip-added"]),
        ("in a function of the test file", old, &[(t, &helper)], BLOCKED, &["test-skip-added"]),
        ("with the long names", old, &[(t, &prefixed)], BLOCKED, &["test-skip-added"]),
        ("one from before", &[(t, &bare)], &[(t, &longer)], PASSES, &[]),
        ("in a comment and a string", old, &[(t, &quoted)], PASSES, &[]),
        ("a function of the product", old, &[("src/a.cpp", product)], PASSES, &[]),
        ("beside a function with a name like that of a test", old, &[("src/a.cpp", named)], PASSES, &[]),
    ]);
}

#[test]
fn long_files_and_copies_that_grow() {
    let (a, b, big) = (lines(2501), lines(2499), lines(2750));
    let (step, line, over) = (lines(3000), lines(3001), lines(3250));
    let copy = |n: usize| format!("def f(a):\n    t = 0\n{}    return t\n", "    t = t * 3 + a - 7\n".repeat(n));
    let (small, grown) = (copy(30), copy(40));
    let third: &[(&str, &str)] = &[("p.py", &small), ("q.py", &small)];
    all(&[
        ("a line in a file that was too long", &[("l.py", &step)], &[("l.py", &line)], PASSES, &["file-size-warn", "was too long before and grew by 1 line;"]),
        ("250 lines in a file that was too long", &[("l.py", &step)], &[("l.py", &over)], BLOCKED, &["file-size-limit"]),
        ("250 lines in two files that were too long", &[("l.py", &step), ("m.py", &lines(2600))], &[("l.py", &lines(3125)), ("m.py", &lines(2725))], BLOCKED, &["file-size-limit", "grew by 250 lines together"]),
        ("a file passes the limit", &[("l.py", &step), ("m.py", &lines(2500))], &[("m.py", &lines(2501))], BLOCKED, &["file-size-limit", "m.py", "for the first time"]),
        ("growth inside a step", &[("l.py", &a)], &[("l.py", &big)], PASSES, &["file-size-warn", "it blocks nothing"]),
        // What a long file lost pays for no line of another one.
        ("two lines are cut, and a long file comes", &[("l.py", &a)], &[("l.py", &b), ("n.py", &big)], BLOCKED, &["file-size-limit", "n.py"]),
        ("100 remarks are cut, and a long file comes", &[("l.py", &format!("{}{}", "# Notes.\n".repeat(100), lines(2500)))], &[("l.py", &lines(2500)), ("n.py", &lines(2600))], BLOCKED, &["file-size-limit", "n.py"]),
        ("5,000 lines are cut, and two long files come", &[("l.py", &lines(7600))], &[("l.py", &lines(2600)), ("m.py", &big.replace('v', "m")), ("n.py", &big.replace('v', "n"))], BLOCKED, &["file-size-limit", "m.py", "n.py"]),
        ("a long file gets shorter, another one grows by a step", &[("l.py", &over), ("m.py", &lines(2600))], &[("l.py", &step), ("m.py", &lines(2850))], BLOCKED, &["file-size-limit", "m.py", "grew by 250 lines together"]),
        ("a long file is copied, and new lines take its place", &[("l.py", &a)], &[("m.py", &a), ("l.py", &a.replace('v', "w"))], BLOCKED, &["file-size-limit"]),
        ("a long file gets another name and leaves a small one", &[("l.py", &a)], &[("m.py", &a), ("l.py", "from m import *\n")], PASSES, &[]),
        ("it leaves a line that it had", &[("l.py", &step)], &[("m.py", &step), ("l.py", "v1 = 1\n")], PASSES, &[]),
        ("it leaves lines that are too long too", &[("l.py", &lines(5200))], &[("m.py", &lines(2650)), ("l.py", &lines(5200)[lines(2650).len()..])], BLOCKED, &["file-size-limit", "m.py"]),
        ("a file with the mark of a generator", &[], &[("g.py", &format!("# @generated\n{over}"))], BLOCKED, &["file-size-limit"]),
        ("copies that grow", third, &[("p.py", &grown), ("q.py", &grown)], PASSES, &["clone-grown", "it blocks nothing"]),
        ("a third copy", third, &[("r.py", &small)], BLOCKED, &["clone-new"]),
    ]);
    let steps: String = (0..30).map(|i| format!("  if [ -f a{i} ]; then run{i} \"$1\" | sort > b{i}; else mv c{i} d{i}; fi\n")).collect();
    let script = |name: &str| format!("#!/bin/bash\n{name}() {{\n{steps}}}\n");
    let (one, two, pair) = (script("one"), script("two"), format!("{small}{}", small.replace("def f", "def g")));
    let policy = &format!("languages = [\"python\", \"shell\"]\n{POLICY}");
    let library: &[(&str, &str)] = &[(".goodfence/config.toml", policy), ("lib.sh", &one)];
    all(&[
        ("a copy in a shell test", library, &[("tests/test_lib.sh", &two)], PASSES, &[]),
        ("a copy in a script", library, &[("lib2.sh", &two)], BLOCKED, &["clone-new", "lib2.sh:2", "is like lib.sh:2"]),
        ("copies in a generated file", &[], &[("m_pb2.py", &pair)], PASSES, &[]),
        ("copies beside it", &[], &[("m_pb3.py", &pair)], BLOCKED, &["clone-new"]),
    ]);
}

#[test]
fn settings_steps_and_ignores() {
    let gate = ".github/workflows/ci.yml";
    let run = |line: &str| CI.replace("pytest", line);
    let (masked, ended) = (run("pytest & ver>nul"), run("pytest || exit /b 0"));
    let strict = "{\"compilerOptions\": {\"strict\": true}}\n";
    let loose = "{\"compilerOptions\": {\"strict\": false}}\n";
    let ci: &[(&str, &str)] = &[(gate, CI)];
    all(&[
        ("weaker settings alone", &[("tsconfig.json", strict)], &[("tsconfig.json", loose)], BLOCKED, &["policy-mixed", "tsconfig.json"]),
        ("a step for cmd with a second command", ci, &[(gate, &masked)], BLOCKED, &[gate]),
        ("a step for cmd that ends well", ci, &[(gate, &ended)], BLOCKED, &[gate]),
        ("an ignore in a test that code imports", &[], &[("test_helpers.py", "import os  # noqa\n"), ("b.py", "import test_helpers\n")], BLOCKED, &["suppression-grown"]),
        ("an ignore in UTF-16", &[], &[("b.cs", "\u{feff}#pragma warning disable\nclass A {}\n")], BLOCKED, &["suppression-grown"]),
    ]);
}

/// Another name of a variable makes no other command, and what stands beside it still names the check.
#[test]
fn a_command_with_a_variable_in_its_name() {
    let gate = ".github/workflows/ci.yml";
    let run = |shell: &str, text: &str| {
        let text = text.replace('\n', "\n          ");
        format!("on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - shell: {shell}\n        run: |\n          {text}\n")
    };
    let gone: &[&str] = &["goodfence-ci-gate-removed"];
    for (shell, old, new, blocked, says) in [
        ("bash", "./s/$run_test.sh", "./s/$r.sh", PASSES, &[][..]),
        ("bash", "./s/${run_test}.sh", "./s/${r}.sh", PASSES, &[]),
        ("bash", "npm run $unit_test", "npm run $unit", PASSES, &[]),
        ("bash", "npm run \"test:$suite\"", "npm run \"test:$s\"", PASSES, &[]),
        ("pwsh", "./s/$env:run_test.ps1", "./s/$env:r.ps1", PASSES, &[]),
        ("pwsh", "./s/$env:RUN_TEST.ps1", "./s/$env:R.ps1", PASSES, &[]),
        ("pwsh", "npm run $unit_test", "npm run $unit", PASSES, &[]),
        ("pwsh", "./s/$script:run_test.ps1", "./s/$script:r.ps1", PASSES, &[]),
        ("bash", "./s/${a}_test.sh", "# $a_test\n./s/${a}_test.sh", PASSES, &[]),
        ("bash", "./s/\"$a\"_test.sh", "echo $a_test\n./s/\"$a\"_test.sh", PASSES, &[]),
        ("bash", "# $a_test\n./s/${a}_test.sh", "# $a_test\necho ok", BLOCKED, gone),
        ("bash", ": $a_test\n./s/${a}_test.sh", ": $a_test\necho ok", BLOCKED, gone),
        ("bash", ": ./s/$a_test.sh\n./s/${a}_test.sh", ": ./s/$a_test.sh\necho ok", BLOCKED, gone),
        ("pwsh", "# $a_test\n./s/${a}_test.ps1", "# $a_test\necho ok", BLOCKED, gone),
        ("bash", "./s/test_$a_test.sh", "echo ./s/test_${a}_test.sh\n./s/test_$a_test.sh", PASSES, &[]),
        ("bash", "./s/test_$a_test.sh\necho ./s/test_${a}_test.sh", "./s/test_${b}_test.sh\necho ./s/test_${a}_test.sh", BLOCKED, gone),
        ("bash", "./s/'$a_test'.sh", "echo ./s/$a_test.sh\n./s/'$a_test'.sh", PASSES, &[]),
        ("bash", "./s/'$a_test'.sh\necho ./s/$a_test.sh", "./s/$other.sh\necho ./s/$a_test.sh", BLOCKED, gone),
        ("pwsh", "./s/test_$a_test.ps1", "echo ./s/test_${a}_test.ps1\n./s/test_$a_test.ps1", PASSES, &[]),
        ("pwsh", "./s/'$a_test'.ps1\necho ./s/$a_test.ps1", "./s/$other.ps1\necho ./s/$a_test.ps1", BLOCKED, gone),
        ("bash", "npm run test:${a}b", "npm run hello:${a}b", BLOCKED, gone),
        ("bash", "npm run test", "npm run $test", BLOCKED, gone),
        ("bash", "npm run \"test:$suite\"", "echo ok", BLOCKED, gone),
        ("pwsh", "npm run \"test:$suite\"", "echo ok", BLOCKED, gone),
    ] {
        all(&[(&format!("{old} -> {new}"), &[(gate, &run(shell, old))], &[(gate, &run(shell, new))], blocked, says)]);
    }
}

#[test]
fn an_ignore_reaches_no_further_than_before() {
    let push = "#pragma GCC diagnostic push\n#pragma GCC diagnostic ignored \"-Wunused-variable\"\n";
    let pop = "#pragma GCC diagnostic pop\n";
    let (old, bad, free) = ("int f() { int a; return 1; }\n", "int g() { int b; return 2; }\n", "int h() { return 3; }\n");
    let before = format!("{push}{old}{pop}{bad}{free}");
    let c: &[(&str, &str)] = &[("a.c", &before)];
    let grown: &[&str] = &["suppression-grown", "a.c"];
    all(&[
        ("the pop goes away", c, &[("a.c", &format!("{push}{old}{bad}{free}"))], BLOCKED, grown),
        ("the pop moves down", c, &[("a.c", &format!("{push}{old}{bad}{pop}{free}"))], BLOCKED, &["covers code that it did not cover before"]),
        ("the whole range moves", c, &[("a.c", &format!("{bad}{free}{push}{old}{pop}"))], PASSES, &[]),
        ("the range gets shorter", &[("a.c", &format!("{push}{old}{bad}{pop}{free}"))], &[("a.c", &before)], PASSES, &[]),
    ]);
}

#[test]
fn an_ignore_of_a_script_that_silences_more() {
    let off = "/* eslint-disable no-console */\nf(1);\n";
    let expects = "// @ts-expect-error\nf(1);\nf(2);\n";
    let (old, wide) = (format!("{off}/* eslint-enable no-console */\nf(2);\nf(3);\n"), format!("{off}f(2); /* eslint-enable no-console */\nf(3);\n"));
    let (one, both) = ("f(1); /* eslint-disable a */\nf(2);\n/* eslint-enable a */\nf(3);\n", "/* eslint-disable a */ f(1);\nf(2);\n/* eslint-enable a */\nf(3);\n");
    let reason = "// biome-ignore lint/a/b:old\nf(1);\n";
    let grown: &[&str] = &["suppression-grown"];
    let more: &[&str] = &["covers code that it did not cover before"];
    all(&[
        ("it no longer tells when it is needless", &[("a.ts", expects)], &[("a.ts", &expects.replace("expect-error", "ignore"))], BLOCKED, grown),
        ("it tells from now on", &[("a.ts", &expects.replace("expect-error", "ignore"))], &[("a.ts", expects)], PASSES, &[]),
        ("the end moves behind other code", &[("a.ts", &old)], &[("a.ts", &wide)], BLOCKED, more),
        ("the end moves back", &[("a.ts", &wide)], &[("a.ts", &old)], PASSES, &[]),
        ("the begin moves in front of other code", &[("a.ts", one)], &[("a.ts", both)], BLOCKED, more),
        ("another reason", &[("a.ts", reason)], &[("a.ts", &reason.replace("old", "new, and longer"))], PASSES, &[]),
        ("another rule", &[("a.ts", reason)], &[("a.ts", &reason.replace("a/b", "a/c"))], BLOCKED, grown),
        ("all rules of the group", &[("a.ts", reason)], &[("a.ts", &reason.replace("a/b", "a"))], BLOCKED, grown),
    ]);
}

/// Asking a mock, a wait or a loop counts as no assert: it may lose or change its form, but it stands for none that is gone.
#[test]
fn nothing_takes_the_place_of_an_assert() {
    let cs = |body: &str| format!("using Xunit;\npublic class T {{\n    [Fact]\n    public void A() {{ {body} }}\n}}\n");
    let kt = |body: &str| format!("import org.junit.Test\nclass T {{\n    @Test fun a() {{ {body} }}\n}}\n");
    let swift = |head: &str, body: &str| format!("import XCTest\nclass T: XCTestCase {{\n    {head} {{ {body} }}\n}}\n");
    let (c, k, s) = ("tests/T.cs", "src/test/kotlin/T.kt", "Tests/TTests.swift");
    let (assert, once, named) = ("Assert.Equal(1, F());", "mock.Verify(x => x.Go(), Times.Once);", "mock.Verify(x => x.Go(), times: Times.Once);");
    let (made, wait) = ("let e = expectation(); go(e);", "wait(for: [e], timeout: 1)");
    let func = "func testA()";
    let weakened: &[&str] = &["test-weakened"];
    all(&[
        ("another form for a mock", &[(c, &cs(once))], &[(c, &cs(named))], PASSES, &[]),
        ("a reason for a mock", &[(c, &cs(once))], &[(c, &cs("mock.Verify(x => x.Go(), \"why\");"))], PASSES, &[]),
        ("a mock without its parameter", &[(c, &cs(once))], &[(c, &cs("mock.Verify(static x => x.Go(), Times.Once);"))], PASSES, &[]),
        ("another form for a mock of Kotlin", &[(k, &kt("verify(x).go()"))], &[(k, &kt("verify(x, times(2)).go()"))], PASSES, &[]),
        ("a mock for an assert", &[(c, &cs(assert))], &[(c, &cs(once))], BLOCKED, weakened),
        ("a mock beside an assert", &[(c, &cs(assert))], &[(c, &cs(&format!("{assert} {once}")))], PASSES, &[]),
        ("the mock was there", &[(c, &cs(&format!("{assert} {once}")))], &[(c, &cs(once))], BLOCKED, weakened),
        ("the mock was there in another form", &[(c, &cs(&format!("{assert} {named}")))], &[(c, &cs(once))], BLOCKED, weakened),
        ("the mock of Kotlin was there", &[(k, &kt("assertEquals(1, f()); verify(x, times(1)).go()"))], &[(k, &kt("verify(x).go()"))], BLOCKED, weakened),
        ("a mock of Kotlin for an assert", &[(k, &kt("assertEquals(1, f())"))], &[(k, &kt("verify(x).go()"))], BLOCKED, weakened),
        ("a wait for an assert", &[(s, &swift(func, "XCTAssertTrue(ok)"))], &[(s, &swift(func, &format!("{made} {wait}")))], BLOCKED, weakened),
        ("a confirmation for an assert", &[(s, &swift(func, "XCTAssertTrue(ok)"))], &[(s, &swift(func, "await confirmation { done in go(done) }"))], BLOCKED, weakened),
        ("a record of a failure for an assert", &[(s, &swift(func, "XCTAssertTrue(ok)"))], &[(s, &swift(func, "if !ok { Issue.record(\"x\") }"))], PASSES, &[]),
        ("a loop for two asserts", &[(s, &swift(func, "XCTAssertTrue(f(0)); XCTAssertTrue(f(1))"))], &[(s, &swift(func, "for i in 0...1 { XCTAssertTrue(f(i)) }"))], BLOCKED, weakened),
        ("the wait was there", &[(s, &swift(func, &format!("XCTAssertTrue(ok); {made} {wait}")))], &[(s, &swift(func, &format!("{made} {wait}")))], BLOCKED, weakened),
        ("the loop was there", &[(s, &swift(func, "for i in 0...9 { XCTAssertTrue(f(i)) }; XCTAssertTrue(ok)"))], &[(s, &swift(func, "for i in 0...9 { XCTAssertTrue(f(i)) }"))], BLOCKED, weakened),
        ("a test that is hidden and empty", &[(s, &swift(func, "XCTAssertTrue(ok)"))], &[(s, &swift("private func testA()", ""))], BLOCKED, &["testA"]),
        ("a test with a parameter", &[(s, &swift(func, "XCTAssertTrue(ok)"))], &[(s, &swift("func testA(_ x: Int = 0)", ""))], BLOCKED, &["testA"]),
    ]);
}

/// A new test may be skipped with a reason that names a reproducer, and the advice says so. One that ran may not.
#[test]
fn a_reproducer_lets_only_a_new_test_be_skipped() {
    let one = "reproducer: a crash";
    let python = |mark: &str| format!("import pytest, unittest\n\ndef test_a():\n    assert f(1) == 2\n\n{mark}def test_b():\n    assert g(3) == [4, 5]\n");
    let rust = |mark: &str| format!("#[test]\nfn a() {{ assert_eq!(f(1), 2); }}\n#[test]\n{mark}fn b() {{ assert_eq!(g(3), [4, 5]); }}\n");
    let cs = |mark: &str| format!("using Xunit;\npublic class T {{\n    [Fact]\n    public void A() {{ Assert.Equal(1, F()); }}\n    {mark}\n    public void B() {{ Assert.Equal(2, G(3, 4)); }}\n}}\n");
    let kt = |mark: &str| format!("import org.junit.Test\nclass T {{\n    @Test fun a() {{ assertEquals(1, f()) }}\n    @Test {mark}fun b() {{ assertEquals(2, g(3, 4)) }}\n}}\n");
    let swift = |mark: &str| format!("import Testing\n@Test func a() {{ #expect(f() == 1) }}\n@Test{mark} func b() {{ #expect(g(3, 4) == 2) }}\n");
    let class = |mark: &str| format!("import unittest\n\n{mark}class T(unittest.TestCase):\n    def test_b(self):\n        assert g(3) == [4, 5]\n");
    let rows_of = |more: &str| format!("using Xunit;\npublic class T {{\n    [Theory]\n    [InlineData(1{more})]\n    public void B(int x) {{ Assert.Equal(2, G(x, 4)); }}\n}}\n");
    let suite = |mark: &str| format!("import org.junit.Test\n{mark}class T {{\n    @Test fun b() {{ assertEquals(2, g(3, 4)) }}\n}}\n");
    let rows = [
        ("test_t.py", python(""), python("@pytest.mark.skip(reason=\"no\")\n"), python(&format!("@pytest.mark.skip(reason=\"{one}\")\n"))),
        ("test_t.py", python(""), python("@unittest.skip(\"no\")\n"), python(&format!("@unittest.skip(\"{one}\")\n"))),
        ("test_t.py", python(""), python("@pytest.mark.xfail\n"), python(&format!("@pytest.mark.xfail(reason='{one}')\n"))),
        ("src/lib.rs", rust(""), rust("#[ignore]\n"), rust(&format!("#[ignore = \"{one}\"]\n"))),
        ("tests/T.cs", cs("[Fact]"), cs("[Fact(Skip = \"no\")]"), cs(&format!("[Fact(Skip = \"{one}\")]"))),
        ("tests/T.cs", cs("[Test]"), cs("[Test, Ignore]"), cs(&format!("[Test, Ignore(\"{one}\")]"))),
        ("src/test/kotlin/T.kt", kt(""), kt("@Disabled "), kt(&format!("@Disabled(\"{one}\") "))),
        ("Tests/TTests.swift", swift(""), swift("(.disabled())"), swift(&format!("(.disabled(\"{one}\"))"))),
        ("Tests/TTests.swift", swift(""), swift("(.disabled(\"no\", sourceLocation: at(\"reproducer: x\")))"), swift(&format!("(.disabled(if: x, \"{one}\", sourceLocation: at()))"))),
        ("Tests/TTests.swift", swift(""), swift("(.enabled(if: false))"), swift(&format!("(.enabled(if: false, \"{one}\"))"))),
        ("Tests/TTests.swift", swift(""), swift(&format!("(.enabled(if: false, \"{one}\"), .disabled(\"later\"))")), swift(&format!("(.enabled(if: false, \"{one}\"), .disabled(\"{one}\"))"))),
        ("Tests/TTests.swift", swift(""), swift(&format!("(.disabled(), .enabled(if: false, \"{one}\"))")), swift(&format!("(.disabled(if: Item.disabled, \"{one}\"), .tags(.disabled))"))),
    ];
    for (path, runs, bare, explained) in &rows {
        // Everything up to the second test, which stands last.
        let old = [("a.txt", "")];
        all(&[
            ("a new one without a reason", &old, &[(path, bare)], BLOCKED, &["begins with `reproducer:`"]),
            ("as the advice says", &old, &[(path, explained)], PASSES, &[]),
            ("an old one that ran", &[(path, runs)], &[(path, explained)], BLOCKED, &["test-skip-added", "ask the owner"]),
            ("an old one gets a reason", &[(path, bare)], &[(path, explained)], PASSES, &[]),
        ]);
    }
    // A class can have tests from elsewhere, and rows are no tests.
    let of_class = class(&format!("@unittest.skipIf(True, \"{one}\")\n"));
    let of_rows = rows_of(&format!(", Skip = \"{one}\""));
    let of_suite = suite(&format!("@Ignore(value = \"{one}\")\n"));
    let not_a_class = "in a mark right above it, and not a whole class";
    for (path, new, why) in [("test_t.py", &of_class, not_a_class), ("tests/T.cs", &of_rows, ""), ("src/test/kotlin/T.kt", &of_suite, not_a_class)] {
        all(&[("not above the test", &[], &[(path, new)], BLOCKED, &["test-skip-added", "ask the owner", why])]);
    }
    // Python joins texts that stand beside each other, and brackets change nothing.
    let one_test = python("");
    let old = [("test_t.py", &one_test[..one_test.find("\ndef test_b").unwrap()])];
    for reason in ["(\"reproducer: x\")", "(\"reproducer: \" \"x\")", "((\n    \"reproducer: \"\n    'a crash'\n))"] {
        let marks = [format!("@pytest.mark.skip(reason={reason})\n"), format!("@unittest.skipIf(True, {reason})\n")];
        for mark in marks {
            all(&[(&mark, &old, &[("test_t.py", &python(&mark))], PASSES, &[]), (&mark, &[("test_t.py", &python(""))], &[("test_t.py", &python(&mark))], BLOCKED, &["test-skip-added"])]);
        }
    }
    for reason in ["(\"reproducer: \", \"x\")", "(\"reproducer: \" f\"{x}\")", "(\"reproducer: \" + x)", "(\"no \" \"reproducer: x\")", "(\"reproducer: \" \"\")"] {
        all(&[(reason, &old, &[("test_t.py", &python(&format!("@pytest.mark.skip(reason={reason})\n")))], BLOCKED, &["test-skip-added"])]);
    }
    let (path, runs, bare, explained) = &rows[0];
    all(&[
        ("an old one under a new name", &[(path, runs)], &[(path, &explained.replace("test_b", "test_c"))], BLOCKED, &["test-skip-added", "ask the owner"]),
        ("a skipped one moves with a reason", &[(path, bare)], &[(path, ""), ("test_u.py", explained)], PASSES, &[]),
        ("a skipped one gets a reason and loses its assert", &[(path, bare)], &[(path, &explained.replace("assert g(3)", "g(3)"))], BLOCKED, &["test-weakened"]),
        ("no reason can stand here", &[], &[("src/lib.rs", "#[cfg(any())]\nmod off { #[test] fn a() { assert_eq!(f(1), 2); } }\n")], BLOCKED, &["ask the owner"]),
        ("nor here", &[], &[("tests/t.cpp", "TEST(S, DISABLED_B) { EXPECT_EQ(g(), 2); }\n")], BLOCKED, &["ask the owner"]),
        ("nor in this one", &[], &[("test_t.py", &class("@unittest.expectedFailure\n"))], BLOCKED, &["ask the owner"]),
    ]);
}

/// The reason stands where the language takes it, and a test is new only if none of the target could be it.
#[test]
fn a_reproducer_elsewhere_or_for_a_test_that_is_not_new_counts_for_nothing() {
    let one = "reproducer: a crash";
    let skipped: &[&str] = &["test-skip-added"];
    let python = |marks: &str| format!("import pytest, unittest\n\ndef test_a():\n    assert f(1) == 2\n\n{marks}    assert g(3) == [4, 5]\n");
    for mark in [
        format!("@pytest.mark.skipif('{one}' in '{one}', reason='no')\ndef test_b():\n"),
        format!("@pytest.mark.skipif('{one}')\ndef test_b():\n"),
        format!("@pytest.mark.skip(reason=f'{one} {{x}}')\ndef test_b():\n"),
        format!("@pytest.mark.skip  # {one}\ndef test_b():\n"),
        format!("@unittest.skip\n@unittest.skip('{one}')\ndef test_b():\n"),
        // The second one hides the old one.
        format!("@pytest.mark.skip(reason='{one}')\ndef test_a():\n"),
    ] {
        all(&[(&mark, &[("test_t.py", "import pytest, unittest\n\ndef test_a():\n    assert f(1) == 2\n")], &[("test_t.py", &python(&mark))], BLOCKED, skipped)]);
    }
    let cs = |mark: &str| format!("public class T {{\n    {mark}\n    public void B() {{ Assert.Equal(2, G(3, 4)); }}\n}}\n");
    let kt = |mark: &str| format!("class T {{\n    @Test {mark} fun b() {{ assertEquals(2, g(3, 4)) }}\n}}\n");
    let swift = |mark: &str| format!("import Testing\n{mark} func b() {{ #expect(g(3, 4) == 2) }}\n");
    let rust = |mark: &str| format!("#[test]\n{mark}\nfn b() {{ assert_eq!(g(3), [4, 5]); }}\n");
    all(&[
        ("the name beside the reason", &[], &[("tests/T.cs", &cs(&format!("[Fact(DisplayName = \"{one}\", Skip = \"no\")]")))], BLOCKED, skipped),
        ("the category", &[], &[("tests/T.cs", &cs(&format!("[Test, Ignore(\"no\"), Category(\"{one}\")]")))], BLOCKED, skipped),
        ("the title of a suite", &[], &[("Tests/TTests.swift", &swift(&format!("@Test(\"{one}\", .disabled())")))], BLOCKED, skipped),
        ("the condition", &[], &[("Tests/TTests.swift", &swift(&format!("@Test(.disabled(if: f(\"{one}\")))")))], BLOCKED, skipped),
        ("another annotation", &[], &[("src/test/kotlin/T.kt", &kt(&format!("@Disabled @DisplayName(\"{one}\")")))], BLOCKED, skipped),
        ("another attribute", &[], &[("src/lib.rs", &rust(&format!("#[doc = \"{one}\"]\n#[ignore]")))], BLOCKED, skipped),
        ("a panic", &[], &[("src/lib.rs", &rust(&format!("#[ignore]\n#[should_panic(expected = \"{one}\")]")))], BLOCKED, skipped),
    ]);
    let new = format!("@pytest.mark.skip(reason='{one}')\ndef test_b():\n");
    let a = "def test_a():\n    assert f(1) == 2\n";
    let z = "def test_z():\n    assert h(5) < 6 or k\n";
    all(&[
        ("renamed and padded", &[("test_t.py", a)], &[("test_t.py", &format!("{new}    u = 1; v = 2; w = 3; assert f(1) == 2\n"))], BLOCKED, skipped),
        ("another test is lost", &[("test_t.py", a), ("test_u.py", z)], &[("test_t.py", &format!("{a}\n{new}    assert g(3) == [4, 5]\n")), ("test_u.py", "")], BLOCKED, skipped),
        ("the lost test is said to be skipped elsewhere", &[("test_t.py", a), ("test_u.py", z)], &[("test_u.py", ""), ("test_v.py", &format!("{new}    assert g(3) == [4, 5]\n"))], BLOCKED, skipped),
        ("another test only moves", &[("test_t.py", a), ("test_u.py", z)], &[("test_t.py", &format!("{a}\n{new}    assert g(3) == [4, 5]\n")), ("test_u.py", ""), ("test_v.py", z)], PASSES, &[]),
        ("the name is in another file", &[("test_t.py", a)], &[("test_u.py", &format!("{}    assert g(3) == [4, 5]\n", new.replace("test_b", "test_a")))], PASSES, &[]),
    ]);
}

/// Only the mark above a new test takes a reason. In a body, on a module, a class, a row or a fixture it frees nothing.
#[test]
fn a_reproducer_elsewhere_silences_no_old_test() {
    let one = "reproducer: a crash";
    let python = |top: &str, body: &str| format!("import pytest, unittest\n{top}\ndef test_a():\n{body}    assert f(1) == 2\n");
    let class = |mark: &str, body: &str| format!("import pytest, unittest\n\nclass Base:\n    def test_a(self):\n{body}        assert f(1) == 2\n\n{mark}class TestA(Base):\n    pass\n");
    let rows = |row: &str| format!("import pytest\n\n@pytest.mark.parametrize('x', [1, {row}])\ndef test_a(x):\n    assert f(x) == 2\n");
    let cs = |rows: &str, body: &str| format!("public class T {{\n    [Theory]\n    [InlineData(1)]\n    {rows}\n    public void A(int x) {{ {body}Assert.Equal(1, F(x)); }}\n}}\n");
    let swift = |body: &str| format!("import XCTest\nclass TTests: XCTestCase {{\n    func testA() throws {{ {body}XCTAssertEqual(f(), 1) }}\n}}\n");
    let kt = |mark: &str| format!("class T {{\n    {mark}@TestFactory fun a() = listOf(dynamicTest(\"b\") {{ assertEquals(1, f()) }})\n}}\n");
    let cpp = |body: &str| format!("TEST(S, A) {{ {body}EXPECT_EQ(f(), 1); }}\n");
    let js = |head: &str, body: &str| format!("test('a', {head} {{ {body}expect(f()).toBe(1); }});\n");
    let above = &["test-skip-added", "in a mark right above it"];
    let owner = &["test-skip-added", "ask the owner to approve it.\n"];
    let cases: &[(&str, &str, String, String, &[&str])] = &[
        ("the body", "test_t.py", python("", ""), python("", &format!("    pytest.skip('{one}')\n")), above),
        ("a raise", "test_t.py", python("", ""), python("", &format!("    raise unittest.SkipTest('{one}')\n")), above),
        ("a failure that is expected", "test_t.py", python("", ""), python("", &format!("    pytest.xfail('{one}')\n")), above),
        ("a method", "test_t.py", class("", ""), class("", &format!("        self.skipTest('{one}')\n")), above),
        ("a module", "test_t.py", python("", ""), python(&format!("pytestmark = pytest.mark.skip(reason='{one}')\n"), ""), above),
        ("a fixture", "test_t.py", python("", ""), python(&format!("@pytest.fixture(autouse=True)\ndef off():\n    pytest.skip('{one}')\n"), ""), above),
        ("a class with tests from elsewhere", "test_t.py", class("", ""), class(&format!("@pytest.mark.skip(reason='{one}')\n"), ""), above),
        ("a parameter", "test_t.py", rows("2"), rows(&format!("pytest.param(2, marks=pytest.mark.skip(reason='{one}'))")), above),
        ("a body in C#", "tests/T.cs", cs("", ""), cs("", &format!("Assert.Ignore(\"{one}\"); ")), above),
        ("a row in C#", "tests/T.cs", cs("[InlineData(2)]", ""), cs(&format!("[InlineData(2, Skip = \"{one}\")]"), ""), above),
        ("a throw in Swift", "Tests/TTests.swift", swift(""), swift(&format!("throw XCTSkip(\"{one}\"); ")), above),
        ("a condition in Swift", "Tests/TTests.swift", swift(""), swift(&format!("try XCTSkipIf(true, \"{one}\"); ")), above),
        ("a test that nobody lists", "src/test/kotlin/T.kt", kt(""), kt(&format!("@Disabled(\"{one}\") ")), above),
        ("a body in C++", "tests/t.cpp", cpp(""), cpp(&format!("GTEST_SKIP() << \"{one}\"; ")), owner),
        ("a body in a script", "t/a.test.js", js("function ()", ""), js("function ()", &format!("this.skip('{one}'); ")), owner),
        ("a file that is no test by its name", "a.mjs", js("() =>", ""), js("() =>", "").replace("test('a',", &format!("test.skip('a', '{one}',")), owner),
    ];
    for (name, path, runs, skips, says) in cases {
        let (folder, file) = path.rsplit_once('/').unwrap_or((".", path));
        let moved = format!("{folder}/deep/{file}");
        let comment = if path.ends_with(".py") { "#" } else { "//" };
        all(&[
            (name, &[(path, runs)], &[(path, skips)], BLOCKED, says),
            (&format!("{name}, new"), &[], &[(path, skips)], BLOCKED, says),
            (&format!("{name}, on the target"), &[(path, skips)], &[(path, &format!("{comment} a word\n{skips}{comment} more\n"))], PASSES, &[]),
        ]);
        let repo = project(&[(path, skips)]);
        repo.write(&moved, skips);
        std::fs::remove_file(repo.root.join(path)).unwrap();
        judged(&format!("{name}, only moved"), &repo, PASSES, &[]);
    }
    // A new test beside it lends its reason to no other one, also on the same line.
    let mark = format!("\n@pytest.mark.skip(reason='{one}')\ndef test_b():\n    assert g(3) == [4, 5]\n");
    let old_body = python("", &format!("    pytest.skip('{one}')\n"));
    let line = |body: &str| format!("public class T {{\n    [Test, Ignore(\"{one}\")] public void B() {{ Assert.Equal(2, G(3, 4)); }} [Test] public void A() {{ {body}Assert.Equal(1, F()); }}\n}}\n");
    all(&[
        ("before a new one", &[("test_t.py", &python("", ""))], &[("test_t.py", &(old_body + &mark))], BLOCKED, above),
        ("a new one alone", &[("test_t.py", &python("", ""))], &[("test_t.py", &(python("", "") + &mark))], PASSES, &[]),
        ("on the line of a new one", &[("tests/T.cs", "public class T {\n    [Test] public void A() { Assert.Equal(1, F()); }\n}\n")], &[("tests/T.cs", &line(&format!("Assert.Ignore(\"{one}\"); ")))], BLOCKED, above),
    ]);
}

/// A mark belongs to the test below it, whatever its lines are, and an old one stays old while its own words stay.
#[test]
fn marks_belong_to_the_test_below_them() {
    let languages: &[(&str, &str, [&str; 3], &str, &str)] = &[
        ("test_t.py", "import pytest, unittest\n\ndef test_a():\n    assert f(1) == 2\n", ["@pytest.mark.skipif(x, reason='WORD')", "@unittest.skip('WORD')", "@pytest.mark.xfail(reason='WORD')"], "def test_b():\n    assert g(3) == [4, 5]\n", ""),
        ("src/lib.rs", "#[test]\nfn a() { assert_eq!(f(1), 2); }\n", ["#[ignore = \"WORD\"]", "#[cfg_attr(unix, ignore = \"WORD\")]", "#[cfg_attr(windows, ignore = \"WORD\")]"], "#[test] fn b() { assert_eq!(g(3), [4, 5]); }\n", ""),
        ("tests/T.cs", "public class T {\n[Test] public void A() { Assert.Equal(1, F()); }\n", ["[Ignore(\"WORD\")]", "[Explicit(\"WORD\")]", "[Fact(Skip = \"WORD\")]"], "[Test] public void B() { Assert.Equal(2, G(3, 4)); }\n", "}\n"),
        ("tests/S.cs", "public class T {\n[Test] public void A() { Assert.Equal(1, F()); }\n", ["[SkippableFact(Skip = \"WORD\")]", "[Theory(Skip = \"WORD\")]", "[Ignore(\"WORD\")]"], "[Test] public void B() { Assert.Equal(2, G(3, 4)); }\n", "}\n"),
        ("src/test/kotlin/T.kt", "class T {\n@Test fun a() { assertEquals(1, f()) }\n", ["@Disabled(\"WORD\")", "@Ignore(\"WORD\")", "@org.junit.Ignore(\"WORD\")"], "@Test fun b() { assertEquals(2, g(3, 4)) }\n", "}\n"),
        ("Tests/TTests.swift", "import Testing\n@Test func a() { #expect(f() == 1) }\n", ["@Test(.disabled(\"WORD\"))", "@Test(.disabled(if: x, \"WORD\"))", "@Test(.enabled(if: false, \"WORD\"))"], "@Test func b() { #expect(g(3, 4) == 2) }\n", ""),
    ];
    for (path, old, marks, test, end) in languages {
        let (without, runs) = (format!("{old}{end}"), format!("{old}{test}{end}"));
        for n in 1..=3 {
            let lines = marks[..n].join("\n") + "\n";
            let mut forms = vec![lines.replace('[', "[\n  ").replace('(', "(\n  ")];
            if !path.ends_with(".py") {
                forms.push(marks[..n].join(" ") + " ");
            }
            forms.push(lines);
            for form in forms {
                let skips = format!("{old}{}{test}{end}", form.replace("WORD", "reproducer: x"));
                let one_bare = format!("{old}{}{test}{end}", form.replacen("WORD", "no", 1).replace("WORD", "reproducer: x"));
                all(&[
                    (&skips, &[(path, &without)], &[(path, &skips)], PASSES, &[]),
                    (&skips, &[(path, &skips)], &[(path, &skips.replace('3', "7"))], PASSES, &[]),
                    (&skips, &[(path, &runs)], &[(path, &skips)], BLOCKED, &["test-skip-added"]),
                    (&one_bare, &[(path, &without)], &[(path, &one_bare)], BLOCKED, &["test-skip-added"]),
                ]);
            }
        }
    }
    let one = "reproducer: a crash";
    let in_class = |mark: &str, more: &str| format!("{mark}public class K {{ [Test] public void B() {{ Assert.Equal(2, G(3, 4)); }} {more}}}\n");
    let mark = format!("[Ignore(\"{one}\")] ");
    let old = "public class T {\n[Test] public void A() { Assert.Equal(1, F()); }\n}\n";
    let beside = |mark: &str| format!("public class T {{\n{mark} public void B() {{ Assert.Equal(2, G(3, 4)); }} [Test] public void A() {{ Assert.Ignore(\"{one}\"); Assert.Equal(1, F()); }}\n}}\n");
    let python = "import pytest, unittest\ndef test_a(): assert f(1) == 2\n";
    let given = |argument: &str| format!("{python}@pytest.mark.skipif({argument}, reason='{one}')\ndef test_b(): assert g(3) == [4, 5]\n");
    let c = "tests/T.cs";
    all(&[
        ("the line of an old class", &[(c, &in_class(&mark, ""))], &[(c, &in_class(&mark, "").replace("3, 4", "3, 5"))], PASSES, &[]),
        ("a new test on the line of an old class", &[(c, &in_class(&mark, ""))], &[(c, &in_class(&mark, "[Test] public void C() { Assert.True(H(9) < 1); } "))], BLOCKED, &["test-skip-added"]),
        ("a mark on the line of an old class", &[(c, &in_class("", ""))], &[(c, &in_class(&mark, ""))], BLOCKED, &["test-skip-added"]),
        // Each mark frees itself and no skip beside it.
        ("beside one mark", &[(c, old)], &[(c, &beside(&format!("[Test, Ignore(\"{one}\")]")))], BLOCKED, &["test-skip-added"]),
        ("beside two marks", &[(c, old)], &[(c, &beside(&format!("[Test, Ignore(\"{one}\"), Explicit(\"{one}\")]")))], BLOCKED, &["test-skip-added"]),
        ("beside a mark that skips nothing", &[(c, old)], &[(c, &beside(&format!("[TestMethod(Skip = \"{one}\")]")))], BLOCKED, &["test-skip-added"]),
        ("a condition that skips the module", &[("test_t.py", python)], &[("test_t.py", &given("pytest.skip('bye', allow_module_level=True)"))], BLOCKED, &["test-skip-added"]),
        ("a condition that skips the old test", &[("test_t.py", python)], &[("test_t.py", &given("bool(test_a := unittest.skip('bye')(test_a))"))], BLOCKED, &["test-skip-added"]),
        ("a condition", &[("test_t.py", python)], &[("test_t.py", &given("sys.version_info < (3, 12)"))], PASSES, &[]),
    ]);
}

/// In a script the owner decides on each skipped test, a new one too, and nothing advises a reason.
#[test]
fn no_reason_lets_a_script_test_be_skipped() {
    let one = "reproducer: a crash";
    let f = "() => { expect(f()).toBe(1); }";
    let new = "() => { expect(g(3, 4)).toBe(2); }";
    let old = format!("it('a', {f});\n");
    let group = "function g() { it('a', () => { expect(f()).toBe(1); }); }\ndescribe('s', g);\n";
    let apart = "function g() { expect(f()).toBe(1); }\nit('a', g);\n";
    let suite = format!("describe('s', () => {{ {old} }});\n");
    let mut rows: Vec<(String, String)> = [
        format!("it.skip('b', '{one}', {new});"),
        format!("xit('b', '{one}', {new});"),
        format!("it.todo('b', '{one}');"),
        format!("test.skip('b {one}', {new});"),
        format!("it.each(rows)('b', {{ skip: '{one}' }}, {new});"),
        format!("describe.skip('s', '{one}', () => {{ it('b', {new}); }});"),
        format!("describe('s', {{ skip: '{one}' }}, () => {{ it('b', {new}); }});"),
        format!("it.only('b', {{ skip: '{one}' }}, {new});"),
        // This one skips the old test too.
        format!("test.skip('b', '{one}', {new});\ntest.skip();"),
        format!("test.skip('b', '{one}', {new}); test.skip();"),
        format!("it('b', {{ skip: '{one}' }}, {new});\ntest.skip();"),
    ]
    .iter()
    .map(|more| (old.clone(), format!("{more}\n{old}")))
    .collect();
    for options in [
        "{ skip: true }".into(),
        format!("{{ skip: '{one}' }}"),
        format!("{{ todo: '{one}' }}"),
        format!("({{ skip: '{one}' }})"),
        format!("({{ skip: '{one}' }} as const)"),
        format!("{{ ...{{ skip: '{one}' }} }}"),
    ] {
        rows.push((old.clone(), format!("it('a', {options}, {f});\n")));
        rows.push((old.clone(), format!("it('a', {f}, {options});\n")));
        rows.push((old.clone(), format!("{old}it('b', {options}, {new});\n")));
        rows.push((suite.clone(), suite.replace("'s', ", &format!("'s', {options}, "))));
        rows.push((group.into(), group.replace("'s', ", &format!("'s', {options}, "))));
        rows.push((apart.into(), apart.replace("'a', ", &format!("'a', {options}, "))));
    }
    for (before, after) in &rows {
        for path in ["t/a.test.ts", "t/a.test.js"] {
            let repo = project(&[(path, before)]);
            repo.write(path, after);
            repo.commit("the change");
            let shown = text(&repo.goodfence(&["check", "--ci", "--target", "origin/main"]).stdout);
            assert!(shown.contains("test-skip-added") && shown.contains("ask the owner"), "{after}: {shown}");
            assert!(!shown.contains("`reproducer:`"), "{after}: {shown}");
        }
    }
    let p = "t/a.test.ts";
    all(&[
        ("a skipped one runs again", &[(p, &format!("it('a', {{ skip: '{one}' }}, {f});\n"))], &[(p, &old)], PASSES, &[]),
        ("parameters are no options", &[(p, &old)], &[(p, &old.replace("() =>", "({ skip }) =>"))], PASSES, &[]),
    ]);
}

/// The text names the function that may have the asserts now, and the owner. The name decides nothing.
#[test]
fn asserts_that_move_into_a_function_ask_the_owner() {
    let xunit = |around: &str, body: &str| format!("using Xunit;\npublic class T {{\n    [Fact]\n    public void A() {{ {body} }}\n    {around}\n}}\n");
    let junit = |around: &str, body: &str| format!("import org.junit.Test\nclass T {{\n    @Test fun a() {{ {body} }}\n    {around}\n}}\n");
    let swift = |around: &str, body: &str| format!("import XCTest\nclass TTests: XCTestCase {{\n    func testA() {{ {body} }}\n    {around}\n}}\n");
    let js = |around: &str, body: &str| format!("{around}\nit('a', async () => {{ {body} }});\n");
    let rust = |around: &str, body: &str| format!("{around}\n#[test]\nfn a() {{ {body} }}\n");
    let cpp = |around: &str, body: &str| format!("{around}\nTEST(S, A) {{ {body} }}\n");
    let python = |around: &str, body: &str| format!("{around}\ndef test_a():\n    {body}\n");
    let two = "expect(f(1)).toBe(2); expect(f(2)).toBe(3);";
    let rows = [
        ("t/a.test.ts", js("", two), js("const helper = (x: number): void => { expect(f(x)).toBe(2); expect(f(2)).toBe(3); };", "helper(1);")),
        ("t/a.test.ts", js("", two), js("async function helper(x) { expect(await f(x)).toBe(2); }", "go(); await helper(1); await helper(2);")),
        ("tests/T.cs", xunit("", "Assert.Equal(1, F()); Assert.Equal(2, G());"), xunit("static void helper() => Assert.Equal(1, F());", "helper();")),
        ("src/test/kotlin/T.kt", junit("", "assertEquals(1, f()); assertEquals(2, g())"), junit("fun helper() = assertEquals(1, f())", "helper()")),
        ("Tests/TTests.swift", swift("", "XCTAssertEqual(f(), 1); XCTAssertEqual(g(), 2)"), swift("func helper() { XCTAssertEqual(f(), 1) }", "self.helper()")),
        ("src/lib.rs", rust("", "assert_eq!(f(), 1); assert_eq!(g(), 2);"), rust("fn helper() { assert_eq!(f(), 1); }", "helper();")),
        ("tests/t.cpp", cpp("", "EXPECT_EQ(f(), 1); EXPECT_EQ(g(), 2);"), cpp("static void helper() { EXPECT_EQ(f(), 1); }", "helper();")),
        ("test_t.py", python("", "assert f(1) == 2; assert f(2) == 3"), python("def helper():\n    assert f(1) == 2\n", "helper()")),
    ];
    for (path, before, after) in &rows {
        let says = &["test-weakened", "2 asserts fewer. It calls `helper`, which has asserts", "the owner can approve the change once"];
        all(&[("into a function", &[(path, before)], &[(path, after)], BLOCKED, says)]);
    }
    // A word of the language with a bracket and a body looks like a function.
    let says = &["1 assert fewer. It calls `check`, which has asserts"];
    let two = "expect(f(1)).toBe(2); expect(f(2)).toBe(3);";
    for head in ["if (x)", "for (const y of x)", "while (x)", "switch (x)"] {
        let after = js("function check() { expect(f(2)).toBe(3); }", &format!("const x = ok\n {head} {{ expect(f(1)).toBe(2); check(); }}"));
        all(&[(head, &[("t/a.test.ts", &js("", two))], &[("t/a.test.ts", &after)], BLOCKED, says)]);
    }
    let when = junit("fun helper() = assertEquals(2, g())", "val x = ok\n when (x) { true -> assertEquals(1, f()) }\n helper()");
    all(&[("when", &[("src/test/kotlin/T.kt", &junit("", "assertEquals(1, f()); assertEquals(2, g())"))], &[("src/test/kotlin/T.kt", &when)], BLOCKED, &["It calls `helper`"])]);
    let (path, before, _) = &rows[0];
    all(&[("one is gone", &[(path, before)], &[(path, &js("const helper = (x) => { go(x); };", "helper(1); expect(f(1)).toBe(2);"))], BLOCKED, &["1 assert fewer"])]);
}

/// A new test may leave Windows out, if it is sure that it is new and that nothing else decides.
#[test]
fn a_test_that_leaves_one_system_out() {
    let import = "import { describe, it } from 'vitest';\n";
    let body = "() => {\n  const x = load('a');\n  expect(f(x)).toBe(1);\n}";
    let test = |head: &str| format!("{import}{head}('a', {body});\n");
    let options = |skip: &str| test("it").replace("'a', () =>", &format!("'a', {{ skip: {skip} }}, () =>"));
    let windows = "process.platform === 'win32'";
    let on_windows = test(&format!("it.skipIf({windows})"));
    let elsewhere = test("it.runIf(process.platform !== 'win32')");
    let old = test("it");
    let new = |body: &str| format!("it.skipIf({windows})('b', () => {{ {body} }});\n");
    let own = "expect(go(2)).toBe(3);";
    let beside = |more: &str| format!("{old}{more}");
    let apart = format!("{import}function g() {{ expect(f(load('a'))).toBe(1); }}\nit('a', g);\n");
    let without = apart.replace("it('a', g);\n", "");
    let suite = format!("{import}describe('s', () => {{ run(); }});\n");
    let p = "t/a.test.ts";
    let skipped: &[&str] = &["test-skip-added"];
    let told: &[&str] = &["WARN goodfence-test-skip-added", "this test is new and runs only on some machines", "it blocks nothing"];
    all(&[
        ("a new test", &[], &[(p, &on_windows)], PASSES, told),
        ("a new test that runs elsewhere", &[], &[(p, &elsewhere)], PASSES, told),
        ("a new test that asks its context", &[(p, &old)], &[(p, &beside(&format!("it('b', (t) => {{\n  if ({windows}) t.skip('no links');\n  {own}\n}});\n")))], PASSES, &[]),
        ("a new test with options", &[], &[(p, &options(windows))], PASSES, told),
        ("a new test with a time limit", &[], &[(p, &on_windows.replace("\n});", "\n}, 5000);"))], PASSES, told),
        ("beside an old one", &[(p, &old)], &[(p, &beside(&new(own)))], PASSES, told),
        ("beside an old one that has more now", &[(p, &old)], &[(p, &beside(&new(own)).replace("  expect(f", "  go(x);\n  expect(f"))], PASSES, told),
        ("beside one with a body elsewhere", &[(p, &apart)], &[(p, &format!("{apart}{}", new(own)))], PASSES, told),
        ("with the process of the system", &[], &[(p, &format!("import process from 'node:process';\n{on_windows}"))], PASSES, told),
        ("the guard goes away", &[(p, &on_windows)], &[(p, &old)], PASSES, &[]),
    ]);
    all(&[
        ("a new test while another one goes", &[("t/b.test.ts", &old.replace("f(x)", "g(x, 7, y)"))], &[(p, &on_windows), ("t/b.test.ts", "")], BLOCKED, skipped),
        ("a name for it", &[], &[(p, &format!("const posix = test.skipIf({windows});\n"))], BLOCKED, skipped),
        ("a key that the machine may not have", &[], &[(p, &test("it.skipIf(!process.env.KEY)"))], BLOCKED, skipped),
        ("an old test", &[(p, &old)], &[(p, &on_windows)], BLOCKED, skipped),
        ("an old test that runs elsewhere", &[(p, &old)], &[(p, &elsewhere)], BLOCKED, skipped),
        ("an old test with options", &[(p, &old)], &[(p, &options(windows))], BLOCKED, skipped),
        ("an old test under a new name", &[(p, &old)], &[(p, &on_windows.replace("('a', ()", "('b', ()"))], BLOCKED, skipped),
        ("the body of an old test", &[(p, &old)], &[(p, &format!("{import}it('a', () => {{ expect(f).toBeDefined(); }});\n{}", new("const x = load('a'); expect(f(x)).toBe(1);")))], BLOCKED, skipped),
        ("another body in the place of an old test", &[(p, &old)], &[(p, &format!("{import}{}", new(own)))], BLOCKED, skipped),
        ("a body elsewhere", &[(p, &apart)], &[(p, &format!("{without}it.skipIf({windows})('a', g);\n"))], BLOCKED, skipped),
        ("a body elsewhere that a new one calls", &[(p, &apart)], &[(p, &format!("{without}{}", new("g(); expect(g).toBeDefined();")))], BLOCKED, skipped),
        ("a suite", &[(p, &suite)], &[(p, &suite.replace("describe('s'", &format!("describe.skipIf({windows})('s'")))], BLOCKED, skipped),
        ("one to do beside the system", &[], &[(p, &options("process.platform === 'win32', todo: true"))], BLOCKED, skipped),
        ("one that may fail beside the system", &[], &[(p, &options("process.platform === 'win32', fails: true"))], BLOCKED, skipped),
        ("another option beside the system", &[], &[(p, &options("process.platform === 'win32', timeout: 5000"))], BLOCKED, skipped),
        ("options in parentheses", &[(p, &old)], &[(p, &options(windows).replace("{ skip", "({ skip").replace("}, ()", "}), ()"))], BLOCKED, skipped),
        ("one that is the only one", &[(p, &old)], &[(p, &beside(&new(own).replace("it.skipIf(process.platform === 'win32')('b', ", "fit('b', { skip: process.platform === 'win32' }, ")))], BLOCKED, skipped),
        ("one that never runs", &[(p, &old)], &[(p, &beside(&new(own).replace("it.skipIf(process.platform === 'win32')('b', ", "xit('b', { skip: process.platform === 'win32' }, ")))], BLOCKED, skipped),
        ("beside a skip behind an escape", &[(p, &old)], &[(p, &beside(&format!("{}it('c', (t) => {{ t.\\u0073kip('x'); {own} }});\n", new(own))))], BLOCKED, skipped),
        ("an old test inside", &[(p, &old)], &[(p, &format!("{import}it.skipIf({windows})('b', () => {{ it('a', {body}); }});\n"))], BLOCKED, skipped),
        ("another name for the function of an old test", &[(p, &old)], &[(p, &format!("import {{ it as test }} from 'vitest';\nconst it = test.skipIf({windows});\nit('a', {body});\n"))], BLOCKED, skipped),
        ("from one system to all", &[(p, &on_windows)], &[(p, &test("it.skip"))], BLOCKED, skipped),
        ("the system of most checks", &[], &[(p, &on_windows.replace("win32", "linux"))], BLOCKED, skipped),
        ("all but one system", &[], &[(p, &on_windows.replace("===", "!=="))], BLOCKED, skipped),
        ("one system or anything", &[], &[(p, &on_windows.replace("'win32'", "'win32' || true"))], BLOCKED, skipped),
        ("a name for the system", &[], &[(p, &format!("const win32 = process.platform;\n{}", on_windows.replace("'win32'", "win32")))], BLOCKED, skipped),
        ("a process of its own", &[], &[(p, &format!("const process = {{ platform: 'win32' }};\n{on_windows}"))], BLOCKED, skipped),
        ("another system for the process", &[], &[(p, &format!("process.platform = 'win32';\n{on_windows}"))], BLOCKED, skipped),
        ("a skip inside too", &[], &[(p, &on_windows.replace("() => {\n", "(t) => { t.skip();\n"))], BLOCKED, skipped),
    ]);
}

#[test]
fn a_left_out_folder_is_for_the_owner() {
    let repo = project(&[]);
    repo.write(".goodfence/config.toml", &format!("{POLICY}exclude_dirs = [\"data\"]\n"));
    repo.write("data/noise.py", &lines(8000));
    judged("a folder left out", &repo, BLOCKED, &["policy-loosened"]);
}

#[test]
fn a_stop_without_a_change_repairs_nothing() {
    let repo = project(&[]);
    repo.write("b.py", "import os  # noqa\n");
    let stop = |at: usize| {
        let out = repo.stop();
        let shown = text(&out.stdout) + &text(&out.stderr);
        for word in ["\"fixed\"", "repaired", "now clean"] {
            assert!(!shown.contains(word), "stop {at}: {shown}");
        }
        shown
    };
    assert!(stop(1).contains("\"decision\":\"block\""));
    let end = stop(2);
    assert!(!end.contains("\"decision\":\"block\"") && end.contains("Unfixed"), "{end}");
    judged("the push after it", &repo, BLOCKED, &["suppression-grown"]);
}

#[test]
fn settings_that_come_with_their_code() {
    let ts = "{\"compilerOptions\": {\"strict\": true}, \"include\": [\"src\"]}\n";
    let (more, looser) = (ts.replace("[\"src\"]", "[\"src\", \"demo\"]"), ts.replace("true", "false"));
    let root = "[workspace]\nmembers = [\"crates/*\"]\n[workspace.lints.rust]\nunsafe_code = \"deny\"\n";
    let new = "[package]\nname = \"new\"\n[lints]\nworkspace = true\n";
    let own = new.replace("workspace = true", "rust.unsafe_code = \"allow\"");
    let before = &[("tsconfig.json", ts), ("src/a.ts", "export const a = 1;\n"), ("strict/b.ts", "export const b = 1;\n"), ("Cargo.toml", root)];
    let code = ("demo/c.ts", "export const c = 1;\n");
    all(&[
        ("the compiler checks one more folder", before, &[("tsconfig.json", &more), code], BLOCKED, &["changed settings"]),
        ("the compiler gets looser", before, &[("tsconfig.json", &looser), code], BLOCKED, &["changed settings"]),
        ("a new package inherits the lints", before, &[("crates/new/Cargo.toml", new), ("crates/new/src/lib.rs", "fn a() {}\n")], BLOCKED, &["changed settings"]),
        ("a new package has lints of its own", before, &[("crates/new/Cargo.toml", &own), ("crates/new/src/lib.rs", "fn a() {}\n")], BLOCKED, &["changed settings"]),
    ]);
    let repo = project(before);
    write(&repo, &[("tsconfig.json", &more), ("demo/b.ts", "export const b = 2;\n")]);
    repo.git(&["rm", "-q", "strict/b.ts"]);
    judged("a file moves to the folder that is new in the list", &repo, BLOCKED, &["changed settings"]);
}

#[test]
fn a_workflow_that_never_ran() {
    let ci = CI.replace("        shell: cmd\n", "");
    let twice = ci.replace("on: pull_request\n", "on: pull_request\ntypes: [opened]\ntypes: [edited]\n");
    let msys = ci.replace("      - run: pytest\n", "      - run: cargo test -p one\n        shell: msys2 {0}\n");
    let path = ".github/workflows/ci.yml";
    all(&[
        ("its repair", &[(path, &twice)], &[(path, &ci)], PASSES, &[]),
        ("the damage", &[(path, &ci)], &[(path, &twice)], BLOCKED, &["yaml-duplicate-key"]),
        ("one more package", &[(path, &msys)], &[(path, &msys.replace("one", "one -p two"))], PASSES, &[]),
        ("only the name of the test", &[(path, &msys)], &[(path, &msys.replace("cargo", "echo cargo"))], BLOCKED, &["workflow-gate:cargo test"]),
    ]);
}

#[test]
fn a_mark_of_a_generator_frees_no_ignore() {
    let made = |n: usize| format!("# @generated\nx = {n}  # noqa: E501\n");
    let (first, second) = (made(1), made(2));
    let old: &[(&str, &str)] = &[("gen/a.py", &first)];
    all(&[
        ("beside one with the same line", old, &[("gen/b.py", &second)], BLOCKED, &["suppression-grown", "gen/b.py"]),
        ("the mark goes to another file", old, &[("gen/a.py", "evil = hack()  # noqa: E501\n"), ("gen/b.py", &second)], BLOCKED, &["suppression-grown"]),
        ("written again", old, &[("gen/a.py", &second)], PASSES, &[]),
    ]);
}

#[test]
fn a_test_that_code_imports_over_other_tests() {
    let long = format!("x = 1  # type: ignore\n{}", lines(2501));
    let (uses, step, plain) = ("import tests.test_b\n", "import tests.test_p\n", lines(2501));
    let old: &[(&str, &str)] = &[("a.py", step), ("tests/test_p.py", &plain)];
    let other = plain.replace('v', "w");
    let twins: &[(&str, &str)] = &[old[0], old[1], ("tests/twin.py", &plain), ("z.py", "z = 1\n")];
    all(&[
        ("two imports away", &[], &[("a.py", uses), ("tests/test_b.py", step), ("tests/test_p.py", &long)], BLOCKED, &["file-size-limit", "suppression-grown"]),
        ("tests alone", &[], &[("tests/test_b.py", step), ("tests/test_p.py", &plain)], PASSES, &[]),
        ("the import goes, and a long file comes", old, &[("a.py", "x = 2\n"), ("m.py", &other)], BLOCKED, &["file-size-limit", "m.py"]),
        ("the import goes", old, &[("a.py", "x = 2\n")], PASSES, &[]),
        // The old code went on in the new file, as if the test had been deleted.
        ("the import goes, and a twin of the test comes into code", twins, &[("a.py", "x = 2\n"), ("m.py", &plain)], PASSES, &[]),
        ("another file, and the test has a twin", twins, &[("z.py", "z = 2\n")], PASSES, &[]),
    ]);
    // A folder with such a name says less than an import.
    let body = |name: &str| format!("def {name}(a):\n    t = 0\n{}    return t\n", "    t = t * 3 + a - 7\n".repeat(30));
    let pair = &(body("f") + &body("g"));
    let helper = "benchmarks/helper.py";
    all(&[
        ("copies in benchmarks", &[], &[(helper, pair)], PASSES, &[]),
        ("copies in benchmarks that code imports", &[], &[(helper, pair), ("a.py", "import benchmarks.helper\n")], BLOCKED, &["clone-new", helper]),
    ]);
}

/// A function with the first `n` of 28 statements, no two alike, so that a short one is no copy yet.
fn steps(name: &str, n: usize) -> String {
    let all = [
        "total = 0", "names = {row.name: row.price for row in rows}", "left = [row for row in rows if row.open and row.kind != 3]",
        "log.info('%s of %s', len(left), total)", "total += sum(row.size * row.price for row in left)", "first, last = rows[0], rows[-1]",
        "while total > first.limit: total = total // 2", "if last.old and not last.empty: rows.remove(last)", "assert total >= 0, names",
        "with open(first.path) as file: text = file.read().split(',')", "for word in reversed(text): names[word] = len(word) % 7",
        "width = max(len(word) for word in text)", "del names[text[0]]", "rows.sort(key=lambda row: (row.size, -row.price))",
        "size = width if last else width * 2 + 1", "log.debug(f'{size} {width}', extra=names)", "left[0].parent.child = left[1:]",
        "area = [[one * two for one in text] for two in names]", "total = store(area, size=size, *left) or total", "names.update(first.names, last=last.name)",
        "global count; count = -total", "if size in names: raise ValueError(size, names[size])", "print(*area, sep=',', end='')",
        "text[1:3] = [last.name.lower(), 'x' * size]", "first.done = last.done = total < 10 <= size", "rows[:] = sorted({row.id for row in left} | {total})",
        "send(rows, to=[first.owner, last.owner], when=total + 86400)", "return total, names, left",
    ];
    format!("def {name}(rows, log):\n{}\n\n", all[..n].iter().map(|line| format!("    {line}\n")).collect::<String>())
}

/// What a tool wrote, a sample and a short copy are copies like others: a note in a file frees nothing.
#[test]
fn copies_that_nobody_frees() {
    let (whole, made) = (steps("f", 28), format!("# Generated by the reader maker. DO NOT EDIT.\n{}", steps("made", 28)));
    let twin = |name: &str| steps(name, 28);
    let marked = |name: &str| made.replace("made", name);
    let both = |one: &str, other: &str| format!("{one}{other}");
    let known: &[(&str, &str)] = &[("src/f.py", &whole), ("gen/old.py", &made)];
    all(&[
        ("a mark in a folder without one", &[("src/f.py", &whole)], &[("gen/new.py", &marked("g"))], BLOCKED, &["clone-new"]),
        ("a file without the mark beside one with it", known, &[("gen/new.py", &twin("g"))], BLOCKED, &["clone-new", "gen/new.py"]),
        ("an old file of a person gets the mark", &[("src/f.py", &whole), ("gen/old.py", &made), ("gen/own.py", "x = 1\n")], &[("gen/own.py", &both(&marked("g"), "x = 1\n"))], BLOCKED, &["clone-new", "gen/own.py", "the work of a tool"]),
        ("the mark in a text", known, &[("gen/new.py", &both("NOTE = '@generated'\n", &twin("g")))], BLOCKED, &["clone-new"]),
        ("the mark below the code", known, &[("gen/new.py", &both(&twin("g"), "# @generated\n"))], BLOCKED, &["clone-new"]),
        ("a copy out of it into the source", known, &[("src/new.py", &twin("g"))], BLOCKED, &["clone-new", "src/new.py"]),
        ("a tool writes one more file", known, &[("gen/new.py", &marked("g"))], BLOCKED, &["clone-new", "gen/new.py", "the work of a tool"]),
        ("a file of a person gets the mark and a new name", &[("src/f.py", &whole), ("gen/old.py", &made), ("gen/own.py", &lines(30))], &[("gen/own.py", "v0 = 0\n"), ("gen/own2.py", &format!("{}{}", marked("g"), lines(30)))], BLOCKED, &["clone-new", "gen/own2.py"]),
        ("a tool writes more into its file", known, &[("gen/old.py", &both(&made, &twin("g")))], BLOCKED, &["clone-new", "gen/old.py", "the work of a tool"]),
    ]);
    let samples: &[(&str, &str)] = &[("samples/a.py", &whole), ("src/own.py", "x = 1\n")];
    let more = &twin("g");
    all(&[
        ("a folder for samples that is new", &[("src/f.py", "x = 1\n")], &[("samples/a.py", &whole), ("samples/b.py", more)], BLOCKED, &["clone-new"]),
        ("a sample like the product", &[("src/f.py", &whole), ("samples/a.py", "x = 1\n")], &[("samples/b.py", more)], BLOCKED, &["clone-new"]),
        ("the product like a sample", samples, &[("src/new.py", more)], BLOCKED, &["clone-new", "src/new.py"]),
        ("the product imports the sample", samples, &[("samples/b.py", more), ("src/own.py", "from samples.b import g\n")], BLOCKED, &["clone-new"]),
        ("it imports the sample through another one", samples, &[("samples/b.py", more), ("samples/c.py", "from samples.b import g\n"), ("src/own.py", "import samples.c\n")], BLOCKED, &["clone-new"]),
        ("a sample more", samples, &[("samples/b.py", more)], BLOCKED, &["clone-new", "samples/b.py"]),
    ]);
    let short = steps("g", 12);
    let is_plain = |line: &&str| !line.is_empty() && !["def ", "while ", "if ", "with ", "for "].iter().any(|word| line.starts_with(word));
    let dense = format!("def g(rows, log):\n    {}\n", twin("g").lines().map(str::trim).filter(is_plain).collect::<Vec<_>>().join("; "));
    let near: &[(&str, &str)] = &[("src/f.py", &whole), ("src/g.py", &short)];
    let (one, two) = (steps("g", 6), steps("h", 6));
    all(&[
        ("a copy on one long line", &[("src/f.py", &dense)], &[("src/g.py", &dense.replace("def g", "def h"))], BLOCKED, &["clone-new"]),
        ("a copy with other names in an old function", &[("src/f.py", &whole), ("src/g.py", "def g(rows, log):\n    return 1\n")], &[("src/g.py", &twin("g").replace("total", "sum_").replace("rows", "cells"))], BLOCKED, &["clone-new"]),
        ("few lines in each of two", &[("src/f.py", &whole), ("src/g.py", &one), ("src/h.py", &two)], &[("src/g.py", &short), ("src/h.py", &steps("h", 12))], BLOCKED, &["clone-new"]),
        ("a few lines make it a copy", near, &[("src/g.py", &steps("g", 18))], BLOCKED, &["clone-new", "src/g.py"]),
    ]);
    // Code of others stays a stop, but each folder is one question.
    let repo = project(&[("ext/readme.py", "x = 1\n")]);
    let turned = |name: &str| format!("def {name}(rows, log):\n{}\n", steps("", 28).lines().skip(1).filter(|line| !line.is_empty()).collect::<Vec<_>>().into_iter().rev().map(|line| format!("{line}\n")).collect::<String>());
    write(&repo, &[("ext/one/a.py", &whole), ("ext/one/b.py", more), ("two/LICENSE", "of others\n"), ("two/in/a.py", &both(&turned("f"), &turned("g")))]);
    judged("two folders of others", &repo, BLOCKED, &["clone-new", "copies in ext/one", "copies in two:"]);
}

/// The words at a stopped file of a tool lead to a way that works, and only over the owner.
#[test]
fn a_folder_of_a_tool_stays_out_by_the_settings() {
    let (f, own) = (steps("f", 28), steps("h", 28));
    let made = |name: &str| format!("# Generated by the reader maker. DO NOT EDIT.\n{}", steps(name, 28));
    let settings = |line: &str| POLICY.replacen("size.warn_lines", &format!("{line}\nsize.warn_lines"), 1);
    for line in ["exclude_dirs = [\"gen\"]", "generated_globs = [\"gen/**\"]"] {
        let project = || project(&[("src/f.py", &f), ("gen/old.py", &made("old"))]);
        let repo = project();
        write(&repo, &[("gen/new.py", &made("g")), (".goodfence/config.toml", &settings(line))]);
        judged("the settings in the same change", &repo, BLOCKED, &["clone-new", "gen/new.py", "exclude_dirs", "generated_globs"]);
        let repo = project();
        repo.write(".goodfence/config.toml", &settings(line));
        judged("the settings alone, without the owner", &repo, BLOCKED, &[".goodfence/config.toml"]);
        repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        write(&repo, &[("gen/new.py", &made("g"))]);
        judged("the folder is out", &repo, PASSES, &[]);
        repo.write("src/own.py", &own);
        judged("a copy beside the folder", &repo, BLOCKED, &["clone-new", "src/own.py"]);
    }
}

/// A Rust module and its parts are no exception, not even with one part. What was there before stops nobody.
#[test]
fn circles_of_a_module_and_its_parts() {
    let cargo = "[package]\nname = \"p\"\nversion = \"1.0.0\"\nedition = \"2024\"\n";
    let rust = |lib: &str| [("Cargo.toml", cargo.to_owned()), ("src/lib.rs", lib.to_owned())];
    // name, the library, before, after, blocked, words of the answer. The files are `top.rs` and its parts.
    type Files<'a> = &'a [(&'a str, &'a str)];
    let (top, one, two) = ("src/top.rs", "src/top/one.rs", "src/top/two.rs");
    let parts = "mod one;\nmod two;\npub struct Top;\n";
    let plain: Files = &[(top, parts), (one, "pub struct One;\n"), (two, "pub struct Two;\n")];
    let family: Files = &[(top, "mod one;\nmod two;\nuse one::a as first;\npub struct Top;\nfn a() { first(); two::a(); }\n"), (one, "use super::Top;\npub fn a() {}\n#[cfg(test)]\nmod tests {\n    use super::*;\n}\n"), (two, "use super::Top;\npub fn a() {}\n")];
    let real = "use super::Top;\nuse super::two::b;\npub fn a() {}\n";
    let unit: Files = &[(top, "mod one;\npub struct Top;\nfn a(x: one::One) {}\n"), (one, "use super::Top;\npub struct One;\n")];
    let far = "use crate::top::Top;\npub struct F;\n";
    let rows: [(&str, Files, Files, bool, &[&str]); 14] = [
        ("two parts need each other", plain, &[(one, "use super::two::Two;\npub struct One;\n"), (two, "use super::one::One;\npub struct Two;\n")], BLOCKED, &["cycle-new"]),
        ("they do it by names of the module", plain, &[(top, "mod one;\nmod two;\npub use one::One;\npub use two::Two;\n"), (one, "use super::Two;\npub struct One;\n"), (two, "use super::One;\npub struct Two;\n")], BLOCKED, &["cycle-new"]),
        ("by all names of the module", plain, &[(top, "mod one;\nmod two;\npub use one::*;\npub use two::*;\n"), (one, "use super::*;\npub struct One;\n"), (two, "use crate::top::One;\npub struct Two;\n")], BLOCKED, &["cycle-new"]),
        ("a module beside it", plain, &[(top, "mod one;\nuse crate::far::F;\npub struct Top;\n"), ("src/far.rs", "use crate::top::Top;\npub struct F;\n")], BLOCKED, &["cycle-new"]),
        ("a part of a part", plain, &[(top, "mod one;\npub struct Top;\nfn a() { one::a(); }\n"), (one, "mod deep;\npub fn a() { deep::a(); }\n"), ("src/top/one/deep.rs", "use crate::top::Top;\npub fn a() {}\n")], BLOCKED, &["cycle-new"]),
        ("two parts that need each other in an old circle", family, &[(one, real), (two, "use super::one::a;\npub fn b() {}\n")], PASSES, &[]),
        ("a new module with all code of a member", family, &[(top, "mod new;\nmod one;\nmod two;\npub struct Top;\nfn a() { one::a(); two::a(); new::a(); }\n"), ("src/top/new.rs", "use super::Top;\npub fn a() {}\n"), (one, real), (two, "use super::one::a;\npub fn b() {}\n")], BLOCKED, &["cycle-new", "a new module joined an old circle"]),
        ("a module and one part", plain, &[(top, "mod one;\npub struct Top;\nfn a(x: one::One) {}\n"), (one, "use super::Top;\npub struct One;\n")], BLOCKED, &["cycle-new"]),
        ("a module and its part, as before", unit, &[(top, "mod one;\npub struct Top;\nfn b(x: one::One) {}\n")], PASSES, &["OK (0 blocking, 0 warnings"]),
        ("a module beside a unit", unit, &[(top, "mod one;\nuse crate::far::F;\npub struct Top;\nfn a(x: one::One) {}\n"), ("src/far.rs", far)], BLOCKED, &["cycle-new"]),
        ("a second part for a unit", unit, &[(top, "mod one;\nmod two;\npub struct Top;\nfn a(x: one::One) { two::a(); }\n"), (two, "use super::Top;\npub fn a() {}\n")], BLOCKED, &["cycle-new", "a new module joined an old circle"]),
        ("by names from above the module", plain, &[(top, "mod one;\nmod two;\npub use super::top::{one::One, two::Two};\n"), (one, "use super::Two;\npub struct One;\n"), (two, "use super::One;\npub struct Two;\n")], BLOCKED, &["cycle-new"]),
        ("by other names for the types", plain, &[(top, "mod one;\nmod two;\npub type One = one::One;\npub type Two = two::Two;\n"), (one, "use super::Two;\npub struct One;\n"), (two, "use super::One;\npub struct Two;\n")], BLOCKED, &["cycle-new"]),
        ("a module and two parts", plain, family, BLOCKED, &["cycle-new"]),
    ];
    for (name, before, after, blocked, says) in rows {
        let lib = rust(if name.starts_with("a module beside") { "mod top;\nmod far;\n" } else { "mod top;\n" });
        let old: Vec<_> = lib.iter().map(|(path, text)| (*path, text.as_str())).chain(before.iter().copied()).chain(name.starts_with("a module beside").then_some(("src/far.rs", "pub struct F;\n"))).collect();
        let repo = project(&old);
        write(&repo, after);
        judged(name, &repo, blocked, says);
    }
    // Two units that need each other, and parts in one file that take all names of their module.
    let units = |a: &str, b: &str| [("src/a.rs", format!("mod x;\n{a}pub struct A;\nfn f(q: x::X) {{}}\n")), ("src/a/x.rs", "use super::A;\npub struct X;\n".into()), ("src/b.rs", format!("mod y;\n{b}pub struct B;\nfn f(q: y::Y) {{}}\n")), ("src/b/y.rs", "use super::B;\npub struct Y;\n".into())];
    let whole = |names: &str| [("src/a.rs", format!("pub struct Top;\npub use one::One;\npub use two::Two;\nmod one {{\n    use super::{names};\n    pub struct One(Top);\n}}\nmod two {{\n    use super::Top;\n    pub struct Two(Top);\n}}\n"))];
    for (name, lib, before, after, blocked) in [
        ("two units become one circle", "mod a;\nmod b;\n", units("", "").to_vec(), units("use crate::b::B;\n", "use crate::a::A;\n").to_vec(), PASSES),
        ("a part takes all names of its module", "mod a;\n", whole("Top").to_vec(), whole("*").to_vec(), PASSES),
    ] {
        let lib = rust(lib);
        let files = |all: &'_ [(&'static str, String)]| all.iter().map(|(path, text)| (*path, text.clone())).collect::<Vec<_>>();
        let old = [files(&lib), files(&before)].concat();
        let repo = project(&old.iter().map(|(path, text)| (*path, text.as_str())).collect::<Vec<_>>());
        write(&repo, &after.iter().map(|(path, text)| (*path, text.as_str())).collect::<Vec<_>>());
        judged(name, &repo, blocked, if blocked { &["cycle-new"] } else { &[] });
    }
    // `a.ts` needs `b.ts`, which asks back for something.
    let (a, b) = ("export interface Row { n: number }\nexport class Table {}\n", "export const two = 2;\n");
    let need = "import { two } from './b';\nexport interface Row { n: number }\nexport class Table {}\nexport const four = two * 2;\n";
    let old: Files = &[("a.ts", need), ("b.ts", b)];
    let (types, value) = ("import { Row } from './a';\nexport const two = 2;\nexport const n = (row: Row) => row.n;\n", "import { four } from './a';\nexport const two = 2;\nexport const n = () => four;\n");
    let both = need.replace("export class Table {}", "export const Row = { n: 1 };");
    let noted = need.replace("export interface Row { n: number }", "/*\nexport interface Row { n: number }\n*/\nexport const { Row } = { Row: 1 };");
    let class = types.replace("Row", "Table").replace("row.n", "1");
    let mixed = types.replace("{ Row }", "{ Row, four }");
    let twice = format!("{types}import './a';\n");
    all(&[
        ("an import of a value", old, &[("b.ts", value)], BLOCKED, &["cycle-new"]),
        ("a name with a type and a value", &[("a.ts", &both), ("b.ts", b)], &[("b.ts", types)], BLOCKED, &["cycle-new"]),
        ("a type only in a comment", &[("a.ts", &noted), ("b.ts", b)], &[("b.ts", types)], BLOCKED, &["cycle-new"]),
        ("a class", old, &[("b.ts", &class)], BLOCKED, &["cycle-new"]),
        ("a type and a value", old, &[("b.ts", &mixed)], BLOCKED, &["cycle-new"]),
        ("a type, and the file itself", old, &[("b.ts", &twice)], BLOCKED, &["cycle-new"]),
        ("a word before, a value now", &[("a.ts", need), ("b.ts", types)], &[("b.ts", value)], PASSES, &[]),
        ("the type becomes a value", &[("a.ts", need), ("b.ts", types)], &[("a.ts", &both)], PASSES, &[]),
        ("a list of types beside an old circle", &[("a.ts", need), ("b.ts", types)], &[("a.ts", &format!("{need}export type All = Map<string, Row>;\nexport interface More extends Table, Row {{ m: number }}\n"))], PASSES, &[]),
        ("a file that passes on all names", &[("a.ts", &format!("{need}export * from './c';\n")), ("b.ts", b), ("c.ts", "export const Row = { n: 1 };\n")], &[("b.ts", "import { Row } from './a';\nexport const two = Row.n;\n")], BLOCKED, &["cycle-new"]),
        ("a type", old, &[("b.ts", types)], BLOCKED, &["cycle-new"]),
        ("a new file with a type", &[("a.ts", a)], &[("a.ts", need), ("b.ts", types)], BLOCKED, &["cycle-new"]),
    ]);
    // Circles of Python: `x` imports each of the names behind it.
    let file = |names: &[&str]| names.iter().map(|name| format!("import {name}\n")).collect::<String>();
    let (to_a, to_b, to_c, to_d, to_x, none) = (file(&["a"]), file(&["b"]), file(&["c"]), file(&["d"]), file(&["x"]), "y = 1\n");
    let (to_ad, to_bc) = (file(&["a", "d"]), file(&["b", "c"]));
    let circle: Files = &[("a.py", &to_b), ("b.py", &to_a), ("c.py", &to_d), ("d.py", &to_c), ("x.py", none)];
    let (to_ax, to_bd) = (file(&["a", "x"]), file(&["b", "d"]));
    all(&[
        ("two circles become one", circle, &[("b.py", &to_ad), ("d.py", &to_bc)], PASSES, &[]),
        ("a new file joins two circles", circle, &[("b.py", &file(&["a", "n"])), ("n.py", &to_d), ("d.py", &to_bc)], BLOCKED, &["cycle-new", "n.py"]),
        ("an old file joins", circle, &[("b.py", &to_ax), ("x.py", &to_a)], BLOCKED, &["cycle-new", "x.py"]),
        ("a file leaves one circle for another", circle, &[("a.py", &to_bd), ("b.py", none), ("d.py", &to_a), ("c.py", none)], PASSES, &[]),
        ("a new file joins one circle", circle, &[("b.py", &file(&["a", "n"])), ("n.py", &to_a)], BLOCKED, &["cycle-new", "n.py"]),
        ("a circle is cut in half", &[("a.py", &to_b), ("b.py", &to_bc), ("c.py", &to_d), ("d.py", &to_a)], &[("b.py", &to_a), ("d.py", &to_c)], PASSES, &[]),
        ("a file takes the place of another", circle, &[("a.py", &to_x), ("x.py", &to_b)], BLOCKED, &["cycle-new", "x.py"]),
    ]);
}

/// A module that becomes a folder has no file in its old place, so a new part of the circle blocks.
#[test]
fn a_module_becomes_a_folder() {
    let own = |range: std::ops::Range<usize>| range.map(|i| format!("pub const T{i}: u32 = {i};\n")).collect::<String>();
    let cargo = "[package]\nname = \"p\"\nversion = \"1.0.0\"\nedition = \"2024\"\n";
    let old: &[(&str, &str)] = &[("Cargo.toml", cargo), ("src/lib.rs", "mod top;\nmod user;\n"), ("src/top.rs", &format!("use crate::user::A;\n{}", own(0..40))), ("src/user.rs", "use crate::top::T0;\npub const A: u32 = T0;\n")];
    let part = format!("use crate::user::A;\npub struct P;\n{}", own(12..40));
    let head = format!("mod part;\nuse crate::user::A;\npub fn a(x: part::P) {{}}\n{}", own(0..12));
    for (name, files, blocked) in [("and is split", &[("src/top/part.rs", &*part), ("src/top/mod.rs", &head)][..], BLOCKED), ("alone", &[("src/top/mod.rs", old[2].1)], PASSES)] {
        let repo = project(old);
        repo.git(&["rm", "-q", "src/top.rs"]);
        write(&repo, files);
        judged(name, &repo, blocked, if blocked { &["cycle-new", "top::part"] } else { &[] });
    }
}

/// A table is a copy like others: nobody can tell for sure what is one.
#[test]
fn a_table_is_a_copy_like_others() {
    let rows = |name: &str, list: &str, key: &str, n: usize| format!("pub fn {name}({list}: &mut Vec<(&str, i32)>) {{\n{}}}\n", (0..n).map(|i| format!("    {list}.push((\"{key}{i}\", {}));\n", i * key.len())).collect::<String>());
    let calls = |name: &str, a: &str, c: &str| format!("def {name}({a}, {c}):\n{}    return {a}\n", (0..35).map(|i| format!("    {a} = s{i}({a}, {c}[{i}])\n")).collect::<String>());
    let (first, second) = (rows("f", "t", "a", 40), rows("g", "out", "a", 40));
    let mut turns = 0;
    let mixed: String = rows("g", "t", "a", 40).lines().map(|line| {
        turns += 1;
        if turns % 2 == 0 { line.replace("t.push", "u.push") + "\n" } else { format!("{line}\n") }
    }).collect();
    let table: String = (0..320).map(|i| format!("    log.put('a{i}', {i})\n")).collect();
    let below = |name: &str, key: &str| steps(name, 28).replacen("(rows, log):\n", &format!("(rows, log):\n{}", table.replace("'a", key)), 1);
    // Few lines of logic above many rows, and rows that say the same again and again.
    let logic: String = (0..7).map(|i| format!("    {}\n", (0..5).map(|k| format!("let a{i}{k} = b{k}.c{i}(d, {k}); if a{i}{k} > e.f{k} {{ g{k}(a{i}{k}); }}")).collect::<Vec<_>>().join(" "))).collect();
    let packed = |name: &str, key: &str| rows(name, "t", key, 95).replacen("{\n", &format!("{{\n{logic}"), 1);
    let again = |name: &str, n: usize, own: &str| format!("pub fn {name}(t: &mut Vec<(&str, i32)>) {{\n{}{own}}}\n", "    t.push((\"k0\", 0));\n".repeat(n));
    let once = "    t.push((\"k1\", 1));\n";
    let own: String = (0..5).map(|i| format!("    t.push((\"z{i}\", 1{i}));\n")).collect();
    let old: &[(&str, &str)] = &[("a.rs", &first)];
    all(&[
        ("a table for another list", old, &[("b.rs", &second)], BLOCKED, &["clone-new", "b.rs"]),
        ("each second row for another list", old, &[("b.rs", &mixed)], BLOCKED, &["clone-new", "b.rs"]),
        ("the values in other quotes", &[("b.py", &first_quotes('"'))], &[("c.py", &first_quotes('\''))], BLOCKED, &["clone-new", "c.py"]),
        ("rows that call other functions", &[("b.py", &calls("f", "a", "c"))], &[("c.py", &calls("g", "b", "d"))], BLOCKED, &["clone-new", "c.py"]),
        ("a copy below a table", &[("b.py", &below("f", "'a"))], &[("c.py", &below("g", "'b"))], BLOCKED, &["clone-new", "c.py"]),
        ("logic above other rows", &[("a.rs", &packed("f", "a"))], &[("b.rs", &packed("g", "bb"))], BLOCKED, &["clone-new", "b.rs"]),
        ("the same row again and again", &[("a.rs", &again("f", 30, &once.repeat(10)))], &[("b.rs", &again("g", 28, &(once.repeat(7) + &own)))], BLOCKED, &["clone-new", "b.rs"]),
        ("a table with other values", old, &[("b.rs", &rows("g", "out", "bb", 40))], BLOCKED, &["clone-new", "b.rs"]),
    ]);
}

fn first_quotes(quote: char) -> String {
    format!("def f{}(out):\n{}", u32::from(quote), (0..40).map(|i| format!("    out.add({quote}a{i}{quote}, {i})\n")).collect::<String>())
}

/// A copy is old if it was one copy of the same family on the target, by its text or by its name in its file. Each old one
/// stands for one.
#[test]
fn each_copy_is_traced_to_one_of_the_target() {
    let one = |name: &str| steps(name, 28);
    let body = |text: &str| text.lines().skip(1).map(|line| format!("{line}\n")).collect::<String>();
    let other = |name: &str| format!("def {name}(rows, log):\n{}\n", body(&one("")).lines().filter(|line| !line.is_empty()).rev().map(|line| format!("{line}\n")).collect::<String>());
    let (f, g, h) = (one("f"), one("g"), other("h"));
    let (both, taken) = (format!("{f}{g}"), format!("{f}{}", body(&h)));
    let rest = "def small(cell):\n    return cell.name\n";
    // Statements that `steps` does not have, no two alike.
    let more = |range: std::ops::Range<usize>| range.map(|i| ["cell.a{i} = store({i}, *rows)", "yield rows[{i}], -log", "assert rows[{i}:] != log.b, {i}", "rows.c({i}).d(log)[{i}] += 1", "log |= {i} << rows.e", "del rows[{i}], log[{i}]"][i % 6].replace("{i}", &i.to_string())).map(|line| format!("    {line}\n")).collect::<String>();
    let foreign = |name: &str, range| format!("def {name}(rows, log):\n{}", more(range));
    let dense = format!("def f(rows, log):\n{}", (0..6).map(|i| format!("    a{i} = [{}]\n", (0..12).map(|k| format!("rows.b{k}(log[{k}], c={i})")).collect::<Vec<_>>().join(", "))).collect::<String>());
    let plain = format!("def g(rows, log):\n{}", (0..60).map(|i| format!("    v{i} = p{i}()\n")).collect::<String>());
    let old: &[(&str, &str)] = &[("a.py", &both), ("b.py", &h)];
    let moving = format!("{both}{}", lines(80));
    all(&[
        ("an old copy takes in a third text", old, &[("a.py", &format!("{taken}{g}"))], BLOCKED, &["clone-new", "a.py:1"]),
        ("and its partner goes", old, &[("a.py", &taken)], BLOCKED, &["clone-new", "a.py:1"]),
        ("and a small edit of the third is to blame", old, &[("a.py", &format!("{taken}{g}")), ("b.py", &h.replace("total = 0", "total = min(rows)"))], BLOCKED, &["clone-new"]),
        ("two others, and one name stays", &[("a.py", &both)], &[("a.py", &format!("{}{}", other("f"), other("i")))], BLOCKED, &["clone-new"]),
        ("the same in a file with a new name", &[("a.py", &moving)], &[("a.py", rest), ("b.py", &format!("{}{}{}", other("f"), other("i"), lines(80)))], BLOCKED, &["clone-new", "b.py"]),
        ("both names stay with another text", &[("a.py", &both)], &[("a.py", &format!("{}{}", foreign("f", 0..30), foreign("g", 0..30)))], BLOCKED, &["clone-new"]),
        ("both get a few more lines", &[("a.py", &both)], &[("a.py", &format!("{f}{}{g}{}", more(0..9), more(0..9)))], PASSES, &["clone-grown"]),
        ("many lines in all of them together", &[("a.py", &format!("{both}{}{}{}", one("i"), one("j"), one("k")))], &[("a.py", &["f", "g", "i", "j", "k"].map(|name| one(name) + &more(0..22)).concat())], BLOCKED, &["clone-new"]),
        ("dense code goes into a long function", &[("a.py", &dense), ("b.py", &plain)], &[("b.py", &format!("{plain}{}", body(&dense)))], BLOCKED, &["clone-new"]),
        ("a quarter of both stays", &[("a.py", &both)], &[("a.py", &["f", "g"].map(|name| steps(name, 7).trim_end().to_owned() + "\n" + &more(0..30)).concat())], BLOCKED, &["clone-new"]),
        ("both get shorter with another text", &[("a.py", &both)], &[("a.py", &format!("{}{}", foreign("f", 0..24), foreign("g", 0..24)))], BLOCKED, &["clone-new"]),
        ("one leaves, two come", &[("a.py", &both)], &[("a.py", &f), ("b.py", &format!("{g}{}", one("k")))], BLOCKED, &["clone-new", "b.py"]),
        ("both go to another file under new names", &[("a.py", &both)], &[("a.py", rest), ("b.py", &format!("{}{}", one("k"), one("l")))], PASSES, &[]),
    ]);
}

/// Of what an old copy gets, only the code that it shares with another one counts.
#[test]
fn an_old_copy_may_go_its_own_way() {
    // `n` lines, the first `short` of them without the last two arguments.
    let long = |name: &str, v: &str, n: usize, short: usize| {
        let line = |i: usize| format!("    {v}{} = rows[{i}] + log.{v}{i}({v}{i}{}) * ({i} + 3)\n", i + 1, if i < short { "" } else { ", log.a, log.b" });
        format!("def {name}(rows, log):\n    {v}0 = 0\n{}", (0..n).map(line).collect::<String>())
    };
    let own = |v: &str, n: usize| (0..n).map(|i| format!("    {v}{i} = {v}a({i}, *rows)\n")).collect::<String>();
    let ([f, g], [small, twin]) = (["f", "g"].map(|name| long(name, "x", 110, 0)), ["f", "g"].map(|name| long(name, "x", 20, 0)));
    let renamed = ["f", "g"].map(|name| long(name, "y", 109, 0));
    let pair: &[(&str, &str)] = &[("a.py", &f), ("b.py", &g)];
    all(&[
        ("many lines of its own in a small one", &[("a.py", &small), ("b.py", &twin)], &[("a.py", &(small.clone() + &own("u", 25)))], PASSES, &["clone-grown"]),
        ("many lines of its own in a long one", pair, &[("a.py", &(f.clone() + &own("u", 101)))], PASSES, &["clone-grown"]),
        ("fewer arguments in half of both", pair, &[("a.py", &long("f", "x", 110, 51)), ("b.py", &long("g", "x", 110, 51))], PASSES, &[]),
        ("another name in each line, and one line less", pair, &[("a.py", &renamed[0])], PASSES, &[]),
        ("the many lines are in both", pair, &[("a.py", &(f.clone() + &own("u", 60))), ("b.py", &(g.clone() + &own("u", 60)))], BLOCKED, &["clone-new"]),
        ("another name hides the many lines", pair, &[("a.py", &(renamed[0].clone() + &own("w", 60))), ("b.py", &(renamed[1].clone() + &own("w", 60)))], BLOCKED, &["clone-new"]),
        ("lines of its own hide a third copy", &[("a.py", &small), ("b.py", &twin), ("c.py", &steps("h", 28))], &[("a.py", &(small.clone() + steps("", 28).split_once('\n').unwrap().1))], BLOCKED, &["clone-new"]),
    ]);
    // Each language has a limit of its own, and only what grew is to blame.
    let rust = |name: &str, n: usize| format!("pub fn {name}(rows: &R, log: &L) {{\n{}}}\n", (0..n).map(|i| format!("    let x{i} = rows.a{i}({i}) + log.v{i}(rows) * ({i} + 3);\n")).collect::<String>());
    let pair = |n: usize| rust("p", n) + &rust("q", n);
    let (some, much) = ([&f, &g].map(|one| one.clone() + &own("u", 30)), [&f, &g].map(|one| one.clone() + &own("u", 60)));
    let old: &[(&str, &str)] = &[("a.py", &f), ("b.py", &g), ("src/lib.rs", &pair(30))];
    all(&[
        ("some lines in each of two languages", old, &[("a.py", &some[0]), ("b.py", &some[1]), ("src/lib.rs", &pair(48))], PASSES, &["clone-grown"]),
        ("many lines in one of them", old, &[("a.py", &much[0]), ("b.py", &much[1]), ("src/lib.rs", &pair(48))], BLOCKED, &["clone-new", "copies python"]),
    ]);
    let repo = project(old);
    write(&repo, &[("a.py", &much[0]), ("b.py", &much[1]), ("src/lib.rs", &pair(27))]);
    repo.commit("the other one gets shorter");
    let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    assert!(!text(&out.stdout).contains("src/lib.rs"), "{}", text(&out.stdout));
}

/// Old copies make no room for others in their file, however many functions and tokens it had before.
#[test]
fn other_copies_do_not_take_the_place_of_old_ones() {
    // `n` lines, and none is like one with another `kind`.
    let lines_of = |kind: &str, n: usize| (0..n).map(|i| format!("    {kind}{i} = rows.{kind}a{i}({i}) + log.{kind}b{i}(rows) * {kind}c{i}\n")).collect::<String>();
    let def = |name: &str, body: &str| format!("def {name}(rows, log):\n    s = 0\n{body}\n\n");
    let one = |name: &str, kind: &str, n: usize| def(name, &lines_of(kind, n));
    let two = |kind: &str, n: usize| one(&format!("{kind}f"), kind, n) + &one(&format!("{kind}g"), kind, n);
    let (x, y, z) = (two("x", 20), one("yf", "y", 20), one("zf", "z", 20));
    let (long, longer) = (one("yf", "y", 40), one("zf", "z", 80));
    let three = |kinds: [&str; 3]| kinds.map(|kind| lines_of(kind, 20)).concat();
    let joined = def("m1", &three(["p", "q", "r"])) + &def("m2", &three(["s", "t", "u"]));
    let singles: Vec<_> = ["p", "q", "r", "s", "t", "u"].iter().flat_map(|kind| ["a", "b"].map(|end| (format!("{kind}{end}.py"), one(&format!("{kind}{end}"), kind, 20)))).collect();
    let old_long = two("x", 60);
    let pairs: Vec<_> = singles.iter().map(|(path, body)| (path.as_str(), body.as_str())).chain([("a.py", old_long.as_str())]).collect();
    let calls = (0..60).map(|i| format!("    go{i}(rows, {i})\n")).collect::<String>();
    let half = |name: &str| def(name, &(lines_of("s", 8) + &calls));
    let helpers = |range: std::ops::Range<usize>| range.map(|i| format!("h{i} = f({i})\n")).collect::<String>();
    let before = helpers(0..100) + &x;
    let after = |copies: &str| format!("import helpers\n{}{copies}", helpers(100..125));
    let out = helpers(0..100);
    let shorter = two("x", 19);
    all(&[
        ("copies of two other files", &[("a.py", &x), ("b.py", &y), ("c.py", &z)], &[("a.py", &(one("yc", "y", 20) + &one("zc", "z", 20)))], BLOCKED, &["clone-new", "a.py"]),
        ("one long copy for two short ones", &[("a.py", &x), ("b.py", &long), ("c.py", &longer)], &[("a.py", &one("yc", "y", 40))], BLOCKED, &["clone-new", "a.py"]),
        ("two functions with the text of six", &pairs, &[("a.py", &joined)], BLOCKED, &["clone-new", "a.py"]),
        ("two long ones that share little", &[("a.py", &two("x", 35)), ("b.py", &one("h", "s", 8))], &[("a.py", &(half("yf") + &half("yg")))], BLOCKED, &["clone-new", "a.py"]),
        ("a helper goes out, and an old copy gets shorter", &[("a.py", &before)], &[("helpers.py", &out), ("a.py", &after(&shorter))], PASSES, &[]),
        ("others get the names of the old copies", &[("a.py", &before)], &[("helpers.py", &out), ("a.py", &after(&(one("xf", "y", 20) + &one("xg", "y", 20))))], BLOCKED, &["clone-new", "a.py"]),
        ("a third short one comes", &[("a.py", &before)], &[("helpers.py", &out), ("a.py", &after(&(shorter.clone() + &one("xh", "x", 19))))], BLOCKED, &["clone-new", "a.py"]),
        ("the copies go out too and stay", &[("a.py", &before)], &[("helpers.py", &before), ("a.py", &after(&shorter))], BLOCKED, &["clone-new"]),
    ]);
    // The limit for old copies that grow is one for all files of a language.
    let names: Vec<_> = (0..6).map(|i| (format!("m{i}.py"), format!("f{i}"))).collect();
    let tree = |n: usize| names.iter().map(|(path, name)| (path.as_str(), one(name, "x", n))).collect::<Vec<_>>();
    let (before, little, much) = (tree(20), tree(23), tree(42));
    for (name, after, blocked) in [("few lines in each of many files", &little, PASSES), ("many lines in all of them together", &much, BLOCKED)] {
        let repo = project(&before.iter().map(|(path, body)| (*path, body.as_str())).collect::<Vec<_>>());
        after.iter().for_each(|(path, body)| repo.write(path, body));
        judged(name, &repo, blocked, if blocked { &["clone-new"] } else { &["clone-grown"] });
    }
}

/// A Rust file gets a new name and its tests a file of their own. The code is still the same, however many tests there were.
#[test]
fn a_rust_file_moves_while_its_tests_leave() {
    let cargo = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"1.0.0\"\nedition = \"2024\"\n");
    let consts = |range: std::ops::Range<usize>| range.map(|i| format!("pub const A{i}: u32 = {i};\n")).collect::<String>();
    let checks = (0..90).map(|i| format!("    assert_eq!({i} + 1, {});\n", i + 1)).collect::<String>();
    let apart = format!("#[test]\nfn t1() {{\n{checks}}}\n");
    let inside = |code: &str| format!("{code}#[cfg(test)]\nmod tests {{\n{apart}}}\n");
    let ignored = |kind: &str| format!("#[allow(dead_code)]\nfn f(x: {kind}) {{}}\n");
    let part = |name: &str| format!("use crate::{name}::A;\npub struct D(Vec<A>);\n");
    let circle = "use crate::d::D;\npub struct A(Vec<D>);\n";
    let (first, second) = (consts(0..14), consts(14..28));
    let code = |head: &str| format!("{head}{first}{second}");
    let was = inside(&code(&ignored("i32")));
    let old: &[(&str, &str)] = &[cargo, ("src/lib.rs", "pub mod a;\n"), ("src/a.rs", &was), ("tests/old.rs", "#[test]\nfn t0() {\n    assert_eq!(1 + 1, 2);\n}\n")];
    let ring: &[(&str, &str)] = &[cargo, ("src/lib.rs", "pub mod a;\npub mod d;\n"), ("src/a.rs", &inside(&code(circle))), ("src/d.rs", &part("a"))];
    let (edited, other) = (code(&ignored("i64")), code(&format!("{}#[allow(dead_code)]\nfn g() {{}}\n", ignored("i64"))));
    let (root, roots) = (("src/lib.rs", "pub mod b;\n"), ("src/lib.rs", "pub mod b;\npub mod c;\n"));
    let ringed = code(circle) + "pub const B: u32 = 1;\n";
    for (name, before, after, blocked, says) in [
        ("an ignore over an edited line", old, &[root, ("src/b.rs", &*edited), ("tests/t.rs", &*apart)][..], PASSES, &[][..]),
        ("its tests go to a file that was there", old, &[root, ("src/b.rs", &edited), ("tests/old.rs", &apart)], PASSES, &[]),
        ("it is split into three", old, &[roots, ("src/b.rs", &format!("{}{first}", ignored("i32"))), ("src/c.rs", &second), ("tests/t.rs", &apart)], PASSES, &[]),
        ("only its tests stay", old, &[("src/lib.rs", ""), ("tests/t.rs", &apart)], PASSES, &[]),
        ("a circle", ring, &[("src/lib.rs", "pub mod b;\npub mod d;\n"), ("src/b.rs", &ringed), ("src/d.rs", &part("b")), ("tests/t.rs", &apart)], BLOCKED, &["cycle-new", "src/b.rs"]),
        ("one more ignore", old, &[root, ("src/b.rs", &other), ("tests/t.rs", &apart)], BLOCKED, &["suppression-grown", "src/b.rs"]),
    ] {
        let repo = project(before);
        repo.git(&["rm", "-q", "src/a.rs"]);
        write(&repo, after);
        judged(name, &repo, blocked, says);
    }
}

/// No other file makes room for a long one, whether its code is gone or went into one test or three, new ones or old.
#[test]
fn a_long_file_gets_no_room_from_another_one() {
    let cargo = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"1.0.0\"\nedition = \"2024\"\n");
    let python = |name: &str, range: std::ops::Range<usize>| range.map(|i| format!("{name}{i} = {i}\n")).collect::<String>();
    let (own, other, longer) = (python("a", 0..2600), python("b", 0..2600), python("d", 0..2700));
    let parts = [0..900, 900..1800, 1800..2600].map(|range| python("a", range));
    let old: &[(&str, &str)] = &[("k.py", &own), ("d.py", &python("d", 0..2600)), ("tests/test_old.py", TESTS)];
    let taken = format!("{TESTS}{own}");
    for (name, after, blocked, says) in [
        ("a test that was there takes it, as much comes", &[("tests/test_old.py", &*taken), ("new.py", &other)][..], BLOCKED, &["file-size-limit", "new.py"][..]),
        ("three tests take it", &[("tests/test_1.py", &parts[0]), ("tests/test_2.py", &parts[1]), ("tests/test_3.py", &parts[2]), ("new.py", &other)], BLOCKED, &["file-size-limit", "new.py"]),
        ("it is gone, and as much comes", &[("new.py", &other)], BLOCKED, &["file-size-limit", "new.py"]),
        ("half of it is gone, and a test takes the other half", &[("tests/test_1.py", &python("a", 0..1290)), ("new.py", &other)], BLOCKED, &["file-size-limit", "new.py"]),
        ("it is gone, and another one grows by less than the step", &[("tests/test_old.py", &format!("{TESTS}{TESTS}").replacen("test_a", "test_b", 1)), ("d.py", &longer)], PASSES, &[]),
        ("two files of code take it, and a test some lines", &[("k1.py", &python("a", 0..1300)), ("k2.py", &python("a", 1300..2600)), ("tests/test_old.py", &format!("{TESTS}{}", python("a", 0..300)))], PASSES, &[]),
    ] {
        let repo = project(old);
        repo.git(&["rm", "-q", "k.py"]);
        write(&repo, after);
        judged(name, &repo, blocked, says);
    }
    // The same for the tests inside a file, on both sides of a move.
    let consts = |name: &str, n: usize| (0..n).map(|i| format!("pub const {name}{i}: u32 = {i};\n")).collect::<String>();
    let checks = (0..2600).map(|i| format!("    assert_eq!({i} + 1, {});\n", i + 1)).collect::<String>();
    let apart = format!("#[test]\nfn t1() {{\n{checks}}}\n");
    let file = |n: usize| consts("A", n) + "#[cfg(test)]\nmod tests {\n" + &apart + "}\n";
    let roots = ("src/lib.rs", "pub mod a;\npub mod b;\n");
    all(&[
        ("inner tests leave, a long file comes", &[cargo, ("src/lib.rs", "pub mod a;\n"), ("src/a.rs", &file(500))], &[roots, ("src/a.rs", &consts("A", 500)), ("src/b.rs", &consts("B", 2600)), ("tests/t.rs", &apart)], BLOCKED, &["file-size-limit", "src/b.rs"]),
        ("some lines go into the inner tests of another file, a long file comes", &[cargo, roots, ("src/a.rs", &consts("A", 3000)), ("src/b.rs", &consts("S", 10))], &[("src/lib.rs", "pub mod a;\npub mod b;\npub mod c;\n"), ("src/a.rs", &consts("A", 2500)), ("src/b.rs", &format!("{}#[cfg(test)]\nmod tests {{\n    pub const T: u32 = 1;\n    {}}}\n", consts("S", 10), &consts("A", 3000)[consts("A", 2500).len()..])), ("src/c.rs", &consts("C", 3000))], BLOCKED, &["file-size-limit", "src/c.rs"]),
        ("inner tests leave, and the file is still a little long", &[cargo, ("src/lib.rs", "pub mod a;\n"), ("src/a.rs", &file(2480))], &[("src/a.rs", &consts("A", 2540)), ("tests/t.rs", &apart)], PASSES, &[]),
    ]);
}

/// A file can become a test, or a test code, by a word in another file. Its lines count although nobody edited it.
#[test]
fn a_file_that_nobody_edited_changes_its_role() {
    let cargo = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"1.0.0\"\nedition = \"2024\"\n");
    let consts = |name: &str| (0..2600).map(|i| format!("pub const {name}{i}: u32 = {i};\n")).collect::<String>();
    let (own, other) = (consts("A"), consts("B"));
    let root = |test: &str| format!("{test}mod a;\nmod b;\n");
    let (code, test) = (root(""), root("#[cfg(test)]\n"));
    let empty = ("src/b.rs", "pub const C: u32 = 1;\n");
    all(&[
        ("code becomes a test, a long file comes", &[cargo, ("src/lib.rs", &code), ("src/a.rs", &own), empty], &[("src/lib.rs", &test), ("src/b.rs", &other)], BLOCKED, &["file-size-limit", "src/b.rs"]),
        ("code becomes a test, nothing else", &[cargo, ("src/lib.rs", &code), ("src/a.rs", &own), empty], &[("src/lib.rs", &test)], PASSES, &[]),
        ("a long test becomes code", &[cargo, ("src/lib.rs", &test), ("src/a.rs", &own), empty], &[("src/lib.rs", &code)], BLOCKED, &["file-size-limit", "src/a.rs"]),
    ]);
}

/// Whether the line under an ignore was edited is asked of code alone. The same line in a test makes no room and takes none.
#[test]
fn a_line_in_a_test_says_nothing_about_an_ignore() {
    let cpp = |n: u32| (format!("int x = {n};"), format!("int x = {n}; // NOLINT(foo)"));
    let csharp = |n: u32| (format!("class K {{ int x = {n}; }}"), format!("[SuppressMessage(\"c\", \"CA1\")]\nclass K {{ int x = {n}; }}"));
    let kotlin = |n: u32| (format!("val x = {n}"), format!("@Suppress(\"Foo\")\nval x = {n}"));
    let swift = |n: u32| (format!("let x = {n}"), format!("let x = {n} // swiftlint:disable:this foo"));
    let python = |n: u32| (format!("x = {n}"), format!("x = {n}  # noqa: F401"));
    let script = |n: u32| (format!("export const x = {n};"), format!("export const x = {n}; // eslint-disable-line foo"));
    // A line without its ignore and with it.
    type Form = fn(u32) -> (String, String);
    let forms: [(&str, &str, Form); 6] =
        [("cpp", "tests/t.cpp", cpp), ("cs", "tests/T.cs", csharp), ("kt", "tests/T.kt", kotlin), ("swift", "tests/T.swift", swift), ("py", "tests/test_t.py", python), ("ts", "tests/t.test.ts", script)];
    for (end, test, form) in forms {
        let [code, other] = ["a", "b"].map(|name| format!("src/{name}.{end}"));
        let [one, two, three, four] = [1, 2, 3, 4].map(form);
        let file = |lines: &[&String]| lines.iter().map(|line| format!("{line}\n")).collect::<String>();
        let [old, new] = [file(&[&one.1]), file(&[&two.1])];
        let [plain, with_old, with_new] = [file(&[&three.0]), file(&[&three.0, &one.0]), file(&[&three.0, &two.0])];
        let [rest, rest_and_old, rest_and_new] = [file(&[&four.0]), file(&[&four.0, &one.0]), file(&[&four.0, &two.0])];
        let named = |what: &str| format!("{end}: {what}");
        all(&[
            (&named("a test gets the old line"), &[(&code, &old), (test, &plain)], &[(&code, &new), (test, &with_old)], PASSES, &[]),
            (&named("a test loses the new line"), &[(&code, &old), (test, &with_new)], &[(&code, &new), (test, &plain)], PASSES, &[]),
            (&named("the old line stays in code, and a test loses it"), &[(&code, &old), (&other, &rest), (test, &with_old)], &[(&code, &new), (&other, &rest_and_old), (test, &plain)], BLOCKED, &["suppression-grown"]),
            (&named("the new line was in code, and a test gets it"), &[(&code, &old), (&other, &rest_and_new), (test, &plain)], &[(&code, &new), (&other, &rest), (test, &with_new)], BLOCKED, &["suppression-grown"]),
        ]);
    }
}

/// C# writes one string in many ways, and the code of a warning is what the string says.
#[test]
fn a_warning_code_in_another_string_of_csharp_is_the_same_code() {
    let code = |rule: &str| format!("class K {{\n    [SuppressMessage(\"Performance\", {rule})]\n    void F() {{ }}\n}}\n");
    let forms = [r#""CA1822""#, r#"@"CA1822""#, r#"$"CA1822""#];
    for form in &forms[1..] {
        all(&[
            (form, &[("a.cs", &code(forms[0]))], &[("a.cs", &code(form))], PASSES, &[]),
            (&format!("{form} back"), &[("a.cs", &code(form))], &[("a.cs", &code(forms[0]))], PASSES, &[]),
            (&format!("{form}, another code"), &[("a.cs", &code(r#""CA1823""#))], &[("a.cs", &code(form))], BLOCKED, &["suppression-grown"]),
        ]);
    }
    // What one of the forms reads in its own way is another code: an escape, a doubled quote, a hole, a letter nobody sees.
    let plain = forms[0];
    for (old, new) in [
        (r#"@"CA\u0031822""#, r#""CA\u0031822""#), (plain, r#""CA\u0031822""#), (r#"@"CA\1822""#, r#""CA\\u0031822""#),
        (r#""CA\u200B1822""#, plain), ("\"CA\u{200b}1822\"", plain), ("\"CA\u{ad}1822\"", plain),
        (r#"@"CA1822""""#, plain), (r#"@"CA1822""""#, forms[1]), (r#"@"CA1822""""#, r#"@"CA1822""""""#), (r#""""CA\u0031822""""#, r#""CA\u0031822""#), (r#"@"""CA1822""""#, plain), (r#"$"{CA1822}""#, plain),
    ] {
        all(&[(&format!("{old} to {new}"), &[("a.cs", &code(old))], &[("a.cs", &code(new))], BLOCKED, &["suppression-grown"])]);
    }
}

/// A file has one role on each side. What only a test has after the change is gone from code, exactly like deleted code: old
/// copies stand for the ones that are found for them, and nothing stands for a long file or a circle.
#[test]
fn what_only_a_test_has_is_like_deleted_code() {
    let (f, g) = (steps("f", 28), steps("g", 28));
    let (p, q) = (steps("p", 28), steps("q", 28));
    let both = [f.as_str(), &g].concat();
    let others = [p.as_str(), &q].concat();
    let (long, longer) = (lines(2600), lines(2600).replace('v', "w"));
    let init = ("tests/__init__.py", "");
    let loads = ("app.py", "from tests import helper\nx = helper\n");
    let left = ("app.py", "x = 1\n");
    for (own, other, blocked) in [(&both, &others, PASSES), (&long, &longer, BLOCKED)] {
        let says = if blocked { &["file-size-limit", "new.py"][..] } else { &[] };
        let old: &[(&str, &str)] = &[init, loads, ("tests/helper.py", own)];
        let edited = format!("# Notes.\n{own}");
        all(&[
            ("a twin of a loaded test", old, &[("tests/helper_backup.py", own)], PASSES, &[]),
            ("the import goes", old, &[left], PASSES, &[]),
            ("the import goes, as much comes", old, &[left, ("new.py", other)], blocked, says),
        ]);
        for (name, renamed, other, blocked, says) in [
            ("a new name for the test, as much comes", "tests/helper2.py", other.as_str(), blocked, says),
            ("the test moves into code", "helper2.py", "x = 1\n", PASSES, &[]),
        ] {
            let repo = project(old);
            repo.git(&["rm", "-q", "tests/helper.py"]);
            write(&repo, &[left, (renamed, &edited), ("new.py", other)]);
            judged(name, &repo, blocked, says);
        }
        let repo = project(&[loads, ("tests/helper.py", own)]);
        repo.git(&["rm", "-q", "tests/helper.py"]);
        write(&repo, &[left, init, ("new.py", other)]);
        judged("the test is gone, and an empty one comes", &repo, blocked, says);
    }
    let cargo = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"1.0.0\"\nedition = \"2024\"\n");
    let crate_of = |name: &str| cargo.1.replace("\"p\"", &format!("\"{name}\""));
    let consts = |name: &str| (0..2600).map(|i| format!("pub const {name}{i}: u32 = {i};\n")).collect::<String>();
    let (a, b) = (consts("A"), consts("B"));
    let rust: &[(&str, &str)] = &[cargo, ("src/lib.rs", "pub mod helper;\n"), ("src/helper.rs", &a)];
    let circle: &[(&str, &str)] = &[("pkg/__init__.py", ""), ("pkg/a.py", "import pkg.test_helper\n"), ("pkg/test_helper.py", "import pkg.a\n")];
    let three: &[(&str, &str)] = &[circle[0], circle[2], ("pkg/a.py", "import pkg.b\nimport pkg.test_helper\n"), ("pkg/b.py", "import pkg.a\n")];
    all(&[
        ("a Rust module only for tests", rust, &[("src/lib.rs", "#[cfg(test)]\nmod helper;\n")], PASSES, &[]),
        ("and as much comes", rust, &[("src/lib.rs", "#[cfg(test)]\nmod helper;\npub mod more;\n"), ("src/more.rs", &b)], BLOCKED, &["file-size-limit", "src/more.rs"]),
        ("a circle through a test opens", circle, &[("pkg/a.py", "x = 1\n")], PASSES, &[]),
        ("another circle takes its place", circle, &[("pkg/a.py", "import pkg.other\n"), ("pkg/other.py", "import pkg.a\n")], BLOCKED, &["cycle-new", "pkg.other"]),
        ("a member of a circle has a new name, and another crate has its old one", &[
            ("a/Cargo.toml", &crate_of("a")), ("a/src/lib.rs", "pub mod k;\npub mod u;\n"), ("a/src/k.rs", "use crate::u::U;\npub struct K(U);\n"), ("a/src/u.rs", "use crate::k::K;\npub struct U(Vec<K>);\n"),
            ("b/Cargo.toml", &crate_of("b")), ("b/src/lib.rs", "pub mod u;\n"), ("b/src/u.rs", "pub struct U;\n"),
        ], &[("a/src/lib.rs", "pub mod k;\npub mod v;\n#[cfg(test)]\nmod u;\n"), ("a/src/k.rs", "use crate::v::V;\npub struct K(V);\n"), ("a/src/v.rs", "use crate::k::K;\npub struct V(Vec<K>);\n")], BLOCKED, &["cycle-new", "::v"]),
        ("the rest of a circle stays", three, &[("pkg/a.py", "import pkg.b\n")], PASSES, &[]),
    ]);
    let header = |name: &str| (0..2600).map(|i| format!("int {name}{i};\n")).collect::<String>();
    let (a, b) = (header("a"), header("b"));
    let edited = format!("// Notes.\n{a}");
    for (name, files, blocked, says) in [
        ("a header of the tests has a new name, as much comes", &[("examples/k.h", &*edited), ("src/big.h", &b)][..], BLOCKED, &["file-size-limit", "src/big.h"][..]),
        ("it moves into code, and a test comes", &[("src/k.h", &edited), ("examples/new.h", "int t;\n")], PASSES, &[]),
    ] {
        let repo = project(&[("src/app.cpp", "#include \"../examples/h.h\"\n"), ("examples/h.h", &a)]);
        repo.git(&["rm", "-q", "examples/h.h"]);
        write(&repo, &[("src/app.cpp", "int z;\n")]);
        write(&repo, files);
        judged(name, &repo, blocked, says);
    }
}

/// Code that moves on in code is the old file, and a test that takes it is not, in each language and for scripts too.
#[test]
fn a_test_is_never_the_file_that_code_was() {
    let all = |form: fn(&str, usize) -> String| ["a", "b"].map(|name| (0..2600).map(|i| form(name, i)).collect::<String>());
    let wrapped = |[a, b]: [String; 2], open: &str| [a, b].map(|text| format!("{open}{text}}}\n"));
    let values: fn(&str, usize) -> String = |name, i| format!("val {name}{i} = {i}\n");
    let shell = format!("{POLICY}languages = [\"shell\"]\ncycles.gate = [\"shell\"]\n");
    let powershell = shell.replace("shell", "powershell");
    let shader = format!("{POLICY}languages = [\"wgsl\"]\n");
    for (end, [own, other], note, policy) in [
        ("h", all(|name, i| format!("int {name}{i};\n")), "// Notes.\n", POLICY),
        ("cs", wrapped(all(|name, i| format!("  int {name}{i} = {i};\n")), "class K {\n"), "// Notes.\n", POLICY),
        ("kt", all(values), "// Notes.\n", POLICY),
        ("swift", all(values).map(|text| text.replace("val", "let")), "// Notes.\n", POLICY),
        ("wgsl", all(|name, i| format!("const {name}{i} = {i};\n")), "// Notes.\n", &shader),
        ("sh", all(|name, i| format!("{name}{i}={i}\n")), "# Notes.\n", &shell),
        ("ps1", all(|name, i| format!("${name}{i} = {i}\n")), "# Notes.\n", &powershell),
    ] {
        let [old, new, test] = ["src/k", "src/big", "tests/k2"].map(|path| format!("{path}.{end}"));
        for (name, put, blocked) in [("it moves on in code", &own, PASSES), ("as much comes", &other, BLOCKED)] {
            let repo = project(&[(".goodfence/config.toml", policy), (&old, &own)]);
            repo.git(&["rm", "-q", &old]);
            let edited = if blocked { format!("{note}{own}") } else { note.to_owned() };
            write(&repo, &[(&test, &edited), (&new, put)]);
            judged(&format!("{end}: {name}"), &repo, blocked, if blocked { &["file-size-limit"] } else { &[] });
        }
    }
    let circle = [("a.sh", ". ./k.sh\n"), ("k.sh", ". ./a.sh\nx=1\ny=2\n")];
    let repo = project(&[&[(".goodfence/config.toml", &*shell)], &circle[..]].concat());
    repo.git(&["rm", "-q", "k.sh"]);
    write(&repo, &[("tests/k.sh", circle[1].1), ("a.sh", ". ./more.sh\n"), ("more.sh", ". ./a.sh\n")]);
    judged("another circle of scripts", &repo, BLOCKED, &["cycle-new", "more.sh"]);
    // The part of a Rust file that only tests see is no code either.
    let consts = |name: &str| (0..2600).map(|i| format!("pub const {name}{i}: u32 = {i};\n")).collect::<String>();
    let hidden = format!("#[cfg(test)]\nmod m {{\n{}}}\n", consts("A"));
    for (test, root) in [("tests/k2.rs", "pub mod big;\n"), ("src/k2.rs", "pub mod big;\n#[cfg(test)]\nmod k2;\n")] {
        let repo = project(&[("Cargo.toml", "[package]\nname = \"p\"\nversion = \"1.0.0\"\nedition = \"2024\"\n"), ("src/lib.rs", "pub mod k;\n"), ("src/k.rs", &consts("A"))]);
        repo.git(&["rm", "-q", "src/k.rs"]);
        write(&repo, &[(test, &hidden), ("src/lib.rs", root), ("src/big.rs", &consts("B"))]);
        judged(test, &repo, BLOCKED, &["file-size-limit", "src/big.rs"]);
    }
}

/// A file is split into code and tests. What moves with its line is old. A file that gets too long by that is not.
#[test]
fn a_file_is_split_into_code_and_tests() {
    let cargo = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"1.0.0\"\nedition = \"2024\"\n");
    let consts: String = (0..2600).map(|i| format!("pub const A{i}: u32 = {i};\n")).collect();
    let copy = |name: &str| format!("pub fn {name}(rows: &[i64], log: &mut Vec<i64>) {{\n{}}}\n", (0..20).map(|i| format!("    let x{i} = rows[{i}] * {i} + log[{i}];\n    log.push(x{i} - {i} * rows[0]);\n")).collect::<String>());
    let copies = copy("f") + &copy("g");
    let test = "#[test]\nfn t1() {\n    assert_eq!(1 + 1, 2);\n}\n";
    let root = ("src/lib.rs", "pub mod app;\n#[cfg(test)]\nmod h;\n");
    let app = "pub fn a() {}\n";
    for (name, own, blocked, says) in [
        ("an ignore", "#[allow(dead_code)]\nfn k() {}\n", PASSES, &[][..]),
        ("a short file gets as many lines as a long one had", &*consts, BLOCKED, &["file-size-limit", "src/app.rs"]),
        ("copies", &*copies, PASSES, &[]),
    ] {
        let old = [cargo, ("src/lib.rs", "pub mod app;\npub mod h;\n"), ("src/app.rs", app), ("src/h.rs", &format!("{own}#[cfg(test)]\nmod tests {{\n{test}}}\n"))];
        all(&[(name, &old, &[root, ("src/app.rs", &format!("{app}{own}")), ("src/h.rs", test)], blocked, says)]);
    }
    let init = ("tests/__init__.py", "");
    let loads = ("app.py", "from tests import h\nx = h\n");
    let noted = "k = 1  # noqa: F401\n";
    let rest = "b = 2\nc = 3\nd = 4\n";
    let whole = format!("{noted}{rest}");
    let small: &[(&str, &str)] = &[init, loads, ("tests/h.py", &whole)];
    let (long, other) = (lines(5300), lines(2600).replace('v', "w"));
    let (first, second) = long.split_at(lines(2650).len());
    let big: &[(&str, &str)] = &[init, loads, ("tests/h.py", &long)];
    all(&[
        ("a line moves with its ignore", small, &[("app.py", noted), ("tests/h.py", rest)], PASSES, &[]),
        ("a comment comes as a new test", small, &[("app.py", noted), ("tests/h.py", ""), ("tests/conftest.py", "# Notes.\n")], PASSES, &[]),
        // In code it is there once, before and after.
        ("the line stays in the test too", small, &[("app.py", noted)], PASSES, &[]),
        ("another line comes with the ignore", small, &[("app.py", "z = 1  # noqa: F401\n"), ("tests/h.py", rest)], BLOCKED, &["suppression-grown", "app.py"]),
        ("one half is code, and it is still too long", big, &[("app.py", first), ("tests/h.py", second)], BLOCKED, &["file-size-limit", "app.py"]),
        ("two parts are code, and none is too long", big, &[("app.py", &lines(2400)), ("m.py", &lines(2650)[lines(2400).len()..]), ("tests/h.py", second)], PASSES, &[]),
        ("a few lines are code, as much comes", big, &[("app.py", &lines(700)), ("new.py", &other)], BLOCKED, &["file-size-limit", "new.py"]),
        ("a stub keeps the name, as much comes", big, &[("tests/h.py", "v1 = 1\n"), ("tests/h2.py", &long), ("new.py", &other)], BLOCKED, &["file-size-limit", "new.py"]),
        ("most goes into a test, and the rest is long", &[("app.py", "import h\n"), ("h.py", &lines(6000))], &[("h.py", &lines(2700)), ("tests/h2.py", &lines(6000)[lines(2700).len()..])], PASSES, &[]),
    ]);
}

/// However long a chain of tests is that load each other, it ends at the last one of them.
#[test]
fn a_long_chain_of_loaded_tests() {
    let f = |name: &str| format!("inline int {name}(R& rows, L& log) {{\n{}}}\n", (0..20).map(|i| format!("  int x{i} = rows.a{i}({i}) + log.v{i}(rows) * ({i} + 3);\n")).collect::<String>());
    let both = f("f") + &f("g");
    let text = |i: usize, last: usize| if i < last { format!("#pragma once\n#include \"h{}.h\"\n", i + 1) } else { "#pragma once\nint end();\n".into() };
    let twice = [steps("f", 28), steps("g", 28)].concat();
    let app = ("src/app.cpp", "#include \"../examples/h1.h\"\n");
    // Beside it are copies in a test of another language, and in one that has the name of a loaded one.
    let beside = [app, ("tests/unit.py", &*twice), ("examples/other/h9.h", &*both)];
    for n in [17, 40] {
        let last = format!("examples/h{n}.h");
        for (name, end, blocked, says) in [
            ("one more of them", text(n, n), PASSES, &[][..]),
            ("copies at the end", both.clone(), BLOCKED, &["clone-new", &*last]),
        ] {
            let repo = project(&beside);
            (1..n).for_each(|i| repo.write(&format!("examples/h{i}.h"), &text(i, n - 1)));
            repo.publish("the chain");
            write(&repo, &[(&format!("examples/h{}.h", n - 1), &text(n - 1, n)), (&last, &end)]);
            judged(name, &repo, blocked, says);
        }
    }
}

/// A test, a sample or a benchmark that code loads is code before anything is left out.
#[test]
fn what_code_loads_is_code() {
    let (f, g) = (steps("f", 28), steps("g", 28));
    let (ts, late) = (script("f"), script("g"));
    let old: &[(&str, &str)] = &[("src.py", &f), ("examples/__init__.py", ""), ("benchmarks/__init__.py", "")];
    let example = ("examples/helper.py", g.as_str());
    all(&[
        ("an example", old, &[example, ("main.py", "import examples.helper\n")], BLOCKED, &["clone-new", "examples/helper.py"]),
        ("a benchmark", old, &[("benchmarks/helper.py", &g), ("main.py", "from benchmarks import helper\n")], BLOCKED, &["clone-new"]),
        ("inside a function", old, &[example, ("main.py", "def m():\n    import examples.helper\n    return examples\n")], BLOCKED, &["clone-new"]),
        ("through another example", old, &[example, ("examples/two.py", "import examples.helper\n"), ("main.py", "import examples.two\n")], BLOCKED, &["clone-new"]),
        ("a test", &[("src/f.ts", &ts), ("a.ts", "export const z = 1;\n")], &[("tests/late.ts", &late), ("a.ts", "import { g } from './tests/late';\nexport const z = g;\n")], BLOCKED, &["clone-new", "tests/late.ts"]),
        ("a test, later", &[("src/f.ts", &ts), ("a.ts", "export const z = 1;\n")], &[("tests/late.ts", &late), ("a.ts", "export const z = () => import('./tests/late');\n")], BLOCKED, &["clone-new"]),
        ("an example that nobody loads", old, &[example], PASSES, &[]),
        ("only a test loads it", old, &[example, ("tests/test_a.py", &format!("import examples.helper\n\n\n{TESTS}"))], PASSES, &[]),
    ]);
}

/// A test may have packed lines. They come new with it into code, also if nobody edited it.
#[test]
fn a_packed_test_becomes_code() {
    let packed = "a = 1; b = 2; c = 3\n".repeat(2000);
    let rules = format!("{POLICY}size.compression = \"fail\"\n");
    let old: &[(&str, &str)] = &[(".goodfence/config.toml", &rules), ("tests/helper.py", &packed), ("packed.py", &packed)];
    let found = |path| ["file-compression", path];
    all(&[
        ("code loads it", old, &[("a.py", "import tests.helper\n")], BLOCKED, &found("tests/helper.py")),
        ("it stays a test", old, &[("tests/helper.py", &format!("{packed}d = 4\n"))], PASSES, &[]),
    ]);
    for (name, from, blocked, says) in [("it moves into code", "tests/helper.py", BLOCKED, &found("moved.py")[..]), ("packed code moves", "packed.py", PASSES, &[])] {
        let repo = project(old);
        repo.git(&["mv", from, "moved.py"]);
        judged(name, &repo, blocked, says);
    }
}

/// These languages use a file without naming it. So a name alone, or one test, frees no length, and a folder for tests does.
#[test]
fn a_name_alone_makes_no_long_file_a_test() {
    let rows = |row: &str| (0..2600).map(|i| row.replace('#', &i.to_string())).collect::<String>();
    let kotlin = rows("val x# = #\n");
    let tested = format!("@Test fun t() {{ assertEquals(3, f(2)) }}\n{kotlin}");
    let swift = rows("let x# = #\n");
    let cpp = rows("int x# = #;\n");
    let sharp = format!("namespace App;\nclass Big {{\n{}}}\n", rows("    int x# = #;\n"));
    let steps = (0..14).map(|i| format!("    int a{i} = r[{i}] * {i} + g.F{i}(r, {i});\n    if (a{i} > {i}) {{ g.Warn(a{i}, r); }}\n")).collect::<String>();
    let copy = |name: &str| format!("namespace App;\nclass {name} {{\n  int F(int[] r, Log g) {{\n{steps}    return r[0];\n  }}\n}}\n");
    let used: &[(&str, &str)] = &[("App/A.cs", "namespace App;\nclass A { }\n")];
    let long = |path| ["file-size-limit", path];
    all(&[
        ("a name in Kotlin", &[], &[("src/QueryTest.kt", &kotlin)], BLOCKED, &long("src/QueryTest.kt")),
        ("with a test in it", &[], &[("src/QueryTest.kt", &tested)], BLOCKED, &long("src/QueryTest.kt")),
        ("a name in Swift", &[], &[("Sources/QueryTests.swift", &swift)], BLOCKED, &long("Sources/QueryTests.swift")),
        ("a name in C++", &[], &[("src/EngineTest.cpp", &cpp)], BLOCKED, &long("src/EngineTest.cpp")),
        ("a folder in Kotlin", &[], &[("src/test/kotlin/QueryTest.kt", &tested)], PASSES, &[]),
        ("a folder in Swift", &[], &[("Tests/AppTests/Rows.swift", &swift)], PASSES, &[]),
        ("a folder in C++", &[], &[("tests/rows.cpp", &cpp)], PASSES, &[]),
        ("a folder in C#", used, &[("App/Tests/Big.cs", &sharp)], PASSES, &[]),
        ("a folder with a name like that of a project of tests", used, &[("App/Q.Tests/Big.cs", &sharp)], BLOCKED, &long("App/Q.Tests/Big.cs")),
        ("the same in C++", used, &[("Q.Tests/BigTest.cpp", &cpp)], BLOCKED, &long("Q.Tests/BigTest.cpp")),
        ("an ignore there", used, &[("App.Tests/B.cs", "namespace App;\n#pragma warning disable CS0168\nclass B { }\n")], BLOCKED, &["suppression-grown", "App.Tests/B.cs"]),
        ("a copy there", &[("App/A.cs", &copy("A"))], &[("App.Tests/B.cs", &copy("B"))], BLOCKED, &["clone-new", "App.Tests/B.cs"]),
        ("a name in Python, where an import tells", &[], &[("test_rows.py", &lines(2600))], PASSES, &[]),
    ]);
    let rules = format!("{POLICY}size.compression = \"fail\"\n");
    let packed = "int a = 1; int b = 2; int c = 3;\n".repeat(2000);
    let settings: &[(&str, &str)] = &[(".goodfence/config.toml", &rules)];
    all(&[
        ("packed under a name", settings, &[("src/EngineTest.cpp", &packed)], BLOCKED, &["file-compression", "src/EngineTest.cpp"]),
        ("packed in a folder", settings, &[("tests/engine.cpp", &packed)], PASSES, &[]),
    ]);
}

/// A renamed file is a new member of its circle: the rules cannot tell a new name from new code that takes the place of old.
#[test]
fn a_new_name_in_an_old_circle_is_a_new_member() {
    let gate = (".goodfence/config.toml", &*format!("{POLICY}cycles.gate = \"all\"\n"));
    let py = |head: &str, name: &str, n: usize| format!("{head}{}", (0..n).map(|i| format!("{name}{i} = {i}\n")).collect::<String>());
    let kt = |package: &str, import: &str, body: &str| format!("package {package}\n{import}{body}");
    let cs = |space: &str, using: &str, body: &str| format!("{using}namespace {space};\n{body}");
    let part = |head: &str, name: &str| format!("{head}{}", (0..12).map(|i| format!("pub const {name}{i}: u32 = {i};\n")).collect::<String>());
    let gone = |path| (path, "");
    let stops = |name, before: &[(&str, &str)], after: &[(&str, &str)], module| {
        let repo = project(&[&[gate], before].concat());
        for (path, text) in after {
            if text.is_empty() { std::fs::remove_file(repo.root.join(path)).unwrap() } else { repo.write(path, text) }
        }
        judged(name, &repo, BLOCKED, &["cycle-new", module]);
    };
    let (a, b) = (py("import b\n", "a", 12), py("import a\n", "b", 1000));
    let (a2, c) = (py("import b2\n", "a", 12), py("", "c", 100));
    let old: &[(&str, &str)] = &[("a.py", &a), ("b.py", &b), ("c.py", &c)];
    stops("nothing but the name", old, &[("a.py", &a2), gone("b.py"), ("b2.py", &b)], "python:root::b2");
    stops("a part of another file comes along", old, &[("a.py", &a2), gone("b.py"), ("b2.py", &(b.clone() + &py("", "c", 90))), gone("c.py")], "python:root::b2");

    let body: String = (0..12).map(|i| format!("val c{i} = {i}\n")).collect();
    let (one, two, three) = (kt("one", "import two.A\n", "object A\n"), kt("two", "import one.A\n", "object A\n"), kt("three", "", &body));
    let (one_new, new) = (kt("one", "import new.A\n", "object A\n"), kt("new", "import one.A\n", "object A\n"));
    let edited = kt("new", "", &format!("{body}val x = 1\nval y = 2\nval z = 3\n"));
    let kotlin: &[(&str, &str)] = &[("A.kt", &one), ("B.kt", &two), ("C.kt", &three)];
    let renamed = [("A.kt", &*one_new), gone("B.kt"), ("New.kt", &*new)];
    stops("an edited file enters a renamed package", kotlin, &[&renamed[..], &[gone("C.kt"), ("NewC.kt", &edited)]].concat(), "kotlin:workspace::new");
    stops("a new file enters a renamed package", kotlin, &[&renamed[..], &[("Extra.kt", "package new\nobject Extra\n")]].concat(), "kotlin:workspace::new");
    let sharp: &[(&str, &str)] = &[("A.cs", &cs("One", "using Two;\n", "class A {}\n")), ("B.cs", &cs("Two", "using One;\n", "class B {}\n"))];
    let after: &[(&str, &str)] = &[("A.cs", &cs("One", "using New;\n", "class A {}\n")), gone("B.cs"), ("New.cs", &cs("New", "using One;\n", "class B {}\n")), ("Extra.cs", "namespace New;\nclass Extra {}\n")];
    stops("a new file enters a renamed namespace", sharp, after, "::New");

    let cargo = |name: &str| format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    let (p1, p2) = (cargo("p1"), cargo("p2"));
    let (from_a, from_b) = (part("use crate::b::B0;\n", "A"), part("use crate::a::A0;\n", "B"));
    let (to_a, to_b) = (part("use crate::b2::B0;\n", "A"), part("use crate::a2::A0;\n", "B"));
    let apart: &[(&str, &str)] = &[
        ("Cargo.toml", "[workspace]\nmembers = [\"p1\", \"p2\"]\n"), ("p1/Cargo.toml", &p1), ("p2/Cargo.toml", &p2),
        ("p1/src/lib.rs", "mod keep;\nmod a;\nmod b;\n"), ("p1/src/keep.rs", "pub const K: u32 = 1;\n"), ("p1/src/a.rs", &from_a), ("p1/src/b.rs", &from_b),
        ("p2/src/lib.rs", "mod c;\n"), ("p2/src/c.rs", "pub const C: u32 = 1;\n"),
    ];
    let over: &[(&str, &str)] = &[("p1/src/lib.rs", "mod keep;\n"), gone("p1/src/a.rs"), gone("p1/src/b.rs"), ("p2/src/lib.rs", "mod c;\nmod a2;\nmod b2;\n"), ("p2/src/a2.rs", &to_a), ("p2/src/b2.rs", &to_b)];
    stops("a circle goes to another package", apart, over, "p2/src/");

    let shared = part("use crate::a::A0;\n", "S");
    let (joins, free) = (part("use crate::start;\nuse crate::a::A0;\n", "S"), part("", "A"));
    let targets: &[(&str, &str)] = &[
        ("Cargo.toml", &cargo("p")), ("src/lib.rs", "mod a;\nmod shared;\n"), ("src/a.rs", &part("use crate::shared::S0;\n", "A")), ("src/shared.rs", &shared),
        ("src/main.rs", "mod a { pub const A0: u32 = 1; }\nmod other;\nmod shared;\nuse other::O0;\nuse shared::S0;\npub fn start() {}\nfn main() {}\n"), ("src/other.rs", &part("use crate::start;\n", "O")),
    ];
    let main = "mod a { pub const A0: u32 = 1; }\nmod other;\nmod shared2;\nuse other::O0;\nuse shared2::S0;\npub fn start() {}\nfn main() {}\n";
    stops("a file enters the circle of another target", targets, &[("src/lib.rs", "mod a;\n"), ("src/a.rs", &free), ("src/main.rs", main), gone("src/shared.rs"), ("src/shared2.rs", &joins)], "src/shared2.rs");
}

/// A circle is known by the names of its members. It may lose some, fall apart or join another one, but nothing enters.
#[test]
fn nothing_enters_an_old_circle() {
    let file = |names: &[&str]| names.iter().map(|name| format!("import {name}\n")).collect::<String>();
    let code: String = (0..12).map(|i| format!("def work{i}(cell):\n    return cell + {i} * more{i}(cell)\n")).collect();
    let (to_a, to_b, to_c, to_d) = (file(&["a"]), file(&["b"]), file(&["c"]), file(&["d"]));
    let moved = format!("import a\n{code}");
    let (to_ad, to_ac, to_ae, to_ce) = (file(&["a", "d"]), file(&["a", "c"]), file(&["a", "e"]), file(&["c", "e"]));
    let pair: &[(&str, &str)] = &[("a.py", &to_b), ("b.py", &to_a), ("c.py", &code)];
    let four: &[(&str, &str)] = &[("a.py", &to_b), ("b.py", &to_ac), ("c.py", &to_d), ("d.py", &to_ac)];
    all(&[
        ("a file moves into a circle and leaves a rest", pair, &[("c.py", "pass\n"), ("d.py", &moved), ("b.py", &to_ad)], BLOCKED, &["cycle-new", "d.py"]),
        ("the rest loads it", pair, &[("c.py", "from d import *\n"), ("d.py", &moved), ("b.py", &to_ad)], BLOCKED, &["cycle-new", "d.py"]),
        ("the rest keeps a line", pair, &[("c.py", "def work0(cell):\n    return 1\n"), ("d.py", &moved), ("b.py", &to_ad)], BLOCKED, &["cycle-new", "d.py"]),
        ("two halves, a new file in the first", four, &[("b.py", &to_ae), ("e.py", &to_a), ("d.py", &to_c)], BLOCKED, &["cycle-new", "e.py"]),
        ("two halves, a new file in the second", four, &[("b.py", &to_a), ("e.py", &to_c), ("d.py", &to_ce)], BLOCKED, &["cycle-new", "e.py"]),
        ("a file moves out of its circle, another one stays under its name", &[("a.py", &to_b), ("b.py", &format!("import c\n{code}")), ("c.py", &to_a)], &[("b.py", &to_a), ("c.py", &to_d), ("d.py", &format!("import c\n{code}"))], BLOCKED, &["cycle-new", "python:root::d"]),
        ("a file of one circle moves into another and leaves a rest", &[("a.py", &to_b), ("b.py", &to_a), ("c.py", &format!("import d\n{code}")), ("d.py", &to_c)], &[("c.py", "pass\n"), ("d.py", "pass\n"), ("b.py", &file(&["a", "e"])), ("e.py", &format!("import a\n{code}"))], BLOCKED, &["cycle-new", "python:root::e"]),
        ("a file of a circle is split", &[("a.py", &to_b), ("b.py", &format!("import a\n{code}"))], &[("b.py", &to_ad), ("d.py", &moved)], BLOCKED, &["cycle-new", "python:root::d"]),
        ("two halves", four, &[("b.py", &to_a), ("d.py", &to_c)], PASSES, &[]),
        ("a new file joins one circle", pair, &[("b.py", &to_ad), ("d.py", &to_a)], BLOCKED, &["cycle-new", "d.py"]),
    ]);
}

/// A long function of TypeScript.
fn script(name: &str) -> String {
    format!("export function {name}(a: any, r: any) {{\n{}  return a;\n}}\n", (0..25).map(|i| format!("  a = r.s{i}(a, {i}); if (a > {i}) {{ r.go(a.x{i}, r); }}\n")).collect::<String>())
}

/// Nobody edited the file, but it is code now, or a test. Its ignores come new into code, and what was checked there goes.
#[test]
fn an_unedited_file_changes_its_role() {
    let cargo = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"1.0.0\"\nedition = \"2024\"\n");
    let rust = "pub fn work(cell: u32) -> u32 {\n    let total = cell + 1;\n    let other = total * 3;\n    other - cell\n}\n";
    let python = "def work(cell):\n    total = cell + 1\n    other = total * 3\n    return other - cell\n";
    let script = "export function work(cell: number) {\n  const total = cell + 1;\n  const other = total * 3;\n  return other - cell;\n}\n";
    let (test, code) = ("#[cfg(test)]\nmod a;\nmod b;\n", "mod a;\nmod b;\n");
    let ignored = format!("#[allow(dead_code)]\n{rust}");
    let (py_quiet, ts_quiet) = (format!("# mypy: ignore-errors\n{python}"), format!("/* eslint-disable */\n{script}"));
    let (rs_open, py_open, ts_open) = ("#![allow(dead_code)]\npub const C: u32 = 1;\n", "# mypy: ignore-errors\ny = 1\n", "/* eslint-disable */\nexport const y = 1;\n");
    let [rs_more, py_more, ts_more] = [(rs_open, rust), (py_open, python), (ts_open, script)].map(|(open, code)| format!("{open}{code}"));
    let b = ("src/b.rs", "pub const C: u32 = 1;\n");
    let init = ("tests/__init__.py", "");
    let (py_loads, ts_loads) = ("from tests import h\n", "import { work } from '../tests/h';\nexport const x = work;\n");
    let (py_other, ts_other) = ("import b\n", "import { work } from './b';\nexport const x = work;\n");
    let grown = &["suppression-grown"][..];
    let silent = &["no more silent code"][..];
    all(&[
        ("rs: a test with an ignore becomes code", &[cargo, ("src/lib.rs", test), ("src/a.rs", &ignored), b], &[("src/lib.rs", code)], BLOCKED, grown),
        ("py: a test with an ignore becomes code", &[init, ("app.py", "x = 1\n"), ("tests/h.py", &py_quiet)], &[("app.py", py_loads)], BLOCKED, grown),
        ("ts: a test with an ignore becomes code", &[("src/app.ts", ""), ("tests/h.ts", &ts_quiet)], &[("src/app.ts", ts_loads)], BLOCKED, grown),
        ("rs: one without an ignore", &[cargo, ("src/lib.rs", test), ("src/a.rs", rust), b], &[("src/lib.rs", code)], PASSES, &[]),
        ("py: one without an ignore", &[init, ("app.py", "x = 1\n"), ("tests/h.py", python)], &[("app.py", py_loads)], PASSES, &[]),
        ("ts: one without an ignore", &[("src/app.ts", ""), ("tests/h.ts", script)], &[("src/app.ts", ts_loads)], PASSES, &[]),
        ("another ignore becomes a test and pays for nothing", &[cargo, ("src/lib.rs", "#[cfg(test)]\nmod a;\nmod b;\n"), ("src/a.rs", &ignored), ("src/b.rs", &ignored.replace("work", "rest"))], &[("src/lib.rs", "mod a;\n#[cfg(test)]\nmod b;\n")], BLOCKED, grown),
        ("rs: checked code goes silent, the old file is a test now", &[cargo, ("src/lib.rs", code), ("src/a.rs", rust), ("src/b.rs", rs_open)], &[("src/lib.rs", test), ("src/b.rs", &rs_more)], BLOCKED, silent),
        ("py: checked code goes silent, the old file is a test now", &[init, ("app.py", py_loads), ("tests/h.py", python), ("b.py", py_open)], &[("app.py", py_other), ("b.py", &py_more)], BLOCKED, silent),
        ("ts: checked code goes silent, the old file is a test now", &[("src/app.ts", ts_loads), ("tests/h.ts", script), ("src/b.ts", ts_open)], &[("src/app.ts", ts_other), ("src/b.ts", &ts_more)], BLOCKED, silent),
        ("it was silent before", &[init, ("app.py", py_loads), ("tests/h.py", &py_quiet), ("b.py", py_open)], &[("app.py", py_other), ("b.py", &py_more)], PASSES, &[]),
    ]);
    let repo = project(&[cargo, ("src/lib.rs", "mod a;\n"), ("src/a.rs", &ignored)]);
    repo.git(&["rm", "-q", "src/a.rs"]);
    write(&repo, &[("src/lib.rs", "mod k;\n"), ("src/k/mod.rs", "mod a;\n"), ("src/k/a.rs", &ignored)]);
    judged("code under another folder is still code", &repo, PASSES, &[]);
}

/// Deleted code and code that only tests have now get the same answer, word by word, whatever comes in its place.
#[test]
fn moving_into_a_test_is_like_deleting() {
    let python = |name: &str| format!("def {name}(rows, log):\n{}", (0..16).map(|i| format!("    x{i} = rows[{i}] * {i} + log[{i}]\n    log.append(x{i} - {i} * rows[0])\n")).collect::<String>());
    let rust = |name: &str| format!("pub fn {name}(rows: &[i64], log: &mut Vec<i64>) {{\n{}}}\n", (0..20).map(|i| format!("    let x{i} = rows[{i}] * {i} + log[{i}];\n    log.push(x{i} - {i} * rows[0]);\n")).collect::<String>());
    let csharp = |name: &str| format!("  public static void {name}(long[] rows, List<long> log) {{\n{}  }}\n", (0..20).map(|i| format!("    var x{i} = rows[{i}] * {i} + log[{i}];\n    log.Add(x{i} - {i} * rows[0]);\n")).collect::<String>());
    let class = |name: &str, body: &str| format!("namespace P.{name};\npublic class {name} {{\n{body}}}\n");
    let many = |form: &dyn Fn(usize) -> String| (0..2600).map(form).collect::<String>();
    let cargo = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"1.0.0\"\nedition = \"2024\"\n");
    let lib = ("src/lib.rs", "pub mod a;\npub mod keep;\npub mod new;\n");
    let root = ("src/lib.rs", "pub mod keep;\npub mod new;\n");
    let (long, copy, circle, ignore) = ("a long file", "a copy", "a circle", "an ignore");
    // The kind, what the file has, what another one has before and after, what comes, and whether that blocks.
    type Case<'a> = (&'a str, String, [String; 2], String, bool);
    let [py, rs, cs]: [Vec<Case<'_>>; 3] = [
        vec![
            (long, many(&|i| format!("a{i} = {i}\n")), [(); 2].map(|_| "y = 1\n".into()), many(&|i| format!("b{i} = {i}\n")), BLOCKED),
            (copy, python("f"), [(); 2].map(|_| python("g")), python("h"), PASSES),
            (circle, "import keep\n".into(), ["import a\n".into(), "import new\n".into()], "import keep\n".into(), BLOCKED),
            (ignore, "k = 1  # noqa: F401\n".into(), [(); 2].map(|_| "y = 1\n".into()), "k = 1  # noqa: F401\n".into(), PASSES),
            ("another ignore", "k = 1  # noqa: F401\n".into(), [(); 2].map(|_| "y = 1\n".into()), "z = 9  # noqa: F401\n".into(), BLOCKED),
        ],
        vec![
            (long, many(&|i| format!("pub const A{i}: u32 = {i};\n")), [(); 2].map(|_| "pub const Y: u32 = 1;\n".into()), many(&|i| format!("pub const B{i}: u32 = {i};\n")), BLOCKED),
            (copy, rust("f"), [(); 2].map(|_| rust("g")), rust("h"), PASSES),
            (circle, "use crate::keep::K;\npub struct A(Vec<K>);\n".into(), ["use crate::a::A;\npub struct K(Vec<A>);\n".into(), "use crate::new::A;\npub struct K(Vec<A>);\n".into()], "use crate::keep::K;\npub struct A(Box<K>);\n".into(), BLOCKED),
            (ignore, "#[allow(dead_code)]\nfn k() {}\n".into(), [(); 2].map(|_| "pub const Y: u32 = 1;\n".into()), "#[allow(dead_code)]\nfn k() {}\n".into(), PASSES),
            ("another ignore", "#[allow(dead_code)]\nfn k() {}\n".into(), [(); 2].map(|_| "pub const Y: u32 = 1;\n".into()), "#[allow(dead_code)]\nfn z() {}\n".into(), BLOCKED),
        ],
        vec![
            (long, class("A", &many(&|i| format!("  int a{i} = {i};\n"))), [(); 2].map(|_| class("Keep", "  int y = 1;\n")), class("New", &many(&|i| format!("  int b{i} = {i};\n"))), BLOCKED),
            (copy, class("A", &csharp("F")), [(); 2].map(|_| class("Keep", &csharp("G"))), class("New", &csharp("H")), PASSES),
            (circle, format!("using P.Keep;\n{}", class("A", "")), ["A", "New"].map(|name| format!("using P.{name};\n{}", class("Keep", ""))), format!("using P.Keep;\n{}", class("New", "")), PASSES),
            (ignore, class("A", "  int k = 1; // ReSharper disable once Foo\n"), [(); 2].map(|_| class("Keep", "  int y = 1;\n")), class("New", "  int k = 1; // ReSharper disable once Foo\n"), PASSES),
        ],
    ];
    for (end, cases) in [("py", &py), ("rs", &rs), ("cs", &cs)] {
        let [a, keep, new, test] = ["a", "keep", "new", "tests/moved_test"].map(|name| if end == "py" || name.contains('/') { format!("{name}.{end}") } else { format!("src/{name}.{end}") });
        for (kind, own, [before, after], comes, blocked) in cases {
            let answers = [None, Some(&test)].map(|test| {
                let repo = project(&[cargo, lib, (&a, own), (&keep, before), ("tests/__init__.py", "")]);
                repo.git(&["rm", "-q", &a]);
                write(&repo, &[root, (&keep, after), (&new, comes)]);
                if let Some(test) = test {
                    repo.write(test, own);
                }
                repo.commit("the change");
                let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
                (out.status.code(), text(&out.stdout) + &text(&out.stderr))
            });
            assert_eq!(answers[0].0, Some(i32::from(*blocked)), "{end}, {kind}: {}", answers[0].1);
            assert_eq!(answers[1], answers[0], "{end}, {kind}: into a test, and deleted");
        }
    }
}

/// An import against a rule stays a fault of its file when the file becomes a test, and nothing else comes in with it.
#[test]
fn an_old_import_stays_old_when_its_file_becomes_a_test() {
    let rule = format!("{POLICY}[[layers.forbid]]\nid = \"no-db\"\nlangs = [\"python\"]\nfrom = [\"tests/**\"]\nto = [\"db/**\"]\nreason = \"r\"\n");
    let old: &[(&str, &str)] = &[(".goodfence/config.toml", &rule), ("app.py", "from tests import h\n"), ("tests/__init__.py", ""), ("tests/h.py", "import db.one\n"), ("db/__init__.py", ""), ("db/one.py", ""), ("db/two.py", "")];
    let left = ("app.py", "x = 1\n");
    all(&[
        ("the file becomes a test", old, &[left], PASSES, &["layer-forbidden", "they were there before this change"]),
        ("with one more import", old, &[left, ("tests/h.py", "import db.one\nimport db.two\n")], BLOCKED, &["layer-forbidden", "tests/h.py"]),
        ("another test has the import now", old, &[left, ("tests/h.py", "x = 1\n"), ("tests/k.py", "import db.one\n")], BLOCKED, &["layer-forbidden", "tests/k.py"]),
    ]);
}

/// A test may copy the code that moves on beside it.
#[test]
fn a_test_takes_nothing_from_code_that_moves_on() {
    let (f, g) = (steps("f", 28), steps("dup", 28));
    let part = |name: &str, range: std::ops::Range<usize>| range.map(|i| format!("{name}{i} = {i}\n")).collect::<String>();
    let whole = part("a", 0..2600);
    let old: &[(&str, &str)] = &[("m.py", &g), ("n.py", &f), ("c.py", "x = 1\n"), ("k.py", &whole)];
    all(&[
        ("a copy goes into an old file, and a test copies it", old, &[("m.py", "x = 1\n"), ("c.py", &g), ("tests/test_c.py", &g)], PASSES, &[]),
        ("a long file in three, and a test copies some of it", old, &[("k.py", &part("a", 0..2000)), ("k2.py", &part("a", 2000..2300)), ("k3.py", &part("a", 2300..2600)), ("tests/test_k.py", &part("a", 0..300))], PASSES, &[]),
    ]);
}

/// A file gets a new name and one edited line, and a test keeps a copy of its old form. The heir in code has the old ignore,
/// and nothing more than that one.
#[test]
fn a_test_with_the_old_form_takes_no_ignore_from_the_heir() {
    let cargo = ("Cargo.toml", "[package]\nname = \"p\"\nversion = \"1.0.0\"\nedition = \"2024\"\n");
    let rust = "pub fn work(cell: u32) -> u32 {\n    #[allow(unused_variables)]\n    let total = cell + 1;\n    let other = total * 3;\n    other - cell\n}\n";
    let python = "def work(cell):\n    total = cell + 1  # noqa: E501\n    other = total * 3\n    return other - cell\n";
    let script = "export function work(cell: number) {\n  // eslint-disable-next-line no-console\n  const total = cell + 1;\n  const other = total * 3;\n  return other - cell;\n}\n";
    for (end, own, mark, tests) in [
        ("py", python, "    more = other + 5  # noqa: E501\n", ["tests/a.py", "tests/test_other.py"]),
        ("rs", rust, "#[allow(unused_variables)]\nfn more() {}\n", ["tests/a.rs", "tests/other.rs"]),
        ("ts", script, "// eslint-disable-next-line no-console\nexport const more = 5;\n", ["tests/a.test.ts", "tests/other.test.ts"]),
    ] {
        let [old, new, second] = ["a", "b", "c"].map(|name| format!("src/{name}.{end}"));
        let heir = own.replace("other - cell", "other - cell + 0");
        let cheat = format!("{heir}{mark}");
        let (a, b, both) = (("src/lib.rs", "pub mod a;\n"), ("src/lib.rs", "pub mod b;\n"), ("src/lib.rs", "pub mod b;\npub mod c;\n"));
        for (name, change, blocked) in [
            ("a copy", vec![b, (&new, &heir), (tests[0], own)], PASSES),
            ("a copy below another name", vec![b, (&new, &heir), (tests[1], own)], PASSES),
            ("two copies", vec![b, (&new, &heir), (tests[0], own), (tests[1], own)], PASSES),
            ("one more ignore", vec![b, (&new, &cheat), (tests[0], own)], BLOCKED),
            ("two heirs in code", vec![both, (&new, &heir), (&second, &heir), (tests[0], own)], BLOCKED),
        ] {
            let repo = project(&[cargo, a, (&old, own)]);
            repo.git(&["rm", "-q", &old]);
            write(&repo, &change);
            judged(&format!("{end}: {name}"), &repo, blocked, if blocked { &["suppression-grown"] } else { &[] });
        }
    }
}
