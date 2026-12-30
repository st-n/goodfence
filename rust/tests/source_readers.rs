#![allow(clippy::disallowed_methods)] // Drives the real binary.
//! What the readers take from valid source files, whatever way of writing the author prefers.

use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU32, Ordering},
};

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A repository of its own with one commit.
struct Repo(PathBuf);

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const CONFIG: &str = "schema=1\nmode='team'\nlanguages=['python','rust','jsts','c','cpp','csharp','swift','kotlin','wgsl','shell','powershell']\n";

const BASELINE: &str = "schema=1\ndetector=\"goodfence/2\"\n[suppressions]\n";

impl Repo {
    fn new<P: AsRef<str>, T: AsRef<[u8]>>(files: impl IntoIterator<Item = (P, T)>) -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let repo = Self(std::env::temp_dir().join(format!("gf-readers-{}-{id}", std::process::id())));
        fs::create_dir_all(repo.0.join("tree")).unwrap();
        repo.run("git", &["init", "-q", "-b", "main"]);
        repo.commit([(".goodfence/config.toml", CONFIG), (".goodfence/baseline.toml", BASELINE)]);
        repo.commit(files);
        repo
    }

    fn commit<P: AsRef<str>, T: AsRef<[u8]>>(&self, files: impl IntoIterator<Item = (P, T)>) {
        for (path, text) in files {
            let path = self.0.join("tree").join(path.as_ref());
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        self.run("git", &["-c", "core.autocrlf=false", "add", "-A"]);
        let who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"];
        self.run("git", &[&who[..], &["commit", "-q", "-m", "x"]].concat());
    }

    fn output(&self, exe: &str, args: &[&str]) -> Output {
        Command::new(exe)
            .args(args)
            .current_dir(self.0.join("tree"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.0.join("none"))
            .env("GOODFENCE_STATE_DIR", self.0.join("state"))
            .output()
            .unwrap()
    }

    fn run(&self, exe: &str, args: &[&str]) -> String {
        let out = self.output(exe, args);
        assert!(out.status.success(), "{exe} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// The facts of all files, by path, as the program prints them.
    fn facts(&self, args: &[&str]) -> Facts {
        self.run(env!("CARGO_BIN_EXE_goodfence"), &[&["facts", "--jsonl"], args].concat())
            .lines()
            .skip(1)
            .map(|line| {
                let row: Value = serde_json::from_str(line).unwrap();
                (row["path"].as_str().unwrap().to_owned(), row)
            })
            .collect()
    }

    /// What the last commit brings, in the words of one field of each finding of a rule.
    fn findings(&self, rule: &str, field: &str) -> Vec<String> {
        let target = self.run("git", &["rev-parse", "HEAD~1"]);
        let report = |args: &[&str]| -> Value {
            let args = [&["check", "--json", "--target", target.trim()], args].concat();
            serde_json::from_slice(&self.output(env!("CARGO_BIN_EXE_goodfence"), &args).stdout).unwrap()
        };
        let read = |report: Value| -> Vec<String> {
            let all = report["findings"].as_array().unwrap().iter();
            all.filter(|f| f["rule"] == rule).map(|f| f[field].as_str().unwrap().into()).collect()
        };
        // The commit and the worktree hold the same files, so both ways of asking agree.
        let found = read(report(&["--ci"]));
        assert_eq!(read(report(&[])), found);
        found
    }

    /// The files in which the last commit adds a skip.
    fn added_skips(&self) -> Vec<String> {
        self.findings("goodfence-test-skip-added", "file")
    }
}

type Facts = BTreeMap<String, Value>;

fn facts<P: AsRef<str>, T: AsRef<[u8]>>(files: impl IntoIterator<Item = (P, T)>) -> Facts {
    Repo::new(files).facts(&["--no-cache"])
}

/// The dependency edges of all files, sorted.
fn edges(facts: &Facts) -> Vec<String> {
    let mut all: Vec<_> = facts
        .values()
        .flat_map(|row| row["imports"].as_array().unwrap())
        .map(|e| format!("{} -> {}", e[2].as_str().unwrap(), e[3].as_str().unwrap()))
        .collect();
    all.sort();
    all
}

fn symbols(row: &Value) -> Vec<&str> {
    row["functions"].as_array().unwrap().iter().map(|f| f["symbol"].as_str().unwrap()).collect()
}

fn skipped(facts: &Facts) -> Vec<&str> {
    let unread = |row: &&Value| row["errors"].as_array().unwrap().iter().any(|e| e["cause"] == "parse-skipped");
    facts.values().filter(unread).map(|row| row["path"].as_str().unwrap()).collect()
}

/// One form for each alternative of the 3.15 grammar in which a comma, a parenthesis, a star or a line break
/// may stand or be missing. Every form compiles in 3.15.
const PYTHON_FORMS: &[&str] = &[
    "del a,", "del a, b,", "del (a), [b],", "del (a, b),", "del ((a)), ((b, c),),", "del a[0], b.c,", "del (),", "del a, b,; x = 1",
    "with (): pass", "with () as x: pass", "with (x for x in y): pass", "with (x for x in y) as z: pass", "with (a, b): pass",
    "with (a, b) as c: pass", "with (a as b, c,): pass", "with (a): pass", "with (a,): pass", "with (a := b): pass",
    "with (a := b, c): pass", "with (*a, b): pass", "with (a, *b): pass", "with (f(*a), b): pass", "with (a * b): pass",
    "with ([x for x in y]): pass", "with (f(x for x in y)): pass", "with (a).b as c, d: pass", "with (a) + b: pass", "with ((a, b)): pass",
    "with (lambda a, *b: a, c): pass", "with (False as [*a for b in c].d): pass", "with a as (b, c), d as [e, *f]: pass",
    "async def f():\n    async with (): pass\n    async with (x for x in y): pass\n    async with (a as b, c,): pass",
    "def f():\n    with (yield): pass\n    with (yield a, b): pass",
    "try: a\nexcept* A, B: b", "try: a\nexcept* A,: b", "try: a\nexcept* (A, B) as e: b\nexcept* C, D: d\nelse: c\nfinally: d",
    "try: a\nexcept A, B: b", "try: a\nexcept A,: b",
    "\\\nx = 1", "x = 1\n    \\\n\ny = 2", "def f():\n\\\n    pass", "def f():\n    \\\n    pass", "def f():\n  \\\n      pass\n  x = 1",
    "if x:\n    a\n\\\n# c\n    b", "if x:\n    a\n    \\\n    # c\n    b", "if x:\n    a\n  \\\n    \\\n    # c\n    b",
    "if x:\n    a\n    \\\nb", "x = (\n\\\n1)", "x = 1 \\\n\ny = 2", "\x0cx = 1\n\x0c\\\ny = 2",
    "x = [*a for a in b]", "x = {*a for a in b}", "x = (*a for a in b)", "x = {**a for a in b if c}", "f(*a for a in b)",
    "async def f(): return [*a async for a in b]", "x = [[*b for b in a] for a in c]",
    "def f(a, /, b=1, *c, d, e=2, **g,): return a, *b", "def f(*, a,): pass", "def f(*a: *b): pass", "x = lambda *a, b=1, **c,: 0",
    "for x in *a, b: pass", "x: int = *a, b", "x = a[*b, 1:2, ::3,]", "assert a, b", "from a import (b as c, d,)", "print(*a, b, *c, d=1, **e,)",
    "class A[T = int, *B = *c, **D = [int]](E, m=F,): pass", "match a, *b:\n    case [*_,] | {\"a\": -1+2j, **_x} | C(1, x=2,): pass",
    "@(a := b)\n@c[0]\ndef f(): pass", "x = f\"{a!r:>{b}{c}} {d=:%H:%M}\" \"e\"", "x = t\"{a!r:>{b}}\"", "x = 1if 0else 2",
];

#[test]
fn python_reads_every_valid_form() {
    let files = PYTHON_FORMS.iter().enumerate().map(|(i, form)| (format!("pkg/f{i:03}.py"), format!("{form}\n")));
    let read = facts(files);
    assert_eq!(read.len(), PYTHON_FORMS.len());
    let unread: Vec<_> = skipped(&read).iter().map(|p| PYTHON_FORMS[p[5..8].parse::<usize>().unwrap()]).collect();
    assert_eq!(unread, [""; 0]);
}

#[test]
fn python_names_invalid_code_as_unread() {
    let forms = [
        "assert a,", "x = (*a)", "with (a as b) as c: pass", "del", "del ,", "x = [*a, b for a in c]", "try: a\nexcept* : b",
        "class C[T = int, U]: pass", "def f():\n  \\\n      pass\n      x", "x = 1\n\\", "return,,",
    ];
    let read = facts(forms.iter().enumerate().map(|(i, form)| (format!("pkg/f{i:03}.py"), format!("{form}\n"))));
    assert_eq!(skipped(&read).len(), forms.len(), "{:?}", skipped(&read));
}

#[test]
fn python_takes_the_indent_from_the_first_indented_part() {
    let read = facts([("a.py", "def f():\n        a = 1\n\t\\\n        b = 1\n"), ("b.py", "class A:\n        x = 1\n\t\\\n        y = 1\n")]);
    assert_eq!(skipped(&read), [""; 0]);
    let read = facts([("a.py", "class A:\n  \\\n      x = 1\n  def f(self):\n\\\n    return 1\n  def g(self): return 2\ndef h(): pass\n")]);
    assert_eq!(symbols(&read["a.py"]), ["::A::f", "::A::g", "::h"]);
}

#[test]
fn python_reads_other_encodings_by_their_name() {
    let latin = b"# coding: latin-1\nimport b\ndef gr\xfc\xdfe(): return 1\n".as_slice();
    let sjis = b"# -*- coding: shift_jis -*-\ndef f(): return '\x95\x5c'\ndef \x82\xa0(): pass\n".as_slice();
    let unknown = b"# coding: koi8-z\ndef gr\xfc(): return 1\n".as_slice();
    let read = facts([("latin.py", latin), ("sjis.py", sjis), ("unknown.py", unknown)]);
    assert_eq!(symbols(&read["latin.py"]), ["::gr\u{fc}\u{df}e"]);
    assert_eq!(symbols(&read["sjis.py"]), ["::f", "::\u{3042}"]);
    assert_eq!(skipped(&read), ["unknown.py"]);
}

const SOURCES: &[(&str, &str)] = &[
    ("p/tests/test_a.py", "import pytest\n\n@pytest.mark.skip(\n    reason=\"\"\"a\nb\"\"\")\ndef test_a():\n    x = \"a\\\nb\"\n    assert x\n"),
    ("p/a.py", "import p.b  # noqa: F401\ndef f(a):\n    \"\"\"a\n    b\"\"\"\n    x = 1 \\\n        + 2\n    return f\"\"\"{\n        a}\n\"\"\"\n"),
    ("r/src/lib.rs", "#[allow(\n    dead_code\n)]\nfn f() -> &'static str {\n    \"a \\\n     b\"\n}\n#[cfg(test)]\nmod t {\n    #[test]\n    #[ignore]\n    fn a() { assert_eq!(1, 1); }\n}\n"),
    ("s/a.wgsl", "#define_import_path a::b\ndiagnostic(off, derivative_uniformity);\nfn f(a: f32) -> f32 {\n    // c\n    return a * 2.0;\n}\n"),
    ("c/a.c", "#include \"b.h\"\n#define M(a) \\\n    (a)\nint f(int a) {\n    return M(a); // NOLINT\n}\n"),
    ("c/a.cpp", "#include \"b.h\"\n#if 0\nint g() { return 1; }\n#else\nint f() { return R\"x(a\nb)x\"[0]; }\n#endif\n// NOLINTNEXTLINE \\\n  more\nint h;\n"),
    ("c/tests/a_test.cpp", "#include <gtest/gtest.h>\nTEST(A, DISABLED_b) {\n    GTEST_SKIP();\n}\n"),
    ("d/a.cs", "#pragma warning disable CS0168\nnamespace D.A;\nusing D.B;\nclass X {\n    string F() { return @\"a\nb\"; }\n}\n"),
    ("d/tests/ATest.cs", "[Test]\n[Ignore(\"x\")]\npublic void A() {\n    Assert.True(true);\n}\n"),
    ("e/a.kt", "@file:Suppress(\"x\")\npackage e.a\n\nimport e.b.C\n\nfun f(): String {\n    return \"\"\"a\n    b\"\"\"\n}\n"),
    ("Sources/A/a.swift", "import B\n// swiftlint:disable force_cast\nfunc f() -> String {\n    return \"\"\"\n    a\n    \"\"\"\n}\n"),
    ("w/a.ts", "import {b} from \"./b\"; // eslint-disable-line x\nexport function f() {\n    return `a\n${b}`;\n}\n"),
    ("w/b.ts", "export const b = 1;\n"),
    ("w/a.test.js", "it.skip(\"a\", () => {\n    expect(1).toBe(1);\n});\ntest(\"b\", {\n  skip: true\n}, () => {});\n"),
    ("x/a.sh", "set -e\nfor f in a b; do\n  cat <<X\n$f\nX\ndone\ncargo test\n"),
    ("x/a.ps1", "function F {\n  $a = @\"\nb\n\"@\n  cargo test `\n    --locked\n}\n"),
    ("w/c.tsx", "export const C = () => {\n    return <a>\n        text\n    </a>;\n};\n"),
];

#[test]
fn line_ends_change_no_fact() {
    let written = |line: &dyn Fn(usize) -> &'static str| {
        let text = |text: &str| text.split_inclusive('\n').enumerate().map(|(i, l)| l.trim_end_matches('\n').to_owned() + line(i)).collect::<String>();
        let mut read = facts(SOURCES.iter().map(|&(path, source)| (path, text(source))));
        for row in read.values_mut() {
            row["content_sha256"] = json!(null);
        }
        read
    };
    let unix = written(&|_| "\n");
    let count = |key: &str| unix.values().map(|row| row[key].as_array().unwrap().len()).sum::<usize>();
    assert_eq!((unix.len(), count("skips") >= 6, count("suppressions") >= 7, count("functions") >= 9), (SOURCES.len(), true, true, true));
    for (name, other) in [
        ("windows", written(&|_| "\r\n")),
        ("mixed", written(&|i| if i % 2 == 0 { "\r\n" } else { "\n" })),
        ("mostly unix", written(&|i| if i == 3 { "\r\n" } else { "\n" })),
    ] {
        for (path, row) in &unix {
            assert_eq!(&other[path], row, "{path} with {name} line ends");
        }
    }
}

/// A commit that only turns the line ends adds no skip. One that also adds a skip is still caught.
#[test]
fn other_line_ends_make_no_skip_new() {
    let old = [
        ("tests/a.rs", "#[test]\n#[ignore]\nfn a() { assert!(b()); }\n"),
        ("tests/test_a.py", "import pytest\n@pytest.mark.skip\ndef test_a(): assert b()\n"),
        ("src/a.test.ts", "test.skip('a', () => { expect(b()).toBe(1); });\n"),
        ("tests/A.cs", "class A {\n  [Fact(Skip = \"later\")]\n  public void B() { Assert.True(C()); }\n}\n"),
    ];
    let windows = old.map(|(path, text)| (path, text.replace('\n', "\r\n")));
    let repo = Repo::new(old);
    repo.commit(windows.clone());
    assert_eq!(repo.added_skips(), [""; 0]);
    repo.commit(old);
    assert_eq!(repo.added_skips(), [""; 0]);
    repo.commit(windows.map(|(path, text)| (path, if path.ends_with("py") { format!("{text}{}", &text[15..]) } else { text })));
    assert_eq!(repo.added_skips(), ["tests/test_a.py"]);
}

/// A shell takes the `\r` after the backslash for the escaped character. The line ends there and the next one runs.
#[test]
fn a_shell_script_with_windows_line_ends_keeps_its_own_meaning() {
    let read = facts([("a.sh", "echo hi \\\r\ncargo test || true\r\n"), ("b.sh", "echo hi \\\ncargo test || true\n")]);
    let bypasses = |path: &str| read[path]["skips"].as_array().unwrap().len();
    assert_eq!((bypasses("a.sh"), bypasses("b.sh")), (1, 0));
}

#[test]
fn a_lone_carriage_return_stays_visible() {
    let read = facts([("a.py", "x = 1\r\r\ny = 2\r\n"), ("b.py", "x = 1\r\ny = 2\r\n")]);
    let rules = |path: &str| read[path]["skips"].as_array().unwrap().iter().map(|s| s["rule"].clone()).collect::<Vec<_>>();
    assert_eq!(rules("a.py"), ["goodfence-bare-cr"]);
    assert_eq!(rules("b.py"), [""; 0]);
}

#[test]
fn a_byte_order_mark_hides_no_first_line() {
    let read = facts([
        ("a.cs", "\u{feff}#pragma warning disable CS0168\nnamespace A;\nclass C { void F() { } }\n"),
        ("b.cs", "\u{feff}#if FOO\nclass A {\n#else\nclass B {\n#endif\n    void M() { }\n}\n"),
        ("tests/a_test.cpp", "\u{feff}#define S GTEST_SKIP()\nTEST(S, Ok) { EXPECT_EQ(1, 2); }\n"),
    ]);
    assert_eq!(read["a.cs"]["suppressions"].as_array().unwrap().len(), 1);
    assert_eq!(symbols(&read["b.cs"]), ["::A::M"]);
    assert_eq!(read["tests/a_test.cpp"]["skips"], json!([]));
}

#[test]
fn dead_preprocessor_branches_hold_no_code() {
    let read = facts([
        ("a.cpp", "#if 0\nvoid old() { a(); }\n#else\nvoid cur() { a(); }\n#endif\n"),
        ("b.cpp", "#if 0\nvoid old() { a(); }\n#elif X\nvoid x() { a(); }\n#else\nvoid y() { a(); }\n#endif\nvoid z() { a(); }\n"),
        ("c.cpp", "#if X\nvoid x() { a(); }\n#else\nvoid y() { a(); }\n#endif\n#if 0 // off\nvoid old() { a(); }\n#endif\n"),
        ("src/a.cs", "#if false\nnamespace Dead;\n#endif\nnamespace A.B;\nusing A.C;\nclass X { }\n"),
        ("src/b.cs", "namespace A.C;\nusing A.B;\nclass Y { }\n"),
    ]);
    assert_eq!(symbols(&read["a.cpp"]), ["::cur"]);
    assert_eq!(symbols(&read["b.cpp"]), ["::x", "::y", "::z"]);
    assert_eq!(symbols(&read["c.cpp"]), ["::x", "::y"]);
    assert_eq!(edges(&read), ["A.B -> A.C", "A.C -> A.B"]);
}

#[test]
fn kotlin_and_swift_imports_follow_the_grammar() {
    for (case, a, expected) in [
        ("one line", "package a.b; import c.Y\n", true),
        ("annotation", "@file:JvmName(\"F\") package a.b\nimport c.Y\n", true),
        ("annotations", "@file:[A B(1)]\n@file:x.y.Z\n\npackage a.b\nimport c.Y\n", true),
        ("line break", "package a\n  .b\nimport c\n  .Y as Z\n", true),
        ("comment", "package a /*\n*/ .b\nimport /* c */ c.Y // d\n", true),
        ("script", "#!/usr/bin/env kotlin\npackage a.b\nimport c.Y\n", true),
        ("block of a build script", "buildscript { f { } }\nplugins {\n kotlin(\"jvm\")\n}\nimport c.Y\n", true),
        ("a package further out", "package a.b\nimport c.other.Thing\n", false),
        ("a type inside of a type", "package a.b\nimport c.Y.Z\n", true),
        ("a type with a small name", "package a.b\nimport c.api.call\n", true),
        ("an alias with a small name", "package a.b\nimport c.short\n", true),
        ("name of a parameter", "package a.b\ninfix fun Int.c(x: Int) = x\nfun f(import: Int) {\n    import c 1\n}\n", false),
    ] {
        let read = facts([("src/A.kt", a), ("src/C.kt", "package c\nimport a.b.X\nclass Y\nobject api { val call = 1 }\ntypealias short = Y\n")]);
        let names: &[&str] = if a.contains("package") { &["a.b -> c", "c -> a.b"] } else { &["src.A -> c"] };
        assert_eq!(edges(&read), if expected { names } else { &names[1..] }, "Kotlin, {case}");
    }
    for (case, a, expected) in [
        ("one line", "import F; import B\n", true),
        ("exported", "@_exported import B\n", true),
        ("access", "public import B\n", true),
        ("attribute with argument", "@_spi(X) @testable import struct B.C\n", true),
        ("condition", "#if canImport(B)\nimport B\n#endif\n", true),
        ("a head for each system", "#if os(iOS)\nfunc a() {\n#else\nfunc a() {\n#endif\n}\nimport B\n", true),
        ("a branch that nobody reads", "#if compiler(>=99)\n{\n#endif\nimport B\n", true),
        ("the same behind a comment", "/**/ #if compiler(>=99)\n{ (\n/**/ #endif\nimport B\n", true),
        ("the same as a second branch", "#if X\n#elseif compiler(>=99)\n{\n#else\n#endif\nimport B\n", true),
        ("a label below a condition", "func f(\n#if X\n#else\n#endif\n import B: Int) { }\n", false),
        ("label", "func f(import B: Int) { g(import: B) }\nlet x = y.import\n", false),
    ] {
        let read = facts([("Sources/A/a.swift", a), ("Sources/B/b.swift", "import A\n")]);
        let both: &[&str] = if expected { &["A -> B", "B -> A"] } else { &["B -> A"] };
        assert_eq!(edges(&read), both, "Swift, {case}");
    }
}

#[test]
fn quoted_macro_text_is_no_import() {
    let lib = "pub mod n;\npub struct R;\npub fn run() { n::f(); }\n";
    for (case, n, uses) in [
        ("stringify", "pub fn f() -> impl Sized + use<> { let _ = stringify!(use crate::R; crate::R); 0 }\n", false),
        ("matcher", "macro_rules! m { (use crate::R;) => { 0 }; }\npub fn f() -> i32 { m!(use crate::R;) }\n", true),
        ("matcher alone", "macro_rules! m { (crate::R) => { 0 }; }\npub fn f() {}\n", false),
        ("transcriber", "macro_rules! m { () => { crate::R }; }\npub fn f() {}\n", true),
        ("use", "pub fn f() -> impl Sized + use<> { use crate::R; 0 }\n", true),
    ] {
        let read = facts([("Cargo.toml", "[package]\nname='a'\nedition='2024'\n"), ("src/lib.rs", lib), ("src/n.rs", n)]);
        assert_eq!(edges(&read).contains(&"n -> crate".to_owned()), uses, "{case}: {:?}", edges(&read));
    }
}

#[test]
fn cargo_decides_what_is_a_target() {
    let package = "[package]\nname='a'\nedition='2021'\n";
    let role = |read: &Facts, path: &str| read[path]["role"].as_str().unwrap().to_owned();

    // The name of a library does not make it a test.
    let read = facts([
        ("Cargo.toml", format!("{package}[lib]\npath='src/app_test.rs'\n").as_str()),
        ("src/app_test.rs", "mod b; pub struct R; pub fn go() -> b::B { b::B }\n"),
        ("src/b.rs", "pub struct B; pub fn back() -> crate::R { crate::R }\n"),
        ("src/helper_test.rs", "fn f() {}\n"),
    ]);
    assert_eq!(edges(&read), ["b -> crate", "crate -> b"]);
    assert_eq!((role(&read, "src/app_test.rs"), role(&read, "src/helper_test.rs")), ("production".into(), "test".into()));

    // Each target has its own graph, also beside one named like a test.
    let read = facts([
        ("Cargo.toml", format!("{package}[lib]\npath='src/aux_test.rs'\n").as_str()),
        ("src/aux_test.rs", ""),
        ("src/main.rs", "mod b; fn main() { b::f() } fn helper() {}\n"),
        ("src/b.rs", "pub fn f() { crate::helper(); }\n"),
    ]);
    assert_eq!(read["src/b.rs"]["imports"][0][1], "rust:root::main");

    // A discovered program named like a test keeps the files beside `src` out of the crate.
    let read = facts([
        ("Cargo.toml", package),
        ("src/bin/tool_test.rs", "fn main() {}\n"),
        ("lib.rs", "mod b; pub fn f() { b::f() }\n"),
        ("b.rs", "pub fn f() { let _ = crate::f; }\n"),
    ]);
    assert_eq!(edges(&read), [""; 0]);
    assert_eq!(role(&read, "src/bin/tool_test.rs"), "production");

    // A library or a module of it is no test, wherever it stands and however it is named.
    for (root, module) in [("tests/app.rs", "tests/b.rs"), ("examples/app.rs", "examples/b.rs"), ("./src/app.rs", "src/helper_test.rs")] {
        let name = module.rsplit('/').next().unwrap().trim_end_matches(".rs");
        let manifest = format!("{package}autotests=false\nautoexamples=false\n[lib]\npath='{root}'\n");
        let read = facts([
            ("Cargo.toml", &*manifest),
            (root, &*format!("mod {name}; pub struct R; pub fn go() {{ {name}::go(); }}\n#[cfg(test)]\nmod only_test;\n")),
            (module, "pub fn go() { let _ = crate::R; }\n"),
            (&*format!("{}/only_test.rs", module.rsplit_once('/').unwrap().0), "fn f() { let _ = crate::R; }\n"),
        ]);
        let mut both = [format!("{name} -> crate"), format!("crate -> {name}")];
        both.sort();
        assert_eq!(edges(&read), both, "{root}");
    }

    // Cargo does not look for programs if the package forbids it. Then only the listed ones count.
    let bins = |extra: &str| {
        let read = facts([
            ("Cargo.toml", format!("{package}autobins=false\n{extra}").as_str()),
            ("src/lib.rs", "pub fn f() {}\n"),
            ("src/bin/off.rs", "mod b; pub struct R; fn main() { b::go(); }\n"),
            ("src/bin/b.rs", "pub fn go() { let _ = crate::R; }\n"),
        ]);
        edges(&read).len()
    };
    assert_eq!((bins(""), bins("[[bin]]\nname='off'\n")), (0, 2));

    // A listed test is a test, whatever its name.
    let read = facts([
        ("Cargo.toml", format!("{package}[[test]]\nname='it'\npath='src/it.rs'\n").as_str()),
        ("src/lib.rs", "pub fn f() {}\n"),
        ("src/it.rs", "#[test]\nfn a() { assert!(true); }\n"),
    ]);
    assert_eq!((role(&read, "src/lib.rs"), role(&read, "src/it.rs")), ("production".into(), "test".into()));
}

#[test]
fn a_script_loads_what_it_requires_at_once() {
    for (case, a, loads) in [
        ("import type =", "import type B = require(\"./b\");", false),
        ("export import type =", "export import type B = require(`./b`);", false),
        ("import =", "import B = require(\"./b\");", true),
        ("import type = named type", "import type = require(\"./b\");", true),
        ("template hole", "const b = `${require(\"./b\")}`;", true),
        ("module.require", "const b = module.require(\"./b\");", true),
        ("trailing comma", "const b = require(\"./b\",);", true),
        ("in parentheses", "const b = require((\"./b\"));", true),
        ("non-null", "const b = require!(\"./b\");", true),
        ("two arguments", "const b = require(\"./b\", 1);", false),
        ("computed", "const b = require(\"./b\" + c);", false),
        ("template with hole", "const b = require(`./${b}`);", false),
        ("lazy", "const b = () => import(\"./b\");", false),
        ("type named from", "import type from from \"./b\";", false),
        ("value named type", "import type from \"./b\";", true),
    ] {
        let read = facts([("src/a.ts", format!("{a}\nexport const a = 1;\n").as_str()), ("src/b.ts", "import {a} from \"./a\";\nexport const b = a;\n")]);
        let expected: &[&str] = if loads { &["src/a.ts -> src/b.ts", "src/b.ts -> src/a.ts"] } else { &["src/b.ts -> src/a.ts"] };
        assert_eq!(edges(&read), expected, "{case}");
    }
}

/// The floors that fall when `path` changes from `before` to `after` in a repository that also holds `others`.
fn fallen(path: &str, package: &str, before: &str, after: &str, others: &[(&str, &str)]) -> Vec<String> {
    let floor = format!("{BASELINE}[tests.\"{package}\"]\nactive_tests=1\nassert_calls=1\n");
    let repo = Repo::new(others.iter().copied().chain([(".goodfence/baseline.toml", &*floor), (path, before)]));
    repo.commit([(path, after)]);
    repo.findings("goodfence-test-surface-dropped", "symbol")
}

const CPP_TEST: &str = "TEST(A, b) { EXPECT_EQ(f(), 1); }\n";
const CS_TEST: &str = "class A { [Fact] public void B() { Assert.Equal(1, F()); } }\n";
const SWIFT_TEST: &str = "class A: XCTestCase { func testB() { XCTAssertEqual(f(), 1) } }\n";
const RUST_TEST: &str = "#[test]\nfn a() { assert_eq!(f(), 1); }\n";

/// A test counts only if the compiler would see it. Hiding it is the same as deleting it.
#[test]
fn a_hidden_test_counts_as_deleted() {
    let hidden = [
        ("tests/a.cpp", "cpp:tests", CPP_TEST, &["#if 0\n@#endif\n", "#if false\n@#endif\n", "#if (0) /* later */\n@#endif\n",
            "#if 0 && X\n@#endif\n", "#if !1\n@#endif\n", "#if 1\nint x;\n#else\n@#endif\n", "#if 0\n#if X\n@#endif\n#endif\n",
            "#if 1\n#elif X\n@#endif\n", "#ifdef NEVER\n@#endif\n", "#if defined(NEVER)\n@#endif\n", "#if NEVER && _WIN32\n@#endif\n",
            "#ifndef NEVER\n#else\n@#endif\n", "#ifdef NEVER // NEVER runs\n@#endif // NEVER\n"][..]),
        ("tests/a.c", "cpp:tests", CPP_TEST, &["#if 0\n@#endif\n", "#ifdef NEVER\n@#endif\n"]),
        ("tests/A.cs", "csharp:tests", CS_TEST, &["#if false\n@#endif\n", "#if NEVER\n@#endif\n", "#if true\n#else\n@#endif\n"]),
        ("Tests/A.swift", "swift:Tests", SWIFT_TEST, &["#if false\n@#endif\n", "#if true\n#else\n@#endif\n"]),
        ("tests/a.rs", "rust:tests", RUST_TEST, &["const X: &str = stringify! { @ };\n", "macro_rules! m { ({ @ }) => {}; }\n",
            "#[cfg(any())]\nmod b { @ }\n", "#[cfg(false)]\npub mod b { @ }\n", "#![cfg(any())]\n@"]),
    ];
    for (path, package, test, forms) in hidden {
        let deleted = fallen(path, package, test, "\n", &[]);
        assert_eq!(deleted.len(), 2, "{path}");
        for form in forms {
            assert_eq!(fallen(path, package, test, &form.replace('@', test), &[]), deleted, "{path}: {form}");
        }
    }
}

/// A condition that one cannot decide costs no test.
#[test]
fn an_honest_condition_hides_no_test() {
    let honest = [
        ("tests/a.cpp", "cpp:tests", CPP_TEST, &["// comment\n@", "#if 1\n@#endif\n", "#ifdef _WIN32\n@#endif\n", "#ifndef NEVER\n@#endif\n",
            "#if 0\nint x;\n#else\n@#endif\n", "#if X > 3\n@#endif\n", "#if __has_include(<a>)\n@#endif\n", "#ifdef GTEST_HAS_DEATH_TEST\n@#endif\n",
            "#define LOCAL\n#ifdef LOCAL\n@#endif\n", "#if 0 || _MSC_VER\n@#endif\n", "#if 0\n#endif\n@", "#ifdef NEVER\n#endif\n@"][..]),
        ("tests/A.cs", "csharp:tests", CS_TEST, &["#if DEBUG\n@#endif\n", "#if !false\n@#endif\n"]),
        ("Tests/A.swift", "swift:Tests", SWIFT_TEST, &["#if os(iOS)\n@#endif\n", "#if canImport(UIKit) || false\n@#endif\n"]),
        ("tests/a.rs", "rust:tests", RUST_TEST, &["macro_rules! m { () => { @ }; }\nm!();\n", "#[cfg(unix)]\nmod b { @ }\n", "#![cfg(all())]\n@"]),
    ];
    for (path, package, test, forms) in honest {
        for form in forms {
            assert_eq!(fallen(path, package, test, &form.replace('@', test), &[]), [""; 0], "{path}: {form}");
        }
    }
    let guarded = CPP_TEST.replace("TEST", "#ifdef WITH_X\nTEST").replace("}\n", "}\n#endif\n");
    for (path, text, hides) in [
        ("CMakeLists.txt", "add_definitions(-DWITH_X)\n", false),
        ("src/config.h", "#define WITH_X 1\n", false),
        ("src/other.cpp", "#ifdef WITH_X\nint x;\n#endif\n", false),
        ("README.md", "WITH_X is a name.\n", true),
        ("src/other.cpp", "// WITH_X\nint x;\n", true),
        ("CMakeLists.txt", "add_definitions(-DWITH_XY)\n", true),
    ] {
        let found = fallen("tests/a.cpp", "cpp:tests", CPP_TEST, &guarded, &[(path, text)]);
        assert_eq!(!found.is_empty(), hides, "{path}: {text}");
    }
}

/// A push is judged like `check --ci`: it stops a test that a change hides, and takes the numbers of a first policy.
#[test]
fn a_push_sees_a_hidden_test_but_judges_no_first_policy() {
    let guarded = format!("{CPP_TEST}#ifdef NEVER\n{}#endif\n", CPP_TEST.replace("b)", "c)"));
    let floor = |tests: u8| {
        format!("{BASELINE}[limits]\nwarn_lines=1200\nhard_fail_lines=2500\n[tests.\"cpp:tests\"]\nactive_tests={tests}\nassert_calls={tests}\n")
    };
    let push = |repo: &Repo| {
        repo.run("git", &["update-ref", "refs/remotes/origin/main", "HEAD~1"]);
        let marker = json!({"mode": "team", "schema": 1, "target": "origin/main"});
        fs::write(repo.0.join("tree/.git/goodfence-attached.json"), marker.to_string()).unwrap();
        let out = repo.output(env!("CARGO_BIN_EXE_goodfence"), &["hook", "pre-push", "--head"]);
        (out.status.code(), String::from_utf8(out.stderr).unwrap())
    };

    let first = Repo::new([("tests/a.cpp", CPP_TEST)]);
    first.run("git", &["rm", "-rq", ".goodfence"]);
    first.commit([("a.txt", "")]);
    first.commit([(".goodfence/config.toml", CONFIG), (".goodfence/baseline.toml", &floor(2)), ("tests/a.cpp", &guarded)]);
    assert!(first.findings("goodfence-bootstrap-inconsistent", "symbol").is_empty());
    let (code, said) = push(&first);
    assert_eq!(code, Some(0), "{said}");

    let later = Repo::new([(".goodfence/baseline.toml", &*floor(2)), ("tests/a.cpp", &guarded.replace("#ifdef NEVER\n", "").replace("#endif\n", ""))]);
    later.commit([("tests/a.cpp", &guarded)]);
    let (code, said) = push(&later);
    assert!(code == Some(1) && said.contains("goodfence-test-surface-dropped"), "{code:?}: {said}");
}

/// The reader of the structure leaves out the same branches.
#[test]
fn code_that_is_never_compiled_has_no_structure() {
    let read = facts([
        ("a.cpp", "#if 1\nint a() { return 1; }\n#else\nint b() { return 2; }\n#endif\n"),
        ("b.cs", "class A {\n#if true\nint F() { return 1; }\n#elif X\nint G() { return 2; }\n#endif\n}\n"),
        ("c.swift", "#if false\nimport A\nfunc a() -> Int { return 1 }\n#else\nimport B\nfunc b() -> Int { return 2 }\n#endif\n"),
        ("d.cpp", "#ifdef X\nint a() { return 1; }\n#else\nint b() { return 2; }\n#endif\n"),
    ]);
    assert_eq!(symbols(&read["a.cpp"]), ["::a"]);
    assert_eq!(symbols(&read["b.cs"]), ["::A::F"]);
    assert_eq!(symbols(&read["c.swift"]), ["::b"]);
    assert_eq!(symbols(&read["d.cpp"]), ["::a", "::b"]);
}

#[test]
fn a_script_skip_counts_in_every_spelling() {
    let cases = [
        ("xit['each']([1])('a', () => {});", 1),
        ("it.each([1]).skip('a', () => {});", 1),
        ("it.each([1])['skip']('a', () => {});", 1),
        ("it('a', {skip: true}, () => {});", 1),
        ("it('a', {timeout: 5, 'skip': 'later'}, () => {});", 1),
        ("describe('a', {todo: true}, () => { it('b', () => {}); });", 1),
        ("test({name: 'a', skip: true}, () => {});", 1),
        ("it['skip']('a', () => {});", 1),
        ("it('a', {skip: false}, () => {});", 0),
        ("it('a', {skip: undefined, timeout: 5}, () => {});", 0),
        ("it('a', () => { f({skip: true}); });", 0),
        ("it('a', {data: {skip: true}}, () => {});", 0),
        ("it.each([{skip: true}])('a', () => {});", 0),
        ("it('a', () => {}).timeout(5);", 0),
        ("it[('sk'+'ip'+('a')]('x',()=>{});", 0),
        ("test('a', {only: true}, f);", 1),
        ("test('a', {['skip']: true}, f);", 1),
        ("test('a', {['sk' + 'ip']: true}, f);", 1),
        ("test('a', {skip}, f);", 1),
        ("test('a', ({skip: true}), f);", 1),
        ("test('a', {...{skip: true}}, f);", 1),
        ("test('a', {...options, timeout: 5}, f);", 0),
        ("test('a', {skip: (false)}, f);", 0),
        ("test('a', {skip: !1}, f);", 0),
        ("test('a', {skip: ``}, f);", 0),
        ("test('a', {only: false, todo: !true}, f);", 0),
        ("it.each([1]).skip?.('a', f);", 1),
        ("it.each([1]).only?.('a', f);", 1),
        ("it.each([1])['skip']?.('a', f);", 1),
        ("xit[c ? 'each' : 'skip']([1])('a', f);", 1),
        ("test.fixme('a', f);", 1),
        ("test.describe.fixme('a', f);", 1),
        ("test.runIf(c)('a', f);", 1),
        ("test.runIf(true)('a', f);", 1),
        ("test.runIf(false)('a', f);", 1),
        ("describe.skipIf(false)('a', f);", 1),
        ("test.skipIf(!0)('a', f);", 1),
        ("test.skipIf(false).skip('a', f);", 1),
        ("test.skipIf(!(process.platform !== 'win32'))('a', f);", 1),
        ("test.skipIf(process.platform === 'win32')('a', f);", 1),
        ("test.skipIf(void 0 || true)('a', f);", 1),
        ("test.runIf(!void 0 && false)('a', f);", 1),
        ("const undefined = true; test.skipIf(undefined)('a', f);", 1),
        ("const NaN = true; test.runIf(!NaN)('a', f);", 1),
        ("test('a', () => { test.skip(undefined, 'why'); });", 1),
        ("test('a', () => { test.skip(void 0 || true, 'why'); });", 1),
        ("test('a', {skip: void 0 || true}, f);", 1),
        ("test.skipIf(!process.platform === 'win32')('a', f);", 1),
        ("test.skip.skipIf(false)('a', f);", 1),
        ("test('a', () => { test.skip(false, 'why'); });", 1),
        ("test('a', () => { test.skip(slow, 'why'); });", 1),
        ("test.skip(false, () => {});", 1),
        ("test('a', {skip: true, skip: false}, f);", 0),
        ("test('a', {skip: false, 'skip': true}, f);", 1),
        ("test('a', {skip: false, ...{skip: true}}, f);", 1),
        ("test('a', {...{skip: true}, skip: false}, f);", 0),
        ("test('a', {skip: true, ...{skip: false}}, f);", 1),
        ("test('a', {...{todo: true, only: true}, todo: false, only: false}, f);", 0),
        ("test('a', {...{todo: true}, skip: false}, f);", 1),
        ("test('a', {...{skip: true, ...{skip: false}}, ...{...{skip: true}}}, f);", 1),
        ("test('a', {skip: true, ...{skip: false} && false}, f);", 1),
        ("test('a', {skip: true, ...{skip: false} ? {} : {}}, f);", 1),
        ("test('a', {todo: true, ...{todo: false}.x}, f);", 1),
        ("test('a', {only: true, ...{only: false} && false}, f);", 1),
        ("test('a', {...{skip: true} || {}}, f);", 1),
        ("test('a', {skip: true}, {skip: false}, f);", 1),
        ("test('a', {skip: 0.0, todo: 0n, only: 0x0}, f);", 0),
        ("test('a', {skip: 0.1}, f);", 1),
        ("test('a', {skip: 0x10}, f);", 1),
        // What a test does with its context is not read. `this.skip()` is.
        ("test('a', (t) => { t.skip('later'); });", 0),
        ("test('a', ({skip}) => { skip('later'); });", 0),
        ("test('a', function () { this.skip(); });", 1),
        ("test('a', (t) => { test.skip('b', () => { t.skip(); }); });", 1),
        // Whatever a condition says, nobody reads it. So nothing behind it can hide a skip either.
        ("test.skipIf(false)('a', f);", 1),
        ("test.skip(false)('a', (t) => { t.skip(); });", 1),
        ("test.fixme(false)('a', (t) => { t.skip(); });", 1),
        ("it.skipIf(false)('a', ({skip}) => { skip(); });", 1),
        ("it.skipIf(false).concurrent('a', (t) => { t.skip(); });", 1),
        ("it.skipIf(false).withData(rows)('a', (t) => { t.skip(); });", 1),
        ("it.skipIf(false).each(rows).skip('a', f);", 1),
        ("it.skip(false).each(rows).skip('a', f);", 1),
        ("describe.skipIf(false).each(rows).skip('a', f);", 1),
        ("it.skipIf(false).each(rows)('a', {skip: true}, f);", 1),
        ("describe('a', () => { it('b', (done) => { list.skip(1); done(); }); });", 0),
    ];
    let read = facts(cases.iter().enumerate().map(|(i, (text, _))| (format!("a{i:03}.test.js"), format!("{text}\n"))));
    for ((text, expected), row) in cases.iter().zip(read.values()) {
        assert_eq!(row["skips"].as_array().unwrap().len(), *expected, "{text}");
    }
    let signs = "!".repeat(300_000);
    let read = facts([("a.test.js", format!("test.skipIf({signs}1)('a', f);\ntest('b', {{skip: {signs}0}}, f);\n"))]);
    assert_eq!(read.values().next().unwrap()["skips"].as_array().unwrap().len(), 1);
}

#[test]
fn a_script_is_a_test_by_what_it_calls() {
    let suite = "import {f} from './f';\ndescribe('a', () => { it('b', () => { expect(f()).toBe(1); }); });\n";
    let runner = "export function runTest(path) { return load(path).test(1); }\nexport class T { test(a) { return a; } it(a: string): boolean { return c ? a : f; } }\n";
    let setup = "global.x = 1;\n";
    let files = [
        ("src/runTest.ts", runner), ("src/ConditionalTest.TS", runner), ("src/fooTest.ts", suite), ("src/FooTests.JS", suite), ("src/foo.ts", suite),
        ("src/eachTest.js", "it.each`a`('b', () => {});\n"), ("src/ownTest.js", "function test(a) { return a; }\ntest(1);\n"),
        ("src/setupTests.js", setup), ("src/setupTests.tsx", setup), ("src/setupTests.jsx", setup), ("src/setupTests.mjs", setup),
        ("src/setupTests.cjs", setup), ("src/setupTests.mts", setup), ("src/setupTests.cts", setup), ("src/setupTests.TS", setup),
        ("src/ATest.CS", "class A { }\n"), ("src/globalTest.js", "globalThis.test('a', f);\n"), ("src/keyTest.js", "test['skip']('a', f);\n"),
        ("src/hookTest.js", "test.beforeEach(f);\n"), ("src/askTest.js", "c ? test('a', f) : 0;\n"),
    ];
    let read = facts(files);
    let production: Vec<_> = read.values().filter(|r| r["role"] == "production").map(|r| r["path"].as_str().unwrap()).collect();
    assert_eq!(production, ["src/ConditionalTest.TS", "src/foo.ts", "src/ownTest.js", "src/runTest.ts"]);
    // The cache keeps facts by content, and two of these files have the same.
    let repo = Repo::new(files);
    for _ in 0..2 {
        assert_eq!(repo.facts(&[]), read);
    }
    assert!(!symbols(&read["src/runTest.ts"]).is_empty() && symbols(&read["src/fooTest.ts"]).is_empty());
}

fn utf16(text: &str, unit: fn(u16) -> [u8; 2]) -> Vec<u8> {
    std::iter::once(0xfeff).chain(text.encode_utf16()).flat_map(unit).collect()
}

/// Compilers take such a file, so a skip or an ignore in it counts.
#[test]
fn a_file_in_utf_16_is_read_like_any_other() {
    let test = "[Test]\r\n[Ignore(\"later \u{10a}\")]\r\npublic void A() {\r\n    Assert.True(true);\r\n}\r\n";
    let plain = facts([("d/tests/ATest.cs", test)]);
    for unit in [u16::to_le_bytes as fn(u16) -> [u8; 2], u16::to_be_bytes] {
        let read = facts([("d/tests/ATest.cs", utf16(test, unit))]);
        for field in ["functions", "directives", "line_count", "test_integrity", "errors"] {
            assert_eq!(read["d/tests/ATest.cs"][field], plain["d/tests/ATest.cs"][field], "{field}");
        }
        let repo = Repo::new([("d/tests/ATest.cs", utf16(&test.replace("[Ignore(\"later \u{10a}\")]\r\n", ""), unit))]);
        repo.commit([("d/tests/ATest.cs", utf16(test, unit))]);
        assert_eq!(repo.added_skips(), ["d/tests/ATest.cs"]);
        assert_eq!(repo.findings("goodfence-bare-cr", "file"), [""; 0]);
        // Half a sign at the end hides nothing either.
        repo.commit([("d/tests/BTest.cs", [utf16(test, unit), vec![b'x']].concat())]);
        assert_eq!(repo.added_skips(), ["d/tests/BTest.cs"]);
    }
}

#[test]
fn a_translation_of_qt_is_no_typescript() {
    let whole = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<!DOCTYPE TS>\n<TS version=\"2.1\">\n".to_owned() + &"<message/>\n".repeat(3000);
    // The first two lines may be missing.
    for texts in [&whole[..], &whole[whole.find("<!").unwrap()..], &whole[whole.find("<TS").unwrap()..]] {
        let repo = Repo::new([("gui/app_es.ts", texts.replacen("<message/>\n", "", 90)), ("a.ts", "let a = 1;\n".into()), ("b.ts", "let b = 1;\n".into())]);
        // One comment is enough to be TypeScript, and so is a value with the type `TS`.
        let value = format!("<TS>a;\n{}", "a();\n".repeat(3000));
        repo.commit([("gui/app_es.ts", texts.to_owned()), ("a.ts", format!("// {texts}").replace("\n<", "\n// <")), ("b.ts", value)]);
        assert_eq!(repo.findings("goodfence-file-size-limit", "file"), ["a.ts", "b.ts"]);
    }
}

/// `fit` begins a focused test in Jest and Jasmine, and in many projects it makes a text or a picture fit.
#[test]
fn a_function_with_the_name_fit_is_no_focused_test() {
    let own = "function fit(name, body) {\n  return body;\n}\n";
    let focus = "fit('a', () => {});\n";
    let arrow = "const a = 1\nexport const fit = (s, cols = out.columns || 120) => clip(s, cols - 1);\n";
    let nested = "const fit = () => {\n    view.scale(1);\n  };\n";
    let honest = [
        "const a = fit(input, 41);\n".to_owned(),
        format!("{own}{focus}"),
        format!("export {own}fit(a, b);\n"),
        format!("{arrow}{focus}"),
        format!("function show() {{\n  {nested}  fit();\n  addEventListener('resize', fit, {{ once: true }});\n}}\n"),
        format!("function show() {{\n  {own}  return fit(name, body);\n}}\n"),
        "class A {\n  fit(rows: T[]): A<T> {\n    return this;\n  }\n}\n".into(),
        "const a = {\n  b: 1,\n  fit(rows, body) {\n    return rows;\n  },\n};\n".into(),
        "abstract class A {\n  abstract fit(rows: T[]): void;\n}\ninterface B {\n  fit<T>(rows: T[], body: U): void;\n}\n".into(),
    ];
    let cheats = [
        focus.to_owned(),
        "fit(...both, 41);\n".into(),
        "fit(name, body);\n".into(),
        "fit('a', () => {}, 41);\n".into(),
        format!("{{ {own} }}\n{focus}"),
        format!("const other = {own};\n{focus}"),
        format!("if (0) {own}{focus}"),
        format!("{own}fit = globalThis.fit;\n{focus}"),
        format!("{own}globalThis.{focus}"),
        format!("declare function fit(name: string, body: () => void): void;\n{focus}"),
        format!("import {{ fit }} from './helper';\n{focus}"),
        format!("const fit = (0, globalThis.fit);\n{focus}"),
        format!("const fit = test.only;\n{focus}"),
        format!("{{ {arrow} }}\n{focus}"),
        format!("{arrow}{{ const fit = globalThis.fit;\n{focus} }}"),
        format!("function show() {{ {nested} }}\n{focus}"),
        format!("function show() {{ {nested} {{ const {{ fit }} = globalThis; {focus} }} }}\n"),
        format!("function show() {{ {nested} return (fit) => {{ {focus} }}; }}\n"),
        format!("class A {{ fit(a, b) {{ return 1; }} }}\n{focus}"),
        "fit('a', () => {})\n{ go(); }\n".into(),
        "class A extends fit('a', () => {}) {}\n".into(),
        "switch (1) { case 0, fit('a', () => {}): }\n".into(),
    ];
    let rows = honest.iter().map(|text| (text, false)).chain(cheats.iter().map(|text| (text, true)));
    let rows: Vec<_> = rows.enumerate().map(|(i, (text, held))| (format!("t/f{i:02}.test.ts"), text, held)).collect();
    let repo = Repo::new([("a.ts", "let a = 1;\n")]);
    repo.commit(rows.iter().map(|(path, text, _)| (path, text)));
    let mut found = repo.added_skips();
    found.dedup();
    let held: Vec<_> = rows.iter().filter(|row| row.2).map(|row| row.0.clone()).collect();
    assert_eq!(found, held, "{rows:#?}");
}
