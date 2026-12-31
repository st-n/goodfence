"""Both CLIs read the same facts from source files."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import datetime
from difflib import SequenceMatcher
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
from xml.etree import ElementTree

import pytest

import goodfence
from goodfence.clones import detect_clones
from goodfence.langs.registry import scan_files
from tests._kit import both, edge_differences, git_init_and_commit, git_run, policy_repo, verdicts
from tests.ng.F.cfamily_cases import EDGE_CONFIG, EDGE_TEXTS, random_edge_cases

sys.path.insert(0, str(Path(__file__).resolve().parent))
import corpus_runner as runner
from known_edge_differences import known, read_by_older


def parser_parity(binary, repo, files):
    git_init_and_commit(repo, {".goodfence/config.toml": 'schema=1\nmode="team"\nlanguages="auto"\n', **files})
    return runner.assert_parity(binary, repo)


def graph_cases():
    """Files, and the dependency edges that both programs must see in them."""
    ts = {"src/b.ts": 'import {a} from "./a";\nexport const b = a;\n'}
    back = ("src/b.ts", "src/a.ts")
    for case, text, counts in (
        ("import_type", 'import type {B} from "./b";\n', False),
        ("export_type", 'export type {B} from "./b";\n', False),
        ("export_type_star", 'export type * from "./b";\n', False),
        ("import_type_names", 'import {type B, type C} from "./b";\n', False),
        ("import_mixed_names", 'import {type B, c} from "./b";\n', True),
        ("dynamic_import", 'export const r = () => import("./b").then(m => m.b);\n', False),
        ("typeof_import", 'export type T = typeof import("./b");\n', False),
        ("computed_require", 'const c = require("./b" + x);\n', False),
        ("require", 'export function f() { return require("./b"); }\n', True),
        ("import", 'import {b} from "./b";\n', True),
        ("side_effect_import", 'import "./b";\n', True),
        ("export_from", 'export * from "./b";\n', True),
    ):
        yield f"ts_{case}", {**ts, "src/a.ts": text + "export const a = 1;\n"}, [("src/a.ts", "src/b.ts")] * counts + [back]


    for case, head in (
        ("comment", "/*\nnamespace Old;\n*/\n"), ("tab", "namespace\t"), ("escape", "namespace @"),
    ):
        first = head + "A.B;" if head.startswith("namespace") else head + "namespace A.B;"
        yield f"csharp_namespace_{case}", {
            "src/a.cs": f"{first}\nusing A.C;\nclass X {{ Y y; }}\n",
            "src/b.cs": f"namespace A.C;\nusing A.B;\nclass Y {{ X x; }}\n",
        }, [("A.B", "A.C"), ("A.C", "A.B")]
    yield "kotlin_package_backticks", {
        "src/X.kt": "package a.`object`\nimport b.Y\nclass X\n", "src/Y.kt": "package b\nimport a.`object`.X\nclass Y\n",
    }, [("a.object", "b"), ("b", "a.object")]
    near, far = "src/x/include/util/r.h", "src/y/include/util/r.h"
    yield "cpp_nearest_header", {
        "src/x/a.h": '#include "util/r.h"\n', near: '#include "x/a.h"\n', far: "int r;\n", "src/z/tests/util/q.h": "int q;\n",
        "src/z/util/q.h": "int q;\n", "src/y/c.cc": '#include "util/q.h"\n', "lib/d.cc": '#include "util/r.h"\n',
    }, [("src/x/a.h", near), (near, "src/x/a.h"), ("src/y/c.cc", "src/z/util/q.h")]
    pkg = {"pkg/__init__.py": "", "pkg/b.py": "import pkg.a\n"}
    loop = [("pkg.a", "pkg.b"), ("pkg.b", "pkg.a")]
    yield "python_lambda_chain", {**pkg, "pkg/a.py": "import pkg.b\ndef f():\n    return " + "lambda: " * 220 + "0\n"}, loop


def native_graph_cases():
    """Files that only the native program reads right: the edges it must see, and those that the Python program sees."""
    bom = "\ufeff"
    # A byte order mark is not part of the first line. Python takes it for a token there and loses the line.
    yield "cpp_bom", {
        "src/a.h": bom + '#include "b.h"\nint a;\n', "src/b.h": bom + '#include "a.h"\nint b;\n',
    }, [("src/a.h", "src/b.h"), ("src/b.h", "src/a.h")], []
    # Here only the count of tokens differs: Python counts the mark.
    both = [("A.B", "A.C"), ("A.C", "A.B")]
    yield "csharp_bom", {
        "src/a.cs": bom + "namespace A.B;\nusing A.C;\n", "src/b.cs": bom + "namespace A.C;\nusing A.B;\n",
    }, both, both
    # A `require` with one literal loads at once, wherever it stands. Python knows only the plain call.
    for case, text in (("module_require", 'const c = module.require("./b");\n'), ("template_require", 'const c = `${require("./b")}`;\n')):
        yield f"ts_{case}", {"src/a.ts": text + "export const a = 1;\n", "src/b.ts": 'import {a} from "./a";\nexport const b = a;\n'}, [
            ("src/a.ts", "src/b.ts"), ("src/b.ts", "src/a.ts")], [("src/b.ts", "src/a.ts")]
    yield "kotlin_bom", {
        "src/a/X.kt": bom + "package a\nimport b.Y\nclass X\n", "src/b/Y.kt": bom + "package b\nimport a.X\nclass Y\n",
    }, [("a", "b"), ("b", "a")], []
    yield "swift_bom", {
        "Sources/A/x.swift": bom + "import B\n", "Sources/B/y.swift": bom + "import A\n",
    }, [("A", "B"), ("B", "A")], []
    # `use<T>` in a return type is a capture bound. Python reads it as an import and loses all code up to the next `;`.
    crate = {"Cargo.toml": '[package]\nname="a"\nedition="2024"\n', "src/lib.rs": "pub mod n;\npub struct R;\npub fn go() { n::f(); }\n"}
    into, back = ("crate", "n"), ("n", "crate")
    for case, text in (
        ("body", "pub fn f() -> impl Sized + use<> {\n    use crate::R;\n    let _ = R; 1\n}\n"),
        ("path", "pub fn f<T>(t: T) -> impl Sized + use<T> { crate::R }\n"),
        ("next_item", "pub fn f() -> impl Sized + use<> { 1 }\nuse crate::R;\npub fn g() -> R { R }\n"),
    ):
        yield f"rust_capture_bound_{case}", {**crate, "src/n.rs": text}, [into, back], [into]
    # Python 3.14 cannot parse `lazy import` and skips the whole file. The lazy import itself closes no cycle.
    pkg = {"pkg/__init__.py": "", "pkg/b.py": "import pkg.a\n", "pkg/c.py": "import pkg.a\n"}
    yield "python_lazy_import", {**pkg, "pkg/a.py": "lazy import pkg.c\nlazy from pkg import c\nimport pkg.b\nlazy = 1\n"}, [
        ("pkg.a", "pkg.b"), ("pkg.b", "pkg.a"), ("pkg.c", "pkg.a")], [("pkg.b", "pkg.a"), ("pkg.c", "pkg.a")]
    # Of two modules with one name under opposite `cfg`, Python keeps the last only.
    yield "rust_cfg_twins", {
        "Cargo.toml": '[package]\nname="a"\n', "src/lib.rs": "mod n;\npub struct R;\n",
        "src/n.rs": "#[cfg(unix)]\nmod imp { use crate::R; }\n#[cfg(not(unix))]\nmod imp { pub fn f() {} }\n",
    }, [("n::imp", "crate")], []


def day_one_cases():
    """Repositories where a baseline fresh from Python's `init` must satisfy the native check."""
    yield "crate_below_tests", {
        "Cargo.toml": '[package]\nname="a"\nversion="0.1.0"\n', "src/lib.rs": "pub fn f() -> u8 { 1 }\n",
        "tests/crate/Cargo.toml": '[package]\nname="t"\nversion="0.1.0"\n[lib]\npath="test.rs"\n',
        "tests/crate/test.rs": "pub use a::*;\n",
        "examples/demo/Cargo.toml": '[package]\nname="d"\nversion="0.1.0"\n', "examples/demo/src/main.rs": "fn main() {}\n",
    }
    names = ("setupTests.js", "setupTests.ts", "fooTest.js", "fooTests.ts", "FooTest.tsx", "fooSpec.js", "foo-test.js", "Test.js", "contest.js")
    yield "camel_case_tests", {f"src/{n}": f"// eslint-disable-next-line no-undef\ntest('{i}', () => {{ expect(f({i})).toBe(x); }});\n" for i, n in enumerate(names)}
    yield "headers_named_test", {f"src/{n}": "int f(void); // NOLINT\n" for n in ("FooTest.h", "FooTests.hpp", "FooTest.cc", "FooTest.c")}


def run_module(repo, *args):
    env = {**os.environ, "PYTHONPATH": str(runner.ROOT / "src"), "GOODFENCE_STATE_DIR": str(repo.parent / "state")}
    return subprocess.run([sys.executable, "-P", "-m", "goodfence", *args], cwd=repo, env=env, capture_output=True)


def assert_day_one(binary, repo, files):
    base = git_init_and_commit(repo, {"README.md": "x\n"})
    runner._write_files(repo, files)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)  # `init` leaves out what Git does not know
    assert run_module(repo, "init").returncode == 0
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    env = {**os.environ, "GOODFENCE_STATE_DIR": str(repo.parent / "state")}
    proc = subprocess.run([binary, "check", "--json", "--target", base], cwd=repo, env=env, text=True, capture_output=True)
    assert [(f["rule"], f["symbol"]) for f in json.loads(proc.stdout)["findings"]] == [], proc.stderr
    assert proc.returncode == 0, proc.stderr


# One package per case number `N`. Free formatting may stand at each `~`, always inside brackets.
FORMATTED = {
    "pN/__init__.py": "",
    "pN/a.py": "import pN.b\nfrom pN import (~b~,~c~)\ndef f(~a,~b=[~1,~2~]~):\n    x = [~n ~for n in a ~if n~]\n"
               "    y = {~'k':~a~,~**b~}\n    return g(~x,~y~)  # noqa: E1\n",
    "pN/b.py": "def g():\n    import pN.a\n    return pN.a\n", "pN/c.py": "import pN.a\n",
    "pN/tests/test_a.py": "def test_a(~x~):\n    def helper(~a~):\n        assert a\n    y = [~n ~for n in x ~if n~]\n    helper(~y~)\n"
                          "    assert y == f(~x,~(~1 ~if x ~else ~2~)~), (~'m'~)\n    with x:\n        self.assertEqual(~x,~y~)\n",
    "tN/a.ts": 'import {~b,~type T~} from "./b";\nimport type {~U~} from "./c";\nexport const l = () => import(~"./c"~);\n'
               "export function f(~a:~number~) { return b(~a,~[~a,~1~]~); }\n",
    "tN/b.ts": 'export const b = 1; // eslint-disable-line no-x\n', "tN/c.ts": 'import {~l~} from "./a";\nexport {~l~};\n',
    "tN/a.test.ts": 'it.skip(~"a",~() => { expect(~1~).toBe(~x~); });\ntest(~"b",~() => { expect(~y~).toBe(~x~); });\n',
    "cN/a.cs": "namespace CN.A;\nusing CN.B;\n[SuppressMessage(~\"a\",~\"b\"~)]\nclass X { int F(~int a,~int b~) { return G(~a,~(~b~)~); } }\n",
    "cN/b.cs": "namespace CN.B { using CN.A; class Y { } }\n",
    "hN/a.h": '#include "b.h"\nint a(~int x,~int y~) { return g(~x,~(~y~)~); }\n', "hN/b.h": '#include "a.h"\nint b;\n',
    "kN/A.kt": "package kN.a\nimport kN.b.Y\n@Suppress(~\"x\"~)\nfun f(~a: Int,~b: Int~): Int { return g(~a,~(~b~)~) }\n",
    "kN/B.kt": "package kN.b\nimport kN.a.X\nclass Y\n",
    "rN/Cargo.toml": '[package]\nname="rN"\n',
    "rN/src/lib.rs": "pub mod n;\n#[allow(~dead_code~)]\npub fn f(~a: u8~) -> impl Sized + use<> { n::g(~a,~(~1~)~) }\n",
    "rN/src/n.rs": "use crate::{~f,~n~};\n#[test]\nfn t() { assert_eq!(~f(~1~),~2~); }\n",
}


def formatted(rng, path: str, text: str) -> bytes:
    """The same code with random space, line breaks and comments at each `~`, line ends and byte order mark."""
    python = path.endswith(".py")

    def gap(_):
        indent = " " * rng.randrange(9)
        comment = "# if (x: else [" if python else rng.choice(["// if (x: else [", "/* namespace Q; } */"])
        return rng.choice(["", " ", "\n" + indent, f"\n\n{indent}", f" {comment}\n{indent}"])

    text = re.sub("~", gap, text)
    if python:
        text = re.sub(r"\n(?=\w)", lambda _: rng.choice(["\n", "\n\n", "\n# if x: assert (\n"]), text)
    if rng.random() < 0.4 and not path.endswith(".toml"):
        text = "\ufeff" + text
    return text.replace("\n", "\r\n" if rng.random() < 0.4 else "\n").encode()


def counted(binary, repo) -> dict:
    def row(r):
        return {
            "imports": sorted(e[:4] for e in r["imports"]), "skips": sorted(e["rule"] for e in r["skips"]),
            "suppressions": sorted((e["kind"], e["package"]) for e in r["suppressions"]), "errors": r["errors"],
            "functions": [[f[k] for k in ("symbol", "statement_count", "clone_weight", "body_digest")] for f in r["functions"]],
        }
    return {r["path"]: row(r) for r in map(json.loads, runner.native_stream(binary, repo, "--no-cache").splitlines()[1:])}


def order_sensitive_clone(suffix: str, names: str) -> str:
    """Two functions whose clone score is 200 tokens when the short one stands first, else below the limit of 200."""
    # The sign in Python weighs as much as the semicolon in JavaScript.
    head, sign, end, tail = ("def {}(a, b, c, d):\n", "-", "\n", "\n") if suffix == "py" else (
        "function {}(a, b, c, d) {{\n", "", ";\n", "}\n")
    arguments = {"0": 7, "1": 5, "2": 14, "3": 14, "4": 14, "5": 13, "6": 1}

    def statement(key: str) -> str:
        args = ["abcd"[i % 4] for i in range(arguments[key])]
        args[-1] = ("-" if key in "23" else "") + args[-1]
        return f"    {sign}a.k{key}({', '.join(args)}){end}"

    bodies = ("0122346625", "01234234015")
    return "".join(head.format(name) + "".join(map(statement, body)) + tail for name, body in zip(names, bodies))


def graph_edges(stream):
    rows = map(json.loads, stream.splitlines()[1:])
    return sorted((e[2], e[3]) for row in rows for e in row["imports"])


def assert_graph(binary, repo, files, edges):
    parser_parity(binary, repo, files)
    assert graph_edges(runner.native_stream(binary, repo, "--no-cache")) == sorted(edges)


def assert_native_graph(binary, repo, files, edges, python_edges):
    git_init_and_commit(repo, {".goodfence/config.toml": 'schema=1\nmode="team"\nlanguages="auto"\n', **files})
    assert graph_edges(runner.native_stream(binary, repo, "--no-cache")) == sorted(edges)
    rc, host, err = runner.run_blackbox_cli(repo, [])
    assert (rc, graph_edges(host)) == (0, sorted(python_edges)), err


@pytest.mark.parametrize("case,files", [pytest.param(k, v, id=k) for k, v in runner.parser_cases()])
def test_n1_parser(shared_native_cli, tmp_path, case, files):
    if case != "direct":
        parser_parity(shared_native_cli, tmp_path / "repo", files)
        return
    # Native gives each word to one skip, so that an outer one stays the same when a test inside is switched on. Python
    # repeats the inner skip in the outer one. Both name both, and nothing else differs.
    git_init_and_commit(tmp_path / "repo", {".goodfence/config.toml": 'schema=1\nmode="team"\nlanguages="auto"\n', **files})
    actual = runner.native_stream(shared_native_cli, tmp_path / "repo", "--no-cache")
    outer, whole = '"test . skip ( ( ) => )"', '"test . skip ( ( ) => this . skip ( ) )"'
    assert (actual.count(outer), actual.count(whole)) == (1, 0)
    runner.assert_native_facts(tmp_path / "repo", [], actual.replace(outer, whole))


@pytest.mark.parametrize("files,edges", [pytest.param(*c, id=k) for k, *c in graph_cases()])
def test_n1_graph(shared_native_cli, tmp_path, files, edges):
    assert_graph(shared_native_cli, tmp_path / "repo", files, edges)


@pytest.mark.parametrize("files,edges,python_edges", [pytest.param(*c, id=k) for k, *c in native_graph_cases()])
def test_n1_native_graph(shared_native_cli, tmp_path, files, edges, python_edges):
    assert_native_graph(shared_native_cli, tmp_path / "repo", files, edges, python_edges)


@pytest.mark.parametrize("files", [pytest.param(*c, id=k) for k, *c in day_one_cases()])
def test_n1_day_one(shared_native_cli, tmp_path, files):
    assert_day_one(shared_native_cli, tmp_path / "repo", files)


def test_n1_formatting_changes_no_count(shared_native_cli, tmp_path):
    """Seeded property: files that differ in formatting alone give the same facts and keep the same baseline."""
    repo, cases = tmp_path / "repo", 40
    plain = {p.replace("N", str(n)): t.replace("N", str(n)) for n in range(cases) for p, t in FORMATTED.items()}
    git_init_and_commit(repo, {**{p: t.replace("~", "") for p, t in plain.items()},
                               ".goodfence/config.toml": 'schema=1\nmode="team"\nlanguages="auto"\ntarget="main"\n'})
    assert run_module(repo, "init").returncode == 0
    git_run(repo, "add", ".")
    git_run(repo, "commit", "-qm", "baseline")
    expected = counted(shared_native_cli, repo)
    git_run(repo, "switch", "-qc", "topic")
    rng = random.Random(1919)
    runner._write_files(repo, {p: formatted(rng, p, t) for p, t in plain.items()})
    actual = counted(shared_native_cli, repo)
    assert {p: (expected[p], row) for p, row in actual.items() if row != expected[p]} == {}
    assert sum(len(r["imports"]) for r in actual.values()) >= 12 * cases
    header = json.loads(runner.native_stream(shared_native_cli, repo, "--check", "--target", "main", "--no-cache").partition("\n")[0])
    # A skip on a changed line counts as added, also when only its formatting changed.
    assert {f["rule"] for f in header["findings"] if f["severity"] == "HARD FAIL"} == {"goodfence-test-skip-added"}

    # The baseline is tight: one assert less in any package is a finding.
    for n in range(cases):
        path = repo / f"p{n}/tests/test_a.py"
        path.write_bytes(path.read_bytes().replace(b"self.assertEqual", b"self.compare"))
    header = json.loads(runner.native_stream(shared_native_cli, repo, "--check", "--target", "main", "--no-cache").partition("\n")[0])
    assert sum(f["rule"] == "goodfence-test-surface-dropped" for f in header["findings"]) == cases


@pytest.mark.parametrize("suffix", ["py", "js"])
@pytest.mark.parametrize("names", ["ab", "ba"])
def test_n1_clone_score_follows_source_order(shared_native_cli, tmp_path, suffix, names):
    """`init` writes the scores that Python measures in source order. They must hold whatever the functions are called."""
    repo, source = tmp_path / "repo", order_sensitive_clone(suffix, names)
    [family] = detect_clones(scan_files({f"src/m.{suffix}": source}).functions)
    assert family.tokens == 200
    git_init_and_commit(repo, {
        ".goodfence/config.toml": 'schema=1\nmode="team"\nlanguages="auto"\n',
        ".goodfence/baseline.toml": 'schema=1\ndetector="goodfence/2"\n', "README.md": "x\n",
    })
    git_run(repo, "switch", "-qc", "topic")
    runner._write_files(repo, {f"src/m.{suffix}": source})
    header = json.loads(runner.native_stream(shared_native_cli, repo, "--check", "--target", "main", "--no-cache").partition("\n")[0])
    assert [(f["rule"], f["symbol"], f["actual"]) for f in header["findings"]] == [
        ("goodfence-clone-new", family.id, "200 tokens (2 fns)")]


def _swap(name, old, new):
    text = EDGE_TEXTS[name]
    assert old in text
    return {name % 1: (text, text.replace(old, new, 1))}


def only_native(rows):
    """What native finds and Python does not. A finding that only Python has is red here."""
    found = []
    for path, _, *sides in rows:
        python, native = (Counter(side or []) for side in sides)
        assert not python - native, rows
        found += [(path, *finding) for finding in (native - python).elements()]
    return sorted(found)


def without_breakdowns(native, root, cases, seed):
    """All files but those at which this Python breaks down. Each of them has to do that alone, and native has to pass it."""
    broken = read_by_older(seed)[1]
    for path in broken:
        [(_, python, (rc, out, _))] = edge_differences(native, root, EDGE_CONFIG, {path: cases[path]})
        assert (python[0], python[2]) == (2, "ERROR: internal error (SystemError)\n") and (rc, json.loads(out)["findings"]) == (0, []), (python, out)
    return {path: texts for path, texts in cases.items() if path not in broken}


@pytest.mark.parametrize("name,old,new,rule", [
    pytest.param("test_%d.py", "        # note", "     '   # note", "goodfence-test-gutted", id="python-open-quote"),
    pytest.param("test_%d.py", "f(1, 2)", "f(\n1, 2)", None, id="python-new-line-in-brackets"),
    pytest.param("test_%d.py", "f(1) == 1", "f(\n1)", None, id="python-assert-over-two-lines"),
    pytest.param("test_%d.py", "        assert f(1)", "        \x1essert f(1)", "goodfence-test-gutted", id="python-control-character"),
    pytest.param("c%d_test.cpp", "f(1)", "f(1\x1c", None, id="cpp-open-bracket"),
    pytest.param("s%dTests.swift", "XCTAssertTrue(", ")XCTAssertTrue(", None, id="swift-extra-bracket"),
    pytest.param("k%dTest.kt", "assertTrue(f(2)", "assertTrue(f(`)", None, id="kotlin-open-quote"),
    pytest.param("d%d/Makefile", "\truff check .\n", "", "goodfence-ci-gate-removed", id="make-gate-removed"),
    pytest.param("d%d/Makefile", "test: lint", "\x1ftest: lint", "goodfence-ci-gate-removed", id="make-other-target"),
    pytest.param("d%d/Makefile", "X = 1", "\x0c", None, id="make-form-feed-line"),
    pytest.param("d%d/justfile", "x := '1'", "\x85", None, id="just-next-line-character"),
    pytest.param("r%d.rs", "    a + 1_000", "    #[allow(unused\xaa]\n    a + 1_000", "goodfence-suppression-grown", id="rust-open-bracket"),
    pytest.param("r%d.rs", "    a + 1_000", "    #[allow\v(unused)]\n    a + 1_000", "goodfence-suppression-grown", id="rust-vertical-tab"),
    pytest.param("r%d.rs", "    a + 1_000", "    #[allow\u2028(unused)]\n    a + 1_000", "goodfence-suppression-grown", id="rust-line-separator"),
])
def test_character_at_a_border(tmp_path, shared_native_cli, name, old, new, rule):
    cases = _swap(name, old, new)
    stored = '"rust:root" = 2\n' if name == "r%d.rs" else ""
    older = read_by_older(None)[0] if name == "test_%d.py" and rule else set()
    assert only_native(edge_differences(shared_native_cli, tmp_path, EDGE_CONFIG, cases, stored)) == sorted(older)
    [repo] = tmp_path.glob("r*")
    rc, out, _ = both(shared_native_cli, repo, "check", "--ci", "--target", "main", "--json", "--root", ".")[1]
    hard = [f for f in json.loads(out)["findings"] if f["severity"] == "HARD FAIL"]
    rules = {f["rule"] for f in hard}
    # The ignore that the change brings, and not the first one of the file.
    assert not stored or [f["line"] for f in hard] == [6], out
    assert (rc, rule in rules) == ((1, True) if rule else (0, False)), out


@pytest.mark.parametrize("path,text,second", [
    pytest.param("ATests.cs", "using System;\nnamespace N {\n  public class ATests {\n    [Fact]\n    public void First() { Assert.Equal(1, F(1));%s }\n"
                 "    [Fact]\n    public void Second() {%s }\n    [Fact]\n    public void Third() { Assert.Equal(3, F(3)); }\n  }\n}\n",
                 " Assert.Equal(2, F(2));", id="csharp"),
    pytest.param("a_test.cpp", "namespace N {\nTEST(A, First) { EXPECT_EQ(f(1), 1);%s }\nTEST(A, Second) {%s }\nTEST(A, Third) { EXPECT_EQ(f(3), 3); }\n}\n",
                 " EXPECT_EQ(f(2), 2);", id="cpp"),
    pytest.param("ATests.swift", "import XCTest\nclass ATests: XCTestCase {\n  func testFirst() { XCTAssertEqual(f(1), 1)%s }\n"
                 "  func testSecond() {%s }\n  func testThird() { XCTAssertEqual(f(3), 3) }\n}\n", " XCTAssertEqual(f(2), 2)", id="swift"),
])
@pytest.mark.parametrize("stray", ["", "(", "["])
def test_stray_bracket_hides_no_empty_test(tmp_path, shared_native_cli, path, text, second, stray):
    """A bracket in a dead branch must not stretch the first test over the second one, which lost its body."""
    dead = stray and f"\n#if NEVER\n{stray}\n#endif\n"
    policy_repo(tmp_path / "repo", "schema = 1\n", {path: text % ("", second)}, {path: text % (dead, "")})
    _, (rc, out, err) = both(shared_native_cli, tmp_path / "repo", "check", "--ci", "--target", "main", "--json", "--root", ".")
    assert rc == 1 and [(f["rule"], "econd" in f["symbol"]) for f in json.loads(out)["findings"]] == [("goodfence-test-gutted", True)], out + err


def in_company(python, listed, cases):
    """What native finds in the whole repository, from the findings of Python and the list of known differences."""
    # The baseline of this repository is empty. Python blocks each ignore that it does not name. Native blocks only when
    # there are more than before the change.
    before = {"python": 60, "rust": 60, "jsts": 30, "shell": 30}
    old = {f for f in python if f[2] == "goodfence-suppression-grown" and int(f[5]) <= before[f[4][len("suppressions."):-len(":root")]]}
    expected = python - old
    for path, (_, *sides) in listed.items():
        (gone, came) = ({(path, int(line), symbol) for line, symbol in (item.split(" ", 1) for item in side.split(", ") if item)
                         if "workflow-gate" not in symbol} for side in sides)
        if "1 linter-config-slice" in sides[1]:  # beside other files Python blocks it too, in other words
            gone = came
        assert gone <= {(f[0], f[3], f[4]) for f in expected}, (path, gone)
        expected = {f for f in expected if (f[0], f[3], f[4]) not in gone}
        expected |= {(path, "HARD FAIL", *(("goodfence-policy-mixed", line, symbol, "changed settings") if symbol == "linter-config-slice"
                                           else ("goodfence-parse-limit", line, symbol, symbol))) for _, line, symbol in came}
    # Both count a gate over all workflows and name as many of them as gates are gone, in the order of their paths. A gate
    # that only native loses in a listed file lowers the count, and one workflow more is named.
    workflows = sorted(path for path in cases if path.startswith(".github/"))
    for item in ("12 workflow-gate:cargo test", "12 workflow-gate:pytest", "15 workflow-gate:ruff"):
        line, symbol = item.split(" ", 1)
        fewer = sum(item in side for _, _, side in listed.values())
        lost = {f for f in expected if f[4] == symbol}
        left = len(workflows) - len(lost)
        assert lost == {(path, "HARD FAIL", "goodfence-ci-gate-removed", int(line), symbol, str(left)) for path in workflows[:len(lost)]}
        expected -= lost
        expected |= {(path, "HARD FAIL", "goodfence-ci-gate-removed", int(line), symbol, str(left - fewer))
                     for path in workflows[:len(lost) + fewer]}
    return expected


@pytest.mark.parametrize("seed", range(4))
def test_random_characters_at_borders(tmp_path, shared_native_cli, seed):
    """The whole repository, and exactly the differences that follow from the list of known ones."""
    cases = without_breakdowns(shared_native_cli, tmp_path, random_edge_cases(random.Random(seed)), seed)
    rows = edge_differences(shared_native_cli, tmp_path, EDGE_CONFIG, cases)
    python, native = ({(row[0], *finding) for row in rows for finding in row[side] or []} for side in (2, 3))
    older = read_by_older(seed)[0]
    assert not older & python and native == in_company(python, known(seed), cases) | older


def test_the_list_excuses_only_its_own_files():
    """One listed file explains one gate and one workflow more, and nothing explains an ignore that is new."""
    cases = [f".github/workflows/w{n}.yml" for n in range(4)]
    listed = {cases[3]: ("\x1d", "", "12 workflow-gate:pytest, 1 yaml-encoding")}

    def gone(count, left):
        return {(path, "HARD FAIL", "goodfence-ci-gate-removed", 12, "workflow-gate:pytest", left) for path in cases[:count]}

    more, same = (("p1.py", "HARD FAIL", "goodfence-suppression-grown", 1, "suppressions.python:root", count) for count in ("61", "60"))
    named = (cases[3], "HARD FAIL", "goodfence-parse-limit", 1, "yaml-encoding", "yaml-encoding")
    assert in_company(gone(1, "3") | {more, same}, listed, cases) == gone(2, "2") | {more, named}
    assert in_company(gone(1, "3"), {}, cases) == gone(1, "3")


def test_an_older_python_excuses_only_its_own_rows():
    """From 3.13 on nothing is excused, and before only the listed finding of a listed file."""
    seeds = (None, *range(4))
    assert [read_by_older(seed, version) for version in ((3, 13), (3, 14)) for seed in seeds] == [(set(), set())] * 10
    counts = {version: [tuple(map(len, read_by_older(seed, version))) for seed in seeds] for version in ((3, 11), (3, 12))}
    assert counts == {(3, 11): [(1, 0), (2, 0), (0, 0), (2, 0), (1, 0)], (3, 12): [(0, 0), (0, 0), (0, 1), (0, 1), (0, 0)]}
    row, more = (("test_54.py", {}, None, [("HARD FAIL", "goodfence-test-gutted", line, "test_54.py::test_a", "empty")]) for line in (4, 5))
    assert only_native([row]) == [*read_by_older(3, (3, 11))[0]] != only_native([row, more])
    with pytest.raises(AssertionError):
        only_native([(row[0], {}, row[3], None)])


@pytest.mark.parametrize("seed", range(4))
def test_random_characters_in_one_gate_file(tmp_path, shared_native_cli, seed):
    """Each gate file alone, so that no other file changes the count of a gate, against the list of known differences.
    One that is gone has to leave the list. Gates that move between files need the whole repository above."""
    cases = {path: texts for path, texts in random_edge_cases(random.Random(seed)).items() if path[0] in ".d" and texts[0] != texts[1]}

    def judge(case):
        path, texts = case
        root = tmp_path / path.replace("/", "_")
        root.mkdir()
        edits = SequenceMatcher(None, *texts, autojunk=False).get_opcodes()
        put = "".join(texts[1][start:end] for kind, _, _, start, end in edits if kind != "equal")
        rows = []
        for _, _, *found in edge_differences(shared_native_cli, root, EDGE_CONFIG, dict([case])):
            python, native = [[(level, line, symbol) for level, _, line, symbol, _ in side or []] for side in found]
            only = [f for f in python if f not in native], [f for f in native if f not in python]
            assert all(level == "HARD FAIL" for side in only for level, _, _ in side), (path, only)
            rows.append((path, (put, *(", ".join(f"{line} {symbol}" for _, line, symbol in side) for side in only))))
        return rows

    with ThreadPoolExecutor(4) as pool:
        assert dict(row for rows in pool.map(judge, cases.items()) for row in rows) == known(seed)


@pytest.mark.parametrize("seed", range(4))
def test_random_characters_in_all_other_files(tmp_path, shared_native_cli, seed):
    """The whole repository without the files of that list has no difference at all, with the gates of all files counted together. The baseline
    knows exactly the ignores from before the damage."""
    stored = '"python:root" = 60\n"rust:root" = 60\n"jsts:root" = 30\n"shell:root" = 30\n'
    cases = {path: texts for path, texts in random_edge_cases(random.Random(seed)).items() if path not in known(seed)}
    cases = without_breakdowns(shared_native_cli, tmp_path, cases, seed)
    assert only_native(edge_differences(shared_native_cli, tmp_path, EDGE_CONFIG, cases, stored)) == sorted(read_by_older(seed)[0])


def test_a_report_in_an_xml_version_that_does_not_exist(tmp_path, shared_native_cli):
    """The old engine leaves this to the XML library of its Python, and that of Ubuntu's own Python 3.14.4 (expat 2.7.4) takes it."""
    try:
        ElementTree.fromstring('<?xml version="9.9"?><a/>')
        old = 0
    except ElementTree.ParseError:
        old = 1
    report = '<?xml version="9.9"?><testsuite><testcase classname="tests.test_a" name="test_a"/></testsuite>\n'
    tests = {"tests/test_a.py": "def test_a():\n    assert f(1) == 1\n"}
    policy_repo(tmp_path / "repo", "schema = 1\n", tests, {"j.xml": report, "a.py": "def f(a):\n    return a + 1\n"})
    runs = both(shared_native_cli, tmp_path / "repo", "check", "--target", "main", "--json", "--root", ".", "--junit", "j.xml")
    assert [r[0] for r in runs] == [old, 1], runs
    assert all("goodfence-test-unexecuted" in r[1] for r in runs if r[0]), runs


@pytest.mark.parametrize("on,found", [
    ("push", []), ("[workflow_dispatch, push]", []), ("Push", ["goodfence-ci-required-missing"]),
    ("[push, Pull_Request]", ["goodfence-ci-required-missing"]), ("{Pull_Request: {branches: [main]}}", ["goodfence-ci-required-missing"]),
    ("Workflow_Dispatch", ["goodfence-ci-required-missing"]),
])
def test_both_take_an_event_only_in_the_case_that_github_knows(tmp_path, shared_native_cli, on, found):
    workflow = f"on: {on}\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n"
    policy_repo(tmp_path / "repo", 'schema = 1\n[ci]\nrequired_commands = ["pytest"]\n', {".github/workflows/ci.yml": workflow})
    assert verdicts(shared_native_cli, tmp_path / "repo") == (int(bool(found)), found)


@pytest.mark.parametrize("zone", ["UTC0", "EAST-24", "WEST24"], ids=["utc", "local-tomorrow", "local-yesterday"])
@pytest.mark.parametrize("left,found", [(0, []), (-1, ["goodfence-waiver-expired"])], ids=["last-day", "day-after"])
def test_both_end_a_waiver_with_the_day_in_utc(tmp_path, monkeypatch, shared_native_cli, zone, left, found):
    """The zones are a whole day away, so the local date is another one at every hour."""
    monkeypatch.setenv("TZ", zone)

    def seen(name):
        today = datetime.datetime.now(datetime.timezone.utc).date()
        ends = today + datetime.timedelta(days=left)
        waiver = f'[[waiver]]\nid = "w"\nrule = "goodfence-clone-new"\nreason = "r"\nexpires = "{ends}"\n'
        policy_repo(tmp_path / name, "schema = 1\n", {".goodfence/waivers.toml": waiver})
        result = verdicts(shared_native_cli, tmp_path / name)
        return result if today == datetime.datetime.now(datetime.timezone.utc).date() else None

    # Midnight in UTC can pass during one run, but not during two.
    assert (seen("repo") or seen("again")) == (int(bool(found)), found)


def test_no_python_source_asks_for_the_local_date():
    """`doctor`, the layer report and the layer waivers read the date too."""
    sources = list(Path(goodfence.__file__).parent.rglob("*.py"))
    assert len(sources) > 50
    assert [p.name for p in sources if re.search(r"\bdate\.today\(|\bnow\(\)", p.read_text(encoding="utf-8"))] == []
