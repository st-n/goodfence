"""Locked §5 development probes and metric boundaries, independent of policy wiring."""

import ast
from dataclasses import FrozenInstanceError, replace
from functools import cache
from pathlib import Path
import re
import sys

import pytest

from goodfence import git_io
from goodfence.compression import Metrics, compare, measure


ROOT = Path(__file__).resolve().parents[1]
RC5 = "cf2f80cbd916543c73bee90362cd67e1f764e274"
A = "x = 1\n"
B = "value = call(a,b,c)\n"
D = "x=1;y=2;z=3\n"


def python(src):
    return measure("python", "src/app.py", src)


def totals(m):
    return m.L, m.T, m.Q, m.E, m.P, m.C


def assert_probe(base, result, before, after, projection, reasons, limit=950):
    old = python(base)
    new = python(result)
    assert totals(old)[:4] == before
    assert totals(new)[:4] == after
    assert -(-old.L * new.T // old.T) == projection
    assert compare(old, new, lang="python", limit=limit) == tuple(sorted(reasons.split()))
    return old, new


@pytest.fixture(scope="module")
def pinned():
    # Shallow clones and source archives still exercise both growth controls
    # on their own ratchet.py. Only RC5 has the published absolute totals.
    if not git_io.resolve_commit(ROOT, RC5)[0]:
        return None
    files, err = git_io.walk_tree_files(ROOT, RC5, frozenset({".py"}), exclude_dirs=())
    assert not err
    return {p: text for p, text in files.items() if p.startswith("src/goodfence/")}


def check_runtime(files):
    measured = {path: measure("python", path, src) for path, src in files.items()}
    assert measured
    for path, m in measured.items():
        assert not compare(None, m, lang="python", limit=950), path
        assert not compare(m, m, lang="python", limit=950), path
    return measured


def test_runtime_no_false_positives(pinned):
    check_runtime({str(p): p.read_text(encoding="utf-8") for p in (ROOT / "src/goodfence").rglob("*.py")})
    if pinned is not None:
        rows = check_runtime(pinned)
        assert len(rows) == 59
        assert sum(m.L >= 760 for m in rows.values()) == 15
        assert max((m.T, path) for path, m in rows.items()) == (8336, "src/goodfence/langs/_manifests.py")
        assert totals(rows["src/goodfence/langs/rust.py"]) == (890, 8196, 812, 9, 0, 1)


@cache
def colon_joins(src):
    tree = ast.dump(ast.parse(src))
    lines = src.splitlines(keepends=True)
    joined = 0
    for i in range(len(lines) - 2, -1, -1):
        if not re.match(r"^\s*(if|elif|else|while|for|try|except|finally|with|def|class|case)\b.*:\s*$", lines[i]):
            continue
        candidate = lines[:i] + [lines[i].rstrip() + " " + lines[i+1].strip() + "\n"] + lines[i+2:]
        try:
            if ast.dump(ast.parse("".join(candidate))) != tree:
                continue
        except SyntaxError:
            continue
        lines = candidate
        joined += 1
        if joined == 59:
            break
    assert joined == 59
    return "".join(lines)


def test_current_ratchet_projection():
    src = (ROOT / "src/goodfence/ratchet.py").read_text(encoding="utf-8")
    joined = colon_joins(src)
    assert ast.dump(ast.parse(joined)) == ast.dump(ast.parse(src))
    assert not compare(python(src), python(src + 8 * B), lang="python", limit=810)
    assert "proj" in compare(python(src), python(joined + 56 * B), lang="python", limit=810)


def test_ratchet_projection(pinned):
    base = (930, 6730, 836, 2)
    if pinned is None:
        old = Metrics(*base, 0, 0)
        assert not compare(old, Metrics(938, 6810, 844, 2, 0, 0), lang="python", limit=950)
        assert compare(old, Metrics(927, 7290, 836, 3, 0, 0), lang="python", limit=950) == ("proj",)
    else:
        src = pinned["src/goodfence/ratchet.py"]
        assert_probe(src, src + 8 * B, base, (938, 6810, 844, 2), 942, "")
        joined = colon_joins(src)
        assert totals(python(joined)) == (871, 6730, 780, 3, 0, 0)
        assert_probe(src, joined + 56 * B, base, (927, 7290, 836, 3), 1008, "proj")


def test_unwrap_and_refill_200_lines():
    old = 640 * A + 100 * "f(\n    x,\n    y)\n"
    new = 640 * A + 100 * "f(x,y)\n" + 175 * B + 25 * "x = call(a,b)\n"
    assert_probe(old, new, (940, 2520, 940, 0), (940, 4470, 940, 0), 1668, "proj")


def test_cross_80_percent():
    old = 755 * A
    assert_probe(old, old + 95 * D, (755, 2265, 755, 0), (850, 3310, 1040, 190),
                 1104, "proj q refill pack semi")


def test_lower_cap():
    assert_probe(930 * A, 756 * A + 58 * D, (930, 2790, 930, 0), (814, 2906, 930, 116),
                 969, "proj refill pack semi", 900)


def test_deletion_offset():
    assert_probe(900 * A + 25 * "x = call(a,b,-c)\n", 900 * A + 20 * D,
                 (925, 2975, 925, 0), (920, 2920, 960, 40), 908, "pack semi")


def test_comma_join():
    old, new = assert_probe(900 * A + 10 * "a()\nb()\nc()\n", 900 * A + 10 * "a(), b(), c()\n",
                            (930, 2790, 930, 0), (910, 2810, 910, 0), 937, "comma")
    assert new.C - old.C == 20


@pytest.mark.parametrize("lang,path,src,expected", [
    ("python", "a.py", 'f"{x+y}"', (1, 4, 1, 0, 0, 0)),
    ("python", "a.py", 'f"{a()!r:>{w}}"', (1, 5, 1, 0, 0, 0)),
    ("python", "a.py", '"""doc\nmore"""', (2, 1, 1, 0, 0, 0)),
    ("python", "a.py", "n=1_000", (1, 3, 1, 0, 0, 0)),
    ("rust", "a.rs", 'let s = r#"a;b"#;', (1, 5, 1, 0, 0, 0)),
    ("rust", "a.rs", "let n=42u32;", (1, 5, 1, 0, 0, 0)),
    ("cpp", "a.cpp", 'R"(a;b)"', (1, 1, 1, 0, 0, 0)),
    ("cpp", "a.c", "a = 12.34e+5;", (1, 4, 1, 0, 0, 0)),
    ("jsts", "a.tsx", "const x = <p>Hello {a+b}</p>", (1, 15, 1, 0, 0, 0)),
    ("cpp", "a.cpp", "for(i=0;i<n;i++){a();b();c();}", (1, 27, 3, 2, 2, 0)),
    ("cpp", "a.h", "#define X a();b();c()", (1, 14, 3, 2, 2, 0)),
    ("jsts", "a.ts", 4 * ("type T = F<" + ",".join(["X"] * 22) + ">\n"), (4, 196, 8, 4, 0, 0)),
    ("cpp", "a.h", "#define STEP " + "a();" * 70, (1, 283, 70, 69, 69, 0)),
    ("python", "a.py", 'f"{' + "+".join(["x"] * 70) + '}"', (1, 140, 4, 3, 0, 0)),
])
def test_lexical_goldens(lang, path, src, expected):
    assert totals(measure(lang, path, src)) == expected


def test_python_origins_and_literal_streams():
    m = python('π = f"é{a()!r:>{w}}{b + c}"\r\n# ignored\r\nf"{x+y}"')
    assert totals(m) == (3, 14, 2, 0, 0, 0)
    assert m.lines == ((1, 0, 10), (3, 0, 4))
    assert python('f"""{(x\n  + y\n + z)}"""').lines == ((1, 0, 2), (2, 0, 2), (3, 0, 2))
    assert python('f"{f\'{x+y}\'}"').T == 5
    assert python('f"{a(), b()}"').C == 1
    assert python('f"{a()}" f"{b()}"').C == 0
    if sys.version_info >= (3, 14):
        assert python('t"π{a()!r:>{w}}"').T == 5


def test_cpp_splices_digraph_and_separate_stacks():
    for marker in ("#", "%:"):
        src = " /* prefix */ " + marker + " /* gap */ de\\\nfine X a();\\\nb();c()"
        m = measure("cpp", "test.h", src)
        assert totals(m) == (3, 14, 3, 0, 1, 0)
        assert m.lines == ((3, 0, 7), (2, 0, 5), (1, 0, 2))
    src = "#include <a.h>\n%:if a;b;c\n#pragma stuff\n#line 5\n"
    assert totals(measure("cpp", "test.h", src)) == (4, 4, 4, 0, 0, 0)
    src = "f(\n#define X a();b();c()\n#define OPEN (\na();b();c())\na();b();c()"
    assert measure("cpp", "test.h", src).P == 4
    assert measure("cpp", "test.C", 'R"(a;b)"').T == 1
    assert measure("cpp", "test.c", 'R"(a;b)"').T == 2


def test_rust_and_jsts_unfiltered_streams():
    src = "#[cfg(test)] macro_rules! m { () => { a();b();c(); } }"
    assert totals(measure("rust", "tests/a.rs", src)) == (1, 29, 3, 2, 2, 0)
    assert measure("jsts", "a.ts", '`x ${a} ${`y ${b+c}`}!`').T == 6
    assert measure("jsts", "a.js", "const a = /[;{}]+/g; const b = `a ${x + y}`").P == 1
    assert measure("jsts", "a.jsx", "<p title=';a();b();'>words here {x}</p>").T == 13
    assert measure("jsts", "a.js", "`a\n${b+c}`").lines == ((2, 0, 3), (1, 0, 1))


def test_separator_scope_and_lookahead():
    cpp = lambda src: measure("cpp", "a.cpp", src)
    assert cpp("a(); /* trivia */ b();").P == 1
    assert cpp("a();b();").E == 0
    assert cpp("f(\na();b();c(),a(),b()\n);").P == 0
    assert cpp("} ] ) a();;b();} a();\nb();").P == 1
    assert cpp("[{a();b();c();}]").P == 2
    assert cpp("a(), b(), /* c */ c(),\nd(), e\n()").C == 2
    assert cpp("f(a(), b(), c()); [a(), b()]").C == 0
    assert cpp("f({a(), b()})").C == 1


def test_width_literal_folding_physical_and_report_order():
    # Three clipped spellings plus a fourth cross the 120-column boundary by one.
    for n in (24, 25):
        src = 3 * ("é" * 200 + " ") + "x" * n
        assert measure("cpp", "x.cpp", src).Q == (1 if n == 24 else 2)
    assert python('"' + "a;" * 1000 + '"\n').Q == 1
    assert totals(python("\r\nx = 1\ry = 2\r")) == (2, 6, 2, 0, 0, 0)
    assert python("# hi\n\n").Q == 0
    m = python("a();b();c()\n" + D * 2 + "a();b();c();d()\n" + D)
    assert m.lines == ((4, 3, 15), (1, 2, 11), (2, 2, 11))
    with pytest.raises(FrozenInstanceError):
        m.L = 5


@pytest.mark.parametrize("lang,k", [("python", 12), ("rust", 12), ("cpp", 14), ("jsts", 10)])
def test_new_and_zero_denominators(lang, k):
    empty = python("")
    assert empty == Metrics(0, 0, 0, 0, 0, 0)
    for old in (None, empty, python("# no tokens\n"), replace(empty, T=1)):
        for dt, dq, expected in [(0, 0, ()), (1, 0, ("abs",)), (0, 1, ("q",)), (1, 1, ("abs", "q"))]:
            new = Metrics(10, 10 * k + dt, 10 + dq, dq, 0, 0)
            assert compare(old, new, lang=lang, limit=10) == expected


def test_exact_boundaries_and_scaled_q_cap():
    old = Metrics(80, 320, 120, 40, 0, 0)
    at = replace(old, T=416, Q=150)
    assert compare(old, at, lang="python", limit=100) == ("refill",)
    assert compare(old, replace(at, T=417, Q=151), lang="python", limit=100) == ("proj", "q", "refill")
    assert compare(old, replace(at, T=343), lang="python", limit=100) == ()
    assert compare(old, replace(at, T=344), lang="python", limit=100) == ("refill",)
    for n in (7, 8):
        new = replace(old, T=12, E=40+n, P=n, C=n)
        expected = ("comma", "pack", "semi") if n == 8 else ()
        assert compare(old, new, lang="python", limit=100) == expected
        assert compare(replace(old, L=79), replace(new, L=79), lang="python", limit=100) == ()


def test_sequential_rebasing_and_small_changes():
    base = python(A * 600 + "\n" * 330)
    stripped = python(A * 600)
    filled = python(A * 600 + B * 100)
    assert not compare(base, stripped, lang="python", limit=950)
    assert not compare(stripped, filled, lang="python", limit=950)
    assert "proj" in compare(base, filled, lang="python", limit=950)
    steps = [python(A * (930 - 3*i) + B * (3*i)) for i in range(10)]
    for old, new in zip(steps, steps[1:]):
        assert not compare(old, new, lang="python", limit=950)
    assert compare(steps[0], steps[-1], lang="python", limit=950) == ("proj",)


@pytest.mark.parametrize("lang,path,before,after", [
    ("python", "a.py", "f(\n    x,\n    y,\n)\n", "f(x, y,)\n"),
    ("rust", "a.rs", "fn f() {\n    a();\n}\n", "fn f() { a(); }\n"),
    ("cpp", "a.cc", "void f() {\n  a();\n}\n", "void f(){a();}\n"),
    ("jsts", "a.ts", "const x = [\n  1,\n  2,\n];\n", "const x = [1, 2,];\n"),
])
def test_format_only_and_extraction(lang, path, before, after):
    n = 930 // before.count("\n")
    old = measure(lang, path, before * n)
    for text in (after * n, before * (n // 2)):
        new = measure(lang, path, text)
        assert not compare(old, new, lang=lang, limit=950)


@pytest.mark.parametrize("path", ["test.c", "test.C"])
def test_directive_whitespace_and_multiline_comments(path):
    src = "f(\n\f%:\v/* first\nsecond */ de\\\nfine X a();b();c()\n)"
    m = measure("cpp", path, src)
    assert totals(m) == (5, 17, 7, 2, 2, 0)
    assert m.lines == ((4, 2, 12), (1, 0, 2), (2, 0, 1))
    src = "#define X a();/* hi\n there */ b();c()"
    assert totals(measure("cpp", path, src)) == (2, 14, 2, 0, 1, 0)
