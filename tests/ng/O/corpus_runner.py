"""Reusable black-box corpus parity and mutation runner for `facts/1`."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if __name__ == "__main__":
    build = subprocess.check_output(
        ["cargo", "build", "--locked", "--target-dir", sys.argv[1], "--bin", "goodfence", "--message-format=json-render-diagnostics"],
        cwd=ROOT / "rust", text=True,
    )
    print(next(row["executable"] for row in map(json.loads, build.splitlines())
               if row["reason"] == "compiler-artifact" and row.get("executable")))
    raise SystemExit(0)

from goodfence.facts import FactDiffReport, compare_fact_streams, dump_facts_jsonl


def _write_files(root: Path, entries: dict[str, bytes | str]) -> None:
    for rel, content in entries.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))


def _clone_block(name: str, salt: str | None = None) -> str:
    extra = f"    extra = items.tag_{salt}(a, b, c, d)\n" if salt is not None else ""
    return (
        f"def {name}(a, b, c, d, items):\n"
        "    total = (a * 3 + b * 5 + c * 7 + d * 11) + len(items)\n"
        "    scaled = [x * total + (a - b) * (c + d) for x in items if x > 0]\n"
        "    folded = sum(scaled) + max(scaled, default=0) - min(scaled, default=0)\n"
        "    bounded = (folded * 13 + total * 17 + a * 19 + b * 23) % 9973\n"
        f"{extra}"
        "    return bounded + len(scaled) + total + (a ^ b ^ c ^ d)\n\n"
    )


def build_synthetic_corpus(root: Path, *, include_layers: bool = True) -> Path:
    """Materialize a deterministic multi-language corpus exercising D3 edge cases."""
    entries: dict[str, bytes | str] = {
        "crates/core/Cargo.toml": '[package]\nname = "core_demo"\nversion = "0.1.0"\nedition = "2021"\n',
        "crates/core/src/helper.rs": (
            "pub fn compute(x: i32, y: i32) -> i32 {\n"
            "    let a = x.wrapping_mul(3).wrapping_add(y);\n"
            "    let b = a.wrapping_mul(5).wrapping_sub(x);\n"
            "    a + b\n}\n"
        ),
        "crates/core/src/lib.rs": (
            "pub mod helper;\nuse crate::helper::compute;\n\n"
            "#[allow(dead_code)]\n"
            "pub fn run(x: i32, y: i32) -> i32 {\n"
            "    let v = compute(x, y);\n"
            "    v + x + y\n}\n"
        ),
        "crates/core/tests/integration_test.rs": (
            "#[test]\n#[ignore]\nfn skipped_no_repro() {}\n\n"
            '#[test]\n#[ignore = "reproducer: issue-101"]\nfn skipped_with_repro() {}\n'
        ),
        "pypkg/__init__.py": "from .util import scale\n",
        "pypkg/util.py": "def scale(v, factor):\n    out = v * factor + 1\n    return out\n",
        "pypkg/core.py": (
            "import json  # noqa: F401\nfrom pypkg.util import scale\n\n"
            "class Engine:\n    def step(self, x, y):\n"
            "        a = scale(x, 2) + y\n        b = scale(y, 3) + a\n        return a + b\n"
        ),
        "pypkg/fstrings.py": (
            "def format_metrics(name, count, ratio, tag):\n"
            '    msg = f"{name}:{count}:{ratio:.2f}:{tag}"\n'
            "    score = count * 3 + len(msg) + len(tag)\n"
            "    label = f'{tag}-{score}-{name}'\n"
            "    return f'{msg}|{label}|{score}'\n"
        ),
        "pypkg/pep701_nested.py": 'def nested_fstring(info):\n    out = f"id={info["id"]}-name={info["name"]}"\n    return out\n',
        "pypkg/pep263_latin1.py": b'# -*- coding: latin-1 -*-\ndef label(x):\n    word = "caf\xe9"\n    return word + str(x)\n',
        "pypkg/bare_cr.py": b"def cr_fn(a, b):\r    c = a + b + 1\r    return c * 2\r",
        "pypkg/combining.py": (
            "def accent_sum(caf\u0065\u0301, x):\n"
            "    val = caf\u0065\u0301 + x + len('na\u0069\u0308ve')\n    return val * 2\n"
        ),
        "pypkg/syntax_err.py": "def broken(:\n    x = 1  # noqa: E999\n",
        "tests/test_py_skips.py": (
            "import pytest\nBUG = 'issue-42'\n\n"
            "@pytest.mark.skip\n"
            "def test_unjustified():\n    assert True\n\n"
            '@pytest.mark.skip(reason=f"reproducer: {BUG}")\n'
            "def test_fstring_exempt():\n    assert True\n"
        ),
        "web/src/dep.ts": (
            "export function addPair<T extends number>(a: T, b: T): number {\n"
            "  const sum = a + b;\n  return sum * 2;\n}\n"
        ),
        "web/src/index.ts": (
            'import { addPair } from "./dep";\n'
            # Its target is known only while it runs, so no engine can tell where it leads.
            'const lateMod = import(process.argv[2]);\n'
            "// eslint-disable-next-line no-console\n"
            "export const calc = (x: number, y: number): { total: number } => {\n"
            "  const v = addPair(x, y);\n  return { total: v + Number(Boolean(lateMod)) };\n};\n"
        ),
        "web/src/app.test.ts": (
            'test.skip("no reason", () => {});\n'
            'it.only("focused", () => {});\n'
        ),
        "native/inc.hpp": "inline int bump(int v) {\n    int r = v + 1;\n    return r * 2;\n}\n",
        "native/core.cpp": (
            '#include "inc.hpp"\n// NOLINT(readability-magic-numbers)\n'
            "int run_cpp(int x) {\n    int y = bump(x);\n    return y + x;\n}\n"
        ),
        "native/c_unit.c": "int run_c(int x) {\n    return x * 3 + 1;\n}\n",
        "native/core_test.cpp": (
            "void test_skip_fn() { GTEST_SKIP(); }\n"
            "TEST(CoreSuite, DISABLED_Broken) {}\n"
        ),
        "dotnet/Helper.cs": (
            "namespace Demo.Core {\n  public static class Helper {\n"
            "    public static int Mix(int a, int b) {\n      var s = a + b;\n      return s * 2;\n    }\n  }\n}\n"
        ),
        "dotnet/Service.cs": (
            "using Demo.Core;\n#pragma warning disable CS0168\n"
            "namespace Demo.App {\n  public class Service {\n"
            "    public int Run(int x) {\n      return Helper.Mix(x, 4);\n    }\n  }\n}\n"
        ),
        "dotnet/ServiceTests.cs": "[Ignore]\npublic void SkippedCs() {}\n",
        "shaders/common.wgsl": (
            "diagnostic(off, derivative_uniformity);\n"
            "fn shade_helper(v: f32) -> f32 {\n    let k = v * 2.0 + 1.0;\n    return k;\n}\n"
        ),
        "shaders/main.wesl": (
            "import package::common::shade_helper;\n"
            "fn shade_main(v: f32) -> f32 {\n    let r = shade_helper(v);\n    return r + 0.5;\n}\n"
        ),
        "Sources/Core/Util.swift": (
            "// swiftlint:disable line_length\n"
            "public func swiftMix(_ a: Int, _ b: Int) -> Int {\n    let s = a + b\n    return s * 2\n}\n"
        ),
        "Sources/App/Main.swift": (
            "import Core\n"
            "public func swiftRun(_ x: Int) -> Int {\n    let r = swiftMix(x, 1)\n    return r + x\n}\n"
        ),
        "Sources/App/MainTests.swift": "@Test(.disabled())\nfunc disabledSwift() {}\n",
        "android/Dep.kt": (
            "package demo.dep\n"
            '@Suppress("UNUSED_PARAMETER")\n'
            "fun ktMix(a: Int, b: Int): Int {\n    val s = a + b\n    return s * 2\n}\n"
        ),
        "android/App.kt": (
            "package demo.app\nimport demo.dep.ktMix\n"
            "fun ktRun(x: Int): Int {\n    val r = ktMix(x, 3)\n    return r + x\n}\n"
        ),
        "android/AppTest.kt": "@Ignore\nfun skippedKt() {}\n",
        "clones/exact17.py": "".join(_clone_block(f"exact_{i:02d}") for i in range(17)),
        "clones/near16.py": "".join(_clone_block(f"near16_{i:02d}", f"n16_{i}") for i in range(16)),
        "clones/near17.py": "".join(_clone_block(f"near17_{i:02d}", f"n17_{i}") for i in range(17)),
    }
    if include_layers:
        entries[".goodfence/config.toml"] = (
            'schema = 1\nmode = "team"\nlanguages = ["rust", "python", "jsts", "cpp", "csharp", "mobile", "wgsl"]\n\n'
            '[[layers.forbid]]\nid = "py-core-no-util"\nlangs = ["python"]\n'
            'from = ["pypkg/core.py"]\nto = ["pypkg/util.py"]\nreason = "test layer edge"\n\n'
            '[[layers.forbid]]\nid = "jsts-index-no-dep"\nlangs = ["jsts"]\n'
            'from = ["web/src/index.ts"]\nto = ["web/src/dep.ts"]\nreason = "test jsts edge"\n\n'
            '[[layers.forbid]]\nid = "rs-lib-no-helper"\nlangs = ["rust"]\n'
            'from = ["crates/core/src/lib.rs"]\nto = ["crates/core/src/helper.rs"]\nreason = "test rust edge"\n'
        )
    _write_files(root, entries)
    return root


def run_determinism_check(
    repo: Path | None = None, *, repeats: int = 3, **kwargs: Any,
) -> tuple[str, list[FactDiffReport]]:
    """Run `dump_facts_jsonl` repeatedly and return the reference stream plus diff reports."""
    streams = [dump_facts_jsonl(repo, **kwargs) for _ in range(repeats)]
    reports = [compare_fact_streams(streams[0], s) for s in streams[1:]]
    for idx, stream in enumerate(streams[1:], start=1):
        if stream != streams[0]:
            raise AssertionError(f"non-deterministic facts/1 output at repeat {idx}: {reports[idx - 1].summary()}")
    return streams[0], reports


def run_blackbox_cli(
    repo: Path, extra_argv: Sequence[str] = (), *, python_exe: str = sys.executable, hash_seed: str = "1",
) -> tuple[int, str, str]:
    """Invoke `goodfence facts` in a fresh isolated subprocess with explicit `PYTHONHASHSEED`."""
    env = {**os.environ, "PYTHONHASHSEED": hash_seed}
    src_root = str(ROOT / "src")
    env["PYTHONPATH"] = src_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    cmd = [python_exe, "-P", "-m", "goodfence", "facts", "--jsonl", "--root", str(repo), *extra_argv]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    return proc.returncode, proc.stdout, proc.stderr


def mutate_jsonl(stream: str, mutator: Callable[[dict[str, Any], list[dict[str, Any]]], None]) -> str:
    """Parse a `facts/1` JSONL stream, apply an in-place mutation, and re-serialize canonically."""
    rows = [json.loads(ln) for ln in stream.splitlines() if ln.strip()]
    header, records = rows[0], rows[1:]
    mutator(header, records)
    return "\n".join(json.dumps(r, sort_keys=True, ensure_ascii=True, separators=(",", ":")) for r in (header, *records)) + "\n"


def native_stream(binary: Path, root: Path, *args: str) -> str:
    env = dict(os.environ, GOODFENCE_STATE_DIR=str(root.parent / "state"))
    for key in ("CI", "GOODFENCE_NO_CACHE"):
        env.pop(key, None)
    proc = subprocess.run([binary, "facts", "--jsonl", *args], cwd=root, env=env, text=True, capture_output=True)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def assert_native_facts(root: Path, args: Sequence[str], native: str) -> str:
    from tests._kit import without_notices  # this file also runs alone, without the test kit
    rc, host, err = run_blackbox_cli(root, args)
    assert rc == 0, err
    # Native targets CPython 3.14 (Unicode 16.0.0); any 3.14.x oracle works and only the header's patch label is ignored.
    header, expected = json.loads(host.partition("\n")[0]), host
    if sys.version_info[:2] != (3, 14):
        rc, expected, err = run_blackbox_cli(root, args, python_exe="python3.14")
        assert rc == 0, err
        assert {**json.loads(expected.partition("\n")[0]), "python_version": header["python_version"]} == header
    oracle, target = (json.loads(t.partition("\n")[0])["python_version"] for t in (expected, native))
    assert header["python_version"] == ".".join(map(str, sys.version_info[:3])) and oracle.startswith("3.14.") and target == "3.14.4", (oracle, target)
    report = compare_fact_streams(expected, without_notices(native, args), ignore_python_version=True)
    assert report.lhs_file_count > 0 and report.equal, (report.summary(), report.mismatches[:3])
    return host


def assert_parity(binary: Path, root: Path, *, check: bool = False) -> dict:
    args = ["--check", "--target", "main"] if check else []
    actual = native_stream(binary, root, *args, "--no-cache")
    assert_native_facts(root, args, actual)
    return {row["path"]: row for row in map(json.loads, actual.splitlines()[1:])}


def scoped_repo(root: Path, files: dict[str, str], source: str, target: str) -> None:
    from tests._kit import git_init_and_commit

    lang = "cpp" if target == "b.h" else "python" if target.endswith(".py") else "rust"
    policy = f'schema=1\nmode="team"\ntarget="main"\nlanguages=["{lang}"]\n'
    if lang == "cpp":
        # Native has no [layers.cpp] configuration. Gate the include graph explicitly.
        policy += '[cycles]\ngate=["cpp"]\n[size]\nwarn_lines=10000\nfail_lines=12000\n'
    else:
        policy += (
            f'[[layers.forbid]]\nid="boundary"\nlangs=["{lang}"]\nfrom=["{source}"]\n'
            f'to=["{target}"]\nreason="test layer"\n'
        )
    git_init_and_commit(root, {
        ".goodfence/config.toml": policy,
        ".goodfence/baseline.toml": 'schema=1\ndetector="goodfence/2"\n',
    })
    _write_files(root, files)
    subprocess.run(["git", "add", "."], cwd=root, check=True)


SCOPES = {
    "module": "import pkg.b",
    "class": "class C:\n    import pkg.b",
    "function": "def f():\n    import pkg.b",
    "importlib": "import importlib\nimportlib.import_module('pkg.b')",
    "builtin": "__import__('pkg.b')",
    "fromlist": "__import__('pkg', fromlist=['b'])",
    "load_relative": "import importlib as ｉｌ\nil.import_module('.b', package='pkg')",
    "load_alias": "from importlib import import_module as ｍ\nm('pkg.b')",
    "local_from": "def f(): from . import b",
    "type_checking": "if TYPE_CHECKING:\n    import pkg.b",
    "test_file": "import pkg.b",
    "computed": "__import__(name)",
    "cfg_test": "#[cfg(test)] mod p { use crate::b::X; }",
    "macro": "m!{ #[cfg(test)] mod p { use crate::b::X; } }",
}


def scope_case(root: Path, case: str) -> str:
    stmt = SCOPES[case] + "\n"
    if case in ("cfg_test", "macro"):
        source = "src/a.rs"
        scoped_repo(root, {
            "Cargo.toml": '[package]\nname="demo"\n', "src/lib.rs": "mod a; mod b;\n",
            source: stmt, "src/b.rs": "use crate::a::X;\n",
        }, source, "src/b.rs")
    else:
        name = "test_a" if case == "test_file" else "a"
        source = f"pkg/{name}.py"
        files = {"pkg/__init__.py": "", source: stmt, "pkg/b.py": f"import pkg.{name}\n"}
        scoped_repo(root, files, source, "pkg/b.py")
    return source


def assert_replay(binary: Path, root: Path, *args: str) -> str:
    cold = native_stream(binary, root, *args)
    assert list((root.parent / "state").rglob("facts.pack"))
    warm = native_stream(binary, root, *args)
    assert warm == cold == native_stream(binary, root, *args, "--no-cache")
    return cold


def assert_scopes(binary: Path, root: Path, case: str) -> None:
    source = scope_case(root, case)
    args = ("--check", "--target", "main")
    cold = assert_replay(binary, root, *args)
    header, *rows = map(json.loads, cold.splitlines())
    rules = {f["rule"] for f in header["findings"]}
    assert ("goodfence-layer-forbidden" in rules) == (case != "computed"), header
    assert ("goodfence-layer-unresolved" in rules) == (case == "computed"), header
    assert ("goodfence-cycle-new" in rules) == (case in ("module", "class")), header
    imports = next(row["imports"] for row in rows if row["path"] == source)
    assert bool(imports) == (case in ("module", "class", "macro")), imports
    assert_parity(binary, root, check=True)


def rust_layout(root: Path) -> None:
    scoped_repo(root, {
        "Cargo.toml": '[package]\nname="demo"\n',
        "src/lib.rs": (
            '#[cfg_attr(a, path="a.rs")]\n#[cfg_attr(b, path="b.rs")]\nmod part;\n'
            '#[cfg_attr(unix, path = "dual.rs")] mod dual;\n'
            '#[cfg_attr(unix, path = "missing.rs")] mod fallback;\n'
            '#[cfg_attr(unix, path = "one.rs")] #[path = "two.rs"] mod pair;\n'
            'mod user;\ninclude!("included.rs");\ninclude!(concat!(env!("OUT_DIR"), "/x.rs"));\n'
        ),
        "src/a.rs": "mod child;\n",
        "src/b.rs": "use crate::user::Item;\n",
        "src/child.rs": "pub struct Child;\n",
        "src/dual.rs": "mod nested;\n",
        "src/dual/nested.rs": "use crate::user::Item;\n",
        "src/nested.rs": "use crate::part::Item;\n",
        "src/fallback.rs": "", "src/one.rs": "", "src/two.rs": "",
        "src/user.rs": "use crate::part::Item;\n",
        "src/included.rs": "use crate::part::Item;\n",
        "tests/run.rs": "use crate::b::X;\n",
    }, "**", "src/*.rs")


def parser_cases():
    yield "fullwidth", {"pkg/fw.py": "import pytest\n@pytest.mark.ｓｋｉｐ\ndef t(): pass\n"}
    yield "aliases", {
        "tests/test_from.py": "from unittest import skip as ｈｉｄｅ\n@hide\ndef t(): pass\n",
        "tests/test_call.py": "from ｐｙｔｅｓｔ import ｓｋｉｐ as hide\nｈｉｄｅ('why')\n",
        "tests/test_comb.py": "from unittest import skip as e\u0301\n@é\ndef t(): pass\n",
        "tests/test_assign.py": "import unittest\ne\u0301 = unittest.skip\n@é\ndef t(): pass\n",
        "tests/test_mark.py": "from pytest import mark as ḿ\n@m\u0301.skip\ndef t(): pass\n",
        "tests/test_clean.py": "import pytest\n@pytest.mark.skip\u0301\ndef t(): pass\n",
    }
    js = [
        "test[`skip`]()", r"test['\x73kip']()", "it['sk'+'ip']()", "this['skip']()", "this['sk'+'ip']()",
        "describe.concurrent?.[('sk'+`ip`)]?.()", "test['skip' + 'Helper']()", "test[dynamicKey]()",
        "test[flag ? 'skip' : 'run']()", "test?.skip()", r"test.\u0073kip()", r"test.sk\u{69}p()",
        r"x\u0069t?.()", r"f\u0069t?.('reproducer: #1')", "this?.['skip']?.()", r"this['\163kip']()",
        "test[`${'sk'+'ip'}`]()", "test[`${`${'skip'}`}`]()", "test[`sk${''}ip`]()",
        "test[`${flag ? 'skip' : 'run'}`]()", "test[`${foo}`]()", "test[flag ? `${'skip'}` : 'run']()",
        r"test['\u{100000000}']()", r"this['\uD800']()", r"test['\xZZ']()", r"test['\uZZZZ']()",
        "test[" + "('' + " * 70 + "'p'" + ")" * 70 + "]()",
    ]
    yield "computed", {f"tests/key{i}.ts": expr + ";\n" for i, expr in enumerate(js)}
    yield "direct", {"tests/arrow.ts": "\n".join((
        "test.skip('x', () => 'reproducer: hidden');", "xit(x => 'reproducer: hidden');",
        "this.skip(() => 'reproducer: hidden');", "test.skip(fn('reproducer: nested'));",
        "it.skip(() => { return 'reproducer: nested'; });", "it.skip('reproducer: ok', () => {});",
        "this.skip(`reproducer: ok`);", "xit?.('reproducer: ok');", "it.only('reproducer: still fails');",
        r"test.skip('\u{100000000} reproducer: invalid');", "test.skip(() => this.skip());",
    )) + "\n"}
    yield "canon", {
        "lib/A.cs": '[@SuppressMessage("Cat", "Rule")] class A {}\n',
        "lib/B.cs": r'[\U00000053uppre\u0073sMessage("Cat", "Rule")] class B {}' + "\n",
        "lib/A.kt": '@`Suppress`("UNUSED")\nfun f() {}\n',
        "src/lib.rs": "#[r#allow(dead_code)]\n#![r#expect(unused)]\nfn f() {}\n",
        "tests/T.cs": "[@Ignore] void M() {}\n[Fact(@Skip = 1)] void T() {}\n",
        "tests/E.cs": r'[\u0049gnore] void F() { Assert.\U00000049gnore(); }' + "\n",
        "tests/T.kt": "@`Disabled`\nfun t() {}\n",
        "tests/T.swift": "@`Test`(.`disabled`())\nfunc t() {}\n@`Disabled`\nfunc f() {}\n",
        "tests/t.rs": "#[r#ignore]\nfn t() {}\n#[cfg_attr(unix, r#ignore)]\nfn u() {}\n",
    }
    yield "cfg_attr", {"src/lib.rs": (
        '#[cfg_attr(a, cfg_attr(b, cfg_attr(c, allow(dead_code))))]\n'
        '#[cfg_attr(allow, doc = "x")]\n#[cfg_attr(allow(bad), doc = "y")]\n'
        '#[cfg_attr(a, cfg_attr(expect(bad), doc = "z"))]\nfn f() {}\n'
    )}
    yield "macro_braces", {"src/lib.rs": (
        "m!{ #[cfg(test)] mod p { #[allow(dead_code)] fn f() {} } }\n"
        "macro_rules! g { () => { #[cfg(test)] mod q { #[expect(unused)] fn h() {} } }; }\n"
        "#[cfg(test)] mod real { #[allow(test_only)] fn t() {} }\n"
    )}
    files = {}
    for ext in ("c", "cpp"):
        for i, directive in enumerate((
            '#include"b.h"', '#include @ "b.h"', '#inc@lude "b.h"', '#include "b@.h"',
            '#/* @ */include "b.h"', '#include /@* c *@/ "b.h"', '#@include"b.h"',
        )):
            for j, nl in enumerate(("\n", "\r\n", " \n", "\t\r\n")):
                folder = f"{ext}{i}_{j}"
                files[f"{folder}/a.{ext}"] = directive.replace("@", "\\" + nl) + "\n"
                files[f"{folder}/b.h"] = f'#include"a.{ext}"\n'
    yield "splice", files


def r2_cases():
    from tests.test_cpp_scan import _GCC_INCLUDE_CASES

    load = "importlib.import_module('pkg.b')"
    bindings = (
        ("conditional", "if c: importlib = None", "unresolved"),
        ("annotation", "importlib: int", "forbidden"),
        ("loop", "for importlib in []: pass", "unresolved"),
        ("global", "def f(): global importlib; importlib = 3", "unresolved"),
        ("with", "with x as importlib: pass", None),
        ("walrus", "(importlib := 3)", None),
        ("unpack", "importlib, x = 1, 2", None),
        ("delete", "del importlib", None),
        ("bool", "c and (importlib := None)", "unresolved"),
    )
    for case, stmt, layer in [
        *((case, stmt + "\n" + load, layer) for case, stmt, layer in bindings),
        ("nonlocal", "def f():\n    def g(): nonlocal importlib; importlib = 3\n    import importlib\n    " + load, "unresolved"),
        ("closure", "def f(): " + load + "\nimportlib = None", "unresolved"),
        ("handler", "try: pass\nexcept Exception as importlib: " + load, None),
        ("comprehension", "[" + load + " for importlib in seq]", None),
        ("lambda", "f = lambda importlib: " + load, None),
        ("fromlist", "__import__('pkg', fromlist=[x])", "unresolved"),
        ("mixed", "__import__('pkg', None, None, ['b', x])", "unresolved"),
        ("empty_bytes", "__import__('pkg', fromlist=b'')", None),
        ("hex_zero", "__import__('pkg', fromlist=0x0)", None),
        ("fstring", "importlib.import_module(f'pkg.b')", "unresolved"),
        ("interpolation", "importlib.import_module(fr'pkg.{x + 1}')", "unresolved"),
    ]:
        yield case, "pkg/a.py", {
            "pkg/a.py": f"import importlib\n{stmt}\n", "pkg/b.py": "import pkg.a\n", "pkg/__init__.py": "",
        }, layer, False

    for case, file, package, stmt in (
        ("binary", "main", "my-d", "use my_d::b::X;"),
        ("module", "a", "my-d", "use my_d::b::X;"),
        ("absolute", "main", "d", "use ::d::b::X;"),
        ("self", "a", "my-d", "extern crate self as my_d; use my_d::b::X;"),
        ("alias", "a", "d", "extern crate self as here; use here::b::X;"),
        ("glob", "a", "d", "use crate::b::*;"),
    ):
        source = f"src/{file}.rs"
        yield case, source, {
            "Cargo.toml": f'[package]\nname="{package}"\n',
            "src/lib.rs": "mod b; mod a;\n", "src/a.rs": "pub struct A;\n",
            "src/b.rs": "use crate::a::A; pub struct X;\n", source: stmt + "\n",
        }, "forbidden", case == "glob"

    yield "renamed_library", "src/main.rs", {
        "Cargo.toml": '[package]\nname="my-d"\n[lib]\nname="storage"\n',
        "src/lib.rs": "pub mod db;\n", "src/db/mod.rs": "pub struct X;\n",
        "src/main.rs": "use ::storage::db::X;\n",
    }, "forbidden", False

    manifest = '[package]\nname="my-d"\nedition="2021"\n'
    for head in ("crate", "super"):
        yield f"glob_reach_{head}", "src/a.rs", {
            "Cargo.toml": manifest,
            "src/lib.rs": "mod a; mod b; pub use b::*;\n",
            "src/b.rs": "pub mod inner { pub struct X; }\n",
            "src/a.rs": f"use {head}::*;\nuse inner::X;\n",
        }, "unresolved", False

    renamed = '[dependencies]\nnew-name={package="original",version="1"}\n'
    tables = (
        '[dev-dependencies]\ndev-dep="1"\n[build-dependencies]\nbuilder="1"\n'
        '[target."cfg(unix)".dependencies]\nunix="1"\n'
        '[target."cfg(unix)".dev-dependencies]\ntestutil="1"\n'
        '[target."cfg(unix)".build-dependencies]\ngenerator="1"\n'
    )
    for case, file, extra, stmt, layer in (
        ("undeclared_binary", "main", "", "use other_crate::b::X;", "unresolved"),
        ("undeclared_module", "a", "", "use other_crate::b::X;", "unresolved"),
        ("old_package", "main", '[lib]\nname="storage"\n', "use my_d::b::X;", "unresolved"),
        ("extern_module", "a", "", "extern crate other;", "unresolved"),
        ("extern_main", "main", "", "extern crate other;", "unresolved"),
        ("extern_fn", "a", "", "fn f() { extern crate other; }", "unresolved"),
        ("extern_old_package", "main", '[lib]\nname="storage"\n', "extern crate my_d;", "unresolved"),
        ("extern_alias", "a", "", "extern crate other as o; use o::X;", ("unresolved", "unresolved")),
        ("extern_shadow", "a", "", "mod other {} extern crate r#other as o;", "unresolved"),
        ("extern_declared", "a", '[dependencies]\nserde="1"\n', "extern crate serde as ser;", None),
        ("extern_renamed", "main", renamed, "extern crate new_name;", None),
        ("extern_library", "main", '[lib]\nname="storage"\n', "extern crate storage;", None),
        ("extern_prelude", "a", "", "extern crate std; extern crate core; extern crate alloc; extern crate proc_macro;", None),
        ("extern_quoted", "a", "", "macro_rules! g { (extern crate other;) => {}; } stringify!(extern crate other;);", None),
        ("extern_attr", "a", "", "#![attr(extern crate other;)] #[attr(extern crate other;)] fn f() {}", None),
        ("extern_include", "a", "", "include!(m!(struct Q; extern crate other;)); use Q::X;", "unresolved"),
        ("hyphenated", "main", "", "use my-d::b::X;", "unresolved"),
        ("declared", "a", '[dependencies]\nserde="1"\n', "use serde::Serialize;", None),
        ("local_enum", "a", "", "enum E { V } use E::V;", None),
        ("unbound_path", "a", "", "fn f() { let _ = other::b::X; }", None),
        ("renamed_dep", "main", renamed, "use ::new_name::X;", None),
        ("original_dep", "a", renamed, "use original::X;", "unresolved"),
        ("dep_tables", "a", tables, "use {dev_dep::D, builder::B, unix::U, testutil::T, generator::G};", None),
        ("block_types", "a", "", "fn f() { { use E::V; use S; use T; use A; use U; } "
         "enum E { V } struct S; trait T {} type A = S; union U { x: u8 } }", None),
        ("sibling_type", "a", "", "fn f() { enum E { V } } fn g() { use E::V; }", "unresolved"),
        ("inner_module", "a", "", "enum E { V } mod child { use E::V; }", "unresolved"),
        ("block_mod_outer", "a", "", "struct Q; fn f(){ mod m { use Q::X; } }", None),
        ("block_mod_fn", "a", "", "fn f(){ struct Q; mod m { use Q::X; } }", None),
        ("block_mod_const", "a", "", "const _:()={ struct Q; mod m { use Q::X; } };", None),
        ("block_mod_nested", "a", "", "fn f(){ struct Q; { mod m { use Q::X; } } }", None),
        ("block_mod_macro", "a", "", "struct Q; wrap!(mod m { use Q::X; });", None),
        ("block_mod_alias", "a", "", "extern crate self as here; fn f(){ mod m { mod n { use here::b::X; } } }", "forbidden"),
        ("block_mod_boundary", "a", "", "struct Q; mod m { use Q::X; }", "unresolved"),
        ("super_block", "a", "", "fn f(){ mod m { use super::b::X; } }", "forbidden"),
        ("super_block_twice", "a", "", "fn f(){ mod m { use super::super::b::X; } }", "forbidden"),
        ("super_module", "a", "", "mod m { use super::b::X; }", None),
        ("super_module_twice", "a", "", "mod m { use super::super::b::X; }", "forbidden"),
        ("absolute_type", "a", "", "enum E { V } use ::E::V;", "unresolved"),
        ("capture_bound", "a", "", "fn f<T>() -> impl Sized + use<T> { crate::b::X }", "forbidden"),
        ("macro_tokens", "a", "", "macro_rules! bind { (use fake::X; $m:ident) => { use $m::Item; }; } "
         "const S: &str = stringify!(use other::X;);", None),
        ("quoted_type", "a", "", "const S: &str = stringify!(enum E { V }); use E::V;", "unresolved"),
        ("macro_body", "a", "", "macro_rules! load { () => { use other::X; }; }", "unresolved"),
    ):
        source = f"src/{file}.rs"
        yield case, source, {
            "Cargo.toml": manifest + extra,
            "src/lib.rs": "mod a; pub mod b;\n", "src/a.rs": "", "src/b.rs": "pub struct X;\n",
            source: stmt + "\n",
        }, layer, False

    yield "path_library", "src/a.rs", {
        "Cargo.toml": manifest + '[dependencies]\nhelper-pkg={path="helper"}\n',
        "src/lib.rs": "mod a; mod b;\n", "src/b.rs": "", "src/a.rs": "use helper_lib::X;\n",
        "helper/Cargo.toml": '[package]\nname="helper-pkg"\n[lib]\nname="helper_lib"\n',
        "helper/src/lib.rs": "pub struct X;\n",
    }, None, False

    for case, text, edge in [
        *_GCC_INCLUDE_CASES,
        ("8000_comments", "#include " + "/*\n*/" * 8000 + ' "b.h"\n', True),
        ("8000_split", "#" + "/*a*/" * 4000 + "include" + "/*\n*/" * 4000 + ' "b.h"\n', True),
    ]:
        for ext, newline in (("c", "\n"), ("cpp", "\r\n")):
            source = f"a.{ext}"
            yield f"{case}_{ext}", source, {
                source: text.replace("\n", newline), "b.h": f'#include "{source}"\n',
            }, None, edge


def assert_r2(binary, root, case, source, files, layer, cycle):
    if source.endswith((".c", ".cpp")):
        from goodfence.config import CppLayerConfig, GoodfenceConfig
        from goodfence.langs.registry import scan_files
        from goodfence.model import LayerRule

        # Also exercise the layer resolver directly, as in the native include_trivia test.
        rule = LayerRule("boundary", ("cpp",), (source,), ("b.h",), (), (), True, "test layer")
        cfg = GoodfenceConfig(languages=("cpp",), layer_rules=(rule,), cpp=CppLayerConfig(()))
        layers = scan_files(files, config=cfg).layers
        assert any(edge.kind == "path" and edge.target == "b.h" for edge in layers.edges) == cycle
        scoped_repo(root, files, source, "b.h")
    elif source.endswith(".rs"):
        scoped_repo(root, files, source, "src/db/**" if case == "renamed_library" else "src/b.rs")
    else:
        scoped_repo(root, files, source, "pkg/b.py")
    args = ("--check", "--target", "main")
    glob_reach = case.startswith("glob_reach_")
    if source.endswith(".rs") or case in ("conditional", "fromlist", "fstring", "8000_comments_c"):
        actual = assert_replay(binary, root, *args)
    else:
        actual = native_stream(binary, root, *args, "--no-cache")
    lost = case == "capture_bound"  # Python's graph ends at `use<T>`, see native_graph_cases in test_target_parity.py
    expected = run_blackbox_cli(root, args)[1] if lost or glob_reach else assert_native_facts(root, args, actual)
    if lost or glob_reach:  # The rules answer as Python does. Only the graph of native follows the glob to `src/b.rs`, like rustc.
        from tests._kit import without_notices
        report = compare_fact_streams(expected, without_notices(actual, args), ignore_python_version=True)
        places = [(source, "imports"), ("src/lib.rs", "imports")]
        assert [(m.path, m.field) for m in report.mismatches] == ([(source, "imports")] if lost else places), report.mismatches
        assert not lost or (report.mismatches[0].lhs, report.mismatches[0].rhs) == ([], [["graph", "rust:root", "a", "b", 1]])
    for stream in (expected, actual):
        header, *rows = map(json.loads, stream.splitlines())
        rules = [hit["rule"] for hit in header["findings"]]
        layers = (layer,) if isinstance(layer, str) else layer or ()
        assert [r for r in rules if r.startswith("goodfence-layer-")] == [f"goodfence-layer-{name}" for name in layers]
        assert ("goodfence-cycle-new" in rules) == cycle
        row = next(r for r in rows if r["path"] == source)
        if case.startswith("super_"):
            assert row["imports"] == [["graph", "rust:root", "a::m", "b" if case.endswith("_twice") else "a", 1]]
        elif not lost:
            assert bool(row["imports"]) == (cycle or glob_reach)
        if case == "extern_alias":
            assert [json.loads(e["target"]) for e in row["edges"]] == [["rust-use", "o::X"], ["rust-use", "other"]]
        assert bool(row["edges"]) == bool(layer)
        assert header["exit_code"] == int(bool(layer) or cycle)
        if glob_reach:
            [hit] = header["findings"]
            assert (hit["severity"], hit["file"], hit["line"]) == ("HARD FAIL", source, 2)
            [edge] = row["edges"]
            assert (edge["kind"], edge["target"]) == ("unresolved", '["rust-use","inner::X"]')
        if case == "fstring":
            operand = json.loads(json.loads(row["edges"][0]["target"])[1])
            assert json.loads(operand[1]) == [["STRING", "f'pkg.b'"]]
        if case == "glob":
            assert any("'crate::b::*'" in hit["detail"] for hit in header["findings"])
