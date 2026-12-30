"""Seeded source cases shared by extractor and native CLI parity tests."""

import random
import re


def mutated_case(rng: random.Random, lang: str, idx: int) -> tuple[str, bytes]:
    """Seeded grammar generator + single-mutation fuzzer across all 8 C-family languages."""
    v1 = rng.choice(["alpha", "beta", "val_x", "caf\u00e9", "item_0"])
    v2 = rng.choice(["gamma", "delta", "count", "sum_v"])
    num = rng.choice(["0", "42", "0x1f", "3.14", "1e5"])
    ext_map = {
        "rust": ".rs",
        "wgsl": ".wgsl",
        "c": ".c",
        "cpp": ".cpp",
        "csharp": ".cs",
        "swift": ".swift",
        "kotlin": ".kt",
        "jsts": rng.choice([".js", ".jsx", ".ts", ".tsx"]),
    }
    ext = ext_map[lang]
    rel = f"gen/{lang}_{idx:03d}{ext}"

    if lang == "rust":
        parts = [
            "/* outer /* inner */ */\n",
            "#[allow(dead_code)]\n" if idx % 3 == 0 else "",
            f"pub fn f_{idx}({v1}: i32, {v2}: i32) -> i32 {{\n",
            f"    let r = r#\"raw {idx}\"#;\n",
            f"    let a = {v1}.wrapping_add({v2}) + {num};\n",
            f"    let b = a * 3 + r.len() as i32;\n",
            "    if b > 0 { return b + 1 + 2; }\n",
            "    a + b\n}\n",
        ]
    elif lang == "wgsl":
        parts = [
            "/* a /* b */ c */\n",
            "diagnostic(off, derivative_uniformity);\n" if idx % 4 == 0 else "",
            f"fn f_{idx}({v1}: f32, {v2}: f32) -> f32 {{\n",
            f"    let a = {v1} * .5 + {v2};\n",
            f"    let b = a * 2.0 + 1.0;\n",
            "    return a + b;\n}\n",
        ]
    elif lang in ("c", "cpp"):
        raw_s = f'    const char* s = R"d(hi)d";\n' if lang == "cpp" else '    const char* s = "hi";\n'
        parts = [
            '#include "dep.h"\n',
            "// NOLINT(misc-unused)\n" if idx % 3 == 0 else "",
            f"int f_{idx}(int {v1}, int {v2}) {{\n",
            raw_s,
            f"    int a = {v1} * 3 + {v2} + 1;\n",
            "    return a + (int)s[0];\n}\n",
        ]
    elif lang == "csharp":
        parts = [
            "using System;\n",
            "#pragma warning disable CS0168\n" if idx % 3 == 0 else "",
            f"namespace N{idx} {{\n  public class C{idx} {{\n",
            f"    public int M{idx}(int {v1}, int {v2}) {{\n",
            f'      var s = $@"v={{{v1} + {v2}}}";\n',
            f"      return {v1} * 3 + {v2} + s.Length;\n    }}\n",
            f"    public int E{idx}(int x) => x * 2 + 1 + 3;\n  }}\n}}\n",
        ]
    elif lang == "swift":
        parts = [
            "/* nest /* in */ out */\n",
            "// swiftlint:disable line_length\n" if idx % 3 == 0 else "",
            "import Core\n",
            f"public func f_{idx}(_ {v1}: Int, _ {v2}: Int) -> Int {{\n",
            f'    let s = #"x \\#({v1} + {v2})"#\n',
            f"    let a = {v1} + {v2} + s.count\n",
            "    return a * 2 + 1\n}\n",
        ]
    elif lang == "kotlin":
        parts = [
            "package demo.p\n",
            "/* nest /* in */ out */\n",
            '@Suppress("UNUSED")\n' if idx % 3 == 0 else "",
            f"fun f_{idx}({v1}: Int, {v2}: Int): Int {{\n",
            f'    val s = """v=${{{v1} + {v2}}}"""\n',
            f"    val a = {v1} * 3 + {v2} + s.length\n",
            "    return a + 1\n}\n",
        ]
    else:  # jsts
        jsx_expr = "<T>require('./d')</T>" if ext in (".jsx", ".tsx") else "1 + 2"
        ts_ret = ": number" if ext in (".ts", ".tsx") else ""
        parts = [
            "import { dep } from './dep';\n",
            "// eslint-disable-next-line no-console\n" if idx % 3 == 0 else "",
            f"export function f_{idx}({v1}{ts_ret}, {v2}{ts_ret}){ts_ret} {{\n",
            f"  const re = /ab+c/g;\n",
            f"  const t = `x=${{{v1} + {v2}}}`;\n",
            f"  const r = dep({v1}, {v2}) + t.length + (re.test('ab') ? 1 : 0);\n",
            f"  return r + ({jsx_expr});\n}}\n",
        ]

    text = "".join(parts)
    raw = text.encode("utf-8")

    # 50% valid by construction, 50% seeded single mutations (skipping WGSL unterminated comment fatal errors)
    if idx % 2 == 1:
        mut = rng.choice(["bare_cr", "crlf", "eof_trunc", "comment_inject", "brace_mut", "str_mut"])
        if mut == "bare_cr" and lang != "wgsl":
            raw = raw.replace(b"\n", b"\r", 1)
        elif mut == "crlf":
            raw = raw.replace(b"\n", b"\r\n")
        elif mut == "eof_trunc" and lang != "wgsl":
            cut = rng.randint(max(1, len(raw) // 2), len(raw))
            raw = raw[:cut]
        elif mut == "comment_inject":
            raw = b"// injected comment\n" + raw
        elif mut == "brace_mut" and lang != "wgsl":
            raw = raw + b"\n{\n"
        elif mut == "str_mut" and lang != "wgsl":
            raw = raw + b'\n"unclosed'
    return rel, raw


def make_rs(name: str, salt: int | None) -> str:
    extra = f"    let extra = items.tag_{salt}(a, b, c, d);\n" if salt is not None else ""
    return (
        f"pub fn {name}(a: i32, b: i32, c: i32, d: i32, items: &[i32]) -> i32 {{\n"
        "    let total = (a * 3 + b * 5 + c * 7 + d * 11) + items.len() as i32;\n"
        "    let scaled = (total * 2 + (a - b) * (c + d)) + (a * 13 - b * 17);\n"
        "    let folded = (scaled + total - a + b) + (c * 19 + d * 23);\n"
        "    let mixed = (folded * 29 + scaled * 31 + total * 37) % 9973;\n"
        "    let shifted = ((mixed << 1) ^ (folded >> 1)) + (a * 47 - b * 53);\n"
        "    let accum = (shifted + mixed + folded + scaled + total) ^ (a + b);\n"
        "    let guarded = (accum | 7) + (shifted & 255) + (c * 67 - d * 71);\n"
        "    let bounded = (guarded * 13 + total * 17 + a * 19 + b * 23) % 9973;\n"
        f"{extra}"
        "    bounded + guarded + accum + scaled + total + (a ^ b ^ c ^ d)\n}\n"
    )


# Characters at the edge of a word: white space of every kind, line ends, digits, quotes, brackets.
EDGE = ("\t \v \f \r \x1c \x1d \x1e \x1f \x85 \xa0 \u1680 \u180e \u2007 \u200b \u2028 \u2029 \u202f \u205f \u3000 \ufeff "
        "\0 ' \" ` # \\ 0 \u0663 \uff11 \xb2 \xbd \u2167 \u0345 \u0301 \u0130 \u212a \u017f \xb7 \u2118 \u037a $ { } ( ) : \xaa"
        ).split(" ") + [" ", "\n", "\r\n"]
EDGE_TEXTS = {
    "test_%d.py": "import pytest\n\nclass TestA:\n    def test_a(self):\n        x = f(1, 2)\n        assert x == 2\n        self.assertEqual(x, 2)\n"
                  "\n    def test_b(self):\n        # note\n        assert f(1) == 1\n\ndef test_c():\n    assert f(3), 'no'\n",
    "p%d.py": "import os  # noqa\nfrom a import (b,\n    c)\n\ndef f(a, b=1):\n    '''doc'''\n    if a:  # type: ignore\n        return b\n    return a + 1\n",
    "t%d.test.ts": "import {a} from './a';\ndescribe('x', () => {\n  it('works', () => {\n    // @ts-ignore\n    expect(a(1)).toBe(2);\n  });\n"
                   "  test('two', () => { expect(a(2)).toBe(3); });\n});\n",
    "j%d.ts": "import x from './x';\n// eslint-disable-next-line no-console\nexport function f(a: number) {\n  const r = /a b/.test(`${a}`);\n  return r ? a : 0;\n}\n",
    "tests/r%d.rs": "use a::b;\n#[test]\nfn one() {\n    assert_eq!(b(1), 2);\n}\n#[test]\n#[should_panic]\nfn two() { assert!(b(2) == 3, \"no\"); }\n",
    "r%d.rs": "#![allow(dead_code)]\nmod x;\n#[allow(unused)]\npub fn f(a: u32) -> u32 {\n    let s = r#\"q\"#;\n    a + 1_000\n}\n",
    "c%dTests.cs": "using System;\nnamespace N {\n  public class ATests {\n    [Fact]\n    public void One() { Assert.Equal(1, F(1)); }\n"
                   "#pragma warning disable CS1\n    [Test] public void Two() { Assert.True(F(2) == 2); }\n  }\n}\n",
    "k%dTest.kt": "package a.b\nimport a.c.D\nclass ATest {\n  @Test fun one() { assertEquals(1, f(1)) }\n  @Suppress(\"x\") @Test fun two() { assertTrue(f(2) == 2) }\n}\n",
    "s%dTests.swift": "import XCTest\nclass ATests: XCTestCase {\n  func testOne() { XCTAssertEqual(f(1), 1) }\n  // swiftlint:disable all\n"
                      "  func testTwo() { XCTAssertTrue(f(2) == 2) }\n}\n",
    "c%d_test.cpp": "#include \"a.h\"\n#include <vector>\nTEST(A, One) { EXPECT_EQ(f(1), 1); }\nTEST(A, Two) { ASSERT_TRUE(f(2) == 2); } // NOLINT\n",
    "g%d.sh": "#!/bin/bash\nset -euo pipefail\n# shellcheck disable=SC2086\nif ruff check .; then\n  echo ok\nfi\npytest -q tests\n"
              "cargo test --locked && echo done\ncat <<EOF\nx\nEOF\n",
    "g%d.ps1": "$ErrorActionPreference = 'Stop'\nfunction F($a) { return $a + 1 }\npytest -q tests\nif ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\ncargo test\n",
    "d%d/Makefile": "X = 1\n.PHONY: test lint\ntest: lint\n\tpytest -q tests\n\tcargo test\nlint:\n\truff check .\n",
    "d%d/justfile": "x := '1'\ntest: lint\n    pytest -q tests\nlint:\n    ruff check .\n",
    "d%d/package.json": '{\n  "name": "x",\n  "scripts": {\n    "test": "jest --ci",\n    "lint": "eslint . && tsc -p ."\n  }\n}\n',
    ".github/workflows/w%d.yml": "name: ci\non:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
                                 "      - uses: actions/checkout@v4\n      - name: t\n        run: |\n          pytest -q tests\n          cargo test\n      - run: ruff check .\n",
    "d%d/pyproject.toml": "[project]\nname = 'x'\n[tool.ruff.lint]\nselect = ['E', 'F']\nignore = ['E501']\n[tool.mypy]\nstrict = true\n",
    "d%d/tsconfig.json": '{\n  // c\n  "compilerOptions": {\n    "strict": true,\n    "noImplicitAny": true\n  }\n}\n',
}
EDGE_CONFIG = ('schema = 1\nlanguages = ["rust", "python", "cpp", "csharp", "jsts", "swift", "kotlin", "shell", "powershell"]\n'
               '[shell]\ngate_commands = ["pytest", "ruff", "cargo test"]\n[powershell]\ngate_commands = ["pytest", "cargo test"]\n')


def random_edge_cases(rng: random.Random) -> dict[str, tuple[str, str]]:
    """Files with one or two characters of `EDGE` put in or swapped at the edge of a word."""
    names, cases = list(EDGE_TEXTS), {}
    for i in range(540):
        name = names[i % len(names)]
        text = EDGE_TEXTS[name]
        for _ in range(rng.choice((1, 1, 1, 2))):
            at = rng.choice([m.start() for m in re.finditer(r"\b|(?<=\n)|$|(?<=\s)", text)])
            text = text[:at] + rng.choice(EDGE) + text[at + (rng.random() < 0.4):]
        cases[name % i] = (EDGE_TEXTS[name], text)
    return cases
