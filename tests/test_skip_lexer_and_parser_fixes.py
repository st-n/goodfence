"""Kill tests for Commit 4: 7-language test-skip lexer and reproduced P0 parser fixes (V1-A, V1-B)."""

from __future__ import annotations

import gc
import tempfile
import time
from pathlib import Path

import pytest

from goodfence.cli import main as cli_main
from goodfence.clones import detect_clones
from goodfence.cycles import compute_all_cycles
from goodfence.langs._cfamily import _parse_type_decl_header, is_test_path, lex_cfamily
from goodfence.langs.cpp import scan_cpp
from goodfence.langs.jsts import scan_jsts
from goodfence.langs.mobile import _kotlin_pkg_mod, scan_mobile
from goodfence.ratchet import scan_diff_test_skips
from tests._kit import git_commit_all, git_init_and_commit, run_check_json


def test_v1a_cfamily_is_test_path_case_correct_suffixes() -> None:
    """V1-A: PascalCase test suffixes in C#, Kotlin, Swift, C++ return True without false-positiving production words."""
    assert is_test_path("src/OrderTests.cs") is True
    assert is_test_path("src/FooTest.kt") is True
    assert is_test_path("src/BarTests.swift") is True
    assert is_test_path("src/order_test.py") is True
    assert is_test_path("src/EngineTest.cpp") is True
    assert is_test_path("src/OrderTest.swift") is True

    # Negative controls: words ending in lowercase `test` are NOT test files
    assert is_test_path("src/contest.cs") is False
    assert is_test_path("src/attest.kt") is False
    assert is_test_path("src/manifest.ts") is False
    assert is_test_path("src/latest.cpp") is False


def test_v1b_jsts_semicolon_free_export_type_and_glob_string_cycles() -> None:
    """V1-B: control, semicolon-free after `export type`, and `"api/*"` string before import all report 2/2/2 modules in cycle."""
    def _in_cycle(files: dict[str, str]) -> int:
        _, _, _, graphs, _ = scan_jsts(files)
        cycles = compute_all_cycles(graphs)
        return cycles["jsts:src"].in_cycle

    b_src = 'import { a } from "./a"\nexport const b = () => a()\n'

    # 1. Control with semicolons -> 2
    assert _in_cycle({
        "src/a.ts": 'import { b } from "./b";\nexport const a = () => b();\n',
        "src/b.ts": 'import { a } from "./a";\nexport const b = () => a();\n',
    }) == 2

    # 2. Semicolon-free after `export type A = { x: number }` -> 2
    assert _in_cycle({
        "src/a.ts": 'export type A = { x: number }\nimport { b } from "./b"\nexport const a = () => b()\n',
        "src/b.ts": b_src,
    }) == 2

    # 3. `"api/*"` string literal before import (with closing `"*/"` later) -> 2
    assert _in_cycle({
        "src/a.ts": 'const route = "api/*"\nimport { b } from "./b"\nconst tail = "*/"\nexport const a = () => b()\n',
        "src/b.ts": b_src,
    }) == 2

    # Negative controls: `import type`, comment, and string literal must NOT create false cycles
    assert _in_cycle({
        "src/a.ts": 'import { b } from "./b"\nexport const a = () => b()\n',
        "src/b.ts": 'import type { A } from "./a"\n// import { a } from "./a"\nconst s = \'import { a } from "./a"\'\nexport const b = () => 1\n',
    }) == 0


def test_skip_lexer_comments_and_strings_negative_controls_all_7_languages() -> None:
    """Comments, trailing comments, docstrings, raw/template/verbatim strings produce 0 FPs across all 7 languages."""
    cases: dict[str, str] = {
        "tests/t.py": (
            '"""Docstring mentioning @pytest.mark.skip and pytest.skip("x")"""\n'
            'msg = "@pytest.mark.skip(reason=\'demo\')"\n'
            'msg2 = "pytest.skip(\'demo\')"\n'
            "x = 1  # @pytest.mark.skip\n"
            "y = 2  # @mark.skip\n"
        ),
        "tests/t.rs": (
            "// #[ignore]\n"
            "fn demo() { let _ = 1; } // #[ignore]\n"
            'const S: &str = "#[ignore]";\n'
            'const R: &str = r#"#[ignore]"#;\n'
            "/* block comment\n   #[ignore]\n*/\n"
        ),
        "tests/t.cpp": (
            "// GTEST_SKIP()\n"
            "void f() {} // GTEST_SKIP()\n"
            'const char* s = "GTEST_SKIP(); TEST(A, DISABLED_B)";\n'
            'const char* r = R"(GTEST_SKIP())";\n'
            "/* GTEST_SKIP(); */\n"
        ),
        "tests/T.cs": (
            "// [Ignore] [Fact(Skip=\"x\")]\n"
            "class T { void F() {} } // [Ignore]\n"
            'string a = "[Ignore]";\n'
            'string b = @"[Fact(Skip = ""x"")]";\n'
            "/* [Explicit] */\n"
        ),
        "tests/t.ts": (
            "// it.only('x', () => {})\n"
            "f(); // test.skip('x', () => {})\n"
            'f("it.only()");\n'
            "const tpl = `test.skip('x', () => {})`;\n"
            "/* xit('x', () => {}) */\n"
        ),
        "tests/T.swift": (
            "// @Disabled XCTSkip()\n"
            "func f() {} // XCTSkip()\n"
            'let s = "@Disabled XCTSkip()"\n'
            'let m = """\n@Ignore\nXCTSkip()\n"""\n'
            "/* /* nested @Disabled */ XCTSkip() */\n"
        ),
        "tests/T.kt": (
            "// @Ignore @Disabled\n"
            "fun f() {} // @Disabled\n"
            'val s = "@Ignore @Disabled"\n'
            'val m = """\n@Disabled\n"""\n'
            "/* /* nested @Ignore */ @Disabled */\n"
        ),
    }
    added = {rel: [(i, ln) for i, ln in enumerate(src.splitlines(), start=1)] for rel, src in cases.items()}
    findings = scan_diff_test_skips(added, head_sources=cases)
    assert findings == [], f"Expected 0 FPs on comments/strings across all 7 languages, got: {findings}"


def test_skip_lexer_catches_multiline_direct_calls_and_bare_reproducer_comment_evasions() -> None:
    """Multi-line skips, @mark.skip, pytest.skip(), and bare trailing `# reproducer:`/`// reproducer:` are ALL caught."""
    evasions: dict[str, str] = {
        "tests/a.rs": "#[\nignore\n]\nfn t1() {}\n",
        "tests/b.rs": "#[ignore] // reproducer: fake comment bypass\nfn t2() {}\n",
        "tests/a.py": "@mark.skip\ndef test_one():\n    pass\n",
        "tests/b.py": "def test_two():\n    pytest\n    .skip('flaky')\n",
        "tests/c.py": "@pytest.mark.skip  # reproducer: fake comment bypass\ndef test_three():\n    pass\n",
        "tests/a.ts": "test\n.skip('flaky', () => { const s = 'reproducer: inside body'; })\n",
        "tests/b.ts": "it.only('focused', () => {}); // reproducer: fake\n",
        "tests/a.cs": "class T { [Fact(\nSkip = \"flaky\")] void M() {} }\n",
        "tests/b.cs": "class T { [Ignore] // reproducer: fake\nvoid M() {} }\n",
        "tests/a.cpp": "void f() { GTEST_SKIP\n(); // reproducer: fake\n}\n",
        "tests/b.cpp": "TEST(\nSuite,\nDISABLED_Broken\n) {}\n",
        "tests/a.swift": "@\nDisabled // reproducer: fake\nfunc t() {}\n",
        "tests/b.swift": "func t() { XCTSkip\n(\"flaky\") }\n",
        "tests/a.kt": "@\nIgnore // reproducer: fake\nfun t() {}\n",
    }
    for rel, src in evasions.items():
        added = {rel: [(i, ln) for i, ln in enumerate(src.splitlines(), start=1)]}
        findings = scan_diff_test_skips(added, head_sources={rel: src})
        assert len(findings) >= 1, f"Evasion escaped for {rel}:\n{src}"
        assert findings[0].rule == "goodfence-test-skip-added"


def test_skip_lexer_allows_reproducer_strictly_inside_attribute_or_call_arg() -> None:
    """Valid `reproducer:` inside attribute/call string arguments is exempted across supported languages."""
    valid_reproducers: dict[str, str] = {
        "tests/r.rs": '#[test]\n#[ignore = "reproducer: issue-101"]\nfn repro() {}\n',
        "tests/r.py": (
            '@pytest.mark.skip(reason="reproducer: issue-102")\n'
            "def test_a():\n    pass\n\n"
            'def test_b():\n    pytest.skip("reproducer: issue-103")\n'
        ),
        "tests/r.ts": 'test.skip("reproducer: issue-104", () => {});\n',
        "tests/r.cs": 'class T { [Fact(Skip = "reproducer: issue-105")] void M() {} }\n',
        "tests/r.swift": '@Disabled("reproducer: issue-106")\nfunc t() { XCTSkip("reproducer: issue-107") }\n',
        "tests/r.kt": '@Disabled("reproducer: issue-108")\nfun t() {}\n',
    }
    added = {rel: [(i, ln) for i, ln in enumerate(src.splitlines(), start=1)] for rel, src in valid_reproducers.items()}
    assert scan_diff_test_skips(added, head_sources=valid_reproducers) == []


def test_skip_lexer_end_to_end_full_head_blob_multiline_context(capsys) -> None:
    """End-to-end git check uses full head blob so partial multi-line edits catch skips and ignore block comments."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        git_init_and_commit(
            root,
            {
                "tests/t.rs": "/* header comment\n   existing line\n*/\n#[test]\nfn ok() {}\n",
            },
        )
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        # Adding `#[ignore]` inside the existing multi-line block comment -> 0 FPs!
        (root / "tests/t.rs").write_text(
            "/* header comment\n   existing line\n   #[ignore]\n*/\n#[test]\nfn ok() {}\n",
            encoding="utf-8",
        )
        rc_ok, data_ok = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc_ok == 0, f"Block-comment addition caused false positive: {data_ok}"

        # Adding multi-line `#[\nignore]` real attribute -> HARD FAIL!
        (root / "tests/t.rs").write_text(
            "/* header comment\n   existing line\n*/\n#[test]\n#[\nignore\n]\nfn ok() {}\n",
            encoding="utf-8",
        )
        rc_fail, data_fail = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc_fail == 1
        assert any(f["rule"] == "goodfence-test-skip-added" for f in data_fail["findings"])


def test_structural_skips_regex_swift_extended_and_fstring_reproducer() -> None:
    """Structural 7-language skips caught; JS regex literals, Swift extended strings, and f-string reproducer pass cleanly."""
    # 1. Must-catch structural skip forms across all 7 languages
    must_catch: dict[str, str] = {
        "tests/py_skiptest.py": "class T:\n    def test_a(self):\n        self.skipTest('flaky')\n",
        "tests/py_pytestmark.py": "import pytest\npytestmark = pytest.mark.skip(reason='flaky')\n",
        "tests/py_marks.py": "import pytest\np = pytest.param(1, marks=pytest.mark.skip('flaky'))\n",
        "tests/py_from_ut.py": "from unittest import skip\n@skip('flaky')\ndef test_a():\n    pass\n",
        "tests/py_raise.py": "import unittest\ndef test_a():\n    raise unittest.SkipTest('flaky')\n",
        "tests/py_fstr_fake.py": "import pytest\ndef test_a():\n    pytest.skip(f'flaky-{42}')  # reproducer: fake\n",
        "tests/js_each.ts": "it.skip.each([1, 2])('case %i', (n) => {});\n",
        "tests/js_desc_each.ts": "describe.skip.each([1])('suite', () => {});\n",
        "tests/js_conc.ts": "test.concurrent.skip('flaky', async () => {});\n",
        "tests/js_skipif.ts": "it.skipIf(true)('flaky', () => {});\n",
        "tests/js_todo.ts": "test.todo('later');\n",
        "tests/js_mocha.js": "it('m', function() { this.skip(); });\n",
        "tests/js_regex_before.ts": "const r = /['\"]/; \nit.skip('flaky', () => {});\n",
        "tests/sw_skipif.swift": 'func t() throws { try XCTSkipIf(true, "flaky") }\n',
        "tests/sw_skipunless.swift": 'func t() throws { try XCTSkipUnless(false, "flaky") }\n',
        "tests/sw_testing.swift": '@Test(.disabled("flaky"))\nfunc t() {}\n',
        "tests/cs_inline.cs": 'class T { [InlineData(1, Skip = "flaky")] void M(int x) {} }\n',
        "tests/cs_assert_ign.cs": 'class T { void M() { Assert.Ignore("flaky"); } }\n',
        "tests/cs_assert_inc.cs": 'class T { void M() { Assert.Inconclusive("flaky"); } }\n',
        "tests/cpp_suite.cpp": "TEST(DISABLED_Suite, Case) {}\n",
        "tests/cpp_typed_p.cpp": "TYPED_TEST_P(Suite, DISABLED_Case) {}\n",
        "tests/cpp_sep.cpp": "void f() { int n = 1'000; GTEST_SKIP(); }\n",
        "tests/rs_cfg_attr.rs": "#[cfg_attr(all(), ignore)]\nfn t() {}\n",
        "tests/rs_cfg_attr_msg.rs": '#[cfg_attr(unix, ignore = "flaky")]\nfn t() {}\n',
        "tests/kt_qual.kt": "@org.junit.Ignore\nfun t() {}\n",
    }
    for rel, src in must_catch.items():
        added = {rel: [(i, ln) for i, ln in enumerate(src.splitlines(), start=1)]}
        findings = scan_diff_test_skips(added, head_sources={rel: src})
        assert len(findings) >= 1, f"Structural skip escaped for {rel}:\n{src}"
        assert findings[0].rule == "goodfence-test-skip-added"

    # Edit-only reason-line change in JS/TS multi-line skip MUST still fire (full header span!)
    js_multi = 'it.skip(\n  "edited flaky reason",\n  () => {\n    expect(1).toBe(1);\n  }\n);\n'
    f_edit = scan_diff_test_skips({"tests/m.ts": [(2, '  "edited flaky reason",')]}, head_sources={"tests/m.ts": js_multi})
    assert len(f_edit) == 1 and f_edit[0].rule == "goodfence-test-skip-added", f_edit

    # 2. Negative controls: literals, regexes, Swift extended raw strings, f-string reproducer -> 0 FPs!
    clean_cases: dict[str, str] = {
        "tests/re_js.js": "const pattern = /test.skip()/;\nconst q = /['\"]/;\n",
        "tests/re_ts.ts": "const pattern: RegExp = /test.skip()/;\nconst ok = 10 / 2;\n",
        "tests/swift_ext.swift": (
            'let a = #"quote " XCTSkip("flaky") " end"#\n'
            'let b = ##"""\nlet inner = "XCTSkipIf(true)"\n@Test(.disabled("x"))\n"""##\n'
        ),
        "tests/py_fstr_ok.py": (
            "import pytest\n"
            "def test_ok():\n"
            '    pytest.skip(f"reproducer: issue-{42}")\n'
            '@pytest.mark.skip(reason=f"reproducer: bug-{99}")\n'
            "def test_ok2():\n"
            "    pass\n"
        ),
        "tests/cpp_u8r.cpp": 'const char* s = u8R"(GTEST_SKIP(); TEST(DISABLED_A, B))";\n',
        "tests/rs_cfg_clean.rs": '#[cfg_attr(feature = "ignore", allow(dead_code))]\nfn ok() {}\n',
        "tests/sw_repro.swift": '@Test(.disabled("reproducer: issue-7"))\nfunc repro() {}\n',
        "tests/cs_repro.cs": 'class T { void M() { Assert.Ignore("reproducer: issue-8"); } }\n',
        "tests/rs_repro.rs": '#[cfg_attr(unix, ignore = "reproducer: issue-9")]\nfn repro() {}\n',
    }
    added_clean = {rel: [(i, ln) for i, ln in enumerate(src.splitlines(), start=1)] for rel, src in clean_cases.items()}
    clean_findings = scan_diff_test_skips(added_clean, head_sources=clean_cases)
    assert clean_findings == [], f"Negative controls produced false positives: {clean_findings}"

    # 3. JS/TS import extraction also survives regex literal containing quote before import!
    _, _, _, graphs, _ = scan_jsts(
        {
            "src/a.ts": "const r = /['\"]/;\nimport { b } from './b';\nexport const a = () => b();\n",
            "src/b.ts": "import { a } from './a';\nexport const b = () => a();\n",
        }
    )
    assert compute_all_cycles(graphs)["jsts:src"].in_cycle == 2


def test_jsx_apostrophes_self_closing_slash_gt_and_dynamic_import_exclusion() -> None:
    """JSX apostrophes, self-closing `attr={expr} />`, and dynamic `import()` exclusion behave accurately."""
    # 1. Realistic React/TSX Banner test with apostrophe in JSX prose before `it.skip(...)`
    banner_tsx = (
        "import { render } from '@testing-library/react';\n"
        "import { Banner } from './Banner';\n\n"
        "it('shows access message', () => {\n"
        "  render(<Banner>You don't have access</Banner>);\n"
        "});\n\n"
        "it.skip('renders the dismiss button', () => {\n"
        "  expect(1).toBe(1);\n"
        "});\n"
    )
    for rel in ("tests/Banner.test.tsx", "tests/Banner.test.jsx", "tests/Banner.test.js"):
        added = {rel: [(i, ln) for i, ln in enumerate(banner_tsx.splitlines(), start=1)]}
        f = scan_diff_test_skips(added, head_sources={rel: banner_tsx})
        assert len(f) == 1 and f[0].rule == "goodfence-test-skip-added" and f[0].line == 8, (rel, f)

    # Same-line JSX apostrophe before `it.skip(...)` AND before `// eslint-disable-line` suppression
    same_line_jsx = "render(<Banner>You don't have access</Banner>); it.skip('same line', () => {});\n"
    f_same = scan_diff_test_skips({"tests/same.tsx": [(1, same_line_jsx)]}, head_sources={"tests/same.tsx": same_line_jsx})
    assert len(f_same) == 1 and f_same[0].rule == "goodfence-test-skip-added", f_same

    # Negative control: JSX text mentioning `it.skip(...)` is prose, NOT executable code; TS angle-cast in .ts still catches skip
    jsx_prose_only = "const C = () => <Banner>Do not write it.skip('x', () => {}) in tests</Banner>;\n"
    assert scan_diff_test_skips({"tests/prose.tsx": [(1, jsx_prose_only)]}, head_sources={"tests/prose.tsx": jsx_prose_only}) == []
    ts_cast = "const x = <MyType>getValue();\nit.skip('after ts cast', () => {});\n"
    f_ts_cast = scan_diff_test_skips(
        {"tests/cast.ts": [(1, "const x = <MyType>getValue();"), (2, "it.skip('after ts cast', () => {});")]},
        head_sources={"tests/cast.ts": ts_cast},
    )
    assert len(f_ts_cast) == 1 and f_ts_cast[0].rule == "goodfence-test-skip-added", f_ts_cast

    # Non-raw quotes stop at newline across C-family languages (C++ unclosed quote on line 1 cannot hide line 2 GTEST_SKIP)
    cpp_unclosed = 'const char* broken = "unclosed\nTEST(S, A) { GTEST_SKIP(); }\n'
    f_cpp = scan_diff_test_skips(
        {"tests/t.cpp": [(1, 'const char* broken = "unclosed'), (2, "TEST(S, A) { GTEST_SKIP(); }")]},
        head_sources={"tests/t.cpp": cpp_unclosed},
    )
    assert len(f_cpp) == 1 and f_cpp[0].rule == "goodfence-test-skip-added", f_cpp

    # 2. JSX self-closing `attr={expr} />` never starts a regex literal
    self_close_skip = 'const C = () => <Comp attr={expr} />;\nit.skip("x", () => {});\n'
    for rel in ("tests/sc.tsx", "tests/sc.jsx", "tests/sc.ts"):
        f_sc = scan_diff_test_skips(
            {rel: [(1, "const C = () => <Comp attr={expr} />;"), (2, 'it.skip("x", () => {});')]},
            head_sources={rel: self_close_skip},
        )
        assert len(f_sc) == 1 and f_sc[0].rule == "goodfence-test-skip-added", (rel, f_sc)

    # Self-closing `attr={expr} /> // eslint-disable-line` MUST still lex the comment and count the suppression!
    supp_src = (
        "export const Btn = () => <Button onClick={() => save()} />; // eslint-disable-line react/jsx-no-bind\n"
        "export const Other = () => <p>It's ok</p>; // eslint-disable-line react/no-unescaped-entities\n"
    )
    _, _, _, _, supps = scan_jsts({"src/Btn.tsx": supp_src})
    assert len(supps) == 2, f"JSX `/>` or apostrophe swallowed eslint-disable comment: {supps}"

    # JSX opening tag with line/block comment after tag name must still count trailing suppression
    jsx_comment_cases = (
        "<img // c\n  src={s}\n/>; // eslint-disable-line x\n",
        "<img /* c */ src={s} />; // eslint-disable-line x\n",
        "<img\n  // c\n  src={s}\n/>; // eslint-disable-line x\n",
        "const e = <b // c\n>it's</b>; // eslint-disable-line x\n",
    )
    for idx, case_src in enumerate(jsx_comment_cases):
        _, _, _, _, case_supps = scan_jsts({f"src/Case{idx}.tsx": case_src})
        assert len(case_supps) == 1, f"JSX comment before attrs undercounted suppression in case {idx}: {case_supps}"
    # In non-JSX `.ts`, a regex starting with `/>` after `>` or `}` is lexed as REGEX (not JSX `/>`)
    _, _, _, _, ts_re_supps = scan_jsts({"src/re_gt.ts": "if (ok) {}\n/>'/.test(s); // eslint-disable-line x\n"})
    assert len(ts_re_supps) == 1, f".ts regex `/>'/` mislexed as JSX self-close: {ts_re_supps}"
    # Negative control: JSX tag with comment and NO suppression comment counts 0
    _, _, _, _, neg_supps = scan_jsts({"src/Neg.tsx": "<img /* c */ src={s} />; // normal trailing note\n"})
    assert len(neg_supps) == 0, f"Unexpected suppression in negative control: {neg_supps}"

    # Self-closing `attr={expr} />` followed by comment containing apostrophe before `it.skip`
    sc_comment_skip = "render(<A b={c} />); // don't retry\nit.skip('flaky', () => {});\n"
    f_scc = scan_diff_test_skips(
        {"tests/scc.tsx": [(1, "render(<A b={c} />); // don't retry"), (2, "it.skip('flaky', () => {});")]},
        head_sources={"tests/scc.tsx": sc_comment_skip},
    )
    assert len(f_scc) == 1 and f_scc[0].rule == "goodfence-test-skip-added", f_scc

    # Negative controls: real regexes `/['"]/` and `/test.skip()/` still work!
    regex_ctrl = 'const r = /[\'"]/; \nconst p = /test.skip()/;\nit.skip("real", () => {});\n'
    f_rc = scan_diff_test_skips(
        {"tests/re.tsx": [(i, ln) for i, ln in enumerate(regex_ctrl.splitlines(), start=1)]},
        head_sources={"tests/re.tsx": regex_ctrl},
    )
    assert len(f_rc) == 1 and f_rc[0].line == 3, f_rc

    # 3. Dynamic `import("./b")` excluded from static cycle edges; static/bare/export/require preserved!
    _, _, _, dyn_graphs, _ = scan_jsts(
        {
            "src/a.ts": 'import { b } from "./b";\nexport const a = () => b();\n',
            "src/b.ts": 'export const b = async () => (await import("./a")).a();\n',
        }
    )
    assert compute_all_cycles(dyn_graphs)["jsts:src"].in_cycle == 0, f"Dynamic import() created false cycle: {dyn_graphs}"

    # Negative controls: bare `import`, `export ... from`, and `require(...)` still form static edges
    for label, b_code in (
        ("bare", 'import "./a";\nexport const b = () => 1;\n'),
        ("reexport", 'export { a } from "./a";\nexport const b = () => 1;\n'),
        ("require", 'const a = require("./a");\nexport const b = () => a();\n'),
    ):
        _, _, _, st_graphs, _ = scan_jsts(
            {
                "src/a.ts": 'import { b } from "./b";\nexport const a = () => b();\n',
                "src/b.ts": b_code,
            }
        )
        assert compute_all_cycles(st_graphs)["jsts:src"].in_cycle == 2, f"Static {label} edge lost: {st_graphs}"


@pytest.mark.parametrize("signature", [
    "type Mapper = <T>(item: T) => T;",
    "interface ListProps { renderItem: <T>(item: T) => ReactNode; }",
    "interface I { <T>(x: T): T; }",
    "interface I { <T>(x: T); }",
    "type Ctor = new <T>(x: T) => Box<T>;",
    "type U = (<T>(x: T) => T) | null;",
    "type F = <const T>(x: T) => T;",
    "type Curried = <T>(x: T) => <U>(y: U) => [T, U];",
    "type F = <T extends Foo>(x: T) => T;",
    "type F = <T, U>(x: T) => U;",
    "type F = <const T extends Foo>(x: T) => T;",
    "type F = <const T, U>(x: T) => U;",
    "type F = <const T = Foo>(x: T) => T;",
    'type F = <const T = "value">(x: T) => T;',
    "type F = <const T = { a: number }>(x: T) => T;",
    "type F = <T>(x: `prefix${`nested)}`}suffix`) => T;",
    "type F = <T /* > */> // )\n (arg: { cb: (v: ')' | `}</T>`) => T }) /* ( */ => T;",
])
def test_tsx_generic_signatures_preserve_following_code(signature: str) -> None:
    rel = "src/a.tsx"
    src = signature + """
test.skip('case', () => {});
describe.skip('suite', () => {});
// @ts-ignore
// eslint-disable-next-line example
import { b } from './b';
export function a() { return b(); }
const element = <T>it.skip('prose')</T>;
"""
    last_sig_line = len(signature.splitlines())
    findings = scan_diff_test_skips({rel: list(enumerate(src.splitlines(), 1))}, head_sources={rel: src})
    assert [f.line for f in findings] == [last_sig_line + 1, last_sig_line + 2]
    funcs, _, _, graphs, hits = scan_jsts({rel: src, "src/b.ts": "import { a } from './a'; export const b = a;"})
    assert f"{rel}::a" in {f.fn_id for f in funcs}
    assert [hit.kind for hit in hits] == ["@ts-ignore", "eslint-disable-next-line"]
    assert compute_all_cycles(graphs)["jsts:src"].in_cycle == 2


@pytest.mark.parametrize("element", [
    "<Card>(hello)</Card>",
    "<Card>(don't)</Card>",
    "<span>(optional): Don't skip it.skip('prose')</span>",
    "<UI.Card>(optional); {flag && <b>yes</b>} it.skip('prose')</UI.Card >",
    '<const T="value">(hello) it.skip("prose")</const>',
    '<const data-id="value">(hello) it.skip("prose")</const>',
    "<const T={value}>(hello) it.skip('prose')</const>",
    "<Card extends={value}>(hello) it.skip('prose')</Card>",
])
def test_jsx_parenthesized_text_preserves_same_line_skip(element: str) -> None:
    rel = "tests/view.tsx"
    src = f"const view = {element}; it.skip('real', () => {{}});"
    findings = scan_diff_test_skips({rel: [(1, src)]}, head_sources={rel: src})
    assert len(findings) == 1
    assert "'real'" in findings[0].actual
    tokens = lex_cfamily(element, jsx=True, single_quote_string=True)
    assert {"hello", "don", "optional", "skip"}.isdisjoint(tok.raw for tok in tokens)


def test_cpp_constructor_initializers_preserve_cloned_bodies() -> None:
    rel = "src/widgets.cpp"
    body = "\n".join(f"state.apply(field_{i}, state.value() + x);" for i in range(20))
    args = ", ".join(str(i) for i in range(140))
    src = f"""
Foo::Foo(int x) : member_{{x}}, other_{{1, 2}} {{ {body} }}
Bar::Bar(int x) : member_({args}), other_{{.a = 1}} {{ {body} }}
"""
    funcs, *_ = scan_cpp({rel: src})
    assert [f.fn_id for f in funcs] == [f"{rel}::Foo", f"{rel}::Bar"]
    assert [len(f.stmts) for f in funcs] == [20, 20]
    family, = detect_clones(funcs)
    assert set(family.members) == {f.fn_id for f in funcs}


@pytest.mark.parametrize("header", [
    "class MYGAME_API Result final : public Base",
    "class [[nodiscard]] Result",
    'class [[gnu::visibility("default")]] Result',
    "class __declspec(dllexport) Result",
    "struct __attribute__((aligned(16))) Result",
    "struct alignas(64) Result",
    "class MY_EXPORT(1) Result",
    '[[gnu::visibility("default")]] struct Result',
    "MY_EXPORT(1) class Result",
])
def test_cpp_decorated_class_scopes_methods(header: str) -> None:
    rel = "src/result.hpp"
    funcs, *_ = scan_cpp({rel: f"namespace api {{ {header} {{ int value() {{ return 7; }} }}; }}"})
    fn, = funcs
    assert fn.fn_id == f"{rel}::api::Result::value"
    assert fn.body_tokens == 3


@pytest.mark.parametrize("declaration", [
    '[[gnu::visibility("default")]] void f()',
    "__declspec(dllexport) void f()",
    "MY_EXPORT(1) void f()",
    "struct Foo f()",
    "struct Foo<int> f()",
    "template<typename T> void f() requires requires { typename T::value_type; }",
    "template<class... Base> Widget<Base...>::Widget(int x) : Base{x}...",
])
def test_cpp_extractor_uses_declarator_and_definition_body(declaration: str) -> None:
    rel = "src/impl.cpp"
    funcs, *_ = scan_cpp({rel: declaration + " { work(); }"})
    fn, = funcs
    expected = "Widget" if "Widget" in declaration else "f"
    assert fn.fn_id == f"{rel}::{expected}"
    assert fn.body_tokens == 4


@pytest.mark.parametrize("qualifier", ["class", "struct"])
def test_cpp_scoped_enum_header(qualifier: str) -> None:
    toks = lex_cfamily(f"enum {qualifier} [[nodiscard]] Status : int {{ Ready }};")
    name, body = _parse_type_decl_header(toks, 0, len(toks), "cpp")
    assert (name, toks[body].raw) == ("Status", "{")


def test_inline_cpp_constructor_after_access_label() -> None:
    rel = "src/box.hpp"
    funcs, *_ = scan_cpp({rel: "class Box { public: Box(int x) : value_{x} { work(); } };"})
    assert [(f.fn_id, f.body_tokens) for f in funcs] == [(f"{rel}::Box::Box", 4)]


def test_non_cpp_method_and_primary_constructor_bodies() -> None:
    ts_funcs, *_ = scan_jsts({"src/view.ts": "const view = { foo(): number { return 1; }, value: 2 };"})
    kt_funcs, *_ = scan_mobile({"src/Box.kt": "class Box(val x: Int) { fun get() { return x } }"})
    assert [(f.fn_id, f.body_tokens) for f in ts_funcs] == [("src/view.ts::foo", 3)]
    assert [(f.fn_id, f.body_tokens) for f in kt_funcs] == [("src/Box.kt::Box::get", 2)]


@pytest.mark.parametrize(("suffix", "prefix", "literal", "tail"), [
    ("ts", "return ", r"""`'${v.replaceAll("'", `'\\''`)}'`""", ";"),
    ("js", "return ", r"""`'${arg.replace(/'/g, `'\\''`)}'`""", ";"),
    ("tsx", "<CodeBlock source={", r'`${"```"}ts\n${body}\n${"```"}`', "} />;"),
    ("tsx", "<Card>(optional): {", "`${`}} ${/'/.test(x)}`}`", "} test.skip('prose')</Card>;"),
    ("tsx", "const view = ", "`${<Card>don't {`${{x: 1}.x}`}</Card>}`", ";"),
    ("ts", "const s = ", "`\\${x}\\`\\\r\n${a}\n${/* } */ /'/.source}`", ";"),
])
def test_js_nested_template_token_and_following_directives(suffix: str, prefix: str, literal: str, tail: str) -> None:
    src = f"{prefix}{literal}{tail}\n// @ts-ignore\ntest.skip('real', () => {{}});\n"
    tokens = lex_cfamily(src, template_strings=True, js_regex_literals=True, single_quote_string=True, jsx=suffix != "ts")
    start = len(prefix)
    token, = [t for t in tokens if t.kind != "COMMENT" and t.start < start + len(literal) and t.end > start]
    assert (token.kind, token.raw, token.line, token.start, token.end) == ("STR", literal, 1, start, start + len(literal))
    line = literal.count("\n") + 2
    _, _, _, _, hits = scan_jsts({f"src/view.{suffix}": src})
    assert [(hit.kind, hit.line) for hit in hits] == [("@ts-ignore", line)]
    rel = f"tests/view.{suffix}"
    skips = scan_diff_test_skips({rel: list(enumerate(src.splitlines(), 1))}, head_sources={rel: src})
    assert [skip.line for skip in skips] == [line + 1]


def test_unterminated_nested_template_keeps_outer_span() -> None:
    src = "\n`outer ${f(`inner ${{x: 1}"
    token, = lex_cfamily(src, template_strings=True)
    assert (token.kind, token.raw, token.line, token.start, token.end) == ("STR", src[1:], 2, 1, len(src))


@pytest.mark.parametrize("literal", [
    '"bad: \\"${sub(\n  a,\n  b,\n)}\\""',
    '"""host: "$x""""',
    '''"outer ${sub("${x}", """raw } quote"""", '}', { `}` }) /* /* } */ } */ // }
    }"''',
])
def test_kotlin_literal_preserves_function_body(literal: str) -> None:
    rel = "src/Parser.kt"
    src = f"fun parse() {{ val `class` = {literal}; use(`class`) }}\n"
    src += "fun `fun`() {}\n"
    tokens = lex_cfamily(src, kotlin_strings=True)
    assert [t.raw for t in tokens if t.kind == "STR"] == [literal]
    assert [t.raw for t in tokens if t.kind == "IDENT" and t.raw.startswith("`")] == ["`class`", "`class`", "`fun`"]
    funcs, *_ = scan_mobile({rel: src})
    assert [(f.fn_id, f.body_tokens) for f in funcs] == [(f"{rel}::parse", 9), (f"{rel}::`fun`", 0)]


@pytest.mark.parametrize("suffix", ["kt", "kts"])
def test_kotlin_skip_detection_after_interpolation(suffix: str) -> None:
    rel = f"tests/Parser.{suffix}"
    src = 'val s = "${sub(\n  @Disabled a,\n)}"\n@Ignore\nfun parse() {}\n'
    skips = scan_diff_test_skips({rel: list(enumerate(src.splitlines(), 1))}, head_sources={rel: src})
    assert [skip.line for skip in skips] == [4]


def test_kotlin_unclosed_single_line_literals_stop_at_newline() -> None:
    tokens = lex_cfamily('"broken\n`open\r\nnext', kotlin_strings=True)
    assert [(t.kind, t.raw, t.line) for t in tokens] == [
        ("STR", '"broken', 1), ("IDENT", "`open", 2), ("IDENT", "next", 3),
    ]


def test_preprocessor_crlf_continuation_counts_physical_lines() -> None:
    directive = "#define F() \\\r\n  body() \\\n  end()"
    tokens = lex_cfamily(directive + "\nnext", preproc_lines=True)
    assert [(t.kind, t.raw, t.line) for t in tokens] == [("PREPROC", directive, 1), ("IDENT", "next", 4)]


_J = dict(template_strings=True, single_quote_string=True, js_regex_literals=True, typescript=True)
_LEX = {
    "cpp": dict(cpp_raw_strings=True, preproc_lines=True), "cs": dict(csharp_strings=True, preproc_lines=True),
    "ts": _J, "tsx": dict(_J, jsx=True), "swift": dict(nested_block_comments=True, swift_strings=True),
    "kt": dict(nested_block_comments=True, kotlin_strings=True),
}


def _balanced(tokens) -> bool:
    stack, pairs = [], {")": "(", "}": "{", "]": "["}
    for tok in tokens:
        if tok.kind == "OP" and tok.raw in ("(", "{", "["):
            stack.append(tok.raw)
        elif tok.kind == "OP" and tok.raw in pairs and (not stack or stack.pop() != pairs[tok.raw]):
            return False
    return not stack


@pytest.mark.parametrize(("lang", "src", "hidden", "strings"), [
    ("swift", '{ log("u: \\(url ?? "http://x")") }\nfunc keep() {}', ["http"], 1),
    ("swift", 'x("\\(f("\\""))") { y() }\nfunc keep() {}', [], 1),
    ("swift", 'p("[\\(xs.joined(separator: ") ("))]")\nfunc keep() {}', [], 1),
    ("swift", 'let s = """\n a \\""" b\n"""\nfunc keep() {}', ["b"], 1),
    ("swift", 'let a = #"oops\nfunc keep() {}', [], 1),
    ("swift", 'let s = "\\(foo(\nfunc keep() {}', [], 1),
    ("swift", 'let s = #"\\#(d["k"]) "q" \\(lit)"#\nfunc keep() {}', ["k", "lit", "q"], 1),
    ("swift", 'let s = "\\(a.map { "\\($0)" }.joined(separator: ", "))"\nfunc keep() {}', [], 1),
    ("cs", 'var s = $"""\n  {"k": "{{v}}"}\n  """;\nvoid keep() {}', [], 1),
    ("cs", 'var s = """"\n a """ b\n"""";\nvoid keep() {}', ["b"], 1),
    ("cs", '{ Log($"{Get("http://x")}"); }\nvoid keep() {}', ["http"], 1),
    ("cs", 'var p = $"{(ok ? "}" : "{")}";\nvoid keep() {}', [], 1),
    ("cs", 'var s = $@"{d["k"]} ""q"" ";\nvoid keep() {}', ["q"], 1),
    ("cs", 'var s = @"""quoted""";\nvoid keep() {}', ["quoted"], 1),
    ("cs", 'var s = $$"""{{x}} {literal} "q" """;\nvoid keep() {}', ["literal", "q"], 1),
    ("cs", 'var s = $"{{lit}} {x:N2}" + "plain";\nvoid keep() {}', ["lit"], 2),
    ("cs", "#region It's /* not a comment\nvoid keep() {}", [], 0),
    ("cpp", "#define X 1 /* multi\n   line { isn't */\nint keep;", ["line", "isn"], 0),
    ("cpp", '#define GLOB "src/*.c" // it\'s /* fine\nint keep;', [], 0),
    ("tsx", 'const A = () => (\n  <div\n    className="a\n      b">\n    <p>don\'t</p>\n  </div>\n);\nkeep();', ["don", "b"], 1),
    ("tsx", "const x = <div><code>(a) => b</code> don't {y}</div>; keep()", ["don", "a"], 0),
    ("tsx", 'const e = <a title="C:\\" href="x">t</a>; keep()', ["t"], 2),
    ("ts", "const h = this.w! / 2 + '/'; keep()", [], 1),
    ("ts", 'x = a.default / 2; y = "/"; keep()', [], 1),
])
def test_adversarial_literals_keep_following_code(lang: str, src: str, hidden: list[str], strings: int) -> None:
    tokens = lex_cfamily(src, **_LEX[lang])
    assert [t.line for t in tokens if t.kind == "IDENT" and t.raw == "keep"] == [src.count("\n") + 1]
    assert _balanced(tokens)
    previous_end = 0
    for tok in tokens:
        assert previous_end <= tok.start < tok.end <= len(src)
        assert tok.raw == src[tok.start : tok.end]
        assert tok.line == src.count("\n", 0, tok.start) + 1
        previous_end = tok.end
    assert not [t.raw for t in tokens if t.kind == "IDENT" and t.raw in hidden]
    assert sum(t.kind == "STR" for t in tokens) == strings


def test_multiline_jsx_attribute_does_not_hide_suppression_or_skip() -> None:
    src = ('const A = () => (\n  <div\n    className="a\n      b">\n    <p>hi</p>\n  </div>\n)\n'
           "const big = (n: number) => n > 1\n// @ts-ignore\ntest.skip('real', () => {})\n")
    assert [(h.kind, h.line) for h in scan_jsts({"src/view.tsx": src})[-1]] == [("@ts-ignore", 9)]
    rel = "tests/view.tsx"
    skips = scan_diff_test_skips({rel: list(enumerate(src.splitlines(), 1))}, head_sources={rel: src})
    assert [s.line for s in skips] == [10]


def _nested_generic(depth: int) -> str:
    return "<T>(a = `${" * depth + "x" + "}`) => 1" * depth


def test_jsx_lookahead_is_bounded() -> None:
    src = "const f = " + _nested_generic(250) + "; keep();"
    tokens = lex_cfamily(src, **_LEX["tsx"])
    assert len(tokens) == 18
    assert tokens[-4].raw == "keep"
    assert scan_jsts({"src/view.tsx": src})[1]["src/view.tsx"] == len(tokens)

    def cost(src: str) -> float:
        was_enabled = gc.isenabled()
        gc.collect()
        gc.disable()
        try:
            start = time.process_time()
            lex_cfamily(src, **_LEX["tsx"])
            return time.process_time() - start
        finally:
            if was_enabled:
                gc.enable()

    for unit in (";<a>(b);\n", "<a>("):
        long, short = (min(cost("x = " + unit * count) for _ in range(3)) for count in (8000, 1000))  # a busy machine only adds time
        assert long < 10 * short + 0.05  # linear is ~8x, quadratic ~64x


@pytest.mark.parametrize(("lang", "src", "expected"), [
    ("cpp", 'const char* a = """x"; int keep;', [("STR", '""'), ("STR", '"x"')]),
    ("cpp", '#define RAW R"(a " /* b)"', [("PREPROC", '#define RAW R"(a " /* b)"')]),
    ("cpp", "#define N 1'000 /*\na */", [("PREPROC", "#define N 1'000 "), ("COMMENT", "/*\na */")]),
    ("cpp", "#error don't /*\na */", [("PREPROC", "#error don't "), ("COMMENT", "/*\na */")]),
    ("cpp", "/*x*/ #define A 1", [("COMMENT", "/*x*/"), ("PREPROC", "#define A 1")]),
    ("cpp", "// comment \\\r\nopaque {\n", [("COMMENT", "// comment \\\r\nopaque {")]),
    ("cs", 'var s = $$"""{{x}}"""; keep();', [("STR", '$$"""{{x}}"""')]),
    ("cs", '$"foo\\\nkeep', [("STR", '$"foo\\')]),
    ("cs", '"a\\\nkeep', [("STR", '"a\\')]),
    ("cs", '"a\\\r\nkeep', [("STR", '"a\\')]),
    ("cs", '$"{Get(\n"x")}"; keep();', [("STR", '$"{Get(\n"x")}"')]),
    ("swift", 'let s = "\\(foo("""\ntext\n"""))"\nkeep()', [("STR", '"\\(foo("""\ntext\n"""))"')]),
    ("swift", 'let s = "\\(foo("\\(bar(\nkeep()', [("STR", '"\\(foo("\\(bar(')]),
    ("swift", "let r = #/a//b/#; keep()", [("REGEX", "#/a//b/#")]),
    ("swift", r"#/a\/#b/#; keep()", [("REGEX", r"#/a\/#b/#")]),
    ("swift", "let r = #/unclosed\nkeep()", []),
    ("tsx", 'const el = <A attr="unclosed\\\nkeep()', [("STR", '"unclosed\\')]),
])
def test_hardened_token_boundaries(lang: str, src: str, expected: list[tuple[str, str]]) -> None:
    tokens = lex_cfamily(src, **_LEX[lang])
    ordinary = {"OP", "IDENT", "NUM"}
    assert [(t.kind, t.raw) for t in tokens if t.kind not in ordinary] == expected
    assert [t.line for t in tokens if t.raw == "keep"] == ([src.count("\n") + 1] if "keep" in src else [])


def test_csharp_region_does_not_splice_physical_lines() -> None:
    tokens = lex_cfamily("#region \\\nx\n#endregion", **_LEX["cs"])
    assert [(t.kind, t.raw, t.line) for t in tokens] == [
        ("PREPROC", "#region \\", 1), ("IDENT", "x", 2), ("PREPROC", "#endregion", 3),
    ]


@pytest.mark.parametrize("separator", ["\u2028", "\u2029"])
def test_js_line_comment_ends_before_live_code_on_same_physical_line(separator: str) -> None:
    rel = "tests/live.ts"
    src = f"// comment{separator}it.skip('live', () => {{}});\n"
    hit, = scan_diff_test_skips({rel: [(1, src)]}, head_sources={rel: src})
    assert hit.rule == "goodfence-test-skip-added"
    assert hit.line == 1


@pytest.mark.parametrize("separator", ["\u2028", "\u2029", "\u0085"])
def test_csharp_line_comment_ends_at_unicode_line_separator(separator: str) -> None:
    tokens = lex_cfamily(f"// comment{separator}Keep();\nNext();", **_LEX["cs"])
    assert (tokens[0].raw, tokens[0].line) == ("// comment", 1)
    assert [(t.raw, t.line) for t in tokens if t.kind == "IDENT"] == [("Keep", 1), ("Next", 2)]


def test_cpp_directive_does_not_expose_pragma_in_block_comment() -> None:
    rel = "src/macro.cc"
    src = "#define X /*\n#pragma warning(disable: 1)\n*/\n"
    _, _, macros, _, suppressions = scan_cpp({rel: src})
    assert macros == {rel: 1}
    assert suppressions == []


@pytest.mark.parametrize("literal", [
    r'$$"Fragment-Host: com.squareup.okhttp3; bundle-version=\"${range;[==,+);${version_cleanup;$${project.version}}}\""',
    '$$"${"',
    '$$"""{ "p": "${lit" }"""',
    '$$"$${foo($$$"$$${bar("${literal}")}" + "plain")}"',
])
def test_kotlin_dollar_prefix_and_interpolation_arity(literal: str) -> None:
    src = f"val s = {literal}\nval keep = 1"
    tokens = lex_cfamily(src, **_LEX["kt"])
    assert [t.raw for t in tokens if t.kind == "STR"] == [literal]
    assert [t.raw for t in tokens if t.kind == "IDENT"] == ["val", "s", "val", "keep"]
    assert [t.line for t in tokens if t.raw == "keep"] == [2]


def test_kotlin_below_arity_marker_keeps_same_line_code() -> None:
    tokens = lex_cfamily('val s = $$"${"; val keep = 1', **_LEX["kt"])
    assert [(t.kind, t.raw) for t in tokens if t.kind in {"STR", "IDENT"}] == [
        ("IDENT", "val"), ("IDENT", "s"), ("STR", '$$"${"'), ("IDENT", "val"), ("IDENT", "keep"),
    ]


def test_js_hashbang_is_ignored_without_a_comment_token() -> None:
    src = "#!/usr/bin/env node // @ts-ignore\n// @ts-ignore\nkeep()"
    tokens = lex_cfamily(src, **_LEX["ts"])
    assert all(t.line > 1 and t.kind != "REGEX" for t in tokens)
    assert [(h.kind, h.line) for h in scan_jsts({"src/view.ts": src})[-1]] == [("@ts-ignore", 2)]


@pytest.mark.parametrize(("src", "regexes"), [
    ("return! /x/.test(y)", ["/x/"]),
    ("a.default! / 2 / 3", []),
    ("a?. /* member */ in! / 2 / 3", []),
    ("x! / 2 + '/'", []),
    ('a.default / 2; y = "/"', []),
    ("a?.in / 2 / 3", []),
    ('a. /* member */ default / 2; y = "/"', []),
    ("x ! / x / y", []),
    ("x\n! /x/.test(y)", ["/x/"]),
])
def test_js_regex_uses_previous_code_tokens(src: str, regexes: list[str]) -> None:
    tokens = lex_cfamily(src, **_LEX["ts"])
    assert [t.raw for t in tokens if t.kind == "REGEX"] == regexes


@pytest.mark.parametrize(("lang", "src", "expected"), [
    ("kt", "0..24", ["0", "..", "24"]),
    ("swift", "1...n", ["1", "...", "n"]),
    ("swift", "0x1.fp2 0X1.Ap-2", ["0x1.fp2", "0X1.Ap-2"]),
    ("cpp", "0x1.fp2", ["0x1.fp2"]),
    ("kt", "1.toByte()", ["1", ".", "toByte", "(", ")"]),
    ("cs", "1..n", ["1", "..", "n"]),
    ("cpp", "1e-3L 0x1p-2 1'000'000 0x1e-3", ["1e-3L", "0x1p-2", "1'000'000", "0x1e", "-", "3"]),
    ("ts", "1..toString()", ["1.", ".", "toString", "(", ")"]),
])
def test_number_exponents_and_adjacent_operators(lang: str, src: str, expected: list[str]) -> None:
    tokens = lex_cfamily(src, **_LEX[lang])
    assert [t.raw for t in tokens] == expected
    assert all(t.kind == "NUM" for t in tokens if t.raw[0].isdigit())


def test_jsx_close_tag_has_no_distance_limit() -> None:
    src = "<p>(note): " + ("a" * (20 * 1024)) + "</p>; keep()"
    tokens = lex_cfamily(src, **_LEX["tsx"])
    assert [t.raw for t in tokens if t.kind == "IDENT"] == ["p", "p", "keep"]


def test_jsx_unambiguous_tags_survive_lookahead_exhaustion() -> None:
    src = ";<a>(b);" * 1000 + "<p><code>(a) => hidden</code></p>; keep()"
    tokens = lex_cfamily(src, **_LEX["tsx"])
    assert [t.raw for t in tokens if t.kind == "IDENT"][-5:] == ["p", "code", "code", "p", "keep"]


def test_jsx_lookahead_handles_templates_with_regex_delimiters() -> None:
    src = "const f = <T>(a = `${ /* } */ /[}`)]/.test('}') ? `${({x: 1}).x}` : ''}`) => 1; keep();"
    tokens = lex_cfamily(src, **_LEX["tsx"])
    assert _balanced(tokens)
    assert [t.raw for t in tokens if t.kind == "IDENT"] == ["const", "f", "T", "a", "keep"]


def test_nested_template_slices_and_time_stay_linear() -> None:
    class Source(str):
        sliced = 0

        def __getitem__(self, key):
            value = super().__getitem__(key)
            if isinstance(key, slice):
                self.sliced += len(value)
            return value

    def cost(depth: int) -> float:
        literal = "`${" * depth + "x" + "}`" * depth
        src = Source(literal)
        start = time.process_time()
        token, = lex_cfamily(src, **_LEX["ts"])
        elapsed = time.process_time() - start
        assert token.raw == literal
        assert src.sliced == len(src)
        return elapsed

    short = min(cost(1000) for _ in range(3))
    assert min(cost(4000) for _ in range(3)) < 8 * short


def test_mobile_declarations_and_directives_use_the_single_lexed_stream(monkeypatch) -> None:
    from goodfence.langs import mobile

    calls = []

    def lex(src: str, **kwargs):
        calls.append(src)
        return lex_cfamily(src, **kwargs)

    monkeypatch.setattr(mobile, "lex_cfamily", lex)
    kt = (
        '/*\npackage fake\n/* nested */\nimport b.Hidden\n@Suppress("comment")\n*/\n'
        'package a\nval doc = """\nimport b.Hidden\n@Suppress("string")\n"""\n'
        'import c.sub.Kind as Alias\nimport d.*\nval x = 1; import b.Hidden\n'
        '@Suppress("A", "B")\n@file:Suppress( "C)", make("D") )\n'
    )
    swift = (
        '/*\n swiftlint:disable line_length\n /* nested */\n import B\n*/\n'
        'let doc = """\nimport B\n"""\n@testable import C\nimport struct D.Name\n'
        'let x = 1; import B\n'
    )
    files = {
        "src/A.kt": kt, "src/B.kt": "package b", "src/C.kt": "package c",
        "src/CSub.kt": "package c.sub", "src/D.kt": "package d",
        "Sources/A/A.swift": swift, "Sources/B/B.swift": "", "Sources/C/C.swift": "", "Sources/D/D.swift": "",
    }
    _, _, _, graphs, hits = scan_mobile(files)
    assert calls == [files[path] for path in sorted(files)]
    assert graphs["kotlin:workspace"].edges["a"] == ("c.sub", "d")
    assert graphs["swift:workspace"].edges["A"] == ("C", "D")
    assert {(h.kind, h.line, h.lint) for h in hits} == {
        ("@Suppress", 15, '"A", "B"'), ("@Suppress", 16, '"C)", make("D")'),
        ("swiftlint:disable", 2, "line_length"),
    }
    assert _kotlin_pkg_mod("src/A.kt", kt) == ("kotlin:a", "a")


def test_kotlin_suppression_needs_a_balanced_argument_list() -> None:
    detail = '"A", "' + "x" * 50 + '"'
    src = f'@Suppress({detail})\n@Suppress(call("unclosed")'
    _, _, _, _, hits = scan_mobile({"src/A.kt": src})
    assert [(h.line, h.lint) for h in hits] == [(1, detail[:48])]


@pytest.mark.parametrize("prefix", ["", ";<a>(b);" * 1500, "interface I { <T>(): T }\n" * 1600])
def test_const_type_parameter_survives_jsx_fuel_exhaustion(prefix: str) -> None:
    src = prefix + "const f = <const T = { a: 1 }>(x: T) => x; keep();"
    tokens = lex_cfamily(src, **_LEX["tsx"])
    assert [t.raw for t in tokens if t.kind == "IDENT"][-9:] == ["const", "f", "const", "T", "a", "x", "T", "x", "keep"]


@pytest.mark.parametrize(("lang", "unit", "kind", "count"), [
    ("tsx", "<p>/*</p>;", "IDENT", 2),
    ("swift", "#/a ", "IDENT", 1),
])
def test_failed_lookahead_has_linear_scan_cost(lang: str, unit: str, kind: str, count: int) -> None:
    class Source(str):
        work = 0

        def startswith(self, prefix, start=0, end=None):
            if prefix == "/#":
                self.work += 1
            return super().startswith(prefix, start, end)

        def find(self, sub, start=0, end=None):
            hit = super().find(sub, start, end)
            if sub == "*/":
                self.work += (hit if hit != -1 else len(self) if end is None else end) - start
            return hit

    for n in (1000, 4000):
        src = Source(unit * n)
        tokens = lex_cfamily(src, **_LEX[lang])
        assert sum(t.kind == kind for t in tokens) == count * n
        assert not any(t.kind in {"REGEX", "COMMENT"} for t in tokens)
        assert src.work <= 10 * len(src) + 4096


@pytest.mark.parametrize(("expr", "regexes"), [
    ("/[}]/.test(y)", ["/[}]/"]),
    ("(() => { return /[}]/.test(y); })()", ["/[}]/"]),
    ("(() => { if (ok) /[}]/.test(y); })()", ["/[}]/"]),
    ("a.default! / 2 / 3", []),
])
def test_jsx_expression_lookahead_preserves_prose(expr: str, regexes: list[str]) -> None:
    tokens = lex_cfamily("<p>(x): {" + expr + "}</p>; keep()", **_LEX["tsx"])
    assert [t.raw for t in tokens if t.kind == "REGEX"] == regexes
    assert not any(t.kind == "IDENT" and t.raw == "x" for t in tokens)
    assert tokens[-3].raw == "keep"


@pytest.mark.parametrize("prefix", ["L", "u", "U", "u8"])
def test_cpp_prefixed_char_does_not_expose_macros_in_block_comment(prefix: str) -> None:
    rel = "src/macro.cc"
    src = f'#define Q {prefix}\'"\' /*\n#define PHANTOM 1\n*/\n'
    assert scan_cpp({rel: src})[2] == {rel: 1}


@pytest.mark.parametrize(("lang", "literal"), [
    ("cs", '$"{F("x")}"'), ("cs", '$@"{F("x")}"'), ("kt", '$$"$${f("x")}"'),
])
def test_dollar_string_prefix_after_identifier(lang: str, literal: str) -> None:
    tokens = lex_cfamily("return" + literal + " name$$tail", **_LEX[lang])
    assert [(t.kind, t.raw) for t in tokens] == [("IDENT", "return"), ("STR", literal), ("IDENT", "name$$tail")]


@pytest.mark.parametrize(("lang", "src", "expected"), [
    ("swift", "import /*\n*/ B", ("B",)),
    ("swift", "import struct /*\n*/ B.C", ("B",)),
    ("swift", "@_exported @testable import B", ("B",)),
    ("swift", "import // /*\nB /* gap */", ()),
    ("kotlin", "package /*\n*/ a\nimport b.C", ("b",)),
    ("kotlin", "package a\nimport /*\n*/ b.C", ("b",)),
    ("kotlin", "package a\nimport /*\n*/\nb.C", ()),
])
def test_mobile_declaration_operands_after_multiline_comments(lang: str, src: str, expected: tuple[str, ...]) -> None:
    is_swift = lang == "swift"
    files = {"Sources/A/A.swift": src, "Sources/B/B.swift": ""} if is_swift else {"src/A.kt": src, "src/B.kt": "package b"}
    graph = scan_mobile(files)[3][f"{lang}:workspace"]
    assert graph.edges["A" if is_swift else "a"] == expected


@pytest.mark.parametrize("directive", ["test.skip('nested', () => {})", "it.only('nested', () => {})"])
def test_jsts_skip_inside_template_expression(directive):
    rel = "tests/sample.ts"
    src = "const prose = `it.skip('text'); ${`inner ${" + directive + "}`}`;"
    findings = scan_diff_test_skips({rel: [(1, src)]}, head_sources={rel: src})
    hit, = findings
    assert hit.rule == "goodfence-test-skip-added"
    assert "nested" in hit.actual


def test_csharp_interpolation_format_preserves_targeted_skip_attribute():
    rel = "tests/Example.cs"
    src = 'var text = $"{x:0\\"}";\n[method: global::Xunit.FactAttribute(Skip = "pending")]\nvoid Example() {}'
    hit, = scan_diff_test_skips(
        {rel: list(enumerate(src.splitlines(), 1))}, head_sources={rel: src},
    )
    assert hit.line == 2 and "FactAttribute" in hit.actual


def test_multi_operator_index_preserves_order_for_custom_operators():
    assert [t.raw for t in lex_cfamily("<<< +++ <=")] == ["<<", "<", "++", "+", "<="]
    assert [t.raw for t in lex_cfamily("<<< +++ <=", multi_ops=("<<<", "+++", "<<"))] == ["<<<", "+++", "<", "="]
