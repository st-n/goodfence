"""Kill tests for Commit 4: 7-language test-skip lexer and reproduced P0 parser fixes (V1-A, V1-B)."""

from __future__ import annotations

import tempfile
from pathlib import Path

from goodfence.cli import main as cli_main
from goodfence.cycles import compute_all_cycles
from goodfence.langs._cfamily import is_test_path
from goodfence.langs.jsts import scan_jsts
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

