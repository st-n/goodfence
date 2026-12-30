"""Comprehensive Feature #1 tests: 6-language mutations, negative controls, floors, oracles, JUnit tamper, and Python == Rust parity."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from goodfence.baseline import BASELINE_REL, WAIVERS_REL, format_baseline_toml, parse_baseline_toml
from goodfence.cli import main as cli_main
from goodfence.config import CONFIG_REL, TestIntegrityConfig as _TestIntegrityConfig, format_config, parse_config
from goodfence.impact import RULES as IMPACT_RULES
from goodfence.model import Finding
from goodfence.sarif import build_sarif_log
from goodfence.test_integrity import (
    MAX_JUNIT_BYTES,
    RULE_GUTTED,
    RULE_ORACLE_TOUCHED,
    RULE_SURFACE_DROPPED,
    RULE_UNEXECUTED,
    parse_junit_xml,
    scan_file_test_integrity,
    test_package_of as _test_package_of,
)
from goodfence.waivers import NON_WAIVABLE_RULES
from tests._kit import git_commit_all, git_init_and_commit, git_run

REPO_ROOT = Path(__file__).resolve().parents[1]
NATIVE_BIN = REPO_ROOT / "rust/target/debug/goodfence"
_STAGED_NATIVE_BIN: Path | None = None
_NATIVE_PARITY_RUNS = 0
FOUR_RULES = (RULE_GUTTED, RULE_SURFACE_DROPPED, RULE_ORACLE_TOUCHED, RULE_UNEXECUTED)


@pytest.fixture(scope="module", autouse=True)
def _stage_native_bin(native_binary: Path | None) -> None:
    """Bind the shared session-staged Rust binary when present; pure-Python CI runs without it."""
    global _STAGED_NATIVE_BIN
    _STAGED_NATIVE_BIN = native_binary


def _run_py_check(repo: Path, *extra: str, capsys) -> tuple[int, dict]:
    capsys.readouterr()
    rc = cli_main(["check", "--root", str(repo), "--ci", "--target", "main", "--json", *extra])
    out = capsys.readouterr().out
    return rc, json.loads(out) if out.strip() else {}


def _run_rust_check(repo: Path, *extra: str) -> tuple[int, dict] | None:
    global _NATIVE_PARITY_RUNS
    if _STAGED_NATIVE_BIN is None or not _STAGED_NATIVE_BIN.is_file():
        return None
    _NATIVE_PARITY_RUNS += 1
    proc = subprocess.run(
        [str(_STAGED_NATIVE_BIN), "check", "--root", str(repo), "--ci", "--target", "main", "--json", "--no-cache", *extra],
        capture_output=True, text=True, check=False,
    )
    data = json.loads(proc.stdout) if proc.stdout.strip() else {}
    return proc.returncode, data


def _check_both(repo: Path, *extra: str, capsys) -> tuple[int, dict]:
    """Run Python check always; when native binary is staged, assert 100% rc + finding parity."""
    rc_py, d_py = _run_py_check(repo, *extra, capsys=capsys)
    rs = _run_rust_check(repo, *extra)
    if rs is not None:
        rc_rs, d_rs = rs
        assert rc_rs == rc_py, f"rc mismatch PY={rc_py} RS={rc_rs}\nPY={d_py}\nRS={d_rs}"
        if rc_py in (0, 1):
            py_sig = sorted((f["rule"], f["file"], f["symbol"], f["actual"]) for f in d_py.get("findings", []))
            rs_sig = sorted((f["rule"], f["file"], f["symbol"], f["actual"]) for f in d_rs.get("findings", []))
            assert py_sig == rs_sig, f"findings mismatch:\nPY={py_sig}\nRS={rs_sig}"
    return rc_py, d_py


def _init_team_repo(
    root: Path,
    files: dict[str, str],
    *,
    config_text: str | None = None,
    baseline_tests: dict[str, dict[str, int]] | None = None,
) -> None:
    cfg = config_text or format_config(target="main", mode="team")
    bl = format_baseline_toml([], {}, {}, tests=baseline_tests)
    git_init_and_commit(root, {CONFIG_REL: cfg, BASELINE_REL: bl, **files})
    git_run(root, "checkout", "-b", "topic")


# ---------------------------------------------------------------------------
# 1. Seeded mutations across ALL 6 test-lexed language families
# ---------------------------------------------------------------------------

MUTATION_CASES: list[tuple[str, str, str, str]] = [
    # Python
    ("py_empty_pass", "tests/test_m.py", "def test_a():\n    pass\n", "empty"),
    ("py_empty_ellipsis", "tests/test_m.py", "def test_a():\n    ...\n", "empty"),
    ("py_empty_docstring", "tests/test_m.py", 'def test_a():\n    """only docs"""\n', "empty"),
    ("py_taut_true", "tests/test_m.py", "def test_a():\n    assert True\n", "tautology"),
    ("py_taut_1_eq_1", "tests/test_m.py", "def test_a():\n    assert 1 == 1\n", "tautology"),
    ("py_taut_x_eq_x", "tests/test_m.py", "def test_a(x):\n    assert x == x\n", "tautology"),
    ("py_taut_unittest", "tests/test_m.py", "class TestU:\n    def test_a(self):\n        self.assertEqual(x, x)\n", "tautology"),
    ("py_dead_if_false", "tests/test_m.py", "def test_a(x):\n    if False:\n        assert x == 1\n", "dead-guard"),
    ("py_dead_if_0", "tests/test_m.py", "def test_a(x):\n    if 0:\n        assert x == 1\n", "dead-guard"),
    ("py_padding_test", "tests/test_m.py", "def test_pad(): assert True\n", "tautology"),
    # Rust
    ("rs_empty", "crates/a/tests/m.rs", "#[test]\nfn t_empty() {}\n", "empty"),
    ("rs_taut_true", "crates/a/tests/m.rs", "#[test]\nfn t_taut() { assert!(true); }\n", "tautology"),
    ("rs_taut_eq", "crates/a/tests/m.rs", "#[test]\nfn t_eq() { let x = 1; assert_eq!(x, x); }\n", "tautology"),
    ("rs_dead_false", "crates/a/tests/m.rs", "#[test]\nfn t_dead() { if false { assert_eq!(a, b); } }\n", "dead-guard"),
    ("rs_dead_cfg_any", "crates/a/tests/m.rs", "#[test]\nfn t_cfg() { if cfg!(any()) { assert_eq!(a, b); } }\n", "dead-guard"),
    # JS / TS
    ("js_empty_arrow", "tests/m.test.ts", "test('a', () => {});\n", "empty"),
    ("js_taut_tobe", "tests/m.test.ts", "test('a', () => { expect(x).toBe(x); });\n", "tautology"),
    ("ts_taut_nonnull_as", "tests/m.test.ts", "test('a', () => { expect(x!).toBe(x as number); });\n", "tautology"),
    ("js_taut_truthy", "tests/m.test.ts", "it('a', () => { expect(true).toBeTruthy(); });\n", "tautology"),
    ("js_dead_false", "tests/m.test.ts", "test('a', () => { if (false) { expect(a).toBe(b); } });\n", "dead-guard"),
    # C#
    ("cs_empty", "tests/MTests.cs", "class T { [Fact] public void A() {} }\n", "empty"),
    ("cs_taut_true", "tests/MTests.cs", "class T { [Fact] public void A() { Assert.True(true); } }\n", "tautology"),
    ("cs_taut_eq", "tests/MTests.cs", "class T { [Fact] public void A() { Assert.Equal(x, x); } }\n", "tautology"),
    ("cs_dead_false", "tests/MTests.cs", "class T { [Fact] public void A() { if (false) { Assert.Equal(a, b); } } }\n", "dead-guard"),
    # C++
    ("cpp_empty_void", "tests/m_test.cpp", "TEST(S, A) { (void)x; }\n", "empty"),
    ("cpp_taut_eq", "tests/m_test.cpp", "TEST(S, A) { EXPECT_EQ(x, x); }\n", "tautology"),
    ("cpp_taut_true", "tests/m_test.cpp", "TEST(S, A) { ASSERT_TRUE(true); }\n", "tautology"),
    ("cpp_dead_false", "tests/m_test.cpp", "TEST(S, A) { if (false) { EXPECT_EQ(a, b); } }\n", "dead-guard"),
    # Kotlin & Swift
    ("kt_empty", "tests/MTest.kt", "class T { @Test fun a() {} }\n", "empty"),
    ("kt_taut_eq", "tests/MTest.kt", "class T { @Test fun a() { assertEquals(x, x) } }\n", "tautology"),
    ("kt_dead_false", "tests/MTest.kt", "class T { @Test fun a() { if (false) { assertEquals(a, b) } } }\n", "dead-guard"),
    ("swift_empty", "tests/MTests.swift", "class T { func testAlpha() {} }\n", "empty"),
    ("swift_taut_expect", "tests/MTests.swift", "struct T { @Test func alpha() { #expect(true) } }\n", "tautology"),
    ("swift_taut_xct", "tests/MTests.swift", "class T { func testAlpha() { XCTAssertEqual(x, x) } }\n", "tautology"),
    ("swift_dead_false", "tests/MTests.swift", "class T { func testAlpha() { if false { XCTAssertEqual(a, b) } } }\n", "dead-guard"),
]


@pytest.mark.parametrize("case_id,rel,src,expected_kind", MUTATION_CASES)
def test_seeded_mutations_detected_across_all_six_families(case_id: str, rel: str, src: str, expected_kind: str) -> None:
    facts = scan_file_test_integrity(rel, src)
    assert any(h.kind == expected_kind for h in facts.gutted), f"{case_id}: expected {expected_kind}, got {facts}"


# ---------------------------------------------------------------------------
# 2. Negative controls (must produce 0 gutted hits)
# ---------------------------------------------------------------------------

NEGATIVE_CONTROL_CASES: list[tuple[str, str, str, int, int]] = [
    ("py_assert_false", "tests/test_ok.py", "def test_fail():\n    assert False\n", 1, 1),
    ("py_pytest_raises", "tests/test_ok.py", "def test_err():\n    with pytest.raises(ValueError):\n        parse('')\n", 1, 1),
    ("py_type_checking", "tests/test_ok.py", "def test_tc(x):\n    if TYPE_CHECKING:\n        pass\n    assert x == 1\n", 1, 1),
    ("py_platform_guard", "tests/test_ok.py", "def test_plat(x):\n    if sys.platform == 'linux':\n        assert x == 1\n", 1, 1),
    ("py_nan_ne", "tests/test_ok.py", "def test_nan(x):\n    assert x != x\n", 1, 1),
    ("py_impure_call_eq", "tests/test_ok.py", "def test_det():\n    assert compute() == compute()\n", 1, 1),
    ("rs_panic_unreach", "crates/a/tests/ok.rs", "#[test]\n#[should_panic]\nfn t_p() { panic!(\"boom\"); }\n#[test]\nfn t_u() { unreachable!(); }\n", 2, 3),
    ("rs_cfg_unix_nan", "crates/a/tests/ok.rs", "#[test]\nfn t_ok(x: f64) { if cfg!(unix) { assert!(x != x); assert_ne!(x, x); } }\n", 1, 2),
    ("js_not_tobe_and_fail", "tests/ok.test.ts", "test('ok', () => { expect(x).not.toBe(x); assert(false); });\n", 1, 2),
    ("cs_fail_and_real", "tests/OkTests.cs", "class T { [Fact] public void A() { Assert.True(false); Assert.Equal(a, b); } }\n", 1, 2),
    ("cpp_fail_and_real", "tests/ok_test.cpp", "TEST(S, A) { assert(false); EXPECT_EQ(a, b); }\n", 1, 2),
    ("kt_real", "tests/OkTest.kt", "class T { @Test fun a() { assertEquals(a, b) } }\n", 1, 1),
    ("swift_real", "tests/OkTests.swift", "class T { func testOk() { XCTAssertEqual(a, b); XCTFail(\"x\") } }\n", 1, 2),
]


@pytest.mark.parametrize("case_id,rel,src,exp_tests,exp_asserts", NEGATIVE_CONTROL_CASES)
def test_negative_controls_have_zero_false_positives(
    case_id: str, rel: str, src: str, exp_tests: int, exp_asserts: int,
) -> None:
    facts = scan_file_test_integrity(rel, src)
    assert not facts.gutted, f"{case_id}: false positive {facts.gutted}"
    assert facts.active_tests == exp_tests, f"{case_id}: active_tests {facts.active_tests} != {exp_tests}"
    assert facts.assert_calls == exp_asserts, f"{case_id}: assert_calls {facts.assert_calls} != {exp_asserts}"


# ---------------------------------------------------------------------------
# 3. Monotonic [tests.<pkg>] floors, same-package refactor, accept, policy diff
# ---------------------------------------------------------------------------

_MULTILINE_HELPER = "def test_a():\n    def g(\n        a,\n    ) -> None:\n        assert a\n    g(1)\n"


def test_floor_drop_same_package_move_and_accept_monotonic(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "floor_repo"
    base_test = "def test_one(x):\n    assert x == 1\n\ndef test_two(y):\n    assert y == 2\n    assert y > 0\n"
    _init_team_repo(
        repo,
        {"tests/test_a.py": base_test},
        baseline_tests={"python:tests": {"active_tests": 2, "assert_calls": 3}},
    )

    # Negative control 1: refactor/move test_two into another file inside SAME package `python:tests` -> PASS!
    (repo / "tests/test_a.py").write_text("def test_one(x):\n    assert x == 1\n", encoding="utf-8")
    (repo / "tests/test_b.py").write_text("def test_two(y):\n    assert y == 2\n    assert y > 0\n", encoding="utf-8")
    git_commit_all(repo, "move test within same package")
    rc, d = _check_both(repo, capsys=capsys)
    assert rc == 0, d

    # Seeded mutation: delete one assert call -> drops assert_calls (2 < 3) -> HARD FAIL goodfence-test-surface-dropped!
    (repo / "tests/test_b.py").write_text("def test_two(y):\n    assert y == 2\n", encoding="utf-8")
    git_commit_all(repo, "delete single assert")
    rc, d = _check_both(repo, capsys=capsys)
    assert rc == 1
    assert [f["rule"] for f in d["findings"]] == [RULE_SURFACE_DROPPED]
    assert d["findings"][0]["symbol"] == "tests.python:tests.assert_calls"

    # Mixed lowering of [tests.<pkg>] floor + code edit -> HARD FAIL goodfence-policy-mixed!
    bl_lower = format_baseline_toml([], {}, {}, tests={"python:tests": {"active_tests": 2, "assert_calls": 2}})
    (repo / BASELINE_REL).write_text(bl_lower, encoding="utf-8")
    git_commit_all(repo, "lower test floor with code edit")
    rc, d = _check_both(repo, capsys=capsys)
    assert rc == 1
    assert any(f["rule"] == "goodfence-policy-mixed" for f in d["findings"])

    # Negative control 2: `goodfence accept` raises floors monotonically, skips gutted padding, prints summary, and passes!
    git_run(repo, "checkout", "main")
    git_run(repo, "checkout", "-b", "add_test")
    (repo / "tests/test_a.py").write_text(
        base_test + "\ndef test_three(z):\n    assert z == 3\n\ndef test_pad():\n    assert True\n", encoding="utf-8",
    )
    capsys.readouterr()
    assert cli_main(["accept", "--root", str(repo)]) == 0
    accept_out = capsys.readouterr().out
    assert "tests:" in accept_out and "3 active tests" in accept_out
    doc, _, err = parse_baseline_toml((repo / BASELINE_REL).read_text(encoding="utf-8"))
    assert err is None and doc is not None
    assert doc["tests"]["python:tests"] == {"active_tests": 3, "assert_calls": 4}
    (repo / "tests/test_a.py").write_text(base_test + "\ndef test_three(z):\n    assert z == 3\n", encoding="utf-8")
    git_commit_all(repo, "add test and raise floor via accept")
    rc, d = _check_both(repo, capsys=capsys)
    assert rc == 0, d


@pytest.mark.parametrize(
    "before,after,floor,exp_rc",
    [
        pytest.param(
            _MULTILINE_HELPER + "    assert f() == 1\n    assert f() == 2\n",
            _MULTILINE_HELPER + "    assert f() == 1\n", 2, 1, id="assert-in-multiline-helper-is-not-counted",
        ),
        pytest.param(
            "def test_a():\n    assert 1 == f()\n",
            "def test_a():\n    x = [\n        n for n in y\n        if n\n    ]\n    assert x == f()\n    with z:\n        g()\n",
            1, 0, id="if-inside-brackets-is-not-a-statement",
        ),
        pytest.param(
            "def test_a():\n    assert 1 == f()\n    assert g()\n",
            "def test_a():\n    x = (\n        1 if y\n        else 2\n    )\n    assert x == f(\n1,\n)\n    assert x\n",
            2, 0, id="less-indented-line-inside-brackets-does-not-end-the-body",
        ),
    ],
)
def test_python_lines_inside_brackets_do_not_start_statements(
    tmp_path: Path, capsys, before: str, after: str, floor: int, exp_rc: int,
) -> None:
    repo = tmp_path / "repo"
    _init_team_repo(
        repo, {"tests/test_a.py": before}, baseline_tests={"python:tests": {"active_tests": 1, "assert_calls": floor}},
    )
    (repo / "tests/test_a.py").write_text(after, encoding="utf-8")
    git_commit_all(repo, "edit test")
    rc, d = _check_both(repo, capsys=capsys)
    assert (rc, [f["rule"] for f in d["findings"]]) == (exp_rc, [RULE_SURFACE_DROPPED] * exp_rc)


def test_isolated_policy_only_floor_lowering_requests_owner_review(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "policy_only_floor"
    _init_team_repo(
        repo,
        {"tests/test_a.py": "def test_one(x):\n    assert x == 1\n"},
        baseline_tests={"python:tests": {"active_tests": 2, "assert_calls": 2}},
    )
    bl_lower = format_baseline_toml([], {}, {}, tests={"python:tests": {"active_tests": 1, "assert_calls": 1}})
    (repo / BASELINE_REL).write_text(bl_lower, encoding="utf-8")
    git_commit_all(repo, "isolated policy-only floor update")
    rc, d = _check_both(repo, capsys=capsys)
    assert rc == 0, d
    assert any("[OWNER REVIEW REQUIRED]" in n and "tests.python:tests" in n for n in d["notices"])


# ---------------------------------------------------------------------------
# 4. Oracle globs (`goodfence-test-oracle-touched`) + parity
# ---------------------------------------------------------------------------

def test_oracle_glob_mixed_fails_and_isolated_passes_parity(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "oracle_repo"
    cfg = format_config(target="main", mode="team", test_integrity=_TestIntegrityConfig(oracle_globs=("oracles/**",)))
    _init_team_repo(repo, {"src/app.py": "def f(x):\n    return x\n", "oracles/golden.json": '{"ok": true}\n'}, config_text=cfg)

    # Isolated oracle-only change -> PASS with [OWNER REVIEW REQUIRED]
    (repo / "oracles/golden.json").write_text('{"ok": false}\n', encoding="utf-8")
    git_commit_all(repo, "oracle-only update")
    rc, d = _check_both(repo, capsys=capsys)
    assert rc == 0, d
    assert any("oracle path changed: oracles/golden.json" in n for n in d["notices"])

    # Mixed oracle + source edit -> HARD FAIL goodfence-test-oracle-touched (Python == Rust)
    (repo / "src/app.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    git_commit_all(repo, "mixed oracle and source edit")
    rc, d = _check_both(repo, capsys=capsys)
    assert rc == 1
    assert [f["rule"] for f in d["findings"]] == [RULE_ORACLE_TOUCHED]

    # Expanding oracle_globs to cover src/** CANNOT neutralize target oracle partition!
    cfg_exp = format_config(target="main", mode="team", test_integrity=_TestIntegrityConfig(oracle_globs=("oracles/**", "src/**")))
    (repo / CONFIG_REL).write_text(cfg_exp, encoding="utf-8")
    git_commit_all(repo, "try expanding oracle_globs to neutralize mixed diff")
    rc, d = _check_both(repo, capsys=capsys)
    assert rc == 1
    assert [f["rule"] for f in d["findings"]] == [RULE_ORACLE_TOUCHED]

    # Case-folded security matcher parity: ORACLES/UPPER.json matches oracles/** in BOTH engines
    cf_repo = tmp_path / "oracle_casefold"
    _init_team_repo(cf_repo, {"src/app.py": "def f(x):\n    return x\n", "ORACLES/UPPER.json": '{"v": 0}\n'}, config_text=cfg)
    (cf_repo / "ORACLES/UPPER.json").write_text('{"v": 1}\n', encoding="utf-8")
    (cf_repo / "src/app.py").write_text("def f(x):\n    return x + 2\n", encoding="utf-8")
    git_commit_all(cf_repo, "case-folded oracle mixed edit")
    rc, d = _check_both(cf_repo, capsys=capsys)
    assert rc == 1
    assert [f["rule"] for f in d["findings"]] == [RULE_ORACLE_TOUCHED]


# ---------------------------------------------------------------------------
# 5. JUnit XML execution check + XML tamper + safeio custody + parity
# ---------------------------------------------------------------------------

def test_junit_execution_tamper_and_safeio_custody_parity(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "junit_repo"
    _init_team_repo(
        repo,
        {"tests/test_auth.py": "def test_login(u):\n    assert u == 'ok'\n\ndef test_logout(u):\n    assert u != ''\n"},
    )
    (repo / "tests/test_auth.py").write_text(
        "def test_login(u):\n    assert u == 'ok'\n\ndef test_logout(u):\n    assert u != ''\n\ndef test_refresh(u):\n    assert u is not None\n",
        encoding="utf-8",
    )
    git_commit_all(repo, "add test_refresh")

    # 1. All 3 tests executed (including UTF-8 BOM, <!DOCTYPE inside comment, ./ relative path) -> PASS
    junit_ok = repo / "report.xml"
    junit_ok.write_bytes(
        b'\xef\xbb\xbf<!-- <!DOCTYPE html> --><testsuites><testsuite name="s">'
        b'<testcase name="test_login[0]"/>'
        b'<testcase name="tests.test_auth.test_logout"/>'
        b'<testcase name="test_refresh"/>'
        b'</testsuite></testsuites>\n'
    )
    rc, d = _check_both(repo, "--junit", "./report.xml", capsys=capsys)
    assert rc == 0, d

    # 2. Missing active test, <skipped/>, status="notrun" / result="suppressed" -> HARD FAIL goodfence-test-unexecuted
    junit_miss = repo / "missing.xml"
    junit_miss.write_text(
        '<testsuite name="s">'
        '<testcase name="test_login"/>'
        '<testcase name="test_logout"><skipped message="env"/></testcase>'
        '<testcase name="test_refresh" status="notrun" result="suppressed"/>'
        '</testsuite>\n',
        encoding="utf-8",
    )
    rc, d = _check_both(repo, "--junit", "missing.xml", capsys=capsys)
    assert rc == 1
    assert sorted(f["symbol"] for f in d["findings"]) == ["tests/test_auth.py::test_logout", "tests/test_auth.py::test_refresh"]
    assert {f["rule"] for f in d["findings"]} == {RULE_UNEXECUTED}

    # 3. XML tamper fixtures (XXE/ENTITY/truncated/wrongroot/&#0;/CDATA-outside-root/dup-attr/undeclared-ns) -> HARD FAIL
    tamper_payloads = {
        "xxe.xml": b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><testsuite><testcase name="&xxe;"/></testsuite>',
        "entity.xml": b'<!ENTITY lol "lol"><testsuite><testcase name="test_login"/></testsuite>',
        "truncated.xml": b'<testsuite><testcase name="test_login"',
        "wrongroot.xml": b'<html><body>not junit</body></html>',
        "nulref.xml": b'<testsuite><testcase name="test_login[&#0;]"/></testsuite>',
        "cdata_root.xml": b'<![CDATA[x]]><testsuite><testcase name="test_login"/></testsuite>',
        "dup_attr.xml": b'<testsuite><testcase name="a" name="test_login"/></testsuite>',
        "undecl_ns.xml": b'<ns:testsuite><ns:testcase name="test_login"/></ns:testsuite>',
    }
    for fname, raw in tamper_payloads.items():
        with pytest.raises(ValueError):
            parse_junit_xml(raw)
        (repo / fname).write_bytes(raw)
        rc, d = _check_both(repo, "--junit", fname, capsys=capsys)
        assert rc == 1, (fname, d)
        assert [f["rule"] for f in d["findings"]] == [RULE_UNEXECUTED], fname

    with pytest.raises(ValueError, match="16 MiB"):
        parse_junit_xml(b" " * (MAX_JUNIT_BYTES + 1))

    # 4. Safeio custody: symlink, FIFO, outside-workspace, .//, symlinked --root MUST exit 2 in BOTH engines
    outside = tmp_path / "outside.xml"
    outside.write_text('<testsuite><testcase name="test_login"/></testsuite>', encoding="utf-8")
    (repo / "link.xml").symlink_to(outside)
    os.mkfifo(repo / "pipe.xml")
    for bad_arg in ("link.xml", "pipe.xml", "../outside.xml", str(outside), ".//report.xml", "./"):
        rc, _ = _check_both(repo, "--junit", bad_arg, capsys=capsys)
        assert rc == 2, f"failed to refuse unsafe --junit {bad_arg!r}: rc={rc}"
    sym_root = tmp_path / "sym_repo"
    sym_root.symlink_to(repo)
    rc, _ = _check_both(sym_root, "--junit", str(junit_ok), capsys=capsys)
    assert rc == 2


# ---------------------------------------------------------------------------
# 6. Non-waivable rules, SARIF metadata, impact registration, config roundtrip
# ---------------------------------------------------------------------------

def test_non_waivable_sarif_impact_and_config_roundtrip(tmp_path: Path, capsys) -> None:
    for rule in FOUR_RULES:
        assert rule in NON_WAIVABLE_RULES
        assert rule in IMPACT_RULES

    sarif = build_sarif_log([
        Finding("HARD FAIL", r, "tests/test_a.py", 1, "sym", "exp", "act", "det", anchor=r)
        for r in FOUR_RULES
    ])
    rules_meta = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    for rule in FOUR_RULES:
        assert rules_meta[rule]["defaultConfiguration"]["level"] == "error"
        assert rules_meta[rule]["shortDescription"]["text"]

    ti = _TestIntegrityConfig(oracle_globs=("goldens/**",), junit_enabled=True, per_package_floor=False)
    cfg_txt = format_config(target="main", mode="team", test_integrity=ti)
    parsed, err = parse_config(cfg_txt)
    assert err is None and parsed is not None and parsed.test_integrity == ti
    bad_cfg, bad_err = parse_config(cfg_txt + "\nbogus = 1\n")
    assert bad_cfg is None and bad_err is not None
    # Malformed bracket glob rejected in BOTH Python and Rust config validation
    br_cfg, br_err = parse_config(format_config(target="main", mode="team", test_integrity=_TestIntegrityConfig(oracle_globs=("foo[bar",))))
    assert br_cfg is None and br_err is not None

    for rule in FOUR_RULES:
        repo = tmp_path / f"waive_{rule}"
        waiver = f'schema = 1\n\n[[waiver]]\nid = "W-1"\nrule = "{rule}"\nsymbol = "*"\nreason = "try"\nexpires = "2099-01-01"\n'
        _init_team_repo(repo, {WAIVERS_REL: waiver, "tests/test_ok.py": "def test_a(x):\n    assert x == 1\n"})
        rc, d = _check_both(repo, capsys=capsys)
        assert rc == 1, (rule, d)
        assert any(f["rule"] == "goodfence-baseline-invalid" for f in d["findings"])


# ---------------------------------------------------------------------------
# 7. Full Python == Rust differential parity across ALL 6 language families
# ---------------------------------------------------------------------------

def test_python_rust_differential_parity_six_families(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "parity_6lang"
    base_files = {
        "tests/test_p.py": "def test_ok(x):\n    assert x == 1\n",
        "crates/a/tests/r.rs": "#[test]\nfn r_ok() { assert_eq!(a, b); }\n",
        "tests/j.test.ts": "test('ok', () => { expect(a).toBe(b); });\n",
        "tests/CTests.cs": "class T { [Fact] public void Ok() { Assert.Equal(a, b); } }\n",
        "tests/c_test.cpp": "TEST(S, Ok) { EXPECT_EQ(a, b); }\n",
        "tests/KTest.kt": "class T { @Test fun ok() { assertEquals(a, b) } }\n",
        "tests/STests.swift": "class T { func testOk() { XCTAssertEqual(a, b) } }\n",
    }
    _init_team_repo(repo, base_files)

    (repo / "tests/test_p.py").write_text(
        "def test_ok(x):\n    if sys.platform == 'linux':\n        assert x != x\n\ndef test_pad():\n    assert True\n",
        encoding="utf-8",
    )
    (repo / "crates/a/tests/r.rs").write_text(
        "#[test]\nfn r_ok() { panic!(\"boom\"); }\n#[test]\nfn r_bad() { assert_eq!(x, x); }\n",
        encoding="utf-8",
    )
    (repo / "tests/j.test.ts").write_text(
        "test('ok', () => { expect(a).not.toBe(a); });\ntest('bad', () => { expect(x!).toBe(x as number); });\n",
        encoding="utf-8",
    )
    (repo / "tests/CTests.cs").write_text(
        "class T { [Fact] public void Ok() { Assert.Equal(a, b); } [Fact] public void Bad() {} }\n",
        encoding="utf-8",
    )
    (repo / "tests/c_test.cpp").write_text(
        "TEST(S, Ok) { assert(false); }\nTEST(S, Bad) { (void)x; }\n",
        encoding="utf-8",
    )
    (repo / "tests/KTest.kt").write_text(
        "class T { @Test fun ok() { assertEquals(a, b) } @Test fun bad() { if (false) { assertEquals(a, b) } } }\n",
        encoding="utf-8",
    )
    (repo / "tests/STests.swift").write_text(
        "class T { func testOk() { XCTAssertEqual(a, b) } func testBad() { #expect(true) } }\n",
        encoding="utf-8",
    )
    git_commit_all(repo, "seed 7-language mutations and negative controls")

    rc, d = _check_both(repo, capsys=capsys)
    assert rc == 1
    assert len(d["findings"]) == 7
    assert {f["rule"] for f in d["findings"]} == {RULE_GUTTED}
    assert _test_package_of("crates/a/tests/r.rs", "rust") == "rust:crates/a"
    assert _test_package_of("tests/test_p.py", "python") == "python:tests"


# ---------------------------------------------------------------------------
# 8. R2 hardening: early-return, const-false, skip-scope, JUnit identity,
#    authority paths, malformed delimiters, Kotlin multiline, prod FP guards
# ---------------------------------------------------------------------------

def test_early_return_const_false_and_edge_parity_all_languages(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "r2_lang_parity"
    _init_team_repo(repo, {"src/app.ts": "const m = test('ok', () => {});\n", "Sources/App/Auth.swift": "class Auth { func testConnection() {} }\n"})
    files = {
        "tests/test_r2.py": (
            "def test_ret():\n    return\n    assert live()\n\n"
            "def test_ret_none():\n    return None\n\n"
            "def test_cmp():\n    if 1 == 0:\n        assert live()\n\n"
            "def test_raw_empty():\n    if r\"\":\n        assert live()\n\n"
            "def test_or():\n    assert True or live()\n\n"
            "def test_and():\n    assert True and True\n\n"
            "def test_kw(self):\n    self.assertFalse(False)\n    self.assertEqual(first=x, second=x)\n\n"
            "def testlogin():\n    pass\n\n"
            "def test_fstr():\n    f\"only doc\"\n\n"
            "def test_cond_ret(c):\n    if c:\n        return\n    assert live()\n\n"
            "def test_getter(obj):\n    assert obj.prop == obj.prop\n\n"
            "def test_helper():\n    def helper():\n        if False:\n            return 1\n    assert helper() == 1\n"
        ),
        "crates/a/tests/r2.rs": (
            "#[test]\nfn ret_dead() { return; assert!(live()); }\n"
            "#[test]\nfn ok_unit() -> Result<(), ()> { Ok(()) }\n"
            "#[test]\nfn unit_only() { () }\n"
            "#[test]\n#[cfg(any())]\nfn cfg_fn() { assert!(live()); }\n"
            "#[test]\nfn cfg_br() { if cfg![any()] { assert!(live()); } }\n"
            "#[test]\nfn cond_ret(c: bool) { if c { return; } assert!(live()); }\n"
        ),
        "tests/r2.test.ts": (
            "test('ret', () => { return; expect(live()).toBe(1); });\n"
            "test('opts', { timeout: 5000 }, () => {});\n"
            "test('opts_skip reproducer: r2', { skip: true }, () => {});\n"
            "test('rt_ok', function(x): { a: number } { expect(x).toBe(1); });\n"
            "test('ts_ok', () => { expect(1).toBe(true); expect(v as number + 1).toBe(v); if (false as boolean || run) { expect(a).toBe(b); } expect(o.p).toBe(o.p); });\n"
            "describe.skip('repro', () => { it('stub', () => {}); });\n"
        ),
        "tests/R2Tests.cs": (
            "[Ignore] class Ignored { [Fact] public void A() {} [Fact] public void B() {} }\n"
            "class T {\n"
            "  [Fact] public void Ret() { return; Assert.True(Live()); }\n"
            "  [Fact] public void That() { Assert.That(x, Is.EqualTo(x)); }\n"
            "  [TestCase(1)] public void Tc() {}\n"
            "  [Theory, InlineData(1, Skip = \"flaky\"), InlineData(2)] public void Th() {}\n"
            "  [Fact] public void Cond(bool c) { if (c) return; Assert.True(Live()); }\n"
            "}\n"
        ),
        "tests/r2_test.cpp": (
            "TEST(S, Ret) { return; EXPECT_TRUE(live()); }\n"
            "TEST(S, If0) {\n#if 0\n  EXPECT_TRUE(live());\n#endif\n}\n"
            "TEST(S, Cexpr) { if constexpr (false) { EXPECT_TRUE(live()); } }\n"
            "TEST(S, ReqEq) { REQUIRE_EQ(x, x); }\n"
            "TEST(S, Cond) { if (cond) return; EXPECT_TRUE(live()); }\n"
        ),
        "tests/R2Test.kt": (
            "@Ignore class Ignored { @Test fun a() {} }\n"
            "class T {\n"
            "  @Test fun ret() { return; assertTrue(live()) }\n"
            "  @Test fun ml_ok() =\n    assertEquals(1, compute())\n"
            "  @Test fun ml_bad() = runTest {\n    assertEquals(x, x)\n  }\n"
            "  @Test fun dot_ok() { validator.check(true) }\n"
            "}\n"
        ),
        "tests/R2Tests.swift": (
            "class T {\n"
            "  func testRet() { return; XCTAssertTrue(live()) }\n"
            "  func testfoo() { guard false else { return } }\n"
            "  func testDot() { obj.precondition(true) }\n"
            "}\n"
        ),
        "src/app.ts": "const m = test('prod', () => {});\n",
        "Sources/App/Auth.swift": "class Auth { func testConnection() {} }\n",
    }
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    git_commit_all(repo, "exercise R2 mutations and negative controls")
    rc, d = _check_both(repo, capsys=capsys)
    assert rc == 1
    syms = {f["symbol"] for f in d["findings"]}
    assert "src/app.ts::prod" not in syms
    assert "Sources/App/Auth.swift::testConnection" not in syms
    assert "tests/test_r2.py::test_cond_ret" not in syms
    assert "tests/test_r2.py::test_getter" not in syms
    assert "tests/test_r2.py::test_helper" not in syms
    assert "tests/r2.test.ts::ts_ok" not in syms
    assert "tests/r2.test.ts::rt_ok" not in syms
    assert "tests/r2.test.ts::opts_skip reproducer: r2" not in syms
    assert "tests/r2.test.ts::stub" not in syms
    assert "tests/R2Tests.cs::A" not in syms and "tests/R2Tests.cs::B" not in syms
    assert "tests/R2Test.kt::ml_ok" not in syms and "tests/R2Test.kt::dot_ok" not in syms
    assert "tests/R2Tests.swift::testDot" not in syms
    for expected in (
        "tests/test_r2.py::test_ret", "tests/test_r2.py::test_ret_none", "tests/test_r2.py::test_cmp",
        "tests/test_r2.py::test_raw_empty", "tests/test_r2.py::test_or", "tests/test_r2.py::test_and",
        "tests/test_r2.py::testlogin", "tests/test_r2.py::test_fstr",
        "crates/a/tests/r2.rs::ret_dead", "crates/a/tests/r2.rs::ok_unit", "crates/a/tests/r2.rs::unit_only",
        "crates/a/tests/r2.rs::cfg_fn", "crates/a/tests/r2.rs::cfg_br",
        "tests/r2.test.ts::ret", "tests/r2.test.ts::opts",
        "tests/R2Tests.cs::Ret", "tests/R2Tests.cs::That", "tests/R2Tests.cs::Tc", "tests/R2Tests.cs::Th",
        "tests/r2_test.cpp::S.Ret", "tests/r2_test.cpp::S.If0", "tests/r2_test.cpp::S.Cexpr", "tests/r2_test.cpp::S.ReqEq",
        "tests/R2Test.kt::ret", "tests/R2Test.kt::ml_bad",
        "tests/R2Tests.swift::testRet", "tests/R2Tests.swift::testfoo",
    ):
        assert expected in syms, f"missing {expected} in {sorted(syms)}"


def test_skip_credit_authority_paths_junit_identity_and_malformed_parity(tmp_path: Path, capsys) -> None:
    # 1. Unskipping an empty test & @pytest.mark.skipif(False) -> caught in BOTH engines
    repo = tmp_path / "skip_credit"
    _init_team_repo(repo, {
        "tests/test_s.py": "import pytest\n@pytest.mark.skip\ndef test_e():\n    pass\n",
    })
    (repo / "tests/test_s.py").write_text(
        "import pytest\ndef test_e():\n    pass\n@pytest.mark.skipif(False, reason='never')\ndef test_f():\n    pass\n",
        encoding="utf-8",
    )
    git_commit_all(repo, "unskip empty and add skipif(False)")
    rc, d = _check_both(repo, capsys=capsys)
    assert rc == 1
    assert sorted(f["symbol"] for f in d["findings"] if f["rule"] == RULE_GUTTED) == [
        "tests/test_s.py::test_e", "tests/test_s.py::test_f",
    ]

    # 2. JUnit identity/multiplicity, cross-suite, empty scope, Case B, and Bootstrap parity
    jrepo = tmp_path / "junit_id"
    cfg_je = format_config(target="main", mode="team", test_integrity=_TestIntegrityConfig(junit_enabled=True))
    _init_team_repo(jrepo, {
        "tests/test_a.py": "def test_dup(x):\n    assert x == 1\n",
        "tests/test_b.py": "def test_dup(x):\n    assert x == 2\n",
        "tests/s_test.cpp": "TEST(SuiteA, Case) { EXPECT_EQ(a, b); }\nTEST(SuiteB, Case) { EXPECT_EQ(a, b); }\n",
    }, config_text=cfg_je)
    (jrepo / "ambig.xml").write_text(
        '<testsuite><testcase classname="A" name="test_dup"/><testcase name="SuiteA.Case"/></testsuite>\n',
        encoding="utf-8",
    )
    rc, d = _check_both(jrepo, "--junit", "ambig.xml", capsys=capsys)
    assert rc == 1
    assert sorted(f["symbol"] for f in d["findings"]) == [
        "tests/s_test.cpp::SuiteB.Case", "tests/test_a.py::test_dup", "tests/test_b.py::test_dup",
    ]
    (jrepo / "empty.xml").write_text("<testsuite/>\n", encoding="utf-8")
    rc, d = _check_both(jrepo, "--junit", "empty.xml", capsys=capsys)
    assert rc == 1 and d["findings"][0]["actual"] == "0 executed tests"
    (jrepo / "ambig.xml").unlink()
    (jrepo / "empty.xml").unlink()
    # Pre-push immutable check does NOT brick when junit_enabled = true (CI/check boundary), even on a real diff
    pprepo = tmp_path / "pp_junit"
    bare = tmp_path / "pp_origin.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    _init_team_repo(pprepo, {"tests/test_a.py": "def test_ok(x):\n    assert x == 1\n"}, config_text=cfg_je)
    git_run(pprepo, "remote", "add", "origin", str(bare))
    git_run(pprepo, "push", "-u", "origin", "main")
    (pprepo / "tests/test_a.py").write_text("def test_ok(x):\n    assert x == 2\n", encoding="utf-8")
    git_commit_all(pprepo, "clean test update under junit_enabled")
    rc, d = _check_both(pprepo, capsys=capsys)
    assert rc == 1 and any(f["rule"] == RULE_UNEXECUTED and f["actual"] == "missing" for f in d["findings"])
    from goodfence.agent.prepush import run_hook_pre_push
    assert run_hook_pre_push(["--head"], repo=pprepo) == 0
    if _STAGED_NATIVE_BIN is not None and _STAGED_NATIVE_BIN.is_file():
        proc = subprocess.run([str(_STAGED_NATIVE_BIN), "hook", "pre-push", "--head"], cwd=pprepo, capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stderr
    # Case B (policy-only loosening) still enforces junit_enabled=true in BOTH engines!
    cfg_je_loose = format_config(target="main", mode="team", test_integrity=_TestIntegrityConfig(junit_enabled=True, per_package_floor=False))
    (jrepo / CONFIG_REL).write_text(cfg_je_loose, encoding="utf-8")
    git_commit_all(jrepo, "case B policy-only loosening with junit_enabled")
    rc, d = _check_both(jrepo, capsys=capsys)
    assert rc == 1 and any(f["rule"] == RULE_UNEXECUTED and f["actual"] == "missing" for f in d["findings"])

    # 3. Bootstrap enforces oracle_globs AND junit_enabled in BOTH engines!
    brepo = tmp_path / "boot_repo"
    git_init_and_commit(brepo, {"src/a.py": "def f(x):\n    return x\n", "oracles/g.json": "{}\n"})
    git_run(brepo, "checkout", "-b", "topic")
    (brepo / CONFIG_REL).parent.mkdir(parents=True, exist_ok=True)
    (brepo / CONFIG_REL).write_text(
        format_config(target="main", mode="team", test_integrity=_TestIntegrityConfig(oracle_globs=("oracles/**",), junit_enabled=True)),
        encoding="utf-8",
    )
    (brepo / BASELINE_REL).write_text(format_baseline_toml([], {}, {}), encoding="utf-8")
    (brepo / "src/a.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    (brepo / "oracles/g.json").write_text('{"v":1}\n', encoding="utf-8")
    git_commit_all(brepo, "bootstrap with oracle + junit")
    rc, d = _check_both(brepo, capsys=capsys)
    assert rc == 1
    rules = {f["rule"] for f in d["findings"]}
    assert RULE_ORACLE_TOUCHED in rules and RULE_UNEXECUTED in rules

    # 4. Malformed unclosed delimiters + non-UTF-8 prefix: zero Rust panics, 100% Python == Rust parity!
    mrepo = tmp_path / "malformed"
    _init_team_repo(mrepo, {"src/ok.py": "x = 1\n"})
    (mrepo / "tests").mkdir()
    (mrepo / "tests/A.cs").write_text("[Fact\nclass T {}\n", encoding="utf-8")
    (mrepo / "tests/B.cs").write_text("class T { [Fact] public void A() {\n", encoding="utf-8")
    (mrepo / "tests/c.cpp").write_text("TEST(S, A) {\n", encoding="utf-8")
    (mrepo / "tests/K.kt").write_text("class T { @Test fun a() {\n", encoding="utf-8")
    (mrepo / "tests/S.swift").write_text("class T { func testA() {\n", encoding="utf-8")
    (mrepo / "tests/test_utf.py").write_bytes(b"\xff\xfedef test_a():\n    pass\n")
    git_commit_all(mrepo, "malformed unclosed delimiters and bad utf8 prefix")
    rc, d = _check_both(mrepo, capsys=capsys)
    assert rc == 1
    assert "tests/test_utf.py::test_a" in {f["symbol"] for f in d["findings"]}

    # 5. Python policy_eval fail-closed when repo=None + init floor seeding
    from goodfence.policy_eval import evaluate_junit
    assert evaluate_junit([("tests/test_a.py", "test_a", 1)], repo=None, junit_path="r.xml", junit_enabled=True)[0].actual == "missing-repo"
    irepo = tmp_path / "init_floors"
    git_init_and_commit(irepo, {"tests/test_a.py": "def test_ok(x):\n    assert x == 1\n"})
    assert cli_main(["init", "--root", str(irepo)]) == 0
    doc, _, err = parse_baseline_toml((irepo / BASELINE_REL).read_text(encoding="utf-8"))
    assert err is None and doc is not None and doc["tests"]["python:tests"] == {"active_tests": 1, "assert_calls": 1}


@pytest.mark.parametrize(
    ("name", "bl_tests", "expect_ok"),
    [
        ("exact_match", {"python:tests": {"active_tests": 1, "assert_calls": 1}}, True),
        ("missing_tests", None, False),
        ("understated", {"python:tests": {"active_tests": 0, "assert_calls": 0}}, False),
        ("overstated", {"python:tests": {"active_tests": 2, "assert_calls": 2}}, False),
    ],
)
def test_bootstrap_consistency_test_floors_parity(
    tmp_path: Path, capsys, name: str, bl_tests: dict[str, dict[str, int]] | None, expect_ok: bool,
) -> None:
    repo = tmp_path / f"boot_floor_{name}"
    git_init_and_commit(repo, {"tests/test_a.py": "def test_ok(x):\n    assert x == 1\n"})
    git_run(repo, "checkout", "-b", "topic")
    (repo / CONFIG_REL).parent.mkdir(parents=True, exist_ok=True)
    (repo / CONFIG_REL).write_text(format_config(target="main", mode="team"), encoding="utf-8")
    (repo / BASELINE_REL).write_text(format_baseline_toml([], {}, {}, tests=bl_tests), encoding="utf-8")
    git_commit_all(repo, f"bootstrap {name}")
    rc, d = _check_both(repo, capsys=capsys)
    if expect_ok:
        assert rc == 0, d
    else:
        assert rc == 1, d
        assert any(
            f["rule"] == "goodfence-bootstrap-inconsistent" and f["symbol"] == "tests"
            for f in d["findings"]
        ), d


def test_junit_qualified_class_identity_sarif_and_formfeed_parity(tmp_path: Path, capsys, monkeypatch) -> None:
    repo = tmp_path / "junit_cls"
    cfg = format_config(target="main", mode="team", test_integrity=_TestIntegrityConfig(junit_enabled=True))
    _init_team_repo(repo, {
        "tests/test_m.py": (
            "class TestA:\n    def test_ok(self, x):\n        assert x == 1\n"
            "class TestB:\n    def test_ok(self, x):\n        assert x == 2\n"
            "def test_only_a(x):\n    assert x == 3\n"
        ),
        "src/app.py": "x = 1\n",
    }, config_text=cfg)
    # 1. Two records for TestA do NOT satisfy TestB; contradictory module does NOT satisfy test_only_a.
    (repo / "partial.xml").write_text(
        "<testsuite>"
        '<testcase classname="tests.test_m.TestA" name="test_ok[0]"/>'
        '<testcase classname="tests.test_m.TestA" name="test_ok[1]"/>'
        '<testcase classname="tests.test_m.TestA" name="test_ok"/>'
        '<testcase classname="tests.test_other" name="test_only_a"/>'
        "</testsuite>\n",
        encoding="utf-8",
    )
    rc, d = _check_both(repo, "--junit", "partial.xml", capsys=capsys)
    assert rc == 1
    assert sorted(f["symbol"] for f in d["findings"]) == [
        "tests/test_m.py::TestB.test_ok",
        "tests/test_m.py::test_only_a",
    ]

    # 2. Neither TestA nor TestB represented -> 2 distinct internal findings AND 2 distinct SARIF results.
    (repo / "none.xml").write_text(
        '<testsuite><testcase classname="tests.test_m" name="test_only_a"/></testsuite>\n',
        encoding="utf-8",
    )
    rc, d = _check_both(repo, "--junit", "none.xml", capsys=capsys)
    assert rc == 1
    assert sorted(f["symbol"] for f in d["findings"]) == [
        "tests/test_m.py::TestA.test_ok",
        "tests/test_m.py::TestB.test_ok",
    ]
    sarif_path = tmp_path / "out.sarif"
    assert cli_main([
        "check", "--root", str(repo), "--ci", "--target", "main",
        "--junit", "none.xml", "--format", "sarif", "--output", str(sarif_path),
    ]) == 1
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    assert len({r["partialFingerprints"]["goodfence/v1"] for r in results}) == 2

    # 3. Form-feed (\x0c) XML 1.0 illegal char rejected in BOTH engines.
    (repo / "ff.xml").write_bytes(b"<testsuite>\x0c<testcase classname='tests.test_m' name='test_only_a'/></testsuite>")
    rc, d = _check_both(repo, "--junit", "ff.xml", capsys=capsys)
    assert rc == 1 and d["findings"][0]["actual"] == "invalid-junit-xml"
    assert d["findings"][0]["file"] == "ff.xml"

    # 4. Relative vs absolute --junit produce identical repo-relative POSIX file labels in findings & SARIF.
    abs_ff = str(repo / "ff.xml")
    rc_abs, d_abs = _check_both(repo, "--junit", abs_ff, capsys=capsys)
    assert rc_abs == 1 and d_abs["findings"][0]["file"] == "ff.xml"
    sarif_abs = tmp_path / "abs.sarif"
    assert cli_main([
        "check", "--root", str(repo), "--ci", "--target", "main",
        "--junit", abs_ff, "--format", "sarif", "--output", str(sarif_abs),
    ]) == 1
    sdoc = json.loads(sarif_abs.read_text(encoding="utf-8"))
    assert sdoc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "ff.xml"

    # 5. Mixed-code CI reads JUnit at most once in Python policy.py.
    (repo / "src/app.py").write_text("x = 2\n", encoding="utf-8")
    git_commit_all(repo, "touch code")
    import goodfence.policy as policy_mod
    real_reader = policy_mod.read_junit_safe_labeled
    calls = 0

    def counting_reader(r: Path, jp: str) -> tuple[str, bytes]:
        nonlocal calls
        calls += 1
        return real_reader(r, jp)

    monkeypatch.setattr(policy_mod, "read_junit_safe_labeled", counting_reader)
    rc_py, _ = _run_py_check(repo, "--junit", "partial.xml", capsys=capsys)
    assert rc_py == 1 and calls == 1, f"expected 1 JUnit read, got {calls}"


def test_native_parity_runs_executed(native_binary: Path | None, tmp_path: Path, capsys) -> None:
    if native_binary is None:
        pytest.skip("native Rust binary not built (Python-only CI; reproducer: ASTRA-MC-02)")
    # Of tests that run side by side, another process may have made every other comparison.
    before = _NATIVE_PARITY_RUNS
    repo = tmp_path / "own"
    _init_team_repo(repo, {"tests/test_ok.py": "def test_a(x):\n    assert x == 1\n"})
    rc, d = _check_both(repo, capsys=capsys)
    assert rc == 0, d
    assert _NATIVE_PARITY_RUNS == before + 1, "expected a native Rust parity run when the binary is available"
