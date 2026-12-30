"""Tests for protected variant authority, dated waivers, file sizes, test skips, dual-read, and CLI."""

from __future__ import annotations

import base64
from dataclasses import fields
import datetime
import hashlib
import json
import os
import subprocess
import tempfile
import tokenize
import tomllib
from pathlib import Path

import pytest

from goodfence import bootstrap, cli, cli_full, policy
from goodfence.baseline import (
    BASELINE_REL, DETECTOR_VERSION, VARIANTS_REL, WAIVERS_REL,
    format_baseline_toml, parse_baseline_toml, parse_variants_toml, toml_str,
)
from goodfence.cli import main as cli_main
from goodfence.config import CONFIG_REL, format_config, parse_config
from goodfence.langs.registry import scan_files
from goodfence.model import CloneFamily
from goodfence.ratchet import scan_diff_test_skips
from goodfence.sarif import safe_display_text
from tests._kit import git_commit_all, git_init_and_commit, git_run, run_check_json


def _make_py_clone_file() -> str:
    body_a = "\n".join(
        ["    acc = a.scale() + b.bias()"]
        + [f"    if acc + {k} > a.lim_{k}():\n        acc = acc * b.wt_{k}() + a.off_{k}()" for k in range(1, 16)]
        + ["    return acc.clamp(a.lo(), b.hi())"]
    )
    body_b = "\n".join(
        ["    res = x.scale() + y.bias()"]
        + [f"    if res + {k} > x.lim_{k}():\n        res = res * y.wt_{k}() + x.off_{k}()" for k in range(1, 16)]
        + ["    return res.clamp(x.lo(), y.hi())"]
    )
    return f"def fn_a(a, b):\n{body_a}\n\ndef fn_b(x, y):\n{body_b}\n"


def _binary_assets() -> dict[str, bytes]:
    png = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jDioAAAAASUVORK5CYII="
    )
    jpeg = base64.b64decode(
        "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwg"
        "JC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAAAAAAAAAA"
        "AAAAB//EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8Af3//2Q=="
    )
    comment = b"x" * 8210 + b"\x00\r"
    jpeg = jpeg[:2] + b"\xff\xfe" + (len(comment) + 2).to_bytes(2, "big") + comment + jpeg[2:]

    pdf = b"%PDF-1.7\r%\xe2\xe3\xcf\xd3\r"
    offsets = []
    for number, body in enumerate((
        b"/Type /Catalog /Pages 2 0 R",
        b"/Type /Pages /Kids [3 0 R] /Count 1",
        b"/Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] /Resources << >>",
    ), 1):
        offsets.append(len(pdf))
        pdf += f"{number} 0 obj\r".encode() + b"<< " + body + b" >>\rendobj\r"
    xref = len(pdf)
    pdf += b"xref\r0 4\r0000000000 65535 f\r\n"
    pdf += b"".join(f"{offset:010d} 00000 n\r\n".encode() for offset in offsets)
    pdf += f"trailer\r<< /Size 4 /Root 1 0 R >>\rstartxref\r{xref}\r%%EOF\r".encode()

    assert len(png) == 68 and png[8] == 0 and png[11] == 13
    assert jpeg.index(b"\x00") > 8200 and jpeg.index(b"\r") > 8200
    assert b"\x00" not in pdf and "\ufffd" in pdf.decode(errors="replace")
    return {"assets/pixel.png": png, "assets/pixel.jpg": jpeg, "assets/page.pdf": pdf}


@pytest.mark.parametrize(("rel", "source", "rule", "line"), [
    *((rel, src, None, None) for rel, src in _binary_assets().items()),
    ("app/main.js", b"/*\x00*/\rconst value = 1;\n", "goodfence-bare-cr", 1),
    ("app/main.ts", b"/*\xff*/\rconst value = 1;\n", "goodfence-bare-cr", 1),
    ("app/main.py", b"value = 1\rvalue += 2\n", "goodfence-bare-cr", 1),
    ("app/latin1.py", b"# coding: latin-1\n# caf\xe9\rvalue = 1\n", "goodfence-bare-cr", 1),
    ("README.md", "Café\rHeading\n".encode(), "goodfence-bare-cr", 1),
    ("docs/enc.md", "replacement char \ufffd shown\rhidden\n".encode(), "goodfence-bare-cr", 1),
    ("ci/deploy.sh", b"#!/bin/sh\rexit 0\n", "goodfence-bare-cr", 1),
    ("app/check.mts", b"const id = <T>(x: T): T => x;\ntest.skip('case', () => id(1));\n",
     "goodfence-test-skip-added", 2),
    ("app/check.cts", b"const id = <T>(x: T): T => x;\nit.skip('case', () => id(1));\n",
     "goodfence-test-skip-added", 2),
    ("app/cast.mts", b"const n = <any>value;\n/* x */\ntest.skip('b', () => n);\n", "goodfence-test-skip-added", 3),
    ("app/cast.cts", b"const n = <any>value;\n/* x */\ntest.skip('b', () => n);\n", "goodfence-test-skip-added", 3),
], ids=[
    "png", "jpeg", "pdf", "js-nul", "ts-invalid-utf8", "python", "python-invalid-utf8", "markdown",
    "literal-replacement-character", "shell", "mts", "cts", "mts-assertion", "cts-assertion",
])
def test_bare_cr_and_typescript_skip_matrix(tmp_path, capsys, rel, source, rule, line) -> None:
    target = git_init_and_commit(tmp_path, {BASELINE_REL: format_baseline_toml([], {}, {})})
    path = tmp_path / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(source)
    expected = [(rule, "HARD FAIL", rel, line)] if rule else []
    for mode in ((), ("--ci",)):
        if mode:
            git_commit_all(tmp_path, "Add test fixture")
        rc, data = run_check_json(tmp_path, *mode, "--target", target, capsys=capsys)
        assert rc == int(bool(expected))
        assert [(f["rule"], f["severity"], f["file"], f["line"]) for f in data["findings"]] == expected


def test_diff_added_signed_variant_hard_fails_and_is_non_waivable(capsys) -> None:
    """Diff-added signed [[variant]] MUST hard-fail `goodfence-variant-unsigned-new` and reject waivers."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(root, {"pkg/clean.py": "def ok(x):\n    return x + 1\n"})
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "clean baseline")

        (root / "pkg/dup.py").write_text(_make_py_clone_file(), encoding="utf-8")
        (root / ".goodfence/variants.toml").write_text(
            'schema = 1\ndetector = "goodfence/2"\n\n[[variant]]\ntokens = 500\n'
            'members = ["pkg/dup.py::fn_a", "pkg/dup.py::fn_b"]\n'
            'reason = "self-signed bypass attempt"\nparity = "tests/test_p.py"\n'
            'signed = "agent 2026-12-09"\n',
            encoding="utf-8",
        )
        (root / ".goodfence/waivers.toml").write_text(
            'schema = 1\n\n[[waiver]]\nid = "W-BYPASS"\n'
            'rule = "goodfence-variant-unsigned-new"\n'
            'reason = "try waiving variant authority"\nexpires = "2099-12-31"\n',
            encoding="utf-8",
        )
        rc, data = run_check_json(root, "--base", "HEAD", "--as-of", "2026-12-09", capsys=capsys)
        assert rc == 1
        rules = {f["rule"] for f in data["findings"]}
        assert "goodfence-variant-unsigned-new" in rules, f"Variant authority did not trigger: {data}"
        assert "goodfence-baseline-invalid" in rules, "Non-waivable rule in waivers.toml must be rejected"

        (root / ".goodfence/waivers.toml").write_text("schema = 1\n", encoding="utf-8")
        git_commit_all(root, "owner commits signed variant to main")
        rc2, data2 = run_check_json(root, "--base", "HEAD", "--as-of", "2026-12-09", capsys=capsys)
        assert rc2 == 0, f"Protected signed variant should pass: {data2}"


def test_expired_waiver_hard_fails_and_active_waiver_works(capsys) -> None:
    """Verifies dated [[waiver]] enforcement: active waives suppression; expired HARD FAILS."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(root, {"pkg/a.py": "def f():\n    return 1\n"})
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        # Step 1: owner merges dated waiver expiring 2026-12-15 on protected target
        (root / ".goodfence/waivers.toml").write_text(
            'schema = 1\n\n[[waiver]]\nid = "W-SUPP"\n'
            'rule = "goodfence-suppression-grown"\n'
            'reason = "temporary migration"\nexpires = "2026-12-15"\n',
            encoding="utf-8",
        )
        git_commit_all(root, "owner approves dated waiver")

        # Step 2: code change covered by active waiver
        (root / "pkg/a.py").write_text("def f():\n    return 1  # noqa: E501\n", encoding="utf-8")

        rc_ok, data_ok = run_check_json(root, "--base", "HEAD", "--as-of", "2026-12-10", capsys=capsys)
        assert rc_ok == 0, f"Active waiver should pass: {data_ok}"
        assert any("W-SUPP" in n for n in data_ok["waived"])

        rc_exp, data_exp = run_check_json(root, "--base", "HEAD", "--as-of", "2026-12-20", capsys=capsys)
        assert rc_exp == 1
        rules = {f["rule"] for f in data_exp["findings"]}
        assert "goodfence-waiver-expired" in rules
        assert "goodfence-suppression-grown" in rules


def test_diff_test_skip_detector_and_reproducer_exemption(capsys) -> None:
    """Verifies diff-scoped test-skip hard-fail across languages and `reproducer:` exemption."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(
            root,
            {
                "tests/test_sample.py": "def test_ok():\n    assert True\n",
                "crates/demo/src/lib.rs": "pub fn ok() -> i32 { 1 }\n",
                "web/a.test.ts": "test('ok', () => {});\n",
                "App/T.cs": "public class T { [Fact] public void Ok() {} }\n",
                "src/t.cpp": "TEST(Suite, Ok) {}\n",
            },
        )
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        (root / "crates/demo/src/lib.rs").write_text(
            'pub fn ok() -> i32 { 1 }\n#[test]\n#[ignore = "reproducer: bug-42; owner=dev"]\nfn repro() {}\n',
            encoding="utf-8",
        )
        rc_repro, data_repro = run_check_json(root, "--base", "HEAD", capsys=capsys)
        assert rc_repro == 0, f"Reproducer ignore should pass: {data_repro}"

        (root / "tests/test_sample.py").write_text("@pytest.mark.skip(reason='flaky')\ndef test_ok():\n    assert True\n", encoding="utf-8")
        (root / "crates/demo/src/lib.rs").write_text("pub fn ok() -> i32 { 1 }\n#[test]\n#[ignore]\nfn bad() {}\n", encoding="utf-8")
        (root / "web/a.test.ts").write_text("test.skip('flaky', () => {});\n", encoding="utf-8")
        (root / "App/T.cs").write_text("public class T { [Ignore] public void Ok() {} }\n", encoding="utf-8")
        (root / "src/t.cpp").write_text("TEST(Suite, DISABLED_Ok) {}\n", encoding="utf-8")

        rc_skip, data_skip = run_check_json(root, "--base", "HEAD", capsys=capsys)
        assert rc_skip == 1
        skip_files = {f["file"] for f in data_skip["findings"] if f["rule"] == "goodfence-test-skip-added"}
        assert skip_files == {
            "tests/test_sample.py",
            "crates/demo/src/lib.rs",
            "web/a.test.ts",
            "App/T.cs",
            "src/t.cpp",
        }


def test_file_size_limit_and_report_command(capsys) -> None:
    """Verifies file-size hard-fail backstop and `goodfence report --json` output."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(root, {"pkg/huge.py": "x = 1\n" * 2600})
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        rc, data = run_check_json(root, "--base", "HEAD", capsys=capsys)
        assert rc == 1
        assert any(f["rule"] == "goodfence-file-size-limit" for f in data["findings"])

        rc_rep = cli_main(["report", "--root", str(root), "--json"])
        assert rc_rep == 0
        rep_out = capsys.readouterr().out
        assert "pkg/huge.py" in rep_out


def test_detector_tag_validation_accepts_current_and_rejects_unknown_tag(capsys) -> None:
    """Parser accepts `goodfence/1` and fails closed on unknown detector tags like `goodfence/9`."""
    valid_txt = 'schema = 1\ndetector = "goodfence/1"\n\n[limits]\nwarn_lines = 1200\nhard_fail_lines = 2500\n\n[suppressions]\n'
    doc, fams, err = parse_baseline_toml(valid_txt)
    assert err is None and doc is not None and fams == []

    unknown_txt = 'schema = 1\ndetector = "goodfence/9"\n\n[limits]\nwarn_lines = 1200\nhard_fail_lines = 2500\n\n[suppressions]\n'
    doc2, fams2, err2 = parse_baseline_toml(unknown_txt)
    assert doc2 is None and fams2 is None and err2 is not None and "schema/detector mismatch" in err2

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(root, {"pkg/a.py": "def f():\n    return 1\n"})
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        bl_path = root / BASELINE_REL
        bl_text = bl_path.read_text(encoding="utf-8")
        assert f'detector = "{DETECTOR_VERSION}"' in bl_text
        git_commit_all(root, "valid baseline")

        rc_ok, data_ok = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc_ok == 0, f"Valid goodfence/1 baseline must pass: {data_ok}"

        # Unknown detector tag -> hard-fails goodfence-baseline-invalid
        bl_path.write_text(bl_text.replace(DETECTOR_VERSION, "goodfence/9"), encoding="utf-8")
        rc_unk, data_unk = run_check_json(root, "--target", "HEAD", capsys=capsys)
        assert rc_unk == 1
        assert any(f["rule"] == "goodfence-baseline-invalid" for f in data_unk["findings"])


def test_migrate_command_canonicalizes_baseline_is_idempotent_and_rejects_unknown_tag(capsys) -> None:
    """`goodfence migrate` canonicalizes valid `goodfence/1` baselines, is idempotent, and rejects `goodfence/9`."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        git_init_and_commit(root, {
            "pkg/a.py": "def f():\n    return 1\n",
            CONFIG_REL: format_config(warn_lines=500, fail_lines=800, mode="team"),
        })
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        bl_path = root / BASELINE_REL

        # Idempotent on already-canonical baseline
        assert cli_main(["migrate", "--root", str(root)]) == 0
        out0 = capsys.readouterr().out
        assert "already at" in out0

        # Non-canonical valid `goodfence/1` baseline (missing [limits] section) is canonicalized cleanly
        minimal_bl = (
            'schema = 1\n'
            'detector = "goodfence/1"\n\n'
            '[cycles."python:pkg"]\n'
            'modules = 1\n'
            'in_cycle = 1\n'
            'acyclic = ["pkg.a"]\n'
            'cyclic = []\n\n'
            '[suppressions]\n'
            '"python:pkg" = 0\n'
        )
        bl_path.write_text(minimal_bl, encoding="utf-8")
        assert cli_main(["migrate", "--root", str(root)]) == 0
        out1 = capsys.readouterr().out
        assert "canonicalized" in out1
        migrated_text = bl_path.read_text(encoding="utf-8")
        assert 'detector = "goodfence/1"' in migrated_text  # canonicalizing keeps the unit; `--detector` re-measures
        assert "[limits]" in migrated_text
        migrated = tomllib.loads(migrated_text)
        assert migrated["cycles"]["python:pkg"]["cyclic"] == []
        assert migrated["limits"] == {"warn_lines": 500, "hard_fail_lines": 800}

        # Second run is idempotent
        assert cli_main(["migrate", "--root", str(root)]) == 0
        out2 = capsys.readouterr().out
        assert "already at" in out2

        # Unknown detector tag `goodfence/9` is rejected with exit 2
        bl_path.write_text(migrated_text.replace("goodfence/1", "goodfence/9"), encoding="utf-8")
        assert cli_main(["migrate", "--root", str(root)]) == 2
        err_out = capsys.readouterr().err
        assert "schema/detector mismatch" in err_out


def test_policy_schemas_and_language_aliases() -> None:
    for text, error in (
        ("schema = true", "unsupported schema"),
        ('languages = "golang"', "unknown language"),
        ('languages = ["python", "golang"]', "unknown language"),
        ('[cycles]\ngate = ["pyhton"]', "unknown language"),
    ):
        config, err = parse_config(text)
        assert config is None and error in err
    config, err = parse_config('languages = ["TS", "cs", "swift", "kotlin", "py", "rs", "c++"]\n'
                               '[cycles]\ngate = ["mobile", "py", "swift", "js", "c"]')
    assert err is None
    assert config.cycles_gate == ("swift", "kotlin", "python", "jsts", "cpp")
    assert parse_config('languages = "auto"')[1] is None
    assert parse_config('languages = "rust,python"')[1] is None
    assert parse_baseline_toml('schema = true\ndetector = "goodfence/1"')[2]
    assert parse_variants_toml("schema = true")[1]


def test_toml_policy_writes_round_trip_unicode(tmp_path, monkeypatch) -> None:
    value = 'hello😀"\\\t\n\r\x00\x7f\U0010ffff'
    quoted = toml_str(value)
    assert r"\U0001f600" in quoted and r"\U0010ffff" in quoted
    assert tomllib.loads(f"key = {quoted}")["key"] == value
    with pytest.raises(ValueError, match="surrogate"):
        toml_str("\ud800")

    family = CloneFamily(value, 220, ("src/😀.py::f", "src/b.py::g"))
    cycles = {value: {"modules": 1, "in_cycle": 0, "acyclic": [value], "cyclic": []}}
    txt = format_baseline_toml([family], cycles, {value: 0})
    doc, families, err = parse_baseline_toml(txt)
    assert err is None and families == [family]
    assert doc["cycles"] == cycles and doc["suppressions"] == {value: 0}

    monkeypatch.setattr(cli_full, "_require_interactive_tty", lambda _: True)
    reason = "compatible 😀 behavior"
    assert cli.cmd_waive(tmp_path, waiver_id="W-😀", rule="goodfence-clone-new", symbol="😀",
                         reason=reason, expires="2099-01-01") == 0
    waiver, = tomllib.loads((tmp_path / WAIVERS_REL).read_text(encoding="utf-8"))["waiver"]
    assert (waiver["id"], waiver["symbol"], waiver["reason"]) == ("W-😀", "😀", reason)
    assert cli.cmd_variant_add(tmp_path, tokens=220, members=list(family.members), reason=reason,
                               parity="tests/test_😀.py", signed="owner😀") == 0
    variants, err = parse_variants_toml((tmp_path / VARIANTS_REL).read_text(encoding="utf-8"))
    assert err is None and variants == [{
        "tokens": 220, "members": list(family.members), "reason": reason,
        "parity": "tests/test_😀.py", "signed": "owner😀",
    }]


@pytest.mark.parametrize("before, source, expected", [
    ("x = 1\n", b"x = 1\ry = 2\n", 1),
    ("x = 1\n", b"x = 1\r\ny = 2\r\n", 0),
    ("x = 1\ry = 2\nz = 3\n", b"x = 1\ry = 2\n", 1),
])
def test_changed_file_newlines_match_ci_and_local(tmp_path, capsys, before, source, expected) -> None:
    root = tmp_path / "repo"
    git_init_and_commit(root, {
        "pkg/a.py": before,
        CONFIG_REL: format_config(target="main", mode="local"),
    })
    assert cli_main(["init", "--root", str(root)]) == 0
    capsys.readouterr()
    git_commit_all(root, "pinned baseline")
    git_run(root, "checkout", "-b", "change")
    (root / "pkg/a.py").write_bytes(source)
    git_commit_all(root, "change newlines")
    for args in ((), ("--ci",)):
        rc, data = run_check_json(root, "--target", "main", *args, capsys=capsys)
        assert rc == expected, data
        assert [(f["rule"], f["line"]) for f in data["findings"]] == (
            [("goodfence-bare-cr", 1)] if expected else []
        )
    findings = scan_diff_test_skips({}, head_sources={"pkg/a.py": source.decode()})
    assert len(findings) == expected


@pytest.mark.parametrize("directive, expected", [
    ("@pytest.mark.xfail\n", True),
    ('@pytest.mark.xfail(reason="reproducer: issue 42")\n', False),
    ("@unittest.expectedFailure\n", True),
    ('    pytest.xfail("known failure")\n', True),
    ('    pytest.xfail("reproducer: issue 42")\n', False),
])
def test_python_expected_failures_are_test_skips(directive, expected) -> None:
    declaration = "def test_example():\n"
    lines = [directive, declaration] if directive.startswith("@") else [declaration, directive]
    source = "".join(lines) + "    assert True\n"
    line = lines.index(directive) + 1
    findings = scan_diff_test_skips({"test_example.py": [(line, directive.rstrip())]},
                                   head_sources={"test_example.py": source})
    assert [(f.rule, f.line) for f in findings] == ([("goodfence-test-skip-added", line)] if expected else [])


def test_python_tokenize_failure_only_blocks_valid_python(monkeypatch) -> None:
    def fail_tokenization(_readline):
        raise tokenize.TokenError("fixture", (1, 0))

    monkeypatch.setattr(tokenize, "generate_tokens", fail_tokenization)
    rel = "test_example.py"
    added = {rel: [(2, "    assert True")]}
    valid = scan_diff_test_skips(added, head_sources={rel: "def test_example():\n    assert True\n"})
    assert [(f.rule, f.line) for f in valid] == [("goodfence-test-skip-added", 2)]
    assert scan_diff_test_skips(added, head_sources={rel: "def ?\n    assert True\n"}) == []


def test_optional_scan_warnings_are_advisory_end_to_end(tmp_path) -> None:
    baseline = tmp_path / BASELINE_REL
    baseline.parent.mkdir()
    baseline.write_text(format_baseline_toml([], {}, {}), encoding="utf-8")
    bundle = policy.load_policy_from_worktree(tmp_path)
    as_of = datetime.date(2026, 12, 10)

    py_snap = scan_files({
        "pkg_a/__init__.py": "",
        "pkg_a/a.py": "import pkg_b.b\n",
        "pkg_b/__init__.py": "",
        "pkg_b/b.py": "import pkg_a.a\n",
        "pkg_c/broken.py": "def ?\n",
    }, ("python",))
    py_findings, _, _ = policy.evaluate_snapshot_against_policy(py_snap, [], {}, {}, bundle, as_of=as_of)
    assert [(f.severity, f.rule) for f in py_findings] == [
        ("WARN", "goodfence-parse-skipped"), ("WARN", "goodfence-cycle-cross-shard"),
    ]
    assert py_findings[0].file == "pkg_c/broken.py"
    assert py_findings[1].actual == "{python:pkg_a, python:pkg_b} (2 modules)"

    ts_snap = scan_files({
        "app/a.ts": "import { b } from '../shared/b';\nexport const a = b;\n",
        "shared/b.ts": "import { a } from '../app/a';\nexport const b = a;\n",
    }, ("jsts",))
    ts_findings, _, _ = policy.evaluate_snapshot_against_policy(ts_snap, [], {}, {}, bundle, as_of=as_of)
    assert [(f.severity, f.rule) for f in ts_findings] == [("WARN", "goodfence-cycle-cross-shard")]

    cpp_snap = scan_files({
        "include/a.h": '#include "../src/b.h"\n',
        "src/b.h": '#include "../include/a.h"\n',
    }, ("cpp",))
    cpp_findings, _, _ = policy.evaluate_snapshot_against_policy(cpp_snap, [], {}, {}, bundle, as_of=as_of)
    assert [(f.severity, f.rule) for f in cpp_findings] == [("WARN", "goodfence-cycle-cross-shard")]

    acyclic = scan_files({
        "pkg_a/__init__.py": "", "pkg_a/a.py": "import pkg_b.b\n",
        "pkg_b/__init__.py": "", "pkg_b/b.py": "x = 1\n",
        "app/a.ts": "import { b } from '../shared/b';\nexport const a = b;\n",
        "shared/b.ts": "export const b = 1;\n",
        "include/a.h": '#include "../src/b.h"\n', "src/b.h": "int b = 1;\n",
    }, ("python", "jsts", "cpp"))
    acyclic_findings, _, _ = policy.evaluate_snapshot_against_policy(acyclic, [], {}, {}, bundle, as_of=as_of)
    assert [f for f in acyclic_findings if f.rule == "goodfence-cycle-cross-shard"] == []


def test_attach_non_bmp_target_writes_valid_toml(tmp_path) -> None:
    root = tmp_path / "repo"
    git_init_and_commit(root, {"pkg/a.py": "x = 1\n"})
    git_run(root, "branch", "rel-😀")
    assert cli_main(["attach", str(root), "--target", "rel-😀", "--mode", "local"]) == 0
    raw = (root / CONFIG_REL).read_text(encoding="utf-8")
    assert r"\U0001f600" in raw
    assert tomllib.loads(raw)["target"] == "rel-😀"


def test_single_file_pin_snapshot_is_inside_rmw(tmp_path, monkeypatch, capsys) -> None:
    root = tmp_path / "repo"
    git_init_and_commit(root, {CONFIG_REL: format_config(mode="local")})
    assert cli_main(["init", "--root", str(root)]) == 0
    capsys.readouterr()
    baseline = root / BASELINE_REL
    updated = baseline.read_bytes() + b"\n# changed while waiting for the RMW\n"
    real_rmw = policy.safe_rmw_repo_file

    def change_before_transform(pin_root, pin_rel, transform, **kwargs):
        def transform_after_change(existing):
            baseline.write_bytes(updated)
            return transform(existing)
        return real_rmw(pin_root, pin_rel, transform_after_change, **kwargs)

    monkeypatch.setattr(policy, "safe_rmw_repo_file", change_before_transform)
    pin = policy.update_local_policy_pin_file(root, BASELINE_REL)
    assert pin is not None
    assert json.loads(pin.read_bytes())["files"][BASELINE_REL]["sha256"] == hashlib.sha256(updated).hexdigest()
    pin.write_text("{malformed json", encoding="utf-8")
    assert policy.update_local_policy_pin_file(root, BASELINE_REL) is None
    assert pin.read_text(encoding="utf-8") == "{malformed json"


@pytest.mark.parametrize("args", [
    ["accept"],
    ["migrate"],
    ["waive", "--id", "W-1", "--rule", "goodfence-clone-new", "--reason", "fixture", "--expires", "2099-01-01"],
    ["variant", "add", "--tokens", "220", "--members", "a.py::f,b.py::g", "--reason", "fixture",
     "--parity", "test_parity.py", "--signed", "owner"],
])
def test_single_file_edit_exits_two_when_pin_update_fails(tmp_path, monkeypatch, capsys, args) -> None:
    root = tmp_path / "repo"
    git_init_and_commit(root, {CONFIG_REL: format_config(mode="local")})
    assert cli_main(["init", "--root", str(root)]) == 0
    capsys.readouterr()
    if args == ["migrate"]:
        baseline = root / BASELINE_REL
        baseline.write_bytes(baseline.read_bytes() + b"\n# noncanonical\n")
        assert policy.write_local_policy_pin(root)
    monkeypatch.setattr(cli_full, "_require_interactive_tty", lambda _: True)
    monkeypatch.setattr(cli_full, "update_local_policy_pin_file", lambda *_: None)
    assert cli_main([*args, "--root", str(root)]) == 2
    assert "failed to update local policy pin" in capsys.readouterr().err


def test_init_exits_two_when_pin_write_fails(tmp_path, monkeypatch, capsys) -> None:
    root = tmp_path / "repo"
    git_init_and_commit(root, {CONFIG_REL: format_config(mode="local")})
    monkeypatch.setattr(bootstrap, "write_local_policy_pin", lambda _: None)
    assert cli_main(["init", "--root", str(root)]) == 2
    assert "failed to write local policy pin" in capsys.readouterr().err


@pytest.fixture
def guard_root(tmp_path):
    return tmp_path / "repo"


def _guard_repo(root, capsys, globs=(), *, files=None, mode="team"):
    git_init_and_commit(root, {
        CONFIG_REL: format_config(target="main", mode=mode, protected_globs=globs),
        **(files or {}),
    })
    assert cli_main(["init", "--root", str(root)]) == 0
    capsys.readouterr()
    git_commit_all(root, "baseline")
    git_run(root, "checkout", "-b", "change")


def _check_guard_ci(root, capsys):
    git_commit_all(root, "proposed changes")
    return run_check_json(root, "--ci", "--target", "main", capsys=capsys)


def _protected_notice(path):
    return f"[OWNER REVIEW REQUIRED] protected path changed: {path}"


def _finding_sites(data):
    return [(f["rule"], f["symbol"], f["file"]) for f in data["findings"]]


@pytest.mark.parametrize("mixed", [False, True])
def test_ruff_config_isolation(guard_root, capsys, mixed) -> None:
    ruff = ".ruff.toml"
    settings = '[lint]\nselect = ["F"]\n'
    _guard_repo(guard_root, capsys, (ruff,), files={ruff: settings, "app.py": "x = 1\n"})
    (guard_root / ruff).write_text("[lint]\nselect = []\n" if mixed else settings + "# explanation\n", encoding="utf-8")
    if mixed:
        (guard_root / "app.py").write_text("x = 2\n", encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == int(mixed)
    assert _finding_sites(data) == ([("goodfence-policy-mixed", "protected-path", ruff)] if mixed else [])
    assert data["notices"] == ([] if mixed else [_protected_notice(ruff)])
    if mixed:
        finding, = data["findings"]
        assert finding["severity"] == "HARD FAIL" and finding["line"] == 1
        assert finding["expected"] == "separate change containing only protected paths"
        assert finding["actual"] == "changed with 1 unprotected path(s)"


def test_accept_tightening_with_code(guard_root, capsys) -> None:
    _guard_repo(guard_root, capsys, (".ruff.toml",), files={"app.py": "x = 1  # noqa: E501\n"})
    (guard_root / "app.py").write_text("x = 2\n", encoding="utf-8")
    assert cli_main(["accept", "--root", str(guard_root)]) == 0
    capsys.readouterr()
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == 0 and data["findings"] == []
    notice, = data["notices"]
    assert notice.startswith("[TIGHTENED] ") and "suppression" in notice


_REQUIRE_NATIVE = os.environ.get("GOODFENCE_REQUIRE_NATIVE") == "1"
_INST_GLOBS = (".ruff.toml", "**/AGENTS.md", "**/AGENTS.override.md", "**/CLAUDE.md",
               "**/CLAUDE.local.md", "**/GEMINI.md", "**/.claude/rules/**", "**/.agents/rules/**")
@pytest.mark.parametrize("path, action, extra, expected_rc, want_notice", [
    *((p, "write", "app.py", 1, False) for p in ("AGENTS.md", "pkg/AGENTS.md", "CLAUDE.md", "CLAUDE.local.md",
        "GEMINI.md", "AGENTS.override.md", ".claude/rules/x.md", ".agents/rules/a.md", "agents.md")),
    ("AGENTS.md", "delete", "app.py", 1, False), ("AGENTS.md", "rename", "app.py", 1, False),
    ("AGENTS.md", "write", "", 0, True), ("AGENTS.md", "write", ".ruff.toml", 0, True),
    ("README.md", "write", "app.py", 0, False)])
def test_protected_instruction_parity(guard_root, capsys, native_binary,
                                      path, action, extra, expected_rc, want_notice) -> None:
    if _REQUIRE_NATIVE or os.environ.get("GOODFENCE_REQUIRE_NATIVE") == "1" or "GOODFENCE_NATIVE_BIN" in os.environ:
        assert native_binary is not None and os.environ.get("GOODFENCE_NATIVE_BIN", "1")
    base = {"app.py": "x = 1\n", ".ruff.toml": "[lint]\n", **({} if path == "agents.md" else {"AGENTS.md": "rules\n"})}
    _guard_repo(guard_root, capsys, _INST_GLOBS, files=base)
    target = guard_root / path
    if action == "delete":
        target.unlink()
    elif action == "rename":
        git_run(guard_root, "mv", path, "notes.md")
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("updated\n", encoding="utf-8")
    if extra:
        (guard_root / extra).write_text("x = 2\n" if extra == "app.py" else "[lint]\n# ok\n", encoding="utf-8")
    runs = [_check_guard_ci(guard_root, capsys)]
    if native_binary is not None:
        cmd = [str(native_binary), "check", "--root", ".", "--ci", "--target", "main", "--json", "--no-cache"]
        proc = subprocess.run(cmd, cwd=guard_root, capture_output=True, text=True, check=False, timeout=30)
        assert proc.stdout.lstrip().startswith("{"), (proc.stdout, proc.stderr)
        runs.append((proc.returncode, json.loads(proc.stdout)))
    assert len(runs) == (2 if native_binary is not None else 1)
    for rc, data in runs:
        assert rc == expected_rc and bool(data["notices"]) is want_notice
        assert {f["severity"] for f in data["findings"]} == ({"HARD FAIL"} if expected_rc else set())
        assert {f["rule"] for f in data["findings"]} == ({"goodfence-policy-mixed"} if expected_rc else set())


@pytest.mark.parametrize("before, after, reasons", [
    (("doc-a",), ("doc-a", "doc-b"), ("added `doc-b`",)),
    (("doc-a", "doc-b"), ("doc-a",), ("removed `doc-b`",)),
    (("doc-a",), ("**",), ("added `**`", "removed `doc-a`")),
    (("a", "b"), ("b", "a"), ()),
    (("a",), ("a", "a"), ()),
    ((), ("a",), ("added `a`",)),
])
def test_protected_globs_symmetric_boundary(guard_root, capsys, before, after, reasons) -> None:
    files = None if before else {CONFIG_REL: 'target = "main"\nprotected_globs = []\n'}
    _guard_repo(guard_root, capsys, before, files=files)
    (guard_root / CONFIG_REL).write_text(format_config(target="main", mode="team", protected_globs=after), encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == 0 and data["findings"] == []
    assert data["notices"] == (
        [f"[OWNER REVIEW REQUIRED] policy-only loosening: config.protected_globs {reason}" for reason in reasons]
        if reasons else [f"[POLICY EDITED] Changed policy files: {CONFIG_REL}"]
    )


@pytest.mark.parametrize("before, after, path, reason", [
    ((), ("doc-a",), "app.py", "added `doc-a`"),
    (("doc-a",), (), "doc-a", "removed `doc-a`"),
    (("doc-a",), ("doc-a", "doc-b"), "app.py", "added `doc-b`"),
])
def test_boundary_edit_requires_policy_only_change(guard_root, capsys, before, after, path, reason) -> None:
    _guard_repo(guard_root, capsys, before)
    (guard_root / path).write_text("x = 1\n", encoding="utf-8")
    (guard_root / CONFIG_REL).write_text(format_config(target="main", mode="team", protected_globs=after), encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == 1 and data["notices"] == []
    assert _finding_sites(data) == [("goodfence-policy-mixed", "policy-diff", CONFIG_REL)]
    assert data["findings"][0]["actual"] == f"config.protected_globs {reason}"


@pytest.mark.parametrize("globs, expected", [(("doc-a",), 1), (("doc-a", "doc-b"), 0)])
def test_protected_globs_partition(guard_root, capsys, globs, expected) -> None:
    _guard_repo(guard_root, capsys, globs)
    for name in ("doc-b", "doc-a"):
        (guard_root / name).write_text("edited\n", encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == expected
    assert _finding_sites(data) == ([("goodfence-policy-mixed", "protected-path", "doc-a")] if expected else [])
    assert data["notices"] == ([] if expected else [_protected_notice("doc-a"), _protected_notice("doc-b")])


@pytest.mark.parametrize("old, new, protected_only, policy_files", [
    (CONFIG_REL, ".ruff.toml", True, (CONFIG_REL,)),
    (".ruff.toml", CONFIG_REL, True, (CONFIG_REL,)),
    (WAIVERS_REL, ".ruff.toml", True, (WAIVERS_REL,)),
    (WAIVERS_REL, "docs/old.toml", False, (WAIVERS_REL,)),
    (WAIVERS_REL, VARIANTS_REL, False, (VARIANTS_REL, WAIVERS_REL)),
    (".ruff.toml", "docs/x", False, ()),
])
def test_policy_path_renames_match_delete_add(guard_root, capsys, monkeypatch, old, new, protected_only, policy_files) -> None:
    _guard_repo(guard_root, capsys, (".ruff.toml",))
    # Hold the parsed policies fixed while varying Git's representation of the paths.
    entries = [("R100", old, new)]
    monkeypatch.setattr(policy, "git_diff_name_status_z", lambda *args, **kwargs: (entries, None))
    rc, renamed = run_check_json(guard_root, "--ci", "--target", "main", capsys=capsys)
    entries[:] = [("D", old, old), ("A", new, new)]
    split_rc, split = run_check_json(guard_root, "--ci", "--target", "main", capsys=capsys)
    assert (rc, renamed["findings"], renamed["notices"]) == (split_rc, split["findings"], split["notices"])
    mixed = not policy_files
    assert rc == int(mixed)
    assert _finding_sites(renamed) == ([("goodfence-policy-mixed", "protected-path", ".ruff.toml")] if mixed else [])
    expected = [_protected_notice(".ruff.toml")] if protected_only else []
    if policy_files:
        expected.append(f"[POLICY EDITED] Changed policy files: {', '.join(policy_files)}")
    assert renamed["notices"] == expected


@pytest.mark.parametrize("with_code", [False, True])
def test_real_protected_rename_to_unprotected_path(guard_root, capsys, with_code) -> None:
    _guard_repo(guard_root, capsys, (".ruff.toml",), files={".ruff.toml": "[lint]\n"})
    git_run(guard_root, "mv", ".ruff.toml", "ruff-settings.toml")
    if with_code:
        (guard_root / "app.py").write_text("x = 1\n", encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert "R100\t.ruff.toml\truff-settings.toml" in git_run(guard_root, "diff", "--name-status", "-M90%", "main").stdout
    assert rc == 1 and data["notices"] == []
    assert _finding_sites(data) == [("goodfence-policy-mixed", "protected-path", ".ruff.toml")]


@pytest.mark.parametrize("old, new", [(".ruff.toml", "docs/x"), ("docs/x", ".ruff.toml")])
def test_protected_copy_counts_destination_only(guard_root, capsys, monkeypatch, old, new) -> None:
    _guard_repo(guard_root, capsys, (".ruff.toml",))
    monkeypatch.setattr(policy, "git_diff_name_status_z", lambda *args, **kwargs: ([("C100", old, new)], None))
    rc, data = run_check_json(guard_root, "--ci", "--target", "main", capsys=capsys)
    assert rc == 0 and data["findings"] == []
    assert data["notices"] == ([_protected_notice(new)] if new == ".ruff.toml" else [])


@pytest.mark.parametrize("change", ["delete", "symlink", "symlink-with-target"])
def test_protected_removal_and_type_change(guard_root, capsys, change) -> None:
    ruff = ".ruff.toml"
    _guard_repo(guard_root, capsys, (ruff,), files={ruff: "[lint]\n"})
    (guard_root / ruff).unlink()
    if change.startswith("symlink"):
        (guard_root / ruff).symlink_to("settings.toml")
    if change == "symlink-with-target":
        (guard_root / "settings.toml").write_text("[lint]\n", encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    status = "D" if change == "delete" else "T"
    assert f"{status}\t{ruff}" in git_run(guard_root, "diff", "--name-status", "main").stdout
    mixed = change == "symlink-with-target"
    assert rc == int(mixed)
    assert _finding_sites(data) == ([("goodfence-policy-mixed", "protected-path", ruff)] if mixed else [])
    assert data["notices"] == ([] if mixed else [_protected_notice(ruff)])


@pytest.mark.parametrize("path, glob, exists", [
    ("app/ruff.toml", "**/ruff.toml", True),
    (".github/workflows/ci.yml", ".github/workflows/**", True),
    (".github/workflows/ci.yml", ".github/workflows/**", False),
])
def test_nested_and_workflow_paths_mix_with_code(guard_root, capsys, path, glob, exists) -> None:
    initial = (
        "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
        if path.endswith(".yml") else "# initial\n"
    )
    edited = initial.replace("name: CI", "name: CI updated") if path.endswith(".yml") else "# edited\n"
    _guard_repo(guard_root, capsys, (glob,), files={path: initial} if exists else None)
    (guard_root / path).parent.mkdir(parents=True, exist_ok=True)
    (guard_root / path).write_text(edited, encoding="utf-8")
    (guard_root / "app.py").write_text("x = 1\n", encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == 1 and _finding_sites(data) == [("goodfence-policy-mixed", "protected-path", path)]


@pytest.mark.parametrize("exists", [True, False])
def test_malformed_workflow_paths_emit_parse_and_mixed(guard_root, capsys, exists) -> None:
    path = ".github/workflows/ci.yml"
    _guard_repo(guard_root, capsys, (".github/workflows/**",), files={path: "# initial\n"} if exists else None)
    (guard_root / path).parent.mkdir(parents=True, exist_ok=True)
    (guard_root / path).write_text("# edited\n", encoding="utf-8")
    (guard_root / "app.py").write_text("x = 1\n", encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == 1
    rules = {f["rule"] for f in data["findings"]}
    assert rules == {"goodfence-parse-limit", "goodfence-policy-mixed"}
    assert ("goodfence-policy-mixed", "protected-path", path) in _finding_sites(data)


@pytest.mark.parametrize("exists", [True, False])
def test_malformed_workflow_combines_parse_limit_and_policy_mixed(guard_root, capsys, exists) -> None:
    path = ".github/workflows/ci.yml"
    _guard_repo(guard_root, capsys, (".github/workflows/**",), files={path: "# initial\n"} if exists else None)
    (guard_root / path).parent.mkdir(parents=True, exist_ok=True)
    (guard_root / path).write_text("# edited\n", encoding="utf-8")
    (guard_root / "app.py").write_text("x = 1\n", encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == 1 and set(_finding_sites(data)) == {
        ("goodfence-parse-limit", "workflow-invalid-structure", path),
        ("goodfence-policy-mixed", "protected-path", path),
    }


@pytest.mark.parametrize("with_lowercase", [False, True])
def test_protected_paths_fold_case_and_reject_collisions(guard_root, capsys, with_lowercase) -> None:
    _guard_repo(guard_root, capsys, (".ruff.toml",))
    (guard_root / ".RUFF.toml").write_text("[lint]\n", encoding="utf-8")
    git_run(guard_root, "add", ".RUFF.toml")
    if with_lowercase:
        # Stage the second name directly so the tree is portable to case-insensitive filesystems.
        blob = git_run(guard_root, "hash-object", ".RUFF.toml").stdout.strip()
        git_run(guard_root, "update-index", "--add", "--cacheinfo", f"100644,{blob},.ruff.toml")
    git_run(guard_root, "commit", "-m", "add settings files")
    rc, data = run_check_json(guard_root, "--ci", "--target", "main", capsys=capsys)
    if with_lowercase:
        assert rc == 2 and "Git path collision" in data["error"]
    else:
        assert rc == 0 and data["notices"] == ["[OWNER REVIEW REQUIRED] protected path changed: .RUFF.toml"]
        (guard_root / "new.py").write_text("x = 1")
        git_commit_all(guard_root, "mix protected path with code")
        rc, data = run_check_json(guard_root, "--ci", "--target", "main", capsys=capsys)
        assert rc == 1 and _finding_sites(data) == [("goodfence-policy-mixed", "protected-path", ".RUFF.toml")]


@pytest.mark.parametrize("extra", ["", "tests", "policy", "both"])
def test_protecting_code_paths(guard_root, capsys, extra) -> None:
    _guard_repo(guard_root, capsys, ("app/**",))
    (guard_root / "app").mkdir()
    (guard_root / "app/main.py").write_text("x = 1\n", encoding="utf-8")
    expected = set()
    if extra in ("tests", "both"):
        (guard_root / "tests").mkdir()
        (guard_root / "tests/test_main.py").write_text("def test_ok():\n    val = 1\n    assert val == 1\n", encoding="utf-8")
        expected.add(("goodfence-policy-mixed", "protected-path", "app/main.py"))
    if extra in ("policy", "both"):
        config = format_config(target="main", mode="team", warn_lines=1201, protected_globs=("app/**",))
        (guard_root / CONFIG_REL).write_text(config, encoding="utf-8")
        expected.add(("goodfence-policy-mixed", "policy-diff", CONFIG_REL))
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == bool(expected) and set(_finding_sites(data)) == expected
    assert data["notices"] == ([] if expected else [_protected_notice("app/main.py")])


def _waiver_config(rule, symbol):
    return (
        'schema = 1\n\n[[waiver]]\nid = "W-1"\nreason = "fixture"\nexpires = "2099-01-01"\n'
        f"rule = {toml_str(rule)}\nsymbol = {toml_str(symbol)}\n"
    )


@pytest.mark.parametrize("symbol", ["protected-path", "*"])
@pytest.mark.parametrize("loosen", [False, True])
def test_protected_path_findings_cannot_be_waived(guard_root, capsys, symbol, loosen) -> None:
    globs = (".ruff.toml",)
    _guard_repo(guard_root, capsys, globs, files={WAIVERS_REL: _waiver_config("goodfence-policy-mixed", symbol)})
    (guard_root / ".ruff.toml").write_text("[lint]\n", encoding="utf-8")
    (guard_root / "app.py").write_text("x = 1\n", encoding="utf-8")
    if loosen:
        config = format_config(target="main", mode="team", protected_globs=(*globs, "doc-a"))
        (guard_root / CONFIG_REL).write_text(config, encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == 1 and data["waived"] == [] and data["notices"] == []
    sites = _finding_sites(data)
    assert ("goodfence-policy-mixed", "protected-path", ".ruff.toml") in sites
    assert any(rule == "goodfence-baseline-invalid" and file == WAIVERS_REL for rule, _, file in sites)
    assert (("goodfence-policy-mixed", "policy-diff", CONFIG_REL) in sites) == loosen


def test_policy_edited_in_json_sarif_and_text(guard_root, capsys) -> None:
    _guard_repo(guard_root, capsys)
    config = guard_root / CONFIG_REL
    config.write_text(config.read_text(encoding="utf-8") + "# editorial change\n", encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    notice = f"[POLICY EDITED] Changed policy files: {CONFIG_REL}"
    assert rc == 0 and data["findings"] == [] and data["notices"] == [notice]
    argv = ["check", "--root", str(guard_root), "--ci", "--target", "main"]
    assert cli_main([*argv, "--format", "sarif"]) == 0
    invocation, = json.loads(capsys.readouterr().out)["runs"][0]["invocations"]
    assert invocation["toolExecutionNotifications"] == [{"level": "note", "message": {"text": notice}}]
    assert cli_main(argv) == 0
    assert capsys.readouterr().out.splitlines()[0] == notice


def test_policy_edited_accompanies_invalid_waiver_reason(guard_root, capsys) -> None:
    waiver = _waiver_config("goodfence-clone-new", "*")
    _guard_repo(guard_root, capsys, files={WAIVERS_REL: waiver})
    (guard_root / WAIVERS_REL).write_text(waiver.replace('reason = "fixture"', 'reason = ""'), encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == 1
    assert _finding_sites(data) == [("goodfence-baseline-invalid", "waiver[0]", WAIVERS_REL)]
    assert data["notices"] == [f"[POLICY EDITED] Changed policy files: {WAIVERS_REL}"]


def test_tightening_with_baseline_comment_emits_only_tightened(guard_root, capsys) -> None:
    _guard_repo(guard_root, capsys)
    (guard_root / CONFIG_REL).write_text(format_config(target="main", mode="team", warn_lines=1199), encoding="utf-8")
    baseline = guard_root / BASELINE_REL
    baseline.write_text(baseline.read_text(encoding="utf-8") + "# editorial change\n", encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == 0 and data["findings"] == []
    assert data["notices"] == ["[TIGHTENED] config.size.warn_lines lowered (1200 -> 1199)"]


@pytest.mark.parametrize("glob", [
    "", "/", "/x", "dir/", "a//b", "./x", ".", "../x", "a/../b", "a/./b", "**/",
    "**.toml", "docs/**.md", ".ruff.toml ", " .ruff.toml", "a/ /b", "docs /a",
    ".ruff.toml\u200b", "a\u00a0b", "a\x00b", "a\nb", "a\rb", "a\tb", "a\x7fb", "a\u0085b",
    ".github\\CODEOWNERS", CONFIG_REL, BASELINE_REL, WAIVERS_REL, VARIANTS_REL,
])
def test_protected_globs_reject_invalid_patterns(glob) -> None:
    config, error = parse_config(f"protected_globs = [{toml_str(glob)}]")
    assert config is None and error.startswith(f"{CONFIG_REL}: `protected_globs` entries")


@pytest.mark.parametrize("value", ['"a"', '[1]', '["a", true]'])
def test_protected_globs_requires_list_of_strings(value) -> None:
    assert parse_config(f"protected_globs = {value}") == (None, f"{CONFIG_REL}: `protected_globs` must be a list of strings")


def test_protected_globs_formatter_compatibility_and_round_trip() -> None:
    default = format_config()
    # The exact default bytes from the release before protected_globs.
    assert hashlib.sha256(default.encode()).hexdigest() == "8a798f659520e31a0affba08e6df8dd281e798072cc2cd637cb890e3373acf04"
    assert format_config(protected_globs=()) == default
    assert parse_config(default)[0].protected_globs == parse_config("protected_globs = []")[0].protected_globs == ()
    globs = (
        "émoji🦊/**", "[!a-z]*", "a b", '**', '*', "dir/**", ".ruff.toml", "[", "eslint.config.*",
        "**/ruff.toml", 'we"ird', ".ruff.toml",
    )
    text = format_config(protected_globs=globs)
    assert list(tomllib.loads(text).items())[6:8] == [("vendor_globs", []), ("protected_globs", list(globs))]
    config, error = parse_config(text)
    assert error is None and config.protected_globs == tuple(sorted(set(globs)))
    assert fields(config)[-1].name == "protected_globs"


def test_display_escapes_unicode_format_characters() -> None:
    assert safe_display_text("émoji🦊\u200b\u2060\U000e0001") == r"émoji🦊\u200b\u2060\U000e0001"


def test_guard_ci_target_tip_vs_worktree_merge_base(guard_root, capsys) -> None:
    _guard_repo(guard_root, capsys, files={".ruff.toml": "[lint]\n", "app.py": "x = 1\n"})
    (guard_root / ".ruff.toml").write_text("[lint]\nselect = []\n", encoding="utf-8")
    (guard_root / "app.py").write_text("x = 2\n", encoding="utf-8")
    git_commit_all(guard_root, "edit settings and code")
    git_run(guard_root, "checkout", "main")
    config = format_config(target="main", mode="team", protected_globs=(".ruff.toml",))
    (guard_root / CONFIG_REL).write_text(config, encoding="utf-8")
    git_commit_all(guard_root, "enable isolation on target")
    git_run(guard_root, "checkout", "change")
    rc, preview = run_check_json(guard_root, "--target", "main", capsys=capsys)
    assert rc == 0 and preview["notices"] == [] and preview["findings"] == []
    rc, ci = run_check_json(guard_root, "--ci", "--target", "main", capsys=capsys)
    assert rc == 1 and _finding_sites(ci) == [("goodfence-policy-mixed", "protected-path", ".ruff.toml")]


def test_ci_applies_guard_with_local_config(guard_root, capsys) -> None:
    _guard_repo(guard_root, capsys, (".ruff.toml",), mode="local")
    (guard_root / ".ruff.toml").write_text("[lint]\n", encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == 0 and data["notices"] == [_protected_notice(".ruff.toml")]


@pytest.mark.parametrize("globs", [(), ("doc-a", "doc-b")])
def test_protected_globs_scan_and_match_cost(guard_root, capsys, monkeypatch, globs) -> None:
    _guard_repo(guard_root, capsys, globs, files={"app.py": "x = 1\n"})
    if globs:
        config = format_config(target="main", mode="team", protected_globs=(globs[1], *globs))
        (guard_root / CONFIG_REL).write_text(config, encoding="utf-8")
    (guard_root / "app.py").write_text("x = 2\n", encoding="utf-8")
    real_scan = policy._scan_for_policy
    real_match = policy.matches_any_glob
    scans = []
    matches = []

    def count_scan(repo, cfg, langs, *, tree_oid):
        scans.append(cfg)
        return real_scan(repo, cfg, langs, tree_oid=tree_oid)

    def count_match(path, patterns):
        matches.append(path)
        return real_match(path, patterns)

    monkeypatch.setattr(policy, "_scan_for_policy", count_scan)
    monkeypatch.setattr(policy, "matches_any_glob", count_match)
    rc, data = _check_guard_ci(guard_root, capsys)
    assert rc == 0 and data["findings"] == []
    assert len(scans) == 1 and matches == (["app.py"] if globs else [])
    assert data["notices"] == ([f"[POLICY EDITED] Changed policy files: {CONFIG_REL}"] if globs else [])


@pytest.mark.parametrize("suppression", ["", "  # noqa: E501"])
def test_keyless_policy_preserves_suppression_findings_and_status(guard_root, capsys, suppression) -> None:
    _guard_repo(guard_root, capsys, files={".ruff.toml": '[lint]\nselect = ["F"]\n', "app.py": "x = 1\n"})
    (guard_root / ".ruff.toml").write_text("[lint]\nselect = []\n", encoding="utf-8")
    (guard_root / "app.py").write_text(f"x = 2{suppression}\n", encoding="utf-8")
    rc, data = _check_guard_ci(guard_root, capsys)
    assert data["notices"] == []
    assert rc == bool(suppression)
    expected = [("goodfence-suppression-grown", "suppressions.python:root", "app.py")] if suppression else []
    assert _finding_sites(data) == expected
    assert [f["line"] for f in data["findings"]] == ([1] if suppression else [])
