"""Tests for protected variant authority, dated waivers, file sizes, test skips, dual-read, and CLI."""

from __future__ import annotations

import tempfile
from pathlib import Path

from goodfence.baseline import BASELINE_REL, DETECTOR_VERSION, parse_baseline_toml
from goodfence.cli import main as cli_main
from tests._kit import git_commit_all, git_init_and_commit, run_check_json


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
            'schema = 1\n\n[[variant]]\ntokens = 500\n'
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
        git_init_and_commit(root, {"pkg/a.py": "def f():\n    return 1\n"})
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
            'in_cycle = 0\n'
            'acyclic = ["pkg.a"]\n\n'
            '[suppressions]\n'
            '"python:pkg" = 0\n'
        )
        bl_path.write_text(minimal_bl, encoding="utf-8")
        assert cli_main(["migrate", "--root", str(root)]) == 0
        out1 = capsys.readouterr().out
        assert "upgraded" in out1
        migrated_text = bl_path.read_text(encoding="utf-8")
        assert f'detector = "{DETECTOR_VERSION}"' in migrated_text
        assert "[limits]" in migrated_text

        # Second run is idempotent
        assert cli_main(["migrate", "--root", str(root)]) == 0
        out2 = capsys.readouterr().out
        assert "already at" in out2

        # Unknown detector tag `goodfence/9` is rejected with exit 2
        bl_path.write_text(migrated_text.replace(DETECTOR_VERSION, "goodfence/9"), encoding="utf-8")
        assert cli_main(["migrate", "--root", str(root)]) == 2
        err_out = capsys.readouterr().err
        assert "schema/detector mismatch" in err_out
