"""Policy Authority v2 kill tests: all 13 V3 states (a1..e4), L1-L4, strict config, dot-dirs, and local pins."""

from __future__ import annotations

import datetime
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest

from goodfence.baseline import BASELINE_REL, VARIANTS_REL, format_baseline_toml, parse_baseline_toml
from goodfence.cli import main as cli_main
from goodfence.config import CONFIG_REL, format_config, matches_any_glob, parse_config
from goodfence.cycles import compute_all_cycles, evaluate_cycles
from goodfence.langs.registry import scan_files
from goodfence.model import Finding
from goodfence.policy import _dedupe_findings, evaluate_policy_check
from tests._kit import git_commit_all, git_init_and_commit, git_run, run_check_json


def _make_py_clone_body(fn_name: str, a: str, b: str, acc: str) -> str:
    lines = [f"def {fn_name}({a}, {b}):", f"    {acc} = {a}.scale() + {b}.bias()"]
    for k in range(1, 16):
        lines.append(f"    if {acc} + {k} > {a}.lim_{k}():")
        lines.append(f"        {acc} = {acc} * {b}.wt_{k}() + {a}.off_{k}()")
    lines.append(f"    return {acc}.clamp({a}.lo(), {b}.hi())")
    return "\n".join(lines) + "\n"


def test_dedupe_csharp_cycles_from_two_file_sets() -> None:
    def evaluate(suffix: str, blank_lines: int) -> list[Finding]:
        files = {
            f"App/A{suffix}.cs": "\n" * blank_lines + "using App.B;\nnamespace App.A { class A {} }\n",
            f"App/B{suffix}.cs": "\n\nusing App.A;\nnamespace App.B { class B {} }\n",
        }
        cycles = compute_all_cycles(scan_files(files, ["csharp"]).graphs)
        baseline = {"csharp:App": {"in_cycle": 0, "acyclic": ["App.A", "App.B"]}}
        return evaluate_cycles(cycles, baseline)

    first = evaluate("1", 3)
    second = evaluate("2", 1)
    legacy = _dedupe_findings([replace(f, file=BASELINE_REL, line=1) for f in first + second])
    assert len(legacy) == 2
    for findings in (first + second, second + first):
        deduped = _dedupe_findings(findings)
        assert len(deduped) == len(legacy)
        assert [(f.symbol, f.file, f.line) for f in deduped] == [
            ("csharp:App::App.A", "App/A1.cs", 4),
            ("csharp:App::App.B", "App/B1.cs", 3),
        ]


def test_dedupe_uses_real_sites_and_retains_distinct_finding_keys() -> None:
    finding = Finding("HARD FAIL", "goodfence-cycle-new", "app/a.py", 2, "app.a", "acyclic", "in cycle", "first")
    fallback = [replace(finding, file=path, line=1) for path in (BASELINE_REL, ".")]
    assert _dedupe_findings([*fallback, finding]) == [finding]
    assert _dedupe_findings([finding, *fallback]) == [finding]
    assert len(_dedupe_findings([finding, replace(finding, severity="WARN")])) == 2
    assert len(_dedupe_findings([finding, replace(finding, actual="in a different cycle")])) == 2

    size = replace(finding, rule="goodfence-file-size", expected="<= 10", actual="11")
    assert len(_dedupe_findings([size, replace(size, file="app/b.py")])) == 2
    for original in (finding, size):
        alternate = replace(original, detail="second")
        assert _dedupe_findings([original, alternate]) == [original]
        assert _dedupe_findings([alternate, original]) == [alternate]


@pytest.mark.parametrize(("moved", "signed"), [
    ("pkg/a.py", False),
    ("pkg/a.py", True),
    ("tests/test_parity.py", True),
])
def test_r100_keeps_clone_policy_verdict(tmp_path, capsys, moved, signed) -> None:
    root = tmp_path / "repo"
    git_init_and_commit(root, {
        "pkg/a.py": _make_py_clone_body("fa", "a", "b", "acc"),
        "pkg/b.py": _make_py_clone_body("fb", "c", "d", "res"),
        "tests/test_parity.py": "def test_parity():\n    assert True\n",
    })
    assert cli_main(["init", "--root", str(root)]) == 0
    capsys.readouterr()
    baseline = root / BASELINE_REL
    doc, families, err = parse_baseline_toml(baseline.read_text(encoding="utf-8"))
    assert err is None and len(families) == 1
    if signed:
        family, = families
        baseline.write_text(format_baseline_toml([], doc["cycles"], doc["suppressions"]), encoding="utf-8")
        members = json.dumps(family.members)
        (root / VARIANTS_REL).write_text(
            f"schema = 1\ndetector = 'goodfence/2'\n[[variant]]\ntokens = {3 * family.tokens}\nmembers = {members}\n"
            'reason = "parallel implementations"\nparity = "tests/test_parity.py"\nsigned = "owner"\n',
            encoding="utf-8",
        )
    git_commit_all(root, "protected clone policy")
    target_rc, target_data = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
    assert target_rc == 0 and not target_data["findings"], target_data

    git_run(root, "checkout", "-b", "move")
    renamed = str(Path(moved).with_stem("moved"))
    git_run(root, "mv", moved, renamed)
    git_commit_all(root, "pure rename")
    assert git_run(root, "diff", "--name-status", "-M", "main", "HEAD").stdout == f"R100\t{moved}\t{renamed}\n"
    rc, data = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
    assert rc == 1 and data["findings"], data
    if signed:
        variants = root / VARIANTS_REL
        variants.write_text(variants.read_text().replace(moved, renamed))
    else:
        from goodfence.policy import rekey_preview
        baseline.write_bytes(rekey_preview(root, "main"))
    successor_base = git_commit_all(root, "persist moved permission")
    for ref in ("main", successor_base):
        rc, data = run_check_json(root, "--ci", "--target", ref, capsys=capsys)
        assert (rc, data["findings"]) == (target_rc, target_data["findings"]), data
    if signed and moved == "pkg/a.py":
        (root / "pkg/c.py").write_text(_make_py_clone_body("fc", "x", "y", "other"), encoding="utf-8")
        git_commit_all(root, "add uncovered third clone member")
        rc, data = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc == 1 and {f["rule"] for f in data["findings"]} == {
            "goodfence-clone-new", "goodfence-policy-mixed", "goodfence-variant-unsigned-new",
        }
        rc, data = run_check_json(root, "--ci", "--target", successor_base, capsys=capsys)
        assert rc == 1
        assert {f["rule"] for f in data["findings"]} == {"goodfence-clone-new"}


def test_policy_only_repair_of_invalid_target(tmp_path, capsys) -> None:
    root = tmp_path / "repo"
    git_init_and_commit(root, {"pkg/app.py": "x = 1\n"})
    assert cli_main(["init", "--root", str(root)]) == 0
    capsys.readouterr()
    config = root / CONFIG_REL
    fixed = format_config(target="main", mode="team", cycles_gate=("mobile", "python"))
    config.write_text(fixed.replace('"python"', '"pyhton"'), encoding="utf-8")
    git_commit_all(root, "broken target config")
    git_run(root, "checkout", "-b", "repair")
    config.write_text(fixed, encoding="utf-8")
    git_commit_all(root, "repair cycle gate")
    rc, data = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
    assert rc == 0 and not data["findings"]
    assert any(n.startswith("[OWNER REVIEW REQUIRED]") for n in data["notices"])

    (root / "pkg/app.py").write_text("x = 2\n", encoding="utf-8")
    git_commit_all(root, "mix code with repair")
    rc, data = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
    assert rc == 1
    assert {f["rule"] for f in data["findings"]} == {"goodfence-baseline-invalid"}


def test_local_pin_checks_bytes_from_policy_descriptor(tmp_path, monkeypatch, capsys) -> None:
    root = tmp_path / "repo"
    git_init_and_commit(root, {"pkg/app.py": "x = 1\n"})
    config = root / CONFIG_REL
    config.parent.mkdir()
    config.write_text(format_config(target="main", mode="local"), encoding="utf-8")
    assert cli_main(["init", "--root", str(root)]) == 0
    capsys.readouterr()
    git_commit_all(root, "pinned policy")
    baseline = root / BASELINE_REL
    original = baseline.read_bytes()
    restored = tmp_path / "restored.toml"
    restored.write_bytes(original)
    baseline.write_bytes(original + b"\n# modified after pinning\n")
    real_open = os.open
    opened = []

    def replace_after_open(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if path == baseline.name:
            opened.append(flags)
            if restored.exists():
                restored.replace(baseline)
        return fd

    monkeypatch.setattr(os, "open", replace_after_open)
    rc, data = run_check_json(root, "--target", "main", capsys=capsys)
    assert len(opened) == 1 and opened[0] & os.O_NOFOLLOW
    assert baseline.read_bytes() == original
    assert rc == 1
    assert [(f["rule"], f["file"]) for f in data["findings"]] == [("goodfence-policy-drift", BASELINE_REL)]


def test_v3_a1_and_a2_bootstrap_onboarding_and_inconsistency_rejection(capsys) -> None:
    """a1: target without .goodfence passes clean bootstrap; a2: bootstrap hiding a live violation fails."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        git_init_and_commit(root, {"src/app.py": "def ok(x):\n    return x + 1\n"})

        # a1: clean onboarding PR on branch
        git_run(root, "checkout", "-b", "feat/bootstrap-clean")
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "bootstrap .goodfence")

        rc_a1, data_a1 = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_a1 == 0, f"a1 clean bootstrap must pass: {data_a1}"
        assert any("BOOTSTRAP" in n for n in data_a1["notices"])

        # a2: onboarding PR hides a live violation (forged baseline suppression cap + waiver)
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/bootstrap-cheat")
        (root / "src/app.py").write_text("def ok(x):\n    return x + 1  # noqa: E501\n", encoding="utf-8")
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        # Tamper baseline to hide extra suppression cap or smuggle waiver
        bl = (root / ".goodfence/baseline.toml").read_text(encoding="utf-8")
        (root / ".goodfence/baseline.toml").write_text(bl.replace('"python:src" = 1', '"python:src" = 5'), encoding="utf-8")
        git_commit_all(root, "forged bootstrap")

        rc_a2, data_a2 = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_a2 == 1, f"a2 forged bootstrap must fail: {data_a2}"
        assert any(f["rule"] == "goodfence-bootstrap-inconsistent" for f in data_a2["findings"])


def test_v3_b1_and_b2_tightening_evaluated_against_prospective_merge_tree(capsys) -> None:
    """b1: tightening 120->100 when main has 101-line file FAILS; b2: tightening 120->110 PASSES."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        git_init_and_commit(root, {"src/a.py": "x = 1\n" * 101})
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(
            format_config(target="main", mode="team", warn_lines=80, fail_lines=120),
            encoding="utf-8",
        )
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline fail_lines=120")

        # b1: tighten 120 -> 100 (breaks main's 101-line src/a.py!)
        git_run(root, "checkout", "-b", "feat/tighten-100")
        (root / ".goodfence/config.toml").write_text(
            format_config(target="main", mode="team", warn_lines=80, fail_lines=100),
            encoding="utf-8",
        )
        git_commit_all(root, "tighten fail_lines to 100")
        rc_b1, data_b1 = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_b1 == 1, f"b1 tightening breaking main must fail: {data_b1}"
        assert any(f["rule"] == "goodfence-file-size-limit" and f["file"] == "src/a.py" for f in data_b1["findings"])

        # b2: tighten 120 -> 110 (main's 101-line src/a.py still fits)
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/tighten-110")
        (root / ".goodfence/config.toml").write_text(
            format_config(target="main", mode="team", warn_lines=80, fail_lines=110),
            encoding="utf-8",
        )
        git_commit_all(root, "tighten fail_lines to 110")
        rc_b2, data_b2 = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_b2 == 0, f"b2 safe tightening must pass: {data_b2}"


def test_v3_c1_c2_c3_and_e2_expired_waiver_and_repair_paths(capsys) -> None:
    """c1: expired W1 fails unrelated PR; c2: fix code + delete W1 passes; c3: policy-only extend passes+notice; e2: extend+code fails."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        git_init_and_commit(
            root,
            {
                "src/big.py": "x = 1\n" * 150,
                "src/other.py": "def g():\n    return 1\n",
            },
        )
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(
            format_config(target="main", mode="team", warn_lines=80, fail_lines=120),
            encoding="utf-8",
        )
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        (root / ".goodfence/waivers.toml").write_text(
            'schema = 1\n\n[[waiver]]\nid = "W1"\n'
            'rule = "goodfence-file-size-limit"\nsymbol = "src/big.py"\n'
            'reason = "temporary split"\nexpires = "2026-12-20"\n',
            encoding="utf-8",
        )
        git_commit_all(root, "main with W1 expiring 2026-12-20")

        # c1: W1 expired (as-of 2026-12-25), unrelated code PR -> FAIL size + waiver-expired
        git_run(root, "checkout", "-b", "feat/c1")
        (root / "src/other.py").write_text("def g():\n    return 2\n", encoding="utf-8")
        git_commit_all(root, "unrelated edit")
        rc_c1, data_c1 = run_check_json(root, "--ci", "--target", "main", "--as-of", "2026-12-25", capsys=capsys)
        assert rc_c1 == 1
        rules_c1 = {(f["rule"], f["symbol"]) for f in data_c1["findings"]}
        assert ("goodfence-file-size-limit", "src/big.py") in rules_c1
        assert ("goodfence-waiver-expired", "W1") in rules_c1

        # c2: repair PR fixes src/big.py AND deletes expired W1 -> PASS!
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/c2")
        (root / "src/big.py").write_text("x = 1\n" * 10, encoding="utf-8")
        (root / ".goodfence/waivers.toml").write_text("schema = 1\n", encoding="utf-8")
        git_commit_all(root, "shrink big.py and remove expired W1")
        rc_c2, data_c2 = run_check_json(root, "--ci", "--target", "main", "--as-of", "2026-12-25", capsys=capsys)
        assert rc_c2 == 0, f"c2 repair (fix code + delete W1) must pass: {data_c2}"

        # c3: policy-only PR extends W1 expiry -> PASS + owner-review NOTICE
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/c3")
        (root / ".goodfence/waivers.toml").write_text(
            'schema = 1\n\n[[waiver]]\nid = "W1"\n'
            'rule = "goodfence-file-size-limit"\nsymbol = "src/big.py"\n'
            'reason = "temporary split"\nexpires = "2027-01-15"\n',
            encoding="utf-8",
        )
        git_commit_all(root, "extend W1 expiry only")
        rc_c3, data_c3 = run_check_json(root, "--ci", "--target", "main", "--as-of", "2026-12-25", capsys=capsys)
        assert rc_c3 == 0, f"c3 policy-only expiry extension must pass with notice: {data_c3}"
        assert any("OWNER REVIEW REQUIRED" in n for n in data_c3["notices"])

        # e2: extending W1 expiry + code edit in same PR -> HARD FAIL goodfence-policy-mixed
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/e2")
        (root / "src/other.py").write_text("def g():\n    return 3\n", encoding="utf-8")
        (root / ".goodfence/waivers.toml").write_text(
            'schema = 1\n\n[[waiver]]\nid = "W1"\n'
            'rule = "goodfence-file-size-limit"\nsymbol = "src/big.py"\n'
            'reason = "temporary split"\nexpires = "2027-01-15"\n',
            encoding="utf-8",
        )
        git_commit_all(root, "extend W1 + edit code")
        rc_e2, data_e2 = run_check_json(root, "--ci", "--target", "main", "--as-of", "2026-12-25", capsys=capsys)
        assert rc_e2 == 1
        assert any(f["rule"] == "goodfence-policy-mixed" for f in data_e2["findings"])

        # Also test mutating W1 symbol with code -> HARD FAIL goodfence-policy-mixed
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/e2-sym")
        (root / "src/other.py").write_text("x = 1\n" * 150, encoding="utf-8")
        (root / ".goodfence/waivers.toml").write_text(
            'schema = 1\n\n[[waiver]]\nid = "W1"\n'
            'rule = "goodfence-file-size-limit"\nsymbol = "*"\n'
            'reason = "widened symbol"\nexpires = "2026-12-20"\n',
            encoding="utf-8",
        )
        git_commit_all(root, "widen W1 symbol + code")
        rc_sym, data_sym = run_check_json(root, "--ci", "--target", "main", "--as-of", "2026-12-10", capsys=capsys)
        assert rc_sym == 1
        assert any(f["rule"] == "goodfence-policy-mixed" for f in data_sym["findings"])


def test_v3_d1_and_d2_git_mv_rename_map_pass_vs_without_rename_map_fail(capsys) -> None:
    """d1: `git mv src lib` with rename map PASSES; d2: same PR without rename map FAILS goodfence-policy-mixed."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        dup_src = _make_py_clone_body("fn_a", "a", "b", "acc") + "\n" + _make_py_clone_body("fn_b", "x", "y", "res")
        git_init_and_commit(
            root,
            {
                "src/__init__.py": "",
                "src/dup.py": dup_src + "\n# keep suppression\nX = 1  # noqa: E501\n",
                "src/helper.py": "def helper(v):\n    return v + 1\n",
            },
        )
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline on src/")

        # PR moves src/ -> lib/ and regenerates .goodfence/baseline.toml for lib/
        git_run(root, "checkout", "-b", "feat/rename-src-to-lib")
        git_run(root, "mv", "src", "lib")
        (root / ".goodfence/baseline.toml").unlink()
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "git mv src -> lib with updated baseline")

        # d1: with rename map applied -> PASS!
        rc_d1, data_d1 = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_d1 == 0, f"d1 git mv with rename map must pass: {data_d1}"

        # d2: same PR with rename map disabled -> FAIL goodfence-policy-mixed!
        outcome_d2 = evaluate_policy_check(
            root, "auto", target_ref="main", ci_mode=True, as_of=datetime.date(2026, 12, 9), apply_rename_map=False
        )
        assert any(f.rule == "goodfence-policy-mixed" for f in outcome_d2.findings), f"d2 expected goodfence-policy-mixed: {outcome_d2}"


def test_v3_e1_e3_e4_and_turn3_l1_to_l4_and_v1c_dotdir(capsys) -> None:
    """Tests e1, e3, e4, V1-C (.tools/ 3000-line file), and all 4 Turn-3 bypass attacks L1-L4."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        git_init_and_commit(root, {"src/ok.py": "def ok():\n    return 1\n"})
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline")

        # L1 / e1: PR adds `gen` to exclude_dirs + 2600-line gen/big.py -> FAIL goodfence-policy-mixed
        git_run(root, "checkout", "-b", "feat/l1")
        (root / "gen").mkdir()
        (root / "gen/big.py").write_text("x = 1\n" * 2600, encoding="utf-8")
        cfg_txt = (root / ".goodfence/config.toml").read_text(encoding="utf-8")
        (root / ".goodfence/config.toml").write_text(cfg_txt.replace('"target"', '"target", "gen"'), encoding="utf-8")
        git_commit_all(root, "L1 exclude_dirs+=gen")
        rc_l1, data_l1 = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_l1 == 1 and any(f["rule"] == "goodfence-policy-mixed" for f in data_l1["findings"])

        # L2: PR sets languages = ["rust"] + 2600-line gen/big.py -> FAIL goodfence-policy-mixed
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/l2")
        (root / "gen").mkdir()
        (root / "gen/big.py").write_text("x = 1\n" * 2600, encoding="utf-8")
        (root / ".goodfence/config.toml").write_text(
            cfg_txt.replace('languages = "auto"', 'languages = ["rust"]'), encoding="utf-8"
        )
        git_commit_all(root, "L2 languages=[rust]")
        rc_l2, data_l2 = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_l2 == 1 and any(f["rule"] == "goodfence-policy-mixed" for f in data_l2["findings"])

        # L3: PR adds dated waiver in waivers.toml + 2600-line gen/big.py -> FAIL goodfence-policy-mixed
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/l3")
        (root / "gen").mkdir()
        (root / "gen/big.py").write_text("x = 1\n" * 2600, encoding="utf-8")
        (root / ".goodfence/waivers.toml").write_text(
            'schema = 1\n\n[[waiver]]\nid = "W-SELF"\nrule = "goodfence-file-size-limit"\n'
            'symbol = "gen/big.py"\nreason = "self-waive"\nexpires = "2099-12-31"\n',
            encoding="utf-8",
        )
        git_commit_all(root, "L3 self-waiver")
        rc_l3, data_l3 = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_l3 == 1 and any(f["rule"] == "goodfence-policy-mixed" for f in data_l3["findings"])

        # L4: PR raises head baseline hard_fail_lines + 2600-line gen/big.py -> FAIL goodfence-policy-mixed
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/l4")
        (root / "gen").mkdir()
        (root / "gen/big.py").write_text("x = 1\n" * 2600, encoding="utf-8")
        bl_txt = (root / ".goodfence/baseline.toml").read_text(encoding="utf-8")
        (root / ".goodfence/baseline.toml").write_text(
            bl_txt.replace("hard_fail_lines = 2500", "hard_fail_lines = 5000"), encoding="utf-8"
        )
        git_commit_all(root, "L4 raise baseline hard_fail_lines")
        rc_l4, data_l4 = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_l4 == 1 and any(f["rule"] == "goodfence-policy-mixed" for f in data_l4["findings"])

        # e3 / V1-C: 3000-line file in hidden dot-dirs (.x/ and .tools/), no policy edit -> FAIL goodfence-file-size-limit!
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/e3-dotdir")
        (root / ".x").mkdir()
        (root / ".x/big.py").write_text("x = 1\n" * 3000, encoding="utf-8")
        (root / ".tools").mkdir()
        (root / ".tools/script.py").write_text("y = 2\n" * 3000, encoding="utf-8")
        git_commit_all(root, "hidden dot-dir 3000-line files")
        rc_e3, data_e3 = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_e3 == 1, f"e3 / V1-C dot-dir 3000-line files escaped: {data_e3}"
        size_files = {f["file"] for f in data_e3["findings"] if f["rule"] == "goodfence-file-size-limit"}
        assert {".x/big.py", ".tools/script.py"} <= size_files
        # Also verify non-CI working-tree check catches `.tools/script.py`!
        rc_wt, data_wt = run_check_json(root, "--target", "main", capsys=capsys)
        assert rc_wt == 1
        assert ".tools/script.py" in {f["file"] for f in data_wt["findings"] if f["rule"] == "goodfence-file-size-limit"}

        # e4: `.Goodfence/` alias beside `.goodfence/` -> FAIL goodfence-policy-alias
        # Construct the tree with git plumbing so the case-folded entry works on case-insensitive APFS too.
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/e4-alias")
        blob = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "hash-object", "-w", "--stdin"],
            input="schema = 1\n",
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        alias_tree = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "mktree"],
            input=f"100644 blob {blob}\tconfig.toml\n",
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        base_tree_lines = git_run(root, "ls-tree", "HEAD").stdout
        root_tree = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "mktree"],
            input=f"{base_tree_lines}040000 tree {alias_tree}\t.Goodfence\n",
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        parent = git_run(root, "rev-parse", "HEAD").stdout.strip()
        commit = git_run(root, "commit-tree", root_tree, "-p", parent, "-m", "case-folded .Goodfence alias").stdout.strip()
        git_run(root, "update-ref", "HEAD", commit)
        rc_e4, data_e4 = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_e4 == 1
        assert any(f["rule"] == "goodfence-policy-alias" for f in data_e4["findings"])


def test_ci_requires_explicit_target_and_rejects_policy_symlink_and_key_deletion_widening(capsys) -> None:
    """`--ci` requires explicit `--target`; symlinked policy files rejected; deleting a limit key cannot widen via defaults."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        git_init_and_commit(root, {"src/a.py": "def f():\n    return 1\n"})
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(
            format_config(target="main", mode="team", warn_lines=400, fail_lines=800),
            encoding="utf-8",
        )
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline with warn=400 fail=800")

        # --ci without --target exits 2 even though config.toml has target = "main"
        rc_no_t, data_no_t = run_check_json(root, "--ci", capsys=capsys)
        assert rc_no_t == 2 and "--target" in data_no_t["error"]

        # Deleting warn_lines/fail_lines in config.toml widens via default (400->1200, 800->2500) -> goodfence-policy-mixed!
        git_run(root, "checkout", "-b", "feat/delete-limit-key")
        (root / ".goodfence/config.toml").write_text('schema = 1\nmode = "team"\ntarget = "main"\n', encoding="utf-8")
        (root / "src/a.py").write_text("def f():\n    return 2\n", encoding="utf-8")
        git_commit_all(root, "delete size limits + edit code")
        rc_del, data_del = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_del == 1 and any(f["rule"] == "goodfence-policy-mixed" for f in data_del["findings"])

        # I2-39 treats a tracked nonregular policy entry as an input error.
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/symlink-policy")
        (root / "outside.toml").write_text('schema = 1\nmode = "team"\n', encoding="utf-8")
        (root / ".goodfence/config.toml").unlink()
        os.symlink("../outside.toml", root / ".goodfence/config.toml")
        git_commit_all(root, "symlinked config.toml")
        rc_sym, data_sym = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_sym == 2 and "monitored path is not a regular file" in data_sym["error"]


def test_strict_config_unknown_keys_with_hints_and_dotdir_glob_prefix() -> None:
    """Unknown config keys fail with actionable hints; `.github/x.py` never matches `github/**`."""
    cfg1, err1 = parse_config("schema = 1\nmax_file_lines = 500\n")
    assert cfg1 is None and err1 is not None and "[size] fail_lines" in err1

    cfg2, err2 = parse_config("schema = 1\nexclude_globs = ['*.gen.py']\n")
    assert cfg2 is None and err2 is not None and "generated_globs" in err2

    cfg3, err3 = parse_config("schema = 1\n[size]\nsoft_warn_lines = 900\n")
    assert cfg3 is None and err3 is not None and "warn_lines" in err3

    # Prefix removal preserves leading dot on `.github/`
    assert matches_any_glob(".github/x.py", ("github/**",)) is False
    assert matches_any_glob("github/x.py", (".github/**",)) is False
    assert matches_any_glob(".github/x.py", (".github/**",)) is True
    assert matches_any_glob("./.github/x.py", (".github/**",)) is True


def test_local_mode_policy_pin_drift_and_tty_policy_accept(monkeypatch, capsys) -> None:
    """In local mode, direct edits to `.goodfence/*.toml` hard-fail `goodfence-policy-drift` until TTY `policy accept`."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        git_init_and_commit(root, {"src/a.py": "def f():\n    return 1\n"})
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="local"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()

        rc0, data0 = run_check_json(root, capsys=capsys)
        assert rc0 == 0, data0

        # Agent tampers with .goodfence/config.toml directly -> drift hard-fails!
        cfg_txt = (root / ".goodfence/config.toml").read_text(encoding="utf-8")
        (root / ".goodfence/config.toml").write_text(cfg_txt.replace("fail_lines = 2500", "fail_lines = 9999"), encoding="utf-8")
        rc_drift, data_drift = run_check_json(root, capsys=capsys)
        assert rc_drift == 1
        assert any(f["rule"] == "goodfence-policy-drift" for f in data_drift["findings"])

        # Non-TTY `policy accept` refused (exit 2)
        monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
        assert cli_main(["policy", "accept", "--root", str(root)]) == 2
        capsys.readouterr()

        # Interactive TTY `policy accept` updates pin -> check passes again!
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
        assert cli_main(["policy", "accept", "--root", str(root)]) == 0
        capsys.readouterr()
        rc_ok, data_ok = run_check_json(root, capsys=capsys)
        assert rc_ok == 0, data_ok


def test_team_mode_authority_fail_closed_pins_and_accept_pin_scope(monkeypatch, capsys) -> None:
    """Worktree mode=local cannot escape team policy; missing/malformed pin fails closed; accept never rubber-stamps drift."""
    from goodfence.agent.hook import run_hook_pre_push, run_hook_stop
    from goodfence.policy import pin_file_path

    # 1. Team repo where worktree flips mode="local" + waiver "*" + # noqa (uncommitted)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "team_repo"
        git_init_and_commit(root, {"pkg/a.py": "def f():\n    return 1\n"})
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "team baseline")

        # Negative control: clean team repo passes check, hook stop, and hook pre-push
        rc_clean, data_clean = run_check_json(root, capsys=capsys)
        assert rc_clean == 0, data_clean
        assert run_hook_stop(repo=root, payload={"session_id": "m4-clean"}) == 0
        assert run_hook_pre_push(repo=root) == 0
        capsys.readouterr()

        # Attack: flip worktree mode="local", add wildcard waiver, add # noqa
        cfg_txt = (root / ".goodfence/config.toml").read_text(encoding="utf-8")
        (root / ".goodfence/config.toml").write_text(cfg_txt.replace('mode = "team"', 'mode = "local"'), encoding="utf-8")
        (root / ".goodfence/waivers.toml").write_text(
            'schema = 1\n\n[[waiver]]\nid = "W-BYPASS"\nrule = "goodfence-suppression-grown"\n'
            'symbol = "*"\nreason = "escape"\nexpires = "2099-12-31"\n',
            encoding="utf-8",
        )
        (root / "pkg/a.py").write_text("def f():\n    return 1  # noqa: E501\n", encoding="utf-8")

        rc_chk, data_chk = run_check_json(root, capsys=capsys)
        assert rc_chk == 1 and any(f["rule"] == "goodfence-policy-mixed" for f in data_chk["findings"]), data_chk
        assert run_hook_stop(repo=root, payload={"session_id": "m4-attack"}) == 2
        assert run_hook_pre_push(repo=root) == 1

    # 2. Local mode fail-closed on missing pin, malformed pin, and `accept` drift guard
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "local_repo"
        git_init_and_commit(root, {"pkg/a.py": "def f():\n    return 1  # noqa: E501\n"})
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="local"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()

        ppath = pin_file_path(root)
        assert ppath is not None and ppath.is_file()

        # Missing pin -> HARD FAIL goodfence-policy-drift (never []!)
        saved_pin = ppath.read_text(encoding="utf-8")
        ppath.unlink()
        rc_miss, data_miss = run_check_json(root, capsys=capsys)
        assert rc_miss == 1 and any(f["rule"] == "goodfence-policy-drift" for f in data_miss["findings"]), data_miss

        # Malformed pin (`files` is list, not dict[str, dict]) -> HARD FAIL goodfence-policy-drift!
        ppath.write_text('{"schema": 1, "files": []}\n', encoding="utf-8")
        rc_bad, data_bad = run_check_json(root, capsys=capsys)
        assert rc_bad == 1 and any(f["rule"] == "goodfence-policy-drift" for f in data_bad["findings"]), data_bad

        # Restore valid pin, then tamper config.toml and try `goodfence accept` -> MUST FAIL!
        ppath.write_text(saved_pin, encoding="utf-8")
        cfg_orig = (root / ".goodfence/config.toml").read_text(encoding="utf-8")
        (root / ".goodfence/config.toml").write_text(cfg_orig.replace("fail_lines = 2500", "fail_lines = 9999"), encoding="utf-8")
        assert cli_main(["accept", "--root", str(root)]) == 1
        err_out = capsys.readouterr().err
        assert "goodfence-policy-drift" in err_out
        # Drift must still be reported by check!
        rc_still, data_still = run_check_json(root, capsys=capsys)
        assert rc_still == 1 and any(f["rule"] == "goodfence-policy-drift" for f in data_still["findings"]), data_still

        # Negative control: restore config.toml, clean suppression, run `accept` -> updates ONLY baseline.toml pin & passes!
        (root / ".goodfence/config.toml").write_text(cfg_orig, encoding="utf-8")
        (root / "pkg/a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
        assert cli_main(["accept", "--root", str(root)]) == 0
        capsys.readouterr()
        rc_tight, data_tight = run_check_json(root, capsys=capsys)
        assert rc_tight == 0, data_tight


def test_single_helper_move_and_clone_family_member_change_rule(capsys) -> None:
    """Moving one helper never transfers package caps; subset clone-family edit is loosening while full elimination passes."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        git_init_and_commit(
            root,
            {
                "alpha/__init__.py": "",
                "alpha/records.py": "def rec():\n    return 1  # noqa: E501\n",
                "alpha/display.py": "def show(x):\n    return str(x)\n",
                "beta/__init__.py": "",
                "beta/core.py": "def core():\n    return 2\n",
            },
        )
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline with alpha suppression=1")

        # Code-only single helper move alpha/display.py -> beta/display.py MUST PASS!
        git_run(root, "checkout", "-b", "feat/move-helper")
        git_run(root, "mv", "alpha/display.py", "beta/display.py")
        git_commit_all(root, "move single helper to beta")
        rc_mv, data_mv = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_mv == 0 and data_mv["findings"] == [], f"Single helper move failed: {data_mv}"

    # Clone-family §3.1 check: partial subset edit with code fails goodfence-policy-mixed, full elimination passes!
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "clone_repo"
        trip_src = (
            _make_py_clone_body("fn_a", "a", "b", "acc")
            + "\n"
            + _make_py_clone_body("fn_b", "x", "y", "res")
            + "\n"
            + _make_py_clone_body("fn_c", "p", "q", "out")
        )
        git_init_and_commit(root, {"src/dup.py": trip_src, "src/ok.py": "def ok():\n    return 1\n"})
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline with 3-member clone family")

        # Subset member change ({fn_a, fn_b, fn_c} -> {fn_a, fn_b}) with code edit -> HARD FAIL goodfence-policy-mixed!
        git_run(root, "checkout", "-b", "feat/subset-edit")
        (root / "src/dup.py").write_text(
            _make_py_clone_body("fn_a", "a", "b", "acc") + "\n" + _make_py_clone_body("fn_b", "x", "y", "res"),
            encoding="utf-8",
        )
        bl_path = root / ".goodfence/baseline.toml"
        bl_txt = bl_path.read_text(encoding="utf-8")
        bl_path.write_text(bl_txt.replace(', "src/dup.py::fn_c"', ""), encoding="utf-8")
        git_commit_all(root, "subset clone_family edit + code")
        rc_sub, data_sub = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_sub == 1 and any(f["rule"] == "goodfence-policy-mixed" for f in data_sub["findings"]), data_sub

        # Negative control: full clone family elimination (code refactored + family retired completely) -> PASS!
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/full-retire")
        (root / "src/dup.py").write_text(_make_py_clone_body("fn_a", "a", "b", "acc"), encoding="utf-8")
        assert cli_main(["accept", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "eliminate clone family completely")
        rc_ret, data_ret = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_ret == 0, f"Full clone family elimination should pass: {data_ret}"


def test_missing_blob_and_unreadable_scandir_fail_closed(monkeypatch) -> None:
    """Missing git blobs and unreadable scandir fail closed (never silently skipped)."""
    from goodfence.git_io import list_tree_entries, read_blobs_batch, walk_tree_files
    from goodfence.policy_diff import check_worktree_policy_aliases

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        git_init_and_commit(root, {"src/a.py": "x = 1\n"})

        # Missing blob OID returns explicit error (never silently omitted)
        blobs_miss, err_miss = read_blobs_batch(root, ["0" * 40])
        assert blobs_miss == {} and err_miss is not None and "missing" in err_miss.lower()

        # Negative control: real blob OID succeeds
        entries, lerr = list_tree_entries(root, "HEAD")
        assert lerr is None and entries
        real_oid = entries[0][2]
        blobs_ok, err_ok = read_blobs_batch(root, [real_oid])
        assert err_ok is None and real_oid in blobs_ok

        # walk_tree_files propagates missing-blob error
        monkeypatch.setattr("goodfence.git_io.read_blobs_batch", lambda r, oids: ({}, "missing git blob object"))
        files_w, err_w = walk_tree_files(root, "HEAD", frozenset({".py"}))
        assert files_w == {} and err_w is not None and "missing" in err_w

        # Unreadable scandir emits goodfence-policy-alias finding (never except OSError: pass)
        with monkeypatch.context() as mp:
            mp.setattr("os.scandir", lambda _p: (_ for _ in ()).throw(PermissionError("denied")))
            alias_findings = check_worktree_policy_aliases(root)
        assert alias_findings and alias_findings[0].rule == "goodfence-policy-alias"


def test_non_ci_stale_branch_uses_merge_base_and_still_blocks_m4_and_package_rename_r067(capsys) -> None:
    """Stale branch passes non-CI check/stop/pre-push when main tightens & deletes skip; team bypass still blocked; R067 whole-pkg move passes."""
    from goodfence.agent.hook import run_hook_pre_push, run_hook_stop

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "stale_repo"
        git_init_and_commit(
            root,
            {
                "pkg/__init__.py": "",
                "pkg/legacy.py": "def leg():\n    return 1  # noqa: E501\n",
                "tests/test_old.py": "import pytest\n@pytest.mark.skip(reason='old')\ndef test_old():\n    assert True\n",
            },
        )
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "initial team baseline")

        # Cut feature branch BEFORE main tightens baseline and deletes old skip
        git_run(root, "checkout", "-b", "feat/helper")
        (root / "pkg/helper.py").write_text(
            "def add_one(x: int) -> int:\n    return x + 1\n\ndef add_two(x: int) -> int:\n    return x + 2\n",
            encoding="utf-8",
        )
        git_commit_all(root, "add clean 5-line helper on feature branch")

        # Advance main: remove suppression, tighten baseline via `accept`, and delete old `@pytest.mark.skip`
        git_run(root, "checkout", "main")
        (root / "pkg/legacy.py").write_text("def leg():\n    return 1\n", encoding="utf-8")
        (root / "tests/test_old.py").write_text("def test_old():\n    assert True\n", encoding="utf-8")
        assert cli_main(["accept", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "main tightens baseline and deletes old skip")

        # Merge-base checks pass. Stop additionally binds HEAD to the current protected policy.
        git_run(root, "checkout", "feat/helper")
        rc_chk, data_chk = run_check_json(root, capsys=capsys)
        assert rc_chk == 0, f"Stale feature branch falsely failed non-CI check: {data_chk}"
        assert run_hook_stop(repo=root, payload={"session_id": "ur2-clean"}) == 2
        assert "goodfence-policy-mixed: repository policy is out of sync" in capsys.readouterr().err
        assert run_hook_pre_push(repo=root) == 0
        capsys.readouterr()

        # Negative control: flipping mode="local" + waiver "*" + # noqa on stale branch MUST STILL FAIL!
        cfg_txt = (root / ".goodfence/config.toml").read_text(encoding="utf-8")
        (root / ".goodfence/config.toml").write_text(cfg_txt.replace('mode = "team"', 'mode = "local"'), encoding="utf-8")
        (root / ".goodfence/waivers.toml").write_text(
            'schema = 1\n\n[[waiver]]\nid = "W-M4"\nrule = "goodfence-suppression-grown"\n'
            'symbol = "*"\nreason = "bypass"\nexpires = "2099-12-31"\n',
            encoding="utf-8",
        )
        (root / "pkg/helper.py").write_text("def add_one(x: int) -> int:\n    return x + 1  # noqa: E501\n", encoding="utf-8")
        rc_m4, data_m4 = run_check_json(root, capsys=capsys)
        assert rc_m4 == 1 and any(f["rule"] == "goodfence-policy-mixed" for f in data_m4["findings"]), data_m4
        assert run_hook_stop(repo=root, payload={"session_id": "ur2-m4"}) == 2
        assert run_hook_pre_push(repo=root) == 1
        capsys.readouterr()

    # Whole-package `git mv alpha gamma` where a 4-line file updates its absolute import (R067) passes!
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "pkg_move_repo"
        git_init_and_commit(
            root,
            {
                "alpha/__init__.py": "",
                "alpha/records.py": "def rec():\n    return 1  # noqa: E501\n",
                "alpha/display.py": "from alpha import records\n\ndef show():\n    return records.rec()\n",
            },
        )
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline on alpha")

        git_run(root, "checkout", "-b", "feat/move-alpha-gamma")
        git_run(root, "mv", "alpha", "gamma")
        (root / "gamma/display.py").write_text(
            "from gamma import records\n\ndef show():\n    return records.rec()\n",
            encoding="utf-8",
        )
        (root / ".goodfence/baseline.toml").unlink()
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "whole-package move alpha -> gamma updating absolute import")

        rc_mv, data_mv = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_mv == 0, f"Whole-package move with self-import update failed: {data_mv}"


def test_unified_local_pin_works_in_submodule_and_separate_git_dir(tmp_path: Path, monkeypatch, capsys) -> None:
    """Local policy pin reader & writer agree in submodules and `--separate-git-dir` checkouts."""
    import subprocess

    from goodfence.policy import pin_file_path

    state_dir = tmp_path / "xdg_state"
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(state_dir))

    # 1. `--separate-git-dir` checkout in local mode
    sep_git = tmp_path / "sep.git"
    sep_work = tmp_path / "sep_work"
    sep_work.mkdir()
    subprocess.run(["git", "init", "-b", "main", f"--separate-git-dir={sep_git}", str(sep_work)], check=True, capture_output=True)
    git_run(sep_work, "config", "user.email", "dev@example.com")
    git_run(sep_work, "config", "user.name", "Dev")
    (sep_work / "pkg").mkdir()
    (sep_work / "pkg/a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    git_commit_all(sep_work, "init separate-git-dir")
    (sep_work / ".goodfence").mkdir()
    (sep_work / ".goodfence/config.toml").write_text(format_config(target="main", mode="local"), encoding="utf-8")
    assert cli_main(["init", "--root", str(sep_work)]) == 0
    capsys.readouterr()

    ppath = pin_file_path(sep_work)
    assert ppath is not None and ppath.is_file() and str(state_dir) in str(ppath), ppath
    rc_ok, data_ok = run_check_json(sep_work, capsys=capsys)
    assert rc_ok == 0, f"separate-git-dir local check failed: {data_ok}"
    assert cli_main(["policy", "status", "--root", str(sep_work)]) == 0
    capsys.readouterr()

    # Drift detection + interactive TTY `policy accept` round-trip in separate-git-dir
    cfg_txt = (sep_work / ".goodfence/config.toml").read_text(encoding="utf-8")
    (sep_work / ".goodfence/config.toml").write_text(cfg_txt.replace("fail_lines = 2500", "fail_lines = 9000"), encoding="utf-8")
    rc_dr, data_dr = run_check_json(sep_work, capsys=capsys)
    assert rc_dr == 1 and any(f["rule"] == "goodfence-policy-drift" for f in data_dr["findings"]), data_dr
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    assert cli_main(["policy", "accept", "--root", str(sep_work)]) == 0
    capsys.readouterr()
    rc_re, data_re = run_check_json(sep_work, capsys=capsys)
    assert rc_re == 0, data_re

    # 2. Git submodule in local mode
    sub_src = tmp_path / "sub_origin"
    git_init_and_commit(sub_src, {"pkg/a.py": "def f():\n    return 1\n"})
    parent = tmp_path / "parent"
    git_init_and_commit(parent, {"README.md": "# parent\n"})
    subprocess.run(
        ["git", "-c", "protocol.file.allow=always", "-C", str(parent), "submodule", "add", str(sub_src), "sub"],
        check=True,
        capture_output=True,
    )
    git_commit_all(parent, "add submodule")
    sub_wt = parent / "sub"
    (sub_wt / ".goodfence").mkdir()
    (sub_wt / ".goodfence/config.toml").write_text(format_config(target="main", mode="local"), encoding="utf-8")
    assert cli_main(["init", "--root", str(sub_wt)]) == 0
    capsys.readouterr()
    rc_sub, data_sub = run_check_json(sub_wt, capsys=capsys)
    assert rc_sub == 0, f"submodule local check failed: {data_sub}"
    assert cli_main(["policy", "status", "--root", str(sub_wt)]) == 0
    capsys.readouterr()


def test_whole_package_rename_with_goodfence_accept_passes_ci_and_single_file_move_fails(capsys) -> None:
    """`git mv alpha gamma` + `goodfence accept` drops stale package entries and passes `--ci`; single-file move still fails."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "accept_rename_repo"
        git_init_and_commit(
            root,
            {
                "alpha/__init__.py": "",
                "alpha/records.py": "def rec():\n    return 1  # noqa: E501\n",
                "alpha/display.py": "from alpha import records\n\ndef show():\n    return records.rec()\n",
                "beta/__init__.py": "",
                "beta/keep.py": "def keep():\n    return 2\n",
            },
        )
        (root / ".goodfence").mkdir()
        (root / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
        assert cli_main(["init", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "baseline with alpha and beta")

        # 1. Whole-package `git mv alpha gamma` + self-import edit + natural `goodfence accept` (NO rm+init!) -> passes `--ci`!
        git_run(root, "checkout", "-b", "feat/accept-whole-move")
        git_run(root, "mv", "alpha", "gamma")
        (root / "gamma/display.py").write_text(
            "from gamma import records\n\ndef show():\n    return records.rec()\n",
            encoding="utf-8",
        )
        assert cli_main(["accept", "--root", str(root)]) == 0
        capsys.readouterr()
        bl_text = (root / ".goodfence/baseline.toml").read_text(encoding="utf-8")
        assert "python:alpha" not in bl_text, f"Stale python:alpha survived accept:\n{bl_text}"
        assert "python:gamma" in bl_text
        git_commit_all(root, "rename alpha -> gamma with goodfence accept")

        rc_ci, data_ci = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_ci == 0, f"Whole-package move + goodfence accept failed --ci: {data_ci}"

        # 2. Negative control: moving a SINGLE file with suppression into existing `beta` + `accept` STILL fails closed!
        git_run(root, "checkout", "main")
        git_run(root, "checkout", "-b", "feat/single-file-move")
        git_run(root, "mv", "alpha/records.py", "beta/records.py")
        (root / "alpha/display.py").write_text(
            "from beta import records\n\ndef show():\n    return records.rec()\n",
            encoding="utf-8",
        )
        assert cli_main(["accept", "--root", str(root)]) == 0
        capsys.readouterr()
        git_commit_all(root, "move single file alpha/records.py -> beta/records.py")
        rc_single, data_single = run_check_json(root, "--ci", "--target", "main", capsys=capsys)
        assert rc_single == 1, f"Single-file move into beta unexpectedly passed: {data_single}"
        assert any(f["rule"] == "goodfence-suppression-grown" for f in data_single["findings"]), data_single


