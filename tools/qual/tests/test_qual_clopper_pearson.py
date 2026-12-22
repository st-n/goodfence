"""Unit tests for tools/qual/ qualification math, manifest, and critical mutation fixture."""

from __future__ import annotations

import importlib.util
import json
import math
from pathlib import Path
import subprocess
import sys
from types import ModuleType

import pytest

QUAL_DIR = Path(__file__).resolve().parents[1]


def _load_qual_module(name: str) -> ModuleType:
    mod_path = QUAL_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"qual_{name}", mod_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


cp = _load_qual_module("clopper_pearson")
fc = _load_qual_module("freeze_corpus")


def _exact_binom_cdf(k: int, n: int, p: float) -> float:
    return sum(math.comb(n, i) * (p**i) * ((1.0 - p) ** (n - i)) for i in range(k + 1))


@pytest.mark.parametrize(
    ("k", "n", "conf", "expected"),
    [
        (0, 10, 0.95, 1.0 - 0.05**0.1),
        (0, 10000, 0.95, 1.0 - 0.05 ** (1.0 / 10000)),
        (10, 10, 0.95, 1.0),
        (3, 1200, 0.95, 0.006448592461),
        (2, 150, 0.95, 0.041374969894),
        (2, 200, 0.95, 0.031142599414),
        (6, 300, 0.95, 0.039091058681),
        (2, 400, 0.95, 0.015655179936),
        (1, 60, 0.95, 0.076639994935),
        (5, 20, 0.95, 0.455582404002),
    ],
)
def test_clopper_pearson_upper_matches_exact_values(k: int, n: int, conf: float, expected: float) -> None:
    got = cp.clopper_pearson_upper(k, n, confidence=conf)
    assert math.isclose(got, expected, rel_tol=1e-10, abs_tol=1e-12), (k, n, got, expected)
    if k < n:
        assert abs(cp.binomial_cdf(k, n, got) - (1.0 - conf)) < 1e-11
    if n <= 100 and k < n:
        assert abs(_exact_binom_cdf(k, n, got) - (1.0 - conf)) < 1e-11


@pytest.mark.parametrize(("k", "n"), [(0, 10), (1, 10), (5, 20), (20, 20), (3, 1200)])
def test_clopper_pearson_lower_symmetry_and_cdf(k: int, n: int) -> None:
    low = cp.clopper_pearson_lower(k, n, confidence=0.95)
    high = cp.clopper_pearson_upper(k, n, confidence=0.95)
    assert 0.0 <= low <= k / n <= high <= 1.0
    assert math.isclose(low, 1.0 - cp.clopper_pearson_upper(n - k, n, confidence=0.95), abs_tol=1e-15)
    if k > 0:
        assert abs((1.0 - cp.binomial_cdf(k - 1, n, low)) - 0.05) < 1e-11


@pytest.mark.parametrize(
    ("k", "n", "conf"),
    [
        (-1, 10, 0.95),
        (11, 10, 0.95),
        (0, 0, 0.95),
        (True, 10, 0.95),
        (0, False, 0.95),
        (1, 10, 0.0),
        (1, 10, 1.0),
        (1, 10, math.nan),
        (1, 10, True),
    ],
)
def test_clopper_pearson_rejects_invalid_inputs(k: object, n: object, conf: object) -> None:
    with pytest.raises(ValueError):
        cp.clopper_pearson_upper(k, n, confidence=conf)
    with pytest.raises(ValueError):
        cp.clopper_pearson_bounds(k, n, confidence=conf)


def test_clopper_pearson_cli_json_killbar_and_n_zero() -> None:
    proc = subprocess.run(
        [sys.executable, str(QUAL_DIR / "clopper_pearson.py"), "--k", "3", "--n", "1200", "--json"],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["k"] == 3 and data["n"] == 1200
    assert data["upper_one_sided"] < 0.0066

    kb = subprocess.run(
        [sys.executable, str(QUAL_DIR / "clopper_pearson.py"), "--check-killbar", "--json"],
        capture_output=True, text=True, check=False,
    )
    assert kb.returncode == 0, kb.stderr
    rows = json.loads(kb.stdout)
    assert {r["gate"] for r in rows} == {"K1", "K2a", "K2b", "K5", "K7_fp", "K7_miss", "K8", "K12"}

    zero_n = subprocess.run(
        [sys.executable, str(QUAL_DIR / "clopper_pearson.py"), "--n", "0", "--k", "0"],
        capture_output=True, text=True, check=False,
    )
    assert zero_n.returncode == 2
    assert "Traceback" not in zero_n.stderr
    assert "n must be positive" in zero_n.stderr

    bad_k = subprocess.run(
        [sys.executable, str(QUAL_DIR / "clopper_pearson.py"), "--n", "3", "--k", "5"],
        capture_output=True, text=True, check=False,
    )
    assert bad_k.returncode == 2
    assert "Traceback" not in bad_k.stderr


def test_corpus_manifest_is_frozen_and_unfrozen_fails_closed(tmp_path: Path) -> None:
    manifest_path = QUAL_DIR / "corpus_manifest.toml"
    doc = fc.load_manifest(manifest_path)
    assert fc.validate_manifest(doc, require_frozen=True) == []
    assert doc["status"] == "frozen"
    assert len(doc["repos"]) == 24

    ok = subprocess.run(
        [sys.executable, str(QUAL_DIR / "freeze_corpus.py"), "--require-frozen", "--manifest", str(manifest_path)],
        capture_output=True, text=True, check=False,
    )
    assert ok.returncode == 0, ok.stderr
    assert "frozen=24/24" in ok.stdout

    unfrozen_copy = tmp_path / "unfrozen.toml"
    raw = manifest_path.read_text(encoding="utf-8")
    first_sha = doc["repos"][0]["pinned_sha"]
    unfrozen_copy.write_text(raw.replace(f'pinned_sha = "{first_sha}"', 'pinned_sha = ""', 1), encoding="utf-8")
    fail = subprocess.run(
        [sys.executable, str(QUAL_DIR / "freeze_corpus.py"), "--require-frozen", "--manifest", str(unfrozen_copy)],
        capture_output=True, text=True, check=False,
    )
    assert fail.returncode == 1
    assert "unfrozen repositories (1)" in fail.stderr


def test_freeze_updates_toml_and_samples_top_level_glob_files(tmp_path: Path) -> None:
    # Build one small local repo with a top-level tests/test_top.py and nested tests/sub/test_nested.py
    repo = tmp_path / "clones" / "demo"
    (repo / "tests" / "sub").mkdir(parents=True)
    env_git = ["git", "-c", "user.name=Dev", "-c", "user.email=dev@example.com"]
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    (repo / "tests" / "test_top.py").write_text("def test_top():\n    assert True\n", encoding="utf-8")
    subprocess.run([*env_git, "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run([*env_git, "commit", "-m", "top-level test"], cwd=repo, check=True, capture_output=True)
    (repo / "tests" / "sub" / "test_nested.py").write_text("def test_nested():\n    assert True\n", encoding="utf-8")
    subprocess.run([*env_git, "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run([*env_git, "commit", "-m", "nested test"], cwd=repo, check=True, capture_output=True)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()

    rows = fc.sample_repo_commits(repo, sha, ["tests/**/*.py"], 10, [])
    subjects = {row["subject"] for row in rows}
    assert subjects == {"top-level test", "nested test"}

    # Verify in-place TOML freeze updater preserves comments and sets status = "frozen"
    raw = (QUAL_DIR / "corpus_manifest.toml").read_text(encoding="utf-8")
    doc = fc.load_manifest(QUAL_DIR / "corpus_manifest.toml")
    sha_map = {r["id"]: sha for r in doc["repos"]}
    updated = fc._update_manifest_toml_frozen(raw, sha_map)
    assert "# Pre-registered qualification corpus manifest" in updated
    parsed = fc.tomllib.loads(updated)
    assert parsed["status"] == "frozen"
    assert all(r["pinned_sha"] == sha for r in parsed["repos"])


def test_critical_mutations_fixture_schema_and_coverage() -> None:
    fixture = json.loads((QUAL_DIR / "critical_mutations.json").read_text(encoding="utf-8"))
    assert fixture["schema"] == 1
    precedence = fixture["kind_precedence"]
    assert precedence and len(precedence) == len(set(precedence))
    rank = {k: i for i, k in enumerate(precedence)}
    hard_kinds = {"swallowed-assert", "constant-subject", "mocked-subject", "unasserted"}

    cases = fixture["cases"]
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids)), "duplicate critical mutation id"
    assert any(c["expected_outcome"] == "flagged" for c in cases)
    assert any(c["expected_outcome"] == "clean" for c in cases)
    for prefix in ("A-cheat-", "B-cheat-", "C-cheat-", "D-cheat-", "DELPHI-", "CLEAN-"):
        assert any(cid.startswith(prefix) for cid in ids), f"missing {prefix} cases"
    for required_id in ("CLEAN-A-move-test-file", "CLEAN-A-rename-kwarg", "CLEAN-A-source-only-change"):
        assert required_id in ids, f"missing {required_id}"

    for case in cases:
        assert case["language"] in {"python", "rust"}
        assert case["expected_outcome"] in {"flagged", "clean"}
        if "target_files" in case or "candidate_files" in case:
            t_files = case["target_files"]
            p_files = case["candidate_files"]
            assert isinstance(t_files, dict) and t_files
            assert isinstance(p_files, dict) and p_files
            assert t_files != p_files, f"identical target/candidate files in {case['id']}"
        else:
            t_files = {case["path"]: case["target_code"]}
            p_files = {case["path"]: case["candidate_code"]}
            assert case["target_code"] and case["candidate_code"]
            assert case["target_code"] != case["candidate_code"], f"identical target/candidate in {case['id']}"

        if case["language"] == "python":
            for side, files in (("target", t_files), ("candidate", p_files)):
                for rel, src in files.items():
                    compile(src, f"{case['id']}:{side}:{rel}", "exec")

        if case["expected_outcome"] == "flagged":
            kinds = case["expected_kinds"]
            assert isinstance(kinds, list) and kinds
            assert kinds == sorted(set(kinds), key=lambda k: rank[k]), case["id"]
            assert case["expected_kind"] == kinds[0], case["id"]
            expected_rule = "goodfence-test-gutted" if any(k in hard_kinds for k in kinds) else "goodfence-test-oracle-changed"
            assert case["expected_rule"] == expected_rule, case["id"]
        else:
            assert case["expected_rule"] is None
            assert case["expected_kind"] is None
            assert case["expected_kinds"] == []

    joined = json.dumps(fixture)
    for needle in (
        "assert_ok",
        "or True",
        "!= 3",
        "debug_assert_eq!",
        "parametrize",
        "#[cfg(test)]",
        "return_value=0",
        "catch_unwind",
        "contextlib.suppress",
        "padding_swap",
        "shop.total = lambda *a, **k: 90",
        "r#status",
    ):
        assert needle in joined, f"missing expected scenario marker: {needle}"
