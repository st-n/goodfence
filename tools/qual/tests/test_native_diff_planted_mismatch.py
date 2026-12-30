"""Deterministic planted-mismatch negative control for the differential comparator (K9)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from goodfence.facts import compare_fact_streams, dump_facts_jsonl

REPO_ROOT = Path(__file__).resolve().parents[3]


def _canonical_jsonl(rows: list[dict[str, object]]) -> str:
    return "\n".join(
        json.dumps(r, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
        for r in rows
    ) + "\n"


def _write_fixture(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (root / "test_app.py").write_text("from app import add\n\ndef test_add():\n    assert add(1, 2) == 3\n", encoding="utf-8")


@pytest.mark.parametrize(
    ("field", "mutate"),
    [
        ("line_count", lambda r: r.__setitem__("line_count", int(r["line_count"]) + 1)),
        ("token_count", lambda r: r.__setitem__("token_count", int(r["token_count"]) + 1)),
        ("content_sha256", lambda r: r.__setitem__("content_sha256", "0" * 64)),
        (
            "functions",
            lambda r: r.__setitem__(
                "functions",
                [{**r["functions"][0], "statement_count": int(r["functions"][0]["statement_count"]) + 1}, *r["functions"][1:]],
            ),
        ),
    ],
)
def test_planted_one_field_divergence_detected_by_comparator(field: str, mutate) -> None:
    files = {
        "app.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
        "test_app.py": "from app import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
    }
    baseline = dump_facts_jsonl(files=files)
    assert compare_fact_streams(baseline, baseline).equal

    rows = [json.loads(line) for line in baseline.splitlines() if line.strip()]
    target = rows[1]
    assert target["record"] == "file" and target["path"] == "app.py"
    mutate(target)
    planted = _canonical_jsonl(rows)

    report = compare_fact_streams(planted, baseline, ignore_python_version=True)
    assert not report.equal
    assert report.first is not None
    assert (report.first.scope, report.first.path, report.first.field) == ("file", "app.py", field)


def test_planted_mismatch_cli_exits_nonzero_without_mutating_fixture(tmp_path: Path) -> None:
    fixture = tmp_path / "fixture"
    _write_fixture(fixture)
    baseline = dump_facts_jsonl(fixture)
    rows = [json.loads(line) for line in baseline.splitlines() if line.strip()]
    target_path = rows[1]["path"]
    rows[1]["line_count"] = int(rows[1]["line_count"]) + 1

    planted_file = tmp_path / "planted-native.jsonl"
    planted_file.write_text(_canonical_jsonl(rows), encoding="utf-8", newline="\n")
    before_bytes = (fixture / target_path).read_bytes()

    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(
        [
            sys.executable, "-P", "-m", "goodfence", "facts", "--jsonl",
            "--root", str(fixture), "--compare", str(planted_file), "--ignore-python-version",
        ],
        capture_output=True, text=True, env=env, check=False,
    )
    assert proc.returncode == 1, (proc.returncode, proc.stdout, proc.stderr)
    assert f"file:{target_path}:line_count" in proc.stderr
    assert "MISMATCH" in proc.stderr
    assert (fixture / target_path).read_bytes() == before_bytes


def test_malformed_or_schema_mismatched_stream_fails_closed(tmp_path: Path) -> None:
    fixture = tmp_path / "fixture"
    _write_fixture(fixture)
    baseline = dump_facts_jsonl(fixture)
    rows = [json.loads(line) for line in baseline.splitlines() if line.strip()]
    rows[0]["schema"] = "facts/999"

    bad_schema = tmp_path / "bad-schema.jsonl"
    bad_schema.write_text(_canonical_jsonl(rows), encoding="utf-8", newline="\n")
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(
        [
            sys.executable, "-P", "-m", "goodfence", "facts", "--jsonl",
            "--root", str(fixture), "--compare", str(bad_schema), "--ignore-python-version",
        ],
        capture_output=True, text=True, env=env, check=False,
    )
    assert proc.returncode == 2, (proc.returncode, proc.stdout, proc.stderr)
