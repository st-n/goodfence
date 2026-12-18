"""`goodfence check --ci --format json` fields that `scoreboard.yml` turns into a `goodfence-impact-receipt/1`."""

from __future__ import annotations

import json
import re

import pytest

from tests._kit import cli_main, git_commit_all, git_init_and_commit

COUNT_MAX = 1_000_000  # services/scoreboard_settle receipt.rs MAX_COUNT_VALUE


def build(tmp_path, body: str):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"a.py": "def f():\n    return 1\n"}, "base")
    assert cli_main(["init", "--root", str(repo)]) == 0
    parent = git_commit_all(repo, "goodfence baseline")
    (repo / "a.py").write_text(body, encoding="utf-8")
    git_commit_all(repo, "change")
    return repo, parent


@pytest.mark.parametrize(("body", "hard_fail", "rules"), [
    ("def f():\n    return 2\n", 0, []),
    ("def f():\n    return 1  # noqa: E501\n", 1, ["goodfence-suppression-grown"]),
])
def test_ci_json_exposes_the_integer_totals_and_scope_digest_the_receipt_is_built_from(tmp_path, capsys, body, hard_fail, rules):
    repo, parent = build(tmp_path, body)
    capsys.readouterr()
    rc = cli_main(["check", "--ci", "--root", str(repo), "--target", parent, "--format", "json"])
    result = json.loads(capsys.readouterr().out)
    assert rc == int(bool(hard_fail))
    counts = {key: (len(result[key]) if isinstance(result[key], list) else result[key]) for key in ("hard_fail", "warn", "waived")}
    assert all(type(v) is int and 0 <= v <= COUNT_MAX for v in counts.values()), counts
    assert counts == {"hard_fail": hard_fail, "warn": 0, "waived": 0}
    assert isinstance(result["waived"], list) and isinstance(result["findings"], list)
    assert [f["rule"] for f in result["findings"]] == rules
    assert re.fullmatch(r"[0-9a-f]{64}", result["policy_digest"]), result["policy_digest"]
    assert result["ok"] is (hard_fail == 0)
