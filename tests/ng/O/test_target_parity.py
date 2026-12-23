"""Compare live target selection against explicit commit oracles in both CLIs."""

import json
import subprocess
import sys

import pytest

from tests._kit import git_commit_all, git_init_and_commit, git_run


@pytest.mark.parametrize("case", ["unresolved", "explicit-invalid", "config", "origin-head"])
def test_check_target(tmp_path, shared_native_cli, case):
    repo = tmp_path / "repo"
    config = 'schema = 1\nmode = "team"\n'
    if case in ("config", "explicit-invalid"):
        config += 'target = "main"\n'
    path = "tests/test_demo.py"
    test = "def test_demo():\n    assert True\n"
    base = git_init_and_commit(repo, {
        ".goodfence/config.toml": config,
        ".goodfence/baseline.toml": 'schema = 1\ndetector = "goodfence/2"\n[suppressions]\n',
        path: test,
    })
    git_run(repo, "switch", "-c", "topic")
    (repo / path).write_text("import pytest\n@pytest.mark.skip()\n" + test)
    head = git_commit_all(repo, "add a skip on topic")
    if case == "origin-head":
        git_run(repo, "update-ref", "refs/remotes/origin/stable", base)
        git_run(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/stable")
        git_run(repo, "update-ref", "refs/remotes/origin/main", head)

    def check(*args):
        results = []
        for cli in ([sys.executable, "-P", "-m", "goodfence"], [shared_native_cli]):
            p = subprocess.run([*cli, "check", "--json", "--root", repo, *args],
                               text=True, capture_output=True, timeout=30)
            assert p.stdout, p.stderr
            results.append((p.returncode, json.loads(p.stdout)))
        assert results[0] == results[1]
        return results[0]

    if case in ("unresolved", "explicit-invalid"):
        # An invalid override must never fall through to the valid configured branch.
        rc, error = check("--target", "nonexistent-ref-xyz") if case == "explicit-invalid" else check()
        assert rc == 2 and error["ok"] is False and error["findings"] == []
        expected = "ambiguous or missing target" if case == "explicit-invalid" else "cannot determine protected target ref"
        assert error["error"].startswith(expected)
        return

    # Only two commits exist. Choosing HEAD would silently accept the new skip.
    rc, clean = check("--target", head)
    assert rc == 0 and clean["ok"] is True and clean["findings"] == []
    rc, verdict = check("--target", base)
    assert rc == 1 and verdict["ok"] is False and verdict["hard_fail"] == 1
    assert [(f["rule"], f["file"]) for f in verdict["findings"]] == [("goodfence-test-skip-added", path)]
    assert check() == (rc, verdict)
