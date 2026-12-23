"""Compare live target selection against explicit commit oracles in both CLIs."""

import json
import subprocess
import sys

import pytest

from tests._kit import git_commit_all, git_init_and_commit, git_run

ORIGIN_HEAD = "refs/remotes/origin/HEAD"
UNRESOLVED = ("cannot determine protected target ref: pass `--target <ref>`, set `target` in `.goodfence/config.toml`, "
              "or configure `refs/remotes/origin/HEAD` (refusing unsafe HEAD~1/@{upstream} fallback)")
MISSING = "ambiguous or missing target"
CI_REQUIRED = "`--ci` requires an explicit `--target <ref>` (cannot trust PR-controlled config target)"


@pytest.mark.parametrize("target,origin,args,error", [
    pytest.param(None, False, (), UNRESOLVED, id="unresolved"),
    pytest.param("main", False, ("--target", "nonexistent-ref-xyz"), MISSING, id="explicit-invalid"),
    pytest.param(None, False, ("--target", ORIGIN_HEAD), MISSING, id="explicit-origin-head"),
    pytest.param(ORIGIN_HEAD, False, (), MISSING, id="configured-origin-head"),
    pytest.param(None, False, ("--ci",), CI_REQUIRED, id="ci-missing"),
    pytest.param("main", False, ("--ci",), CI_REQUIRED, id="ci-with-config"),
    pytest.param(None, True, ("--ci",), CI_REQUIRED, id="ci-with-origin-head"),
    pytest.param("main", True, ("--ci", "--target", "nonexistent-ref-xyz"), MISSING, id="ci-invalid"),
    pytest.param("main", False, (), None, id="config"),
    pytest.param(None, True, (), None, id="origin-head"),
])
def test_check_target(tmp_path, shared_native_cli, target, origin, args, error):
    repo = tmp_path / "repo"
    config = 'schema = 1\nmode = "team"\n'
    if target:
        config += f'target = "{target}"\n'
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
    if origin:
        git_run(repo, "update-ref", "refs/remotes/origin/stable", base)
        git_run(repo, "symbolic-ref", ORIGIN_HEAD, "refs/remotes/origin/stable")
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

    if error:
        rc, result = check(*args)
        assert rc == 2
        assert result == {"ok": False, "error": error, "hard_fail": 0, "warn": 0, "findings": []}
        return

    # Only two commits exist. Choosing HEAD would silently accept the new skip.
    rc, clean = check("--target", head)
    assert rc == 0 and clean["ok"] is True and clean["findings"] == []
    rc, verdict = check("--target", base)
    assert rc == 1 and verdict["ok"] is False and verdict["hard_fail"] == 1
    assert [(f["rule"], f["file"]) for f in verdict["findings"]] == [("goodfence-test-skip-added", path)]
    assert check() == (rc, verdict)
