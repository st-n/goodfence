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


NEWER = "this policy needs a newer goodfence"
ADVICE = "; update goodfence, do not edit the policy (`goodfence upgrade` prints the command)"
OLD = 'schema = 1\nmode = "team"\ntarget = "origin/main"\n'
BASELINE = ".goodfence/baseline.toml"


def _engines(native):
    return {"python": [sys.executable, "-P", "-m", "goodfence"], "native": [str(native)]}


def _publish(repo):
    git_run(repo, "update-ref", "refs/remotes/origin/main", "HEAD")


def _entry_points(cli, repo, *, ref="refs/heads/topic"):
    """Yield `(name, exit code, output)` for every command that reads the policy."""
    head = git_run(repo, "rev-parse", "HEAD").stdout.strip()
    stop = json.dumps({"session_id": "s", "cwd": str(repo)})
    commands = {
        "check": (["check", "--root", str(repo)], ""),
        "ci": (["check", "--ci", "--root", str(repo), "--target", "origin/main"], ""),
        "pre-push": (["hook", "pre-push", "origin", "https://example.invalid/r.git"], f"{ref} {head} {ref} {'0' * 40}\n"),
        "stop": (["hook", "stop"], stop),
        "stop-host": (["hook", "stop", "--host", "claude-code"], stop),
    }
    if "-m" in cli:
        commands["doctor"] = (["doctor"], "")
    for name, (args, data) in commands.items():
        p = subprocess.run([*cli, *args], cwd=repo, input=data, text=True, capture_output=True, timeout=30)
        yield name, p.returncode, p.stdout + p.stderr


@pytest.mark.parametrize("engine", ["python", "native"])
@pytest.mark.parametrize("place", ["worktree", "commit", "target", "turned-back", "turned-back-without-baseline"])
@pytest.mark.parametrize("policy,version", [
    pytest.param(OLD.replace("1", "2", 1), "", id="schema"),
    pytest.param('requires = "0.19.0"\nlangauges = 1\n' + OLD, " (0.19.0)", id="requires"),
])
def test_newer_policy_asks_for_an_update(tmp_path, shared_native_cli, engine, place, policy, version):
    repo = tmp_path / "repo"
    config = repo / ".goodfence/config.toml"
    old = git_init_and_commit(repo, {
        ".goodfence/config.toml": OLD, BASELINE: 'schema = 1\ndetector = "goodfence/2"\n[suppressions]\n', "a.py": "x = 1\n",
    })
    git_run(repo, "remote", "add", "origin", "https://example.invalid/r.git")
    _publish(repo)
    config.write_text(policy)
    if place != "worktree":
        if place == "turned-back-without-baseline":
            (repo / BASELINE).unlink()
        git_commit_all(repo, "newer policy")
    if place not in ("worktree", "commit"):
        _publish(repo)
    if place == "target":
        git_run(repo, "checkout", "-q", "-B", "topic", old)
    elif place.startswith("turned-back"):
        config.write_text(OLD)
        git_commit_all(repo, "turn the policy back")

    for name, code, output in _entry_points(_engines(shared_native_cli)[engine], repo):
        if place == "worktree" and name in ("ci", "pre-push"):
            assert code == 0, (name, output)  # Both judge commits only.
            continue
        assert NEWER + version + ADVICE in output, (name, output)
        assert code == (0 if name == "stop-host" else 2), (name, output)
        assert "allowed:" not in output and "expected 1" not in output, (name, output)
        if name == "stop-host":
            assert '"stopReason":"Owner required: ' in output


ORIGIN, LAB = "refs/remotes/origin/", "refs/remotes/lab/"
NO_POLICY = {ORIGIN + "HEAD": ORIGIN + "main", ORIGIN + "main": "plain"}
TRIAL = NO_POLICY | {ORIGIN + "exp": "newer"}
PUSH = "origin plain refs/heads/topic -"
UNDECIDED = "no authoritative target, run goodfence attach"

# (refs, push as `remote new-commit ref old-commit` or `--head`, HEAD, marker target, exit code, text)
# Commits: `plain` has no policy, `older` has one that targets origin/main, `release` one that targets origin/release.
PUSHES = {
    # A trial of a later release on a branch that does not speak for the repository.
    "trial": (TRIAL, PUSH, "plain", None, 0, ""),
    "trial, manual": (TRIAL, "--head", "plain", None, 0, ""),
    "trial, no default named": ({ORIGIN + "main": "plain", ORIGIN + "exp": "newer"}, PUSH, "plain", None, 0, ""),
    "trial, no usual default": ({ORIGIN + "trunk": "plain", ORIGIN + "exp": "newer"}, PUSH, "plain", None, 0, ""),
    "trial, local branch": (NO_POLICY | {"refs/heads/exp": "newer"}, PUSH, "plain", None, 0, ""),
    "trial, push to a URL": (TRIAL, PUSH.replace("origin", "https://example.invalid/x.git"), "plain", None, 0, ""),
    "trial, push to a second remote": (TRIAL, PUSH.replace("origin", "lab"), "plain", None, 0, ""),
    "trial, on a second remote": (NO_POLICY | {LAB + "exp": "newer"}, PUSH, "plain", None, 0, ""),
    "trial, default of a second remote": (
        NO_POLICY | {LAB + "HEAD": LAB + "main", LAB + "main": "newer"}, PUSH, "plain", None, 0, ""),
    "trial, delete another branch": (TRIAL, "origin - refs/heads/topic plain", "plain", None, 0, ""),
    "trial, tag another commit": (TRIAL, "origin plain refs/tags/v1 -", "plain", None, 0, ""),
    "trial, attached": (TRIAL | {ORIGIN + "main": "older"}, "origin older refs/heads/topic -", "older", None, 0, ""),
    "trial, attached by marker": (
        TRIAL | {ORIGIN + "main": "older"}, "origin older refs/heads/topic -", "older", "origin/main", 0, ""),
    "trial, another reason to refuse": (
        TRIAL | {"refs/heads/stale": "older"}, PUSH, "plain", None, 2, UNDECIDED),
    # The default branch, the target or a pushed commit has the later policy.
    "default": (NO_POLICY | {ORIGIN + "main": "newer"}, PUSH, "plain", None, 2, NEWER),
    "default, manual": (NO_POLICY | {ORIGIN + "main": "newer"}, "--head", "plain", None, 2, NEWER),
    "default, not named": ({ORIGIN + "main": "newer"}, PUSH, "plain", None, 2, NEWER),
    "default, not named, master": ({ORIGIN + "master": "newer"}, PUSH, "plain", None, 2, NEWER),
    "default, renamed on the server": (
        {ORIGIN + "HEAD": ORIGIN + "master", ORIGIN + "main": "newer"}, PUSH, "plain", None, 2, NEWER),
    "default, push to a second remote": (
        NO_POLICY | {ORIGIN + "main": "newer"}, PUSH.replace("origin", "lab"), "plain", None, 2, NEWER),
    "default of the pushed remote": (
        NO_POLICY | {LAB + "HEAD": LAB + "main", LAB + "main": "newer"}, PUSH.replace("origin", "lab"), "plain", None, 2, NEWER),
    "target of the pushed policy": (
        NO_POLICY | {ORIGIN + "release": "newer"}, "origin release refs/heads/topic -", "release", None, 2, NEWER),
    "target of the marker": (NO_POLICY | {ORIGIN + "release": "newer"}, PUSH, "plain", "origin/release", 2, NEWER),
    "target of a stale branch": (
        NO_POLICY | {ORIGIN + "release": "newer", "refs/heads/stale": "release"}, PUSH, "plain", None, 2, NEWER),
    "pushed commit": (NO_POLICY, "origin newer refs/heads/exp -", "plain", None, 2, NEWER),
    "pushed tag": (TRIAL, "origin newer refs/tags/v1 -", "plain", None, 2, NEWER),
    "pushed over": (TRIAL, "origin plain refs/heads/exp newer", "plain", None, 2, NEWER),
    "deleted": (TRIAL, "origin - refs/heads/exp newer", "plain", None, 2, NEWER),
    "checked out": (TRIAL, "--head", "newer", None, 2, NEWER),
}


def _push(cli, repo, case):
    """Return exit code and output of one pre-push run in a fresh repository that `case` describes."""
    refs, push, head, marker, *_ = case
    commits = {"plain": git_init_and_commit(repo, {"a.py": "x = 1\n"})}
    config = repo / ".goodfence/config.toml"
    for name, policy in (
        ("older", OLD), ("release", OLD.replace("origin/main", "origin/release")), ("newer", OLD.replace("1", "2", 1)),
    ):
        git_run(repo, "checkout", "-q", "--detach", commits["plain"])
        config.parent.mkdir(exist_ok=True)
        config.write_text(policy)
        (repo / BASELINE).write_text('schema = 1\ndetector = "goodfence/2"\n[suppressions]\n')
        commits[name] = git_commit_all(repo, name)
    git_run(repo, "checkout", "-q", "--detach", commits[head])
    for ref in git_run(repo, "for-each-ref", "--format=%(refname)", "refs/heads").stdout.split():
        git_run(repo, "update-ref", "-d", ref)
    for name in ("origin", "lab"):
        git_run(repo, "remote", "add", name, f"https://example.invalid/{name}.git")
    for ref, value in refs.items():
        if ref.endswith("/HEAD"):
            git_run(repo, "symbolic-ref", ref, value)
        else:
            git_run(repo, "update-ref", ref, commits[value])
    if marker:
        (repo / ".git/goodfence-attached.json").write_text(json.dumps({"mode": "team", "target": marker}))
    args, data = [push], ""
    if push != "--head":
        remote, new, ref, old = push.split()
        args = [remote, remote if ":" in remote else f"https://example.invalid/{remote}.git"]
        new, old = (commits.get(c, "0" * 40) for c in (new, old))
        data = f"{'(delete)' if set(new) == {'0'} else ref} {new} {ref} {old}\n"
    p = subprocess.run([*cli, "hook", "pre-push", *args], cwd=repo, input=data, text=True, capture_output=True, timeout=30)
    return p.returncode, p.stdout + p.stderr


@pytest.mark.parametrize("engine", ["python", "native"])
@pytest.mark.parametrize("case", PUSHES.values(), ids=PUSHES)
def test_only_the_target_the_default_and_the_pushed_commit_ask_for_an_update(tmp_path, shared_native_cli, engine, case):
    code, output = _push(_engines(shared_native_cli)[engine], tmp_path / "repo", case)
    *_, expected, text = case
    assert code == expected and text in output, output
    assert text == NEWER or NEWER not in output, output


@pytest.mark.parametrize("engine", ["python", "native"])
@pytest.mark.parametrize("policy,expected", [
    pytest.param(OLD, 0, id="one"),
    pytest.param(OLD.replace("schema = 1\n", ""), 0, id="missing"),
    pytest.param(OLD.replace("1", "0", 1), 2, id="zero"),
    pytest.param(OLD.replace("1", '"2"', 1), 2, id="text"),
    pytest.param("langauges = 1\n" + OLD, 2, id="typo"),
])
def test_other_policies_keep_their_answer(tmp_path, shared_native_cli, engine, policy, expected):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {
        ".goodfence/config.toml": policy, BASELINE: 'schema = 1\ndetector = "goodfence/2"\n[suppressions]\n', "a.py": "x = 1\n",
    })
    _publish(repo)
    results = {name: (code, text) for name, code, text in _entry_points(_engines(shared_native_cli)[engine], repo)}
    assert not any(NEWER in text for _, text in results.values())
    code, text = results["check"]
    assert code == expected
    if "langauges" in policy and engine == "python":
        assert "unknown key `langauges` (allowed: " in text


@pytest.mark.parametrize("requires,version", [
    ('"1.2"', " (1.2)"), ('">=0.19"', ""), ('"0.19.0\\nrun this"', ""), ('"0.19.0rc1"', ""), ("19", ""), ('"٠.١"', ""),
])
def test_only_a_plain_version_is_repeated(tmp_path, shared_native_cli, requires, version):
    (tmp_path / ".goodfence").mkdir()
    (tmp_path / ".goodfence/config.toml").write_text(f"requires = {requires}\n", encoding="utf-8")
    for cli in _engines(shared_native_cli).values():
        p = subprocess.run([*cli, "facts", "--jsonl", "--root", tmp_path], text=True, capture_output=True, timeout=30)
        assert p.returncode == 2 and NEWER + version + ADVICE in p.stderr, p.stderr
