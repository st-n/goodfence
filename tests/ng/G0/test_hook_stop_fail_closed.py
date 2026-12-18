"""Gate failures and host-specific Stop transport must remain independent."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time

import pytest

from goodfence.agent import hook, launch
from goodfence.baseline import BASELINE_REL, write_init_files
from goodfence.config import CONFIG_REL, format_config
from tests._kit import git_commit_all, git_init_and_commit, git_run


@pytest.fixture
def team(tmp_path, monkeypatch):
    tmp_path = tmp_path / "repo"
    git_init_and_commit(tmp_path, {CONFIG_REL: format_config(mode="team", target="main"), "code.py": "a=1"})
    write_init_files(tmp_path, [], {}, {})
    git_commit_all(tmp_path, "team authority")
    monkeypatch.setenv("GOODFENCE_NO_LOCAL_METRICS", "1")
    return tmp_path


def verdict(rule=None):
    rows = [{"severity": "HARD FAIL", "rule": "goodfence-" + rule, "line": 1, "file": "code.py",
             "symbol": "x", "expected": "clean", "actual": "violation", "detail": ""}] if rule else []
    result = {"ok": not rows, "mode": "team", "hard_fail": len(rows), "findings": rows}
    return subprocess.CompletedProcess([], len(rows), json.dumps(result), "")


def assert_halt(repo, host, capsys):
    capsys.readouterr()
    assert hook.stop_transport(host, repo=repo, payload={}) == 0
    response = json.loads(capsys.readouterr().out)
    assert response["continue"] is False
    assert response["stopReason"].startswith("Owner required: ")
    assert set(response) == {"continue", "stopReason"}


@pytest.mark.parametrize("rule", [
    "policy-mixed", "lease-invalid", "lockfile-missing", "test-skip-added", "variant-unsigned-new",
    "layer-input-integrity", "layer-debt-stale", "waiver-expired", "baseline-invalid",
    "bootstrap-inconsistent", "detector-migration", "clone-new",
])
def test_cap_never_approves(team, rule, monkeypatch, capsys):
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: verdict(rule))
    monkeypatch.setattr(hook, "_team_authority", lambda *_: ("head", "tip", None))
    seed = team / ".git" / hook.STOP_STATE_REL
    seed.write_text('{"sessions":{"default":{"total_blocks":10}}}')
    for _ in range(3):
        assert hook.stop_transport("codex", repo=team, payload={}) == 2
    assert hook.run_hook_stop(repo=team, payload={}) == 2
    for host in ("claude-code", "codex"):
        assert_halt(team, host, capsys)
    assert json.loads(seed.read_text())["sessions"]["default"]["total_blocks"] == 10
    state, = Path(os.environ["GOODFENCE_STATE_DIR"]).glob("hook-state/*/*.json")
    assert state.stat().st_mode & 0o777 == 0o600
    assert json.loads(state.read_text())["total_blocks"] == 6


@pytest.mark.parametrize("error", [32, 183, -9, 2, "json", "state", "discovery", "timeout", "churn"])
def test_repeated_infrastructure_denial(team, error, monkeypatch, capsys):
    def child(*args, **kwargs):
        if error == "timeout":
            raise subprocess.TimeoutExpired("check", 20)
        if error in (32, 183):
            raise OSError(error, "unavailable")
        if error == "json":
            return subprocess.CompletedProcess([], 0, '{"ok":true,"findings":[null]}', "")
        if isinstance(error, int):
            return subprocess.CompletedProcess([], error, "", "failed")
        return verdict()

    monkeypatch.setattr(hook, "run_goodfence_subprocess", child)
    if error == "state":
        monkeypatch.setenv("GOODFENCE_STATE_DIR", str(team / "state"))
    if error == "discovery":
        monkeypatch.setattr(hook, "discover_git_toplevel", lambda _: (None, "broken marker"))
    if error == "churn":
        monkeypatch.setattr(hook, "_team_authority", lambda *_: (object(), "tip", None))
    for _ in range(2):
        assert hook.run_hook_stop(repo=team, payload={}) == 2
    for host in ("claude-code", "codex"):
        assert_halt(team, host, capsys)


def test_supervisor_kills_group_and_reaps(team, monkeypatch):
    marker = team / "late"
    wake_at = time.monotonic() + 3.2
    script = f"""import os, time
if not os.fork():
    time.sleep(max(0.0, {wake_at!r} - time.monotonic()))
    open({str(marker)!r}, 'w').close()
time.sleep(10)
"""
    monkeypatch.setattr(launch, "build_safe_cmd", lambda *a, **k: [sys.executable, "-c", script])
    leaders = []
    real = subprocess.Popen

    def capture(*args, **kwargs):
        p = real(*args, **kwargs)
        if kwargs.get("start_new_session"):
            leaders.append(p)
        return p

    monkeypatch.setattr(subprocess, "Popen", capture)
    assert hook.run_hook_stop(repo=team, payload={}, timeout_s=3.0) == 2
    assert leaders and leaders[-1].returncode == -9
    time.sleep(max(0.1, wake_at + 0.3 - time.monotonic()))
    assert not marker.exists()


@pytest.mark.parametrize("change", ["index", "mode", "delete", "content", "target"])
def test_team_bytes_modes_and_index(team, monkeypatch, change):
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: verdict())
    assert hook.run_hook_stop(repo=team, payload={}) == 0
    path = team / BASELINE_REL
    if change == "mode":
        path.chmod(0o755)
    elif change == "delete":
        path.unlink()
    else:
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        if change == "index":
            git_run(team, "add", BASELINE_REL)
            path.write_bytes(original)
        if change == "target":
            git_run(team, "checkout", "-b", "proposal")
            git_commit_all(team, "unapproved change")
    assert hook.run_hook_stop(repo=team, payload={}) == 2


def test_unwritable_or_corrupt_session_never_allows_clean_verdict(team, monkeypatch, capsys):
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: verdict())
    assert hook.run_hook_stop(repo=team, payload={}) == 0
    state, = Path(os.environ["GOODFENCE_STATE_DIR"]).glob("hook-state/*/*.json")
    state.write_text("{")
    assert hook.run_hook_stop(repo=team, payload={}) == 2
    assert_halt(team, "codex", capsys)
    state.write_text("{}")
    state.parent.chmod(0o500)
    try:
        monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: verdict("clone-new"))
        assert hook.run_hook_stop(repo=team, payload={}) == 2
        assert_halt(team, "claude-code", capsys)
    finally:
        state.parent.chmod(0o700)


def test_total_correction_limit_and_session_isolation(team, monkeypatch, capsys):
    reasons = iter(f"clone-{i}" for i in range(10))
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: verdict(next(reasons)))
    for _ in range(6):
        assert hook.stop_transport("codex", repo=team, payload={}) == 2
    assert_halt(team, "codex", capsys)
    assert hook.run_hook_stop(repo=team, payload={}) == 2
    assert hook.stop_transport("claude-code", repo=team, payload={"session_id": "second"}) == 2
    assert not capsys.readouterr().out


@pytest.mark.parametrize("failure", ["short", "broken", "closed", "flush", "crash", None])
def test_halt_requires_complete_flushed_record(monkeypatch, failure):
    writes = []
    flushed = []

    class Output:
        def write(self, text):
            writes.append(text)
            if failure == "broken":
                raise BrokenPipeError()
            if failure == "closed":
                raise ValueError("closed stdout")
            if failure in ("short", "crash"):
                writes[-1] = text[:8]
                if failure == "crash":
                    raise RuntimeError("interrupted")
            return len(writes[-1])

        def flush(self):
            flushed.append(True)
            if failure == "flush":
                raise OSError(32, "broken pipe")

    monkeypatch.setattr(hook, "_supervise", lambda **kw: (2, "failure"))
    monkeypatch.setattr(sys, "stdout", Output())
    assert hook.stop_transport("codex") == (2 if failure else 0)
    assert len(writes) == 1
    if failure in (None, "flush"):
        assert flushed == [True]
        assert json.loads(writes[0]) == {"continue": False, "stopReason": "Owner required: failure"}


@pytest.mark.parametrize("host", ["claude-code", "codex"])
def test_host_timeout_and_slow_checker(team, monkeypatch, capsys, host):
    import shlex
    from goodfence.cli import main

    assert main(["hook", "stop-config", "--host", host]) == 0
    config = json.loads(capsys.readouterr().out)["hooks"]["Stop"][0]["hooks"][0]
    assert config["timeout"] >= hook.DEFAULT_STOP_TIMEOUT_S + 10 >= 30
    command = shlex.split(config["command"])
    assert command[-4:] == ["hook", "stop", "--host", host]
    started = []

    def slow(*args, **kwargs):
        started.append(True)
        return [sys.executable, "-c", "import time; time.sleep(60)"]

    monkeypatch.setattr(launch, "build_safe_cmd", slow)
    monkeypatch.setattr(hook, "_read_stdin", lambda _: b"{}")
    start = time.monotonic()
    assert main([*command[-4:], "--repo", str(team), "--timeout", "4"]) == 0
    assert started == [True] and time.monotonic() - start < config["timeout"]
    halt = json.loads(capsys.readouterr().out)
    assert halt["continue"] is False and "timed out" in halt["stopReason"]


def test_real_broken_stdout_exits_two(team):
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    with os.fdopen(write_fd, "wb") as output:
        result = subprocess.run([sys.executable, "-I", "-m", "goodfence", "hook", "stop", "--host", "codex"],
                                cwd=team, input=b"{", stdout=output, stderr=subprocess.PIPE, timeout=10)
    assert b"malformed hook JSON" in result.stderr
    assert result.returncode == 2


@pytest.mark.parametrize("target,local", [("missing", False), ("missing", True), ("main", True), (None, True)])
def test_team_marker_requires_resolved_team_authority(team, monkeypatch, target, local):
    if local:
        (team / CONFIG_REL).write_text(format_config(mode="local", target="main"))
        git_commit_all(team, "downgraded policy")
    marker = team / ".git" / hook.MARKER_REL
    marker.write_text(json.dumps({"schema": 1, "mode": "team", "target": target}))
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **kw: pytest.fail("unbound team checker"))
    assert hook.run_hook_stop(repo=team, payload={}) == 2


@pytest.mark.parametrize("change", ["mode", "hard_fail", "bool", "short", "line", "file", "detail", "severity", "wrong_mode"])
def test_clean_verdict_requires_complete_envelope_and_findings(team, monkeypatch, change):
    row = {"severity": "WARN", "rule": "goodfence-file-size-limit", "file": "code.py", "line": 1,
           "symbol": "code.py", "expected": "small", "actual": "large", "detail": ""}
    data = {"ok": True, "mode": "team", "hard_fail": 0, "findings": [row]}
    monkeypatch.setattr(hook, "run_goodfence_subprocess",
                        lambda *a, **kw: subprocess.CompletedProcess([], 0, json.dumps(data), ""))
    assert hook.run_hook_stop(repo=team, payload={}) == 0
    if change in ("mode", "hard_fail"):
        del data[change]
    elif change == "wrong_mode":
        data["mode"] = "local"
    elif change == "bool":
        data["hard_fail"] = False
    elif change == "short":
        data["findings"] = [{"severity": "WARN", "rule": row["rule"]}]
    else:
        row[change] = {"line": True, "file": "", "detail": [], "severity": "INFO"}[change]
    assert hook.run_hook_stop(repo=team, payload={}) == 2


def test_team_marker_removal_during_clean_check_denies(team, monkeypatch):
    marker = team / ".git" / hook.MARKER_REL
    marker.write_text(json.dumps({"schema": 1, "mode": "team", "target": "main"}))

    def checker(*args, **kwargs):
        marker.unlink()
        return verdict()

    monkeypatch.setattr(hook, "run_goodfence_subprocess", checker)
    assert hook.run_hook_stop(repo=team, payload={}) == 2
    assert not marker.exists()
