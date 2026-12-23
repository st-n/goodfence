"""Gate failures and host-specific Stop transport must remain independent."""

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time

import pytest

from goodfence.agent import hook, launch
from goodfence.baseline import BASELINE_REL, write_init_files
from goodfence.cli import main
from goodfence.config import CONFIG_REL, format_config
from tests._kit import git_commit_all, git_init_and_commit, git_run, run_antigravity as agy, stop_mixed_repo, stop_team_repo, stop_verdict as verdict


@pytest.fixture
def team(tmp_path, monkeypatch):
    monkeypatch.setenv("GOODFENCE_NO_LOCAL_METRICS", "1")
    return stop_team_repo(tmp_path / "repo")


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
    assert [hook.stop_transport("codex", repo=team, payload={}) for _ in range(3)] == [0] * 3
    assert capsys.readouterr().out.count('{"decision":"block","reason":"goodfence stop hook: 1 HARD FAIL') == 3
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
    seed = iter((verdict("clone-seed"),))
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: next(seed, verdict()))
    assert (hook.run_hook_stop(repo=team, payload={}), hook.run_hook_stop(repo=team, payload={})) == (2, 0)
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
    assert [hook.stop_transport("codex", repo=team, payload={}) for _ in range(6)] == [0] * 6
    assert capsys.readouterr().out.count('"decision":"block"') == 6
    assert_halt(team, "codex", capsys)
    assert hook.run_hook_stop(repo=team, payload={}) == 2
    assert hook.stop_transport("claude-code", repo=team, payload={"session_id": "second"}) == 0
    assert '"decision":"block"' in capsys.readouterr().out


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
    assert b"malformed" not in result.stderr and b"could not be written" in result.stderr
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


def test_antigravity_stop_config_is_a_named_flat_stop_hook(capsys):
    assert main(["hook", "stop-config", "--host", "antigravity"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert list(doc) == ["goodfence-stop"] and list(doc["goodfence-stop"]) == ["Stop"]
    handler, = doc["goodfence-stop"]["Stop"]
    assert set(handler) == {"type", "command", "timeout"} and handler["type"] == "command"
    assert handler["timeout"] == hook.DEFAULT_STOP_TIMEOUT_S + 10 == 30
    assert shlex.split(handler["command"])[-4:] == ["hook", "stop", "--host", "antigravity"]


@pytest.mark.parametrize("reason", ["USER_CANCELED", "ERROR", "MAX_INVOCATIONS", None, 7])
def test_antigravity_never_blocks_a_non_tool_call_termination(team, monkeypatch, capsys, reason):
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: pytest.fail("checker ran"))
    payload = {"conversationId": "c", "cwd": str(team), "terminationReason": reason}
    assert agy(capsys, payload=payload) == (0, {}, "")


@pytest.mark.parametrize("fields", [
    lambda repo: {"cwd": str(repo)},
    lambda repo: {"workspacePaths": [str(repo), "/"]},
    lambda repo: {"cwd": "relative/dir", "workspacePaths": [str(repo)]},
])
def test_antigravity_takes_the_workspace_from_the_payload(team, monkeypatch, capsys, fields):
    monkeypatch.chdir("/tmp")  # Antigravity runs the hook from the directory of hooks.json
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: verdict("clone-new"))
    assert agy(capsys, payload=fields(team))[1]["decision"] == "continue"
    assert agy(capsys, payload=fields(team), repo=Path("/tmp"))[:2] == (0, {})  # an explicit --repo wins


@pytest.mark.parametrize("raw", [
    b"{", b"[]", b'{"a":1,"a":2}', b'{"stop_hook_active":1}', b"x" * (1024**2 + 1), b'{"continuationActive":"no"}',
    b'{"continuationActive":null}', b'{"conversationId":"\\ud800"}', '{"cwd":"/"}'.encode("utf-16"),
    '{"cwd":"/"}'.encode("utf-32"), b"\xef\xbb\xbf{}",
])
def test_antigravity_malformed_payload_allows_and_logs(team, monkeypatch, capsys, raw):
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: pytest.fail("checker ran"))
    rc, record, err = agy(capsys, raw_stdin=raw, repo=team)
    assert (rc, record) == (0, {}) and "malformed Antigravity Stop payload" in err


@pytest.mark.parametrize("engine", ["python", "native"])
@pytest.mark.parametrize("stderr", ["broken", "closed"])
def test_antigravity_broken_or_closed_stderr_keeps_the_record(engine, stderr, request):
    cmd = [sys.executable, "-I", "-m", "goodfence"] if engine == "python" else [str(request.getfixturevalue("shared_native_cli"))]
    cmd += ["hook", "stop", "--host", "antigravity"]
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    with os.fdopen(write_fd, "wb") as broken:
        if stderr == "closed":  # Python then has `sys.stderr is None`, and `print(file=None)` would go to stdout
            cmd, broken = ["sh", "-c", 'exec "$@" 2>&-', "sh", *cmd], None
        result = subprocess.run(cmd, cwd="/", input=b"{", stdout=subprocess.PIPE, stderr=broken, timeout=30)
    assert (result.returncode, result.stdout) == (0, b"{}\n")


def test_antigravity_broken_stdout_exits_two(team):
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    with os.fdopen(write_fd, "wb") as output:
        result = subprocess.run([sys.executable, "-I", "-m", "goodfence", "hook", "stop", "--host", "antigravity"],
                                cwd="/", input=b'{"terminationReason":"ERROR"}', stdout=output, timeout=10)
    assert result.returncode == 2


def test_antigravity_python_native_differential_parity(tmp_path, shared_native_cli):
    """Both engines, real checker: same bytes on stdout, same exit codes, same caps, workspace from stdin."""
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {CONFIG_REL: format_config(mode="team", target="main"),
                               "tests/test_a.py": "def test_a():\n    assert True\n"})
    write_init_files(repo, [], {}, {})
    git_commit_all(repo, "team authority")
    engines = {"python": [sys.executable, "-I", "-m", "goodfence"], "native": [str(shared_native_cli)]}

    def run(engine, payload, *extra):
        state = tmp_path / f"state-{engine}"
        state.mkdir(mode=0o700, exist_ok=True)
        env = {**os.environ, "GOODFENCE_STATE_DIR": str(state), "GOODFENCE_NO_LOCAL_METRICS": "1"}
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        done = subprocess.run([*engines[engine], "hook", "stop", "--host", "antigravity", *extra], cwd="/tmp",
                              input=raw, capture_output=True, env=env, timeout=60)
        return done.returncode, done.stdout

    def both(payload, *extra):
        python, native = (run(engine, payload, *extra) for engine in engines)
        assert python == native, (payload, python, native)
        return python

    turn = {"conversationId": "parity \u00e9\U0001F600", "cwd": str(repo), "terminationReason": "NO_TOOL_CALL",
            "workspacePaths": [str(repo)], "continuationActive": False, "fullyIdle": True}
    again = {**turn, "continuationActive": True}
    assert both(turn) == (0, b"{}\n")  # clean pass
    (repo / "tests/test_a.py").write_text("import pytest\n\n\n@pytest.mark.skip\ndef test_a():\n    assert True\n")
    assert both({**turn, "terminationReason": "USER_CANCELED"}) == (0, b"{}\n")
    for raw in (json.dumps(turn).encode("utf-16"), json.dumps({**turn, "conversationId": "\ud800"}).encode(),
                json.dumps({**turn, "continuationActive": "false"}).encode()):
        assert both(raw) == (0, b"{}\n")  # malformed in both engines: allowed and logged, never gated
    for n in (1, 2, 3):  # cwd first, then the workspacePaths[0] fallback; the process cwd is /tmp
        rc, out = both(turn if n == 1 else {k: v for k, v in again.items() if k != "cwd"})
        record = json.loads(out)
        assert rc == 0 and record["decision"] == "continue" and set(record) == {"decision", "reason"}
        assert f"(block {n}/3, total {n}/6)" in record["reason"] and "[goodfence-test-skip-added]" in record["reason"]
    assert both(again) == (0, b"{}\n")  # 4th identical block: terminal halt allows the stop
    rc, out = both(turn)  # Turn 2 on the same conversation re-arms the gate
    assert rc == 0 and "(block 1/3, total 1/6)" in json.loads(out)["reason"]


@pytest.mark.parametrize("host", [None, "claude-code", "codex", "antigravity"])
@pytest.mark.parametrize("case,target,label,tip_index", [
    ("stale", "origin/main", "origin/HEAD -> origin/release/old", 1),
    ("stale", "origin/release/old", "origin/release/old", 1),
    ("stale", "origin/HEAD", "origin/HEAD -> origin/release/old", 1),
    ("stale", None, "origin/HEAD -> origin/release/old", 1),
    ("local", "origin/main", "origin/HEAD -> origin/main", 2),
    ("local-marker", "origin/main", "origin/HEAD -> origin/main", 2),
    ("marker", None, "origin/HEAD -> origin/main", 2),
    ("explicit-first", "origin/release", "origin/release", 1),
    ("same-tip", "origin/release", "origin/release", 2),
    ("remote-only", "main", "main", 2),
    ("local-main", "main", "main", 1),
    ("master-only", None, "origin/master", 1),
    ("direct", None, "origin/HEAD", 1), ("direct==HEAD", None, "origin/main", 2),
])
def test_policy_mixed_owner_record_is_identical(tmp_path, shared_native_cli, case, target, label, tip_index, host):
    repo = tmp_path / "sample"
    tips = stop_mixed_repo(repo, case, target)
    hint = ("Pull or rebase, or run 'git remote set-head origin -a' if the default branch moved."
            if " -> " in label else "Check the target and pull or rebase to sync policy.")
    cause = (f"goodfence-policy-mixed: repository policy is out of sync in sample "
             f"(HEAD {tips[0][:12]} .goodfence/ differs from {label} {tips[tip_index][:12]}). {hint}")
    halt = json.dumps({"continue": False, "stopReason": f"Owner required: {cause}"}, separators=(",", ":"))
    stdout = (halt + "\n").encode() if host in ("claude-code", "codex") else b"{}\n" if host else b"goodfence: Stop refused, the reason is on stderr\n"
    stderr = f"goodfence stop hook: {cause}\n".encode()
    args = ["hook", "stop", "--host", host] if host else ["hook", "stop"]
    for engine in ([sys.executable, "-I", "-m", "goodfence"], [shared_native_cli]):
        result = subprocess.run([*engine, *args], cwd=repo, input=b"{}", capture_output=True, timeout=30)
        assert (result.returncode, result.stdout, result.stderr) == (0 if host else 2, stdout, stderr)
