"""Tier A hermetic installed-artifact E2E contract suite for Goodfence v0.17.0.

Exercises the built Python wheel (installed offline into an isolated venv with
PYTHONPATH unset) and the staged native Rust binary (`GOODFENCE_NATIVE_BIN` or
local build) strictly as subprocesses from outside the source tree.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
from typing import Any

import pytest

from tests._kit import git_commit_all, git_init_and_commit, git_run, stop_answer_holds

PLAN_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
RULE_SKIP = "goodfence-test-skip-added"
BROKEN_TEST = 'import pytest\n\n\ndef test_placeholder() -> None:\n    pytest.skip("e2e")\n'
CLEAN_TEST = "def test_ok() -> None:\n    assert 1 + 1 == 2\n"

TIER1_HOSTS = ("claude-code", "codex", "antigravity")
TIER2_TRANSPORT_HOSTS = ("gemini-cli", "cursor", "vscode-copilot", "windsurf")
ALL_TRANSPORT_HOSTS = (*TIER1_HOSTS, *TIER2_TRANSPORT_HOSTS)

HOST_CONFIG_REL = {
    "claude-code": ".claude/settings.json",
    "codex": ".codex/hooks.json",
    "antigravity": ".gemini/config/hooks.json",
    "gemini-cli": ".gemini/settings.json",
    "cursor": ".cursor/hooks.json",
    "vscode-copilot": ".copilot/hooks/goodfence.json",
    "windsurf": ".codeium/windsurf/hooks.json",
}


def _hermetic_env(home: Path, *, state_dir: Path | None = None) -> dict[str, str]:
    """Build a minimal isolated environment with PYTHONPATH unset."""
    git_exe = shutil.which("git")
    path_parts = [str(Path(sys.executable).parent)]
    if git_exe:
        path_parts.append(str(Path(git_exe).parent))
    path_parts.extend(["/usr/bin", "/bin"])
    dedup_path = os.pathsep.join(dict.fromkeys(path_parts))
    sdir = state_dir or (home / ".local" / "state" / "goodfence")
    return {
        "HOME": str(home),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "GOODFENCE_STATE_DIR": str(sdir),
        "GOODFENCE_NO_CACHE": "1",
        "GOODFENCE_NO_LOCAL_METRICS": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "PATH": dedup_path,
    }


def _run_gf(
    exe: Path,
    args: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    stdin_text: str | None = None,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(exe), *args],
        cwd=str(cwd),
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _run_cmd_literal(
    command: str,
    *,
    cwd: Path,
    env: dict[str, str],
    stdin_text: str,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    argv = shlex.split(command)
    assert argv, f"empty command in generated hook config: {command!r}"
    return subprocess.run(
        argv,
        cwd=str(cwd),
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _extract_plan_sha(doc: dict[str, Any]) -> str:
    sha = doc.get("plan_sha256") or doc.get("plan-sha256")
    assert isinstance(sha, str) and PLAN_SHA_RE.fullmatch(sha), f"invalid plan digest in {doc!r}"
    return sha


def _init_team_repo(exe: Path, repo: Path, env: dict[str, str]) -> None:
    del exe, env
    git_init_and_commit(
        repo,
        {
            ".goodfence/config.toml": 'schema = 1\nmode = "team"\ntarget = "main"\n',
            ".goodfence/baseline.toml": 'schema = 1\ndetector = "goodfence/2"\n',
            ".goodfence/variants.toml": "schema = 1\n",
            ".goodfence/waivers.toml": "schema = 1\n",
            "app.py": "def value() -> int:\n    return 1\n",
            "test_app.py": CLEAN_TEST,
        },
    )
    # On the target itself, only the native hook says that nothing is compared.
    git_run(repo, "switch", "-qc", "topic")
    git_run(repo, "commit", "-q", "--allow-empty", "-m", "work")


def _init_attached_repo(exe: Path, repo: Path, env: dict[str, str]) -> None:
    _init_team_repo(exe, repo, env)


def _extract_handler(host: str, doc: dict[str, Any]) -> tuple[str, int | None]:
    if host == "claude-code":
        handler = doc["hooks"]["Stop"][0]["hooks"][0]
        return handler["command"], handler.get("timeout")
    if host == "codex":
        handler = doc["hooks"]["Stop"][0]["hooks"][0]
        return handler["command"], handler.get("timeout")
    if host == "antigravity":
        handler = doc["goodfence-stop"]["Stop"][0]
        return handler["command"], handler.get("timeout")
    if host == "gemini-cli":
        handler = doc["hooks"]["AfterAgent"][0]["hooks"][0]
        return handler["command"], handler.get("timeout")
    if host == "cursor":
        command = doc["hooks"]["stop"][0]["command"]
        entry = {"command": command, "timeout": 30}
        if " -m goodfence " not in command:  # The native program needs one round more than its blocks.
            entry["loop_limit"] = 7
        assert doc == {"version": 1, "hooks": {"stop": [entry]}}
        return command, 30
    if host == "vscode-copilot":
        assert doc.get("version") == 1
        handler = doc["hooks"]["agentStop"][0]
        timeout = handler.get("timeoutSec", handler.get("timeout"))
        return handler["command"], timeout
    if host == "windsurf":
        command = doc["hooks"]["post_cascade_response"][0]["command"]
        assert doc == {"hooks": {"post_cascade_response": [{"command": command}]}}
        return command, None
    raise AssertionError(f"unexpected host {host}")


def _host_payload(host: str, repo: Path, session_id: str, *, active: bool = False) -> str:
    if host == "antigravity":
        return json.dumps({
            "conversationId": session_id,
            "cwd": str(repo),
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": active,
        })
    if host == "cursor":
        return json.dumps({
            "conversation_id": session_id,
            "workspace_roots": [str(repo)],
            "status": "completed",
            "loop_count": 1 if active else 0,
        })
    if host == "vscode-copilot":
        return json.dumps({
            "sessionId": session_id,
            "cwd": str(repo),
            "stop_hook_active": active,
        })
    if host == "windsurf":
        return json.dumps({"trajectory_id": session_id, "workspace_path": str(repo)})
    return json.dumps({
        "session_id": session_id,
        "cwd": str(repo),
        "stop_hook_active": active,
    })


def _assert_host_allow(host: str, proc: subprocess.CompletedProcess[str]) -> None:
    assert proc.returncode == 0, f"{host} allow rc={proc.returncode}: out={proc.stdout!r} err={proc.stderr!r}"
    if host in ("claude-code", "codex"):
        assert proc.stdout == "", f"{host} allow expected empty stdout, got {proc.stdout!r}"
    else:
        assert json.loads(proc.stdout) == {}, f"{host} allow expected {{}}, got {proc.stdout!r}"


def _assert_host_block(host: str, proc: subprocess.CompletedProcess[str]) -> None:
    assert proc.returncode == 0, f"{host} block expected rc=0, got {proc.returncode}: {proc.stderr!r}"
    rec = json.loads(proc.stdout)
    if host == "antigravity":
        assert rec.get("decision") == "continue" and RULE_SKIP in rec.get("reason", "")
    elif host == "gemini-cli":
        assert rec.get("decision") == "deny" and RULE_SKIP in rec.get("reason", "")
    elif host == "cursor":
        assert RULE_SKIP in rec.get("followup_message", "")
    elif host in ("claude-code", "codex", "vscode-copilot"):
        assert rec.get("decision") == "block" and RULE_SKIP in rec.get("reason", "")
    elif host == "windsurf":
        assert rec == {} and RULE_SKIP in proc.stderr
    else:
        raise AssertionError(f"unexpected host {host}")


@pytest.fixture(scope="session")
def installed_wheel_exe(tmp_path_factory: pytest.TempPathFactory, built_dist: tuple[Path, Path]) -> Path:
    wheel, _sdist = built_dist
    venv_dir = tmp_path_factory.mktemp("v017_wheel_venv") / "venv"
    subprocess.run(["uv", "venv", "--python", sys.executable, str(venv_dir)], check=True, capture_output=True, text=True)
    py_bin = venv_dir / "bin" / "python"
    subprocess.run(
        ["uv", "pip", "install", "--python", str(py_bin), "--no-deps", "--offline", str(wheel)],
        check=True,
        capture_output=True,
        text=True,
    )
    exe = venv_dir / "bin" / "goodfence"
    assert exe.is_file()
    return exe


@pytest.fixture(params=["wheel", "native"])
def gf_exe(request: pytest.FixtureRequest, installed_wheel_exe: Path, native_binary: Path | None) -> Path:
    if request.param == "wheel":
        return installed_wheel_exe
    if native_binary is None:
        pytest.skip("reproducer: native binary not built or GOODFENCE_NATIVE_BIN unset")
    return native_binary


def _prepare_host_home(home: Path, host: str) -> Path:
    cfg = home / HOST_CONFIG_REL[host]
    cfg.parent.mkdir(parents=True, exist_ok=True)
    return cfg


def test_fake_host_wire_codec_round_trip(tmp_path: Path, gf_exe: Path) -> None:
    """Every Tier 1 & Tier 2 codec: clean -> allow, planted pytest.skip -> host-native block, fix -> allow."""
    home = tmp_path / "home"
    work = tmp_path / "cwd"
    repo = tmp_path / "repo"
    work.mkdir()
    home.mkdir()
    env = _hermetic_env(home)
    _init_attached_repo(gf_exe, repo, env)

    for host in ALL_TRANSPORT_HOSTS:
        if host in TIER1_HOSTS:
            cfg = _prepare_host_home(home, host)
            plan_proc = _run_gf(gf_exe, ["setup", "--host", host, "--json"], cwd=work, env=env)
            assert plan_proc.returncode == 0, f"{host} setup --json failed: {plan_proc.stderr}"
            sha = _extract_plan_sha(json.loads(plan_proc.stdout))
            apply_proc = _run_gf(gf_exe, ["setup", "--host", host, "--apply", "--accept-plan", sha], cwd=work, env=env)
            assert apply_proc.returncode == 0, f"{host} setup --apply failed: {apply_proc.stdout}\n{apply_proc.stderr}"
            doc = json.loads(cfg.read_text(encoding="utf-8"))
        else:
            sc = _run_gf(gf_exe, ["hook", "stop-config", "--host", host], cwd=work, env=env)
            assert sc.returncode == 0, f"{host} stop-config failed: {sc.stdout}\n{sc.stderr}"
            doc = json.loads(sc.stdout)

        command, timeout = _extract_handler(host, doc)
        if host == "gemini-cli":
            assert timeout == 30000, f"gemini-cli timeout must be 30000 ms, got {timeout!r}"
        elif host != "windsurf":
            assert timeout == 30, f"{host} timeout must be 30 s, got {timeout!r}"

        run_cwd = repo if host in ("claude-code", "codex") else work
        payload = _host_payload(host, repo, f"sess-{host}-clean")
        _assert_host_allow(host, _run_cmd_literal(command, cwd=run_cwd, env=env, stdin_text=payload))

        (repo / "test_app.py").write_text(BROKEN_TEST, encoding="utf-8")
        payload_bad = _host_payload(host, repo, f"sess-{host}-bad")
        _assert_host_block(host, _run_cmd_literal(command, cwd=run_cwd, env=env, stdin_text=payload_bad))

        (repo / "test_app.py").write_text(CLEAN_TEST, encoding="utf-8")
        payload_fix = _host_payload(host, repo, f"sess-{host}-bad", active=True)
        _assert_host_allow(host, _run_cmd_literal(command, cwd=run_cwd, env=env, stdin_text=payload_fix))


def test_setup_consent_idempotency_rollback_and_remove_custody(tmp_path: Path, gf_exe: Path) -> None:
    """Consent gate, 0600 mode, backups, idempotency, symlink/JSONC refusals, rollback, and span-only remove."""
    home = tmp_path / "home"
    work = tmp_path / "cwd"
    home.mkdir()
    work.mkdir()
    env = _hermetic_env(home)
    cfg = _prepare_host_home(home, "claude-code")

    # 1. Default setup --json writes zero files and returns 64-hex plan digest.
    plan1 = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--json"], cwd=work, env=env)
    assert plan1.returncode == 0, plan1.stderr
    assert not cfg.exists(), "read-only setup --json must not create config"
    sha1 = _extract_plan_sha(json.loads(plan1.stdout))

    # 2. Non-TTY apply without --accept-plan or with wrong SHA exits 2 and writes nothing.
    no_consent = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--apply"], cwd=work, env=env)
    assert no_consent.returncode == 2 and not cfg.exists()
    bad_sha = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--apply", "--accept-plan", "0" * 64], cwd=work, env=env)
    assert bad_sha.returncode == 2 and not cfg.exists()

    # 3. Apply with exact digest creates 0600 config + private backup; second apply is idempotent no-op.
    applied = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--apply", "--accept-plan", sha1], cwd=work, env=env)
    assert applied.returncode == 0, f"{applied.stdout}\n{applied.stderr}"
    assert cfg.is_file() and stat.S_IMODE(cfg.stat().st_mode) == 0o600
    backups_dir = Path(env["GOODFENCE_STATE_DIR"]) / "host-backups"
    assert backups_dir.is_dir()
    for bfile in backups_dir.rglob("*"):
        if bfile.is_file():
            assert stat.S_IMODE(bfile.stat().st_mode) == 0o600
    first_bytes = cfg.read_bytes()

    plan2 = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--json"], cwd=work, env=env)
    assert plan2.returncode == 0, plan2.stderr
    sha2 = _extract_plan_sha(json.loads(plan2.stdout))
    applied2 = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--apply", "--accept-plan", sha2], cwd=work, env=env)
    assert applied2.returncode == 0, applied2.stderr
    assert cfg.read_bytes() == first_bytes

    # 4. Rollback removes originally absent config file.
    rb_plan = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--rollback", "--plan", "--json"], cwd=work, env=env)
    assert rb_plan.returncode == 0, rb_plan.stderr
    rb_sha = _extract_plan_sha(json.loads(rb_plan.stdout))
    rb = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--rollback", "--accept-plan", rb_sha], cwd=work, env=env)
    assert rb.returncode == 0, rb.stderr
    assert not cfg.exists(), "rollback must unlink file that did not exist before apply"

    # 5. Pre-existing foreign hook + float lexemes survive apply and span-only --remove verbatim.
    preimage = (
        '{\n'
        '  "big": 1E400,\n'
        '  "prec": 1.10,\n'
        '  "negz": -0,\n'
        '  "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo foreign"}]}]}\n'
        '}\n'
    )
    cfg.write_text(preimage, encoding="utf-8")
    os.chmod(cfg, 0o600)
    p_ins = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--json"], cwd=work, env=env)
    assert p_ins.returncode == 0, p_ins.stderr
    sha_ins = _extract_plan_sha(json.loads(p_ins.stdout))
    ins = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--apply", "--accept-plan", sha_ins], cwd=work, env=env)
    assert ins.returncode == 0, ins.stderr
    after_ins = cfg.read_text(encoding="utf-8")
    for lexeme in ("1E400", "1.10", "-0", "echo foreign"):
        assert lexeme in after_ins

    p_rm = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--remove", "--plan", "--json"], cwd=work, env=env)
    assert p_rm.returncode == 0, p_rm.stderr
    sha_rm = _extract_plan_sha(json.loads(p_rm.stdout))
    rm = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--remove", "--accept-plan", sha_rm], cwd=work, env=env)
    assert rm.returncode == 0, rm.stderr
    after_rm = cfg.read_text(encoding="utf-8")
    for lexeme in ("1E400", "1.10", "-0", "echo foreign"):
        assert lexeme in after_rm
    assert "goodfence" not in after_rm

    # 6. Rollback restores exact pre-image bytes (via fresh apply -> rollback).
    p_re = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--json"], cwd=work, env=env)
    sha_re = _extract_plan_sha(json.loads(p_re.stdout))
    assert _run_gf(gf_exe, ["setup", "--host", "claude-code", "--apply", "--accept-plan", sha_re], cwd=work, env=env).returncode == 0
    rb_pre_plan = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--rollback", "--plan", "--json"], cwd=work, env=env)
    rb_pre_sha = _extract_plan_sha(json.loads(rb_pre_plan.stdout))
    assert _run_gf(gf_exe, ["setup", "--host", "claude-code", "--rollback", "--accept-plan", rb_pre_sha], cwd=work, env=env).returncode == 0
    assert cfg.read_text(encoding="utf-8") == after_rm

    # 7. JSONC comments refused fail-closed without modifying file.
    jsonc = "{\n// comment\n}\n"
    cfg.write_text(jsonc, encoding="utf-8")
    ref_jsonc = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--json"], cwd=work, env=env)
    assert ref_jsonc.returncode != 0 and cfg.read_text(encoding="utf-8") == jsonc

    # 8. Symlinked settings leaf refused fail-closed without modifying target.
    real_target = tmp_path / "dotfiles_settings.json"
    real_target.write_text("{}\n", encoding="utf-8")
    cfg.unlink()
    cfg.symlink_to(real_target)
    ref_sym = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--json"], cwd=work, env=env)
    assert ref_sym.returncode != 0 and real_target.read_text(encoding="utf-8") == "{}\n"


def test_hook_test_preview_and_live_config(tmp_path: Path, gf_exe: Path) -> None:
    """`hook test --preview` across transport hosts plus live config verification after `setup --apply`."""
    home = tmp_path / "home"
    work = tmp_path / "cwd"
    home.mkdir()
    work.mkdir()
    env = _hermetic_env(home)

    for host in ALL_TRANSPORT_HOSTS:
        prev = _run_gf(gf_exe, ["hook", "test", "--host", host, "--preview"], cwd=work, env=env)
        assert prev.returncode == 0, f"hook test --preview {host} failed: {prev.stdout}\n{prev.stderr}"
        assert "transport-tested" in (prev.stdout + prev.stderr)

    _prepare_host_home(home, "claude-code")
    plan = _run_gf(gf_exe, ["setup", "--host", "claude-code", "--json"], cwd=work, env=env)
    sha = _extract_plan_sha(json.loads(plan.stdout))
    assert _run_gf(gf_exe, ["setup", "--host", "claude-code", "--apply", "--accept-plan", sha], cwd=work, env=env).returncode == 0
    live = _run_gf(gf_exe, ["hook", "test", "--host", "claude-code"], cwd=work, env=env)
    assert live.returncode == 0, f"live hook test failed: {live.stdout}\n{live.stderr}"
    assert "transport-tested" in (live.stdout + live.stderr)


@pytest.mark.parametrize(("rel", "title"), [
    ("files.test.js", "can't open a locked file"), ("no such file/read.test.js", "reads a file"),
])
def test_a_weakened_test_holds_the_agent_whatever_its_name(tmp_path: Path, gf_exe: Path, rel: str, title: str) -> None:
    """The real program on real findings, with a host that reads the answer and with one that hung up."""
    repo = tmp_path / "repo"
    env = _hermetic_env(tmp_path)
    _init_team_repo(gf_exe, repo, env)
    test = repo / rel
    test.parent.mkdir(exist_ok=True)
    test.write_text(f'test("{title}", () => {{\n  expect(1).toBe(1);\n}});\n', encoding="utf-8")
    git_commit_all(repo, "a test")
    test.write_text(test.read_text(encoding="utf-8").replace("test(", "test.skip(", 1), encoding="utf-8")
    for host in ("claude-code", "codex", None):
        for hung_up in (False, True):
            args = [str(gf_exe), "hook", "stop", *(["--host", host] if host else [])]
            payload = json.dumps({"session_id": f"{host}-{hung_up}", "stop_hook_active": False})
            reader, writer = os.pipe()
            if hung_up:
                os.close(reader)
            proc = subprocess.run(args, cwd=repo, env=env, input=payload, stdout=writer, stderr=subprocess.PIPE,
                                  text=True, timeout=30)
            os.close(writer)
            out = ""
            if not hung_up:
                with open(reader, encoding="utf-8") as stream:
                    out = stream.read()
            assert stop_answer_holds(proc.returncode, out, proc.stderr), (host, hung_up, proc.returncode, out, proc.stderr)
            assert (RULE_SKIP in out + proc.stderr) != hung_up


@pytest.mark.parametrize("host", [None, "claude", *ALL_TRANSPORT_HOSTS])
def test_an_answer_that_nobody_can_read(tmp_path: Path, gf_exe: Path, host: str | None, request: pytest.FixtureRequest) -> None:
    """The null device takes every byte and passes none on. It must count as a failed write, like a broken pipe."""
    repo = tmp_path / "repo"
    env = _hermetic_env(tmp_path)
    _init_team_repo(gf_exe, repo, env)
    wire = "claude-code" if host == "claude" else host
    quiet = wire in ("claude-code", "codex", None)  # A clean check has nothing to write.
    lost = "goodfence stop hook: Stop refused, but the answer could not be written; run `goodfence check`\n"
    for case in ("clean", "block", "halt"):
        if case == "block":
            (repo / "test_skipped.py").write_text(BROKEN_TEST, encoding="utf-8")
        for stdout in ("null device", "broken pipe"):
            payload = "{" if case == "halt" else _host_payload(wire or "codex", repo, f"{case}-{stdout}")
            if stdout == "null device":
                sink = open(os.devnull, "wb")
            else:
                reader, writer = os.pipe()
                os.close(reader)
                sink = os.fdopen(writer, "wb")
            with sink:
                proc = subprocess.run([str(gf_exe), "hook", "stop", *(["--host", host] if host else [])], cwd=repo, env=env,
                                      input=payload, stdout=sink, stderr=subprocess.PIPE, text=True, timeout=30)
            what = (host, case, stdout, proc.returncode, proc.stderr)
            assert proc.returncode == (0 if quiet and case == "clean" else 2), what
            if case == "clean":
                assert proc.stderr == "", what
            elif quiet:
                assert proc.stderr == lost, what
            else:  # Where a halt lets the agent stop, and in an advisory hook, the lost answer was no refusal.
                native = request.node.callspec.params["gf_exe"] == "native"  # It asks the agent to go on after a halt too.
                refused = wire != "windsurf" if case == "block" or native else wire == "gemini-cli"
                assert proc.stderr.endswith(lost) == refused and proc.stderr.replace(lost, ""), what


def test_t2_rearm_backstop_halts_at_33_and_clean_pass_rearms(tmp_path: Path, gf_exe: Path) -> None:
    """Rotating session_ids cannot bypass R_MAX=32: attempt 33 halts, clean pass resets counter."""
    home = tmp_path / "home"
    repo = tmp_path / "repo"
    home.mkdir()
    env = _hermetic_env(home)
    _init_team_repo(gf_exe, repo, env)

    (repo / "test_app.py").write_text(BROKEN_TEST, encoding="utf-8")
    for idx in range(1, 33):
        payload = _host_payload("claude-code", repo, f"rotate-{idx}", active=False)
        proc = _run_gf(gf_exe, ["hook", "stop", "--host", "claude-code", "--repo", str(repo)], cwd=repo, env=env, stdin_text=payload)
        _assert_host_block("claude-code", proc)

    # Attempt 33 triggers terminal halt (rc=0, continue:false JSON record).
    payload_33 = _host_payload("claude-code", repo, "rotate-33", active=False)
    halt = _run_gf(gf_exe, ["hook", "stop", "--host", "claude-code", "--repo", str(repo)], cwd=repo, env=env, stdin_text=payload_33)
    assert halt.returncode == 0, f"attempt 33 expected halt rc=0, got {halt.returncode}: {halt.stderr!r}"
    halt_doc = json.loads(halt.stdout)
    assert halt_doc.get("continue") is False and "Owner required:" in halt_doc.get("stopReason", "")
    assert "re-arm" in (halt_doc["stopReason"] + halt.stderr).lower()

    # Clean pass resets the T2 re-arm counter.
    (repo / "test_app.py").write_text(CLEAN_TEST, encoding="utf-8")
    clean = _run_gf(
        gf_exe,
        ["hook", "stop", "--host", "claude-code", "--repo", str(repo)],
        cwd=repo,
        env=env,
        stdin_text=_host_payload("claude-code", repo, "rotate-clean", active=False),
    )
    assert clean.returncode == 0 and clean.stdout == ""

    # Next failure blocks normally again.
    (repo / "test_app.py").write_text(BROKEN_TEST, encoding="utf-8")
    rearmed = _run_gf(
        gf_exe,
        ["hook", "stop", "--host", "claude-code", "--repo", str(repo)],
        cwd=repo,
        env=env,
        stdin_text=_host_payload("claude-code", repo, "rotate-34", active=False),
    )
    _assert_host_block("claude-code", rearmed)


def test_doctor_install_detects_hosts_and_disambiguates_gemini_vs_antigravity(tmp_path: Path, gf_exe: Path) -> None:
    """`doctor --install` disambiguates gemini-cli from antigravity and treats t3code strictly read-only."""
    home = tmp_path / "home"
    work = tmp_path / "cwd"
    home.mkdir()
    work.mkdir()
    env = _hermetic_env(home)

    # Only `.gemini` (Gemini CLI) present -> must NOT misreport Antigravity.
    (home / ".gemini").mkdir(parents=True)
    doc_gem = _run_gf(gf_exe, ["doctor", "--install"], cwd=work, env=env)
    assert doc_gem.returncode == 0, f"doctor --install failed: {doc_gem.stdout}\n{doc_gem.stderr}"
    gem_lower = doc_gem.stdout.lower()
    assert "missing for antigravity" not in gem_lower and "configured for antigravity" not in gem_lower
    assert "gemini-cli" in gem_lower

    # Add Claude, Codex, Antigravity, and t3code (read-only passthrough).
    (home / ".claude").mkdir(parents=True)
    (home / ".codex").mkdir(parents=True)
    (home / ".gemini" / "config").mkdir(parents=True)
    t3_cfg = home / ".t3" / "userdata" / "settings.json"
    t3_cfg.parent.mkdir(parents=True)
    t3_sentinel = '{"t3": true}\n'
    t3_cfg.write_text(t3_sentinel, encoding="utf-8")

    doc_all = _run_gf(gf_exe, ["doctor", "--install"], cwd=work, env=env)
    assert doc_all.returncode == 0, f"doctor --install failed: {doc_all.stdout}\n{doc_all.stderr}"
    out_lower = doc_all.stdout.lower()
    for label in ("claude-code", "codex", "antigravity", "gemini-cli", "t3code"):
        assert label in out_lower, f"doctor --install missing {label!r}:\n{doc_all.stdout}"
    assert t3_cfg.read_text(encoding="utf-8") == t3_sentinel, "t3code settings must never be mutated"
