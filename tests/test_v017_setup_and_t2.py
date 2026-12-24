"""Consent, private transactions, literal transport tests and repository-wide termination."""

from concurrent.futures import ThreadPoolExecutor
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

import pytest

from goodfence.agent import hook, hostcfg, safeio
from goodfence.agent.doctor import run_doctor
from goodfence.agent.hosts import CONFIG_HOST_IDS
from goodfence.agent.skills import BEGIN_MARKER, install_skills
from goodfence.cli import main
from tests._kit import stop_team_repo, stop_verdict


def _plan(capsys, *args):
    assert main(["setup", *args, "--plan", "--json"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert re.fullmatch("[0-9a-f]{64}", plan["plan_sha256"])
    return plan


def _accept(capsys, *args):
    plan = _plan(capsys, *args)
    rc = main(["setup", *args, "--accept-plan", plan["plan_sha256"]])
    output = capsys.readouterr()
    assert rc == 0, output.err
    return plan


def _snapshot(root):
    # A read can advance atime. Compare identities, permissions and write-related timestamps.
    snapshot = {}
    for path in root.rglob("*"):
        st = path.lstat()
        snapshot[path] = (st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid, st.st_gid,
                          st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    return snapshot


def test_read_only_preview_consent_and_stale_digest(capsys):
    home = Path.home()
    path = home / ".claude/settings.json"
    path.parent.mkdir()
    original = b'{"private":"dont-print-this","precise":1.10}\r\n'
    path.write_bytes(original)
    before = _snapshot(home)
    assert main(["setup"]) == 0
    text = capsys.readouterr().out
    assert "dont-print-this" not in text and "claude-code (gate)" in text and "@@" in text
    assert "plan-sha256" in text and str(path) in text
    plan = _plan(capsys)
    assert plan == _plan(capsys, "--apply")
    assert "dont-print-this" not in str(plan)
    assert main(["setup", "--apply"]) == 2
    assert "--accept-plan" in capsys.readouterr().err
    assert _snapshot(home) == before
    assert path.read_bytes() == original
    path.write_bytes(b'{"other":1}')
    assert main(["setup", "--apply", "--accept-plan", plan["plan_sha256"]]) == 2
    assert path.read_bytes() == b'{"other":1}' and not safeio.state_dir_path().exists()
    with pytest.raises(SystemExit) as error:
        main(["setup", "--apply", "--yes"])
    assert error.value.code == 2


@pytest.mark.parametrize(("host", "rel"), [
    ("claude-code", ".claude/settings.json"), ("codex", ".codex/hooks.json"),
    ("antigravity", ".gemini/config/hooks.json"),
])
def test_setup_idempotent_and_exact_rollback(host, rel, capsys):
    path = Path.home() / rel
    args = ("--host", host)
    _accept(capsys, *args, "--apply")
    assert path.is_file() and stat.S_IMODE(path.stat().st_mode) == 0o600
    backups = safeio.state_dir_path("host-backups")
    assert stat.S_IMODE(backups.stat().st_mode) == 0o700
    assert list(backups.glob("*.json"))
    before = _snapshot(Path.home())
    _accept(capsys, *args, "--apply")
    assert _snapshot(Path.home()) == before
    _accept(capsys, *args, "--rollback")
    assert not path.exists()
    raw = b'{\r\n  "app": 1E400,\r\n  "n": -0\r\n}\r\n'
    path.write_bytes(raw)
    _accept(capsys, *args, "--apply")
    assert any(p.read_bytes() == raw for p in backups.glob("*.bak"))
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in backups.iterdir())
    assert not list(path.parent.glob("*.bak"))
    _accept(capsys, *args, "--rollback")
    assert path.read_bytes() == raw


def test_remove_then_rollback_and_preserve_concurrent_edit(capsys):
    args = "--host", "claude-code"
    path = Path.home() / ".claude/settings.json"
    _accept(capsys, *args, "--apply")
    configured = path.read_bytes()
    _accept(capsys, *args, "--remove")
    assert json.loads(path.read_bytes()) == {"hooks": {"Stop": []}}
    _accept(capsys, *args, "--rollback")
    assert path.read_bytes() == configured
    path.write_bytes(b'{"changed":1.10,' + configured[1:])
    _accept(capsys, *args, "--rollback")
    assert path.read_bytes() == b'{"changed":1.10,"hooks":{"Stop":[]}}\n'


def test_upg_requires_exclusive_local_and_nss_ownership(monkeypatch):
    import grp
    import pwd
    from types import SimpleNamespace

    pw = SimpleNamespace(pw_name="pat", pw_uid=7, pw_gid=42)
    gr = SimpleNamespace(gr_name="pat", gr_gid=42, gr_mem=["pat"])
    monkeypatch.setattr(pwd, "getpwuid", {7: pw}.__getitem__)
    monkeypatch.setattr(grp, "getgrgid", {42: gr}.__getitem__)
    owner = b"pat:x:7:42::/:/bin/sh\n"
    passwd = owner

    def read_passwd(path):
        assert path == Path("/etc/passwd")
        return passwd

    monkeypatch.setattr(Path, "read_bytes", read_passwd)
    monkeypatch.setattr(sys, "platform", "linux")
    assert safeio._is_upg_group(7, 42)
    assert not safeio._is_upg_group(0, 42)
    assert not safeio._is_upg_group(8, 42)
    assert not safeio._is_upg_group(7, 43)
    gr.gr_mem.append("other")
    assert not safeio._is_upg_group(7, 42)
    gr.gr_mem.clear()
    assert safeio._is_upg_group(7, 42)
    for passwd in (b"", owner * 2, owner + b"other:x:8:42::/:/bin/sh", owner + b"other:x:7:8::/:/bin/sh",
                   owner + b"pat:x:8:8::/:/bin/sh", owner + b"malformed", owner + b"bad:x:1_0:8:::",
                   owner + b"bad:x:4294967296:8:::", owner + b"\xff"):
        assert not safeio._is_upg_group(7, 42)
    passwd = owner
    monkeypatch.setattr(sys, "platform", "darwin")
    assert not safeio._is_upg_group(7, 42)


def test_upg_config_preview_and_apply(capsys, monkeypatch):
    path = Path.home() / ".claude/settings.json"
    path.parent.mkdir()
    path.write_bytes(b"{}")
    path.chmod(0o664)
    st = path.stat()
    if st.st_uid == 0:
        with pytest.raises(OSError):
            hostcfg.read_optional(path)
        return
    monkeypatch.setattr(safeio, "_is_upg_group", lambda uid, gid: (uid, gid) == (st.st_uid, st.st_gid))
    _accept(capsys, "--host", "claude-code", "--apply")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "Stop" in json.loads(path.read_bytes())["hooks"]


@pytest.mark.parametrize("mode", [0o664, 0o666, 0o602])
def test_unsafe_config_refused_by_preview_and_strict_update(mode, monkeypatch, capsys):
    path = Path.home() / ".claude/settings.json"
    path.parent.mkdir()
    path.write_bytes(b"{}")
    path.chmod(mode)
    monkeypatch.setattr(safeio, "_is_upg_group", lambda uid, gid: mode != 0o664)
    with pytest.raises(OSError):
        hostcfg.plan_setup(("claude-code",))
    assert main(["hook", "test", "--host", "claude-code"]) == 2
    assert "refusing" in capsys.readouterr().err
    with pytest.raises(OSError):
        safeio.safe_rmw_home_file_strict(path, lambda _: b"new")
    assert path.read_bytes() == b"{}"


def test_safe_rmw_rejects_symlink_hardlink_and_editor_race(tmp_path):
    path = tmp_path / "settings.json"
    real = tmp_path / "real"
    real.write_bytes(b"{}")
    path.symlink_to(real)
    with pytest.raises(OSError) as error:
        safeio.safe_rmw_home_file_strict(path, lambda _: b"new")
    assert error.value.errno == errno.ELOOP
    path.unlink()
    path.hardlink_to(real)
    with pytest.raises(OSError):
        hostcfg.read_optional(path)
    with pytest.raises(OSError):
        safeio.safe_rmw_home_file_strict(path, lambda _: b"new")
    path.unlink()
    path.write_bytes(b"{}")
    with pytest.raises(OSError, match="pre-image"):
        safeio.safe_rmw_home_file_strict(path, lambda _: b"new", expected_pre_sha256="")

    def editor(raw):
        path.write_bytes(b'{"editor":1}')
        return b"new"

    with pytest.raises(OSError, match="changed during"):
        safeio.safe_rmw_home_file_strict(path, editor)
    assert path.read_bytes() == b'{"editor":1}' and real.read_bytes() == b"{}"


def test_setup_refuses_link_and_jsonc(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "client"))
    path = tmp_path / "client/hooks.json"
    path.parent.mkdir()
    real = tmp_path / "real"
    real.write_bytes(b"{}")
    path.symlink_to(real)
    assert main(["setup", "--host", "codex"]) == 2
    assert path.is_symlink() and real.read_bytes() == b"{}"
    path.unlink()
    path.write_bytes(b'{// comment\n}')
    assert main(["setup", "--host", "codex"]) == 2
    assert "invalid-json" in capsys.readouterr().err
    assert not safeio.state_dir_path().exists()


@pytest.mark.parametrize(("host", "rel"), [
    ("cursor", ".cursor/rules/goodfence.mdc"), ("windsurf", ".windsurf/rules/goodfence.md"),
    ("vscode-copilot", ".github/copilot-instructions.md"), ("roo", ".roo/rules/goodfence.md"),
    ("cline", ".clinerules/goodfence.md"), ("zed", ".rules"), ("aider", "CONVENTIONS.md"),
])
def test_project_opt_in_only(host, rel, tmp_path, monkeypatch, capsys):
    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.chdir(root)
    args = "--host", host
    _accept(capsys, *args, "--apply")
    assert not list(root.iterdir()) and not list(Path.home().iterdir())
    _accept(capsys, *args, "--scope", "project", "--apply")
    text = (root / rel).read_text()
    assert BEGIN_MARKER in text and sys.executable not in text
    _accept(capsys, *args, "--scope", "project", "--rollback")
    assert not (root / rel).exists()


def test_gemini_print_only_and_skill_roots(capsys):
    home = Path.home()
    for rel in (".gemini/antigravity", ".codex", ".config/opencode", ".claude"):
        (home / rel).mkdir(parents=True)
    path = home / ".gemini/settings.json"
    path.write_bytes(b"{// leave alone\n}")
    plan = _accept(capsys, "--host", "gemini-cli", "--apply")
    assert plan["previews"][0][0] == "gemini-cli" and path.read_bytes() == b"{// leave alone\n}"
    assert BEGIN_MARKER in (home / ".gemini/GEMINI.md").read_text()
    install_skills()
    for rel in (".claude", ".agents", ".codex", ".gemini/config", ".gemini/antigravity", ".gemini", ".config/opencode"):
        link = home / rel / "skills/goodfence"
        assert link.is_symlink() and (link / "SKILL.md").is_file()
    edited = home / ".codex/AGENTS.md"
    edited.write_text(edited.read_text().replace("doctor", "custom"))
    install_skills()
    assert "custom" in edited.read_text()


def test_read_only_doctor_app_and_passthrough(tmp_path, monkeypatch):
    home = Path.home()
    (home / ".gemini/antigravity").mkdir(parents=True)
    monkeypatch.setenv("T3CODE_HOME", str(tmp_path / "custom"))
    path = tmp_path / "custom/userdata/settings.json"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"{}")
    before = _snapshot(tmp_path)
    rows, rc = run_doctor(install_only=True)
    assert rc == 0 and len(rows) <= 15
    assert "t3code (passthrough)" in str(rows) and "Antigravity IDE/App" in str(rows)
    assert _snapshot(tmp_path) == before


def test_relative_t3code_home_does_not_detect_empty_default(monkeypatch):
    root = Path.home() / ".t3"
    root.mkdir()
    monkeypatch.setenv("T3CODE_HOME", "relative/path")
    rows, _ = run_doctor(install_only=True)
    assert "t3code (passthrough)" not in str(rows)
    monkeypatch.setenv("T3CODE_HOME", str(root))
    rows, _ = run_doctor(install_only=True)
    assert "t3code (passthrough)" in str(rows)


@pytest.mark.parametrize("host", CONFIG_HOST_IDS)
def test_real_preview_transport(host, capsys):
    assert main(["hook", "test", "--host", host, "--preview"]) == 0
    assert "transport-tested" in capsys.readouterr().out
    assert not safeio.state_dir_path().exists()


def test_live_transport_and_unverified_command_refusal(capsys, tmp_path):
    path = Path.home() / ".codex/hooks.json"
    path.parent.mkdir()
    path.write_text(hostcfg.stop_config("codex"))
    args = ["hook", "test", "--host", "codex"]
    assert main(args) == 0 and "transport-tested" in capsys.readouterr().out
    fake = tmp_path / "goodfence"
    fake.write_text("#!/bin/sh\nexit 0\n")
    doc = json.loads(path.read_text())
    doc["hooks"]["Stop"][0]["hooks"][0]["command"] = f"{fake} hook stop --host codex"
    path.write_text(json.dumps(doc))
    assert main(args) == 2 and "unverified" in capsys.readouterr().err


@pytest.fixture
def gate(tmp_path, monkeypatch):
    repo = stop_team_repo(tmp_path / "repo")
    monkeypatch.setenv("GOODFENCE_NO_LOCAL_METRICS", "1")
    verdict = [stop_verdict("test-skip-added")]
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **kw: verdict[0])
    name = hashlib.sha256(os.fsencode(repo)).hexdigest() + ".json"
    return repo, safeio.state_dir_path("hook-rearms") / name, verdict


@pytest.mark.parametrize("rotate", [False, True])
def test_exhaustion_active_session_and_recovery(gate, rotate, capsys):
    repo, counter, verdict = gate
    for i in range(33):
        payload = {"session_id": str(i)} if rotate else {"session_id": "0", "stop_hook_active": False}
        rc = hook.stop_transport("codex", repo=repo, payload=payload)
        result = capsys.readouterr()
        if i < 32:
            assert rc == 0 and json.loads(result.out)["decision"] == "block" and "HARD FAIL" in result.err
        else:
            assert rc == 0 and "Stop re-arm limit reached" in json.loads(result.out)["stopReason"]
    assert counter.read_bytes() == b'{"schema":1,"rearms":33}\n'
    assert stat.S_IMODE(counter.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(counter.stat().st_mode) == 0o600
    active = dict(repo=repo, payload={"session_id": "0", "stop_hook_active": True})
    assert hook.stop_transport("codex", **active) == 0
    assert "Stop re-arm limit reached" in capsys.readouterr().out
    verdict[0] = subprocess.CompletedProcess([], 2, "", "refused")
    assert hook.run_hook_stop(**active) == 2
    assert json.loads(counter.read_bytes())["rearms"] == 33
    verdict[0] = stop_verdict()
    assert hook.run_hook_stop(**active) == 0 and json.loads(counter.read_bytes())["rearms"] == 0
    verdict[0] = stop_verdict("test-skip-added")
    assert hook.run_hook_stop(**active) == 2 and json.loads(counter.read_bytes())["rearms"] == 1


def test_clean_turn_preserves_absent_or_empty_session_and_checks_custody(gate):
    repo, counter, verdict = gate
    path = safeio.state_dir_path("hook-state", counter.stem) / (hashlib.sha256(b"default").hexdigest() + ".json")
    verdict[0] = stop_verdict()
    for _ in range(2):
        assert hook.run_hook_stop(repo=repo, payload={}) == 0
        assert not path.exists()
    verdict[0] = stop_verdict("clone-new")
    assert hook.run_hook_stop(repo=repo, payload={}) == 2
    verdict[0] = stop_verdict()
    assert hook.run_hook_stop(repo=repo, payload={}) == 0
    assert json.loads(path.read_bytes()) == {}
    path.write_bytes(b"{ }")
    os.utime(path, (1, 1))
    before = _snapshot(path.parent)
    for _ in range(2):
        assert hook.run_hook_stop(repo=repo, payload={}) == 0
        assert _snapshot(path.parent) == before
    path.chmod(0o644)
    assert hook.run_hook_stop(repo=repo, payload={}) == 2


def test_parallel_sessions_share_last_rearm(gate):
    repo, path, _ = gate
    path.parent.mkdir(parents=True, mode=0o700)
    path.parent.parent.chmod(0o700)
    path.write_bytes(b'{"schema":1,"rearms":31}\n')
    path.chmod(0o600)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda n: hook._supervise(repo=repo, payload={"session_id": str(n)}, block=[]), range(4)))
    assert results.count((2, None)) == 1
    assert results.count((2, "Stop re-arm limit reached")) == 3
    assert json.loads(path.read_bytes())["rearms"] == 33


@pytest.mark.parametrize("bad", [b"{", b"{}", b'{"schema":1,"rearms":true}', b'{"schema":1,"rearms":34}',
                                 b'{"schema":1,"rearms":-1}', b'{"schema":1,"rearms":1,"other":0}',
                                 b'{"schema":1,"rearms":0,"rearms":1}'])
def test_corrupt_rearm_never_authorizes(gate, bad):
    repo, path, verdict = gate
    assert hook.run_hook_stop(repo=repo, payload={}) == 2
    path.write_bytes(bad)
    for verdict[0] in (stop_verdict("clone-new"), stop_verdict()):
        rc, cause = hook._supervise(repo=repo, payload={}, block=[])
        assert rc == 2 and cause and path.read_bytes() == bad


@pytest.mark.parametrize(("host", "decision"), [
    ("claude-code", "block"), ("codex", "block"), ("antigravity", "continue"),
    ("gemini-cli", "deny"), ("cursor", "followup_message"), ("vscode-copilot", "block"),
    ("windsurf", "advisory"),
])
def test_wire_block_halt_allow(gate, capsys, host, decision):
    repo, counter, verdict = gate
    payload = dict(cwd=str(repo), workspace_roots=[str(repo)], status="completed", loop_count=1,
                   sessionId="session", conversation_id="conversation", continuationActive=True)
    capsys.readouterr()
    silent = host in ("claude-code", "codex")  # An allowed Stop has no record, and the payload names no repository.
    rc = hook.stop_transport(host, repo=repo if silent else None, payload=payload)
    out, err = capsys.readouterr()
    assert "goodfence-test-skip-added" in err
    if decision == "advisory":
        assert not counter.exists()
    else:
        assert json.loads(counter.read_bytes())["rearms"] == 1
    assert rc == 0
    if decision == "advisory":
        assert json.loads(out) == {}
    elif decision == "followup_message":
        assert "goodfence-test-skip-added" in json.loads(out)[decision]
    else:
        assert json.loads(out)["decision"] == decision and "goodfence-test-skip-added" in json.loads(out)["reason"]
    verdict[0] = subprocess.CompletedProcess([], 2, "", "refusal")
    assert hook.stop_transport(host, repo=repo, payload=payload) == 0
    out = capsys.readouterr().out
    if host in ("claude-code", "codex", "gemini-cli"):
        assert json.loads(out)["continue"] is False and "Owner required" in out
    else:
        assert json.loads(out) == {}
    verdict[0] = stop_verdict()
    assert hook.stop_transport(host, repo=repo, payload=payload) == 0
    assert capsys.readouterr().out == ("" if silent else "{}\n")


def test_windsurf_workspace_and_trajectories_leave_rearms_unchanged(gate, capsys):
    repo, counter, verdict = gate
    assert hook.run_hook_stop(repo=repo, payload={"session_id": "gate"}) == 2
    before = counter.read_bytes()
    capsys.readouterr()
    for trajectory, count in (("first", 1), ("second", 1), ("first", 2)):
        payload = {"workspace_path": str(repo), "trajectory_id": trajectory}
        assert hook.stop_transport("windsurf", payload=payload) == 0
        out, err = capsys.readouterr()
        assert out == "{}\n" and f"block {count}/3" in err
        assert counter.read_bytes() == before
    verdict[0] = stop_verdict()
    assert hook.stop_transport("windsurf", payload=payload) == 0
    assert json.loads(counter.read_bytes()) == {"schema": 1, "rearms": 0}


def test_agent_stop_uses_snake_case_session_if_camel_case_is_blank(gate, capsys):
    repo, counter, _ = gate
    capsys.readouterr()
    for count, session in enumerate(("same", "  \t "), 1):
        payload = {"sessionId": session, "session_id": "same", "cwd": str(repo)}
        assert hook.stop_transport("vscode-copilot", payload=payload) == 0
        assert f"block {count}/3" in json.loads(capsys.readouterr().out)["reason"]
    assert json.loads(counter.read_bytes())["rearms"] == 1


def test_rollback_preserves_shared_skill(capsys):
    _accept(capsys, "--host", "claude-code", "--apply")
    _accept(capsys, "--host", "codex", "--apply")
    _accept(capsys, "--host", "claude-code", "--rollback")
    assert not (Path.home() / ".claude/skills/goodfence").is_symlink()
    assert (Path.home() / ".agents/skills/goodfence/SKILL.md").is_file()


def test_prompt_and_decline_use_real_tty(monkeypatch, capsys):
    import pty

    controller, terminal = pty.openpty()
    with os.fdopen(terminal, "r") as reader, os.fdopen(controller, "wb", buffering=0) as writer:
        monkeypatch.setattr(sys, "stdin", reader)
        writer.write(b"\n")
        assert main(["setup", "--host", "claude-code", "--apply"]) == 2
        assert "[y/N]" in capsys.readouterr().err
        assert not list(Path.home().iterdir())
        writer.write(b"y\n")
        assert main(["setup", "--host", "claude-code", "--apply"]) == 0
        assert (Path.home() / ".claude/settings.json").is_file()


def test_partial_apply_unwinds_prior_changes(capsys, monkeypatch):
    args = "--host", "codex"
    plan = _plan(capsys, *args)
    publish = hostcfg._publish

    def interrupt(change):
        if change.kind == "hook":
            raise OSError("publication interrupted")
        publish(change)

    monkeypatch.setattr(hostcfg, "_publish", interrupt)
    assert main(["setup", *args, "--apply", "--accept-plan", plan["plan_sha256"]]) == 2
    assert "publication interrupted" in capsys.readouterr().err
    assert not (Path.home() / ".codex/AGENTS.md").exists()
    assert not (Path.home() / ".agents/skills/goodfence").is_symlink()
    assert not list(safeio.state_dir_path("host-backups").glob("*.json"))


def test_cursor_turns_use_workspace_root_and_ignore_cancel(gate, capsys):
    repo, path, _ = gate
    data = {"status": "completed", "cwd": str(repo.parent), "workspace_roots": [str(repo)], "conversation_id": "a"}
    capsys.readouterr()
    for count in (0, 1, 2):
        assert hook.stop_transport("cursor", payload=dict(data, loop_count=count)) == 0
        assert f"block {count + 1}/3" in json.loads(capsys.readouterr().out)["followup_message"]
    assert hook.stop_transport("cursor", payload=dict(data, status="cancelled")) == 0
    assert json.loads(capsys.readouterr().out) == {} and json.loads(path.read_bytes())["rearms"] == 1


def test_only_clean_attached_verdict_resets(gate, monkeypatch):
    repo, path, verdict = gate
    assert hook.run_hook_stop(repo=repo, payload={}) == 2
    verdict[0] = stop_verdict()
    assert hook.run_hook_stop(repo=repo.parent, payload={}) == 0
    assert hook.run_hook_stop(repo=repo, raw_stdin=b"malformed") == 2

    def timeout(*a, **kw):
        raise subprocess.TimeoutExpired("check", 1)

    monkeypatch.setattr(hook, "run_goodfence_subprocess", timeout)
    assert hook.run_hook_stop(repo=repo, payload={}) == 2
    assert json.loads(path.read_bytes())["rearms"] == 1


def test_failed_session_publication_cannot_reset_rearms(gate, monkeypatch):
    repo, path, verdict = gate
    assert hook.run_hook_stop(repo=repo, payload={}) == 2
    verdict[0] = stop_verdict()
    replace = safeio._replace_at

    def fail_session(fd, name, *args, **kwargs):
        if name == hashlib.sha256(b"default").hexdigest() + ".json":
            raise OSError("session publication failed")
        replace(fd, name, *args, **kwargs)

    monkeypatch.setattr(safeio, "_replace_at", fail_session)
    assert hook.run_hook_stop(repo=repo, payload={}) == 2
    assert json.loads(path.read_bytes())["rearms"] == 1
