"""Shared byte oracles for host configuration and command ownership."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from goodfence.agent import hook, jsonsplice as splice, setup

ROOT = Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / "tests/ng/T/v017_splice_vectors.json").read_bytes())


def test_registry_is_current():
    subprocess.run([sys.executable, "-I", "-B", "scripts/gen_hosts.py", "--check"], cwd=ROOT, check=True)


@pytest.mark.parametrize("case", VECTORS["ownership_commands"], ids=lambda c: c["command"])
def test_ownership(case):
    assert splice.runs_goodfence_stop(case["command"], case["host"]) is case["expected"]


@pytest.mark.parametrize("options", [
    "--timeout 20 --repo '/my repo' --no-cache", "--root /repo --deadline-ms 1000",
    "--timeout=20 --repo='/my repo'", "--no-cache --root=/repo --deadline-ms=1000",
])
def test_stop_options_before_host(options):
    command = f"env FOO=ok goodfence hook stop {options} --host=codex"
    assert splice.runs_goodfence_stop(command, "codex")
    assert not splice.runs_goodfence_stop(command, "claude-code")


@pytest.mark.parametrize("options", [
    "--timeout", "--timeout bad", "--repo --no-cache", "--root=", "--deadline-ms=-1",
    "--host codex", "--no-cache=false", "--repo /tmp;true", "--root=$(pwd)",
])
def test_malformed_stop_options(options):
    assert not splice.runs_goodfence_stop(f"goodfence hook stop --host codex {options}", "codex")


@pytest.mark.parametrize("value", ["$HOME", "`id`", "a(", "b)", "x;y", "a&b", "x|y", "<a", ">b"])
def test_env_shell_syntax_is_not_owned(value):
    assert not splice.runs_goodfence_stop(f"env FOO={value} goodfence hook stop", "codex")


def test_rejected_assignment_cannot_become_the_executable():
    assert not splice.runs_goodfence_stop("env FOO=$HOME/goodfence hook stop --host codex", "codex")


@pytest.mark.parametrize("case", VECTORS["splice_apply"], ids=lambda c: c["id"])
def test_insert_or_upgrade(case):
    before = case["input"].encode() if case["input"] is not None else None
    args = case["host"], case["command"], case.get("command_windows")
    expected = case["expected"].encode()
    assert splice.splice_apply(before, *args) == expected
    assert splice.splice_apply(expected, *args) == expected


@pytest.mark.parametrize("case", VECTORS["splice_remove"], ids=lambda c: c["id"])
def test_remove(case):
    assert splice.splice_remove(case["input"].encode(), case["host"]) == case["expected"].encode()


@pytest.mark.parametrize("case", VECTORS["splice_refuse"], ids=lambda c: c["id"])
def test_refusals(case):
    raw = bytes.fromhex(case["input_hex"]) if "input_hex" in case else case["input"].encode()
    with pytest.raises(ValueError, match=case["reason"]):
        splice.splice_apply(raw, case["host"], "goodfence hook stop --host " + case["host"])
    with pytest.raises(ValueError, match=case["reason"]):
        splice.splice_remove(raw, case["host"])


@pytest.mark.parametrize("timeout", [True, False, None, "30", [], {}])
def test_refuse_non_numeric_timeout(timeout):
    handler = {"command": "goodfence hook stop", "timeout": timeout}
    raw = json.dumps({"hooks": {"Stop": [{"hooks": [handler]}]}}).encode()
    with pytest.raises(ValueError, match="extra-fields"):
        splice.splice_remove(raw, "codex")


def test_fractional_timeout_can_be_upgraded():
    command = "goodfence hook stop --host codex"
    expected = splice.splice_apply(None, "codex", command)
    assert splice.splice_apply(expected.replace(b":30", b":2.5"), "codex", command) == expected


@pytest.mark.parametrize("raw", [
    b'{"x":"\xff"}', br'{"x":"\ud800"}', br'{"\udc00":0}', br'{"a":[{"b":1,"\u0062":2}]}',
    b'{"a":NaN}', b'{"a":01}', b'{"x":' + b'[' * 64 + b']' * 64 + b'}',
    b'{}' + b' ' * (1024**2 - 1), b'{}' + b' ' * (1024**2 - 2),
])
def test_strict_limits(raw):
    with pytest.raises(ValueError):
        splice.splice_apply(raw, "codex", "goodfence hook stop")


def test_escaped_keys_and_unicode_preserved():
    raw = b'{"\xc3\xa9":1,"hoo\\u006bs":{"Stop":[ \r\n ]}}'
    out = splice.splice_apply(raw, "codex", "goodfence hook stop")
    assert splice.splice_remove(out, "codex") == raw
    assert json.loads(out)["hooks"]["Stop"][0]["hooks"][0]["command"] == "goodfence hook stop"


@pytest.mark.parametrize(("host", "key", "event", "timeout"), [
    ("claude-code", "hooks", "Stop", 30), ("codex", "hooks", "Stop", 30),
    ("antigravity", "goodfence-stop", "Stop", 30), ("gemini-cli", "hooks", "AfterAgent", 30000),
    ("cursor", "hooks", "stop", 30), ("vscode-copilot", "hooks", "agentStop", 30),
    ("windsurf", "hooks", "post_cascade_response", None),
])
def test_configs(host, key, event, timeout):
    from goodfence.agent.attach import stop_config

    raw = stop_config(host)
    doc = json.loads(raw)
    assert doc.get("version") == (1 if host in ("cursor", "vscode-copilot") else None)
    entry, = doc[key][event]
    if host in ("claude-code", "codex", "gemini-cli"):
        entry, = entry["hooks"]
    assert entry.get("timeoutSec" if host == "vscode-copilot" else "timeout") == timeout
    assert entry["command"].endswith(" -I -m goodfence hook stop --host " + host)
    if host == "cursor":
        assert entry == {"command": entry["command"], "timeout": 30}
    if host == "windsurf":
        assert entry == {"command": entry["command"]}
    assert splice.owned_command(raw.encode(), host) == entry["command"]


@pytest.mark.parametrize("shell", ["cmd", "pwsh", "powershell", "git-bash"])
def test_windows_grammar(shell):
    from goodfence.agent.hostcfg import stop_command

    command = stop_command("codex", r"C:\Program Files\O'Brien\python.exe", shell)
    assert splice.runs_goodfence_stop(command, "codex")
    assert not splice.runs_goodfence_stop(command + " --bogus", "codex")


def test_stable_homebrew_path_requires_same_inode(tmp_path):
    from goodfence.agent.hostcfg import stable_homebrew_path

    exe = tmp_path / "Cellar/goodfence/1.2.3/bin/python3"
    stable = tmp_path / "opt/goodfence/bin/python3"
    for path in (exe, stable):
        path.parent.mkdir(parents=True)
        path.write_bytes(b"python")
    assert stable_homebrew_path(exe) == exe
    stable.unlink()
    stable.symlink_to(exe)
    assert stable_homebrew_path(exe) == stable


@pytest.mark.parametrize("bad", [
    {"enabled": False}, {"disabled": True}, {"commandWindows": "echo other"},
    {"command": "goodfence hook stop", "extra": 1}, {"type": "prompt"},
])
def test_refuse_mixed_command_or_disabled_group(bad):
    handler = {"type": "command", "command": "goodfence hook stop", **bad}
    raw = json.dumps({"hooks": {"Stop": [{"hooks": [handler]}]}}).encode()
    with pytest.raises(ValueError, match="disabled-owned|extra-fields"):
        splice.splice_remove(raw, "codex")


def test_isolated_probe_required(monkeypatch, tmp_path):
    from goodfence.agent.hostcfg import stop_config

    monkeypatch.setattr(sys, "executable", str(tmp_path / "missing" / "python"))
    with pytest.raises(ValueError, match="verified"):
        stop_config("codex")


def test_multiple_matches_even_within_one_group_or_different_names():
    for host in ("antigravity", "claude-code"):
        handler = {"command": "goodfence hook stop --host " + host}
        if host == "antigravity":
            doc = {name: {"Stop": [handler]} for name in ("other", "goodfence-stop")}
        else:
            doc = {"hooks": {"Stop": [{"hooks": [handler, handler]}]}}
        with pytest.raises(ValueError, match="ambiguous-owned"):
            splice.splice_remove(json.dumps(doc).encode(), host)


FOUND = "[goodfence-test-skip-added] test_example.py:1"
BLOCKS = {
    "stop_exit2": {"decision": "block", "reason": FOUND},
    "agent_stop_block": {"decision": "block", "reason": FOUND},
    "agy_continue": {"decision": "continue", "reason": FOUND},
    "after_agent_deny": {"decision": "deny", "reason": FOUND},
    "cursor_followup": {"followup_message": FOUND},
}


@pytest.mark.parametrize("wire", BLOCKS)
@pytest.mark.parametrize("fault", ["none", "exit 1", "exit 2", "blank", "list", "empty", "halt", "decision", "utf-16"])
def test_hook_test_reads_a_block_as_the_host_does(wire, fault):
    record = dict(BLOCKS[wire])
    text = "followup_message" if wire == "cursor_followup" else "reason"
    if fault in ("list", "empty"):
        record[text] = [FOUND] if fault == "list" else ""
    elif fault == "halt":
        record["continue"] = False
    elif fault == "decision":
        record["decision" if text == "reason" else text] = "approve"
    out = b"" if fault == "blank" else json.dumps(record).encode("utf-16" if fault == "utf-16" else "utf-8")
    result = subprocess.CompletedProcess([], int(fault[-1]) if "exit" in fault else 0, out, FOUND.encode())
    if fault == "none":
        setup._check_response(wire, result, True)
    else:
        with pytest.raises(ValueError):
            setup._check_response(wire, result, True)


@pytest.mark.parametrize("code, out, err", [(2, b"", b""), (0, b"{}", b""), (0, b"", b"text")])
def test_hook_test_wants_silence_for_clean_work(code, out, err):
    setup._check_response("stop_exit2", subprocess.CompletedProcess([], 0, b"", b""), False)
    with pytest.raises(ValueError):
        setup._check_response("stop_exit2", subprocess.CompletedProcess([], code, out, err), False)


@pytest.mark.parametrize("room, code", [(None, 0), (20, 2)])
def test_a_short_write_never_passes_for_a_whole_answer(monkeypatch, room, code):
    """stdout takes 7 bytes at a time, and in the second case nothing more after `room` bytes."""
    record, sent = json.dumps(BLOCKS["stop_exit2"]) + "\n", bytearray()

    def write(_fd, data):
        sent.extend(part := bytes(data)[:7 if room is None else min(7, room - len(sent))])
        return len(part)

    reader, writer = os.pipe()
    with open(reader, "rb"), open(writer, "w") as stdout, monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", stdout)
        patch.setattr(sys, "__stdout__", stdout)
        patch.setattr(os, "write", write)
        assert hook._emit(record) == code
    assert sent.decode() == record[:room]
