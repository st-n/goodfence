"""Read-only host discovery, setup consent and an isolated Stop transport test."""

from __future__ import annotations

import difflib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

from goodfence.agent.drift import detected, host_path, skill_paths
from goodfence.agent.hostcfg import (
    Change, Plan, apply_plan, plan_setup, read_optional, remove_plan, rollback_setup, stop_command,
    stop_config, verified_executable, safe_display_text,
)
from goodfence.agent.hosts import HOST_BY_ID, HOSTS, resolve_config_path
from goodfence.agent.jsonsplice import owned_command, runs_goodfence_stop
from goodfence.agent.launch import run_bounded
from goodfence.agent.safeio import safe_read_home_file_strict
from goodfence.agent.skills import (
    BEGIN_MARKER, END_MARKER, MANAGED_SNIPPET, _apply_managed_snippet, materialize_skill_dir,
    read_bundled_skill_text,
)


def _snippet(host, path, operation):
    before = read_optional(path)
    text = (before or b"").decode()
    if operation == "apply":
        updated, status = _apply_managed_snippet(text)
        if status == "edited snippet preserved":
            raise ValueError(f"preserving modified snippet at {path}")
        after = updated.encode()
    else:
        after = before
        if text.count(BEGIN_MARKER) == text.count(END_MARKER) == 1:
            for eol in ("\n", "\r\n"):
                snippet = MANAGED_SNIPPET.replace("\n", eol)
                if snippet in text:
                    after = text.replace(snippet, "", 1).encode()
                    if after in (b"", eol.encode()):
                        after = None
                    break
    return Change(host, path, "snippet", before, after)


def _link(host, path, source, operation):
    try:
        entry = path.lstat()
    except FileNotFoundError:
        before = None
    else:
        if not stat.S_ISLNK(entry.st_mode) or entry.st_uid != os.geteuid():
            return None
        before = os.fsencode(os.readlink(path))
        target = Path(os.path.abspath(path.parent / os.fsdecode(before)))
        if target.parent != source.parent or not re.fullmatch(r"\d+(?:\.\d+)+(?:[a-z]+\d+)?", target.name):
            return None
    return Change(host, path, "link", before, os.fsencode(source) if operation == "apply" else None)


def _extras(home, hosts, scope, operation):
    if scope == "project":
        for host in hosts:
            rel = HOST_BY_ID[host].project_rules_rel
            if rel:
                yield _snippet(host, Path.cwd() / rel, operation)
        return
    source = None
    for host in hosts:
        spec = HOST_BY_ID[host]
        if not spec.skill_client or (host == "opencode" and not detected(home, spec)):
            continue
        if source is None:
            source = materialize_skill_dir(home, dry_run=True)
            path = source / "SKILL.md"
            before = read_optional(path)
            content = read_bundled_skill_text().encode()
            if before not in (None, content) and operation == "apply":
                raise ValueError(f"preserving edited skill at {path}")
            yield Change(host, path, "skill", before, content if operation == "apply" else before)
        for path in skill_paths(home, spec, creating_host=operation == "apply"):
            if link := _link(host, path, source, operation):
                yield link
        if spec.snippet_rel:
            yield _snippet(host, host_path(home, spec, spec.snippet_rel), operation)


def _plan(args):
    home = Path.home()
    hosts = (args.host,) if args.host else tuple(h.id for h in HOSTS if detected(home, h))
    operation = args.operation or "apply"
    extras = _extras(home, hosts, args.scope, operation)
    return plan_setup(hosts, home=home, operation=operation, scope=args.scope, shell=args.shell, extras=extras)


def _diff(change, operation):
    """No context, old command arguments, user settings, or restored backup bytes in previews."""
    if change.before == change.after:
        return ""
    before, after = change.before or b"", change.after or b""
    start = len(os.path.commonprefix((before, after)))
    end = len(os.path.commonprefix((before[start:][::-1], after[start:][::-1])))
    old = before[start:len(before) - end]
    new = after[start:len(after) - end]
    left = [f"<redacted {len(old)} bytes>"] if old else []
    right = []
    if new:
        if operation == "rollback" or change.kind == "skill":
            right = [f"<{change.kind} {len(new)} bytes>"]
        else:
            right = [safe_display_text(line) for line in new.decode(errors="replace").splitlines()]
    path = safe_display_text(str(change.path))
    return "\n".join(difflib.unified_diff(left, right, fromfile=path, tofile=path, n=0, lineterm=""))


def _display(plan: Plan, as_json: bool):
    payload = plan.payload()
    payload["plan_sha256"] = plan.plan_sha256
    payload["enforcement"] = {h: HOST_BY_ID[h].enforcement_class for h in plan.hosts}
    for row, change in zip(payload["destinations"], plan.changes):
        row["diff"] = _diff(change, plan.operation)
    if as_json:
        print(json.dumps(payload, sort_keys=True))
        return
    print(f"setup {plan.operation} ({plan.scope})")
    if not plan.hosts:
        print("No supported host detected. Select one with --host.")
    for host, label in payload["enforcement"].items():
        print(f"{host} ({label})")
        if host == "t3code":
            print("  Read-only passthrough to Claude Code or Codex.")
        elif label == "advisory":
            print("  Use goodfence attach --pre-push for enforcement.")
        if plan.scope == "user" and (rules := HOST_BY_ID[host].project_rules_rel):
            print(f"  Project rules available with --scope project at {rules}")
    for row in payload["destinations"]:
        print(row["diff"] or "unchanged " + safe_display_text(row["path"]))
    for host, path, doc in plan.previews:
        print(f"{host} print-only {safe_display_text(str(path))}\n{json.dumps(doc)}")
    print(f"plan-sha256: {plan.plan_sha256}")


def run_setup_cli(args) -> int:
    try:
        plan = _plan(args)
        _display(plan, args.json)
        if not args.operation or args.plan:
            return 0
        if args.accept_plan is not None:
            if args.accept_plan != plan.plan_sha256:
                raise ValueError("--accept-plan does not match the current plan")
        elif sys.stdin is not None and sys.stdin.isatty():
            print(f"Proceed with {plan.operation}? [y/N] ", end="", file=sys.stderr, flush=True)
            if sys.stdin.readline().strip().lower() not in ("y", "yes"):
                raise ValueError("setup cancelled")
        else:
            raise ValueError("non-interactive setup requires --accept-plan <plan-sha256>")
        {"apply": apply_plan, "remove": remove_plan, "rollback": rollback_setup}[plan.operation](plan)
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
        return 2


def _launcher(command, shell):
    if shell in ("powershell", "pwsh"):
        return [shell, "-NoProfile", "-NonInteractive", "-Command", command]
    if shell == "cmd":
        return ["cmd", "/d", "/s", "/c", command]
    return ["bash" if shell == "git-bash" else "/bin/sh", "-c", command]


def _tells(record, key, marker):
    return isinstance(record.get(key), str) and marker in record[key] and record.get("continue") is not False


def _check_response(wire, result, blocked):
    """Accept only what the host itself acts on: exit 0, text as the reason, and no `continue: false`."""
    marker = "goodfence-test-skip-added"
    if result.returncode != 0 or (not blocked and result.stderr.strip()):
        raise ValueError("unexpected Stop status or diagnostic")
    if wire == "stop_exit2" and not blocked:
        valid = not result.stdout
    else:
        record = json.loads(result.stdout.decode())
        if not blocked or wire == "cascade_post":
            valid = record == {} and (not blocked or marker.encode() in result.stderr)
        elif wire == "cursor_followup":
            valid = isinstance(record, dict) and _tells(record, "followup_message", marker)
        else:
            decision = {"agy_continue": "continue", "after_agent_deny": "deny", "agent_stop_block": "block",
                        "stop_exit2": "block"}
            valid = (isinstance(record, dict) and record.get("decision") == decision[wire]
                     and _tells(record, "reason", marker))
    if not valid:
        raise ValueError("unexpected host-native Stop response")


def _exercise(root, exe, command, wire, shell):
    repo = root / "repo"
    repo.mkdir()
    env = dict(HOME=str(root), PATH=os.defpath, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GOODFENCE_STATE_DIR=str(root / "state"), GOODFENCE_NO_LOCAL_METRICS="1", TMPDIR=str(root))

    def run(argv, stdin=None):
        return run_bounded(argv, env=env, cwd=repo, input_data=stdin, stdout_limit=65536,
                           timeout_s=30, process_group=True)

    test = repo / "test_example.py"
    clean = "def test_example():\n    assert 1 + 1 == 2\n"
    test.write_text(clean)
    for argv in (["git", "init", "-b", "main"], ["git", "add", test.name],
                 ["git", "-c", "user.name=Goodfence", "-c", "user.email=test@example.invalid", "commit", "-m", "test"],
                 [exe, "-I", "-m", "goodfence", "attach", "--target", "main"]):
        if run(argv).returncode:
            raise ValueError(f"isolated repository preparation failed at {argv[1]}")
    payload = json.dumps(dict(cwd=str(repo), session_id="test", conversationId="test", sessionId="test",
                              conversation_id="test", workspace_roots=[str(repo)], status="completed")).encode()
    for blocked in (False, True, False):
        test.write_text("import pytest\npytest.skip('transport probe')\n" + clean if blocked else clean)
        _check_response(wire, run(_launcher(command, shell), payload), blocked)


def run_hook_test(args) -> int:
    """Only exact verified launcher output may cross the shell boundary."""
    try:
        spec = HOST_BY_ID[args.host]
        exe = verified_executable()
        if args.preview:
            raw = stop_config(spec.id, args.shell).encode()
        else:
            raw = safe_read_home_file_strict(resolve_config_path(Path.home(), spec))
        windows = spec.supports_command_windows and args.shell in ("cmd", "powershell", "pwsh")
        command = owned_command(raw, spec.id, windows=windows)
        if not runs_goodfence_stop(command, spec.id) or command != stop_command(spec.id, exe, args.shell):
            raise ValueError("missing or unverified Stop command")
        with tempfile.TemporaryDirectory(prefix="goodfence-transport-") as temp:
            _exercise(Path(temp), exe, command, spec.wire_protocol, args.shell)
        print(f"{spec.id} transport-tested")
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
        return 2
