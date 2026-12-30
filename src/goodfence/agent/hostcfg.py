"""Verified hook commands and reversible, consent-bound host file updates."""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys

from goodfence.agent.drift import skill_in_use
from goodfence.agent.hosts import HOST_BY_ID, resolve_config_path
from goodfence.agent.jsonsplice import runs_goodfence_stop, splice_apply, splice_remove, stop_document
from goodfence.agent.launch import build_safe_python_env, run_bounded
from goodfence.agent.safeio import (
    UnsafePathError, ensure_state_dir, locked_path, open_home_directory, read_state_file,
    safe_read_home_file_strict, safe_rmw_home_file_strict,
)
from goodfence.terminal import safe_display_text as safe_display_text

_BACKUPS = "host-backups"


def stable_homebrew_path(path: Path) -> Path:
    """Prefer the stable formula path only when it currently names this exact executable."""
    if len(path.parts) >= 6 and path.parts[-5:-3] == ("Cellar", "goodfence") and path.parent.name == "bin":
        candidate = path.parents[4] / "opt/goodfence/bin" / path.name
        try:
            if candidate.samefile(path):
                return candidate
        except OSError:
            pass
    return path


def _hook_interpreter() -> tuple[str | None, str]:
    if not sys.executable:
        return None, "no Python interpreter"
    exe = str(stable_homebrew_path(Path(sys.executable).absolute()))
    parts = tuple(part.lower() for part in Path(exe).parts)
    if safe_display_text(exe) != exe or any(
        part.startswith(("archive-v", "environments-v")) or
        (part in ("uv", "pipx") and (".cache" in parts or "caches" in parts))
        for part in parts
    ):
        return None, "Python interpreter is ephemeral or its pathname is unsafe"
    # Probe from a neutral directory, using the same isolated import mode as the emitted command.
    try:
        proc = run_bounded(
            [exe, "-I", "-B", "-c", "from goodfence.agent import hostcfg; print(hostcfg.__file__)"],
            cwd="/", env=build_safe_python_env(), stdout_limit=8192, timeout_s=10, process_group=True,
        )
        if proc.returncode == 0 and Path(os.fsdecode(proc.stdout.rstrip())).samefile(__file__):
            return exe, ""
    except (OSError, subprocess.TimeoutExpired):
        return None, "Python interpreter could not be verified"
    return None, "Python cannot import this goodfence installation with -I"


def verified_executable() -> str:
    exe, error = _hook_interpreter()
    if exe is None:
        raise ValueError(error)
    return exe


def stop_command(host: str, exe: str, shell: str | None = None) -> str:
    args = ["-I", "-m", "goodfence", "hook", "stop", "--host", host]
    if shell in ("powershell", "pwsh"):
        command = "& '" + exe.replace("'", "''") + "' " + " ".join(args)
    elif shell == "cmd":
        if any(c in exe for c in '"%!\r\n'):
            raise ValueError("unsafe cmd executable path")
        command = f'"{exe}" ' + " ".join(args)
    elif shell in (None, "git-bash"):
        command = shlex.join([exe, *args])
    else:
        raise ValueError("unsupported shell")
    if not runs_goodfence_stop(command, host):
        raise ValueError("unsupported hook command")
    return command


def _commands(host, exe, shell):
    command = stop_command(host, exe, shell)
    if HOST_BY_ID[host].supports_command_windows and shell in ("cmd", "powershell", "pwsh"):
        return stop_command(host, exe), command
    return command, None


def stop_config(host: str, shell: str | None = None) -> str:
    return json.dumps(stop_document(host, *_commands(host, verified_executable(), shell)))


def _hash(raw: bytes | None) -> str:
    return hashlib.sha256(raw).hexdigest() if raw is not None else ""


def _canonical(value) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode() + b"\n"


def read_optional(path: Path) -> bytes | None:
    try:
        return safe_read_home_file_strict(path)
    except FileNotFoundError:
        return None


@dataclass(frozen=True)
class Change:
    host: str
    path: Path
    kind: str
    before: bytes | None
    after: bytes | None

    def record(self):
        return dict(host=self.host, path=str(self.path), kind=self.kind, exists=self.before is not None,
                    pre_sha=_hash(self.before), post_sha=_hash(self.after))

    def inverse(self):
        return replace(self, before=self.after, after=self.before)


@dataclass(frozen=True)
class Plan:
    operation: str
    scope: str
    hosts: tuple[str, ...]
    shell: str | None
    exe_id: tuple
    changes: tuple[Change, ...]
    previews: tuple[tuple[str, Path, dict], ...]
    journal: str
    previous: bytes | None

    def payload(self):
        return dict(operation=self.operation, scope=self.scope, hosts=self.hosts, shell=self.shell,
                    exe_id=self.exe_id, destinations=[change.record() for change in self.changes],
                    previews=[(host, str(path), doc) for host, path, doc in self.previews])

    @property
    def plan_sha256(self):
        return _hash(_canonical(self.payload()))


def _private(name):
    try:
        return read_state_file(_BACKUPS, name)
    except FileNotFoundError:
        return None


def _restore(change: Change, record: dict) -> Change:
    """Restore exactly only if untouched. Otherwise keep the ownership-checked removal."""
    if _hash(change.before) != record["post_sha"]:
        return change
    digest = record["pre_sha"]
    if not record["exists"] and digest == "":
        return replace(change, after=None)
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("invalid backup reference")
    original = _private(digest + ".bak")
    if _hash(original) != digest:
        raise ValueError("missing or corrupt host backup")
    return replace(change, after=original)


def _rollback_changes(changes, previous):
    if not previous:
        raise ValueError("no matching setup journal")
    try:
        journal = json.loads(previous)
        if journal["schema"] != 1:
            raise ValueError("unsupported journal")
        records = {(r["path"], r["kind"]): r for r in journal["changes"]}
        result = []
        for change in changes:
            if record := records.pop((str(change.path), change.kind), None):
                result.append(_restore(change, record))
        if records:
            raise ValueError("setup destinations changed since backup")
        return result
    except (KeyError, TypeError, RecursionError) as exc:
        raise ValueError("invalid setup journal") from exc


def _identity(exe: str):
    st = os.stat(exe)
    with open(exe, "rb") as stream:
        return exe, st.st_dev, st.st_ino, hashlib.file_digest(stream, "sha256").hexdigest()


def plan_setup(hosts: tuple[str, ...], *, scope="user", shell=None, operation="apply",
               home: Path | None = None, extras=()) -> Plan:
    """Only the verified, user-scoped registry subset can produce hook file writes."""
    if operation not in ("apply", "remove", "rollback") or scope not in ("user", "project"):
        raise ValueError("invalid setup operation or scope")
    home = home or Path.home()
    changes = list(extras)
    previews = []
    exe = None
    if scope == "user":
        for host in hosts:
            spec = HOST_BY_ID[host]
            if spec.config_shape == "none":
                continue
            path = resolve_config_path(home, spec)
            if operation == "apply":
                exe = exe or verified_executable()
                commands = _commands(host, exe, shell)
            if not (spec.tier == 1 and spec.verified and spec.auto_splice_user):
                if operation == "apply":
                    previews.append((host, path, stop_document(host, *commands)))
                continue
            before = read_optional(path)
            after = splice_apply(before, host, *commands) if operation == "apply" else splice_remove(before, host)
            changes.append(Change(host, path, "hook", before, after))
    if len({c.path for c in changes}) != len(changes):
        raise ValueError("overlapping setup destinations")
    root = home if scope == "user" else Path.cwd()
    journal = _hash(_canonical([scope, hosts, str(root)])) + ".json"
    previous = _private(journal) if operation == "rollback" else None
    if operation == "rollback":
        changes = _rollback_changes(changes, previous)
        removing = {c.path for c in changes if c.kind == "link" and c.after != c.before}
        changes = [c for c in changes if not (c.kind == "skill" and c.after is None
                                              and skill_in_use(home, c.path.parent, removing))]
    return Plan(operation, scope, hosts, shell, _identity(exe) if exe else (), tuple(changes),
                tuple(previews), journal, previous)


def _publish_link(change):
    path = change.path
    with open_home_directory(path.parent, create=True, follow_links=False) as (_, fd):
        with locked_path(f"skill-link:{path}"):
            try:
                current = os.fsencode(os.readlink(path.name, dir_fd=fd))
            except FileNotFoundError:
                current = None
            if current != change.before:
                raise UnsafePathError(f"skill link changed: {path}")
            if change.after is None:
                os.unlink(path.name, dir_fd=fd)
            elif current is None:
                os.symlink(change.after, path.name, dir_fd=fd)
            else:
                tmp = ".goodfence." + secrets.token_hex(12)
                os.symlink(change.after, tmp, dir_fd=fd)
                try:
                    os.replace(tmp, path.name, src_dir_fd=fd, dst_dir_fd=fd)
                finally:
                    try:
                        os.unlink(tmp, dir_fd=fd)
                    except FileNotFoundError:
                        pass
            os.fsync(fd)


def _publish(change):
    if change.kind == "link":
        _publish_link(change)
    else:
        safe_rmw_home_file_strict(change.path, lambda _: change.after, expected_pre_sha256=_hash(change.before))


def _backup(root: Path, raw: bytes):
    digest = _hash(raw)
    name = digest + ".bak"
    existing = _private(name)
    if existing is None:
        safe_rmw_home_file_strict(root / name, lambda _: raw, expected_pre_sha256="")
    elif existing != raw:
        raise ValueError("corrupt host backup")


def apply_plan(plan: Plan) -> None:
    """Serialize writers, journal before publication and unwind partial updates by CAS."""
    edits = [c for c in plan.changes if c.before != c.after]
    if not edits:
        return
    with locked_path("host-setup"):
        if plan.exe_id and _identity(verified_executable()) != plan.exe_id:
            raise ValueError("hook interpreter changed")
        root = ensure_state_dir(_BACKUPS)
        previous = _private(plan.journal)
        if plan.operation == "rollback" and previous != plan.previous:
            raise ValueError("setup journal changed")
        for change in edits:
            if change.before is not None:
                _backup(root, change.before)
        journal = _canonical(dict(schema=1, operation=plan.operation, plan_sha256=plan.plan_sha256,
                                  changes=[c.record() for c in edits]))
        path = root / plan.journal
        safe_rmw_home_file_strict(path, lambda _: journal, expected_pre_sha256=_hash(previous))
        done = []
        try:
            for change in edits:
                _publish(change)
                done.append(change)
        except BaseException:
            for change in reversed(done):
                _publish(change.inverse())
            safe_rmw_home_file_strict(path, lambda _: previous, expected_pre_sha256=_hash(journal))
            raise


def remove_plan(plan: Plan) -> None:
    if plan.operation != "remove":
        raise ValueError("expected removal plan")
    apply_plan(plan)


def rollback_setup(plan: Plan) -> None:
    if plan.operation != "rollback":
        raise ValueError("expected rollback plan")
    apply_plan(plan)
