"""Safe subprocess launcher (`python -P -m goodfence`) immune to hostile cwd and `PYTHONPATH`."""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
import os
import selectors
import signal
import subprocess
import sys
import tempfile
import time


def build_safe_python_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Returns a copy of `base_env` (or `os.environ`) with all `PYTHON*` variables removed except `PYTHONDONTWRITEBYTECODE`."""
    source = os.environ if base_env is None else base_env
    return {
        k: v
        for k, v in source.items()
        if not k.upper().startswith("PYTHON") or k.upper() == "PYTHONDONTWRITEBYTECODE"
    }


def build_safe_cmd(args: Sequence[str], *, python_exe: str | None = None, module: str = "goodfence") -> list[str]:
    """Builds `[sys.executable, '-P', '-m', module, *args]` with zero `sys.path` edits."""
    exe = python_exe or sys.executable
    return [exe, "-P", "-m", module, *args]


def run_goodfence_subprocess(
    args: Sequence[str],
    *,
    timeout_s: float | None = None,
    base_env: Mapping[str, str] | None = None,
    python_exe: str | None = None,
    stdin_data: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Executes `goodfence` via `python -P -m` in a neutral empty temp cwd with `PYTHON*` scrubbed."""
    cmd = build_safe_cmd(args, python_exe=python_exe)
    env = build_safe_python_env(base_env)
    with tempfile.TemporaryDirectory(prefix="goodfence-launch-") as neutral_cwd:
        proc = run_bounded(
            cmd, cwd=neutral_cwd, env=env, input_data=stdin_data.encode() if stdin_data else None,
            stdout_limit=8 * 1024**2, timeout_s=120 if timeout_s is None else timeout_s, process_group=True,
        )
        return subprocess.CompletedProcess(cmd, proc.returncode, proc.stdout.decode(errors="replace"),
                                           proc.stderr.decode(errors="replace"))


_deadline: ContextVar[float] = ContextVar("subprocess_deadline", default=float("inf"))


@contextmanager
def subprocess_deadline(seconds: float) -> Iterator[float]:
    deadline = min(_deadline.get(), time.monotonic() + seconds)
    token = _deadline.set(deadline)
    try:
        yield deadline
    finally:
        _deadline.reset(token)


def _kill_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def run_bounded(
    cmd: list[str], *, cwd: str | Path, env: Mapping[str, str],
    input_data: bytes | None = None, stdout_limit: int, timeout_s: float = 120,
    prefix: bool = False, process_group: bool = False,
) -> subprocess.CompletedProcess[bytes]:
    """Send input and drain both pipes, capping stdout and truncating stderr."""
    deadline = min(_deadline.get(), time.monotonic() + timeout_s)
    if time.monotonic() >= deadline:
        raise subprocess.TimeoutExpired(cmd, timeout_s)
    stdout, stderr = bytearray(), bytearray()
    pending = memoryview(input_data or b"")
    prefix_reached = stderr_truncated = leader_exited = False
    stderr_limit = 65536
    watch_leader = process_group and hasattr(os, "waitid")
    proc = subprocess.Popen(
        cmd, cwd=cwd, env=env, stdin=subprocess.PIPE if input_data else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=process_group,
    )
    try:
        with selectors.PollSelector() as selector:
            for stream, event in ((proc.stdin, selectors.EVENT_WRITE), (proc.stdout, selectors.EVENT_READ),
                                  (proc.stderr, selectors.EVENT_READ)):
                if stream is not None:
                    os.set_blocking(stream.fileno(), False)
                    selector.register(stream, event)
            while (selector.get_map() or watch_leader) and not prefix_reached:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout_s)
                if watch_leader and os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                    # The unreaped leader reserves the process group ID until the kill and drain finish.
                    _kill_group(proc.pid)
                    leader_exited, watch_leader = True, False
                    if proc.stdin is not None and not proc.stdin.closed:
                        selector.unregister(proc.stdin)
                        proc.stdin.close()
                poll_timeout = min(remaining, 0.05) if watch_leader else remaining
                events = selector.select(0 if leader_exited else poll_timeout)
                if leader_exited and not events:
                    break
                for key, event in events:
                    stream = key.fileobj
                    if event == selectors.EVENT_WRITE:
                        try:
                            pending = pending[os.write(key.fd, pending[:65536]):]
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            pending = pending[len(pending):]
                        if pending:
                            continue
                    else:
                        is_stdout = stream is proc.stdout
                        size = min(65536, stdout_limit - len(stdout) + int(not prefix)) if is_stdout else 65536
                        try:
                            chunk = os.read(key.fd, size)
                        except BlockingIOError:
                            continue
                        if chunk:
                            if is_stdout:
                                if len(stdout) + len(chunk) > stdout_limit:
                                    raise OSError(f"subprocess stdout exceeds {stdout_limit} bytes")
                                stdout.extend(chunk)
                                if prefix and len(stdout) == stdout_limit:
                                    prefix_reached = True
                                    break
                            else:
                                room = stderr_limit - len(stderr)
                                stderr.extend(chunk[:room])
                                stderr_truncated |= len(chunk) > room
                            continue
                    selector.unregister(stream)
                    stream.close()
        if not prefix_reached and not leader_exited:
            proc.wait(timeout=max(0, deadline - time.monotonic()))
    finally:
        if process_group:
            if not leader_exited:
                _kill_group(proc.pid)
        elif proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()
        proc.wait()
    if stderr_truncated:
        stderr.extend(b"\n... [stderr truncated]")
    return subprocess.CompletedProcess(cmd, 0 if prefix_reached else proc.returncode, bytes(stdout), bytes(stderr))


def attribute_merge(repo: Path, target: str, head: str, tree: str, run) -> str | None:
    """Repeat a clean merge from an empty directory, where Git finds no `.gitattributes`. The error if `tree` changes."""
    rc, admin, err = run(repo, ["rev-parse", "--absolute-git-dir"])
    if rc == 0:
        with tempfile.TemporaryDirectory(prefix="gf-merge-") as empty:
            rc, out, err = run(repo, ["-C", empty, f"--git-dir={admin[:-1]}", "--work-tree=.",
                                      "merge-tree", "--write-tree", target, head])
        if rc in (0, 1):  # The same sentence as in `rust/src/git/prospective.rs`.
            return None if (rc, out) == (0, tree + "\n") else (
                "merge conflict that only a `merge` attribute hides; "
                "merge the target into the branch and resolve it before running CI check")
    return err.strip() or f"`git merge-tree --write-tree` failed (rc={rc})"
