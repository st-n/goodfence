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


def run_bounded(
    cmd: list[str], *, cwd: str | Path, env: Mapping[str, str],
    input_data: bytes | None = None, stdout_limit: int, timeout_s: float = 120,
    prefix: bool = False, process_group: bool = False,
) -> subprocess.CompletedProcess[bytes]:
    """Drain both output pipes while sending input, stopping at the byte and time limits."""
    deadline = min(_deadline.get(), time.monotonic() + timeout_s)
    if time.monotonic() >= deadline:
        raise subprocess.TimeoutExpired(cmd, timeout_s)
    proc = subprocess.Popen(
        cmd, cwd=cwd, env=env, stdin=subprocess.PIPE if input_data else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=process_group,
    )
    stdout, stderr = bytearray(), bytearray()
    pending = memoryview(input_data or b"")
    truncated = False
    try:
        with selectors.PollSelector() as selector:
            for stream, event in ((proc.stdin, selectors.EVENT_WRITE), (proc.stdout, selectors.EVENT_READ),
                                  (proc.stderr, selectors.EVENT_READ)):
                if stream is not None:
                    os.set_blocking(stream.fileno(), False)
                    selector.register(stream, event)
            while selector.get_map() and not truncated:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout_s)
                for key, event in selector.select(remaining):
                    stream = key.fileobj
                    if event == selectors.EVENT_WRITE:
                        try:
                            pending = pending[os.write(key.fd, pending[:65536]):]
                        except BrokenPipeError:
                            pending = pending[len(pending):]
                        if pending:
                            continue
                    else:
                        dest, cap = (stdout, stdout_limit) if stream is proc.stdout else (stderr, 65536)
                        chunk = os.read(key.fd, min(65536, cap - len(dest) + int(not (prefix and stream is proc.stdout))))
                        if chunk:
                            if len(dest) + len(chunk) > cap:
                                label = "stdout" if stream is proc.stdout else "stderr"
                                raise OSError(f"subprocess {label} exceeds {cap} bytes")
                            dest.extend(chunk)
                            if prefix and stream is proc.stdout and len(dest) == cap:
                                truncated = True
                                break
                            continue
                    selector.unregister(stream)
                    stream.close()
        if not truncated:
            proc.wait(timeout=max(0, deadline - time.monotonic()))
    finally:
        try:
            if process_group:
                os.killpg(proc.pid, signal.SIGKILL)
            elif proc.returncode is None:
                proc.kill()
        except ProcessLookupError:
            pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()
        proc.wait()
    return subprocess.CompletedProcess(cmd, 0 if truncated else proc.returncode, bytes(stdout), bytes(stderr))
