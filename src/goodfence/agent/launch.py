"""Safe subprocess launcher (`python -P -m goodfence`) immune to hostile cwd and `PYTHONPATH`."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import os
import subprocess
import sys
import tempfile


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
        return subprocess.run(
            cmd,
            cwd=neutral_cwd,
            env=env,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
