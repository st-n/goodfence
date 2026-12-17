"""Shared temporary git repository helpers for goodfence tests."""

from __future__ import annotations

from contextlib import contextmanager
import json
import subprocess
import threading
import time
from pathlib import Path

from goodfence import git_io, policy
from goodfence.cli import main as cli_main


def git_run(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Runs a git command in `root` and asserts success."""
    return subprocess.run(
        ["git", "--no-optional-locks", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def git_init_and_commit(root: Path, files: dict[str, str], message: str = "init") -> str:
    """Initializes a git repo at `root`, writes `files`, commits, and returns HEAD sha."""
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    git_run(root, "init", "-b", "main")
    git_run(root, "config", "user.email", "dev@example.com")
    git_run(root, "config", "user.name", "Test Dev")
    git_run(root, "add", "-A")
    git_run(root, "commit", "-m", message)
    return git_run(root, "rev-parse", "HEAD").stdout.strip()


def git_commit_all(root: Path, message: str) -> str:
    """Stages all changes in `root`, commits, and returns HEAD sha."""
    git_run(root, "add", "-A")
    git_run(root, "commit", "-m", message)
    return git_run(root, "rev-parse", "HEAD").stdout.strip()


def run_check_json(root: Path, *extra_args: str, capsys) -> tuple[int, dict]:
    """Runs `goodfence check --json` and parses JSON output."""
    rc = cli_main(["check", "--root", str(root), "--json", *extra_args])
    out = capsys.readouterr().out
    return rc, json.loads(out)


@contextmanager
def chunked_resaver(target: Path, payload: bytes, *, chunk_size: int = 4096, pause_s: float = 0.0002):
    """Repeatedly overwrites `target` in chunks and yields a lock-guarded `(epoch, complete)` reader."""
    chunks = [payload[i:i + chunk_size] for i in range(0, len(payload), chunk_size)]
    stop, lock, state = threading.Event(), threading.Lock(), [0, True]

    def _run() -> None:
        while not stop.is_set():
            with lock:
                state[0], state[1] = state[0] + 1, False
            with open(target, "wb") as fh:
                for chunk in chunks:
                    fh.write(chunk)
                    fh.flush()
                    with lock:
                        state[0] += 1
                    time.sleep(pause_s)
            with lock:
                state[0], state[1] = state[0] + 1, True

    def _snapshot() -> tuple[int, bool]:
        with lock:
            return (state[0], state[1])

    worker = threading.Thread(target=_run, daemon=True)
    worker.start()
    try:
        yield _snapshot
    finally:
        stop.set()
        worker.join(timeout=5)


def observe_resave_scan(monkeypatch, target_rel: str, snapshot):
    """Observe writer epochs around `target_rel`'s read and final verification without altering check logic."""
    events: dict[str, tuple[int, bool] | None] = {"read_before": None, "read_after": None, "verify": None}
    orig_read, orig_verify = git_io._read_source, policy.verify_worktree_reads

    def _wrapped_read(repo, rel, *args, **kwargs):
        if rel == target_rel and events["read_before"] is None:
            events["read_before"] = snapshot()
            try:
                return orig_read(repo, rel, *args, **kwargs)
            finally:
                events["read_after"] = snapshot()
        return orig_read(repo, rel, *args, **kwargs)

    def _wrapped_verify(*args, **kwargs):
        events["verify"] = snapshot()
        return orig_verify(*args, **kwargs)

    monkeypatch.setattr(git_io, "_read_source", _wrapped_read)
    monkeypatch.setattr(policy, "verify_worktree_reads", _wrapped_verify)
    return events
