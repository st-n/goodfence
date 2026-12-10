"""Shared temporary git repository helpers for goodfence tests."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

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
