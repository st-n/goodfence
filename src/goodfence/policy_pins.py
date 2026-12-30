"""Local per-worktree policy pins for file presence, mode and SHA-256."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from goodfence.agent.safeio import (
    UnsafePathError,
    ensure_state_dir_identity,
    read_state_file,
    safe_read_repo_file,
    state_dir_path,
    safe_rmw_repo_file,
    safe_write_repo_file,
    validate_git_admin_paths,
)
from goodfence.config import CONFIG_REL
from goodfence.git_io import resolve_git_toplevel
from goodfence.model import Finding
from goodfence.policy_diff import POLICY_FILES, POLICY_FILE_SET, policy_pin_entry, read_worktree_policy_file

PIN_REL = "goodfence-policy-pin.json"


def _resolve_local_pin_target(
    repo: Path, *, create: bool = False,
) -> tuple[Path, str, tuple[int, int] | None] | None:
    """Unified pin location for BOTH readers and writers: validated worktree git dir, or `0700` state dir fallback."""
    toplevel = resolve_git_toplevel(repo)
    if toplevel is None:
        return None
    try:
        admin = validate_git_admin_paths(toplevel)
        return admin.worktree_git_dir, PIN_REL, admin.identity
    except UnsafePathError:
        repo_hash = hashlib.sha256(os.fsencode(toplevel)).hexdigest()
        try:
            root, identity = (ensure_state_dir_identity("pins", repo=toplevel) if create else
                              (state_dir_path("pins"), None))
            return root, f"{repo_hash}.json", identity
        except (UnsafePathError, OSError):
            return None


def pin_file_path(repo: Path) -> Path | None:
    target = _resolve_local_pin_target(repo)
    return (target[0] / target[1]) if target is not None else None


def snapshot_worktree_policy_pin(repo: Path) -> dict[str, dict[str, Any]]:
    """Computes `{rel: {present, mode, sha256}}` over the 4 policy files without following symlinks."""
    return {rel: policy_pin_entry(*read_worktree_policy_file(repo, rel)) for rel in POLICY_FILES}


def write_local_policy_pin(repo: Path) -> Path | None:
    """Writes per-worktree local policy pin (path, mode, SHA-256) atomically via safeio."""
    target = _resolve_local_pin_target(repo, create=True)
    if target is None:
        return None
    pin_root, pin_rel, identity = target
    try:
        body = json.dumps({"schema": 1, "files": snapshot_worktree_policy_pin(repo)}, indent=2, sort_keys=True) + "\n"
        return safe_write_repo_file(pin_root, pin_rel, body, mode=0o644 if pin_rel == PIN_REL else 0o600,
                                    root_identity=identity, enforce_mode=pin_rel != PIN_REL)
    except (OSError, ValueError):
        return None


def update_local_policy_pin_file(
    repo: Path, *rel_paths: str, rmw: Callable[..., tuple[Path, bool]] = safe_rmw_repo_file,
) -> Path | None:
    """Atomically updates ONLY the `rel_paths` hash/mode entries inside the existing per-worktree policy pin."""
    target = _resolve_local_pin_target(repo, create=True)
    if target is None:
        return None
    pin_root, pin_rel, identity = target
    if not set(rel_paths) <= POLICY_FILE_SET:
        return None

    def _update(existing: str) -> str:
        doc = json.loads(existing) if existing.strip() else {}
        if not isinstance(doc, dict) or not isinstance(doc.get("files"), dict):
            raise ValueError("existing local policy pin is missing or malformed")
        files_tbl = dict(doc["files"])
        files_tbl.update((rel, policy_pin_entry(*read_worktree_policy_file(repo, rel))) for rel in rel_paths)
        return json.dumps({"schema": 1, "files": files_tbl}, indent=2, sort_keys=True) + "\n"

    try:
        pin_path, _ = rmw(
            pin_root, pin_rel, _update, default_mode=0o644 if pin_rel == PIN_REL else 0o600,
            root_identity=identity, enforce_mode=pin_rel != PIN_REL, repo=repo,
        )
        return pin_path
    except (OSError, ValueError, RecursionError):
        return None


def _drift(rel: str, expected: str, actual: str, detail: str, *, symbol: str | None = None) -> Finding:
    return Finding("HARD FAIL", "goodfence-policy-drift", rel, 1, symbol or rel, expected, actual, detail, anchor=f"{rel}\x00{symbol or rel}")


def verify_local_policy_pin(
    repo: Path, *, files: Sequence[str] = POLICY_FILES,
    current: dict[str, dict[str, Any]] | None = None,
) -> list[Finding]:
    """Checks local `.goodfence/*.toml` files against per-worktree pin; fails closed on missing/malformed pin or mismatch."""
    hint = "run `goodfence policy accept` on an interactive TTY"
    target = _resolve_local_pin_target(repo)
    try:
        if target is None:
            raise FileNotFoundError("no pin location")
        root, name, identity = target
        raw = (safe_read_repo_file(root, name, root_identity=identity) if identity is not None
               else read_state_file("pins", name, repo=repo))
        pinned = json.loads(raw.decode("utf-8"))
        pinned_files = pinned.get("files") if isinstance(pinned, dict) else None
    except FileNotFoundError:
        return [_drift(CONFIG_REL, "existing local policy pin", "missing pin file", f"local mode requires a valid policy pin; {hint}", symbol="policy-pin")]
    except (OSError, ValueError, RecursionError) as exc:
        return [_drift(CONFIG_REL, "valid pin JSON", str(exc), hint, symbol="policy-pin")]
    if not isinstance(pinned_files, dict) or not all(
        isinstance(k, str) and isinstance(v, dict) for k, v in pinned_files.items()
    ):
        return [_drift(CONFIG_REL, "valid pin JSON `files` dict[str, dict]", f"malformed pin `files` ({type(pinned_files).__name__})", hint, symbol="policy-pin")]

    if current is None:
        try:
            current = snapshot_worktree_policy_pin(repo)
        except OSError as exc:
            return [_drift(CONFIG_REL, "readable local policy", str(exc), hint, symbol="policy-pin")]
    findings: list[Finding] = []
    for rel in files:
        exp = pinned_files.get(rel)
        act = current[rel]
        if not isinstance(exp, dict):
            findings.append(_drift(rel, "pinned entry in goodfence-policy-pin.json", "missing from pin", f"local policy pin is incomplete; {hint}"))
        elif act != exp:
            findings.append(
                _drift(
                    rel,
                    f"mode={exp.get('mode')} sha={str(exp.get('sha256') or 'absent')[:12]}",
                    f"mode={act.get('mode')} sha={(act.get('sha256') or 'absent')[:12]}",
                    f"local policy drifted from pin; {hint}",
                )
            )
    return findings
