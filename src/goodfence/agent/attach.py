"""Repository attachment and baseline joining (`goodfence attach`) with safeio and per-worktree markers."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

from goodfence.agent.safeio import (
    GitAdminPaths,
    UnsafePathError,
    safe_rmw_repo_file,
    safe_write_repo_file,
    validate_git_admin_paths,
)
from goodfence.baseline import BASELINE_REL
from goodfence.config import CONFIG_REL, format_config, load_config
from goodfence.git_io import read_git_file, resolve_git_toplevel
from goodfence.policy import write_local_policy_pin

MARKER_REL = "goodfence-attached.json"

PRE_PUSH_HOOK_CONTENT = """#!/usr/bin/env bash
set -euo pipefail
goodfence hook pre-push
"""


def _git(repo: Path, args: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _resolve_attach_target(repo: Path, explicit_target: str | None) -> str:
    if explicit_target and explicit_target.strip():
        return explicit_target.strip()
    rc, out, _ = _git(repo, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
    if rc == 0 and out.strip():
        return out.strip()
    raise RuntimeError(
        "cannot determine protected target ref (`origin/HEAD` not configured); pass `--target <ref>` explicitly"
    )


def _is_goodfence_tracked(repo: Path) -> bool:
    rc, out, _ = _git(repo, ["ls-files", "--", ".goodfence"])
    return rc == 0 and bool(out.strip())


def _has_tracked_baseline(repo: Path, target_ref: str) -> bool:
    head_bl, _ = read_git_file(repo, "HEAD", BASELINE_REL)
    if head_bl is not None:
        return True
    tgt_bl, _ = read_git_file(repo, target_ref, BASELINE_REL)
    return tgt_bl is not None


def _ensure_local_exclude(admin: GitAdminPaths) -> Path | None:
    """Adds `/.goodfence/` to `info/exclude` for primary worktrees only (never mutates shared exclude from linked worktrees)."""
    if admin.is_linked_worktree or (admin.common_git_dir is not None and admin.worktree_git_dir != admin.common_git_dir):
        return None

    def _add_goodfence(existing: str) -> str:
        lines = [ln.strip() for ln in existing.splitlines()]
        if "/.goodfence/" in lines:
            return existing
        eol = "\r\n" if "\r\n" in existing else "\n"
        sep = eol if existing and not existing.endswith("\n") else ""
        return f"{existing}{sep}/.goodfence/{eol}"

    exclude_path, _ = safe_rmw_repo_file(admin.worktree_git_dir, "info/exclude", _add_goodfence)
    return exclude_path


def _write_worktree_marker(admin: GitAdminPaths, *, mode: str, target: str) -> Path:
    payload = json.dumps({"schema": 1, "mode": mode, "target": target}, indent=2, sort_keys=True) + "\n"
    return safe_write_repo_file(admin.worktree_git_dir, MARKER_REL, payload, mode=0o644)


def _install_pre_push_hook(repo: Path, admin: GitAdminPaths) -> str:
    rc_hp, hp_out, _ = _git(repo, ["config", "--get", "core.hooksPath"])
    if rc_hp == 0 and hp_out.strip():
        return f"skipped pre-push hook (`core.hooksPath` is already set to {hp_out.strip()!r})"
    if not admin.can_write_hooks:
        return "skipped pre-push hook (linked worktree gitfile; only per-worktree marker written)"
    try:
        hook_path = safe_write_repo_file(
            admin.worktree_git_dir,
            "hooks/pre-push",
            PRE_PUSH_HOOK_CONTENT,
            mode=0o755,
            exclusive=True,
        )
    except FileExistsError:
        return f"skipped pre-push hook (already exists at {admin.worktree_git_dir / 'hooks/pre-push'})"
    return f"installed pre-push hook at {hook_path}"


def _is_detached_gitfile_layout(toplevel: Path) -> bool:
    """Returns True for an owner-safe submodule or `--separate-git-dir` gitfile (still refusing symlink/foreign/hijacked `.git`)."""
    uid = os.getuid()
    root = toplevel.resolve()
    dot_git = root / ".git"
    try:
        st = os.lstat(dot_git)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != uid:
        return False
    try:
        raw = dot_git.read_text(encoding="utf-8", errors="strict").strip()
    except OSError:
        return False
    if not raw.startswith("gitdir:"):
        return False
    target_str = raw[len("gitdir:") :].strip()
    if not target_str:
        return False
    cand = Path(target_str)
    raw_git_dir = cand if cand.is_absolute() else (root / cand)
    try:
        gd_st = os.lstat(raw_git_dir)
    except OSError:
        return False
    if stat.S_ISLNK(gd_st.st_mode) or not stat.S_ISDIR(gd_st.st_mode) or gd_st.st_uid != uid:
        return False
    git_dir = raw_git_dir.resolve()
    if os.path.lexists(git_dir / "gitdir"):
        return False  # Linked-worktree gitdir whose back-pointer failed validation
    cfg_file = git_dir / "config"
    if cfg_file.is_file() and not cfg_file.is_symlink():
        rc_wt, out_wt, _ = _git(root, ["config", "--file", str(cfg_file), "--get", "core.worktree"])
        if rc_wt == 0 and out_wt.strip():
            wt_cand = Path(out_wt.strip())
            wt_resolved = (wt_cand if wt_cand.is_absolute() else (git_dir / wt_cand)).resolve()
            return wt_resolved == root
    # Separate-git-dir layout without core.worktree: still refuse pointing at another worktree's `.git` directory!
    return git_dir.name != ".git"


def _finish_attach(
    toplevel: Path, admin: GitAdminPaths | None, mode: str, target: str, pre_push: bool, *, write_pin: bool
) -> tuple[int, str]:
    """Writes per-worktree marker, local policy pin (when requested), and optional pre-push hook."""
    try:
        if admin is not None:
            _write_worktree_marker(admin, mode=mode, target=target)
        if write_pin and write_local_policy_pin(toplevel) is None:
            raise RuntimeError("failed to write local policy pin (unsafe git admin or state path)")
        if not pre_push:
            return 0, ""
        hook_msg = (
            _install_pre_push_hook(toplevel, admin)
            if admin is not None
            else "skipped pre-push hook (submodule/separate-git-dir layout; gitdir not mutated)"
        )
        return 0, f"\n  hook: {hook_msg}"
    except (UnsafePathError, OSError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2, ""


def run_attach_cli(
    *,
    repo: Path,
    target: str | None = None,
    mode: str = "local",
    pre_push: bool = False,
) -> int:
    from goodfence.cli import cmd_init

    probe = repo.resolve()
    toplevel = resolve_git_toplevel(probe)
    if toplevel is None:
        print(f"ERROR: not a git repository: {probe}", file=sys.stderr)
        return 2

    admin: GitAdminPaths | None = None
    try:
        admin = validate_git_admin_paths(toplevel)
    except UnsafePathError as exc:
        if not _is_detached_gitfile_layout(toplevel):
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    rc_sh, out_sh, _ = _git(toplevel, ["rev-parse", "--is-shallow-repository"])
    if rc_sh == 0 and out_sh.strip().lower() == "true":
        print(f"ERROR: shallow clone detected at {toplevel}; fetch full history before attaching", file=sys.stderr)
        return 2
    if mode not in ("local", "team"):
        print(f"ERROR: invalid mode `{mode}` (expected 'local' or 'team')", file=sys.stderr)
        return 2

    # Resolve target (allow existing config.target when joining a tracked repo!)
    cfg_existing, _ = load_config(toplevel)
    effective_target = target or (cfg_existing.target if cfg_existing else None)
    try:
        resolved_target = _resolve_attach_target(toplevel, effective_target)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    rc_mb, _, mb_err = _git(toplevel, ["merge-base", "HEAD", resolved_target])
    if rc_mb != 0:
        print(f"ERROR: target `{resolved_target}` cannot resolve merge-base with HEAD: {mb_err.strip()}", file=sys.stderr)
        return 2

    # Join path: existing tracked baseline at HEAD or target -> pin + marker + optional pre-push without overwriting!
    if _has_tracked_baseline(toplevel, resolved_target):
        joined_mode = cfg_existing.mode if cfg_existing is not None else mode
        rc, hook_note = _finish_attach(
            toplevel,
            admin,
            joined_mode,
            resolved_target,
            pre_push,
            write_pin=(joined_mode == "local" and (toplevel / BASELINE_REL).is_file()),
        )
        if rc != 0:
            return rc
        layout_note = " (submodule/separate-git-dir: skipped gitdir writes)" if admin is None else ""
        print(f"goodfence attach: joined existing tracked baseline at {toplevel} (mode={joined_mode}, target={resolved_target}){layout_note}{hook_note}")
        return 0

    # Refuse overwriting an already-existing untracked local baseline
    bl_path = toplevel / BASELINE_REL
    if bl_path.is_symlink():
        print(f"ERROR: refusing symlinked {BASELINE_REL}", file=sys.stderr)
        return 2
    if bl_path.is_file():
        print(
            f"ERROR: {bl_path} already exists; refusing to overwrite an existing baseline. "
            "Use `goodfence accept` to tighten monotonically or `goodfence init --force` on an interactive TTY.",
            file=sys.stderr,
        )
        return 2

    try:
        safe_write_repo_file(toplevel, CONFIG_REL, format_config(target=resolved_target, mode=mode), mode=0o644)
        exclude_note = ""
        if mode == "local" and not _is_goodfence_tracked(toplevel):
            ex_path = _ensure_local_exclude(admin) if admin is not None else None
            if ex_path is not None:
                exclude_note = f" (excluded /.goodfence/ in {ex_path})"
            else:
                gi_path = safe_write_repo_file(toplevel, ".goodfence/.gitignore", "*\n", mode=0o644)
                layout_label = "linked worktree" if admin is not None else "submodule/separate-git-dir"
                exclude_note = (
                    f" ({layout_label}: skipped info/exclude; wrote {gi_path} to ignore .goodfence/ locally)"
                )
    except (UnsafePathError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    init_rc = cmd_init(toplevel, "auto")
    if init_rc != 0:
        return init_rc

    rc, hook_note = _finish_attach(toplevel, admin, mode, resolved_target, pre_push, write_pin=(mode == "local"))
    if rc != 0:
        return rc

    print(f"goodfence attach: attached {toplevel} (mode={mode}, target={resolved_target}){exclude_note}{hook_note}")
    return 0
