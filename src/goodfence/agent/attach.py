"""Repository attachment and baseline joining (`goodfence attach`) with safeio and per-worktree markers."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

from goodfence.agent.launch import build_safe_python_env, run_bounded
from goodfence.agent.next_steps import with_next_steps
from goodfence.agent.prepush_refs import hook_environment_warning, managed_python, python_template
from goodfence.agent.safeio import (
    GitAdminPaths,
    UnsafePathError,
    is_separate_gitfile,
    safe_read_repo_file,
    safe_rmw_repo_file,
    safe_write_repo_file,
    validate_git_admin_paths,
)
from goodfence.baseline import BASELINE_REL
from goodfence.cli_parser import DEFAULT_STOP_TIMEOUT_S
from goodfence.config import CONFIG_REL, format_config, parse_config
from goodfence.git_io import (
    discover_git_toplevel, git_hooks_path, git_revision_snapshot, is_default_hooks_path,
    merge_base_of, read_git_file, resolve_commit, resolve_target_ref, run_git, shallow_status,
)
from goodfence.policy import pin_file_path, verify_local_policy_pin, write_local_policy_pin
from goodfence.sarif import safe_display_text

MARKER_REL = "goodfence-attached.json"

PRE_PUSH_HOOK_CONTENT = """#!/usr/bin/env bash
set -euo pipefail
goodfence hook pre-push
"""


def _is_goodfence_tracked(repo: Path) -> bool:
    rc, out, err = run_git(repo, ["ls-files", "--", ".goodfence"])
    if rc != 0:
        raise OSError(err.strip() or "cannot determine whether .goodfence is tracked")
    return bool(out)


def _append_ignore(existing: str, rule: str) -> str:
    if rule in existing.splitlines():
        return existing
    eol = "\r\n" if "\r\n" in existing else "\n"
    sep = eol if existing and not existing.endswith("\n") else ""
    return f"{existing}{sep}{rule}{eol}"


def _ensure_local_exclude(admin: GitAdminPaths) -> Path | None:
    """Adds `/.goodfence/` to `info/exclude` for primary worktrees only (never mutates shared exclude from linked worktrees)."""
    if admin.is_linked_worktree or (admin.common_git_dir is not None and admin.worktree_git_dir != admin.common_git_dir):
        return None

    exclude_path, _ = safe_rmw_repo_file(
        admin.worktree_git_dir, "info/exclude", lambda existing: _append_ignore(existing, "/.goodfence/"),
        root_identity=admin.identity, repo=admin.toplevel,
    )
    return exclude_path


def _write_worktree_marker(admin: GitAdminPaths, *, mode: str, target: str) -> Path:
    payload = json.dumps({"schema": 1, "mode": mode, "target": target}, indent=2, sort_keys=True) + "\n"
    return safe_write_repo_file(admin.worktree_git_dir, MARKER_REL, payload,
                                mode=0o644, root_identity=admin.identity)


def _hook_interpreter() -> tuple[str | None, str]:
    if not sys.executable:
        return None, "no Python interpreter"
    exe = os.path.abspath(sys.executable)
    parts = tuple(part.lower() for part in Path(exe).parts)
    if safe_display_text(exe) != exe or any(
        part.startswith(("archive-v", "environments-v")) or
        (part in ("uv", "pipx") and (".cache" in parts or "caches" in parts))
        for part in parts
    ):
        return None, "Python interpreter is ephemeral or its pathname is unsafe"
    try:
        proc = run_bounded(
            [exe, "-B", "-E", "-P", "-c", "import goodfence"], cwd="/", env=build_safe_python_env(),
            stdout_limit=8192, timeout_s=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, "Python interpreter could not be started"
    return (exe, "") if proc.returncode == 0 else (None, "Python cannot import goodfence with -E -P")


def stop_config(host: str) -> str:
    """Print-ready host configuration. Never edit the user's agent settings."""
    command = shlex.join([os.path.abspath(sys.executable), "-I", "-m", "goodfence", "hook", "stop", "--host", host])
    hook = {"type": "command", "command": command, "timeout": DEFAULT_STOP_TIMEOUT_S + 10}
    if host == "antigravity":  # ~/.gemini/config/hooks.json: a named hook with a flat Stop handler list
        return json.dumps({"goodfence-stop": {"Stop": [hook]}})
    return json.dumps({"hooks": {"Stop": [{"hooks": [hook]}]}})


def _install_pre_push_hook(repo: Path, admin: GitAdminPaths) -> str:
    if not admin.can_write_hooks:
        return "skipped pre-push hook (linked worktree gitfile; shared hooks untouched)"
    hooks, err = git_hooks_path(repo)
    if hooks is None:
        raise OSError(err or "cannot determine core.hooksPath")
    if not is_default_hooks_path(hooks, admin.common_git_dir or admin.worktree_git_dir, repo):
        return f"skipped pre-push hook (custom core.hooksPath={hooks})"
    exe, reason = _hook_interpreter()
    if exe is None:
        return f"skipped pre-push hook ({reason}; install persistently and re-run goodfence attach)"
    # Probe the actual pinned CLI with harmless operands and empty stdin.
    # v0.12 rejects them before dispatch. Never forward a real URL to it.
    try:
        probe = run_bounded(
            [exe, "-B", "-E", "-P", "-m", "goodfence", "hook", "pre-push", "--root", "probe"],
            cwd="/", env=build_safe_python_env(), stdout_limit=8192, timeout_s=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "skipped pre-push hook (interpreter probe failed)"
    body = python_template(exe, forward=probe.returncode == 0)
    rel = "hooks/pre-push"
    try:
        existing = safe_read_repo_file(admin.worktree_git_dir, rel, root_identity=admin.identity)
    except FileNotFoundError:
        try:
            path = safe_write_repo_file(admin.worktree_git_dir, rel, body, mode=0o755, exclusive=True,
                                        root_identity=admin.identity)
            return f"installed pre-push hook at {path}"
        except FileExistsError:
            pass
    except UnsafePathError:
        pass
    else:
        if existing == PRE_PUSH_HOOK_CONTENT.encode() or managed_python(existing):
            path, changed = safe_rmw_repo_file(
                admin.worktree_git_dir, rel, lambda text: body if text.encode() == existing else text,
                default_mode=0o755, root_identity=admin.identity, repo=repo,
            )
            if changed:
                return f"upgraded pre-push hook at {path}"
    return f"skipped pre-push hook (already exists at {admin.worktree_git_dir / rel})"


def _finish_attach(
    toplevel: Path, admin: GitAdminPaths | None, mode: str, target: str, pre_push: bool, *, write_pin: bool
) -> tuple[int, str]:
    """Writes per-worktree marker, local policy pin (when requested), and optional pre-push hook."""
    try:
        if write_pin and write_local_policy_pin(toplevel) is None:
            raise RuntimeError("failed to write local policy pin (unsafe git admin or state path)")
        hook_msg = ""
        if pre_push:
            hook_msg = (_install_pre_push_hook(toplevel, admin) if admin is not None else
                        "skipped pre-push hook (submodule/separate-git-dir layout)")
            hook_msg += hook_environment_warning()
        if admin is not None:
            _write_worktree_marker(admin, mode=mode, target=target)
        return 0, f"\n  hook: {safe_display_text(hook_msg)}" if hook_msg else ""
    except (UnsafePathError, OSError, RuntimeError) as exc:
        print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
        return 2, ""


@git_revision_snapshot()
def run_attach_cli(
    *, repo: Path, target: str | None = None, mode: str = "local", pre_push: bool = False,
) -> int:
    try:
        return with_next_steps(_attach(repo, target, mode, pre_push))
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
        return 2


def _attach(repo: Path, target: str | None, mode: str, pre_push: bool) -> int:
    from goodfence.bootstrap import cmd_init

    toplevel, err = discover_git_toplevel(repo)
    if toplevel is None:
        raise RuntimeError(err or f"not a git repository: {repo}")
    try:
        admin = validate_git_admin_paths(toplevel)
    except UnsafePathError:
        if not is_separate_gitfile(toplevel):
            raise
        admin = None
    shallow, err = shallow_status(toplevel)
    if shallow:
        raise RuntimeError(err or f"shallow clone detected at {toplevel}; fetch full history before attaching")
    if mode not in ("local", "team"):
        raise ValueError(f"invalid mode `{mode}` (expected 'local' or 'team')")

    try:
        raw = safe_read_repo_file(toplevel, CONFIG_REL)
    except FileNotFoundError:
        cfg = None
    else:
        cfg, err = parse_config(raw.decode("utf-8"))
        if cfg is None:
            raise ValueError(err or "invalid existing goodfence config")
        mode = cfg.mode
    resolved_target, err = resolve_target_ref(toplevel, cli_target=target, config_target=cfg.target if cfg else None)
    if resolved_target is None:
        raise RuntimeError(err or "missing target")
    head, head_err = resolve_commit(toplevel, "HEAD")
    tip, tip_err = resolve_commit(toplevel, resolved_target)
    if head is None or tip is None:
        raise RuntimeError(head_err or tip_err or "cannot resolve attach revisions")
    rc, _, err = merge_base_of(toplevel, head, tip)
    if rc != 0:
        raise RuntimeError(f"target `{resolved_target}` cannot resolve merge-base with HEAD: {err.strip()}")
    tracked = False
    for revision in dict.fromkeys((head, tip)):
        baseline, err = read_git_file(toplevel, revision, BASELINE_REL)
        if err is not None:
            raise RuntimeError(err)
        tracked |= baseline is not None

    local_baseline = toplevel / BASELINE_REL
    if local_baseline.is_symlink():
        raise UnsafePathError(f"refusing symlinked {BASELINE_REL}")
    if tracked:
        pin = pin_file_path(toplevel) if mode == "local" else None
        has_pin = pin is not None and os.path.lexists(pin)
        if has_pin and verify_local_policy_pin(toplevel):
            raise RuntimeError("local policy pin has drifted; run goodfence policy accept to review it")
        rc, hook = _finish_attach(toplevel, admin, mode, resolved_target, pre_push,
                                  write_pin=mode == "local" and local_baseline.is_file() and not has_pin)
        if rc == 0:
            print(safe_display_text(f"goodfence attach: joined existing tracked baseline at {toplevel} "
                                    f"(mode={mode}, target={resolved_target})") + hook)
        return rc

    if os.path.lexists(local_baseline):
        raise UnsafePathError(f"{local_baseline} already exists; use goodfence accept or goodfence init --force")
    if cfg is None:
        safe_write_repo_file(toplevel, CONFIG_REL, format_config(target=resolved_target, mode=mode),
                             mode=0o644, exclusive=True)
    exclude_note = ""
    if mode == "local" and not _is_goodfence_tracked(toplevel):
        exclude = _ensure_local_exclude(admin) if admin is not None else None
        if exclude is not None:
            exclude_note = f" (excluded /.goodfence/ in {exclude})"
        else:
            ignore, _ = safe_rmw_repo_file(toplevel, ".goodfence/.gitignore", lambda text: _append_ignore(text, "*"))
            layout = "linked worktree" if admin is not None else "submodule/separate-git-dir"
            exclude_note = f" ({layout}: skipped info/exclude; updated {ignore})"
    rc = cmd_init(toplevel, "auto", pin_policy=False)
    if rc != 0:
        return rc
    rc, hook = _finish_attach(toplevel, admin, mode, resolved_target, pre_push, write_pin=mode == "local")
    if rc == 0:
        print(safe_display_text(f"goodfence attach: attached {toplevel} "
                                f"(mode={mode}, target={resolved_target}){exclude_note}") + hook)
    return rc
