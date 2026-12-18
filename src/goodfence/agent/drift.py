"""Classify installed skill links and agent Stop hooks (read-only; used by `goodfence doctor`).

A link is read with `lstat` and `readlink` and never followed. Nothing here writes, replaces or removes a link:
`foreign` entries belong to someone else, and `stale` ones are repaired only by an explicit `goodfence skills install`.
Hook settings are read bounded and never through a symlinked leaf; nothing here edits an agent's settings.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from goodfence import __version__
from goodfence.agent.safeio import safe_read_home_file

CLIENTS = ("claude", "codex", "gemini")
CURRENT, STALE, BROKEN, FOREIGN = "current", "stale", "broken", "foreign"
_VERSION_DIR = re.compile(r"[0-9]+(?:\.[0-9]+)+(?:[a-z]+[0-9]+)?")


def managed_root(home: Path) -> Path:
    """Where `goodfence skills install` keeps its versioned copies."""
    return home / ".config" / "goodfence" / "skills"


def link_path(home: Path, client: str) -> Path:
    return home / f".{client}" / "skills" / "goodfence"


def _target(link: Path) -> Path | None:
    """The absolute, lexically normalized destination of a symlink, or None when `link` is not one."""
    try:
        if not stat.S_ISLNK(os.lstat(link).st_mode):
            return None
        return Path(os.path.abspath(link.parent / os.readlink(link)))
    except OSError:
        return None


def classify(link: Path, home: Path, version: str = __version__) -> tuple[str, str] | None:
    """`(state, version_folder)` for the skill symlink at `link`, or None when it is absent or not a symlink.

    `version_folder` is the managed `<version>` directory a link points into, or "" for any other destination.
    A real file or directory there is the user's own copy: not a link, so it is neither classified nor touched.
    """
    target = _target(link)
    if target is None:
        return None
    managed = target.parent == managed_root(home) and _VERSION_DIR.fullmatch(target.name) is not None
    folder = target.name if managed else ""
    if not os.path.exists(target):
        return BROKEN, folder
    if not managed:
        return FOREIGN, ""
    return (CURRENT if folder == version else STALE), folder


def scan_skill_links(home: Path, version: str = __version__) -> dict[str, tuple[str, str]]:
    """Per client with an entry: its `(state, version_folder)`. Clients without a link are omitted."""
    found = {client: classify(link_path(home, client), home, version) for client in CLIENTS}
    return {client: state for client, state in found.items() if state is not None}


# Per `--host`: the harness directory that marks it installed and the file holding its Stop hooks.
STOP_HOOK_FILES = {
    "claude-code": (".claude", ".claude/settings.json"),
    "codex": (".codex", ".codex/hooks.json"),
    "antigravity": (".gemini", ".gemini/config/hooks.json"),
}
CONFIGURED, MISSING = "configured", "missing"
_MAX_HOOK_SETTINGS = 1024**2


def _stop_handlers(host: str, doc: Any) -> list[Any]:
    """Claude Code and Codex nest `hooks.Stop[].hooks[]`; Antigravity names each hook with a flat `Stop` list."""
    if not isinstance(doc, dict):
        return []
    if host == "antigravity":
        lists = [hook.get("Stop") for hook in doc.values() if isinstance(hook, dict)]
        return [h for handlers in lists if isinstance(handlers, list) for h in handlers]
    hooks = doc.get("hooks")
    groups = hooks.get("Stop") if isinstance(hooks, dict) else None
    groups = groups if isinstance(groups, list) else []
    return [h for g in groups if isinstance(g, dict) and isinstance(g.get("hooks"), list) for h in g["hooks"]]


def stop_hook_state(home: Path, host: str) -> str:
    """`configured` when a Stop handler's command names goodfence, `missing`, or why the file was not read."""
    try:
        doc = json.loads(safe_read_home_file(home / STOP_HOOK_FILES[host][1], follow_leaf=False, limit=_MAX_HOOK_SETTINGS))
    except FileNotFoundError:
        return MISSING
    except (ValueError, RecursionError):
        return "invalid JSON"
    except OSError as exc:
        return "symlink refused" if exc.errno == errno.ELOOP else "unreadable"
    commands = [h.get("command") for h in _stop_handlers(host, doc) if isinstance(h, dict)]
    return CONFIGURED if any(isinstance(c, str) and "goodfence" in c for c in commands) else MISSING


def scan_stop_hooks(home: Path) -> dict[str, str]:
    """Per harness whose directory exists under `home`: its `stop_hook_state`. Others are omitted."""
    return {host: stop_hook_state(home, host) for host, (folder, _) in STOP_HOOK_FILES.items()
            if os.path.isdir(home / folder)}
