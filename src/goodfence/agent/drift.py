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
import shlex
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


# Per `--host`: the directory that marks the harness installed and the file holding its Stop hooks.
# `~/.gemini` alone is Gemini CLI; only Antigravity CLI has `~/.gemini/config`.
STOP_HOOK_FILES = {
    "claude-code": (".claude", ".claude/settings.json"),
    "codex": (".codex", ".codex/hooks.json"),
    "antigravity": (".gemini/config", ".gemini/config/hooks.json"),
}
# The `--host` values a host's file may name. Antigravity fails open on any other record, so it must name itself.
_HOSTS = {"claude-code": ("claude-code", "claude", None), "codex": ("codex", None), "antigravity": ("antigravity",)}
CONFIGURED, MISSING, SYMLINKED = "configured", "missing", "symlinked"
_MAX_HOOK_SETTINGS = 1024**2


def _stop_handlers(host: str, doc: Any) -> list[Any]:
    """Claude Code and Codex nest `hooks.Stop[].hooks[]`; Antigravity names each hook with a flat `Stop` list
    and skips a named hook that is not enabled."""
    if not isinstance(doc, dict):
        return []
    if host == "antigravity":
        lists = [hook.get("Stop") for hook in doc.values() if isinstance(hook, dict) and hook.get("enabled", True) is True]
        return [h for handlers in lists if isinstance(handlers, list) for h in handlers]
    hooks = doc.get("hooks")
    groups = hooks.get("Stop") if isinstance(hooks, dict) else None
    groups = groups if isinstance(groups, list) else []
    return [h for g in groups if isinstance(g, dict) and isinstance(g.get("hooks"), list) for h in g["hooks"]]


def _is_goodfence_prefix(prefix: list[str]) -> bool:
    def prog(w: str) -> str: return w.replace("\\", "/").rpartition("/")[2].lower().removesuffix(".exe")
    i = 1 if prefix and prog(prefix[0]) == "env" else 0
    while i < len(prefix) and "=" in prefix[i] and not prefix[i].startswith(("=", "-")): i += 1
    cmd = prefix[i:]
    p0 = prog(cmd[0]) if cmd else ""
    return ((len(cmd) == 1 and p0 in {"goodfence", "goodfence-native"})
            or (len(cmd) == 2 and p0 == "uvx" and cmd[1] == "goodfence")
            or (len(cmd) >= 3 and (p0 == "py" or p0.startswith("python")) and cmd[-2:] == ["-m", "goodfence"] and all(len(a) > 1 and a[0] == "-" and set(a[1:]) <= set("BISEsuOq") for a in cmd[1:-2])))


def runs_goodfence_stop(command: Any, host: str) -> bool:
    """Whether `command` executes `<goodfence> hook stop` for `host` with matching `--host`."""
    try:
        words = shlex.split(command) if isinstance(command, str) else []
    except ValueError:
        return False
    starts = [i for i in range(1, len(words) - 1) if words[i:i + 2] == ["hook", "stop"] and _is_goodfence_prefix(words[:i])]
    if not starts:
        return False
    rest = words[starts[0] + 2:]
    named = [rest[i + 1] if i + 1 < len(rest) else "" for i, w in enumerate(rest) if w == "--host"]
    named += [w.partition("=")[2] for w in rest if w.startswith("--host=")]
    return all(h in _HOSTS[host] for h in named or [None])


def stop_hook_state(home: Path, host: str) -> str:
    """`configured` when an enabled Stop handler runs goodfence for `host`, `missing`, `symlinked` (a dotfile
    manager's link is never followed, so it cannot be verified) or why the file was not read."""
    try:
        doc = json.loads(safe_read_home_file(home / STOP_HOOK_FILES[host][1], follow_leaf=False, limit=_MAX_HOOK_SETTINGS))
    except FileNotFoundError:
        return MISSING
    except (ValueError, RecursionError):
        return "invalid JSON"
    except OSError as exc:
        return SYMLINKED if exc.errno == errno.ELOOP else "unreadable"
    return CONFIGURED if any(isinstance(h, dict) and runs_goodfence_stop(h.get("command"), host) for h in _stop_handlers(host, doc)) else MISSING


def scan_stop_hooks(home: Path) -> dict[str, str]:
    """Per harness whose marker directory exists under `home`: its `stop_hook_state`. Others are omitted."""
    return {host: stop_hook_state(home, host) for host, (folder, _) in STOP_HOOK_FILES.items()
            if os.path.isdir(home / folder)}
