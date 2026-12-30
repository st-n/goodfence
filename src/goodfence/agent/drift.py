"""Classify installed skill links and agent Stop hooks (read-only; used by `goodfence doctor`).

A link is read with `lstat` and `readlink` and never followed. Nothing here writes, replaces or removes a link:
`foreign` entries belong to someone else, and `stale` ones are repaired only by an explicit `goodfence skills install`.
Hook settings are read bounded and never through a symlinked leaf; nothing here edits an agent's settings.
"""

from __future__ import annotations

import errno
import os
import re
import stat
from pathlib import Path

from goodfence import __version__
from goodfence.agent.hosts import HOSTS, HOST_BY_ID, HostSpec, resolve_config_path, resolve_host_root
from goodfence.agent.jsonsplice import owned_command, runs_goodfence_stop as runs_goodfence_stop
from goodfence.agent.safeio import safe_read_home_file_strict

CLIENTS = {h.skill_client: h for h in HOSTS if h.skill_client}
CURRENT, STALE, BROKEN, FOREIGN = "current", "stale", "broken", "foreign"
_VERSION_DIR = re.compile(r"[0-9]+(?:\.[0-9]+)+(?:[a-z]+[0-9]+)?")


def managed_root(home: Path) -> Path:
    """Where `goodfence skills install` keeps its versioned copies."""
    return home / ".config" / "goodfence" / "skills"


def host_path(home: Path, spec: HostSpec, rel: str) -> Path:
    if spec.env_home_var and rel.startswith(spec.detect_dir + "/"):
        return resolve_host_root(home, spec) / Path(rel).relative_to(spec.detect_dir)
    return home / rel


def link_path(home: Path, client: str) -> Path:
    spec = CLIENTS[client]
    return host_path(home, spec, spec.skill_rel)


def skill_paths(home: Path, spec: HostSpec, *, creating_host: bool = False) -> list[Path]:
    paths = [link_path(home, spec.skill_client)]
    for rel in spec.legacy_skill_rels:
        path = host_path(home, spec, rel)
        if path.parent.parent.is_dir() or (creating_host and path.parent.parent == resolve_host_root(home, spec)):
            paths.append(path)
    return paths


def detected(home: Path, spec: HostSpec) -> bool:
    root = resolve_host_root(home, spec)
    if spec.id == "antigravity" and (home / ".gemini/antigravity").is_dir():
        return True
    if spec.id == "t3code":
        override = os.environ.get(spec.env_home_var, "").strip()
        return resolve_config_path(home, spec).is_file() or (os.path.isabs(override) and root.is_dir())
    if spec.id == "vscode-copilot" and (home / ".vscode").is_dir():
        return True
    if spec.id == "windsurf" and (home / ".windsurf").is_dir():
        return True
    return root.is_dir() if root else (home / ("." + spec.id)).is_dir()


def _target(link: Path) -> Path | None:
    """The absolute, lexically normalized destination of a symlink, or None when `link` is not one."""
    try:
        if not stat.S_ISLNK(os.lstat(link).st_mode):
            return None
        return Path(os.path.abspath(link.parent / os.readlink(link)))
    except OSError:
        return None


def skill_in_use(home: Path, source: Path, removing: set[Path]) -> bool:
    """Keep a shared version directory while another host still points at it."""
    return any(link not in removing and _target(link) == source
               for spec in CLIENTS.values() for link in skill_paths(home, spec))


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
    found = {}
    for client, spec in CLIENTS.items():
        for path in skill_paths(home, spec):
            if state := classify(path, home, version):
                name = client if client not in found else f"{client} (legacy)"
                found[name] = state
    return found


STOP_HOOK_FILES = {h.id: (h.detect_dir, h.config_rel) for h in HOSTS if h.config_shape != "none"}
CONFIGURED, MISSING, SYMLINKED = "configured", "missing", "symlinked"


def stop_hook_state(home: Path, host: str) -> str:
    """Read without following the settings leaf or exposing its contents."""
    try:
        path = resolve_config_path(home, HOST_BY_ID[host])
        raw = safe_read_home_file_strict(path)
        return CONFIGURED if owned_command(raw, host) else MISSING
    except FileNotFoundError:
        return MISSING
    except ValueError as exc:
        return "invalid JSON" if str(exc) in ("invalid-json", "duplicate-key", "bom", "depth-limit") else MISSING
    except OSError as exc:
        return SYMLINKED if exc.errno == errno.ELOOP else "unreadable"


def scan_stop_hooks(home: Path) -> dict[str, str]:
    return {host: stop_hook_state(home, host) for host in STOP_HOOK_FILES
            if detected(home, HOST_BY_ID[host]) and (host != "gemini-cli" or (home / ".gemini/settings.json").exists())}
