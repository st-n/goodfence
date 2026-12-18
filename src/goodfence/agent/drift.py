"""Classify installed skill links as current, stale, broken or foreign (read-only; used by `goodfence doctor`).

A link is read with `lstat` and `readlink` and never followed. Nothing here writes, replaces or removes a link:
`foreign` entries belong to someone else, and `stale` ones are repaired only by an explicit `goodfence skills install`.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from goodfence import __version__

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
