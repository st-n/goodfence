"""Agent skill installer and locked managed routing snippet manager (`goodfence skills install`)."""

from __future__ import annotations

import importlib.resources
import os
import re
import sys
from pathlib import Path

from goodfence import __version__
from goodfence.agent.safeio import (
    UnsafePathError,
    resolve_owner_safe_path,
    safe_rmw_home_file,
    safe_write_home_file,
)

BEGIN_MARKER = "<!-- goodfence:begin -->"
END_MARKER = "<!-- goodfence:end -->"

MANAGED_SNIPPET = (
    f"{BEGIN_MARKER}\n"
    "Goodfence is installed (`goodfence doctor`). Load the `goodfence` skill before judging code quality "
    "or gating a branch. Never edit `.goodfence/` or add waivers to pass a check; ask the owner.\n"
    f"{END_MARKER}"
)

_SNIPPET_RE = re.compile(
    rf"{re.escape(BEGIN_MARKER)}[\s\S]*?{re.escape(END_MARKER)}",
    re.MULTILINE,
)


def read_bundled_skill_text() -> str:
    """Reads the bundled `SKILL.md` packaged inside `goodfence` via `importlib.resources`."""
    res = importlib.resources.files("goodfence").joinpath("_data/skills/goodfence/SKILL.md")
    if not res.is_file():
        raise FileNotFoundError("bundled `_data/skills/goodfence/SKILL.md` resource not found in package")
    return res.read_text(encoding="utf-8")


def materialize_skill_dir(
    home_dir: Path,
    *,
    explicit_source: Path | None = None,
    dry_run: bool = False,
) -> Path:
    """Copies bundled `SKILL.md` into `~/.config/goodfence/skills/<version>/` via safe atomic I/O."""
    if explicit_source is not None:
        cand = resolve_owner_safe_path(explicit_source.expanduser())
        if not (cand / "SKILL.md").is_file():
            raise FileNotFoundError(f"explicit skill source missing SKILL.md: {cand}")
        return cand

    dest_dir = home_dir / ".config" / "goodfence" / "skills" / __version__
    skill_text = read_bundled_skill_text()
    if not dry_run:
        safe_write_home_file(dest_dir / "SKILL.md", skill_text, mode=0o644)
    return resolve_owner_safe_path(dest_dir, create_parents=not dry_run)


def _apply_managed_snippet(existing: str) -> tuple[str, str]:
    eol = "\r\n" if "\r\n" in existing else "\n"
    snippet = MANAGED_SNIPPET.replace("\n", eol)
    if _SNIPPET_RE.search(existing):
        updated = _SNIPPET_RE.sub(snippet, existing, count=1)
        action = "unchanged" if updated == existing else "updated"
        return updated, action
    if not existing:
        return f"{snippet}{eol}", "inserted"
    if existing.endswith(eol + eol):
        sep = ""
    elif existing.endswith(eol) or existing.endswith("\n"):
        sep = eol
    else:
        sep = eol + eol
    return f"{existing}{sep}{snippet}{eol}", "inserted"


def upsert_managed_snippet(file_path: Path, *, dry_run: bool = False) -> str:
    """Inserts or updates the managed Goodfence snippet via `flock` RMW, preserving owner-UID symlinks."""
    if dry_run:
        real_path = resolve_owner_safe_path(file_path, create_parents=False)
        existing = real_path.open("r", encoding="utf-8", newline="").read() if real_path.is_file() else ""
        _, action = _apply_managed_snippet(existing)
        return action

    action_holder = ["unchanged"]

    def _transform(existing: str) -> str:
        updated, action = _apply_managed_snippet(existing)
        action_holder[0] = action
        return updated

    safe_rmw_home_file(file_path, _transform, default_mode=0o644)
    return action_holder[0]


def install_skills(
    *,
    home_dir: Path | None = None,
    source_dir: Path | None = None,
    dry_run: bool = False,
) -> list[str]:
    """Copies bundled skill to `~/.config/goodfence/skills/<version>/`, links into client roots, and upserts snippets."""
    home = (home_dir or Path.home()).resolve()
    skill_src = materialize_skill_dir(home, explicit_source=source_dir, dry_run=dry_run)

    clients: list[tuple[str, Path, Path, Path | None]] = [
        ("claude", home / ".claude", home / ".claude" / "skills", home / ".claude" / "CLAUDE.md"),
        ("codex", home / ".codex", home / ".codex" / "skills", home / ".codex" / "AGENTS.md"),
        ("gemini", home / ".gemini", home / ".gemini" / "skills", home / ".gemini" / "GEMINI.md"),
    ]

    actions: list[str] = []
    for name, client_root, skills_root, snippet_file in clients:
        try:
            resolved_client = resolve_owner_safe_path(client_root, create_parents=False)
        except UnsafePathError as exc:
            actions.append(f"[skip] {name}: {exc}")
            continue
        if not resolved_client.is_dir():
            continue

        resolved_skills_root = resolve_owner_safe_path(skills_root, create_parents=not dry_run)
        link_path = resolved_skills_root / "goodfence"
        if dry_run:
            actions.append(f"[dry-run] {name}: symlink {link_path} -> {skill_src}")
        else:
            resolved_skills_root.mkdir(parents=True, exist_ok=True)
            if link_path.is_symlink() or link_path.exists():
                if link_path.is_symlink():
                    link_path.unlink()
                else:
                    actions.append(f"[skip] {name}: {link_path} exists and is not a symlink")
                    continue
            os.symlink(skill_src, link_path)
            actions.append(f"{name}: linked {link_path} -> {skill_src}")

        if snippet_file is not None:
            status = upsert_managed_snippet(snippet_file, dry_run=dry_run)
            prefix = "[dry-run] " if dry_run else ""
            actions.append(f"{prefix}{name}: snippet {status} in {snippet_file}")

    if not actions:
        actions.append(f"no client config directories found under {home} (skill ready at {skill_src})")
    return actions


def run_skills_install_cli(
    *,
    source_dir: Path | None = None,
    dry_run: bool = False,
    home_dir: Path | None = None,
) -> int:
    try:
        actions = install_skills(home_dir=home_dir, source_dir=source_dir, dry_run=dry_run)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    for line in actions:
        print(line)
    return 0
