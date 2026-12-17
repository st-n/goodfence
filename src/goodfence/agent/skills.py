"""Agent skill installer and locked managed routing snippet manager (`goodfence skills install`)."""

from __future__ import annotations

import importlib.resources
import os
import re
import secrets
import stat
import sys
from pathlib import Path

from goodfence import __version__
from goodfence.agent.next_steps import print_next_steps
from goodfence.sarif import safe_display_text
from goodfence.agent.safeio import (
    UnsafePathError,
    locked_path,
    open_home_directory,
    resolve_owner_safe_path,
    safe_read_home_file,
    safe_rmw_home_file,
    safe_write_output_file,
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
        safe_read_home_file(cand / "SKILL.md", follow_leaf=False)
        return cand

    dest_dir = home_dir / ".config" / "goodfence" / "skills" / __version__
    skill_text = read_bundled_skill_text()
    if not dry_run:
        safe_write_output_file(dest_dir / "SKILL.md", skill_text, mode=0o644)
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
        try:
            existing = safe_read_home_file(file_path).decode("utf-8")
        except FileNotFoundError:
            existing = ""
        _, action = _apply_managed_snippet(existing)
        return action

    action_holder = ["unchanged"]

    def _transform(existing: str) -> str:
        updated, action = _apply_managed_snippet(existing)
        action_holder[0] = action
        return updated

    safe_rmw_home_file(file_path, _transform, default_mode=0o644)
    return action_holder[0]


def _link_status(fd: int, directory: Path, source: Path, managed: Path, *, dry_run: bool) -> str:
    name = "goodfence"
    try:
        entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        if not dry_run:
            try:
                os.symlink(source, name, dir_fd=fd)
            except FileExistsError:
                return "unrelated entry preserved"
        return "linked"
    if not stat.S_ISLNK(entry.st_mode) or entry.st_uid != os.geteuid():
        return "unrelated entry preserved"
    target = Path(os.path.abspath(directory / os.readlink(name, dir_fd=fd)))
    if target == source:
        return "already linked"
    if target.parent != managed or re.fullmatch(r"[0-9]+(?:\.[0-9]+)+(?:[a-z]+[0-9]+)?", target.name) is None:
        return "unrelated entry preserved"
    if not dry_run:
        tmp = f".goodfence.{secrets.token_hex(8)}.tmp"
        os.symlink(source, tmp, dir_fd=fd)
        try:
            os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        finally:
            try:
                os.unlink(tmp, dir_fd=fd)
            except FileNotFoundError:
                pass
    return "updated link"


def install_skills(
    *,
    home_dir: Path | None = None,
    source_dir: Path | None = None,
    dry_run: bool = False,
) -> list[str]:
    """Copies bundled skill to `~/.config/goodfence/skills/<version>/`, links into client roots, and upserts snippets."""
    home = (home_dir or Path.home()).resolve()
    skill_src = materialize_skill_dir(home, explicit_source=source_dir, dry_run=dry_run)
    managed = resolve_owner_safe_path(home / ".config" / "goodfence" / "skills")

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

        try:
            with open_home_directory(skills_root, create=not dry_run) as (directory, fd):
                if dry_run:
                    status = _link_status(fd, directory, skill_src, managed, dry_run=True)
                else:
                    with locked_path(f"skill-link:{directory / 'goodfence'}"):
                        status = _link_status(fd, directory, skill_src, managed, dry_run=False)
        except FileNotFoundError:
            if not dry_run:
                raise
            directory, status = skills_root, "linked"
        link_path = directory / "goodfence"
        if status == "unrelated entry preserved":
            actions.append(f"[skip] {name}: {status} at {link_path}")
            continue
        prefix = "[dry-run] " if dry_run else ""
        actions.append(f"{prefix}{name}: {status} {link_path} -> {skill_src}")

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
        print(f"ERROR: {safe_display_text(str(exc))}", file=sys.stderr)
        return 2
    for line in actions:
        print(safe_display_text(line))
    if not dry_run:
        print_next_steps()
    return 0
