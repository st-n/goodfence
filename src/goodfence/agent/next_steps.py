"""Owner guidance for Stop policy mismatches and the next steps after attach or skills install.

The next-steps block never touches stdout, never writes state and says nothing in JSON modes, so scripted callers see no change.
The bundled `SKILL.md` carries the same guidance for agents that discard stderr.
"""

from __future__ import annotations

import sys
from pathlib import Path

from goodfence.terminal import safe_display_text

HOSTS = ("claude-code", "codex", "antigravity")
TITLE = "goodfence next steps"
STEPS = (
    ("Stop hook:", "goodfence hook stop-config --host <claude-code|codex|antigravity>"),
    ("Pre-push gate:", "see `goodfence attach --help` (--pre-push)"),
    ("Local counts:", "goodfence impact --enable-local"),
)
LOCAL_NOTE = "optional, off by default, never uploaded; a person must run it in a terminal"
_LABEL = 16  # Width of the label column after a two-space indent.


def _display_name(name: str) -> str:
    """Keep each field within 96 displayed characters, including complete escapes."""
    parts = []
    remaining = 93
    for char in name:
        piece = safe_display_text(char)
        if len(piece) > remaining:
            parts.append("...")
            break
        parts.append(piece)
        remaining -= len(piece)
    return "".join(parts)


def policy_mixed(repo: Path, head: str, target: str, tip: str, via_origin_head: bool) -> str:
    name = _display_name(repo.name or str(repo))
    ref = _display_name(target.removeprefix("refs/remotes/"))
    hint = "Check the target and pull or rebase to sync policy."
    if via_origin_head:
        ref = f"origin/HEAD -> {ref}"
        hint = "Pull or rebase, or run 'git remote set-head origin -a' if the default branch moved."
    return (f"goodfence-policy-mixed: repository policy is out of sync in {name} "
            f"(HEAD {head[:12]} .goodfence/ differs from {ref} {tip[:12]}). {hint}")


def next_steps_text() -> str:
    lines = [TITLE, *(f"  {label:<{_LABEL}}{what}" for label, what in STEPS), " " * (2 + _LABEL) + LOCAL_NOTE]
    return "\n".join(lines) + "\n"


def printed_commands() -> list[list[str]]:
    """Every command the block mentions, with `<claude-code|codex|antigravity>` expanded, as argv lists a docs check can parse."""
    commands = [["goodfence", "hook", "stop-config", "--host", host] for host in HOSTS]
    return [*commands, ["goodfence", "attach", "--help"], ["goodfence", "impact", "--enable-local"]]


def print_next_steps(*, json_mode: bool = False) -> None:
    """Write the block to stderr unless a JSON mode is active. Output problems never fail the caller."""
    if json_mode:
        return
    try:
        sys.stderr.write(next_steps_text())
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def with_next_steps(rc: int, *, json_mode: bool = False) -> int:
    """Pass `rc` through, adding the block only after a success."""
    if rc == 0:
        print_next_steps(json_mode=json_mode)
    return rc
