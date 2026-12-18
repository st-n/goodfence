"""The short "what to do next" block printed to stderr after `attach` and `skills install`.

It never touches stdout, never writes state and says nothing in JSON modes, so scripted callers see no change.
The bundled `SKILL.md` carries the same guidance for agents that discard stderr.
"""

from __future__ import annotations

import sys

HOSTS = ("claude-code", "codex")
TITLE = "goodfence next steps"
STEPS = (
    ("Stop hook:", "goodfence hook stop-config --host <claude-code|codex>"),
    ("Pre-push gate:", "see `goodfence attach --help` (--pre-push)"),
    ("Local counts:", "goodfence impact --enable-local"),
)
LOCAL_NOTE = "optional, off by default, never uploaded; a person must run it in a terminal"
_LABEL = 16  # Width of the label column after a two-space indent.


def next_steps_text() -> str:
    lines = [TITLE, *(f"  {label:<{_LABEL}}{what}" for label, what in STEPS), " " * (2 + _LABEL) + LOCAL_NOTE]
    return "\n".join(lines) + "\n"


def printed_commands() -> list[list[str]]:
    """Every command the block mentions, with `<claude-code|codex>` expanded, as argv lists a docs check can parse."""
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
