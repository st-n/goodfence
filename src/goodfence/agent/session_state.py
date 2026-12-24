"""Private Stop session counters, cycle attribution and repository re-arms."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any

from goodfence.agent.safeio import ensure_state_dir_identity, mutate_private_state

MAX_IDENTICAL_BLOCKS_PER_SESSION = 3
MAX_TOTAL_BLOCKS_PER_CYCLE = 6
R_MAX = 32
STOP_STATE_REL = "goodfence-hook-state.json"
_MAX_STATE = 1024**2


def _strict_json(raw):
    def unique(pairs):
        result = dict(pairs)
        if len(pairs) != len(result):
            raise ValueError("duplicate JSON key")
        return result

    def invalid(value):
        raise ValueError("invalid JSON constant")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def _resolve_hook_state_target(toplevel: Path, _authority=None) -> tuple[Path, str, tuple[int, int]] | None:
    """The admin directory never supplies counters, even for primary worktrees."""
    repo_hash = hashlib.sha256(os.fsencode(toplevel)).hexdigest()
    state_root, identity = ensure_state_dir_identity("hook-state", repo_hash, repo=toplevel)
    return state_root, STOP_STATE_REL, identity


def _mutate_session(
    state_target: tuple[Path, str, tuple[int, int]] | None, session_id: str, fn: Callable[[dict[str, Any]], bool],
    *, deadline: float, after_commit: Callable[[], None] | None = None,
) -> bool:
    if state_target is None:
        raise OSError("session state unavailable")
    state_root, _, identity = state_target
    name = hashlib.sha256(session_id.encode()).hexdigest() + ".json"

    def _update(existing):
        sess = {} if existing is None else _strict_json(existing)
        if not isinstance(sess, dict):
            raise ValueError("invalid session state")
        total = 0
        for key, value in sess.items():
            if key == "impact" and isinstance(value, list) and len(value) == 2 and all(isinstance(v, str) for v in value):
                continue
            if type(value) is not int or value <= 0 or not (key.startswith("block:") or key == "total_blocks"):
                raise ValueError("invalid session counter")
            if key.startswith("block:"):
                total += value
        if total != sess.get("total_blocks", 0):
            raise ValueError("inconsistent session counters")
        return json.dumps(sess, sort_keys=True) + "\n" if fn(sess) else existing

    mutate_private_state(state_root, name, identity, _update, deadline=deadline, max_bytes=_MAX_STATE,
                         after_commit=after_commit)
    return True


def _rearm(repo: Path, deadline: float, *, fresh: bool, clean: bool = False) -> None:
    """Called under the repository session-directory flock, before publishing a new cycle."""
    root, identity = ensure_state_dir_identity("hook-rearms", repo=repo)
    name = hashlib.sha256(os.fsencode(repo)).hexdigest() + ".json"
    exhausted = False

    def transition(raw):
        nonlocal exhausted
        state = {"schema": 1, "rearms": 0} if raw is None else _strict_json(raw)
        if (not isinstance(state, dict) or set(state) != {"schema", "rearms"}
                or type(state["schema"]) is not int or state["schema"] != 1
                or type(state["rearms"]) is not int or not 0 <= state["rearms"] <= R_MAX + 1):
            raise ValueError("invalid Stop re-arm state")
        if time.monotonic() >= deadline:
            raise TimeoutError("Stop deadline exceeded")
        count = 0 if clean else min(state["rearms"] + int(fresh), R_MAX + 1)
        exhausted = count > R_MAX
        return json.dumps({"schema": 1, "rearms": count}, separators=(",", ":")) + "\n"

    mutate_private_state(root, name, identity, transition, deadline=deadline, max_bytes=1024)
    if exhausted:
        raise ValueError("Stop re-arm limit reached")


def _record_block_counts(
    state_target: tuple[Path, str, tuple[int, int]] | None, session_id: str, digest: str,
    *, reset_cycle: bool, deadline: float, repo: Path | None, seed: list | None = None,
) -> tuple[int, int, bool]:
    """Atomically updates per-cycle identical-digest and total block counters; returns `(digest_count, total_count, persisted_ok)`."""
    digest_count = total_count = 1

    def _step(sess: dict[str, Any]) -> bool:
        nonlocal digest_count, total_count
        if reset_cycle:
            sess.clear()
        dkey = f"block:{digest}"
        digest_count = sess.get(dkey, 0) + 1
        total_count = sess.get("total_blocks", 0) + 1
        if repo is not None:
            _rearm(repo, deadline, fresh=reset_cycle or total_count == 1)
        sess[dkey] = digest_count
        sess["total_blocks"] = total_count
        if digest_count > MAX_IDENTICAL_BLOCKS_PER_SESSION or total_count > MAX_TOTAL_BLOCKS_PER_CYCLE:
            sess.pop("impact", None)  # A terminal halt ends the cycle without a pairable denial.
        elif seed:
            sess.setdefault("impact", seed)  # Only an actual denial seeds the first attribution of a cycle.
        return True

    persisted = _mutate_session(state_target, session_id, _step, deadline=deadline)
    return (digest_count, total_count, True) if persisted else (1, 1, False)


def _reset_session_state(
    state_target: tuple[Path, str, tuple[int, int]] | None, session_id: str, *, deadline: float, repo: Path | None,
) -> Any:
    """Clear a counted cycle once and return its attribution, if any."""
    taken: list[Any] = []

    def _take(sess: dict[str, Any]) -> bool:
        if not sess:
            return False
        if sess.get("total_blocks"):
            taken.append(sess.get("impact"))
        sess.clear()
        return True

    def reset_rearms():
        if repo is not None:
            _rearm(repo, deadline, fresh=False, clean=True)

    ok = _mutate_session(state_target, session_id, _take, deadline=deadline, after_commit=reset_rearms)
    return taken[0] if ok and taken else None
