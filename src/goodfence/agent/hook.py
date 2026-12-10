"""Agent `Stop` hook state machine and per-worktree `pre-push` hook (`goodfence hook`)."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from goodfence.agent.attach import MARKER_REL
from goodfence.agent.launch import run_goodfence_subprocess
from goodfence.agent.safeio import (
    UnsafePathError,
    ensure_state_dir,
    safe_rmw_repo_file,
    validate_git_admin_paths,
)
from goodfence.baseline import BASELINE_REL
from goodfence.config import load_config
from goodfence.git_io import read_git_file, resolve_commit, resolve_git_toplevel, resolve_target_ref

DEFAULT_STOP_TIMEOUT_S = 20
MAX_IDENTICAL_BLOCKS_PER_SESSION = 3
MAX_TOTAL_BLOCKS_PER_CYCLE = 6
STOP_STATE_REL = "goodfence-hook-state.json"


def _read_hook_payload() -> tuple[dict[str, Any], bool]:
    """Reads optional JSON hook payload from stdin; returns `(payload_dict, malformed_json)`."""
    if sys.stdin is None or sys.stdin.isatty():
        return {}, False
    try:
        raw = sys.stdin.read()
    except OSError:
        return {}, True
    if not raw.strip():
        return {}, False
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {}, True
    if not isinstance(data, dict):
        return {}, True
    return data, False


def _check_worktree_attachment(toplevel: Path) -> tuple[bool, Path | None, str | None]:
    """Determines attachment independently of admin-path validation and distinguishes lookup errors from absence.

    Returns `(is_attached, safe_state_git_dir, lookup_error)`.
    """
    state_git_dir: Path | None = None
    try:
        admin = validate_git_admin_paths(toplevel)
        state_git_dir = admin.worktree_git_dir
    except UnsafePathError:
        state_git_dir = None

    if state_git_dir is not None:
        marker = state_git_dir / MARKER_REL
        if marker.is_file() and not marker.is_symlink():
            return True, state_git_dir, None

    bl_local = toplevel / BASELINE_REL
    if bl_local.is_symlink() or bl_local.is_file():
        return True, state_git_dir, None

    head_bl, head_err = read_git_file(toplevel, "HEAD", BASELINE_REL)
    if head_bl is not None:
        return True, state_git_dir, None
    if head_err is not None:
        head_oid, _ = resolve_commit(toplevel, "HEAD")
        if head_oid is not None:
            return True, state_git_dir, head_err

    cfg, cfg_err = load_config(toplevel)
    if cfg_err is not None:
        return True, state_git_dir, cfg_err
    cfg_target = cfg.target if cfg is not None else None
    target_ref, _ = resolve_target_ref(toplevel, config_target=cfg_target)
    if target_ref:
        tgt_bl, tgt_err = read_git_file(toplevel, target_ref, BASELINE_REL)
        if tgt_bl is not None:
            return True, state_git_dir, None
        if tgt_err is not None and (cfg_target is not None or resolve_commit(toplevel, target_ref)[0] is not None):
            return True, state_git_dir, tgt_err
    return False, state_git_dir, None


def is_worktree_attached(toplevel: Path) -> bool:
    """Returns True if this worktree has a marker, local baseline, tracked baseline at HEAD/target, or attachment error."""
    attached, _, err = _check_worktree_attachment(toplevel)
    return attached or err is not None


def _session_key(data: dict[str, Any]) -> str:
    for field in ("session_id", "transcript_path"):
        val = data.get(field)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return "default"


def _findings_digest(hard_fails: list[dict[str, Any]]) -> str:
    canon = sorted(
        (
            str(f.get("rule", "")),
            str(f.get("file", "")),
            int(f.get("line", 1)),
            str(f.get("symbol", "")),
            str(f.get("actual", "")),
        )
        for f in hard_fails
    )
    return hashlib.sha256(json.dumps(canon, separators=(",", ":")).encode("utf-8")).hexdigest()[:16]


def _resolve_hook_state_target(toplevel: Path, state_git_dir: Path | None) -> tuple[Path, str] | None:
    """Returns `(root_dir, rel_path)` for hook state, falling back to `0700` external state dir when git dir is unsafe."""
    if state_git_dir is not None:
        return state_git_dir, STOP_STATE_REL
    repo_hash = hashlib.sha256(str(toplevel.resolve()).encode("utf-8")).hexdigest()
    try:
        return ensure_state_dir("hook-state", repo_hash), STOP_STATE_REL
    except (UnsafePathError, OSError):
        return None


def _load_state_doc(existing: str) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        doc = json.loads(existing) if existing.strip() else {}
        if not isinstance(doc, dict):
            doc = {}
    except json.JSONDecodeError:
        doc = {}
    sessions = doc.get("sessions")
    if not isinstance(sessions, dict):
        sessions = {}
        doc["sessions"] = sessions
    return doc, sessions


def _trim_sessions(sessions: dict[str, Any], keep_id: str) -> None:
    if len(sessions) > 64:
        for old_k in list(sessions.keys())[:-64]:
            if old_k != keep_id:
                sessions.pop(old_k, None)


def _clear_cycle_keys(sess: dict[str, Any]) -> bool:
    """Clears per-turn block and infra-error counters from `sess`; returns True if any key was removed."""
    removed = False
    for k in [k for k in sess if k.startswith("block:") or k in ("total_blocks", "infra-error")]:
        sess.pop(k, None)
        removed = True
    return removed


def _mutate_session(
    state_target: tuple[Path, str] | None,
    session_id: str,
    fn: Callable[[dict[str, Any]], bool],
    *,
    create: bool = True,
) -> bool:
    """Atomically loads, mutates `sessions[session_id]` via `fn`, trims, and persists hook state."""
    if state_target is None:
        return False
    state_root, state_rel = state_target
    if not create and not (state_root / state_rel).is_file():
        return False

    def _update(existing: str) -> str:
        doc, sessions = _load_state_doc(existing)
        sess = sessions.get(session_id)
        if not isinstance(sess, dict):
            if not create:
                return existing
            sess = {}
            sessions[session_id] = sess
        if not fn(sess):
            return existing
        if not sess:
            sessions.pop(session_id, None)
        else:
            _trim_sessions(sessions, session_id)
        return json.dumps(doc, indent=2, sort_keys=True) + "\n"

    try:
        safe_rmw_repo_file(state_root, state_rel, _update)
    except (UnsafePathError, OSError):
        return False
    return True


def _increment_state_counter(
    state_target: tuple[Path, str] | None,
    session_id: str,
    key: str,
    *,
    reset_cycle: bool = False,
) -> tuple[int, bool]:
    """Atomically increments `(session_id, key)` counter; returns `(new_count, persisted_ok)`."""
    new_count = 1

    def _step(sess: dict[str, Any]) -> bool:
        nonlocal new_count
        if reset_cycle:
            _clear_cycle_keys(sess)
        cur = sess.get(key, 0)
        new_count = (cur if isinstance(cur, int) else 0) + 1
        sess[key] = new_count
        return True

    persisted = _mutate_session(state_target, session_id, _step, create=True)
    return (new_count if persisted else 1), persisted


def _record_block_counts(
    state_target: tuple[Path, str] | None,
    session_id: str,
    digest: str,
    *,
    reset_cycle: bool,
) -> tuple[int, int, bool]:
    """Atomically updates per-cycle identical-digest and total block counters; returns `(digest_count, total_count, persisted_ok)`."""
    digest_count = 1
    total_count = 1

    def _step(sess: dict[str, Any]) -> bool:
        nonlocal digest_count, total_count
        if reset_cycle:
            _clear_cycle_keys(sess)
        dkey = f"block:{digest}"
        cur_d = sess.get(dkey, 0)
        cur_t = sess.get("total_blocks", 0)
        digest_count = (cur_d if isinstance(cur_d, int) else 0) + 1
        total_count = (cur_t if isinstance(cur_t, int) else 0) + 1
        sess[dkey] = digest_count
        sess["total_blocks"] = total_count
        return True

    persisted = _mutate_session(state_target, session_id, _step, create=True)
    return (digest_count, total_count, True) if persisted else (1, 1, False)


def _reset_session_state(state_target: tuple[Path, str] | None, session_id: str) -> None:
    """Clears `block:*`, `total_blocks`, and `infra-error` for `session_id` after a clean pass."""
    _mutate_session(state_target, session_id, _clear_cycle_keys, create=False)


def _extract_error_detail(proc: subprocess.CompletedProcess[str]) -> str:
    """Extracts the JSON `error` field from `goodfence check --json`, falling back to stderr or first non-brace line."""
    stdout = (proc.stdout or "").strip()
    if stdout:
        try:
            parsed = json.loads(stdout)
            if isinstance(parsed, dict):
                err_val = parsed.get("error")
                if isinstance(err_val, str) and err_val.strip():
                    return err_val.strip()
        except json.JSONDecodeError:
            pass
    for stream in (proc.stderr or "", stdout):
        for line in stream.splitlines():
            stripped = line.strip()
            if stripped and stripped not in ("{", "}", "[", "]"):
                return stripped
    return f"exit code {proc.returncode}"


def _block_once_for_error(
    state_target: tuple[Path, str] | None,
    session_id: str,
    message: str,
    *,
    stop_hook_active: bool = False,
    reset_cycle: bool = False,
) -> int:
    """Exits 2 once per turn/session on infrastructure/config error; falls back to `stop_hook_active` if state fails."""
    count, persisted = _increment_state_counter(
        state_target, session_id, "infra-error", reset_cycle=reset_cycle
    )
    if persisted:
        if count > 1:
            return 0
    elif stop_hook_active:
        return 0
    print(f"goodfence stop hook: {message}", file=sys.stderr)
    return 2


def run_hook_stop(
    *,
    repo: Path | None = None,
    timeout_s: int = DEFAULT_STOP_TIMEOUT_S,
    payload: dict[str, Any] | None = None,
    raw_stdin: str | None = None,
) -> int:
    """Executes the Stop hook state machine.

    Order:
    1. Resolve repo root via `git rev-parse --show-toplevel`.
    2. If not attached, exit 0 silently.
    3. Malformed stdin JSON -> exit 2 once, then 0.
    4. Run `goodfence check` BEFORE inspecting `stop_hook_active`:
       - rc == 0 -> exit 0.
       - rc == 1 -> exit 2 regardless of `stop_hook_active`, capped at 3 identical blocks per session.
       - timeout / rc == 2 / invalid output -> exit 2 once, then 0.
    """
    malformed_input = False
    if payload is not None:
        data = dict(payload)
    elif raw_stdin is not None:
        if not raw_stdin.strip():
            data = {}
        else:
            try:
                parsed = json.loads(raw_stdin)
                if isinstance(parsed, dict):
                    data = parsed
                else:
                    data, malformed_input = {}, True
            except json.JSONDecodeError:
                data, malformed_input = {}, True
    else:
        data, malformed_input = _read_hook_payload()

    probe = (repo or Path.cwd()).resolve()
    toplevel = resolve_git_toplevel(probe)
    if toplevel is None:
        return 0

    attached, state_git_dir, attach_err = _check_worktree_attachment(toplevel)
    if not attached and attach_err is None:
        return 0

    sess = _session_key(data)
    stop_hook_active = bool(data.get("stop_hook_active"))
    explicit_new_turn = data.get("stop_hook_active") is False
    state_target = _resolve_hook_state_target(toplevel, state_git_dir)

    def _err(msg: str, *, reset: bool = explicit_new_turn) -> int:
        return _block_once_for_error(state_target, sess, msg, stop_hook_active=stop_hook_active, reset_cycle=reset)

    if attach_err is not None:
        return _err(f"attachment lookup error: {attach_err}")
    if malformed_input:
        return _err("malformed hook JSON payload on stdin", reset=False)

    try:
        proc = run_goodfence_subprocess(["check", "--root", str(toplevel), "--json"], timeout_s=timeout_s)
    except subprocess.TimeoutExpired:
        return _err(f"`goodfence check` timed out after {timeout_s}s")
    except OSError as exc:
        return _err(f"failed to launch checker: {exc}")

    if proc.returncode not in (0, 1):
        return _err(f"checker configuration/git error: {_extract_error_detail(proc)}")

    try:
        result = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return _err("checker emitted invalid JSON output")

    if not isinstance(result, dict) or not isinstance(result.get("ok"), bool) or not isinstance(result.get("findings"), list):
        return _err("checker emitted malformed JSON schema")

    hard_fails = [f for f in result["findings"] if isinstance(f, dict) and f.get("severity") == "HARD FAIL"]
    if proc.returncode == 0:
        if not result["ok"] or hard_fails:
            return _err("checker exited 0 with inconsistent JSON findings")
        _reset_session_state(state_target, sess)
        return 0

    if not hard_fails:
        return _err("checker exited 1 without HARD FAIL findings")

    digest = _findings_digest(hard_fails)
    block_count, total_blocks, persisted = _record_block_counts(
        state_target, sess, digest, reset_cycle=not stop_hook_active
    )
    if not persisted:
        if stop_hook_active:
            print(
                "goodfence stop hook: state persistence unavailable; allowing stop on retry to avoid infinite loop",
                file=sys.stderr,
            )
            return 0
    elif block_count > MAX_IDENTICAL_BLOCKS_PER_SESSION:
        print(
            f"goodfence stop hook: identical HARD FAIL digest `{digest}` reached loop cap ({MAX_IDENTICAL_BLOCKS_PER_SESSION}); allowing stop",
            file=sys.stderr,
        )
        return 0
    elif total_blocks > MAX_TOTAL_BLOCKS_PER_CYCLE:
        print(
            f"goodfence stop hook: stop-cycle total block cap ({MAX_TOTAL_BLOCKS_PER_CYCLE}) reached; allowing stop",
            file=sys.stderr,
        )
        return 0

    lines = [
        f"goodfence stop hook: {len(hard_fails)} HARD FAIL(s) detected "
        f"(block {block_count}/{MAX_IDENTICAL_BLOCKS_PER_SESSION}):"
    ]
    for f in hard_fails[:17]:
        loc = f"{f.get('file', '?')}:{f.get('line', 1)}"
        lines.append(
            f"  - [{f.get('rule', '?')}] {loc} {f.get('symbol', '')}: {f.get('expected', '')} -> {f.get('actual', '')}"
        )
    if len(hard_fails) > 17:
        lines.append(f"  ... ({len(hard_fails) - 17} more; run `goodfence check` for full output)")
    print("\n".join(lines[:20]), file=sys.stderr)
    return 2


def run_hook_pre_push(*, repo: Path | None = None) -> int:
    """Shared `pre-push` hook handler: silently exits 0 on unattached worktrees, runs `check` on attached ones."""
    probe = (repo or Path.cwd()).resolve()
    toplevel = resolve_git_toplevel(probe)
    if toplevel is None:
        return 0
    attached, _, attach_err = _check_worktree_attachment(toplevel)
    if attach_err is not None:
        print(f"goodfence pre-push hook: attachment lookup error: {attach_err}", file=sys.stderr)
        return 2
    if not attached:
        return 0

    proc = run_goodfence_subprocess(["check", "--root", str(toplevel)])
    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    return proc.returncode
