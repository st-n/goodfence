"""Agent `Stop` hook state machine and per-worktree `pre-push` hook (`goodfence hook`)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import errno
import hashlib
import json
import os
import select
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from goodfence.agent.attach import MARKER_REL
from goodfence.agent.launch import run_goodfence_subprocess, subprocess_deadline
from goodfence.agent.safeio import (
    GitAdminPaths,
    UnsafePathError,
    ensure_state_dir_identity,
    safe_read_repo_file,
    safe_rmw_repo_file,
    validate_git_admin_paths,
)
from goodfence.baseline import BASELINE_REL
from goodfence.config import CONFIG_REL, parse_config
from goodfence.git_io import (
    discover_git_toplevel, git_revision_snapshot, read_git_file, resolve_commit, resolve_target_ref, run_git,
)
from goodfence.sarif import safe_display_text

DEFAULT_STOP_TIMEOUT_S = 20
MAX_IDENTICAL_BLOCKS_PER_SESSION = 3
MAX_TOTAL_BLOCKS_PER_CYCLE = 6
STOP_STATE_REL = "goodfence-hook-state.json"


_MAX_PAYLOAD = 1024**2
_MAX_STATE = 1024**2
_MAX_ERROR_DETAIL = 1024


def _read_stdin(deadline: float) -> bytes:
    if sys.stdin is None:
        return b""
    try:
        mode = os.fstat(0).st_mode
    except OSError as exc:
        if exc.errno == errno.EBADF:
            return b""
        raise
    if sys.stdin.isatty():
        return b""
    direct = stat.S_ISREG(mode) or stat.S_ISCHR(mode)
    end = deadline if direct else min(deadline, time.monotonic() + 2)
    raw = bytearray()
    while len(raw) <= _MAX_PAYLOAD:
        remaining = end - time.monotonic()
        if remaining <= 0 or (not direct and not select.select([0], [], [], remaining)[0]):
            raise TimeoutError("hook stdin deadline exceeded")
        chunk = os.read(0, min(65536, _MAX_PAYLOAD + 1 - len(raw)))
        if not chunk:
            break
        raw.extend(chunk)
    return bytes(raw)


def _parse_payload(raw: bytes | str) -> dict[str, Any]:
    if len(raw) > _MAX_PAYLOAD:
        raise ValueError("hook payload exceeds 1 MiB")
    data = json.loads(raw) if raw.strip() else {}
    if not isinstance(data, dict) or ("stop_hook_active" in data and type(data["stop_hook_active"]) is not bool):
        raise ValueError("invalid hook payload")
    return data


@git_revision_snapshot()
def _check_worktree_attachment(toplevel: Path) -> tuple[bool, GitAdminPaths | None, str | None]:
    try:
        admin = validate_git_admin_paths(toplevel)
    except UnsafePathError:
        admin = None
    else:
        try:
            safe_read_repo_file(admin.worktree_git_dir, MARKER_REL, root_identity=admin.identity)
        except FileNotFoundError:
            pass
        except OSError as exc:
            return True, admin, str(exc)
        else:
            return True, admin, None

    if os.path.lexists(toplevel / BASELINE_REL):
        return True, admin, None

    head, err = resolve_commit(toplevel, "HEAD")
    if head is not None:
        baseline, err = read_git_file(toplevel, head, BASELINE_REL)
        if baseline is not None or err is not None:
            return True, admin, err
    else:
        # An unborn symbolic HEAD is compatible with an unattached repository.
        rc, ref, _ = run_git(toplevel, ["symbolic-ref", "-q", "HEAD"])
        if rc != 0 or run_git(toplevel, ["show-ref", "--verify", "--quiet", ref.removesuffix("\n")])[0] != 1:
            return True, admin, err

    try:
        cfg_raw = safe_read_repo_file(toplevel, CONFIG_REL)
    except FileNotFoundError:
        target = None
    except OSError as exc:
        return True, admin, str(exc)
    else:
        try:
            cfg, err = parse_config(cfg_raw.decode("utf-8"))
        except ValueError as exc:
            return True, admin, str(exc)
        if cfg is None:
            return True, admin, err or "invalid config"
        target = cfg.target
    target_ref, _ = resolve_target_ref(toplevel, config_target=target)
    if target_ref:
        tip, err = resolve_commit(toplevel, target_ref)
        if tip is None:
            return True, admin, err
        if tip != head:
            baseline, err = read_git_file(toplevel, tip, BASELINE_REL)
            if baseline is not None or err is not None:
                return True, admin, err
    return False, admin, None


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


def _resolve_hook_state_target(toplevel: Path, admin: GitAdminPaths | None) -> tuple[Path, str, tuple[int, int]] | None:
    """Use the validated admin directory or an owner-private external state directory."""
    if admin is not None:
        return admin.worktree_git_dir, STOP_STATE_REL, admin.identity
    repo_hash = hashlib.sha256(os.fsencode(toplevel)).hexdigest()
    try:
        state_root, identity = ensure_state_dir_identity("hook-state", repo_hash, repo=toplevel)
        return state_root, STOP_STATE_REL, identity
    except (UnsafePathError, OSError):
        return None


def _load_state_doc(existing: str) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        doc = json.loads(existing) if existing.strip() else {}
        if not isinstance(doc, dict):
            doc = {}
    except (ValueError, RecursionError):
        doc = {}
    sessions = doc.get("sessions")
    if not isinstance(sessions, dict):
        sessions = {}
        doc["sessions"] = sessions
    return doc, sessions


def _clear_cycle_keys(sess: dict[str, Any]) -> bool:
    """Clears per-turn block and infra-error counters from `sess`; returns True if any key was removed."""
    removed = False
    for k in [k for k in sess if k.startswith("block:") or k in ("total_blocks", "infra-error")]:
        sess.pop(k, None)
        removed = True
    return removed


def _mutate_session(
    state_target: tuple[Path, str, tuple[int, int]] | None,
    session_id: str,
    fn: Callable[[dict[str, Any]], bool],
    *,
    create: bool = True,
    deadline: float,
    repo: Path,
) -> bool:
    """Atomically loads, mutates `sessions[session_id]` via `fn`, trims, and persists hook state."""
    if state_target is None:
        return False
    state_root, state_rel, identity = state_target
    if not create and not (state_root / state_rel).is_file():
        return False

    def _update(existing: str) -> str:
        doc, sessions = _load_state_doc(existing)
        sess = sessions.get(session_id)
        if not isinstance(sess, dict):
            if not create:
                return existing
            sess = {}
        if not fn(sess) and not sess:
            return existing
        sessions.pop(session_id, None)
        if sess:
            sessions[session_id] = sess
        if len(sessions) > 64:
            for old_id in list(sessions)[:-64]:
                del sessions[old_id]
        return json.dumps(doc, indent=2, sort_keys=False) + "\n"

    try:
        safe_rmw_repo_file(state_root, state_rel, _update, deadline=deadline, max_bytes=_MAX_STATE,
                           default_mode=0o600, enforce_mode=True, repo=repo, root_identity=identity,
                           lock_parent=True)
    except (OSError, ValueError, RecursionError):
        return False
    return True


def _increment_state_counter(
    state_target: tuple[Path, str, tuple[int, int]] | None,
    session_id: str,
    key: str,
    *,
    reset_cycle: bool = False,
    deadline: float,
    repo: Path,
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

    persisted = _mutate_session(state_target, session_id, _step, deadline=deadline, repo=repo)
    return (new_count if persisted else 1), persisted


def _record_block_counts(
    state_target: tuple[Path, str, tuple[int, int]] | None,
    session_id: str,
    digest: str,
    *,
    reset_cycle: bool,
    deadline: float,
    repo: Path,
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

    persisted = _mutate_session(state_target, session_id, _step, deadline=deadline, repo=repo)
    return (digest_count, total_count, True) if persisted else (1, 1, False)


def _reset_session_state(state_target: tuple[Path, str, tuple[int, int]] | None, session_id: str, *, deadline: float, repo: Path) -> None:
    """Clears `block:*`, `total_blocks`, and `infra-error` for `session_id` after a clean pass."""
    _mutate_session(state_target, session_id, _clear_cycle_keys, create=False, deadline=deadline, repo=repo)


def _extract_error_detail(stderr: str, *, stdout: str = "") -> str:
    """Extracts the JSON `error` field from `goodfence check --json`, falling back to stderr or first non-brace line."""
    stdout = stdout.strip()
    if stdout:
        try:
            parsed = json.loads(stdout)
            if isinstance(parsed, dict):
                err_val = parsed.get("error")
                if isinstance(err_val, str) and err_val.strip():
                    return err_val.strip()[:_MAX_ERROR_DETAIL]
        except (ValueError, RecursionError):
            pass
    for stream in (stderr, stdout):
        lines = [line.strip() for line in stream.splitlines() if line.strip() and line.strip() not in ("{", "}", "[", "]")]
        if lines:
            return lines[-1][:_MAX_ERROR_DETAIL]
    return ""


def _block_once_for_error(
    state_target: tuple[Path, str, tuple[int, int]] | None,
    session_id: str,
    message: str,
    *,
    explicit_new_turn: bool,
    reset_cycle: bool,
    deadline: float,
    repo: Path,
) -> int:
    """Exits 2 once per turn/session on infrastructure/config error; falls back to `stop_hook_active` if state fails."""
    count, persisted = _increment_state_counter(
        state_target, session_id, "infra-error", reset_cycle=reset_cycle, deadline=deadline, repo=repo,
    )
    if persisted:
        if count > 1:
            return 0
    elif not explicit_new_turn:
        print(f"goodfence stop hook: state persistence unavailable; {safe_display_text(message)}", file=sys.stderr)
        return 0
    print(f"goodfence stop hook: {safe_display_text(message)}", file=sys.stderr)
    return 2


@contextmanager
def _hook_signal_handlers() -> Iterator[None]:
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def exit_on_signal(sig: int, _frame: Any) -> None:
        raise SystemExit(128 + sig)

    handlers = {}
    try:
        for sig in (signal.SIGTERM, signal.SIGHUP):
            previous = signal.getsignal(sig)
            if previous != signal.SIG_IGN:
                handlers[sig] = previous
                signal.signal(sig, exit_on_signal)
        yield
    finally:
        for sig, previous in handlers.items():
            signal.signal(sig, previous)


def run_hook_stop(
    *,
    repo: Path | None = None,
    timeout_s: int = DEFAULT_STOP_TIMEOUT_S,
    payload: dict[str, Any] | None = None,
    raw_stdin: str | None = None,
) -> int:
    """Run attachment discovery, input, checker and state updates under one deadline."""
    with _hook_signal_handlers(), subprocess_deadline(timeout_s) as deadline:
        return _stop((repo or Path.cwd()).absolute(), deadline, timeout_s, payload, raw_stdin)


def _stop(probe: Path, deadline: float, timeout_s: float, payload: dict[str, Any] | None, raw_stdin: str | None) -> int:
    toplevel, discovery_error = discover_git_toplevel(probe)
    if toplevel is None:
        if discovery_error:
            print(f"goodfence stop hook: {safe_display_text(discovery_error)}", file=sys.stderr)
        return 0
    attached, admin, attach_err = _check_worktree_attachment(toplevel)
    if not attached and attach_err is None:
        return 0

    malformed_input = False
    try:
        data = payload if payload is not None else _parse_payload(raw_stdin if raw_stdin is not None else _read_stdin(deadline))
        if "stop_hook_active" in data and type(data["stop_hook_active"]) is not bool:
            raise ValueError("invalid stop_hook_active")
    except (OSError, ValueError, RecursionError):
        data, malformed_input = {}, True
    sess = _session_key(data)
    explicit_new_turn = data.get("stop_hook_active") is False
    state_target = _resolve_hook_state_target(toplevel, admin)

    def _err(msg: str, *, reset: bool = explicit_new_turn) -> int:
        return _block_once_for_error(state_target, sess, msg, explicit_new_turn=explicit_new_turn,
                                     reset_cycle=reset, deadline=deadline, repo=toplevel)

    if attach_err is not None:
        return _err(f"attachment lookup error: {attach_err}")
    if malformed_input:
        return _err("malformed hook JSON payload on stdin", reset=False)

    remaining = deadline - time.monotonic()
    checker_timeout = max(0.5, remaining - min(1.0, remaining * 0.1))
    try:
        proc = run_goodfence_subprocess(["check", "--root", str(toplevel), "--json"], timeout_s=checker_timeout)
    except subprocess.TimeoutExpired:
        return _err(f"`goodfence check` timed out after {timeout_s}s")
    except OSError as exc:
        return _err(f"failed to launch checker: {exc}")

    if proc.returncode not in (0, 1):
        detail = _extract_error_detail(proc.stderr, stdout=proc.stdout) or f"exit code {proc.returncode}"
        return _err(f"checker configuration/git error: {detail}")

    try:
        result = json.loads(proc.stdout)
    except (ValueError, RecursionError):
        detail = _extract_error_detail(proc.stderr) if proc.returncode == 1 else ""
        return _err(f"checker emitted invalid JSON output: {detail}" if detail else "checker emitted invalid JSON output")

    if not isinstance(result, dict) or not isinstance(result.get("ok"), bool) or not isinstance(result.get("findings"), list):
        return _err("checker emitted malformed JSON schema")

    hard_fails = [f for f in result["findings"] if isinstance(f, dict) and f.get("severity") == "HARD FAIL"]
    if proc.returncode == 0:
        if not result["ok"] or hard_fails:
            return _err("checker exited 0 with inconsistent JSON findings")
        _reset_session_state(state_target, sess, deadline=deadline, repo=toplevel)
        return 0

    if result["ok"] or not hard_fails:
        return _err("checker exited 1 with inconsistent HARD FAIL findings")

    try:
        digest = _findings_digest(hard_fails)
    except (TypeError, ValueError, RecursionError):
        return _err("checker emitted malformed findings")
    block_count, total_blocks, persisted = _record_block_counts(
        state_target, sess, digest, reset_cycle=explicit_new_turn, deadline=deadline, repo=toplevel,
    )
    if not persisted and not explicit_new_turn:
        print("goodfence stop hook: state persistence unavailable; allowing stop", file=sys.stderr)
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
        lines.append(safe_display_text(
            f"  - [{f.get('rule', '?')}] {loc} {f.get('symbol', '')}: {f.get('expected', '')} -> {f.get('actual', '')}"
        ))
    if len(hard_fails) > 17:
        lines.append(f"  ... ({len(hard_fails) - 17} more; run `goodfence check` for full output)")
    print("\n".join(lines[:20]), file=sys.stderr)
    return 2


@subprocess_deadline(120)
def run_hook_pre_push(*, repo: Path | None = None) -> int:
    """Check only the current worktree. A failed attachment lookup blocks the push."""
    with _hook_signal_handlers():
        toplevel, err = discover_git_toplevel((repo or Path.cwd()).absolute())
        if toplevel is not None:
            attached, _, err = _check_worktree_attachment(toplevel)
        else:
            attached = False
        if err is not None:
            print(f"goodfence pre-push hook: attachment lookup error: {safe_display_text(err)}", file=sys.stderr)
            return 2
        if not attached or toplevel is None:
            return 0
        try:
            proc = run_goodfence_subprocess(["check", "--root", str(toplevel)], timeout_s=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"goodfence pre-push hook: {safe_display_text(str(exc))}", file=sys.stderr)
            return 2
        for stream, output in ((sys.stdout, proc.stdout), (sys.stderr, proc.stderr)):
            stream.write("\n".join(map(safe_display_text, output.split("\n"))))
        return proc.returncode
