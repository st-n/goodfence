"""Agent `Stop` hook state machine (`goodfence hook`)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import hashlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from goodfence.agent.attach import MARKER_REL
from goodfence.agent.hosts import DEFAULT_STOP_TIMEOUT_S, HOST_BY_ID, TRANSPORT_HOST_IDS
from goodfence.agent.launch import run_goodfence_subprocess, subprocess_deadline
from goodfence.agent.next_steps import policy_mixed
from goodfence.agent.prepush_refs import stop_target_label
from goodfence.agent.safeio import (
    UnsafePathError, ensure_state_dir_identity, is_separate_gitfile, mutate_private_state,
    read_stdin_bounded as _read_stdin, safe_read_repo_file, validate_git_admin_paths,
)
from goodfence.baseline import BASELINE_REL
from goodfence.config import CONFIG_REL, parse_config
from goodfence.git_io import (
    discover_git_toplevel, git_revision_snapshot, read_git_file, resolve_commit, resolve_target_ref, run_git,
)
from goodfence.policy_diff import (
    POLICY_FILES, _anchored_non_ci_target, _remote_team_target, load_policy_from_tree, read_worktree_policy_file,
)
from goodfence.terminal import print_stderr, safe_display_text

MAX_IDENTICAL_BLOCKS_PER_SESSION = 3
MAX_TOTAL_BLOCKS_PER_CYCLE = 6
R_MAX = 32
STOP_STATE_REL = "goodfence-hook-state.json"


_MAX_PAYLOAD = 1024**2
_MAX_STATE = 1024**2
_MAX_ERROR_DETAIL = 1024
_MAX_RECORD = 4096


def _strict_json(raw):
    def unique(pairs):
        result = dict(pairs)
        if len(pairs) != len(result):
            raise ValueError("duplicate JSON key")
        return result

    def invalid(value):
        raise ValueError("invalid JSON constant")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def _parse_payload(raw: bytes | str) -> dict[str, Any]:
    if len(raw) > _MAX_PAYLOAD:
        raise ValueError("hook payload exceeds 1 MiB")
    # Strict UTF-8 like the native engine: `json.loads` would otherwise auto-detect UTF-16/32 bytes.
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    data = _strict_json(text) if text.strip() else {}
    if not isinstance(data, dict) or ("stop_hook_active" in data and type(data["stop_hook_active"]) is not bool):
        raise ValueError("invalid hook payload")
    json.dumps(data, ensure_ascii=False).encode("utf-8")  # A lone surrogate escape is not Unicode text.
    return data


@git_revision_snapshot()
def _check_worktree_attachment(toplevel: Path):
    """Stop takes a policy snapshot."""
    attached, team_target, error = _attachment(toplevel)
    return attached, (lambda: _team_authority(toplevel, team_target)) if attached and not error else None, error


def _attachment(toplevel: Path) -> tuple[bool, str | None, str | None]:
    try:
        admin = validate_git_admin_paths(toplevel)
    except UnsafePathError as exc:
        if not is_separate_gitfile(toplevel):
            return True, None, str(exc)
    else:
        try:
            marker = safe_read_repo_file(admin.worktree_git_dir, MARKER_REL, root_identity=admin.identity)
            metadata = _strict_json(marker)
            if not isinstance(metadata, dict) or metadata.get("mode") not in ("local", "team"):
                return True, None, "invalid attachment marker"
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            return True, None, str(exc)
        else:
            if metadata["mode"] == "team":
                target = metadata.get("target")
                if not isinstance(target, str) or not target.strip():
                    return True, None, "missing team attachment target"
                return True, target.strip(), None
            return True, None, None

    if os.path.lexists(toplevel / BASELINE_REL):
        return True, None, None

    head, err = resolve_commit(toplevel, "HEAD")
    if head is not None:
        baseline, err = read_git_file(toplevel, head, BASELINE_REL)
        if baseline is not None or err is not None:
            return True, None, err
    else:
        # An unborn symbolic HEAD is compatible with an unattached repository.
        rc, ref, _ = run_git(toplevel, ["symbolic-ref", "-q", "HEAD"])
        if rc != 0 or run_git(toplevel, ["show-ref", "--verify", "--quiet", ref.removesuffix("\n")])[0] != 1:
            return True, None, err

    try:
        cfg, err = parse_config(safe_read_repo_file(toplevel, CONFIG_REL).decode("utf-8"))
    except FileNotFoundError:
        target = None
    except (OSError, ValueError) as exc:
        return True, None, str(exc)
    else:
        if cfg is None:
            return True, None, err or "invalid config"
        if cfg.mode == "team":
            return True, None, None
        target = cfg.target
    if _remote_team_target(toplevel, resolve_target_ref(toplevel)[0]):
        return True, None, None
    target_ref, _ = resolve_target_ref(toplevel, config_target=_anchored_non_ci_target(toplevel) or target)
    if target_ref:
        tip, err = resolve_commit(toplevel, target_ref)
        if tip is None:
            return True, None, err
        if tip != head:
            baseline, err = read_git_file(toplevel, tip, BASELINE_REL)
            if baseline is not None or err is not None:
                return True, None, err
    return False, None, None


def _session_key(data: dict[str, Any]) -> str:
    for field in ("session_id", "transcript_path"):
        val = data.get(field)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return "default"


def _findings_digest(hard_fails: list[dict[str, Any]]) -> str:
    canon = sorted((f["rule"], f["file"], f["line"], f["symbol"], f["actual"]) for f in hard_fails)
    return hashlib.sha256(json.dumps(canon, separators=(",", ":")).encode("utf-8")).hexdigest()[:16]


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


def _extract_error_detail(stderr: str, *, stdout: str = "") -> str:
    """Extracts the JSON `error` field from `goodfence check --json`, falling back to stderr or last non-brace line."""
    try:
        parsed = json.loads(stdout) if stdout else None
        detail = parsed.get("error") if isinstance(parsed, dict) else None
        if isinstance(detail, str) and detail.strip():
            return detail.strip()[:_MAX_ERROR_DETAIL]
    except (ValueError, RecursionError):
        pass
    for stream in (stderr, stdout):
        for line in reversed(stream.splitlines()):
            if line.strip() not in ("", "{", "}", "[", "]"):
                return line.strip()[:_MAX_ERROR_DETAIL]
    return ""


def _team_authority(repo, team_target=None):
    """Bind the index and live policy bytes to HEAD and the protected team target."""
    head, error = resolve_commit(repo, "HEAD")
    if not head:
        raise ValueError(error or "missing HEAD")
    policy, error = load_policy_from_tree(repo, head)
    if error or policy is None or policy.errors:
        raise ValueError(error or "invalid HEAD policy")
    team = policy.present and policy.config.mode == "team"
    configured = policy.config.target if team else None
    # Retain the checker's anchor even when the native default (e.g. a direct origin/HEAD) differs.
    anchor = _anchored_non_ci_target(repo)
    default, _ = resolve_target_ref(repo)
    remote = anchor if default == anchor else _remote_team_target(repo, default)
    downgrade = remote is not None and not team
    if team_target and not downgrade and (anchor != team_target or not team):
        raise ValueError("cannot bind team attachment to protected team policy")
    if not (team or remote or anchor):
        raw, _ = read_worktree_policy_file(repo, CONFIG_REL)
        live, error = parse_config(raw.decode()) if raw is not None else (None, None)
        if error or (live and live.mode == "team"):
            raise ValueError(error or "uncommitted team policy")
        ref, error = resolve_target_ref(repo, config_target=live.target if live else policy.config.target)
        if not ref or not resolve_commit(repo, ref)[0]:
            raise ValueError(error or "cannot resolve authority")
        return head, None, None

    def records(*args):
        rc, out, err = run_git(repo, [*args, "--", *POLICY_FILES])
        if rc or err or (out and not out.endswith("\0")):
            raise ValueError(err or "invalid policy listing")
        return out.split("\0")[:-1]

    committed = records("ls-tree", "-z", head)
    # Match native Stop's comparison order and bind the tips across the checker run.
    tips = []
    targets = [ref for ref in (configured, remote, anchor) if ref] or [default]
    for target in dict.fromkeys(targets):
        tip, error = resolve_commit(repo, target) if target else (None, "missing protected target")
        if not tip:
            raise ValueError(error or "cannot resolve authority")
        if downgrade or (tip not in tips and committed != records("ls-tree", "-z", tip)):
            ref, via_head = stop_target_label(repo, target, configured if target == configured else None, run_git)
            raise ValueError(policy_mixed(repo, head, ref, tip, via_head))
        tips.append(tip)
    expected = {}
    for row in committed:
        meta, path = row.split("\t")
        mode, kind, oid = meta.split()
        if mode not in ("100644", "100755") or kind != "blob":
            raise ValueError("invalid team policy mode")
        expected[path] = mode, oid
    index = records("ls-files", "--stage", "-z")
    if sorted(index) != sorted(f"{m} {oid} 0\t{p}" for p, (m, oid) in expected.items()):
        raise ValueError("team policy index drift")
    for path in POLICY_FILES:
        data, mode = read_worktree_policy_file(repo, path)
        wanted, oid = expected.get(path, (None, None))
        if mode != wanted:
            raise ValueError(f"team policy mode or presence changed at {path}")
        if oid:
            blob = f"blob {len(data)}\0".encode() + data
            if hashlib.new("sha1" if len(oid) == 40 else "sha256", blob).hexdigest() != oid:
                raise ValueError(f"team policy content changed at {path}")
    return head, tuple(tips), team_target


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


def run_hook_stop(**kwargs) -> int:
    """The gate has only two outcomes. No refusal can authorize a Stop."""
    return _supervise(**kwargs)[0]


def _emit(data: str, *, complete: bool = False) -> int:
    """Write one host record: 0, or 2 on any failed write. A halt is one write (a short write is 2); a `complete`
    record keeps writing until every byte is out."""
    try:
        if sys.stdout is not sys.__stdout__:
            if sys.stdout.write(data) != len(data):
                return 2
        else:  # Unbuffered, so a second EPIPE at Python shutdown cannot override exit 2 with 120.
            rest = memoryview(data.encode("ascii"))
            while rest and (n := os.write(sys.stdout.fileno(), rest)) and (complete or n == len(rest)):
                rest = rest[n:]
            if rest:
                return 2
        sys.stdout.flush()
    except Exception:
        return 2
    return 0


def _halt_cause(text: str) -> str:
    return safe_display_text(text[:_MAX_ERROR_DETAIL])[:_MAX_ERROR_DETAIL]


def stop_transport(host: str, **kwargs) -> int:
    """Translate one gate verdict into a bounded host-native record."""
    if host == "claude":
        host = "claude-code"
    if host not in TRANSPORT_HOST_IDS:
        raise ValueError("unsupported Stop host")
    wire = HOST_BY_ID[host].wire_protocol
    if wire != "stop_exit2":
        return _emit(_json_record(wire, **kwargs), complete=True)
    code, cause = _supervise(**kwargs)
    if code == 2 and cause:
        return _emit(_owner_record(cause))
    return code


def _owner_record(cause):
    return _bounded_record('{"continue":false,"stopReason":"Owner required: ', _halt_cause(cause))


_BLOCK_PREFIX = {
    "agy_continue": '{"decision":"continue","reason":"',
    "after_agent_deny": '{"decision":"deny","reason":"',
    "cursor_followup": '{"followup_message":"',
    "agent_stop_block": '{"decision":"block","reason":"',
}


def _wire_payload(wire, data):
    paths = data.get("workspacePaths")
    inner = dict(data)
    if wire == "agy_continue":
        if type(data.get("continuationActive", False)) is not bool:
            raise ValueError("invalid continuationActive")
        if data.get("terminationReason", "NO_TOOL_CALL") != "NO_TOOL_CALL":
            return None
        inner = {"session_id": data.get("conversationId")}
        if "continuationActive" in data:
            inner["stop_hook_active"] = data["continuationActive"]
    elif wire == "cursor_followup":
        if data.get("status") != "completed":
            return None
        paths = data.get("workspace_roots")
        inner = {"session_id": data.get("conversation_id") or data.get("session_id")}
        if "loop_count" in data:
            count = data["loop_count"]
            if type(count) is not int or count < 0:
                raise ValueError("invalid loop_count")
            inner["stop_hook_active"] = count > 0
    elif wire == "agent_stop_block":
        session = data.get("sessionId")
        if isinstance(session, str) and session.strip():
            inner["session_id"] = session.strip()
    elif wire == "cascade_post":
        for key in ("trajectory_id", "conversation_id", "session_id"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                inner["session_id"] = val.strip()
                break
    first = paths[0] if isinstance(paths, list) and paths else None
    cwd = data.get("cwd")
    if wire == "cursor_followup":
        roots = (first, cwd)
    elif wire == "cascade_post":
        roots = (cwd, data.get("workspace_path"))
    else:
        roots = (cwd, first)
    probe = next((Path(p) for p in roots if isinstance(p, str) and os.path.isabs(p)), None)
    return probe, inner


def _json_record(wire, *, repo=None, timeout_s=DEFAULT_STOP_TIMEOUT_S, payload=None, raw_stdin=None):
    """Only a correction block prompts a continuation. Stdin and the gate share one deadline."""
    timeout_s = min(DEFAULT_STOP_TIMEOUT_S, timeout_s)
    with _hook_signal_handlers(), subprocess_deadline(timeout_s) as deadline:
        try:
            raw = json.dumps(payload, ensure_ascii=False) if payload is not None else raw_stdin
            data = _parse_payload(raw if raw is not None else _read_stdin(deadline))
            request = _wire_payload(wire, data)
        except (OSError, ValueError, RecursionError) as exc:
            detail = str(exc) if isinstance(exc, OSError) or "1 MiB" in str(exc) else ""
            cause = _halt_cause(detail or "malformed hook JSON payload on stdin")
            label = "Antigravity" if wire == "agy_continue" else wire
            print_stderr(f"goodfence stop hook: malformed {label} Stop payload: {cause}")
            return _owner_record(cause) if wire == "after_agent_deny" else "{}\n"
        if request is None:
            return "{}\n"
        probe, inner = request
        block = []
        code, cause = _supervise(repo=repo or probe, timeout_s=timeout_s, block=block, payload=inner,
                                 advisory=wire == "cascade_post")
    if cause and wire == "after_agent_deny":
        return _owner_record(cause)
    if code != 2 or cause or wire == "cascade_post":
        return "{}\n"
    return _bounded_record(_BLOCK_PREFIX[wire], "\n".join(block))


def _bounded_record(prefix: str, reason: str) -> str:
    """Budget the ASCII envelope and each complete JSON escape, including both halves of an astral pair."""
    units = []
    room = _MAX_RECORD - len(prefix) - 3  # the closing quote, brace and newline
    for unit in (json.dumps(ch, ensure_ascii=True)[1:-1] for ch in reason):
        if (room := room - len(unit)) < 0:
            break
        units.append(unit)
    return f'{prefix}{"".join(units)}"}}\n'


def _supervise(*, repo=None, timeout_s=DEFAULT_STOP_TIMEOUT_S, payload=None, raw_stdin=None, block=None, advisory=False):
    """Returns `(code, halt cause)`; a correction block's summary lines are appended to `block` when given."""
    halt = []
    try:
        timeout_s = min(DEFAULT_STOP_TIMEOUT_S, timeout_s)
        with _hook_signal_handlers(), subprocess_deadline(timeout_s) as deadline:
            code = _stop((repo or Path.cwd()).absolute(), deadline, timeout_s, payload, raw_stdin, halt, block,
                         advisory=advisory)
            if time.monotonic() >= deadline:
                raise TimeoutError("Stop deadline exceeded")
            return code, next(iter(halt), None)
    except Exception as exc:
        cause = _halt_cause(str(exc) or type(exc).__name__)
        print_stderr(f"goodfence stop hook: {cause}")
        return 2, cause


def _stop(probe, deadline, timeout_s, payload, raw_stdin, halt=None, block=None, *, advisory=False):
    def _err(msg):
        cause = _halt_cause(msg)
        if halt is not None:
            halt.append(cause)
        print_stderr(f"goodfence stop hook: {cause}")
        return 2

    with git_revision_snapshot():
        toplevel, discovery_error = discover_git_toplevel(probe)
        if discovery_error:
            return _err(discovery_error)
        if toplevel is None:
            return 0
        attached, snapshot, attach_err = _check_worktree_attachment(toplevel)
        if attach_err:
            return _err(f"attachment lookup error: {attach_err}")
        if not attached:
            return 0
        try:
            raw = json.dumps(payload, ensure_ascii=False) if payload is not None else raw_stdin
            data = _parse_payload(raw if raw is not None else _read_stdin(deadline))
        except (ValueError, RecursionError):
            return _err("malformed hook JSON payload on stdin")
        sess = _session_key(data)
        explicit_new_turn = data.get("stop_hook_active") is False
        authority = snapshot() if snapshot else None
        state_target = _resolve_hook_state_target(toplevel)
        # Advisory responses track their own session but cannot rearm a correction loop.
        rearm_repo = None if advisory else toplevel
    remaining = deadline - time.monotonic()
    checker_timeout = max(0.5, remaining - min(1.0, remaining * 0.1))
    metrics = not (os.environ.get("CI") or os.environ.get("GOODFENCE_NO_LOCAL_METRICS"))
    if metrics:  # Optional, bounded local counts; the child checker never counts for itself.
        from goodfence.impact import Ready
        ready = Ready(toplevel, deadline)
    try:
        proc = run_goodfence_subprocess(["check", "--root", str(toplevel), "--json"], timeout_s=checker_timeout,
                                        **({"base_env": {**os.environ, "GOODFENCE_NO_LOCAL_METRICS": "1"}} if metrics else {}))
    except subprocess.TimeoutExpired:
        return _err(f"`goodfence check` timed out after {timeout_s}s")
    except OSError as exc:
        return _err(f"failed to launch checker: {exc}")

    if proc.returncode not in (0, 1):
        detail = _extract_error_detail(proc.stderr, stdout=proc.stdout) or f"exit code {proc.returncode}"
        return _err(f"checker configuration/git error: {detail}")

    try:
        result = _strict_json(proc.stdout)
    except (ValueError, RecursionError):
        detail = _extract_error_detail(proc.stderr) if proc.returncode == 1 else ""
        return _err(f"checker emitted invalid JSON output: {detail}" if detail else "checker emitted invalid JSON output")

    if not isinstance(result, dict) or not isinstance(result.get("ok"), bool) or not isinstance(result.get("findings"), list):
        return _err("checker emitted malformed JSON schema")
    if result.get("mode") == "lease":
        return _err("checker emitted standalone lease payload instead of full check verdict")
    if result.get("mode") != ("team" if authority[1] else "local") or "error" in result or any(
        not isinstance(f, dict) or f.get("severity") not in ("WARN", "HARD FAIL") or len(f) != 8
        or type(f.get("line")) is not int or f["line"] < 1
        or any(not isinstance(f.get(k), str) for k in ("rule", "file", "symbol", "expected", "actual", "detail"))
        or not f["rule"].strip() or not f["file"].strip()
        for f in result["findings"]
    ):
        return _err("checker emitted malformed findings")
    with git_revision_snapshot():
        _, refreshed, error = _check_worktree_attachment(toplevel)
        if error or not refreshed or refreshed() != authority:
            return _err("team authority changed during check")
    hard_fails = [f for f in result["findings"] if f["severity"] == "HARD FAIL"]
    warns = result.get("warn", len(result["findings"]) - len(hard_fails))
    if (type(result.get("hard_fail")) is not int or result["hard_fail"] != len(hard_fails)
            or type(warns) is not int or warns != len(result["findings"]) - len(hard_fails)):
        return _err("checker emitted inconsistent failure count")
    if proc.returncode == 0:
        if not result["ok"] or hard_fails:
            return _err("checker exited 0 with inconsistent JSON findings")
        taken = _reset_session_state(state_target, sess, deadline=deadline, repo=toplevel)
        if metrics and sess != "default" and not explicit_new_turn:  # A new turn discards prior attribution.
            ready.observe(deadline, taken, "fixed")
        return 0

    if result["ok"] or not hard_fails:
        return _err("checker exited 1 with inconsistent HARD FAIL findings")

    digest = _findings_digest(hard_fails)
    block_count, total_blocks, persisted = _record_block_counts(
        state_target, sess, digest, reset_cycle=explicit_new_turn, deadline=deadline, repo=rearm_repo,
        seed=ready.seed(hard_fails) if metrics and sess != "default" else None,
    )
    if metrics:
        ready.observe(deadline, list(ready.seed(hard_fails) or ()), "blocked")
    if not persisted:
        return _err("state persistence unavailable")
    if block_count > MAX_IDENTICAL_BLOCKS_PER_SESSION or total_blocks > MAX_TOTAL_BLOCKS_PER_CYCLE:
        return _err(f"Stop correction limit reached for {hard_fails[0]['rule']}")

    lines = [
        f"goodfence stop hook: {len(hard_fails)} HARD FAIL(s) detected "
        f"(block {block_count}/{MAX_IDENTICAL_BLOCKS_PER_SESSION}, total {total_blocks}/{MAX_TOTAL_BLOCKS_PER_CYCLE}):"
    ]
    for f in hard_fails[:17]:
        loc = f"{f.get('file', '?')}:{f.get('line', 1)}"
        lines.append(safe_display_text(
            f"  - [{f.get('rule', '?')}] {loc} {f.get('symbol', '')}: {f.get('expected', '')} -> {f.get('actual', '')}"
        ))
    if len(hard_fails) > 17:
        lines.append(f"  ... ({len(hard_fails) - 17} more; run `goodfence check` for full output)")
    print_stderr("\n".join(lines[:20]))
    if block is not None:
        block.extend(lines[:20])
    return 2


@subprocess_deadline(120)
def run_hook_pre_push(*, repo: Path | None = None) -> int:
    """Legacy Python worktree API. Git dispatches directly to agent.prepush."""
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
