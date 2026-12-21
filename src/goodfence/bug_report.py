"""`goodfence bug-report`: a closed-schema `goodfence-bug/1` bundle with no free text, plus a local crash file.

Every field is drawn from a closed set (built-in rule IDs, the shipped module inventory, the command list), so no
path, source line, environment value, user name or exception message can reach the bundle. Each string and the
final bytes still pass `secrets.clear()` and `check_no_env_leak()`. The command never opens a browser and never
sends anything: it prints the exact bytes and a pre-filled GitHub Issue URL for the user to open if they choose.
"""

from __future__ import annotations

import argparse
import builtins
import hashlib
import json
import os
import platform
import re
import stat
import sys
from pathlib import Path
from urllib.parse import quote

from goodfence import __version__
from goodfence.agent.safeio import ensure_state_dir, read_state_file, safe_write_output_file
from goodfence.git_io import discover_git_toplevel, resolve_commit, run_git_bytes
from goodfence.review import secrets

SCHEMA = "goodfence-bug/1"
KEYS = ("schema", "version", "engine", "os", "os_major", "arch", "python", "command", "exit_code", "rules",
        "error_class", "frames", "repro_sha256")
MARKER = ".goodfence-no-local-metrics"
CRASH_NAME = "crash.json"
MAX_FRAMES, MAX_RULES, MAX_URL, MAX_REPRO = 24, 32, 6000, 64 << 20
ISSUES = "https://github.com/st-n/goodfence/issues/new"
COMMANDS = frozenset("""init check lease-check cpp-import unity-import accept report review allowlist-hash migrate policy
    waive variant facts rekey attach doctor hook impact skills upgrade bug-report""".split())
RULES = frozenset("""baseline-invalid binary-sha256 ci-gate-removed ci-required-missing clone-grown clone-new
    cycle-cross-shard cycle-new cycle-report detector-migration file-compression file-size-limit file-size-warn
    function-size-limit function-size-warn gate-bypass-added gate-trap-warn layer-debt-stale layer-forbidden
    layer-input-integrity layer-unresolved lease-invalid lease-max-files-exceeded lease-new-file-forbidden
    lease-out-of-scope lockfile-checksum-changed lockfile-dep-added lockfile-limit lockfile-malformed
    lockfile-missing lockfile-package-added lockfile-source-changed lockfile-unsupported-version
    lockfile-version-changed parse-limit parse-skipped policy-alias policy-drift policy-mixed policy-pin
    script-suppression-widened suppression-grown test-gutted test-oracle-touched test-skip-added
    test-surface-dropped test-unexecuted variant-stale variant-unsigned-new waiver-expired
    waiver-unused""".split())
_ARCH = {"x86_64": "x86_64", "amd64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}
_FRAME = re.compile(r"external|goodfence(?:\.[a-z0-9_]+)*:<?[A-Za-z_][A-Za-z0-9_]{0,63}>?:[0-9]{1,6}")
_CLASS = re.compile(r"[A-Z][A-Za-z0-9]{0,63}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_TOKEN = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")


def module_inventory() -> frozenset[str]:
    """Closed inventory of shipped `goodfence.*` modules, read from the installed package directory."""
    import goodfence

    root = Path(goodfence.__file__).parent
    names = {"goodfence"}
    for path in root.rglob("*.py"):
        rel = path.relative_to(root).with_suffix("").parts
        names.add(".".join(("goodfence", *(rel[:-1] if rel[-1] == "__init__" else rel))))
    return frozenset(names)


def error_class(exc: BaseException | None) -> str:
    """A builtin exception or a shipped goodfence exception, by identity of the class object; else `other`."""
    cls = type(exc) if exc is not None else None
    if cls is None or not _CLASS.fullmatch(cls.__name__):
        return "other"
    if getattr(builtins, cls.__name__, None) is cls:
        return cls.__name__
    mod = sys.modules.get(cls.__module__)
    if cls.__module__.startswith("goodfence") and cls.__module__ in module_inventory() and getattr(mod, cls.__name__, None) is cls:
        return cls.__name__
    return "other"


def frames_of(exc: BaseException | None) -> list[str]:
    """`module:function:line` for shipped frames only; every other frame is the literal `external`."""
    import goodfence

    inventory, rows = module_inventory(), []
    root = os.path.dirname(os.path.abspath(goodfence.__file__)) + os.sep
    tb = exc.__traceback__ if exc is not None else None
    while tb is not None:
        code, mod = tb.tb_frame.f_code, tb.tb_frame.f_globals.get("__name__")
        row = f"{mod}:{code.co_name}:{tb.tb_lineno}"
        shipped = isinstance(mod, str) and mod in inventory and os.path.abspath(code.co_filename).startswith(root)
        rows.append(row if shipped and _FRAME.fullmatch(row) else "external")
        tb = tb.tb_next
    return rows[-MAX_FRAMES:]


def _os_fields() -> tuple[str, str]:
    name = "darwin" if sys.platform == "darwin" else "windows" if sys.platform.startswith(("win", "cygwin")) else (
        "linux" if sys.platform.startswith("linux") else "other")
    release = platform.mac_ver()[0] if name == "darwin" else platform.release()
    major = re.match(r"[0-9]{1,4}", release or "")
    return name, major.group(0) if major else "0"


def repro_digest(path: str) -> str:
    """SHA-256 of a regular file's bytes. The path and contents are never retained."""
    h, total = hashlib.sha256(), 0
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    with os.fdopen(os.open(path, flags), "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise ValueError("--repro must name a regular file")
        while chunk := fh.read(1 << 20):
            total += len(chunk)
            if total > MAX_REPRO:
                raise ValueError("--repro file is too large")
            h.update(chunk)
    return h.hexdigest()


def build(*, command: str | None, exit_code: int = 0, rules=(), exc: BaseException | None = None,
          repro: str | None = None) -> dict:
    """Assembles a bundle from closed values only. Unknown rule IDs are refused, never copied."""
    bad = [r for r in rules if r not in RULES]
    if bad or not isinstance(exit_code, int) or isinstance(exit_code, bool) or not 0 <= exit_code <= 255:
        raise ValueError("rules must be built-in rule IDs and exit_code 0-255")
    os_name, os_major = _os_fields()
    return {
        "schema": SCHEMA, "version": __version__ if _TOKEN.fullmatch(__version__) else "0", "engine": "python",
        "os": os_name, "os_major": os_major, "arch": _ARCH.get(platform.machine().lower(), "other"),
        "python": "%d.%d.%d" % sys.version_info[:3], "command": command if command in COMMANDS else "other",
        "exit_code": exit_code, "rules": sorted(set(rules))[:MAX_RULES], "error_class": error_class(exc),
        "frames": frames_of(exc), "repro_sha256": repro_digest(repro) if repro else None,
    }


def _strings(doc: dict):
    for key, value in doc.items():
        for item in (value if isinstance(value, list) else [value]):
            if isinstance(item, str):
                yield key, item


def clear_bundle(doc: dict) -> bytes:
    """Per-field `clear()`, then canonical bytes, then `clear()` and the env-leak check on the final bytes."""
    if tuple(doc) != KEYS:
        raise ValueError("bundle keys are not the closed goodfence-bug/1 schema")
    for key, item in _strings(doc):
        secrets.clear(item.encode("utf-8"), f"bug-report:{key}")
    data = json.dumps(doc, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    secrets.clear(data, "bug-report:bundle")
    extra = [v for v in (os.path.expanduser("~"), os.environ.get("USER"), os.environ.get("LOGNAME")) if v]
    secrets.check_no_env_leak(data, [*os.environ.values(), *extra], where="bug-report")
    return data


def issue_url(data: bytes, digest: str) -> str:
    """Pre-filled issue URL under `MAX_URL`; an oversize bundle degrades to a pointer, never a truncated body."""
    doc = json.loads(data)
    title = quote(f"bug-report: {doc['command']} exit {doc['exit_code']} {doc['error_class']}", safe="")
    body = f"```json\n{data.decode('ascii')}\n```\nsha256: {digest}\n"
    url = f"{ISSUES}?title={title}&body={quote(body, safe='')}"
    if len(url) > MAX_URL:
        url = f"{ISSUES}?title={title}&body={quote(f'Paste the printed {SCHEMA} bundle here. sha256: {digest}', safe='')}"
    secrets.clear(url.encode("ascii"), "bug-report:url")
    return url


def _closed(doc: object) -> dict:
    """Re-validates a saved crash file against the closed schema before anything is shown."""
    ok = isinstance(doc, dict) and tuple(doc) == KEYS and doc["schema"] == SCHEMA
    ok = ok and all(isinstance(doc[k], str) and _TOKEN.fullmatch(doc[k]) for k in ("version", "engine", "os", "os_major", "arch", "python", "command"))
    ok = ok and doc["command"] in COMMANDS | {"other"}
    ok = ok and type(doc["exit_code"]) is int and isinstance(doc["rules"], list)
    ok = ok and all(isinstance(r, str) for r in doc["rules"]) and set(doc["rules"]) <= RULES  # Strings first: `set([{}])` raises.
    ok = ok and (doc["error_class"] == "other" or bool(_CLASS.fullmatch(str(doc["error_class"]))))
    ok = ok and isinstance(doc["frames"], list) and len(doc["frames"]) <= MAX_FRAMES
    ok = ok and all(isinstance(f, str) and _FRAME.fullmatch(f) for f in doc["frames"])
    ok = ok and (doc["repro_sha256"] is None or bool(_HEX64.fullmatch(str(doc["repro_sha256"]))))
    if not ok:
        raise ValueError("crash file is not a closed goodfence-bug/1 bundle")
    return doc


def _repo_vetoed(root: Path) -> bool:
    """The worktree marker or a committed marker vetoes; any lookup error vetoes too (fail closed)."""
    top, err = discover_git_toplevel(root)
    try:
        os.lstat((top or root) / MARKER)
        return True
    except FileNotFoundError:
        pass
    except OSError:
        return True
    if err is not None:
        return True
    if top is None:
        return False
    tip = resolve_commit(top, "HEAD")[0]
    if tip is None:
        return True
    rc, out, _ = run_git_bytes(top, ["ls-tree", "-z", "--end-of-options", tip, "--", MARKER])
    return rc != 0 or bool(out)


def capture_crash(exc: BaseException, args: list[str], exit_code: int = 2, root: Path | None = None) -> Path | None:
    """Writes at most one owner-only `crash.json` in the state dir; vetoed by CI and the opt-out switches."""
    if os.environ.get("CI") or os.environ.get("GOODFENCE_NO_LOCAL_METRICS"):
        return None
    try:
        root = root or Path.cwd()
        if _repo_vetoed(root):
            return None
        data = clear_bundle(build(command=args[0] if args else None, exit_code=exit_code, exc=exc))
        path = safe_write_output_file(ensure_state_dir("bug-report", repo=root) / CRASH_NAME, data, mode=0o600)
        os.chmod(path, 0o600)
        return path
    except Exception:
        return None


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="goodfence bug-report", allow_abbrev=False, add_help=True,
                                description="Print a redacted goodfence-bug/1 bundle and a pre-filled GitHub issue URL. "
                                            "Nothing is opened or sent.")
    p.add_argument("--command", default=None, help="the goodfence command that failed")
    p.add_argument("--exit-code", type=int, default=0)
    p.add_argument("--rule", action="append", default=[], help="built-in rule ID (repeatable)")
    p.add_argument("--repro", default=None, metavar="FILE", help="include only the SHA-256 of FILE")
    p.add_argument("--crash", action="store_true", help="show the saved local crash bundle instead")
    return p


def run_bug_report_cli(argv: list[str]) -> int:
    try:
        ns = _parser().parse_args(argv)
    except SystemExit as exit_:
        return exit_.code if isinstance(exit_.code, int) else 2
    try:
        if ns.crash:
            doc = _closed(json.loads(read_state_file("bug-report", CRASH_NAME, repo=Path.cwd())))
        else:
            doc = build(command=ns.command, exit_code=ns.exit_code, rules=ns.rule, repro=ns.repro)
        data = clear_bundle(doc)
        digest = hashlib.sha256(data).hexdigest()
        url = issue_url(data, digest)
    except secrets.SecretRefusal as exc:
        print(f"goodfence bug-report: refused, the bundle matched a secret rule ({len(exc.hits)} hit(s))", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"goodfence bug-report: {type(exc).__name__}: cannot build the bundle", file=sys.stderr)
        return 2
    print(f"{SCHEMA} bundle, exact bytes (sha256 {digest}):")
    print(data.decode("ascii"))
    print(f"\nPre-filled GitHub issue (goodfence did not open it and sent nothing):\n{url}")
    print("WARNING: opening this URL sends the content above to GitHub, and submitting the issue makes it public.")
    return 0
