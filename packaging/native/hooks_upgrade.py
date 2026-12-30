"""Atomic managed pre-push hook upgrade (Python-free) and legacy-state / allowlist refusal guards."""

from __future__ import annotations

import argparse
import errno
import hashlib
import importlib.util
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

LEGACY_BASH_PRE_PUSH_HOOK = (
    "#!/usr/bin/env bash\n"
    "set -euo pipefail\n"
    "goodfence hook pre-push\n"
)

_PINNED_PYTHON_HOOK_RE = re.compile(
    r"^#!/bin/sh\n"
    r"\[ -x (?P<py>[^\n]+) \] \|\| \{ echo 'goodfence: Python interpreter missing; re-run goodfence attach' >&2; exit 2; \}\n"
    r'exec (?P=py) -E -P -m goodfence hook pre-push(?: "\$@")?\n$'
)

NATIVE_HOOK_MARKER = "# goodfence-managed-hook: native/v1"
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_NATIVE_BIN_SHA_RE = re.compile(r"^# goodfence-binary-sha256: ([0-9a-f]{64})$")
_NATIVE_BODY_SHA_RE = re.compile(r"^# goodfence-hook-body-sha256: ([0-9a-f]{64})$")
_NATIVE_EXEC_RE = re.compile(r'^exec (.+) hook pre-push "\$@"$')
_MAX_NATIVE_BIN_BYTES = 256 << 20
_MAX_POINTER_BYTES = 4096
_PROBE_UNKNOWN_SUBCMD = "__goodfence_capability_probe_invalid__"
_UNSUPPORTED_MARKERS = ("not ported", "not yet supported", "expected stop or stop-config")
_NATIVE_FLOOR = (0, 13, 0)
_NATIVE_VERSION_RE = re.compile(r"^goodfence (\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z._-]+)?(?:\+[0-9A-Za-z._-]+)?$")


def _is_native_version(text: str) -> bool:
    m = _NATIVE_VERSION_RE.fullmatch(text)
    if not m:
        return False
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    # Any later release of the same major version; the capability probe still runs.
    return ver[0] == _NATIVE_FLOOR[0] and ver >= _NATIVE_FLOOR


def _load_verify_native_module():
    vn_path = Path(__file__).resolve().parent / "verify_native.py"
    key = f"_goodfence_native_verify_{hashlib.sha256(os.fspath(vn_path).encode('utf-8')).hexdigest()[:12]}"
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, vn_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {vn_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[key] = mod
    spec.loader.exec_module(mod)
    return mod


class NativePrePushUnsupportedError(RuntimeError):
    """Raised when the target native binary does not implement `hook pre-push`."""


@dataclass(frozen=True)
class HookMigrationResult:
    action: str  # "installed" | "migrated" | "preserved-custom"
    hook_path: Path
    binary_path: str | None = None
    binary_sha256: str | None = None


def _render_native_body(quoted_bin: str) -> str:
    return (
        f"[ -x {quoted_bin} ] || {{ echo 'goodfence: native binary missing; re-run upgrade' >&2; exit 2; }}\n"
        f'exec {quoted_bin} hook pre-push "$@"\n'
    )


def _render_native_v1_legacy(quoted_bin: str, digest: str) -> str:
    return (
        "#!/bin/sh\n"
        f"{NATIVE_HOOK_MARKER}\n"
        f"# goodfence-binary-sha256: {digest}\n"
        + _render_native_body(quoted_bin)
    )


def render_native_pre_push_hook(binary_path: Path, expected_sha256: str) -> str:
    """Render a Python-free native managed pre-push hook pinned to binary path, binary SHA-256, and body SHA-256."""
    if not binary_path.is_absolute():
        raise ValueError(f"native binary path must be absolute: {binary_path}")
    if not _SHA256_RE.fullmatch(expected_sha256):
        raise ValueError(f"invalid expected_sha256: {expected_sha256!r}")
    quoted_bin = shlex.quote(str(binary_path))
    digest = expected_sha256.lower()
    body = _render_native_body(quoted_bin)
    body_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return (
        "#!/bin/sh\n"
        f"{NATIVE_HOOK_MARKER}\n"
        f"# goodfence-binary-sha256: {digest}\n"
        f"# goodfence-hook-body-sha256: {body_sha}\n"
        + body
    )


def is_known_managed_hook(content: str) -> bool:
    """Return True strictly when the FULL hook content matches a known Goodfence-managed template."""
    if content == LEGACY_BASH_PRE_PUSH_HOOK:
        return True
    if match := _PINNED_PYTHON_HOOK_RE.fullmatch(content):
        quoted = match.group("py")
        try:
            tokens = shlex.split(quoted)
        except ValueError:
            return False
        return len(tokens) == 1 and Path(tokens[0]).is_absolute() and shlex.quote(tokens[0]) == quoted
    if not content.endswith("\n"):
        return False
    lines = content.splitlines()
    if len(lines) not in (5, 6) or lines[0] != "#!/bin/sh" or lines[1] != NATIVE_HOOK_MARKER:
        return False
    m_bin = _NATIVE_BIN_SHA_RE.fullmatch(lines[2])
    m_exec = _NATIVE_EXEC_RE.fullmatch(lines[-1])
    if not m_bin or not m_exec:
        return False
    digest = m_bin.group(1)
    quoted_bin = m_exec.group(1)
    try:
        tokens = shlex.split(quoted_bin)
    except ValueError:
        return False
    if len(tokens) != 1 or not Path(tokens[0]).is_absolute() or shlex.quote(tokens[0]) != quoted_bin:
        return False
    if len(lines) == 5:
        return content == _render_native_v1_legacy(quoted_bin, digest)
    m_body = _NATIVE_BODY_SHA_RE.fullmatch(lines[3])
    if not m_body:
        return False
    expected = render_native_pre_push_hook(Path(tokens[0]), digest)
    return content == expected


def _read_pointer_file(path: Path, label: str) -> str:
    raw = _read_regular_bytes_capped(path, _MAX_POINTER_BYTES, label)
    if b"\0" in raw:
        raise ValueError(f"NUL byte in {label}: {path}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"non-UTF-8 {label}: {path}") from exc
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if "\n" in text or "\r" in text or not text.strip():
        raise ValueError(f"malformed {label}: {path}")
    return text.strip()


def _check_dir_nofollow(path: Path, label: str) -> Path:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"missing {label}: {path}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"refusing symlinked or non-directory {label}: {path}")
    return path.resolve()


def _parse_gitdir_file(dot_git: Path, repo_root: Path, label: str = ".git") -> Path:
    raw = _read_pointer_file(dot_git, label)
    if not raw.startswith("gitdir:"):
        raise ValueError(f"malformed linked-worktree {label} file: {dot_git}")
    target_str = raw.split(":", 1)[1].strip()
    if not target_str:
        raise ValueError(f"empty gitdir pointer in {dot_git}")
    target = Path(target_str)
    cand = target if target.is_absolute() else (repo_root / target)
    return _check_dir_nofollow(cand, "linked-worktree gitdir")


def _resolve_git_dirs(repo_root: Path) -> tuple[Path, Path]:
    """Resolve `.git` directory or linked-worktree `.git` file to `(git_dir, common_git_dir)` with bidirectional checks."""
    if repo_root.is_symlink():
        raise ValueError(f"refusing symlinked repo root: {repo_root}")
    repo_real = repo_root.resolve()
    dot_git = repo_root / ".git"
    try:
        st = os.lstat(dot_git)
    except OSError as exc:
        raise ValueError(f"missing .git entry: {dot_git}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"refusing symlinked .git entry: {dot_git}")
    if stat.S_ISDIR(st.st_mode):
        git_dir = dot_git.resolve()
        if os.path.lexists(git_dir / "commondir"):
            raise ValueError(f"unexpected commondir in primary .git directory: {git_dir}")
        return git_dir, git_dir
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"unsupported .git entry type: {dot_git}")

    git_dir = _parse_gitdir_file(dot_git, repo_root, ".git")
    back_raw = _read_pointer_file(git_dir / "gitdir", "worktree gitdir")
    back_p = Path(back_raw)
    back_cand = back_p if back_p.is_absolute() else (git_dir / back_p)
    try:
        bst = os.lstat(back_cand)
    except OSError as exc:
        raise ValueError(f"missing worktree back-pointer target: {back_cand}") from exc
    if stat.S_ISLNK(bst.st_mode) or not stat.S_ISREG(bst.st_mode):
        raise ValueError(f"refusing symlinked or non-regular worktree back-pointer: {back_cand}")
    if not os.path.samefile(back_cand, dot_git) or back_cand.parent.resolve() != repo_real:
        raise ValueError(f"worktree gitdir back-pointer does not match {dot_git}")

    common_raw = _read_pointer_file(git_dir / "commondir", "commondir")
    common_p = Path(common_raw)
    common_cand = common_p if common_p.is_absolute() else (git_dir / common_p)
    common_dir = _check_dir_nofollow(common_cand, "commondir")
    if os.path.lexists(common_dir / "commondir"):
        raise ValueError(f"chained commondir refused: {common_dir}")
    wts_dir = _check_dir_nofollow(common_dir / "worktrees", "worktrees directory")
    wt_entry = wts_dir / git_dir.name
    if git_dir.parent != wts_dir or wt_entry.is_symlink() or not os.path.samefile(wt_entry, git_dir):
        raise ValueError(f"commondir {common_dir} does not contain worktree {git_dir}")
    return git_dir, common_dir


def _discover_all_worktrees(repo_root: Path, git_dir: Path, common_dir: Path) -> list[tuple[Path, Path]]:
    """Return validated `(checkout_root, wt_git_dir)` for primary and every sibling worktree."""
    pairs: list[tuple[Path, Path]] = []
    if common_dir.name == ".git":
        primary = common_dir.parent
        p_dot = primary / ".git"
        if primary.is_symlink() or p_dot.is_symlink() or not p_dot.is_dir() or not os.path.samefile(p_dot, common_dir):
            raise ValueError(f"invalid primary checkout for common git dir: {common_dir}")
        pairs.append((primary.resolve(), common_dir))
    else:
        pairs.append((repo_root.resolve(), common_dir))

    worktrees = common_dir / "worktrees"
    if os.path.lexists(worktrees):
        wts_dir = _check_dir_nofollow(worktrees, "worktrees directory")
        for wt_entry in sorted(wts_dir.iterdir()):
            wt_dir = _check_dir_nofollow(wt_entry, f"worktree {wt_entry.name!r}")
            c_raw = _read_pointer_file(wt_dir / "commondir", f"worktree {wt_entry.name!r} commondir")
            c_p = Path(c_raw)
            c_dir = _check_dir_nofollow(c_p if c_p.is_absolute() else (wt_dir / c_p), "sibling commondir")
            if not os.path.samefile(c_dir, common_dir):
                raise ValueError(f"worktree {wt_entry.name!r} commondir mismatch")
            g_raw = _read_pointer_file(wt_dir / "gitdir", f"worktree {wt_entry.name!r} gitdir")
            g_p = Path(g_raw)
            wt_dot = g_p if g_p.is_absolute() else (wt_dir / g_p)
            try:
                gst = os.lstat(wt_dot)
            except OSError as exc:
                raise ValueError(f"worktree {wt_entry.name!r} checkout .git missing: {wt_dot}") from exc
            if stat.S_ISLNK(gst.st_mode) or not stat.S_ISREG(gst.st_mode) or wt_dot.name != ".git":
                raise ValueError(f"worktree {wt_entry.name!r} checkout .git invalid: {wt_dot}")
            if wt_dot.parent.is_symlink():
                raise ValueError(f"worktree {wt_entry.name!r} checkout root is a symlink")
            fwd = _parse_gitdir_file(wt_dot, wt_dot.parent, f"worktree {wt_entry.name!r} .git")
            if not os.path.samefile(fwd, wt_dir):
                raise ValueError(f"worktree {wt_entry.name!r} bidirectional gitdir mismatch")
            pairs.append((wt_dot.parent.resolve(), wt_dir))
    deduped = list(dict.fromkeys(pairs))
    if (repo_root.resolve(), git_dir.resolve()) not in deduped:
        raise ValueError(f"repository {repo_root} is not registered in {common_dir}")
    return deduped


def _atomic_write_executable(target: Path, data: bytes, mode: int = 0o755) -> None:
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp = parent / f".{target.name}.tmp.{os.getpid()}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), mode)
            else:
                os.chmod(tmp, mode)
            os.fsync(fh.fileno())
        os.replace(str(tmp), str(target))
        dir_fd = os.open(str(parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise


def check_legacy_upgrade_guard(repo_root: Path) -> list[dict[str, str]]:
    """Fail closed on legacy `.git/goodfence-hook-state.json`, symlinks, or non-`goodfence/2` policy (`QA-M2-3`, `QA-M4-3`)."""
    findings: list[dict[str, str]] = []
    if repo_root.is_symlink():
        return [{"code": "goodfence-unsafe-policy-symlink", "path": ".", "detail": "refusing symlinked repo root"}]

    dot_git = repo_root / ".git"
    checkouts: list[Path] = [repo_root]
    if dot_git.exists() or dot_git.is_symlink():
        try:
            git_dir, common_dir = _resolve_git_dirs(repo_root)
            worktree_pairs = _discover_all_worktrees(repo_root, git_dir, common_dir)
        except (ValueError, OSError) as exc:
            findings.append({"code": "goodfence-unsafe-gitdir", "path": ".git", "detail": str(exc)})
            worktree_pairs = []
        if worktree_pairs:
            checkouts = list(dict.fromkeys([repo_root.resolve(), *(co for co, _ in worktree_pairs)]))
            for gd in dict.fromkeys(gd for _, gd in worktree_pairs):
                legacy_state = gd / "goodfence-hook-state.json"
                if legacy_state.exists() or legacy_state.is_symlink():
                    findings.append({
                        "code": "goodfence-legacy-hook-state",
                        "path": ".git/goodfence-hook-state.json",
                        "detail": (
                            "legacy in-repo goodfence-hook-state.json detected; native engine requires "
                            "external private XDG/LocalAppData session state (remove or migrate before upgrading)"
                        ),
                    })
                    break

    for checkout in checkouts:
        gf_dir = checkout / ".goodfence"
        try:
            gf_st = os.lstat(gf_dir)
        except OSError:
            gf_st = None
        if gf_st is not None:
            if stat.S_ISLNK(gf_st.st_mode):
                findings.append({
                    "code": "goodfence-unsafe-policy-symlink",
                    "path": ".goodfence",
                    "detail": "refusing symlinked .goodfence policy directory",
                })
                return findings
            if not stat.S_ISDIR(gf_st.st_mode):
                findings.append({
                    "code": "goodfence-invalid-policy",
                    "path": ".goodfence",
                    "detail": ".goodfence exists but is not a directory",
                })
                return findings

        for rel in (".goodfence/baseline.toml", ".goodfence/variants.toml"):
            p = checkout / rel
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                continue
            except OSError as exc:
                findings.append({"code": "goodfence-invalid-policy", "path": rel, "detail": f"cannot stat {rel}: {exc}"})
                continue
            if stat.S_ISLNK(st.st_mode):
                findings.append({
                    "code": "goodfence-unsafe-policy-symlink",
                    "path": rel,
                    "detail": f"refusing symlinked policy file {rel}",
                })
                continue
            if not stat.S_ISREG(st.st_mode):
                findings.append({
                    "code": "goodfence-invalid-policy",
                    "path": rel,
                    "detail": f"policy path {rel} is not a regular file",
                })
                continue
            try:
                raw_bytes = _read_regular_bytes_capped(p, 1 << 20, rel)
                doc = tomllib.loads(raw_bytes.decode("utf-8"))
            except (OSError, ValueError, UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError) as exc:
                findings.append({
                    "code": "goodfence-invalid-policy",
                    "path": rel,
                    "detail": f"unparseable policy file {rel}: {exc}",
                })
                continue
            detector = doc.get("detector")
            # Strict allowlist: ONLY explicit detector == "goodfence/2" is permitted!
            if detector != "goodfence/2":
                code = "goodfence-legacy-detector-v1" if detector in (None, "goodfence/1") else "goodfence-unsupported-detector"
                findings.append({
                    "code": code,
                    "path": rel,
                    "detail": (
                        f"{rel} has detector {detector!r} (strict allowlist requires 'goodfence/2'); "
                        "run owner migration to goodfence/2 before upgrading"
                    ),
                })
    return findings


def _read_regular_bytes_capped(path: Path, max_bytes: int, label: str) -> bytes:
    """Open path once without following symlinks (samestat/reparse-point safe) and read under max_bytes."""
    vn = _load_verify_native_module()
    try:
        fd, info = vn._open_regular_fd(path)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise FileNotFoundError(f"{label} missing: {path}") from exc
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
            raise ValueError(f"refusing symlinked {label}: {path}") from exc
        raise
    except ValueError as exc:
        raise ValueError(f"refusing symlinked or non-regular {label}: {path} ({exc})") from exc
    chunks = bytearray()
    with os.fdopen(fd, "rb", closefd=True) as stream:
        if info.st_size > max_bytes:
            raise ValueError(f"{label} exceeds size cap: {info.st_size}")
        while piece := stream.read(65536):
            chunks.extend(piece)
            if len(chunks) > max_bytes:
                raise ValueError(f"{label} read exceeded cap: {len(chunks)}")
    return bytes(chunks)


def _load_authenticated_binary(binary_path: Path, expected_sha256: str) -> tuple[Path, bytes, str]:
    """Open binary_path once without following symlinks, verify regular file + SHA-256."""
    if not _SHA256_RE.fullmatch(expected_sha256):
        raise ValueError(f"invalid expected_sha256: {expected_sha256!r}")
    raw = _read_regular_bytes_capped(binary_path, _MAX_NATIVE_BIN_BYTES, "upgraded native binary")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_sha256.lower():
        raise ValueError(f"upgraded binary sha256 mismatch: {digest} != {expected_sha256.lower()}")
    return binary_path.resolve(), raw, digest


def _is_clean_nonzero(rc: int) -> bool:
    return 0 < rc < 126


def _run_probe(
    cmd: Sequence[str], *, cwd: Path, env: dict[str, str], timeout_s: float, stdin_text: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd),
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )


def _git_probe(repo: Path, args: Sequence[str], env: dict[str, str], timeout_s: float) -> str:
    proc = _run_probe(["git", "-C", str(repo), *args], cwd=repo, env=env, timeout_s=timeout_s)
    if proc.returncode != 0:
        raise ValueError(f"probe git {' '.join(args[:2])} failed rc={proc.returncode}: {proc.stderr.strip()}")
    return proc.stdout.strip()


def _init_probe_repo(td: Path, clean_env: dict[str, str], timeout_s: float) -> tuple[Path, str]:
    """Create a hermetic goodfence/2 scratch repo on a topic branch with one clean commit."""
    repo = td / "repo"
    repo.mkdir(mode=0o700)
    _git_probe(repo, ["init", "-q", "--template=", "--object-format=sha1"], clean_env, timeout_s)
    _git_probe(repo, ["symbolic-ref", "HEAD", "refs/heads/main"], clean_env, timeout_s)
    (repo / ".goodfence").mkdir(mode=0o700)
    (repo / ".goodfence" / "config.toml").write_text(
        'schema = 1\nmode = "team"\ntarget = "main"\nlanguages = ["python"]\n', encoding="utf-8"
    )
    (repo / ".goodfence" / "baseline.toml").write_text('schema = 1\ndetector = "goodfence/2"\n', encoding="utf-8")
    (repo / ".git" / "goodfence-attached.json").write_text(
        json.dumps({"mode": "team", "schema": 1, "target": "main"}, sort_keys=True) + "\n", encoding="utf-8"
    )
    (repo / "pkg").mkdir(mode=0o700)
    (repo / "pkg" / "a.py").write_text("def probe() -> int:\n    return 1\n", encoding="utf-8")
    (repo / "pkg/old.py").write_text("import os  # noqa: F401\n")
    with (repo / ".goodfence/baseline.toml").open("a") as baseline:
        baseline.write('[suppressions]\n"python:pkg" = 1\n')
    id_args = ["-c", "user.name=Probe", "-c", "user.email=probe@example.invalid"]
    _git_probe(repo, ["add", "."], clean_env, timeout_s)
    _git_probe(repo, [*id_args, "commit", "-qm", "base"], clean_env, timeout_s)
    _git_probe(repo, ["update-ref", "refs/remotes/origin/main", "HEAD"], clean_env, timeout_s)
    _git_probe(repo, ["checkout", "-qb", "probe"], clean_env, timeout_s)
    (repo / "pkg" / "a.py").write_text("def probe() -> int:\n    return 2\n", encoding="utf-8")
    _git_probe(repo, ["add", "pkg/a.py"], clean_env, timeout_s)
    _git_probe(repo, [*id_args, "commit", "-qm", "clean"], clean_env, timeout_s)
    pass_oid = _git_probe(repo, ["rev-parse", "HEAD"], clean_env, timeout_s)
    if os.name == "posix":
        (repo / ".git").chmod(0o700)
    return repo, pass_oid


def _contract_probes(staged, repo, good, env, timeout):
    def git(*args):
        return _git_probe(repo, args, env, timeout)

    def commit(label):
        git("-c", "user.name=Probe", "-c", "user.email=probe@example.invalid", "commit", "-qam", label)
        return git("rev-parse", "HEAD")

    secret = "gf-probe-credential"
    url = f"https://user:{secret}@invalid.example/r"

    def expect(label, want, data, *args):
        proc = _run_probe([str(staged), "hook", "pre-push", *args], cwd=repo, env=env,
                          timeout_s=timeout, stdin_text=data)
        output = proc.stdout + proc.stderr
        if (proc.returncode != want or secret in output or "https://user:" in output
                or any(marker in output.lower() for marker in _UNSUPPORTED_MARKERS)):
            raise ValueError(f"hook pre-push {label} probe expected rc={want}, got rc={proc.returncode}")

    zero = "0" * 40
    main = git("rev-parse", "main")
    passing = f"HEAD {good} refs/heads/probe {zero}\n"
    expect("passing", 0, passing)
    source = repo / "pkg/a.py"
    fixed = source.read_bytes()
    source.write_text("def probe() -> int:\n    return 2  # noqa: E501\n")
    bad = commit("block")
    blocking = f"HEAD {bad} refs/heads/probe {good}\n"
    expect("blocking", 1, blocking)
    source.write_bytes(fixed)
    expect("uncommitted fix", 1, blocking)
    git("checkout", "-qf", "main")
    expect("different branch", 1, blocking)
    expect("target", 1, f"HEAD {bad} refs/heads/main {main}\n", "origin", "probe")
    expect("deletion", 1, f"(delete) {zero} refs/heads/gone {zero}\n" + blocking)
    expect("empty", 0, "")
    expect("malformed", 2, "junk\n")
    expect("truncated", 2, passing[:-1])
    expect("redaction", 1, blocking, "--root", url)
    git("rm", "-qr", ".goodfence")
    expect("untracked policy deletion", 1, blocking)
    deleted = commit("remove policy")
    expect("committed policy deletion", 1, f"HEAD {deleted} refs/heads/deleted {zero}\n")
    git("reset", "-q", "--hard", main)
    (repo / "pkg/old.py").write_text("import os\nprint(os)\n")
    baseline = repo / ".goodfence/baseline.toml"
    baseline.write_text(baseline.read_text().replace('"python:pkg" = 1', '"python:pkg" = 0'))
    git("update-ref", "refs/remotes/origin/main", commit("tighten"))
    expect("behind tightened target", 0, passing)


def probe_native_pre_push_capability(
    binary_path: Path,
    *,
    timeout_s: float = 5.0,
    authenticated_bytes: bytes | None = None,
) -> tuple[bool, str]:
    """Verify native binary magic, `-ng` identity, live `hook pre-push` pass/block, and unknown-subcmd refusal on a staged copy."""
    vn = _load_verify_native_module()
    try:
        raw = (
            authenticated_bytes
            if authenticated_bytes is not None
            else _read_regular_bytes_capped(binary_path, _MAX_NATIVE_BIN_BYTES, "native binary")
        )
    except (OSError, ValueError) as exc:
        return False, f"capability probe failed closed: {exc}"
    magic_err = vn.validate_native_binary_magic(raw)
    if magic_err is not None:
        return False, f"target is not a native executable: {magic_err}"

    clean_env = {k: v for k, v in os.environ.items() if not k.startswith(("GOODFENCE_", "GIT_"))}
    clean_env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GOODFENCE_NO_CACHE="1")
    try:
        with tempfile.TemporaryDirectory(prefix="gf_hook_cap_") as td_s:
            td = Path(td_s)
            for name, var in (("state", "XDG_STATE_HOME"), ("cache", "XDG_CACHE_HOME")):
                d = td / name
                d.mkdir(mode=0o700)
                clean_env[var] = str(d)
            clean_env.update(HOME=str(td), XDG_CONFIG_HOME=str(td), GOODFENCE_NO_LOCAL_METRICS="1",
                             LOCALAPPDATA=clean_env["XDG_STATE_HOME"])
            bin_name = "goodfence.exe" if os.name == "nt" or raw.startswith(b"MZ") else "goodfence"
            staged = vn._stage_private_file(td_s, bin_name, raw, mode=0o500)
            ver_proc = _run_probe([str(staged), "--version"], cwd=td, env=clean_env, timeout_s=timeout_s)
            if ver_proc.returncode != 0 or ver_proc.stderr.strip():
                return False, f"`--version` failed (rc={ver_proc.returncode}): {(ver_proc.stderr or ver_proc.stdout).strip()}"
            if not _is_native_version(ver_proc.stdout.strip()):
                return False, f"`--version` did not report a native build at or above 0.13.0 of the same major version: {ver_proc.stdout.strip()!r}"

            for extra in ((), ("--help",)):
                neg = _run_probe([str(staged), "hook", _PROBE_UNKNOWN_SUBCMD, *extra], cwd=td, env=clean_env, timeout_s=timeout_s)
                if not _is_clean_nonzero(neg.returncode):
                    label = " ".join(extra) or "bare"
                    return False, f"unknown hook subcommand probe ({label}) exited {neg.returncode}"

            repo, pass_oid = _init_probe_repo(td, clean_env, timeout_s)
            _contract_probes(staged, repo, pass_oid, clean_env, timeout_s)
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return False, f"capability probe failed closed: {exc}"
    return True, "ok"


def _custom_hooks(repo: Path, git_dir: Path) -> bool:
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR")}
    proc = subprocess.run(["git", "--git-dir", str(git_dir.absolute()), "config", "--get", "core.hooksPath"],
                          env=env, cwd=repo, capture_output=True, timeout=5)
    if proc.returncode not in (0, 1):
        raise ValueError("cannot determine core.hooksPath")
    return proc.returncode == 0


def _require_team(repo, git_dir, common):
    worktree_pairs = _discover_all_worktrees(repo, git_dir, common)
    for directory in dict.fromkeys(wdir for _, wdir in worktree_pairs):
        error = f"refusing local or invalid attachment for native pre-push in {directory.name!r}"
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError(error)
        try:
            marker = json.loads(_read_regular_bytes_capped(directory / "goodfence-attached.json", 65536, "marker"))
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as exc:
            raise ValueError(error) from exc
        if (not isinstance(marker, dict) or marker.get("mode") != "team"
                or marker.get("schema", 1) != 1 or not isinstance(marker.get("target"), str)
                or not marker["target"].strip()):
            raise ValueError(error)
    for checkout in dict.fromkeys(co for co, _ in worktree_pairs):
        try:
            raw = _read_regular_bytes_capped(checkout / ".goodfence/config.toml", 1 << 20, "policy config")
        except FileNotFoundError:
            continue
        try:
            doc = tomllib.loads(raw.decode())
        except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError) as exc:
            raise ValueError(f"invalid policy config in {checkout}") from exc
        if doc.get("mode", "team") != "team":
            raise ValueError("refusing local policy for native pre-push")


def migrate_managed_pre_push_hook(
    repo_root: Path,
    new_binary: Path,
    expected_sha256: str,
) -> HookMigrationResult:
    """Atomically migrate ONLY known Goodfence-managed hooks to `new_binary`; fail closed on legacy state or missing capability."""
    legacy_findings = check_legacy_upgrade_guard(repo_root)
    if legacy_findings:
        codes = ", ".join(sorted({f["code"] for f in legacy_findings}))
        raise ValueError(f"refusing hook migration due to legacy/invalid policy or state ({codes}): {legacy_findings[0]['detail']}")

    git_dir, common_git_dir = _resolve_git_dirs(repo_root)
    hooks_dir = common_git_dir / "hooks"
    if _custom_hooks(repo_root, git_dir):
        return HookMigrationResult(action="skipped-core.hooksPath", hook_path=hooks_dir / "pre-push")
    _require_team(repo_root, git_dir, common_git_dir)
    if hooks_dir.is_symlink():
        raise ValueError(f"refusing symlinked hooks directory: {hooks_dir}")
    hook_path = hooks_dir / "pre-push"
    if hook_path.is_symlink():
        raise ValueError(f"refusing symlinked pre-push hook: {hook_path}")

    resolved_bin, raw, actual_sha = _load_authenticated_binary(new_binary, expected_sha256)
    supported, reason = probe_native_pre_push_capability(resolved_bin, authenticated_bytes=raw)
    if not supported:
        raise NativePrePushUnsupportedError(
            f"refusing hook upgrade: native binary {resolved_bin} does not implement `hook pre-push` ({reason})"
        )
    # Re-verify binary identity after probe so a concurrent swap cannot install a hook to an unverified path.
    _load_authenticated_binary(new_binary, actual_sha)

    new_body = render_native_pre_push_hook(resolved_bin, actual_sha).encode("utf-8")
    try:
        existing_bytes = _read_regular_bytes_capped(hook_path, 1 << 20, "pre-push hook")
    except FileNotFoundError:
        _atomic_write_executable(hook_path, new_body)
        return HookMigrationResult(
            action="installed",
            hook_path=hook_path,
            binary_path=str(resolved_bin),
            binary_sha256=actual_sha,
        )
    try:
        existing_text = existing_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return HookMigrationResult(action="preserved-custom", hook_path=hook_path)

    if not is_known_managed_hook(existing_text):
        return HookMigrationResult(action="preserved-custom", hook_path=hook_path)

    if existing_bytes != new_body:
        _atomic_write_executable(hook_path, new_body, stat.S_IMODE(hook_path.lstat().st_mode))
    return HookMigrationResult(
        action="migrated",
        hook_path=hook_path,
        binary_path=str(resolved_bin),
        binary_sha256=actual_sha,
    )


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Upgrade managed Goodfence pre-push hook to a verified native binary")
    ap.add_argument("--repo", type=Path, default=Path("."))
    ap.add_argument("--binary", type=Path, default=None)
    ap.add_argument("--expected-sha256", default=None)
    args = ap.parse_args(argv)
    if args.binary is None or args.expected_sha256 is None:
        print(
            "hooks_upgrade: refusing to run: native `hook pre-push` capability requires explicit --binary and --expected-sha256",
            file=sys.stderr,
        )
        return 1
    try:
        res = migrate_managed_pre_push_hook(args.repo, args.binary, args.expected_sha256)
    except (NativePrePushUnsupportedError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"hooks_upgrade: {exc}", file=sys.stderr)
        return 1
    print(f"hooks_upgrade: {res.action} {res.hook_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
