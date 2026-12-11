"""Portable git subprocess helpers, tree readers, and dot-dir-aware repository discovery."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
from io import BytesIO
import os
import posixpath
import re
import stat
import subprocess
from pathlib import Path

from goodfence.agent.launch import run_bounded, subprocess_deadline
from goodfence.config import DEFAULT_EXCLUDE_DIRS, matches_any_glob

IGNORED_DIRS: frozenset[str] = frozenset(DEFAULT_EXCLUDE_DIRS)
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_GIT_C_ESCAPES: dict[str, int] = {
    '"': ord('"'), "\\": ord("\\"), "a": 0x07, "b": 0x08,
    "f": 0x0C, "n": 0x0A, "r": 0x0D, "t": 0x09, "v": 0x0B,
}


def _unquote_git_c_path(raw: str) -> str | None:
    s = raw.removesuffix("\t")
    if len(s) < 2 or s[0] != '"' or s[-1] != '"':
        return None
    inner = s[1:-1]
    buf = bytearray()
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch != "\\":
            if ch == '"':
                return None
            buf.extend(os.fsencode(ch))
            i += 1
            continue
        if i + 1 >= n:
            return None
        nxt = inner[i + 1]
        esc_byte = _GIT_C_ESCAPES.get(nxt)
        if esc_byte is not None:
            buf.append(esc_byte)
            i += 2
            continue
        if i + 3 < n and all(c in "01234567" for c in inner[i + 1 : i + 4]):
            val = int(inner[i + 1 : i + 4], 8)
            if val > 255:
                return None
            buf.append(val)
            i += 4
            continue
        return None
    decoded = os.fsdecode(bytes(buf))
    if not decoded.startswith("b/") or len(decoded) <= 2:
        return None
    return decoded[2:]


_MAX_ENTRIES = 100_000
_MAX_SOURCE = 128 * 1024**2
_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_BASE_FLAGS = (
    "--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.pager=cat",
    "-c", "advice.graftFileDeprecated=false",
)
_ISOLATED_FLAGS = (
    "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-c", "diff.external=",
    "-c", "protocol.allow=never", "-c", "core.attributesFile=/dev/null",
)
_FALLBACK_PATH = ("/usr/local/bin", "/opt/homebrew/bin", *os.defpath.split(os.pathsep))


def _nearest_worktree(path: Path) -> Path | None:
    probe = path.resolve(strict=True)
    device = probe.stat().st_dev
    for parent in (probe, *probe.parents):
        if parent.stat().st_dev != device:
            break
        try:
            (parent / ".git").lstat()
            return parent
        except FileNotFoundError:
            continue
    return None


def _admin_hint(path: Path, prefix: bytes = b"") -> Path | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            raw = os.read(fd, 8193) if stat.S_ISREG(os.fstat(fd).st_mode) else b""
        finally:
            os.close(fd)
        if raw.startswith(prefix) and len(prefix) < len(raw) <= 8192:
            return (path.parent / os.fsdecode(raw[len(prefix):].removesuffix(b"\n"))).resolve()
    except OSError:
        pass
    return None


def _trusted_git_directory(path: Path) -> bool:
    try:
        st = path.stat()
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o002


def _unsafe_git_ancestor(path: Path) -> bool:
    mode = path.stat().st_mode
    return bool(mode & 0o002 and not mode & stat.S_ISVTX)


@lru_cache(maxsize=1)
def _child_git_path() -> str:
    dirs = map(Path, os.defpath.split(os.pathsep))
    return os.pathsep.join(str(p) for p in dirs if p.is_absolute() and _trusted_git_directory(p)) or os.devnull


@lru_cache(maxsize=64)
def _pinned_git(path: str, forbidden: tuple[Path, ...]) -> str:
    for entry in (*path.split(os.pathsep), *_FALLBACK_PATH):
        if not os.path.isabs(entry):
            continue
        directory = Path(os.path.abspath(entry))
        try:
            real_dir = directory.resolve(strict=True)
            executable = (real_dir / "git").resolve(strict=True)
            if any(p.is_relative_to(root) for p in (directory, real_dir, executable) for root in forbidden):
                continue
            target = executable.stat()
            if (stat.S_ISREG(target.st_mode) and target.st_uid in (0, os.geteuid()) and not target.st_mode & 0o002
                    and os.access(executable, os.X_OK) and _trusted_git_directory(real_dir)
                    and _trusted_git_directory(executable.parent)
                    and not any(map(_unsafe_git_ancestor, {*directory.parents, *real_dir.parents, *executable.parents}))):
                return str(executable)
        except (OSError, RuntimeError):
            continue
    raise OSError("no trusted Git executable found")


@lru_cache(maxsize=16)
def _has_no_lazy_fetch(exe: str) -> bool:
    return _spawn_git(exe, Path("/"), [*_ISOLATED_FLAGS, "--no-lazy-fetch", "--version"])[0] == 0


def _spawn_git(
    exe: str, repo: Path, args: list[str], *, ambient: bool = False,
    input_data: bytes | None = None, limit: int = _MAX_SOURCE, prefix: bool = False,
    config_env: dict[str, str] | None = None,
) -> tuple[int, bytes, bytes]:
    repo = repo.absolute()
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(PATH=_child_git_path(), LC_ALL="C")
    if not ambient:
        env.update(
            GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
            GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1", GIT_ALLOW_PROTOCOL="",
            GIT_GRAFT_FILE=os.devnull, GIT_ATTR_NOSYSTEM="1",
        )
    if config_env:
        env["GIT_CONFIG_COUNT"] = str(len(config_env))
        for index, (key, value) in enumerate(config_env.items()):
            env[f"GIT_CONFIG_KEY_{index}"], env[f"GIT_CONFIG_VALUE_{index}"] = key, value
    proc = run_bounded([exe, *_BASE_FLAGS, "-C", str(repo), *args], cwd="/", env=env,
                       input_data=input_data, stdout_limit=limit, prefix=prefix)
    stderr = proc.stderr
    if proc.returncode < 0 and not stderr.strip():
        stderr = f"git killed by signal {-proc.returncode}\n".encode()
    return proc.returncode, proc.stdout, stderr


def _ambient_config(exe: str, repo: Path, args: list[str]) -> tuple[int, bytes, bytes]:
    return _spawn_git(exe, repo, args, ambient=True)


_safe_directories: ContextVar[dict[tuple[str, Path], list[str]] | None] = ContextVar(
    "git_safe_directories", default=None,
)


def _safe_directory_flags(exe: str, root: Path) -> list[str]:
    cache = _safe_directories.get()
    if cache is None:
        return _safe_directory(exe, root)
    key = (exe, root)
    if key not in cache:
        cache[key] = _safe_directory(exe, root)
    return cache[key]


def _safe_directory(exe: str, root: Path) -> list[str]:
    rc, raw, err = _ambient_config(
        exe, Path("/"), ["config", "--includes", "-z", "--type=path", "--get-all", "safe.directory"],
    )
    if rc not in (0, 1):
        raise OSError(err.decode(errors="replace").strip() or "cannot read safe.directory")
    for value in reversed(raw.removesuffix(b"\0").split(b"\0")):
        if not value:
            break  # An empty protected setting resets earlier entries.
        rule = os.fsdecode(value)
        if rule == "*":
            return ["-c", f"safe.directory={root}"]
        if not Path(rule).is_absolute():
            continue
        recursive = rule.endswith("/*")
        allowed = Path(rule[:-1] if recursive else rule).resolve()
        covers = root != allowed and root.is_relative_to(allowed) if recursive else root == allowed
        if covers:
            return ["-c", f"safe.directory={root}"]
    return []


def _driver_overrides(call: Callable[[list[str]], tuple[int, bytes, bytes]]) -> dict[str, str]:
    rc, value, err = call(["config", "--local", "--includes", "--type=bool", "--get", "extensions.worktreeConfig"])
    if rc not in (0, 1):
        raise OSError(err.decode(errors="replace").strip() or "cannot read extensions.worktreeConfig")
    overrides = {"merge.default": "", "merge.renormalize": "false"}
    scopes = ("--local", "--worktree") if value == b"true\n" else ("--local",)
    keys = set()
    for scope in scopes:
        rc, raw, err = call(["config", scope, "--includes", "-z", "--name-only", "--get-regexp", r"^(filter|merge)\."])
        if rc not in (0, 1):
            raise OSError(err.decode(errors="replace").strip() or "cannot enumerate Git drivers")
        keys.update(raw.split(b"\0"))
    drivers = {os.fsdecode(key.rsplit(b".", 1)[0]) for key in keys if key.count(b".") >= 2}
    for driver in sorted(drivers):
        fields = ("clean=", "smudge=", "process=", "required=false") if driver.startswith("filter.") else ("driver=false",)
        for field in fields:
            key, value = field.split("=", 1)
            overrides[f"{driver}.{key}"] = value
    return overrides


@subprocess_deadline(120)
def _git(
    repo: Path, args: list[str], *, input_data: bytes | None = None, ambient: bool = False,
    limit: int = _MAX_SOURCE, prefix: bool = False,
) -> tuple[int, bytes, bytes]:
    try:
        root = _nearest_worktree(repo)
        dot_git = (root or repo) / ".git"
        admin = _admin_hint(dot_git, b"gitdir: ") or dot_git.resolve()
        common = _admin_hint(admin / "commondir") or admin
        exe = _pinned_git(os.environ.get("PATH", ""), (root or repo.resolve(), admin, common))
        if ambient:
            return _ambient_config(exe, repo, args)
        flags = list(_ISOLATED_FLAGS)
        if root is not None:
            flags += _safe_directory_flags(exe, root)

        config_env: dict[str, str] = {}

        def call(argv: list[str]) -> tuple[int, bytes, bytes]:
            return _spawn_git(exe, repo, [*flags, *argv], input_data=input_data, limit=limit,
                              prefix=prefix, config_env=config_env)

        if _has_no_lazy_fetch(exe):
            flags.append("--no-lazy-fetch")
        elif root is not None and (args[0] not in {"config", "rev-parse", "worktree", "symbolic-ref", "ls-files"} or "--verify" in args):
            rc, _, err = call(["config", "--includes", "--name-only", "--get-regexp",
                               r"^(extensions\.partialclone|remote\..*\.promisor)$"])
            if rc != 1 or next((common / "objects" / "pack").glob("*.promisor"), None) is not None:
                raise OSError(err.decode(errors="replace").strip() or "promisor repository requires Git with --no-lazy-fetch")
        if "ls-files" in args and "--others" in args:
            rc, output, err = _ambient_config(exe, repo, ["config", "--includes", "-z", "--type=path", "--get", "core.excludesFile"])
            if rc == 0 and output.endswith(b"\0"):
                flags += ["-c", f"core.excludesFile={os.fsdecode(output[:-1])}"]
            elif rc != 1:
                raise OSError(err.decode(errors="replace").strip() or "cannot read core.excludesFile")
        if args[0] == "merge-tree" or "diff" in args:
            for key, value in _driver_overrides(call).items():
                if "=" in key:
                    config_env[key] = value
                else:
                    flags += ["-c", f"{key}={value}"]
        return call(args)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        return 128, b"", str(exc).encode(errors="backslashreplace")


def run_git(repo: Path, args: list[str], *, input_data: bytes | None = None) -> tuple[int, str, str]:
    if args[:1] == ["merge-base"] and len(args) == 3:
        return merge_base_of(repo, *args[1:])
    rc, out, err = run_git_bytes(repo, args, input_data=input_data)
    return rc, out.decode(errors="surrogateescape"), err.decode(errors="replace")


def run_git_bytes(repo: Path, args: list[str], *, input_data: bytes | None = None) -> tuple[int, bytes, bytes]:
    return _git(repo, args, input_data=input_data)


def _git_path(repo: Path, args: list[str], *, ambient: bool = False) -> tuple[Path | None, str | None]:
    rc, out, err = _git(repo, ["rev-parse", *args], ambient=ambient)
    if rc != 0 or not out.endswith(b"\n") or len(out) == 1 or b"\0" in out:
        return None, err.decode(errors="replace").strip() or f"invalid Git path output for {args}"
    path = Path(os.fsdecode(out[:-1]))
    if not ambient and not path.is_absolute():
        return None, "Git returned a relative repository path"
    return repo / path, None


def git_hooks_path(repo: Path) -> tuple[Path | None, str | None]:
    return _git_path(repo, ["--git-path", "hooks"], ambient=True)


def resolve_git_common_dir(repo: Path) -> tuple[Path | None, str | None]:
    return _git_path(repo, ["--path-format=absolute", "--git-common-dir"])


def is_default_hooks_path(hooks: Path, common: Path) -> bool:
    default = common / "hooks"
    try:
        return hooks.samefile(default)
    except FileNotFoundError:
        return hooks.resolve() == default.resolve()


def resolve_git_worktree_paths(repo: Path) -> tuple[list[Path], str | None]:
    paths: list[Path] = []
    root, err = discover_git_toplevel(repo)
    if root is None:
        return [], err or "not a git repository"
    for flag in ("--absolute-git-dir", "--git-common-dir"):
        path, err = _git_path(repo, ["--path-format=absolute", flag])
        if path is None:
            return [], err
        paths.append(path.resolve())
    rc, out, err_b = run_git_bytes(repo, ["worktree", "list", "--porcelain", "-z"])
    if rc != 0 or not out.endswith(b"\0\0"):
        return [], err_b.decode(errors="replace").strip() or "incomplete git worktree list"
    worktrees = []
    for rec in out[:-2].split(b"\0\0"):
        field, _, rest = rec.partition(b"\0")
        path = Path(os.fsdecode(field.removeprefix(b"worktree ")))
        fields = rest.split(b"\0")
        if (not field.startswith(b"worktree ") or not path.is_absolute()
                or (b"bare" not in fields and not any(
                    f.startswith(b"HEAD ") and _OID.fullmatch(os.fsdecode(f[5:])) for f in fields))):
            return [], "malformed git worktree list record"
        worktrees.append(path.resolve())
    if root not in worktrees:
        return [], "git worktree list omitted the current repository"
    return list(dict.fromkeys([root, *paths, *worktrees])), None



def cat_file_batch_check(repo: Path, oids: list[str]) -> tuple[dict[str, tuple[str, int]], str | None]:
    if len(oids) > _MAX_ENTRIES:
        return {}, "git batch entry limit exceeded"
    unique = sorted(set(oids))
    if not unique:
        return {}, None
    if not all(_OID.fullmatch(oid) for oid in unique):
        return {}, "invalid Git object ID in batch"
    payload = ("\n".join(unique) + "\n").encode("ascii")
    rc, out, err = _git(repo, ["cat-file", "--batch-check"], input_data=payload, limit=len(unique) * 100)
    if rc != 0:
        return {}, err.decode(errors="replace").strip() or "git cat-file --batch-check failed"
    lines = out.splitlines(keepends=True)
    if len(lines) != len(unique):
        return {}, "unexpected git cat-file --batch-check line count"
    info = {}
    for oid, line in zip(unique, lines):
        match = re.fullmatch(rb"([0-9a-f]+) (blob|tree|commit|tag) ([0-9]{1,20})\n", line)
        if match is None or match[1] != oid.encode("ascii"):
            return {}, f"missing or malformed git object `{oid}`"
        info[oid] = (match[2].decode("ascii"), int(match[3]))
    return info, None


def peek_blob_prefix(repo: Path, oid: str, max_bytes: int = 8192) -> tuple[bytes, str | None]:
    if not _OID.fullmatch(oid) or not 0 <= max_bytes <= 8192:
        return b"", "invalid Git blob prefix request"
    if max_bytes == 0:
        return b"", None
    rc, out, err = _git(repo, ["cat-file", "blob", oid], limit=max_bytes, prefix=True)
    return (out, None) if rc == 0 else (b"", err.decode(errors="replace").strip() or f"cannot read blob {oid}")


def git_diff_raw_z(
    repo: Path,
    base: str,
    head: str,
) -> tuple[list[tuple[str, str, str, str, str, bytes]], str | None]:
    rc, out_b, err_b = run_git_bytes(
        repo, ["-c", "core.quotePath=false", "diff", "--raw", "-z", "--no-renames", "--no-abbrev", base, head]
    )
    if rc != 0:
        return [], err_b.decode("utf-8", errors="replace").strip() or f"git diff --raw failed for {base}..{head}"
    if not out_b:
        return [], None
    tokens = out_b[:-1].split(b"\0")
    if not out_b.endswith(b"\0") or len(tokens) % 2 or len(tokens) > 2 * _MAX_ENTRIES:
        return [], "invalid or excessive git diff --raw records"
    entries = []
    for meta, path in zip(tokens[::2], tokens[1::2]):
        parts = meta[1:].decode("ascii", errors="replace").split()
        if not meta.startswith(b":") or len(parts) != 5 or not path:
            return [], f"malformed git diff --raw record: {meta!r}"
        entries.append((*parts, path))
    return sorted(entries, key=lambda item: item[5]), None



def list_tree_entries_raw(repo: Path, tree_or_rev: str) -> tuple[dict[bytes, tuple[str, str, str]], str | None]:
    rc, out_b, err_b = run_git_bytes(repo, ["ls-tree", "-r", "-z", "--end-of-options", tree_or_rev])
    if rc != 0:
        return {}, err_b.decode("utf-8", errors="replace").strip() or f"git ls-tree failed for `{tree_or_rev}`"
    entries: dict[bytes, tuple[str, str, str]] = {}
    if out_b.count(b"\0") > _MAX_ENTRIES:
        return {}, f"git ls-tree exceeds {_MAX_ENTRIES} entries"
    if out_b and not out_b.endswith(b"\0"):
        return {}, "invalid git ls-tree records"
    for rec in out_b[:-1].split(b"\0") if out_b else ():
        meta, _, path = rec.partition(b"\t")
        parts = meta.decode("ascii", errors="replace").split()
        if not path or path in entries or len(parts) != 3 or not _OID.fullmatch(parts[2]):
            return {}, "invalid git ls-tree record"
        entries[path] = (parts[0], parts[1], parts[2])
    return entries, None



def git_diff_literal_patch(repo: Path, base: str, head: str, raw_paths: list[bytes]) -> tuple[bytes, str | None]:
    if not raw_paths:
        return b"", None
    rc, out, err = run_git_bytes(repo, [
        "--literal-pathspecs", "-c", "core.quotePath=false",
        "diff", "--text", "--no-ext-diff", "--no-textconv", "--full-index", "--no-renames", "--no-color",
        "--src-prefix=a/", "--dst-prefix=b/", base, head, "--", *map(os.fsdecode, raw_paths),
    ])
    return (out, None) if rc == 0 else (b"", err.decode(errors="replace").strip() or "git diff patch failed")


def git_grep_literal_word_z(repo: Path, rev: str, symbol: str) -> tuple[list[bytes], str | None]:
    rc, out_b, err_b = run_git_bytes(repo, ["grep", "-l", "-z", "-a", "-w", "-F", "-e", symbol, rev])
    if rc == 1:
        return [], None
    if rc != 0:
        return [], err_b.decode("utf-8", errors="replace").strip() or f"git grep failed for `{symbol}`"
    prefix = rev.encode("ascii") + b":"
    paths = {rec[len(prefix) :] if rec.startswith(prefix) else rec for rec in out_b.split(b"\x00") if rec}
    return sorted(paths), None



def is_git_repo(repo: Path) -> bool:
    return resolve_git_toplevel(repo) is not None


def discover_git_toplevel(path: Path) -> tuple[Path | None, str | None]:
    try:
        path = path.absolute()
        root = _nearest_worktree(path)
        if root is None:
            return None, None
        top, err = _git_path(path, ["--show-toplevel"])
        if top is None:
            return None, err
        if not top.samefile(root):
            return None, "Git toplevel does not match the containing .git entry"
        return root, None
    except (OSError, RuntimeError) as exc:
        return None, str(exc)


def resolve_git_toplevel(path: Path) -> Path | None:
    return discover_git_toplevel(path)[0]


def resolve_git_dir(repo: Path) -> Path | None:
    path, _ = _git_path(repo, ["--absolute-git-dir"])
    return path.resolve() if path is not None else None


def shallow_status(repo: Path) -> tuple[bool, str | None]:
    rc, out, err = run_git(repo, ["rev-parse", "--is-shallow-repository"])
    if rc != 0 or out not in ("true\n", "false\n"):
        return True, err.strip() or "invalid Git shallow repository status"
    return out == "true\n", None


def is_shallow_repo(repo: Path) -> bool:
    return shallow_status(repo)[0]


_revisions: ContextVar[dict[tuple[Path, str], tuple[str | None, str | None]] | None] = ContextVar(
    "git_revision_snapshot", default=None,
)


@contextmanager
def git_revision_snapshot():
    token = _revisions.set({})
    directories_token = _safe_directories.set({})
    try:
        yield
    finally:
        _safe_directories.reset(directories_token)
        _revisions.reset(token)


def _oid_line(out: str) -> str | None:
    oid = out.removesuffix("\n")
    return oid if out.endswith("\n") and _OID.fullmatch(oid) else None


def resolve_commit(repo: Path, ref: str) -> tuple[str | None, str | None]:
    return _resolve_commit(repo, ref, _revisions.get())


def _resolve_commit(repo, ref, snapshot):
    key = (repo, ref)
    if snapshot is not None and key in snapshot:
        return snapshot[key]
    rc, out, err = run_git(repo, ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"])
    oid = _oid_line(out) if rc == 0 else None
    result = (oid, None) if oid is not None else (
        None, err.strip() or f"invalid commit response for `{ref}`",
    )
    if snapshot is not None:
        snapshot[key] = result
    return result


def merge_base_of(repo: Path, first: str, second: str) -> tuple[int, str, str]:
    snapshot = _revisions.get()
    a, err_a = (first, None) if _OID.fullmatch(first) else _resolve_commit(repo, first, snapshot)
    b, err_b = (second, None) if _OID.fullmatch(second) else _resolve_commit(repo, second, snapshot)
    if a is None or b is None:
        return 128, "", err_a or err_b or "cannot resolve merge-base inputs"
    rc, raw, err = run_git_bytes(repo, ["merge-base", a, b])
    text = raw.decode(errors="replace")
    if rc == 0 and _oid_line(text) is None:
        return 128, "", "invalid Git merge-base response"
    return rc, text, err.decode(errors="replace")


def resolve_target_ref(
    repo: Path,
    cli_target: str | None = None,
    config_target: str | None = None,
) -> tuple[str | None, str | None]:
    if cli_target and cli_target.strip():
        return cli_target.strip(), None
    if config_target and config_target.strip():
        return config_target.strip(), None
    rc, out, _ = run_git(repo, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
    if rc == 0 and out.strip():
        return out.strip(), None
    rc_full, out_full, _ = run_git(repo, ["symbolic-ref", "refs/remotes/origin/HEAD"])
    if rc_full == 0 and out_full.strip():
        return out_full.strip(), None
    return (
        None,
        "cannot determine protected target ref: pass `--target <ref>`, set `target` in `.goodfence/config.toml`, "
        "or configure `refs/remotes/origin/HEAD` (refusing unsafe HEAD~1/@{upstream} fallback)",
    )


def resolve_merge_base(
    repo: Path,
    target_ref: str | None,
    *,
    config_target: str | None = None,
) -> tuple[str | None, str | None]:
    if not is_git_repo(repo):
        return None, "not a git repository"
    shallow, err = shallow_status(repo)
    if shallow:
        return None, err or "shallow clone detected: fetch full history before running goodfence check"
    resolved_target, err = resolve_target_ref(repo, cli_target=target_ref, config_target=config_target)
    if err is not None or resolved_target is None:
        return None, err or "missing target ref"
    rc, out, mb_err = run_git(repo, ["merge-base", "HEAD", resolved_target])
    if rc != 0 or not out.strip():
        detail = mb_err.strip() or f"ref `{resolved_target}` not found or unrelated to HEAD"
        return None, f"cannot resolve `git merge-base HEAD {resolved_target}`: {detail}"
    return out.strip(), None


def compute_prospective_merge_tree(repo: Path, target_commit: str, head_ref: str = "HEAD") -> tuple[str | None, str | None]:
    head, head_err = resolve_commit(repo, head_ref)
    if head is None or not _OID.fullmatch(target_commit):
        return None, head_err or "invalid prospective merge target"
    rc, out, err = run_git(repo, ["merge-tree", "--write-tree", target_commit, head])
    if rc == 0:
        oid = _oid_line(out)
        return (oid, None) if oid else (None, "invalid git merge-tree response")
    if rc == 1:
        return None, f"merge conflict between `{head_ref}` and target `{target_commit[:12]}`; resolve conflicts before running CI check"
    return None, err.strip() or f"`git merge-tree --write-tree` failed (rc={rc})"



def list_tree_entries(repo: Path, tree_or_rev: str) -> tuple[list[tuple[str, str, str, str]], str | None]:
    raw, err = list_tree_entries_raw(repo, tree_or_rev)
    return [(*entry, os.fsdecode(path)) for path, entry in raw.items()], err


@subprocess_deadline(120)
def read_blobs_batch(repo: Path, oids: list[str]) -> tuple[dict[str, bytes], str | None]:
    info, err = cat_file_batch_check(repo, oids)
    if err is not None or not info:
        return {}, err
    if any(kind != "blob" for kind, _ in info.values()):
        return {}, "git batch contains a non-blob object"
    total = sum(size for _, size in info.values())
    if total > _MAX_SOURCE:
        return {}, "git batch source byte limit exceeded"
    headers = {oid: f"{oid} blob {size}\n".encode("ascii") for oid, (_, size) in info.items()}
    payload = ("\n".join(info) + "\n").encode("ascii")
    limit = total + sum(len(header) + 1 for header in headers.values())
    rc, out, stderr = _git(repo, ["cat-file", "--batch"], input_data=payload, limit=limit)
    if rc != 0:
        return {}, stderr.decode(errors="replace").strip() or "git cat-file --batch failed"
    result = {}
    pos = 0
    for oid, header in headers.items():
        start = pos + len(header)
        end = start + info[oid][1]
        if not out.startswith(header, pos) or out[end:end + 1] != b"\n":
            return {}, f"invalid git cat-file --batch response for {oid}"
        result[oid] = out[start:end]
        pos = end + 1
    return (result, None) if pos == len(out) else ({}, "extra content in git batch response")


def read_git_file(repo: Path, rev: str, rel_path: str) -> tuple[str | None, str | None]:
    while rel_path.startswith("./"):
        rel_path = rel_path[2:]
    args = ["--literal-pathspecs", "ls-tree", "-z", "--end-of-options", rev, "--", rel_path]
    rc, output, err = run_git_bytes(repo, args)
    if rc != 0:
        return None, err.decode(errors="replace").strip() or f"git ls-tree failed for {rev}:{rel_path}"
    if not output:
        return None, None
    meta, _, path = output.partition(b"\t")
    fields = meta.decode(errors="replace").split()
    if len(fields) != 3 or path != os.fsencode(rel_path) + b"\0":
        return None, f"malformed git ls-tree response for {rev}:{rel_path}"
    mode, obj_type, oid = fields
    if obj_type != "blob" or mode not in ("100644", "100755"):
        return None, f"{rel_path} at `{rev}` is not a regular file (mode={mode}, type={obj_type})"
    blobs, err = read_blobs_batch(repo, [oid])
    return (blobs[oid].decode(errors="replace"), None) if err is None else (None, err)


def git_diff_name_status_z(
    repo: Path,
    rev_a: str,
    rev_b: str | None = None,
    *,
    rename_threshold: int = 90,
) -> tuple[list[tuple[str, str, str]], str | None]:
    args = ["diff", "--name-status", "-z", "--no-ext-diff", "--no-textconv", f"-M{rename_threshold}%"]
    args += [rev_a, rev_b] if rev_b is not None else ["--ignore-submodules=dirty", rev_a]
    rc, out_b, err_b = run_git_bytes(repo, args)
    if rc != 0:
        return [], err_b.decode("utf-8", errors="replace").strip() or f"git diff failed against {rev_a}"
    if out_b and (not out_b.endswith(b"\0") or out_b.count(b"\0") > 3 * _MAX_ENTRIES):
        return [], "invalid or excessive git name-status records"
    tokens = out_b.split(b"\0")
    entries: list[tuple[str, str, str]] = []
    seen_new: set[str] = set()
    i = 0
    while i < len(tokens):
        raw_st = tokens[i].decode("ascii", errors="replace")
        i += 1
        if not raw_st:
            continue
        if raw_st.startswith(("R", "C")):
            if i + 1 >= len(tokens) or not tokens[i] or not tokens[i + 1]:
                return [], "truncated git rename record"
            old_p = os.fsdecode(tokens[i])
            new_p = os.fsdecode(tokens[i + 1])
            i += 2
            entries.append((raw_st, old_p, new_p))
            seen_new.add(new_p)
        else:
            if i >= len(tokens) or not tokens[i]:
                return [], "truncated git name-status record"
            path = os.fsdecode(tokens[i])
            i += 1
            entries.append((raw_st, path, path))
            seen_new.add(path)

    if rev_b is None:
        rc_u, out_u, err_u = run_git_bytes(repo, ["ls-files", "-z", "--others", "--exclude-standard"])
        if rc_u != 0:
            return [], err_u.decode("utf-8", errors="replace").strip() or "git ls-files failed"
        if dir_err := _ls_files_dir_error(err_u):
            return [], dir_err
        for rec in out_u.split(b"\x00"):
            rel = os.fsdecode(rec)
            if rel and rel not in seen_new:
                entries.append(("A", rel, rel))
                seen_new.add(rel)
        if (tracked := _worktree_reads.get()) is not None:
            root_res = repo.resolve()
            try:
                for st, _, new_p in entries:
                    if st != "D":
                        _record_worktree_path(tracked, root_res / new_p, new_p)
            except ValueError as exc:
                return [], str(exc)
    return entries, None


def git_added_lines_by_file(
    repo: Path, base_rev: str, *, head_tree: str | None = None,
) -> tuple[dict[str, list[tuple[int, str]]], str | None]:
    args = [
        "-c", "core.quotePath=false", "diff", "--text", "--unified=0",
        "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/",
    ]
    args += [base_rev, head_tree] if head_tree is not None else ["--ignore-submodules=dirty", base_rev]
    rc, out_b, err_b = run_git_bytes(repo, args)
    if rc != 0:
        return {}, err_b.decode("utf-8", errors="replace").strip() or f"git diff failed against {base_rev}"
    added: dict[str, list[tuple[int, str]]] = {}
    diff_paths: set[str] = set()
    cur_file: str | None = None
    cur_line = rem_old = rem_new = 0
    for segment in BytesIO(out_b):
        line = segment.removesuffix(b"\n")
        raw_line = os.fsdecode(line)
        if rem_old > 0 or rem_new > 0:
            if raw_line.startswith("+") and rem_new > 0:
                if cur_file is not None:
                    added.setdefault(cur_file, []).append((cur_line, line[1:].decode(errors="replace")))
                cur_line += 1
                rem_new -= 1
                continue
            if raw_line.startswith("-") and rem_old > 0:
                rem_old -= 1
                continue
            if raw_line.startswith(" ") and rem_old > 0 and rem_new > 0:
                cur_line += 1
                rem_old -= 1
                rem_new -= 1
                continue
            if raw_line.startswith("\\ No newline at end of file"):
                continue
            rem_old = rem_new = 0

        if raw_line.startswith("diff --git "):
            cur_file = None
            continue
        if raw_line.startswith("Binary files ") and raw_line.endswith(" differ"):
            return {}, f"git diff reported binary difference (cannot inspect added lines): {raw_line}"
        if raw_line.startswith("+++ "):
            rest = raw_line[4:]
            if rest in ("/dev/null", "/dev/null\t"):
                cur_file = None
                continue
            cur_file = rest[2:].removesuffix("\t") if rest.startswith("b/") else _unquote_git_c_path(rest)
            if cur_file is not None:
                diff_paths.add(cur_file)
                continue
            return {}, f"unparseable git diff header: {raw_line!r}"
        if raw_line.startswith("@@ "):
            m = _HUNK_RE.match(raw_line)
            if m is None:
                return {}, f"unparseable hunk header: {raw_line!r}"
            rem_old = int(m.group(2)) if m.group(2) is not None else 1
            cur_line = int(m.group(3))
            rem_new = int(m.group(4)) if m.group(4) is not None else 1
            continue

    if head_tree is None:
        root_res = repo.resolve()
        if (tracked := _worktree_reads.get()) is not None:
            try:
                for rel in diff_paths:
                    _record_worktree_path(tracked, root_res / rel, rel)
            except ValueError as exc:
                return {}, str(exc)
        rc_u, out_u, err_u = run_git_bytes(repo, ["ls-files", "-z", "--others", "--exclude-standard"])
        if rc_u != 0:
            return {}, err_u.decode("utf-8", errors="replace").strip() or "git ls-files failed"
        if dir_err := _ls_files_dir_error(err_u):
            return {}, dir_err
        remaining = _MAX_SOURCE
        for rec in filter(None, out_u.split(b"\0")):
            rel = os.fsdecode(rec)
            if rel in added:
                continue
            try:
                source = _read_source(root_res, rel, remaining)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except (OSError, ValueError) as exc:
                return {}, f"cannot read untracked file `{rel}`: {exc}"
            if source is None:
                continue
            text, size = source
            remaining -= size
            raw_lines = text.split("\n")
            if raw_lines and raw_lines[-1] == "":
                raw_lines.pop()
            added[rel] = [(idx, ln) for idx, ln in enumerate(raw_lines, start=1)]
    return added, None


def _path_is_excluded(rel: str, excluded_dirs: frozenset[str], skip_globs: tuple[str, ...]) -> bool:
    return (rel == ".goodfence" or rel.startswith(".goodfence/")
            or any(part in excluded_dirs for part in rel.split("/")[:-1]) or matches_any_glob(rel, skip_globs))


def walk_tree_files(
    repo: Path, tree_or_rev: str, extensions: frozenset[str], *,
    exclude_dirs: tuple[str, ...] | frozenset[str] | None = None,
    generated_globs: tuple[str, ...] = (), vendor_globs: tuple[str, ...] = (),
) -> tuple[dict[str, str], str | None]:
    entries, err = list_tree_entries(repo, tree_or_rev)
    if err is not None:
        return {}, err
    excluded = IGNORED_DIRS if exclude_dirs is None else (frozenset(exclude_dirs) - {".goodfence"}) | {".git"}
    skip_globs = tuple(generated_globs) + tuple(vendor_globs)

    wanted: list[tuple[str, str]] = []
    for mode, obj_type, oid, rel in entries:
        if obj_type != "blob" or mode not in ("100644", "100755"):
            continue
        ext = posixpath.splitext(rel)[1].lower()
        if ext not in extensions:
            continue
        if _path_is_excluded(rel, excluded, skip_globs):
            continue
        wanted.append((rel, oid))

    blobs, blob_err = read_blobs_batch(repo, [oid for _, oid in wanted])
    if blob_err is not None:
        return {}, blob_err

    sources: dict[str, str] = {}
    for rel, oid in sorted(wanted):
        if oid not in blobs:
            return {}, f"missing git blob `{oid}` for `{rel}`"
        sources[rel] = blobs[oid].decode("utf-8", errors="replace")
    return sources, None


_FileId = tuple[int, int, int, int]
_ReadMap = dict[Path, tuple[str, _FileId]]
_worktree_reads: ContextVar[_ReadMap | None] = ContextVar("goodfence_worktree_reads", default=None)


def _ls_files_dir_error(err: bytes) -> str | None:
    if b"could not open directory" not in err:
        return None
    lines = err.decode("utf-8", errors="replace").splitlines()
    return next((ln.strip() for ln in lines if "could not open directory" in ln), "git ls-files could not open directory")


def _source_identity(st: os.stat_result) -> _FileId:
    return st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _record_worktree_identity(seen: _ReadMap, path: Path, rel: str, ident: _FileId) -> None:
    prev = seen.get(path)
    if prev is not None and prev[1] != ident:
        raise ValueError(f"cannot read worktree source `{rel}`: file modified during check")
    seen[path] = (rel, ident)


def _record_worktree_path(seen: _ReadMap, path: Path, rel: str) -> None:
    try:
        st = path.lstat()
    except OSError:
        return
    if stat.S_ISREG(st.st_mode):
        _record_worktree_identity(seen, path, rel, _source_identity(st))


def verify_worktree_reads(seen: _ReadMap) -> None:
    for path, (rel, ident) in seen.items():
        try:
            st = path.lstat()
        except OSError as exc:
            raise ValueError(f"cannot read worktree source `{rel}`: file modified during check ({exc})") from exc
        if not stat.S_ISREG(st.st_mode) or _source_identity(st) != ident:
            raise ValueError(f"cannot read worktree source `{rel}`: file modified during check")


@contextmanager
def track_worktree_reads():
    reads: _ReadMap = {}
    token = _worktree_reads.set(reads)
    try:
        yield reads
    finally:
        _worktree_reads.reset(token)


def _read_source(repo: Path, rel: str, remaining: int, seen: _ReadMap | None = None) -> tuple[str, int] | None:
    parent = repo
    for part in rel.split("/")[:-1]:
        parent = parent / part
        if parent.is_symlink():
            return None
    path = repo / rel
    limit = min(remaining, _MAX_SOURCE)
    limit_error = f"cannot read worktree source `{rel}`: worktree source exceeds read limit"
    for _ in range(3):
        if not stat.S_ISREG(path.lstat().st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                return None
            if before.st_size > limit:
                raise ValueError(limit_error)
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(before.st_size + 1)
            after = os.fstat(fd)
            if max(len(data), after.st_size) > limit:
                raise ValueError(limit_error)
        finally:
            os.close(fd)
        ident = _source_identity(before)
        if ident == _source_identity(after) and len(data) == before.st_size:
            if seen is not None:
                _record_worktree_identity(seen, path, rel, ident)
            if (active := _worktree_reads.get()) is not None:
                _record_worktree_identity(active, path, rel, ident)
            return data.decode(errors="replace").replace("\r\n", "\n").replace("\r", "\n"), len(data)
    raise ValueError(f"cannot read worktree source `{rel}`: file modified during read")


def walk_repo_files(
    repo: Path, extensions: frozenset[str], *,
    exclude_dirs: tuple[str, ...] | frozenset[str] | None = None,
    generated_globs: tuple[str, ...] = (), vendor_globs: tuple[str, ...] = (),
) -> dict[str, str]:
    sources: dict[str, str] = {}
    seen: _ReadMap = {}
    remaining = _MAX_SOURCE
    root = repo.resolve()
    excluded = IGNORED_DIRS if exclude_dirs is None else (frozenset(exclude_dirs) - {".goodfence"}) | {".git"}
    skip_globs = tuple(generated_globs) + tuple(vendor_globs)

    toplevel, discovery_error = discover_git_toplevel(root)
    if discovery_error is not None:
        raise ValueError(discovery_error)
    if toplevel is not None:
        rc, output, err = run_git_bytes(root, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"])
        if rc != 0:
            raise ValueError(err.decode(errors="replace").strip() or "git ls-files failed")
        if dir_err := _ls_files_dir_error(err):
            raise ValueError(dir_err)
        if output and not output.endswith(b"\0"):
            raise ValueError("incomplete git ls-files output")
        paths = sorted({os.fsdecode(path) for path in output.split(b"\0") if path})
    else:
        def onerror(exc: OSError) -> None:
            if not isinstance(exc, (FileNotFoundError, NotADirectoryError)):
                rel = os.path.relpath(exc.filename or root, root)
                raise ValueError(f"cannot read worktree source `{rel}`: {exc}") from exc

        paths = []
        for directory, dirs, files in os.walk(root, onerror=onerror):
            parent = Path(directory)
            if parent == root and ".goodfence" in dirs:
                dirs.remove(".goodfence")
            dirs[:] = sorted(d for d in dirs if d not in excluded)
            paths.extend((parent / name).relative_to(root).as_posix() for name in sorted(files))
    for rel in paths:
        if posixpath.splitext(rel)[1].lower() not in extensions or _path_is_excluded(rel, excluded, skip_globs):
            continue
        try:
            source = _read_source(root, rel, remaining, seen=seen)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            raise ValueError(f"cannot read worktree source `{rel}`: {exc}") from exc
        if source is not None:
            sources[rel], size = source
            remaining -= size
    verify_worktree_reads(seen)
    return sources
