"""Portable git subprocess helpers, tree readers, and dot-dir-aware repository discovery."""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import contextmanager, suppress
from contextvars import ContextVar, copy_context
from functools import lru_cache
import os
import posixpath
import re
import stat
import subprocess
from pathlib import Path
from types import MappingProxyType

from goodfence.agent.prepush_refs import _ls_files_dir_error, audit_records, index_record, symref_no_recurse, target_specs
from goodfence.agent.launch import attribute_merge, run_bounded, subprocess_deadline
from goodfence.source_io import (
    sticky_temp, git_ceiling, _read_at,
    _FileId as _FileId, _ReadMap as _ReadMap, _record_worktree_identity as _record_worktree_identity,
    _record_worktree_path as _record_worktree_path, _source_identity as _source_identity,
    _worktree_reads as _worktree_reads, read_worktree_source_bytes,
    track_worktree_reads as track_worktree_reads, verify_worktree_reads as verify_worktree_reads,
)
from goodfence.blob_facts import RawBlob, decode_legacy_source
from goodfence.config import DEFAULT_EXCLUDE_DIRS, matches_any_glob
from goodfence import git_records
from goodfence.git_diff_parse import (
    _GIT_C_ESCAPES as _GIT_C_ESCAPES, _HUNK_RE as _HUNK_RE,
    _unquote_git_c_path as _unquote_git_c_path, parse_added_lines, parse_raw_diff,
)

IGNORED_DIRS: frozenset[str] = frozenset(DEFAULT_EXCLUDE_DIRS)
_MAX_ENTRIES = git_records.MAX_GIT_ENTRIES
_MAX_SOURCE = git_records.MAX_GIT_BYTES
_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_BASE_FLAGS = (
    "--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.pager=cat",
    "-c", "advice.graftFileDeprecated=false",
)
_ISOLATED_FLAGS = (
    "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-c", "diff.external=",
    "-c", "protocol.allow=never", "-c", "core.attributesFile=/dev/null",
)
_object_source: ContextVar[tuple[Path, str] | None] = ContextVar("object_source", default=None)
_FALLBACK_PATH = ("/usr/local/bin", "/opt/homebrew/bin", *os.defpath.split(os.pathsep))


def _nearest_worktree(path: Path) -> Path | None:
    probe = path.resolve(strict=True)
    device = probe.stat().st_dev
    for idx, parent in enumerate((probe, *probe.parents)):
        if (info := parent.stat()).st_dev != device or sticky_temp(info):
            return None if info.st_dev != device else _after_sticky_boundary((probe, *probe.parents)[idx:], device)
        try:
            (parent / ".git").lstat()
            return parent
        except FileNotFoundError:
            continue
    return None


def _admin_hint(path: Path, prefix: bytes = b"") -> Path | None:
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if prefix and stat.S_ISDIR(path.lstat().st_mode):
            return None
        raw, _ = _read_at(fd, path.name, 8192)
    except FileNotFoundError:
        if not prefix:
            return None
        raise
    finally:
        os.close(fd)
    pointer = raw.removeprefix(prefix).rstrip(b"\r\n")
    if not raw.startswith(prefix) or not pointer or b"\n" in pointer or b"\r" in pointer:
        raise ValueError("invalid Git administrative pointer")
    return (path.parent / os.fsdecode(pointer)).resolve(strict=True)


def _trusted_git_directory(path: Path) -> bool:
    try:
        st = path.stat()
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o022


def _unsafe_git_ancestor(path: Path) -> bool:
    mode = path.stat().st_mode
    return bool(mode & 0o022 and not mode & stat.S_ISVTX)


@lru_cache(maxsize=1)
def _child_git_path() -> str:
    dirs = map(Path, os.defpath.split(os.pathsep))
    return os.pathsep.join(str(p) for p in dirs if p.is_absolute() and _trusted_git_directory(p)) or os.devnull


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
            if (stat.S_ISREG(target.st_mode) and target.st_uid in (0, os.geteuid()) and not target.st_mode & 0o022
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
    env.update(PATH=_child_git_path(), LC_ALL="C", **git_ceiling(str(repo)))
    if not ambient or not git_records.ambient_paths():
        env.update(
            GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_SYSTEM=os.devnull, GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
            GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1", GIT_ALLOW_PROTOCOL="",
            GIT_GRAFT_FILE=os.devnull, GIT_ATTR_NOSYSTEM="1",
        )
    if not ambient and (source := _object_source.get()) and repo == source[0]:
        env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = source[1]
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


_safe_directories: ContextVar[dict[tuple[str, Path], list[str]] | None] = ContextVar("git_safe_directories", default=None)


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
        exe, Path("/"), ["config", "--no-includes", "-z", "--type=path", "--get-all", "safe.directory"],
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


@subprocess_deadline(120)
def _git(
    repo: Path, args: list[str], *, input_data: bytes | None = None, ambient: bool = False, bare: bool = False,
    limit: int = _MAX_SOURCE, prefix: bool = False,
) -> tuple[int, bytes, bytes]:
    try:
        root = repo if bare else _nearest_worktree(repo)
        if root is None:
            raise ValueError("not a git repository")
        dot_git = root / ".git"
        admin = root if bare else _admin_hint(dot_git, b"gitdir: ") or dot_git.resolve()
        common = _admin_hint(admin / "commondir") or admin
        config = git_records.audit_git_admin(common, admin, _read_at)
        exe = _pinned_git(os.environ.get("PATH", ""), (root, admin, common))
        if ambient:
            return _ambient_config(exe, repo, args)
        flags = [*_ISOLATED_FLAGS, "-c", "merge.default=", "-c", "merge.renormalize=false"]
        flags += _safe_directory_flags(exe, root)
        def call(argv: list[str]) -> tuple[int, bytes, bytes]:
            return _spawn_git(exe, repo, [*flags, *argv], input_data=input_data, limit=limit,
                              prefix=prefix, config_env=config[1])

        if _has_no_lazy_fetch(exe):
            flags.append("--no-lazy-fetch")
        elif (args[0] not in {"config", "rev-parse", "worktree", "symbolic-ref", "ls-files"} or "--verify" in args):
            rc, _, err = call(["config", "--no-includes", "--name-only", "--get-regexp",
                               r"^(extensions\.partialclone|remote\..*\.promisor)$"])
            if rc != 1 or next((common / "objects" / "pack").glob("*.promisor"), None) is not None:
                raise OSError(err.decode(errors="replace").strip() or "promisor repository requires Git with --no-lazy-fetch")
        if "ls-files" in args and "--others" in args:
            rc, output, err = _ambient_config(exe, repo, ["config", "--no-includes", "-z", "--type=path", "--get", "core.excludesFile"])
            if rc == 0 and output.endswith(b"\0"):
                flags += ["-c", f"core.excludesFile={os.fsdecode(output[:-1])}"]
            elif rc != 1:
                raise OSError(err.decode(errors="replace").strip() or "cannot read core.excludesFile")
        result = symref_no_recurse(exe, common, admin, args[3], call, _read_at) if args[:3] == ["symbolic-ref", "-q", "--no-recurse"] and len(args) == 4 else call(args)
        if git_records.audit_git_admin(common, admin, _read_at) != config:
            raise OSError("Git administration changed during check")
        return result
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        return 128, b"", str(exc).encode(errors="backslashreplace")


def run_git(repo: Path, args: list[str], *, input_data: bytes | None = None) -> tuple[int, str, str]:
    if args[:1] == ["merge-base"] and len(args) == 3:
        return merge_base_of(repo, *args[1:])
    rc, out, err = run_git_bytes(repo, args, input_data=input_data)
    return rc, out.decode(errors="surrogateescape"), err.decode(errors="replace")


def run_git_bytes(
    repo: Path, args: list[str], *, input_data: bytes | None = None, limit: int = _MAX_SOURCE,
) -> tuple[int, bytes, bytes]:
    return _git(repo, args, input_data=input_data, limit=limit)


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


def is_default_hooks_path(hooks: Path, common: Path, repo: Path | None = None) -> bool:
    if repo and _git(repo, ["config", "--get", "core.hooksPath"], ambient=True)[0] != 1:
        return False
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
    try:
        git_records.check_diagnostics(err)
    except git_records.GitRecordError as exc:
        return {}, str(exc)
    lines = out.splitlines(keepends=True)
    if len(lines) != len(unique):
        return {}, "unexpected git cat-file --batch-check line count"
    info = {}
    for oid, line in zip(unique, lines):
        match = re.fullmatch(rb"([0-9a-f]+) (blob|tree|commit|tag) (0|[1-9][0-9]{0,19})\n", line)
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
    return parse_raw_diff(out_b, _MAX_ENTRIES)


def _audit_attributes(repo, paths, tree=None):
    """Check effective attributes including macros, nested rules, index and admin overrides."""
    records = sorted(os.fsencode(p) for p in paths if git_records.monitored_path(p))
    if not records:
        return
    body = b"\0".join(records) + b"\0"
    for source in ([f"--source={tree}"],) if tree else ([], ["--cached"]):
        rc, out, err = run_git_bytes(repo, ["check-attr", *source, "--stdin", "-z", "filter", "working-tree-encoding"],
                                     input_data=body)
        if rc or err or not out.endswith(b"\0"):
            raise ValueError(err.decode(errors="replace") or "Git attribute lookup failed")
        audit_records(records, out)


_RawTree = Mapping[bytes, tuple[str, str, str]]
_tree_listings: ContextVar[dict[tuple[Path, str], _RawTree] | None] = ContextVar("git_tree_listings", default=None)


def list_tree_entries_raw(repo: Path, tree_or_rev: str) -> tuple[_RawTree, str | None]:
    """Share successful unfiltered listings for the protected and prospective object IDs."""
    memo = _tree_listings.get() if _OID.fullmatch(tree_or_rev) else None
    if memo is not None:
        key = repo.resolve(), tree_or_rev
        if key in memo:
            return memo[key], None
    entries, err = _read_tree_entries(repo, ["ls-tree", "-r", "-z", "--end-of-options", tree_or_rev])
    raw = MappingProxyType(entries)
    if memo is not None and err is None:
        if len(memo) >= 2:
            del memo[next(iter(memo))]
        memo[key] = raw
    return raw, err


def _read_tree_entries(repo: Path, args: list[str]) -> tuple[dict[bytes, tuple[str, str, str]], str | None]:
    """Validate the entire listing before exposing any paths."""
    rc, out, err = run_git_bytes(repo, args)
    if rc:
        return {}, err.decode(errors="replace").strip() or "git ls-tree failed"
    try:
        git_records.check_diagnostics(err)
        entries = git_records.decode_tree(out, max_entries=_MAX_ENTRIES)
        if "-r" in args:
            _audit_attributes(repo, entries, args[-1])
        return entries, None
    except ValueError as exc:
        return {}, str(exc)


def list_tree_entries_with_dirs_raw(repo: Path, tree_or_rev: str) -> tuple[_RawTree, str | None]:
    """Include directories without populating the leaf-only revision cache."""
    return _read_tree_entries(repo, ["ls-tree", "-r", "-t", "-z", "--end-of-options", tree_or_rev])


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


_revisions: ContextVar[dict | None] = ContextVar("git_revision_snapshot", default=None)


@contextmanager
def git_revision_snapshot():
    token = _revisions.set({})
    trees_token = _tree_listings.set({})
    directories_token = _safe_directories.set({})
    try:
        yield
    finally:
        _safe_directories.reset(directories_token)
        _tree_listings.reset(trees_token)
        _revisions.reset(token)


def pin_revision_snapshot() -> None:
    """Start a snapshot without restoring it: only for a copied `contextvars.Context` shared by worker threads."""
    _revisions.set({})
    _tree_listings.set({})
    _safe_directories.set({})


def _oid_line(out: str) -> str | None:
    return out[:-1] if out.endswith("\n") and _OID.fullmatch(out[:-1]) else None


def resolve_commit(repo: Path, ref: str) -> tuple[str | None, str | None]:
    return _resolve_commit(repo, ref, _revisions.get())


def _resolve_commit(repo, ref, snapshot):
    key = (repo, ref)
    if snapshot is not None and key in snapshot:
        return snapshot[key]
    try:
        specs = (git_records.hex_target(repo, ref, run_git) if re.fullmatch("[0-9a-fA-F]{4,64}", ref)
                 else target_specs(repo, ref, run_git))
    except ValueError as exc:
        return None, str(exc)
    commits = set()
    for spec in specs:
        rc, out, err = run_git(repo, ["rev-parse", "--verify", "--end-of-options", f"{spec}^{{commit}}"])
        if rc or not (oid := _oid_line(out)):
            result = (None, err.strip() or f"invalid commit response for `{ref}`")
            break
        commits.add(oid)
    else:
        result = (commits.pop(), None) if len(commits) == 1 else (None, "ambiguous or missing target")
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
    for target in (cli_target, config_target):
        if target and target.strip():
            return target.strip(), None
    try:
        if choices := target_specs(repo, "origin/HEAD", run_git):
            return choices[0], None
    except ValueError as exc:
        return None, str(exc)
    return None, ("cannot determine protected target ref: pass `--target <ref>`, set `target` in `.goodfence/config.toml`, "
                  "or configure `refs/remotes/origin/HEAD` (refusing unsafe HEAD~1/@{upstream} fallback)")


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
    rc, out, mb_err = merge_base_of(repo, "HEAD", resolved_target)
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
        if oid and (err := attribute_merge(repo, target_commit, head, oid, run_git)):
            return None, err
        return (oid, None) if oid else (None, "invalid git merge-tree response")
    if rc == 1:
        return None, f"merge conflict between `{head_ref}` and target `{target_commit[:12]}`; resolve conflicts before running CI check"
    return None, err.strip() or f"`git merge-tree --write-tree` failed (rc={rc})"


def list_tree_entries(repo: Path, tree_or_rev: str) -> tuple[list[tuple[str, str, str, str]], str | None]:
    raw, err = list_tree_entries_raw(repo, tree_or_rev)
    return [(*entry, os.fsdecode(path)) for path, entry in raw.items()], err


@subprocess_deadline(120)
def ls_tree_literal(repo: Path, tree_or_rev: str, paths: tuple[str, ...]) -> tuple[_RawTree, str | None]:
    """Query different depths separately so descendants cannot hide a requested directory."""
    if len(paths) > _MAX_ENTRIES:
        return {}, "git ls-tree path limit exceeded"
    groups = {}
    try:
        for path in paths:
            raw = os.fsencode(path)
            git_records.validate_path(raw)
            groups.setdefault(raw.count(b"/"), {})[raw] = path
    except ValueError as exc:
        return {}, str(exc)
    result = {}
    batches = []
    prefix = ["--literal-pathspecs", "ls-tree", "-z", "--end-of-options", tree_or_rev, "--"]
    for group in groups.values():
        batch = {}
        size = 0
        for raw, path in group.items():
            cost = len(raw) + 1
            if cost > git_records.MAX_GIT_ARG_BYTES:
                return {}, "git ls-tree argument limit exceeded"
            if len(batch) == 256 or size + cost > git_records.MAX_GIT_ARG_BYTES:
                batches.append(batch)
                batch = {}
                size = 0
            batch[raw] = path
            size += cost
        batches.append(batch)
    for batch in batches:
        entries, err = _read_tree_entries(repo, [*prefix, *batch.values()])
        if err or entries.keys() - batch.keys():
            return {}, err or "unexpected git ls-tree path"
        result.update(entries)
    return result, None


@subprocess_deadline(120)
def read_blobs_batch(
    repo: Path, oids: list[str], *, max_bytes: int | None = None, max_total_bytes: int | None = None,
) -> tuple[dict[str, bytes], str | None]:
    info, err = cat_file_batch_check(repo, oids)
    if err is not None or not info:
        return {}, err
    if any(kind != "blob" for kind, _ in info.values()):
        return {}, "git batch contains a non-blob object"
    total = sum(size for _, size in info.values())
    individual = _MAX_SOURCE if max_bytes is None else min(_MAX_SOURCE, max_bytes)
    aggregate = _MAX_SOURCE if max_total_bytes is None else min(_MAX_SOURCE, max_total_bytes)
    if total > aggregate or any(size > individual for _, size in info.values()):
        return {}, "git batch source byte limit exceeded"
    headers = {oid: f"{oid} blob {size}\n".encode("ascii") for oid, (_, size) in info.items()}
    payload = ("\n".join(info) + "\n").encode("ascii")
    limit = total + sum(len(header) + 1 for header in headers.values())
    rc, out, stderr = _git(repo, ["cat-file", "--batch"], input_data=payload, limit=limit)
    if rc != 0:
        return {}, stderr.decode(errors="replace").strip() or "git cat-file --batch failed"
    try:
        git_records.check_diagnostics(stderr)
    except git_records.GitRecordError as exc:
        return {}, str(exc)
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
    entries, err = ls_tree_literal(repo, rev, (rel_path,))
    if err or not entries:
        return None, err
    mode, obj_type, oid = entries[os.fsencode(rel_path)]
    if obj_type != "blob" or mode not in ("100644", "100755"):
        return None, f"{rel_path} at `{rev}` is not a regular file (mode={mode}, type={obj_type})"
    blobs, err = read_blobs_batch(repo, [oid])
    return (blobs[oid].decode(errors="replace"), None) if err is None else (None, err)


def _with_untracked(repo: Path, args: list[str], worktree: bool):
    if not worktree:
        return run_git_bytes(repo, args), None
    from concurrent.futures import ThreadPoolExecutor
    others = ["ls-files", "-z", "--others", "--exclude-standard", "--"]
    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            listing = pool.submit(copy_context().run, run_git_bytes, repo, others)
        except RuntimeError:
            first = run_git_bytes(repo, args)
            return first, run_git_bytes(repo, others)
        first = run_git_bytes(repo, args)
        return first, listing.result()


def _untracked(result, *, changed=0):
    if result is None:
        return frozenset()
    rc, raw, stderr = result
    if rc:
        raise ValueError(stderr.decode(errors="replace").strip() or "git ls-files failed")
    git_records.check_diagnostics(stderr)
    return git_records.decode_untracked(raw, max_entries=_MAX_ENTRIES - changed)


def git_diff_name_status_z(
    repo: Path,
    rev_a: str,
    rev_b: str | None = None,
    *,
    rename_threshold: int = 90,
) -> tuple[list[tuple[str, str, str]], str | None]:
    args = ["diff", "--name-status", "-z", "--no-ext-diff", "--no-textconv", f"-M{rename_threshold}%"]
    args += ["--ignore-submodules=none", rev_a, rev_b] if rev_b is not None else ["--ignore-submodules=dirty", rev_a]
    (rc, out, err), listing = _with_untracked(repo, [*args, "--"], rev_b is None)
    if rc:
        return [], err.decode(errors="replace").strip() or f"git diff failed against {rev_a}"
    try:
        git_records.check_diagnostics(err)
        changes = git_records.decode_name_status(out, max_entries=_MAX_ENTRIES)
        others = _untracked(listing, changed=len(changes))
        comparison = git_records.Comparison(rev_a, rev_b, changes, (), others)
        entries = git_records.structural_entries(comparison)
        if rev_b is None and (tracked := _worktree_reads.get()) is not None:
            root = repo.resolve()
            for status, _, path in entries:
                if status != "D":
                    _record_worktree_path(tracked, root / path, path)
        return entries, None
    except ValueError as exc:
        return [], str(exc)


def git_added_lines_by_file(
    repo: Path, base_rev: str, *, head_tree: str | None = None, exclude_paths: frozenset[str] = frozenset(),
) -> tuple[dict[str, list[tuple[int, str]]], str | None]:
    args = [
        "-c", "core.quotePath=false", "diff", "--text", "--unified=0",
        "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/",
    ]
    args += [base_rev, head_tree] if head_tree is not None else ["--ignore-submodules=dirty", base_rev]
    args.append("--")
    args.extend(f":(top,literal,exclude){path}" for path in sorted(exclude_paths))
    (rc, out_b, err_b), untracked = _with_untracked(repo, args, head_tree is None)
    if rc != 0:
        return {}, err_b.decode("utf-8", errors="replace").strip() or f"git diff failed against {base_rev}"
    added, diff_paths, err = parse_added_lines(out_b)
    if err is not None:
        return {}, err

    if head_tree is None:
        root_res = repo.resolve()
        if (tracked := _worktree_reads.get()) is not None:
            try:
                for rel in diff_paths:
                    _record_worktree_path(tracked, root_res / rel, rel)
            except ValueError as exc:
                return {}, str(exc)
        try:
            paths = _untracked(untracked)
        except ValueError as exc:
            return {}, str(exc)
        remaining = _MAX_SOURCE
        for rel in sorted(paths - exclude_paths - added.keys()):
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
    raw_blobs: dict[str, RawBlob] | None = None,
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
        sources[rel] = decode_legacy_source(blobs[oid], rel, tree=True, raw_blobs=raw_blobs)
    return sources, None


def list_worktree_paths_raw(repo: Path) -> tuple[dict[bytes, str] | None, str | None]:
    """List Git worktree spellings losslessly, retaining the index's Git-link markers."""
    toplevel, err = discover_git_toplevel(repo)
    if err or toplevel is None:
        return None, err
    paths: dict[bytes, str] = {}
    tracked, others = _with_untracked(repo, ["ls-files", "-z", "--cached", "--stage"], True)
    for staged, (rc, output, stderr) in ((True, tracked), (False, others)):
        if rc:
            return None, stderr.decode(errors="replace").strip() or "git ls-files failed"
        if dir_error := _ls_files_dir_error(stderr, git_records.check_diagnostics):
            return None, dir_error
        if output and not output.endswith(b"\0"):
            return None, "incomplete git ls-files output"
        if output.count(b"\0") > _MAX_ENTRIES:
            return None, f"git ls-files exceeds {_MAX_ENTRIES} entries"
        for record in output[:-1].split(b"\0") if output else ():
            if staged:
                try:
                    path, kind = index_record(record)
                except ValueError as exc:
                    return None, str(exc)
                if kind:
                    paths[path] = kind
                    continue
            else:
                path = record
            paths.setdefault(path, "")
        if len(paths) > _MAX_ENTRIES:
            return None, f"git ls-files exceeds {_MAX_ENTRIES} entries"
    try:
        git_records.validate_portable_paths(paths)
        _audit_attributes(repo, paths)
    except ValueError as exc:
        return None, str(exc)
    return paths, None


def _read_source(
    repo: Path, rel: str, remaining: int, seen: _ReadMap | None = None, *, raw_blobs: dict[str, RawBlob] | None = None,
) -> tuple[str, int] | None:
    data = read_worktree_source_bytes(repo, rel, remaining, max_source=_MAX_SOURCE, seen=seen)
    if data is None:
        return None
    text = decode_legacy_source(data, rel, tree=False, raw_blobs=raw_blobs)
    return text, len(data)


def walk_repo_files(
    repo: Path, extensions: frozenset[str], *,
    exclude_dirs: tuple[str, ...] | frozenset[str] | None = None,
    generated_globs: tuple[str, ...] = (), vendor_globs: tuple[str, ...] = (),
    raw_blobs: dict[str, RawBlob] | None = None,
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
        if dir_err := _ls_files_dir_error(err, git_records.check_diagnostics):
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
    git_records.validate_portable_paths(paths)
    if toplevel is not None:
        _audit_attributes(root, paths)
    for rel in paths:
        if posixpath.splitext(rel)[1].lower() not in extensions or _path_is_excluded(rel, excluded, skip_globs):
            continue
        try:
            source = _read_source(root, rel, remaining, seen=seen, raw_blobs=raw_blobs)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            raise ValueError(f"cannot read worktree source `{rel}`: {exc}") from exc
        if source is not None:
            sources[rel], size = source
            remaining -= size
    verify_worktree_reads(seen)
    return sources


def _after_sticky_boundary(ancestors, device: int) -> None:
    for parent in ancestors:
        if (info := parent.stat()).st_dev != device:
            return
        with suppress(FileNotFoundError, NotADirectoryError, ValueError):
            git, marker = (parent / ".git").lstat(), parent / ".git"
            if sticky_temp(info) and (git.st_uid not in (0, os.geteuid()) or not (_admin_hint(marker, b"gitdir: ") or (marker / "HEAD").lstat())):
                continue
            raise PermissionError("Git repository discovery crossed a sticky world-writable directory")


def irregular_path(repo, policy_files, tree=None):
    if tree:
        entries, err = list_tree_entries_raw(repo, tree)
        paths = (os.fsdecode(p) for p, (mode, _, _) in entries.items() if mode not in ("100644", "100755"))
    else:
        entries, err = list_worktree_paths_raw(repo)
        paths = (os.fsdecode(p) for p, kind in (entries or {}).items() if kind)
    for path in paths:
        if path in policy_files or git_records.source_path(path):
            return f"monitored path is not a regular file: `{path}`"
    return err
