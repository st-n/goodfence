"""Descriptor traversal and stable worktree reads for source snapshots."""

from __future__ import annotations

from _contextvars import ContextVar
import errno
import os
import posixpath
import stat


def _ctx(fn):
    def wrapper(*args, **kwargs):
        from contextlib import contextmanager
        return contextmanager(fn)(*args, **kwargs)
    return wrapper


class UnsafePathError(PermissionError):
    """Raised when a target path violates symlink, ownership, or gitdir back-pointer invariants."""

class LayerInputReadError(OSError):
    """A stable input error, or a fatal failure of the entire snapshot."""

    def __init__(self, path: str, cause: str, detail: str = "", *, fatal: bool = False) -> None:
        self.path, self.cause, self.detail, self.fatal = path, cause, detail, fatal
        super().__init__(f"{path!r}: {cause}" + (f" ({detail})" if detail else ""))

def _split_safe_rel(rel_path: str) -> list[str]:
    norm = rel_path.replace("\\", "/")
    if not norm or norm.startswith("/"):
        raise UnsafePathError(f"path must be relative: {rel_path!r}")
    parts = [p for p in norm.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise UnsafePathError(f"path contains forbidden traversal segment: {rel_path!r}")
    return parts

# Descriptor flags shared by repository and external custody operations.
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

def _identity(st: os.stat_result) -> tuple[int, int]:
    return st.st_dev, st.st_ino

def sticky_temp(st: os.stat_result) -> bool:
    return stat.S_ISDIR(st.st_mode) and st.st_mode & 0o1002 == 0o1002

def git_ceiling(path: str) -> dict[str, str]:
    current = start = os.path.realpath(path, strict=True)
    while current != "/":
        if sticky_temp(os.stat(current, follow_symlinks=False)):
            if os.pathsep in current or current == start:
                raise UnsafePathError("unsafe Git discovery ceiling")
            return {"GIT_CEILING_DIRECTORIES": current}
        current = posixpath.dirname(current)
    return {}

def _trusted(st: os.stat_result) -> bool:
    return sticky_temp(st) or (st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o002)


def _child_dir(fd: int, name: str, *, create: bool, mode: int, legacy: bool = False) -> int:
    try:
        child = os.open(name, _DIR_FLAGS, dir_fd=fd)
    except FileNotFoundError:
        if not create:
            raise
        try: os.mkdir(name, mode, dir_fd=fd)
        except FileExistsError: pass
        child = os.open(name, _DIR_FLAGS, dir_fd=fd)
    try:
        if not legacy and not _trusted(os.fstat(child)):
            raise UnsafePathError(f"untrusted directory component {name!r}")
        return child
    except BaseException:
        os.close(child)
        raise


def _path_handle(
    path: Path, *, directory: bool, create: bool = False, mode: int = 0o755,
    follow_links: bool = True, follow_leaf: bool = False, allow_missing: bool = False,
    max_links: int = 16,
) -> tuple[Path, int]:
    """Walk from / using directory FDs and return the verified directory (or file parent) still open."""
    from pathlib import Path

    if not directory and os.fspath(path).rpartition("/")[2] in ("", ".", ".."):
        raise UnsafePathError("invalid file leaf")
    path = Path(os.path.abspath(path)) if follow_links else Path(path).absolute()

    def verified(fd):
        resolved = Path(os.path.abspath(path))
        bound = resolved if directory else resolved.parent
        if _identity(os.fstat(fd)) != _identity(os.stat(bound, follow_symlinks=False)):
            raise UnsafePathError("directory changed during traversal")
        return resolved

    for _ in range(max_links + 1):
        fd = os.open("/", _DIR_FLAGS)
        parent = Path("/")
        try:
            parts = path.parts[1:]
            if not directory and not parts:
                raise UnsafePathError("missing file leaf")
            for idx, name in enumerate(parts):
                leaf = idx == len(parts) - 1 and not directory
                try:
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    if allow_missing:
                        keep_fd, fd = fd, -1
                        return Path(os.path.abspath(path)), keep_fd
                    st = None
                if (st is not None and stat.S_ISLNK(st.st_mode) and follow_links
                        and (not leaf or follow_leaf)):
                    if st.st_uid not in (0, os.geteuid()):
                        raise UnsafePathError(f"foreign-owned symlink {parent / name}")
                    target = os.readlink(name, dir_fd=fd)
                    path = Path(os.path.abspath(parent / target)).joinpath(*parts[idx + 1:])
                    break
                if leaf:
                    if follow_leaf and st is not None and st.st_uid not in (0, os.geteuid()):
                        raise UnsafePathError(f"foreign-owned file {path}")
                    resolved = verified(fd)
                    keep_fd, fd = fd, -1
                    return resolved, keep_fd
                nxt = _child_dir(fd, name, create=create, mode=mode)
                os.close(fd)
                fd = nxt
                parent /= name
            else:
                resolved = verified(fd)
                keep_fd, fd = fd, -1
                return resolved, keep_fd
        finally:
            if fd != -1:
                os.close(fd)
    raise UnsafePathError(f"too many symlinks resolving {path}")


def open_dir_nofollow(
    root: Path, rel_parts: Sequence[str], *, create: bool = False, mode: int = 0o755,
    root_identity: tuple[int, int] | None = None,
) -> int:
    """Open the root and keep directory custody while walking below it without symlinks."""
    try:
        _, fd = _path_handle(root, directory=True)
    except OSError as exc:
        raise UnsafePathError(f"cannot open root directory {root}: {exc}") from exc
    try:
        if root_identity is not None and _identity(os.fstat(fd)) != root_identity:
            raise UnsafePathError(f"directory changed since validation: {root}")
        for part in rel_parts:
            if not part or "/" in part or part in (".", ".."):
                raise UnsafePathError(f"invalid path component: {part!r}")
            try:
                nxt = _child_dir(fd, part, create=create, mode=mode)
            except FileNotFoundError:
                raise
            except OSError as exc:
                raise UnsafePathError(f"refusing directory component {part!r}: {exc}") from exc
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def private_leaf(st: os.stat_result) -> bool:
    """A regular, single-link file owned by the effective user with no group or other permission bits."""
    return stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1 and not st.st_mode & 0o077


def file_signature(st: os.stat_result) -> tuple[int, ...]:
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def read_external_at(parent_fd: int, name: str, *, limit: int) -> tuple[bytes, tuple[int, ...]]:
    """Read a single authority leaf under an already verified directory."""
    if name in ("", ".", "..") or "/" in name or "\0" in name:
        raise UnsafePathError("invalid external name")
    parent = os.fstat(parent_fd)
    if not stat.S_ISDIR(parent.st_mode) or not _trusted(parent) or parent.st_mode & 0o022:
        raise UnsafePathError("unsafe-ancestor")
    st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode) or not _trusted(st) or st.st_nlink != 1 or st.st_mode & 0o022:
        raise UnsafePathError("unsafe-file")
    if st.st_size > limit:
        raise UnsafePathError("oversize")
    signature = file_signature(st)
    fd = os.open(name, _READ_FLAGS, dir_fd=parent_fd)
    try:
        if file_signature(os.fstat(fd)) != signature:
            raise UnsafePathError("changed-during-read")
        data = os.read(fd, st.st_size + 1)
        if (len(data) != st.st_size or file_signature(os.fstat(fd)) != signature
                or file_signature(os.stat(name, dir_fd=parent_fd, follow_symlinks=False)) != signature):
            raise UnsafePathError("changed-during-read")
        return data, signature
    finally:
        os.close(fd)


def _read_at(fd: int, name: str, limit: int, *, private: bool = False, owned: bool = False) -> tuple[bytes, os.stat_result]:
    file_fd = os.open(name, _READ_FLAGS, dir_fd=fd)
    try:
        st = os.fstat(file_fd)
        if (not stat.S_ISREG(st.st_mode) or not _trusted(st)
                or (owned and st.st_uid != os.geteuid()) or (private and not private_leaf(st))):
            raise UnsafePathError(f"refusing unsafe or non-regular file {name!r}")
        if st.st_size > limit:
            raise UnsafePathError(f"file exceeds {limit} bytes: {name!r}")
        with os.fdopen(file_fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise UnsafePathError(f"file exceeds {limit} bytes: {name!r}")
        return data, st
    finally:
        os.close(file_fd)


def safe_read_repo_file(
    root: Path, rel_path: str, *, limit: int = 1024**2, root_identity: tuple[int, int] | None = None,
) -> bytes:
    parts = _split_safe_rel(rel_path)
    fd = open_dir_nofollow(root, parts[:-1], root_identity=root_identity)
    try:
        return _read_at(fd, parts[-1], limit)[0]
    finally:
        os.close(fd)


_FileId = tuple[int, int, int, int]
_ReadMap = dict[os.PathLike[str], tuple[str, _FileId]]
_worktree_reads: ContextVar[_ReadMap | None] = ContextVar("goodfence_worktree_reads", default=None)
_worktree_checks: ContextVar[tuple[list[Callable[[], None]], bool] | None] = ContextVar("goodfence_worktree_checks", default=None)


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


def _verify_sources(root: Path, entries: list[tuple[str, _FileId]], per_path: bool, legacy: bool, identity=None) -> None:
    rel = entries[0][0]
    try:
        identity = identity or _identity(root.lstat())
        with _worktree_walk(root, identity, per_path=per_path, legacy=legacy) as inspect:
            for rel, ident in entries:
                st = inspect(rel)
                if st is None or not stat.S_ISREG(st.st_mode) or _source_identity(st) != ident:
                    raise ValueError(f"cannot read worktree source `{rel}`: file modified during check")
    except OSError as exc:
        if not per_path and (exc.errno in (errno.EMFILE, errno.ENFILE) or legacy and exc.errno == errno.EACCES):
            return _verify_sources(root, entries, True, legacy, identity)
        raise ValueError(f"cannot read worktree source `{rel}`: file modified during check ({exc})") from exc


def verify_worktree_reads(seen: _ReadMap, *, strict: bool = False) -> None:
    from pathlib import Path

    groups: dict[str, list[tuple[str, _FileId]]] = {}
    for path, entry in seen.items():
        rel = entry[0]
        name = str(path)
        if name == rel:
            root = "."
        elif name.endswith("/" + rel):
            root = name[:-len(rel) - 1] or "/"
        else:
            raise ValueError(f"cannot read worktree source `{rel}`: inconsistent path")
        groups.setdefault(root, []).append(entry)
    for root, entries in groups.items():
        _verify_sources(Path(root), sorted(entries), len(groups) > 1, legacy=not strict)
    if seen is _worktree_reads.get() and (checks := _worktree_checks.get()) is not None:
        for verify in checks[0]:
            verify()


@_ctx
def track_worktree_reads(*, defer_layer_listing: bool = False):
    reads: _ReadMap = {}
    token = _worktree_reads.set(reads)
    checks_token = _worktree_checks.set(([], defer_layer_listing))
    try:
        yield reads
    finally:
        _worktree_checks.reset(checks_token)
        _worktree_reads.reset(token)


def track_layer_listing(verify: Callable[[], None]) -> bool:
    """Register for every later checkpoint. Only a promised final check replaces the immediate one."""
    if (checks := _worktree_checks.get()) is None:
        return False
    callbacks, deferred = checks
    callbacks.append(verify)
    return deferred


def layer_worktree_stat(root: Path, rel: str) -> os.stat_result | None:
    """Inspect a path relative to directory descriptors, including symlink leaves."""
    *parts, name = rel.split("/")
    try:
        parent = open_dir_nofollow(root, parts)
        try: return os.stat(name, dir_fd=parent, follow_symlinks=False)
        finally: os.close(parent)
    except FileNotFoundError:
        return None


def _legacy_stat(root: Path, rel: str) -> os.stat_result:
    """Recheck searchable directories without requiring read permission or spare descriptors."""
    parents = []
    *parts, name = rel.split("/")
    for part in parts:
        root /= part
        before = root.lstat()
        if not stat.S_ISDIR(before.st_mode):
            raise UnsafePathError(f"not a directory: {root}")
        parents.append((root, before))
    leaf = (root / name).lstat()
    for parent, before in reversed(parents):
        _check_listing_dir(None, before, parent.lstat(), legacy=True)
    return leaf


def _check_listing_dir(fd: int | None, before: os.stat_result, bound: os.stat_result, legacy: bool = False) -> None:
    for current in (bound,) if fd is None else (os.fstat(fd), bound):
        if ((not legacy and not _trusted(current)) or _identity(current) != _identity(before)
                or current.st_mode != before.st_mode or _source_identity(current) != _source_identity(before)):
            raise LayerInputReadError(".", "worktree-listing", "directory changed during measurement", fatal=True)


def _layer_listing(root: Path, identity: tuple[int, int], *, per_path: bool = False):
    return _worktree_walk(root, identity, per_path=per_path)


@_ctx
def _worktree_walk(root: Path, identity: tuple[int, int], *, per_path: bool = False, legacy: bool = False):
    """Hold the verified parent prefix for one sorted walk. Never cache leaf metadata."""
    # Only legacy Git paths on POSIX allow literal backslashes.
    forbid_backslash = not legacy or os.sep != "/"
    stack: list[tuple[str, int, os.stat_result]] = []

    def pop() -> None:
        name, fd, before = stack.pop()
        try:
            parent = stack[-1][1] if stack else root_fd
            _check_listing_dir(fd, before, os.stat(name, dir_fd=parent, follow_symlinks=False), legacy)
        finally:
            os.close(fd)

    def leaf_stat(parent, leaf, borrow):
        if borrow:
            return parent
        try:
            return os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return None

    last_prefix = None

    def inspect(rel: str, *, borrow_parent: bool = False):
        nonlocal last_prefix
        directory, slash, leaf = rel.rpartition("/")
        if directory == last_prefix and (directory or not slash):
            # The stack already holds this validated parent.
            if leaf in ("", ".", "..") or (forbid_backslash and "\\" in leaf):
                raise UnsafePathError(f"invalid listing path {rel!r}")
            parent = stack[-1][1] if stack else root_fd
            return leaf_stat(parent, leaf, borrow_parent)
        last_prefix = None
        parts = rel.split("/")
        parents, leaf = parts[:-1], parts[-1]
        if any(part in ("", ".", "..") or (forbid_backslash and "\\" in part) for part in parts):
            raise UnsafePathError(f"invalid listing path {rel!r}")
        if per_path:
            try:
                return _legacy_stat(root, rel) if legacy else layer_worktree_stat(root, rel)
            except UnsafePathError as exc:
                if isinstance(exc.__cause__, OSError) and exc.__cause__.errno in (errno.EMFILE, errno.ENFILE):
                    raise exc.__cause__
                raise
        common = 0
        limit = min(len(parents), len(stack))
        while common < limit and stack[common][0] == parents[common]:
            common += 1
        while len(stack) > common:
            pop()
        parent = stack[-1][1] if stack else root_fd
        for name in parents[common:]:
            try:
                child = _child_dir(parent, name, create=False, mode=0o755, legacy=legacy)
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno in (errno.EMFILE, errno.ENFILE) or legacy and exc.errno == errno.EACCES:
                    raise
                raise UnsafePathError(f"refusing directory component {name!r}: {exc}") from exc
            try:
                stack.append((name, child, os.fstat(child)))
            except BaseException:
                os.close(child)
                raise
            parent = child
        last_prefix = directory
        return leaf_stat(parent, leaf, borrow_parent)

    if legacy:
        root_fd = None if per_path else os.open(root, _DIR_FLAGS)
    else:
        _, root_fd = _path_handle(root, directory=True, follow_links=False)
    try:
        before = root.lstat() if root_fd is None else os.fstat(root_fd)
        if not stat.S_ISDIR(before.st_mode) or _identity(before) != identity or (not legacy and not _trusted(before)):
            raise LayerInputReadError(".", "worktree-listing", "repository root changed", fatal=True)
        yield inspect
        while stack:
            pop()
        if legacy:
            _check_listing_dir(root_fd, before, root.lstat(), legacy=True)
        else:
            # Reopen from / so a replacement above the layer root cannot redirect this check.
            _, parent = _path_handle(root.parent, directory=True, follow_links=False)
            try:
                _check_listing_dir(root_fd, before, os.stat(root.name or ".", dir_fd=parent, follow_symlinks=False))
            finally:
                os.close(parent)
    finally:
        while stack:
            os.close(stack.pop()[1])
        if root_fd is not None:
            os.close(root_fd)


def list_nongit_layer_paths(root: Path, max_entries: int) -> dict[bytes, str]:
    """Enumerate regular and non-regular leaves without descending symlinks."""
    from pathlib import Path

    def onerror(exc: OSError) -> None:
        raise exc

    paths: dict[bytes, str] = {}
    for directory, dirs, files, fd in os.fwalk(root, follow_symlinks=False, onerror=onerror):
        parent = Path(directory).relative_to(root)
        for name in list(dirs):
            if name == ".git" or (parent == Path(".") and name == ".goodfence"):
                dirs.remove(name)
            elif not stat.S_ISDIR(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                dirs.remove(name)
                files.append(name)
        for name in files:
            paths[os.fsencode(parent / name)] = ""
            if len(paths) > max_entries:
                raise LayerInputReadError(".", "entry-limit", f"maximum {max_entries} worktree paths", fatal=True)
    return paths


def read_layer_worktree_bytes(
    root: Path, rel: str, limit: int, *, listed: tuple[int, int, int], seen: _ReadMap,
    limit_cause: str, inspect=None, expected_signature: tuple[int, ...] | None = None,
) -> bytes:
    """Read a listed file with no-follow custody and compare both descriptor and path identities."""
    parts = rel.split("/")
    try:
        parent = open_dir_nofollow(root, parts[:-1]) if inspect is None else inspect(rel, borrow_parent=True)
        if parent is None:
            raise LayerInputReadError(rel, "changed-during-read", fatal=True)
        try:
            fd = os.open(parts[-1], _READ_FLAGS, dir_fd=parent)
            try:
                before = os.fstat(fd)
                if expected_signature is not None and file_signature(before) != expected_signature:
                    raise LayerInputReadError(rel, "changed-during-read", fatal=True)
                if (before.st_dev, before.st_ino, before.st_mode) != listed:
                    raise LayerInputReadError(rel, "changed-during-read", fatal=True)
                if not stat.S_ISREG(before.st_mode):
                    raise LayerInputReadError(rel, "unsafe-path")
                if before.st_size > limit:
                    raise LayerInputReadError(rel, limit_cause, f"maximum {limit} bytes", fatal=True)
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    data = stream.read(before.st_size + 1)
                after = os.fstat(fd)
            finally:
                os.close(fd)
        finally:
            if inspect is None:
                os.close(parent)
        ident = _source_identity(before)
        if len(data) != before.st_size or _source_identity(after) != ident:
            raise LayerInputReadError(rel, "changed-during-read", fatal=True)
        current = layer_worktree_stat(root, rel) if inspect is None else inspect(rel)
        if current is None or (current.st_dev, current.st_ino, current.st_mode) != listed or _source_identity(current) != ident:
            raise LayerInputReadError(rel, "changed-during-read", fatal=True)
        if expected_signature is not None and not file_signature(after) == file_signature(current) == expected_signature:
            raise LayerInputReadError(rel, "changed-during-read", fatal=True)
        _record_worktree_identity(seen, root / rel, rel, ident)
        if (active := _worktree_reads.get()) is not None:
            _record_worktree_identity(active, root / rel, rel, ident)
        return data
    except LayerInputReadError:
        raise
    except (UnsafePathError, FileNotFoundError, NotADirectoryError, ValueError) as exc:
        raise LayerInputReadError(rel, "changed-during-read", fatal=True) from exc
    except OSError as exc:
        if inspect is not None and exc.errno in (errno.EMFILE, errno.ENFILE):
            raise
        cause = "changed-during-read" if exc.errno == errno.ELOOP else "worktree-read"
        raise LayerInputReadError(rel, cause, fatal=True) from exc


def read_worktree_source_bytes(
    repo: Path, rel: str, remaining: int, *, max_source: int, seen: _ReadMap | None = None,
) -> bytes | None:
    """Read legacy worktree source bytes under the live per-file and remaining scan limits."""
    parent = repo
    for part in rel.split("/")[:-1]:
        parent = parent / part
        if parent.is_symlink():
            return None
    path = repo / rel
    limit = min(remaining, max_source)
    limit_error = f"cannot read worktree source `{rel}`: worktree source exceeds read limit"
    for _ in range(3):
        if not stat.S_ISREG(path.lstat().st_mode):
            return None
        fd = os.open(path, _READ_FLAGS)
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
            return data
    raise ValueError(f"cannot read worktree source `{rel}`: file modified during read")


def add_snapshot_ancestors(dirs: set[str], path: str, charge: Callable[[str], None] | None) -> None:
    """Extend a root-seeded set, charging once per new directory at its first witness."""
    directory = posixpath.dirname(path)
    while directory not in dirs:
        if charge is not None:
            charge(path)
        dirs.add(directory)
        directory = posixpath.dirname(directory)


def snapshot_dirs(paths: Iterable[str], charge: Callable[[str], None] | None = None) -> frozenset[str]:
    """Return ancestors of safe snapshot files only. The empty string denotes the root."""
    dirs = {""}
    for path in paths:
        add_snapshot_ancestors(dirs, path, charge)
    return frozenset(dirs)
