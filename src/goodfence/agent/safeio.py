"""Symlink-safe, locked atomic filesystem I/O for repositories, git admin dirs, and home client configs."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import os
import secrets
import stat
import time
from pathlib import Path


class UnsafePathError(PermissionError):
    """Raised when a target path violates symlink, ownership, or gitdir back-pointer invariants."""


class LayerInputReadError(OSError):
    """A stable input error, or a fatal failure of the entire snapshot."""

    def __init__(self, path: str, cause: str, detail: str = "", *, fatal: bool = False) -> None:
        self.path = path
        self.cause = cause
        self.detail = detail
        self.fatal = fatal
        super().__init__(f"{path!r}: {cause}" + (f" ({detail})" if detail else ""))


@dataclass(frozen=True)
class GitAdminPaths:
    """Validated git admin directories for a repository worktree."""

    toplevel: Path
    worktree_git_dir: Path
    common_git_dir: Path | None
    is_linked_worktree: bool
    can_write_hooks: bool
    identity: tuple[int, int]


def _split_safe_rel(rel_path: str) -> list[str]:
    norm = rel_path.replace("\\", "/")
    if not norm or norm.startswith("/"):
        raise UnsafePathError(f"path must be relative: {rel_path!r}")
    parts = [p for p in norm.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise UnsafePathError(f"path contains forbidden traversal segment: {rel_path!r}")
    return parts


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def _identity(st: os.stat_result) -> tuple[int, int]:
    return st.st_dev, st.st_ino


def _trusted(st: os.stat_result) -> bool:
    return st.st_uid in (0, os.geteuid()) and not (st.st_mode & 0o002 and not st.st_mode & stat.S_ISVTX)


def _child_dir(fd: int, name: str, *, create: bool, mode: int) -> int:
    try:
        child = os.open(name, _DIR_FLAGS, dir_fd=fd)
    except FileNotFoundError:
        if not create:
            raise
        try:
            os.mkdir(name, mode, dir_fd=fd)
        except FileExistsError:
            pass
        child = os.open(name, _DIR_FLAGS, dir_fd=fd)
    if not _trusted(os.fstat(child)):
        os.close(child)
        raise UnsafePathError(f"untrusted directory component {name!r}")
    return child


def _path_handle(
    path: Path, *, directory: bool, create: bool = False, mode: int = 0o755,
    follow_links: bool = True, follow_leaf: bool = False, allow_missing: bool = False,
    max_links: int = 16,
) -> tuple[Path, int]:
    """Walk from / using directory FDs and return the verified directory (or file parent) still open."""
    path = Path(os.path.abspath(path)) if follow_links else path.absolute()
    for _ in range(max_links + 1):
        fd = os.open("/", _DIR_FLAGS)
        parent = Path("/")
        try:
            parts = path.parts[1:]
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
                    keep_fd, fd = fd, -1
                    return Path(os.path.abspath(path)), keep_fd
                nxt = _child_dir(fd, name, create=create, mode=mode)
                os.close(fd)
                fd = nxt
                parent /= name
            else:
                keep_fd, fd = fd, -1
                return Path(os.path.abspath(path)), keep_fd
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


def _check_regular_or_absent_in_dir(dir_fd: int, name: str) -> int | None:
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode) or not _trusted(st):
        raise UnsafePathError(f"refusing to write symlinked or unsafe file {name!r}")
    return stat.S_IMODE(st.st_mode)


def _read_at(fd: int, name: str, limit: int, *, private: bool = False, owned: bool = False) -> tuple[bytes, os.stat_result]:
    file_fd = os.open(name, _READ_FLAGS, dir_fd=fd)
    try:
        st = os.fstat(file_fd)
        if (not stat.S_ISREG(st.st_mode) or not _trusted(st)
                or (owned and st.st_uid != os.geteuid())
                or (private and (st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1))):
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
_ReadMap = dict[Path, tuple[str, _FileId]]
_worktree_reads: ContextVar[_ReadMap | None] = ContextVar("goodfence_worktree_reads", default=None)
_worktree_checks: ContextVar[list[Callable[[], None]] | None] = ContextVar("goodfence_worktree_checks", default=None)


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
    if seen is _worktree_reads.get():
        for verify in _worktree_checks.get() or ():
            verify()


@contextmanager
def track_worktree_reads():
    reads: _ReadMap = {}
    token = _worktree_reads.set(reads)
    checks_token = _worktree_checks.set([])
    try:
        yield reads
    finally:
        _worktree_checks.reset(checks_token)
        _worktree_reads.reset(token)


def track_layer_listing(verify: Callable[[], None]) -> None:
    if (checks := _worktree_checks.get()) is not None:
        checks.append(verify)


def layer_worktree_stat(root: Path, rel: str) -> os.stat_result | None:
    """Inspect a path relative to directory descriptors, including symlink leaves."""
    parts = rel.split("/")
    try:
        parent = open_dir_nofollow(root, parts[:-1])
        try:
            return os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
        finally:
            os.close(parent)
    except FileNotFoundError:
        return None


def list_nongit_layer_paths(root: Path, max_entries: int) -> dict[bytes, str]:
    """Enumerate regular and non-regular leaves without descending symlinks."""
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
    limit_cause: str,
) -> bytes:
    """Read a listed file with no-follow custody and compare both descriptor and path identities."""
    parts = rel.split("/")
    try:
        parent = open_dir_nofollow(root, parts[:-1])
        try:
            fd = os.open(parts[-1], _READ_FLAGS, dir_fd=parent)
            try:
                before = os.fstat(fd)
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
            os.close(parent)
        ident = _source_identity(before)
        if len(data) != before.st_size or _source_identity(after) != ident:
            raise LayerInputReadError(rel, "changed-during-read", fatal=True)
        current = layer_worktree_stat(root, rel)
        if current is None or (current.st_dev, current.st_ino, current.st_mode) != listed or _source_identity(current) != ident:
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


def _write_temp_in_dir_fd(dir_fd: int, prefix: str, data: bytes, mode: int) -> str:
    open_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    for _ in range(32):
        tmp_name = f".{prefix}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        try:
            fd = os.open(tmp_name, open_flags, mode, dir_fd=dir_fd)
        except FileExistsError:
            continue
        try:
            os.fchmod(fd, mode)
            view = memoryview(data)
            written = 0
            while written < len(data):
                n_bytes = os.write(fd, view[written:])
                if n_bytes <= 0:
                    raise OSError("short write: 0 bytes written")
                written += n_bytes
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            raise
        os.close(fd)
        return tmp_name
    raise OSError("failed to allocate unique temp file")


def safe_write_repo_file(
    root: Path,
    rel_path: str,
    content: bytes | str,
    *,
    mode: int = 0o644,
    exclusive: bool = False,
    root_identity: tuple[int, int] | None = None,
    enforce_mode: bool = False,
) -> Path:
    """Writes `root / rel_path` using strict `O_NOFOLLOW | O_DIRECTORY` traversal and atomic temp publish.

    When `exclusive=True` (e.g., git hooks), refuses to overwrite any existing file and publishes atomically
    without exposing a partial file (`O_EXCL`).
    """
    parts = _split_safe_rel(rel_path)
    parent_parts, name = parts[:-1], parts[-1]
    data = content.encode("utf-8") if isinstance(content, str) else content
    dir_fd = open_dir_nofollow(root, parent_parts, create=True, root_identity=root_identity)
    try:
        existing_mode = _check_regular_or_absent_in_dir(dir_fd, name)
        if exclusive and existing_mode is not None:
            raise FileExistsError(f"refusing to overwrite existing file: {rel_path}")
        target_mode = mode if (exclusive or existing_mode is None or enforce_mode) else existing_mode
        tmp_name = _write_temp_in_dir_fd(dir_fd, name, data, target_mode)
        try:
            if exclusive:
                try:
                    os.link(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                except OSError as exc:
                    if exc.errno == errno.EEXIST:
                        raise FileExistsError(f"refusing to overwrite existing file: {rel_path}") from exc
                    raise
                finally:
                    try:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    except OSError:
                        pass
            else:
                os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            raise
    finally:
        os.close(dir_fd)
    return root.absolute().joinpath(*parts)


def state_dir_path(*subdirs: str) -> Path:
    """Compute the external state directory without creating it."""
    explicit = os.environ.get("GOODFENCE_STATE_DIR")
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(explicit).expanduser() if explicit else (
        Path(xdg).expanduser() if xdg else Path.home() / ".local" / "state"
    ) / "goodfence"
    if not base.is_absolute() or not base.name or ".." in base.parts:
        raise UnsafePathError(f"invalid absolute state directory: {base}")
    for sub in subdirs:
        if len(_split_safe_rel(sub)) != 1 or "/" in sub or "\\" in sub:
            raise UnsafePathError(f"invalid state subdirectory component: {sub!r}")
    return base.joinpath(*subdirs)


def _state_base(repo: Path | None) -> Path:
    from goodfence.git_io import resolve_git_common_dir, resolve_git_dir, resolve_git_toplevel

    base = state_dir_path()
    parent, fd = _path_handle(base.parent, directory=True, allow_missing=True)
    os.close(fd)
    resolved = parent / base.name
    for path in (base, resolved):
        for ancestor in (path, *path.parents):
            dot_git = ancestor / ".git"
            if (dot_git.is_file() or (dot_git / "HEAD").is_file() or ancestor.name == ".git"
                    or (ancestor / "HEAD").is_file() and ((ancestor / "objects").is_dir()
                                                         or (ancestor / "commondir").is_file())):
                raise UnsafePathError(f"state directory is inside a Git worktree or admin directory: {path}")
    if repo is not None and (top := resolve_git_toplevel(repo)) is not None:
        git_dir = resolve_git_dir(top)
        common, err = resolve_git_common_dir(top)
        if git_dir is None or common is None or any(resolved.is_relative_to(root) for root in (top, git_dir, common)):
            raise UnsafePathError(f"cannot establish external state directory {base}: {err or 'inside Git roots'}")
    return resolved


def _open_state_dir(subdirs: tuple[str, ...], *, create: bool, repo: Path | None = None) -> tuple[Path, int]:
    state_dir_path(*subdirs)
    base = _state_base(repo)
    parent, fd = _path_handle(base.parent, directory=True, create=create, mode=0o700, follow_links=False)
    try:
        for part in (base.name, *subdirs):
            child = _child_dir(fd, part, create=create, mode=0o700)
            os.close(fd)
            fd = child
            parent /= part
            st = os.fstat(fd)
            if st.st_uid != os.geteuid() or st.st_mode & 0o077:
                raise UnsafePathError(f"state directory must be owner-private: {parent}")
        return parent, fd
    except BaseException:
        os.close(fd)
        raise


def ensure_state_dir_identity(*subdirs: str, repo: Path | None = None) -> tuple[Path, tuple[int, int]]:
    path, fd = _open_state_dir(subdirs, create=True, repo=repo)
    try:
        return path, _identity(os.fstat(fd))
    finally:
        os.close(fd)


def ensure_state_dir(*subdirs: str, repo: Path | None = None) -> Path:
    return ensure_state_dir_identity(*subdirs, repo=repo)[0]


def read_state_file(subdir: str, name: str, *, repo: Path) -> bytes:
    _, fd = _open_state_dir((subdir,), create=False, repo=repo)
    try:
        return _read_at(fd, name, 1024**2, private=True)[0]
    finally:
        os.close(fd)


def _open_state_lock(target_key: str, repo: Path | None) -> int:
    _, dir_fd = _open_state_dir(("locks",), create=True, repo=repo)
    lock_name = hashlib.sha256(os.fsencode(target_key)).hexdigest() + ".lock"
    try:
        lock = os.open(lock_name, os.O_CREAT | os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                       0o600, dir_fd=dir_fd)
        st = os.fstat(lock)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                or st.st_mode & 0o077 or st.st_nlink != 1):
            os.close(lock)
            raise UnsafePathError(f"unsafe external state lock: {lock_name}")
        return lock
    finally:
        os.close(dir_fd)


@contextmanager
def locked_path(key: str, *, deadline: float | None = None, repo: Path | None = None):
    lock = _open_state_lock(key, repo)
    try:
        with _flock(lock, deadline):
            yield
    finally:
        os.close(lock)


@contextmanager
def _flock(lock: int, deadline: float | None):
    try:
        if deadline is None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        else:
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("timed out acquiring state lock") from None
                    time.sleep(min(0.02, remaining))
        yield
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)


def _replace_at(fd: int, name: str, data: bytes, mode: int) -> None:
    tmp = _write_temp_in_dir_fd(fd, name, data, mode)
    try:
        os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
    finally:
        try:
            os.unlink(tmp, dir_fd=fd)
        except FileNotFoundError:
            pass


def _locked_rmw_at(
    dir_fd: int, target: Path, lock_key: str, transform: Callable[[str], str], *,
    default_mode: int, deadline: float | None = None, max_bytes: int = 32 * 1024**2,
    repo: Path | None = None, enforce_mode: bool = False, lock_parent: bool = False,
) -> tuple[Path, bool]:
    try:
        lock = _flock(dir_fd, deadline) if lock_parent else locked_path(lock_key, deadline=deadline, repo=repo)
        with lock:
            try:
                raw, st = _read_at(dir_fd, target.name, max_bytes)
                existing, mode = raw.decode("utf-8"), stat.S_IMODE(st.st_mode)
            except FileNotFoundError:
                existing, mode = "", None
            updated = transform(existing)
            target_mode = default_mode if enforce_mode or mode is None else mode
            if updated == existing and mode == target_mode:
                return target, False
            data = updated.encode("utf-8")
            if len(data) > max_bytes:
                raise UnsafePathError(f"updated file exceeds {max_bytes} bytes: {target}")
            _replace_at(dir_fd, target.name, data, target_mode)
            return target, True
    finally:
        os.close(dir_fd)


def safe_rmw_repo_file(
    root: Path, rel_path: str, transform: Callable[[str], str], *, default_mode: int = 0o644,
    deadline: float | None = None, max_bytes: int = 32 * 1024**2, enforce_mode: bool = False,
    root_identity: tuple[int, int] | None = None, repo: Path | None = None, lock_parent: bool = False,
) -> tuple[Path, bool]:
    parts = _split_safe_rel(rel_path)
    target = root.absolute().joinpath(*parts)
    fd = open_dir_nofollow(root, parts[:-1], create=True, root_identity=root_identity)
    return _locked_rmw_at(fd, target, f"repo:{target}", transform, default_mode=default_mode,
                          deadline=deadline, max_bytes=max_bytes, repo=repo or root, enforce_mode=enforce_mode,
                          lock_parent=lock_parent)


def _gitfile_target(fd: int, root: Path) -> tuple[Path, os.stat_result]:
    raw, st = _read_at(fd, ".git", 8192, owned=True)
    target = raw.removeprefix(b"gitdir: ").removesuffix(b"\n").removesuffix(b"\r")
    if not raw.startswith(b"gitdir: ") or not target or b"\0" in target:
        raise UnsafePathError(f"malformed Git gitfile at {root}")
    return root / os.fsdecode(target), st


def validate_git_admin_paths(toplevel: Path) -> GitAdminPaths:
    """Verify a primary gitdir or both pointers of a linked worktree."""
    try:
        root, root_fd = _path_handle(toplevel, directory=True)
        try:
            st = os.stat(".git", dir_fd=root_fd, follow_symlinks=False)
            if st.st_uid != os.geteuid() or not _trusted(st):
                raise UnsafePathError(f"untrusted .git entry at {root}")
            if stat.S_ISDIR(st.st_mode):
                fd = _child_dir(root_fd, ".git", create=False, mode=0)
                try:
                    if _identity(os.fstat(fd)) != _identity(st):
                        raise UnsafePathError("primary Git admin directory changed during validation")
                    return GitAdminPaths(root, root / ".git", root / ".git", False, True, _identity(st))
                finally:
                    os.close(fd)
            git_dir, dot_stat = _gitfile_target(root_fd, root)
            git_dir, git_fd = _path_handle(git_dir, directory=True, follow_links=False)
            try:
                admin_st = os.fstat(git_fd)
                back, _ = _read_at(git_fd, "gitdir", 8192, owned=True)
                common, _ = _read_at(git_fd, "commondir", 8192, owned=True)
                back_path, back_fd = _path_handle(git_dir / os.fsdecode(back.removesuffix(b"\n")),
                                                  directory=False, follow_links=False)
                try:
                    back_st = os.stat(back_path.name, dir_fd=back_fd, follow_symlinks=False)
                    if (back_path != root / ".git" or _identity(back_st) != _identity(dot_stat)
                            or _identity(dot_stat) != _identity(os.stat(".git", dir_fd=root_fd, follow_symlinks=False))):
                        raise UnsafePathError(f"untrusted Git worktree back-pointer at {git_dir}")
                finally:
                    os.close(back_fd)
                common_path, common_fd = _path_handle(git_dir / os.fsdecode(common.removesuffix(b"\n")),
                                                       directory=True, follow_links=False)
                try:
                    worktrees_fd = _child_dir(common_fd, "worktrees", create=False, mode=0)
                    try:
                        if (admin_st.st_uid != os.geteuid() or os.fstat(common_fd).st_uid != os.geteuid()
                                or git_dir.parent != common_path / "worktrees"
                                or _identity(os.fstat(worktrees_fd)) != _identity(os.stat("..", dir_fd=git_fd))):
                            raise UnsafePathError(f"untrusted Git common directory {common_path}")
                    finally:
                        os.close(worktrees_fd)
                finally:
                    os.close(common_fd)
                return GitAdminPaths(root, git_dir, common_path, True, False, _identity(admin_st))
            finally:
                os.close(git_fd)
        finally:
            os.close(root_fd)
    except (OSError, ValueError) as exc:
        raise UnsafePathError(f"cannot validate Git admin paths at {toplevel}: {exc}") from exc


def is_separate_gitfile(toplevel: Path) -> bool:
    """Recognize submodule and separate-git-dir layouts eligible only for external state."""
    try:
        root, root_fd = _path_handle(toplevel, directory=True)
        try:
            git_dir, _ = _gitfile_target(root_fd, root)
        finally:
            os.close(root_fd)
        if git_dir.name == ".git":
            return False
        _, git_fd = _path_handle(git_dir, directory=True, follow_links=False)
        try:
            if os.fstat(git_fd).st_uid != os.geteuid():
                return False
            try:
                os.stat("gitdir", dir_fd=git_fd, follow_symlinks=False)
            except FileNotFoundError:
                return True
            return False
        finally:
            os.close(git_fd)
    except (OSError, ValueError):
        return False


def resolve_owner_safe_path(
    path: Path, *, create_parents: bool = False, create_leaf: bool = False,
    create_mode: int = 0o755, max_links: int = 16,
) -> Path:
    """Resolve trusted symlinks for callers that need the pathname."""
    resolved, fd = _path_handle(path, directory=create_leaf, create=create_parents or create_leaf,
                                mode=create_mode, follow_leaf=True, max_links=max_links,
                                allow_missing=not (create_parents or create_leaf))
    os.close(fd)
    return resolved


def _write_path(path: Path, content: bytes | str, mode: int, *, follow_leaf: bool) -> Path:
    target, fd = _path_handle(path, directory=False, create=True, follow_leaf=follow_leaf)
    try:
        existing = _check_regular_or_absent_in_dir(fd, target.name)
        data = content.encode("utf-8") if isinstance(content, str) else content
        _replace_at(fd, target.name, data, mode if existing is None else existing)
    finally:
        os.close(fd)
    return target


def safe_write_output_file(file_path: Path, content: bytes | str, *, mode: int = 0o644) -> Path:
    return _write_path(file_path, content, mode, follow_leaf=False)


def safe_read_home_file(path: Path, *, follow_leaf: bool = True, limit: int = 1024**2) -> bytes:
    target, fd = _path_handle(path, directory=False, follow_leaf=follow_leaf)
    try:
        return _read_at(fd, target.name, limit)[0]
    finally:
        os.close(fd)


def safe_rmw_home_file(
    file_path: Path, transform: Callable[[str], str], *, default_mode: int = 0o644,
) -> tuple[Path, bool]:
    target, fd = _path_handle(file_path, directory=False, create=True, follow_leaf=True)
    return _locked_rmw_at(fd, target, f"home:{target}", transform, default_mode=default_mode)


@contextmanager
def open_home_directory(path: Path, *, create: bool = False):
    resolved, fd = _path_handle(path, directory=True, create=create)
    try:
        yield resolved, fd
    finally:
        os.close(fd)
