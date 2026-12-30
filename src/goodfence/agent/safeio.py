"""Symlink-safe, locked atomic filesystem I/O for repositories, git admin dirs, and home client configs."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import os
import re
import secrets
import select
import stat
import sys
import time
from pathlib import Path

from goodfence.source_io import (
    LayerInputReadError, UnsafePathError,
    _DIR_FLAGS, _FileId, _READ_FLAGS, _ReadMap,
    _check_listing_dir, _child_dir, _identity, _layer_listing, _legacy_stat, _path_handle, _read_at,
    _record_worktree_identity, _record_worktree_path, _source_identity, _split_safe_rel, _trusted,
    _verify_sources, _worktree_checks, _worktree_reads, _worktree_walk,
    layer_worktree_stat, list_nongit_layer_paths, open_dir_nofollow, private_leaf,
    read_layer_worktree_bytes, read_worktree_source_bytes, safe_read_repo_file, sticky_temp,
    track_layer_listing, track_worktree_reads, verify_worktree_reads,
)


@dataclass(frozen=True)
class GitAdminPaths:
    """Validated git admin directories for a repository worktree."""

    toplevel: Path
    worktree_git_dir: Path
    common_git_dir: Path | None
    is_linked_worktree: bool
    can_write_hooks: bool
    identity: tuple[int, int]


def _check_regular_or_absent_in_dir(dir_fd: int, name: str) -> int | None:
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode) or not _trusted(st):
        raise UnsafePathError(f"refusing to write symlinked or unsafe file {name!r}")
    return stat.S_IMODE(st.st_mode)


def read_private_text(fd: int, name: str, limit: int) -> str | None:
    """ASCII text of a private leaf in directory `fd`, or None when it is missing."""
    try:
        return _read_at(fd, name, limit, private=True)[0].decode("ascii")
    except FileNotFoundError:
        return None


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
    xdg = os.environ.get("XDG_STATE_HOME") or ""  # Relative (including `~/...`) XDG values are ignored, never expanded.
    if os.name == "nt":
        xdg = os.environ.get("LOCALAPPDATA", "")
    base = Path(explicit).expanduser() if explicit else (
        Path(xdg) if os.path.isabs(xdg) else Path.home() / ".local" / "state"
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
            try:
                if sticky_temp(ancestor.stat()):
                    break
                dot_git.lstat()
            except FileNotFoundError:
                marker = False
            else:
                marker = True
            if (marker or ancestor.name == ".git"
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


def read_state_file(subdir: str, name: str, *, repo: Path | None = None) -> bytes:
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
        if not private_leaf(os.fstat(lock)):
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


def _replace_at(
    fd: int,
    name: str,
    data: bytes,
    mode: int,
    *,
    fsync_dir: bool = False,
    before_replace: Callable[[], None] | None = None,
) -> None:
    tmp = _write_temp_in_dir_fd(fd, name, data, mode)
    try:
        if before_replace is not None:
            before_replace()
        os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        if fsync_dir:
            os.fsync(fd)
    finally:
        try:
            os.unlink(tmp, dir_fd=fd)
        except FileNotFoundError:
            pass


def _locked_rmw_at(
    dir_fd: int, target: Path, lock_key: str, transform: Callable[[str], str], *,
    default_mode: int, deadline: float | None = None, max_bytes: int = 32 * 1024**2,
    repo: Path | None = None, enforce_mode: bool = False, lock_parent: bool = False, private: bool = False,
    after_commit: Callable[[], None] | None = None,
) -> tuple[Path, bool]:
    """Private mode reads owner-only single-link files, passes None for a missing target and fsyncs the directory."""
    try:
        lock = _flock(dir_fd, deadline) if lock_parent else locked_path(lock_key, deadline=deadline, repo=repo)
        with lock:
            try:
                raw, st = _read_at(dir_fd, target.name, max_bytes, private=private)
                existing, mode = raw.decode("utf-8"), stat.S_IMODE(st.st_mode)
            except FileNotFoundError:
                existing, mode = (None if private else ""), None
            updated = transform(existing)
            target_mode = default_mode if enforce_mode or private or mode is None else mode
            changed = updated != existing or (not private and mode != target_mode)
            if changed:
                data = updated.encode("utf-8")
                if len(data) > max_bytes:
                    raise UnsafePathError(f"updated file exceeds {max_bytes} bytes: {target}")
                _replace_at(dir_fd, target.name, data, target_mode, fsync_dir=private)
            if after_commit is not None:
                after_commit()  # Still under the lock, including for an already-current file.
            return target, changed
    finally:
        os.close(dir_fd)


def mutate_private_state(root, name, identity, transform, *, deadline, max_bytes, after_commit=None):
    """Serialize a session update on its private directory, including durable replacement."""
    if _split_safe_rel(name) != [name]:
        raise UnsafePathError("invalid session state name")
    fd = open_dir_nofollow(root, (), root_identity=identity)
    if os.fstat(fd).st_mode & 0o077:
        os.close(fd)
        raise UnsafePathError("session directory lost privacy")
    _locked_rmw_at(fd, root / name, name, transform, default_mode=0o600, deadline=deadline,
                   max_bytes=max_bytes, lock_parent=True, private=True, after_commit=after_commit)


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
def open_home_directory(path: Path, *, create: bool = False, follow_links: bool = True):
    resolved, fd = _path_handle(path, directory=True, create=create, follow_links=follow_links)
    try:
        yield resolved, fd
    finally:
        os.close(fd)


def read_stdin_bounded(deadline: float, *, limit: int = 1024**2, wait_s: float = 2) -> bytes:
    """Host hook input: at most `limit + 1` bytes by `deadline`, and a pipe gets at most `wait_s` of it.
    A missing, closed or terminal stdin is empty; a host that never closes the pipe is a TimeoutError."""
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
    direct = stat.S_ISREG(mode)
    end = deadline if direct else min(deadline, time.monotonic() + wait_s)
    raw = bytearray()
    while len(raw) <= limit:
        remaining = end - time.monotonic()
        if remaining <= 0 or (not direct and not select.select([0], [], [], remaining)[0]):
            raise TimeoutError("hook stdin deadline exceeded")
        chunk = os.read(0, min(65536, limit + 1 - len(raw)))
        if not chunk:
            break
        raw.extend(chunk)
    return bytes(raw)


def _is_upg_group(uid: int, gid: int) -> bool:
    """Require matching Linux NSS records and exactly one matching local account."""
    if uid == 0 or not sys.platform.startswith("linux"):
        return False
    try:
        import grp
        import pwd

        pw, gr = pwd.getpwuid(uid), grp.getgrgid(gid)
        owner = pw.pw_name
        if (not owner or pw.pw_uid != uid or pw.pw_gid != gid or gr.gr_gid != gid
                or gr.gr_name != owner or any(member != owner for member in gr.gr_mem)):
            return False
        found = False
        for line in Path("/etc/passwd").read_bytes().decode("utf-8").split("\n"):
            if not line or line.startswith("#"):
                continue
            name, _, user, group, _, _, _ = line.split(":")
            if not name or not all(re.fullmatch(r"[+]?[0-9]+", n) for n in (user, group)):
                return False
            u, g = int(user), int(group)
            if max(u, g) > 0xffffffff:
                return False
            if name == owner or u == uid or g == gid:
                if found or (name, u, g) != (owner, uid, gid):
                    return False
                found = True
        return found
    except (ImportError, KeyError, OSError, OverflowError, ValueError):
        return False


def _read_home_strict_at(fd: int, name: str, limit: int) -> bytes:
    # owned=True requires the effective uid, a regular file and no world write.
    raw, st = _read_at(fd, name, limit, owned=True)
    if st.st_nlink != 1:
        raise UnsafePathError(f"refusing multiply linked file: {name}")
    if st.st_mode & 0o020 and (st.st_uid == 0 or not _is_upg_group(st.st_uid, st.st_gid)):
        raise UnsafePathError(f"refusing group-writable file: {name}")
    return raw


def safe_read_home_file_strict(path: Path, *, limit: int = 1024**2) -> bytes:
    with open_home_directory(path.parent, follow_links=False) as (_, fd):
        return _read_home_strict_at(fd, path.name, limit)


def safe_rmw_home_file_strict(
    path: Path, transform: Callable[[bytes | None], bytes | None], *,
    expected_pre_sha256: str | None = None, limit: int = 1024**2,
) -> tuple[Path, bool]:
    """Private byte RMW. None denotes absence/removal, an empty expected hash requires absence."""
    target, fd = _path_handle(path, directory=False, create=True, mode=0o700, follow_leaf=False,
                              follow_links=False)

    def read():
        try:
            return _read_home_strict_at(fd, target.name, limit)
        except FileNotFoundError:
            return None

    try:
        with locked_path(f"home:{target}"):
            before = read()
            digest = "" if before is None else hashlib.sha256(before).hexdigest()
            if expected_pre_sha256 is not None and expected_pre_sha256 != digest:
                raise UnsafePathError(f"pre-image mismatch: {target}")
            after = transform(before)
            if before == after:
                return target, False

            def check():
                if read() != before or _identity(os.fstat(fd)) != _identity(target.parent.lstat()):
                    raise UnsafePathError(f"changed during update: {target}")

            if after is None:
                check()
                os.unlink(target.name, dir_fd=fd)
                os.fsync(fd)
            elif len(after) > limit:
                raise UnsafePathError(f"updated file exceeds {limit} bytes: {target}")
            else:
                _replace_at(fd, target.name, after, 0o600, fsync_dir=True, before_replace=check)
            return target, True
    finally:
        os.close(fd)
