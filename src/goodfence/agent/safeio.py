"""Symlink-safe, locked atomic filesystem I/O for repositories, git admin dirs, and home client configs."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import os
import secrets
import stat
from pathlib import Path


class UnsafePathError(PermissionError):
    """Raised when a target path violates symlink, ownership, or gitdir back-pointer invariants."""


@dataclass(frozen=True)
class GitAdminPaths:
    """Validated git admin directories for a repository worktree."""

    toplevel: Path
    worktree_git_dir: Path
    common_git_dir: Path | None
    is_linked_worktree: bool
    can_write_hooks: bool


def _split_safe_rel(rel_path: str) -> list[str]:
    norm = rel_path.replace("\\", "/")
    if not norm or norm.startswith("/"):
        raise UnsafePathError(f"path must be relative: {rel_path!r}")
    parts = [p for p in norm.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise UnsafePathError(f"path contains forbidden traversal segment: {rel_path!r}")
    return parts


def open_dir_nofollow(root: Path, rel_parts: Sequence[str], *, create: bool = False, mode: int = 0o755) -> int:
    """Walks every component under `root` with `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`, returning an open dir fd."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root_real = root.resolve()
    try:
        cur_fd = os.open(str(root_real), flags)
    except OSError as exc:
        raise UnsafePathError(f"cannot open root directory {root_real}: {exc}") from exc

    try:
        for part in rel_parts:
            if not part or "/" in part or part in (".", ".."):
                raise UnsafePathError(f"invalid path component: {part!r}")
            try:
                next_fd = os.open(part, flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, mode, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                try:
                    next_fd = os.open(part, flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise UnsafePathError(f"refused non-directory or symlink component `{part}` under {root_real}: {exc}") from exc
            except OSError as exc:
                raise UnsafePathError(f"refused symlink or invalid directory component `{part}` under {root_real}: {exc}") from exc
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _check_regular_or_absent_in_dir(dir_fd: int, name: str) -> int | None:
    """Returns existing POSIX mode if `name` is a regular file, `None` if absent, or raises on symlink/dir."""
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        raise UnsafePathError(f"refusing to write through symlink `{name}`")
    if not stat.S_ISREG(st.st_mode):
        raise UnsafePathError(f"refusing to write non-regular file `{name}`")
    return stat.S_IMODE(st.st_mode)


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
        except Exception:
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
) -> Path:
    """Writes `root / rel_path` using strict `O_NOFOLLOW | O_DIRECTORY` traversal and atomic temp publish.

    When `exclusive=True` (e.g., git hooks), refuses to overwrite any existing file and publishes atomically
    without exposing a partial file (`O_EXCL`).
    """
    parts = _split_safe_rel(rel_path)
    parent_parts, name = parts[:-1], parts[-1]
    data = content.encode("utf-8") if isinstance(content, str) else content
    dir_fd = open_dir_nofollow(root, parent_parts, create=True)
    try:
        existing_mode = _check_regular_or_absent_in_dir(dir_fd, name)
        if exclusive and existing_mode is not None:
            raise FileExistsError(f"refusing to overwrite existing file: {rel_path}")
        target_mode = mode if (exclusive or existing_mode is None) else existing_mode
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
        except Exception:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            raise
    finally:
        os.close(dir_fd)
    return root.resolve().joinpath(*parts)


def _ensure_owner_dir_0700(path: Path) -> Path:
    """Ensures `path` is a real directory (not symlink) owned by current UID with `0700` permissions."""
    uid = os.getuid()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        try:
            fd = os.open(str(path), flags)
        except OSError as exc:
            raise UnsafePathError(f"refusing unsafe or symlinked state directory `{path}`: {exc}") from exc
    except OSError as exc:
        raise UnsafePathError(f"refusing unsafe or symlinked state directory `{path}`: {exc}") from exc
    try:
        st = os.fstat(fd)
        if st.st_uid != uid:
            raise UnsafePathError(f"refusing state directory `{path}` not owned by current user (uid={st.st_uid})")
        if stat.S_IMODE(st.st_mode) & 0o077:
            os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    return path


def state_dir_path(*subdirs: str) -> Path:
    """Computes the target goodfence state directory path without creating any directories."""
    explicit = os.environ.get("GOODFENCE_STATE_DIR", "").strip()
    if explicit:
        base = Path(explicit).expanduser()
    else:
        xdg = os.environ.get("XDG_STATE_HOME", "").strip()
        base = (Path(xdg).expanduser() if xdg else (Path.home() / ".local" / "state")) / "goodfence"
    cur = Path(os.path.abspath(str(base)))
    if not cur.name:
        raise UnsafePathError(f"invalid state directory: `{base}`")
    for sub in subdirs:
        if not sub or "/" in sub or "\\" in sub or sub in (".", ".."):
            raise UnsafePathError(f"invalid state subdirectory component: {sub!r}")
        cur = cur / sub
    return cur


def ensure_state_dir(*subdirs: str) -> Path:
    """Returns an owner-safe `0700` goodfence state directory outside any git working tree.

    Resolution order: `$GOODFENCE_STATE_DIR` > `$XDG_STATE_HOME/goodfence` > `~/.local/state/goodfence`.
    """
    target = state_dir_path(*subdirs)
    base_abs = target.parents[len(subdirs) - 1] if subdirs else target
    safe_parent = resolve_owner_safe_path(base_abs.parent, create_parents=True, create_leaf=True, create_mode=0o700)
    cur = _ensure_owner_dir_0700(safe_parent / base_abs.name)
    for sub in subdirs:
        cur = _ensure_owner_dir_0700(cur / sub)
    return cur


def _open_state_lock(target_key: str) -> int:
    """Opens an owner-safe `0600` lock file under the external state `locks/` dir (never inside a worktree)."""
    locks_dir = ensure_state_dir("locks")
    lock_name = hashlib.sha256(target_key.encode("utf-8")).hexdigest() + ".lock"
    dir_fd = open_dir_nofollow(locks_dir, (), create=False)
    try:
        return os.open(
            lock_name,
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
    finally:
        os.close(dir_fd)


def _locked_rmw_at(
    dir_fd: int,
    name: str,
    real_target: Path,
    lock_key: str,
    transform: Callable[[str], str],
    *,
    default_mode: int = 0o644,
) -> tuple[Path, bool]:
    """Acquires external state `flock`, performs symlink-safe CRLF-preserving RMW in `dir_fd`, and closes `dir_fd`."""
    lock_fd = -1
    try:
        lock_fd = _open_state_lock(lock_key)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        existing_mode = _check_regular_or_absent_in_dir(dir_fd, name)
        if existing_mode is not None:
            rfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
            with os.fdopen(rfd, "r", encoding="utf-8", newline="") as rfh:
                existing_text = rfh.read()
        else:
            existing_text = ""

        updated_text = transform(existing_text)
        if updated_text == existing_text and existing_mode is not None:
            return real_target, False

        target_mode = existing_mode if existing_mode is not None else default_mode
        tmp_name = _write_temp_in_dir_fd(dir_fd, name, updated_text.encode("utf-8"), target_mode)
        try:
            os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except Exception:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            raise
        return real_target, True
    finally:
        if lock_fd != -1:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(lock_fd)
        os.close(dir_fd)


def safe_rmw_repo_file(
    root: Path,
    rel_path: str,
    transform: Callable[[str], str],
    *,
    default_mode: int = 0o644,
) -> tuple[Path, bool]:
    """Locked (`flock`) read-modify-write under `root` using strict `O_NOFOLLOW | O_DIRECTORY` traversal.

    Lock files live in the external `0700` state directory so zero lock-file litter is left in the repo.
    Preserves existing CRLF/LF line endings byte-for-byte via `newline=""`.
    """
    parts = _split_safe_rel(rel_path)
    parent_parts, name = parts[:-1], parts[-1]
    real_target = root.resolve().joinpath(*parts)
    dir_fd = open_dir_nofollow(root, parent_parts, create=True)
    return _locked_rmw_at(dir_fd, name, real_target, f"repo:{real_target}", transform, default_mode=default_mode)


# ---------------------------------------------------------------------------
# Git admin path validation (owner-uid `.git` dir & linked-worktree back-pointer)
# ---------------------------------------------------------------------------


def validate_git_admin_paths(toplevel: Path) -> GitAdminPaths:
    """Validates `toplevel/.git` ownership and back-pointers before writing any git admin metadata or hooks."""
    uid = os.getuid()
    root = toplevel.resolve()
    dot_git = root / ".git"
    try:
        st = os.lstat(dot_git)
    except FileNotFoundError as exc:
        raise UnsafePathError(f"missing `.git` at {root}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise UnsafePathError(f"refusing symlinked `.git` at {dot_git}")
    if st.st_uid != uid:
        raise UnsafePathError(f"refusing `.git` not owned by current uid ({st.st_uid} != {uid})")

    if stat.S_ISDIR(st.st_mode):
        return GitAdminPaths(
            toplevel=root,
            worktree_git_dir=dot_git,
            common_git_dir=dot_git,
            is_linked_worktree=False,
            can_write_hooks=True,
        )

    if not stat.S_ISREG(st.st_mode):
        raise UnsafePathError(f"unsupported `.git` entry type at {dot_git}")

    # Linked worktree gitfile: must point to user-owned dir whose `gitdir` file points back to `root/.git`!
    raw = dot_git.read_text(encoding="utf-8", errors="strict").strip()
    if not raw.startswith("gitdir:"):
        raise UnsafePathError(f"malformed `.git` gitfile at {dot_git}")
    target_str = raw[len("gitdir:") :].strip()
    if not target_str:
        raise UnsafePathError(f"empty `gitdir:` target in {dot_git}")
    cand = Path(target_str)
    git_dir = (cand if cand.is_absolute() else (root / cand)).resolve()

    try:
        gd_st = os.lstat(git_dir)
    except OSError as exc:
        raise UnsafePathError(f"untrusted gitdir target `{git_dir}`: {exc}") from exc
    if not stat.S_ISDIR(gd_st.st_mode) or gd_st.st_uid != uid:
        raise UnsafePathError(f"gitdir `{git_dir}` must be a real directory owned by current user")

    back_file = git_dir / "gitdir"
    try:
        bf_st = os.lstat(back_file)
    except OSError as exc:
        raise UnsafePathError(f"untrusted `.git` gitfile: missing back-pointer `{back_file}`") from exc
    if stat.S_ISLNK(bf_st.st_mode) or not stat.S_ISREG(bf_st.st_mode) or bf_st.st_uid != uid:
        raise UnsafePathError(f"untrusted `.git` gitfile back-pointer `{back_file}`")

    back_raw = back_file.read_text(encoding="utf-8", errors="strict").strip()
    back_cand = Path(back_raw)
    back_resolved = (back_cand if back_cand.is_absolute() else (git_dir / back_cand)).resolve()
    expected_back = (root / ".git").resolve()
    if back_resolved != expected_back:
        raise UnsafePathError(
            f"untrusted `.git` gitfile: back-pointer `{back_resolved}` does not match `{expected_back}`"
        )

    # Valid linked worktree: allow marker/pin in worktree_git_dir, NEVER write shared hooks!
    common_dir: Path | None = None
    commondir_file = git_dir / "commondir"
    try:
        cd_st = os.lstat(commondir_file)
        if stat.S_ISREG(cd_st.st_mode) and cd_st.st_uid == uid:
            cd_raw = commondir_file.read_text(encoding="utf-8").strip()
            cd_cand = (git_dir / cd_raw).resolve()
            cd_target_st = os.lstat(cd_cand)
            if stat.S_ISDIR(cd_target_st.st_mode) and cd_target_st.st_uid == uid:
                common_dir = cd_cand
    except OSError:
        common_dir = None

    return GitAdminPaths(
        toplevel=root,
        worktree_git_dir=git_dir,
        common_git_dir=common_dir,
        is_linked_worktree=True,
        can_write_hooks=False,
    )


# ---------------------------------------------------------------------------
# Home client directory safe resolution & locked atomic RMW (Stow/Home-Manager safe)
# ---------------------------------------------------------------------------


def resolve_owner_safe_path(
    path: Path,
    *,
    create_parents: bool = False,
    create_leaf: bool = False,
    create_mode: int = 0o755,
    max_links: int = 16,
) -> Path:
    """Resolves `path`, following symlinks ONLY when both the link and its target have `st_uid == getuid()`.

    Never overwrites a symlink itself when callers write to the returned resolved target path.
    """
    uid = os.getuid()
    cur = Path(os.path.abspath(str(path)))
    links_followed = 0
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

    while True:
        parts = cur.parts
        built = Path(parts[0])
        restarted = False
        for idx, part in enumerate(parts[1:], start=1):
            nxt = built / part
            is_last = idx == len(parts) - 1
            should_create = (create_parents and not is_last) or (create_leaf and is_last)
            try:
                lst = os.lstat(nxt)
            except FileNotFoundError:
                if should_create:
                    pfd = os.open(str(built), dir_flags)
                    try:
                        try:
                            os.mkdir(part, create_mode, dir_fd=pfd)
                        except FileExistsError:
                            pass
                        lst = os.stat(part, dir_fd=pfd, follow_symlinks=False)
                    finally:
                        os.close(pfd)
                else:
                    built = nxt
                    continue

            if stat.S_ISLNK(lst.st_mode):
                if lst.st_uid != uid:
                    raise UnsafePathError(f"refusing symlink `{nxt}` not owned by current user (uid={lst.st_uid})")
                links_followed += 1
                if links_followed > max_links:
                    raise UnsafePathError(f"too many symlink hops resolving `{path}`")
                link_target = os.readlink(nxt)
                resolved_target = Path(os.path.normpath(str(built / link_target))) if not os.path.isabs(link_target) else Path(os.path.normpath(link_target))
                # Verify target (or its nearest existing ancestor) is owned by current user
                try:
                    tst = os.lstat(resolved_target)
                    if tst.st_uid != uid:
                        raise UnsafePathError(
                            f"refusing symlink `{nxt}` pointing to foreign-owned `{resolved_target}` (uid={tst.st_uid})"
                        )
                except FileNotFoundError:
                    anc = resolved_target.parent
                    while not anc.exists() and anc != anc.parent:
                        anc = anc.parent
                    anc_st = os.lstat(anc)
                    if anc_st.st_uid != uid:
                        raise UnsafePathError(
                            f"refusing symlink `{nxt}` whose target parent `{anc}` is not owned by current user"
                        )
                remaining = parts[idx + 1 :]
                cur = resolved_target.joinpath(*remaining) if remaining else resolved_target
                restarted = True
                break
            else:
                # Existing ancestor directories above home may be root-owned (e.g. `/`, `/home`, `/tmp`);
                # reject non-directories when a directory is required and reject foreign non-root owners.
                if (not is_last or create_leaf) and not stat.S_ISDIR(lst.st_mode):
                    raise UnsafePathError(f"expected directory at `{nxt}`")
                if lst.st_uid not in (uid, 0):
                    raise UnsafePathError(f"refusing path `{nxt}` owned by foreign user (uid={lst.st_uid})")
                built = nxt

        if not restarted:
            return built


def _atomic_replace_in_dir(parent: Path, name: str, data: bytes, *, mode: int) -> Path:
    dir_fd = os.open(str(parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        existing_mode = _check_regular_or_absent_in_dir(dir_fd, name)
        target_mode = existing_mode if existing_mode is not None else mode
        tmp_name = _write_temp_in_dir_fd(dir_fd, name, data, target_mode)
        try:
            os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except Exception:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            raise
    finally:
        os.close(dir_fd)
    return parent / name


def safe_write_home_file(file_path: Path, content: bytes | str, *, mode: int = 0o644) -> Path:
    """Writes a user-home file safely (owner-UID symlinks followed; atomic temp rename preserving mode)."""
    real_path = resolve_owner_safe_path(file_path, create_parents=True)
    real_path.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode("utf-8") if isinstance(content, str) else content
    return _atomic_replace_in_dir(real_path.parent, real_path.name, data, mode=mode)


def safe_write_output_file(file_path: Path, content: bytes | str, *, mode: int = 0o644) -> Path:
    """Atomically writes a CLI output file (e.g. SARIF), refusing leaf symlinks, directories, and special files."""
    abs_target = Path(os.path.abspath(str(file_path)))
    if not abs_target.name:
        raise UnsafePathError(f"invalid output file path: `{file_path}`")
    try:
        lst = os.lstat(abs_target)
    except FileNotFoundError:
        lst = None
    if lst is not None:
        if stat.S_ISLNK(lst.st_mode):
            raise UnsafePathError(f"refusing to write through symlink `{file_path}`")
        if not stat.S_ISREG(lst.st_mode):
            raise UnsafePathError(f"refusing to write non-regular file `{file_path}`")

    safe_parent = resolve_owner_safe_path(abs_target.parent, create_parents=True, create_leaf=True)
    data = content.encode("utf-8") if isinstance(content, str) else content
    return _atomic_replace_in_dir(safe_parent, abs_target.name, data, mode=mode)


def safe_rmw_home_file(
    file_path: Path,
    transform: Callable[[str], str],
    *,
    default_mode: int = 0o644,
) -> tuple[Path, bool]:
    """Locked (`flock`) read-modify-write for a user-home file (follows owner-UID symlinks, preserves CRLF, zero lock litter)."""
    real_path = resolve_owner_safe_path(file_path, create_parents=True)
    parent = real_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    dir_fd = os.open(str(parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    return _locked_rmw_at(dir_fd, real_path.name, real_path, f"home:{real_path}", transform, default_mode=default_mode)
