"""Owner-safe, descriptor-checked storage confinement for review artifacts."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from contextlib import contextmanager
import os
from pathlib import Path
import stat

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def _check_trust(
    st: os.stat_result,
    path: Path,
    uids: tuple[int, ...],
    *,
    sticky: bool = False,
    group_ok: bool = False,
    error_cls: type[PermissionError] = PermissionError,
) -> None:
    # Unix symlink permission bits do not control link replacement. The
    # checked parent directory and link owner control that operation.
    synthetic_link_mode = stat.S_ISLNK(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o777
    mask = 0o002 if group_ok else 0o022
    protected = not st.st_mode & mask or synthetic_link_mode
    shared_sticky = sticky and st.st_uid == 0 and st.st_mode & stat.S_ISVTX and stat.S_ISDIR(st.st_mode)
    if st.st_uid not in uids or not (protected or shared_sticky):
        raise error_cls(f"untrusted owner or permissions at `{path}`")


def _outside_git(
    path: Path,
    roots: Sequence[Path],
    *,
    error_cls: type[PermissionError] = PermissionError,
) -> None:
    if any(path.is_relative_to(root) for root in roots):
        raise error_cls(f"`{path}` must lie strictly outside git repository/admin paths")


def follow_links(path: Path, *, foreign: bool = True) -> tuple[Path, list[Path]]:
    """Resolve `path` like the kernel and name the symlinks on the way, but leave a final `/proc/PID/fd/N` alone."""
    path, links = Path.cwd() / path, []
    while link := next((p for p in (*reversed(path.parents), path)
                        if p.is_symlink() and not (p == path and p.is_relative_to("/proc"))), None):
        if len(links) == 40 or not foreign and link.lstat().st_uid not in (0, os.geteuid()):
            raise PermissionError(f"too many symlinks or a foreign-owned one: {link}")
        links.append(Path(os.path.abspath(link)))
        path = link.parent / os.readlink(link) / path.relative_to(link)
    return Path(os.path.abspath(path)), links


def write_in_place(path: Path, text: str) -> None:
    """Write like `open(path, "w")`, but fail if a symlink has appeared in the resolved `path`."""
    flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for name in path.parts[1:-1]:
            parent, fd = fd, os.open(name, flags, dir_fd=fd)
            os.close(parent)
        nofollow = 0 if path.is_relative_to("/proc") else os.O_NOFOLLOW
        with open(path.name, "w", encoding="utf-8", newline="\n",
                  opener=lambda name, mode: os.open(name, mode | nofollow, 0o666, dir_fd=fd)) as out:
            out.write(text)
    finally:
        os.close(fd)


@contextmanager
def _walk(
    path: Path,
    uids: tuple[int, ...],
    *,
    file: bool = False,
    follow: bool = True,
    follow_leaf: bool = True,
    create: bool = False,
    sticky: bool = False,
    group_ok: bool = False,
    forbidden_roots: Sequence[Path] = (),
    error_cls: type[PermissionError] = PermissionError,
):
    """Yield the held FD and traversed path. A link target must exist."""
    path = Path(os.path.abspath(path))
    root = Path("/")
    _outside_git(path, forbidden_roots, error_cls=error_cls)
    pending = deque((part, False) for part in path.parts[1:])
    current = root
    dirs = [os.open(root, _DIR_FLAGS)]
    hops = 0
    try:
        _check_trust(os.fstat(dirs[-1]), root, uids, sticky=sticky, group_ok=group_ok, error_cls=error_cls)
        while pending:
            part, from_link = pending.popleft()
            if part == "..":
                if len(dirs) > 1:
                    os.close(dirs.pop())
                    current = current.parent
                continue
            candidate = current / part
            _outside_git(candidate, forbidden_roots, error_cls=error_cls)
            is_file = file and not pending
            flags = _FILE_FLAGS if is_file else _DIR_FLAGS
            try:
                st = os.stat(part, dir_fd=dirs[-1], follow_symlinks=False)
            except FileNotFoundError:
                if from_link:
                    raise error_cls(f"dangling symlink resolving `{path}`") from None
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=dirs[-1])
                except FileExistsError:
                    pass
            else:
                if stat.S_ISLNK(st.st_mode):
                    if not follow or (not pending and not follow_leaf):
                        raise error_cls(f"refusing symlink at `{candidate}`")
                    _check_trust(st, candidate, uids, error_cls=error_cls)
                    hops += 1
                    if hops > 16:
                        raise error_cls(f"too many symlink hops resolving `{path}`")
                    target = Path(os.readlink(part, dir_fd=dirs[-1]))
                    _outside_git(Path(os.path.normpath(current / target)), forbidden_roots, error_cls=error_cls)
                    if target.is_absolute():
                        while len(dirs) > 1:
                            os.close(dirs.pop())
                        current = root
                        target = target.relative_to(target.anchor)
                    pending.extendleft((piece, True) for piece in reversed(target.parts))
                    continue
                if is_file and not stat.S_ISREG(st.st_mode):
                    raise error_cls(f"expected regular file at `{candidate}`")

            fd = os.open(part, flags, dir_fd=dirs[-1])
            dirs.append(fd)
            current = candidate
            _check_trust(os.fstat(fd), current, uids, sticky=sticky, group_ok=group_ok, error_cls=error_cls)
        yield dirs[-1], current
    finally:
        for fd in reversed(dirs):
            os.close(fd)


def open_storage_dir(
    path: Path,
    roots: Sequence[Path],
    *,
    create: bool,
    error_cls: type[PermissionError] = PermissionError,
):
    """Walk owner-safe storage, including system sticky temp ancestors and UPG 0775 dirs."""
    return _walk(
        path,
        (0, os.geteuid()),
        follow_leaf=False,
        create=create,
        sticky=True,
        group_ok=True,
        forbidden_roots=roots,
        error_cls=error_cls,
    )


def check_storage_location(
    path: Path,
    roots: Sequence[Path],
    *,
    error_cls: type[PermissionError] = PermissionError,
) -> None:
    lexical = Path(os.path.abspath(path))
    if any(candidate.is_relative_to(root) for candidate in (lexical, path.resolve()) for root in roots):
        raise error_cls(f"`{path}` must lie strictly outside git repository/admin paths")


def validate_out_dir(
    out_dir: Path,
    forbidden_roots: Sequence[Path],
    *,
    expected_files: Sequence[str] = (),
    create: bool = False,
    error_cls: type[PermissionError] = PermissionError,
) -> int | None:
    """Validate confinement and reserve an output directory descriptor for publication."""
    check_storage_location(out_dir, forbidden_roots, error_cls=error_cls)
    if not Path(os.path.abspath(out_dir)).name:
        raise error_cls(f"invalid --out directory: `{out_dir}`")
    try:
        with open_storage_dir(out_dir, forbidden_roots, create=create, error_cls=error_cls) as (dir_fd, target):
            st = os.fstat(dir_fd)
            if st.st_uid != os.geteuid():
                raise error_cls(f"--out directory `{target}` is not owned by current user")
            for fname in expected_files:
                try:
                    os.stat(fname, dir_fd=dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise error_cls(f"refusing to overwrite existing output file `{fname}` (pass a fresh --out dir)")
            if create:
                if stat.S_IMODE(st.st_mode) != 0o700:
                    os.fchmod(dir_fd, 0o700)
                return os.dup(dir_fd)
    except FileNotFoundError:
        if create:
            raise
    return None
