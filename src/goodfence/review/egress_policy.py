"""Administrator review egress policy and descriptor-checked trust inputs."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import stat
import tomllib

from goodfence.review.http_child import validate_endpoint_url
from goodfence.review.secrets import UserConfigError

DEFAULT_POLICY_ROOT = Path("/etc")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_MAX_POLICY_BYTES = 1 << 20
_MAX_CA_BYTES = 4 << 20
_KINDS = frozenset({"cli", "openai-compat"})
_CLIENTS = frozenset({"claude", "codex", "gemini", "custom"})


@dataclass(frozen=True)
class ReviewEgressPolicy:
    sha256: str
    allowed_origins: frozenset[str]
    allowed_kinds: frozenset[str]
    allowed_clients: frozenset[str]
    allow_http_loopback: bool = False
    allow_unsandboxed_cli: bool = False

    def authorize(
        self, name: str, kind: str, client: str | None, origin: str | None, *,
        loopback_opt_in: bool = False,
    ) -> None:
        if kind not in self.allowed_kinds:
            raise UserConfigError(f"review policy denies kind for provider `{name}`")
        if kind == "cli" and (client not in self.allowed_clients or not self.allow_unsandboxed_cli):
            raise UserConfigError(f"review policy denies unsandboxed CLI for provider `{name}`")
        if (loopback_opt_in and not self.allow_http_loopback) or (
            origin is not None and origin not in self.allowed_origins
        ):
            raise UserConfigError(f"review policy denies origin for provider `{name}`")


def _check_trust(
    st: os.stat_result, path: Path, uids: tuple[int, ...], *, sticky: bool = False, group_ok: bool = False,
) -> None:
    # Unix symlink permission bits do not control link replacement. The
    # checked parent directory and link owner control that operation.
    synthetic_link_mode = stat.S_ISLNK(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o777
    mask = 0o002 if group_ok else 0o022
    protected = not st.st_mode & mask or synthetic_link_mode
    shared_sticky = sticky and st.st_uid == 0 and st.st_mode & stat.S_ISVTX and stat.S_ISDIR(st.st_mode)
    if st.st_uid not in uids or not (protected or shared_sticky):
        raise UserConfigError(f"untrusted owner or permissions at `{path}`")


def _outside_git(path: Path, roots: Sequence[Path]) -> None:
    if any(path.is_relative_to(root) for root in roots):
        raise UserConfigError(f"`{path}` must lie strictly outside git repository/admin paths")


@contextmanager
def _walk(
    path: Path, uids: tuple[int, ...], *, file: bool = False, follow: bool = True,
    follow_leaf: bool = True, create: bool = False, sticky: bool = False,
    group_ok: bool = False, forbidden_roots: Sequence[Path] = (),
):
    """Yield the held FD and traversed path. A link target must exist."""
    path = Path(os.path.abspath(path))
    root = Path("/")
    _outside_git(path, forbidden_roots)
    pending = deque((part, False) for part in path.parts[1:])
    current = root
    dirs = [os.open(root, _DIR_FLAGS)]
    hops = 0
    try:
        _check_trust(os.fstat(dirs[-1]), root, uids, sticky=sticky, group_ok=group_ok)
        while pending:
            part, from_link = pending.popleft()
            if part == "..":
                if len(dirs) > 1:
                    os.close(dirs.pop())
                    current = current.parent
                continue
            candidate = current / part
            _outside_git(candidate, forbidden_roots)
            is_file = file and not pending
            flags = _FILE_FLAGS if is_file else _DIR_FLAGS
            try:
                st = os.stat(part, dir_fd=dirs[-1], follow_symlinks=False)
            except FileNotFoundError:
                if from_link:
                    raise UserConfigError(f"dangling symlink resolving `{path}`") from None
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=dirs[-1])
                except FileExistsError:
                    pass
            else:
                if stat.S_ISLNK(st.st_mode):
                    if not follow or (not pending and not follow_leaf):
                        raise UserConfigError(f"refusing symlink at `{candidate}`")
                    _check_trust(st, candidate, uids)
                    hops += 1
                    if hops > 16:
                        raise UserConfigError(f"too many symlink hops resolving `{path}`")
                    target = Path(os.readlink(part, dir_fd=dirs[-1]))
                    _outside_git(Path(os.path.normpath(current / target)), forbidden_roots)
                    if target.is_absolute():
                        while len(dirs) > 1:
                            os.close(dirs.pop())
                        current = root
                        target = target.relative_to(target.anchor)
                    pending.extendleft((piece, True) for piece in reversed(target.parts))
                    continue
                if is_file and not stat.S_ISREG(st.st_mode):
                    raise UserConfigError(f"expected regular file at `{candidate}`")

            fd = os.open(part, flags, dir_fd=dirs[-1])
            dirs.append(fd)
            current = candidate
            _check_trust(os.fstat(fd), current, uids, sticky=sticky, group_ok=group_ok)
        yield dirs[-1], current
    finally:
        for fd in reversed(dirs):
            os.close(fd)


def open_storage_dir(path: Path, roots: Sequence[Path], *, create: bool):
    """Walk owner-safe storage, including system sticky temp ancestors and UPG 0775 dirs."""
    return _walk(
        path, (0, os.geteuid()), follow_leaf=False, create=create, sticky=True, group_ok=True, forbidden_roots=roots,
    )


def _read_regular(fd: int, path: Path, limit: int, uids: tuple[int, ...]) -> bytes:
    st = os.fstat(fd)
    _check_trust(st, path, uids)
    if not stat.S_ISREG(st.st_mode):
        raise UserConfigError(f"expected regular file at `{path}`")
    if st.st_size > limit:
        raise UserConfigError(f"`{path}` exceeds {limit} bytes")
    with open(fd, "rb", closefd=False) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise UserConfigError(f"`{path}` exceeds {limit} bytes")
    return data


def _read_policy(path: Path | None) -> bytes | None:
    uids = (0,) if path is None else (0, os.geteuid())
    if path is not None:
        path = Path(os.path.abspath(path))
    anchor = DEFAULT_POLICY_ROOT / "goodfence" if path is None else path.parent
    leaf = "review-policy.toml" if path is None else path.name
    try:
        with _walk(anchor, uids, follow_leaf=False, sticky=path is not None) as (parent, real):
            fd = os.open(leaf, _FILE_FLAGS, dir_fd=parent)
            try:
                return _read_regular(fd, real / leaf, _MAX_POLICY_BYTES, uids)
            finally:
                os.close(fd)
    except FileNotFoundError:
        return None


def read_ca_file(path: Path, roots: Sequence[Path], *, managed: bool) -> bytes:
    uids = (0,) if managed else (0, os.geteuid())
    try:
        with _walk(path, uids, file=True, sticky=not managed, group_ok=not managed, forbidden_roots=roots) as (fd, real):
            return _read_regular(fd, real, _MAX_CA_BYTES, uids)
    except (OSError, ValueError) as exc:
        raise UserConfigError(f"cannot read trusted ca_file `{path}`: {exc}") from exc


def _string_set(doc: dict, key: str, allowed: frozenset[str] | None = None) -> frozenset[str]:
    values = doc.get(key)
    if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
        raise ValueError(f"`{key}` must be a list of strings")
    unique = frozenset(values)
    if len(unique) != len(values) or (allowed is not None and not unique <= allowed):
        raise ValueError(f"`{key}` contains duplicate or unsupported entries")
    return unique


def load_policy(path: Path | None = None) -> ReviewEgressPolicy | None:
    """Load the fixed system authority once, hashing the exact parsed bytes."""
    try:
        raw = _read_policy(path)
        if raw is None:
            return None
        doc = tomllib.loads(raw.decode("utf-8"))
        keys = {"schema", "allowed_origins", "allowed_kinds", "allowed_clients", "allow_http_loopback", "allow_unsandboxed_cli"}
        if doc.keys() - keys:
            raise ValueError("unknown review policy keys")
        if type(doc.get("schema")) is not int or doc["schema"] != 1:
            raise ValueError("review policy requires integer schema = 1")
        loopback = doc.get("allow_http_loopback", False)
        unsandboxed = doc.get("allow_unsandboxed_cli", False)
        if not isinstance(loopback, bool) or not isinstance(unsandboxed, bool):
            raise ValueError("review policy flags must be boolean")
        origins = _string_set(doc, "allowed_origins")
        for origin in origins:
            if validate_endpoint_url(origin, allow_http_loopback=loopback).origin != origin:
                raise ValueError("review policy origins must be canonical")
        return ReviewEgressPolicy(
            hashlib.sha256(raw).hexdigest(), origins, _string_set(doc, "allowed_kinds", _KINDS),
            _string_set(doc, "allowed_clients", _CLIENTS), loopback, unsandboxed,
        )
    except (OSError, ValueError) as exc:
        raise UserConfigError(f"invalid review policy: {exc}") from exc
