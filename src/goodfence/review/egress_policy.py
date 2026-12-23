"""Administrator review egress policy and descriptor-checked trust inputs."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import stat
import tomllib

from goodfence.review.http_child import validate_endpoint_url
from goodfence.review.secrets import UserConfigError
from goodfence.review.storage import (
    _FILE_FLAGS,
    _check_trust,
    _walk,
    open_storage_dir as _open_storage_dir,
)

DEFAULT_POLICY_ROOT = Path("/etc")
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


def open_storage_dir(path: Path, roots: Sequence[Path], *, create: bool):
    """Walk owner-safe storage, including system sticky temp ancestors and UPG 0775 dirs."""
    return _open_storage_dir(path, roots, create=create, error_cls=UserConfigError, check_trust=_check_trust)


def _read_regular(fd: int, path: Path, limit: int, uids: tuple[int, ...]) -> bytes:
    st = os.fstat(fd)
    _check_trust(st, path, uids, error_cls=UserConfigError)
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
        with _walk(
            anchor, uids, follow_leaf=False, sticky=path is not None,
            error_cls=UserConfigError, check_trust=_check_trust,
        ) as (parent, real):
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
        with _walk(
            path, uids, file=True, sticky=not managed, group_ok=not managed, forbidden_roots=roots,
            error_cls=UserConfigError, check_trust=_check_trust,
        ) as (fd, real):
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
