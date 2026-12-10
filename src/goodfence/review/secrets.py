"""Whole-buffer secret scanner (`secrets/2`), opaque `Cleared` wrapper, and fd-checked user config I/O."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat

SCANNER_ID = "secrets/2"
MAX_SCAN_BYTES = 8 << 20  # 8 MiB hard refusal ceiling (no override)
MAX_USER_CONFIG_BYTES = 1 << 20
_MAX_HITS_PER_RULE = 16
_CLEAR_TOKEN = object()

_B = rb"(?<![A-Za-z0-9_-])"
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")

_URL_PLACEHOLDER_RE = re.compile(
    rb"(?i)(?:pass(?:word|wd)?|pwd?|secret|changeme|example|x{3,}|\*{3,}|<[^>]*>|\$\{?\w+\}?|\{[^}]*\}|%s)"
)

_RULES: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("aws", re.compile(rb"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("github", re.compile(_B + rb"(?:gh[pousr]_[A-Za-z0-9]{36,255}+|github_pat_[A-Za-z0-9_]{22,255}+)")),
    ("anthropic", re.compile(_B + rb"sk-ant-[A-Za-z0-9_-]{20,255}+")),
    ("openai", re.compile(_B + rb"sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,255}+|[A-Za-z0-9]{32,255}+)")),
    ("google", re.compile(_B + rb"AIza[0-9A-Za-z_-]{35}")),
    ("stripe", re.compile(_B + rb"(?:sk|rk)_live_[0-9A-Za-z]{16,255}+")),
    ("slack", re.compile(_B + rb"xox[baprs]-[A-Za-z0-9-]{10,255}+")),
    ("pem", re.compile(rb"-----BEGIN " + rb"[A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")),
    ("age", re.compile(rb"AGE-SECRET-KEY-1[0-9A-Z]{58}")),
    ("jwt", re.compile(rb"eyJ[A-Za-z0-9_-]{8,256}+\.eyJ[A-Za-z0-9_-]{8}")),
    ("url-cred", re.compile(rb"[A-Za-z][A-Za-z0-9+.-]{1,15}+:\\?/\\?/([^\s/:@]{0,128}+):([^\s/@]{1,256}+)@")),
)


class UserConfigError(PermissionError):
    """Raised when a user-local `~/.config/goodfence/` file fails ownership, mode, symlink, or schema checks."""


@dataclass(frozen=True)
class SecretHit:
    """Redacted secret match record (never retains matched secret bytes)."""

    rule: str
    where: str
    line: int
    sha256: str

    def format_redacted(self) -> str:
        return f"{self.rule} in {self.where}:{self.line} (sha256={self.sha256})"


class SecretRefusal(Exception):
    """Raised when a buffer exceeds 8 MiB or matches a secret or env-value leak rule."""

    def __init__(self, message: str, hits: tuple[SecretHit, ...] = ()) -> None:
        super().__init__(message)
        self.hits = hits


class Cleared:
    """Opaque wrapper proving `data` passed `secrets.clear()` with zero unallowlisted hits."""

    __slots__ = ("_data", "_where", "_sha256")

    def __init__(self, data: bytes, where: str, *, _token: object = None) -> None:
        if _token is not _CLEAR_TOKEN:
            raise TypeError("Cleared instances must be created via goodfence.review.secrets.clear()")
        self._data = data
        self._where = where
        self._sha256 = hashlib.sha256(data).hexdigest()

    @property
    def data(self) -> bytes:
        return self._data

    @property
    def sha256(self) -> str:
        return self._sha256

    def __len__(self) -> int:
        return len(self._data)

    def __repr__(self) -> str:
        return f"Cleared(where={self._where!r}, bytes={len(self._data)}, sha256={self._sha256[:12]})"


def user_config_dir() -> Path:
    """Returns `~/.config/goodfence` for the active HOME (never reads repo `.goodfence/`)."""
    return Path.home() / ".config" / "goodfence"


def read_private_user_file(
    path: Path,
    *,
    required: bool,
    max_bytes: int = MAX_USER_CONFIG_BYTES,
) -> bytes | None:
    """Opens a private `0600`/`0400` user config file via `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` and validates `fstat` & parent ownership.

    Refuses symlinks (parent or leaf), non-regular files, non-owner UIDs, executable/group/other bits (`0o177`),
    and group- or world-writable parent directories.
    """
    euid = os.geteuid()
    parent = path.parent
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        dir_fd = os.open(str(parent), dir_flags)
    except FileNotFoundError:
        if not required:
            return None
        raise UserConfigError(f"missing config directory: {parent}") from None
    except OSError as exc:
        raise UserConfigError(f"refused config directory `{parent}`: {exc}") from exc

    try:
        pst = os.fstat(dir_fd)
        if not stat.S_ISDIR(pst.st_mode):
            raise UserConfigError(f"config parent `{parent}` is not a directory")
        if pst.st_uid != euid:
            raise UserConfigError(f"config directory `{parent}` is not owned by current user (uid={pst.st_uid})")
        pmode = stat.S_IMODE(pst.st_mode)
        if pmode & 0o022:
            raise UserConfigError(
                f"config directory `{parent}` must not be group- or world-writable (mode={oct(pmode)})"
            )

        file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        try:
            fd = os.open(path.name, file_flags, dir_fd=dir_fd)
        except FileNotFoundError:
            if not required:
                return None
            raise UserConfigError(f"missing config file: {path}") from None
        except OSError as exc:
            raise UserConfigError(f"refused config file `{path}`: {exc}") from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise UserConfigError(f"config file `{path}` is not a regular file")
            os.set_blocking(fd, True)
            if st.st_uid != euid:
                raise UserConfigError(f"config file `{path}` is not owned by current user (uid={st.st_uid})")
            fmode = stat.S_IMODE(st.st_mode)
            if fmode & 0o177:
                raise UserConfigError(
                    f"config file `{path}` permissions too open (require 0600 or 0400, got {oct(fmode)})"
                )
            if st.st_size > max_bytes:
                raise UserConfigError(f"config file `{path}` exceeds {max_bytes} bytes")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, min(65536, max_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise UserConfigError(f"config file `{path}` exceeds {max_bytes} bytes")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


def load_allowlist(path: Path | None = None) -> frozenset[str]:
    """Loads optional SHA-256 secret allowlist from `~/.config/goodfence/review-allowlist.txt`."""
    target = path if path is not None else (user_config_dir() / "review-allowlist.txt")
    raw = read_private_user_file(target, required=False, max_bytes=256 * 1024)
    if raw is None:
        return frozenset()
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise UserConfigError(f"allowlist `{target}` is not valid UTF-8: {exc}") from exc
    hashes: set[str] = set()
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        entry = raw_line.split("#", 1)[0].strip()
        if not entry:
            continue
        if not _HEX64_RE.match(entry):
            raise UserConfigError(f"invalid SHA-256 allowlist entry at `{target}:{lineno}`")
        hashes.add(entry.lower())
    return frozenset(hashes)


def clear(
    data: bytes,
    where: str,
    allowlist: frozenset[str] = frozenset(),
) -> Cleared:
    """Runs one whole-buffer `secrets/2` scan over `data` (<= 8 MiB) and returns opaque `Cleared`.

    Raises `SecretRefusal` (with rule, entry, line, and match SHA-256 — never the secret bytes)
    on any unallowlisted match or buffer exceeding 8 MiB. No override flag exists.
    """
    if not isinstance(data, bytes):
        raise TypeError(f"secrets.clear() requires bytes, got {type(data).__name__}")
    if len(data) > MAX_SCAN_BYTES:
        raise SecretRefusal(
            f"secret scan refused: {where} exceeds {MAX_SCAN_BYTES} byte limit ({len(data)} bytes)"
        )

    hits: list[SecretHit] = []
    for rule_name, pattern in _RULES:
        rule_hits = 0
        for match in pattern.finditer(data):
            if rule_name == "url-cred":
                user_b = match.group(1)
                pass_b = match.group(2)
                if pass_b.lower() == user_b.lower() or _URL_PLACEHOLDER_RE.fullmatch(pass_b) is not None:
                    continue
            digest = hashlib.sha256(match.group(0)).hexdigest()
            if digest in allowlist:
                continue
            line = data.count(b"\n", 0, match.start()) + 1
            hits.append(SecretHit(rule=rule_name, where=where, line=line, sha256=digest))
            rule_hits += 1
            if rule_hits >= _MAX_HITS_PER_RULE:
                break

    if hits:
        hits.sort(key=lambda h: (h.line, h.rule, h.sha256))
        details = "; ".join(h.format_redacted() for h in hits)
        raise SecretRefusal(f"secret detected: {details}", hits=tuple(hits))

    return Cleared(data, where, _token=_CLEAR_TOKEN)


def _env_leak_variants(raw_val: bytes | str, min_len: int) -> list[bytes]:
    """Returns distinct raw, trimmed, and JSON-escaped byte variants of `raw_val` with length >= `min_len`."""
    val = raw_val.encode("utf-8", errors="strict") if isinstance(raw_val, str) else bytes(raw_val)
    seen: set[bytes] = set()
    variants: list[bytes] = []

    def _add(cand: bytes) -> None:
        if len(cand) >= min_len and cand not in seen:
            seen.add(cand)
            variants.append(cand)

    _add(val)
    stripped = val.strip()
    _add(stripped)
    for base in (val, stripped):
        if len(base) < min_len:
            continue
        try:
            text = base.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            continue
        for esc_ascii in (False, True):
            _add(json.dumps(text, ensure_ascii=esc_ascii)[1:-1].encode("utf-8"))
    return variants


def check_no_env_leak(
    data: bytes,
    env_values: Sequence[bytes | str],
    *,
    where: str = "report",
    min_len: int = 8,
) -> None:
    """Rejects `data` if it contains any configured environment value (raw, trimmed, or JSON-escaped) >= `min_len` bytes."""
    if not isinstance(data, bytes):
        raise TypeError(f"check_no_env_leak() requires bytes, got {type(data).__name__}")
    for raw_val in env_values:
        for cand in _env_leak_variants(raw_val, min_len):
            pos = data.find(cand)
            if pos != -1:
                line = data.count(b"\n", 0, pos) + 1
                digest = hashlib.sha256(cand).hexdigest()
                hit = SecretHit(rule="env-leak", where=where, line=line, sha256=digest)
                raise SecretRefusal(f"secret detected: {hit.format_redacted()}", hits=(hit,))
