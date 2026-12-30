"""Invocation-local access to path-independent extraction results."""

from __future__ import annotations

from codecs import BOM_UTF8
from collections.abc import Callable, Mapping
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from functools import cache
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import struct
import sys
from typing import Protocol

from goodfence.model import BlobFacts


class BlobCacheBackend(Protocol):
    """Report storage failures as OSError and invalid or inadmissible records as ValueError."""

    def get(self, key: bytes, *, expected_text: str | None = None) -> BlobFacts | None: ...

    def put(self, key: bytes, facts: BlobFacts) -> None: ...


_active: ContextVar[BlobCacheBackend | None] = ContextVar("goodfence_blob_cache", default=None)


def active_blob_cache() -> BlobCacheBackend | None:
    return _active.get()


class BlobCacheScope:
    """Temporarily install a backend. An inner scope can disable an outer one."""

    def __init__(self, backend: BlobCacheBackend | None = None) -> None:
        self.backend = backend
        self._token: Token[BlobCacheBackend | None] | None = None

    def __enter__(self) -> BlobCacheBackend | None:
        if self._token is not None:
            raise RuntimeError("blob cache scope already entered")
        self._token = _active.set(self.backend)
        return self.backend

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if self._token is None:
            raise RuntimeError("blob cache scope not entered")
        _active.reset(self._token)
        self._token = None


def blob_cache_scope(backend: BlobCacheBackend | None) -> BlobCacheScope:
    return BlobCacheScope(backend)


def cache_state_base() -> Path | None:
    """Decide eligibility from the environment alone, before touching storage."""
    def absolute(name):
        path = Path(os.environ.get(name, ""))
        return path if path.anchor == "/" and ".." not in path.parts else None

    if os.environ.get("CI") or os.environ.get("GOODFENCE_NO_CACHE") == "1":
        return None
    state = absolute("XDG_STATE_HOME")
    if state is None:
        home = absolute("HOME")
        if home is None:
            return None
        state = home / ".local/state"
    if os.environ.get("GOODFENCE_STATE_DIR"):
        return absolute("GOODFENCE_STATE_DIR")
    return state / "goodfence"


def _runtime_sources(root: Path) -> dict[str, tuple[int, ...]]:
    # Explicit traversal propagates listing failures that recursive globbing can suppress.
    pending = [root]
    sources = {}
    while pending:
        for path in pending.pop().iterdir():
            info = path.lstat()
            mode = info.st_mode
            if stat.S_ISLNK(mode):
                raise ValueError("ambiguous package contents")
            if stat.S_ISDIR(mode):
                pending.append(path)
            elif path.name.endswith(".py"):
                if not stat.S_ISREG(mode):
                    raise ValueError("non-regular checker source")
                sources[path.relative_to(root).as_posix()] = (
                    info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
                )
    return sources


@cache
def compute_checker_build_sha256() -> str | None:
    """Fingerprint the installed checker once, disabling caching on an incomplete read."""
    try:
        if not globals().get("__file__"):
            return None
        here = Path(__file__)
        root = here.parent
        sources = _runtime_sources(root)
        if "__init__.py" not in sources or here.name not in sources:
            return None
        digest = sha256()
        for name in sorted(sources):
            data = (root / name).read_bytes()
            if len(data) != sources[name][2]:
                return None
            for part in (name.encode("utf-8"), data):
                digest.update(struct.pack(">Q", len(part)))
                digest.update(part)
        return digest.hexdigest() if sources == _runtime_sources(root) else None
    except (OSError, ValueError):
        return None


def _compact_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def classify_decode_profile(
    raw_bytes: bytes, text: str, *, mode: str, codec: str = "utf-8", strict_ok: bool = True,
) -> str:
    """Classify the selected view after decoding and any fallback.

    Pass distinct modes for tree replacement, normalized worktree replacement,
    strict layer decoding and Python cookie decoding. A failed strict read must
    remain distinct even if fallback produces the same text.
    """
    if strict_ok and b"\r" not in raw_bytes and not raw_bytes.startswith(BOM_UTF8):
        try:
            if raw_bytes.decode("utf-8") == text:
                return "utf8-lf"
        except UnicodeDecodeError:
            pass
    view = sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    return _compact_json([mode, codec, strict_ok, view])


# Scanner inputs are keyed by repository-relative path. A missing entry is always cold.
RawBlob = tuple[bytes, str]
RawBlobs = Mapping[str, RawBlob]


def decode_legacy_source(
    raw: bytes, path: str, *, tree: bool, raw_blobs: dict[str, RawBlob] | None,
    strict_ok: bool = True,
) -> str:
    """Select the legacy view, retaining original bytes only for scanner callers."""
    text = raw.decode("utf-8", errors="replace")
    if not tree:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if raw_blobs is not None:
        mode = "tree-replace" if tree else "worktree-replace"
        raw_blobs[path] = raw, classify_decode_profile(raw, text, mode=mode, strict_ok=strict_ok)
    return text


@dataclass(frozen=True, slots=True)
class BlobKeyContext:
    """Semantic inputs to extraction for a particular decoded source view."""

    language: str
    extension: str
    dialect: str
    extraction_profile: str
    decode_profile: str
    checker_build_sha256: str | None = field(default_factory=compute_checker_build_sha256)

    def __post_init__(self) -> None:
        if self.extraction_profile in ("shader-v1", "shader-layer-v1", "csharp-layer-v1"):
            object.__setattr__(self, "dialect", self.extension.lower())


def compute_blob_cache_key(context: BlobKeyContext, raw_bytes: bytes) -> bytes | None:
    """Return the binary GFB1 content key, or None for an unverifiable build."""
    if context.checker_build_sha256 is None:
        return None
    identity = [
        "GFB1", context.checker_build_sha256,
        sys.implementation.name, list(sys.version_info[:2]), sys.get_int_max_str_digits(),
        context.language, context.extension.lower(), context.dialect,
        context.extraction_profile, context.decode_profile,
        len(raw_bytes), sha256(raw_bytes).hexdigest(),
    ]
    return sha256(_compact_json(identity).encode("ascii")).digest()


def get_or_extract_blob_facts(
    key: bytes | None, extractor: Callable[[], BlobFacts], *, expected_text: str | None = None,
) -> BlobFacts:
    """Only cache operations are best effort. Source and extraction failures propagate."""
    backend = active_blob_cache()
    if backend is None or key is None:
        return extractor()
    try:
        hit = backend.get(key, expected_text=expected_text)
    except (OSError, ValueError, OverflowError):
        hit = None
    if hit is not None:
        return hit

    facts = extractor()
    try:
        facts.validate_engine_positions(expected_text)
        backend.put(key, facts)
    except (OSError, ValueError, OverflowError):
        pass
    return facts
