"""Deterministic Evidence Pack v2 (`goodfence-pack/2`) builder with size preflight and secret choke point."""

from __future__ import annotations

from codecs import utf_8_decode
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import struct
from types import MappingProxyType
from typing import Any

from goodfence.config import AUTO_LANGS, CONFIG_REL, GoodfenceConfig, matches_any_glob, parse_config
from goodfence.git_io import (
    cat_file_batch_check, git_diff_literal_patch, git_diff_raw_z, git_grep_literal_word_z,
    is_git_repo, is_shallow_repo, list_tree_entries_raw, peek_blob_prefix, read_blobs_batch,
    resolve_commit, resolve_target_ref, run_git, run_git_bytes,
)
from goodfence.langs.registry import LANG_REGISTRY
from goodfence.review.secrets import MAX_USER_CONFIG_BYTES, Cleared, SecretRefusal, clear

PACK_SCHEMA = "goodfence-pack/2"
MAX_PACK_BYTES = 2 << 20
MAX_PACK_FILES = 400
MAX_CONTEXT_BYTES = 256 << 10
MAX_CONTEXT_FILES = 20
MAX_CONTEXT_SYMBOLS = 40
MAX_CONTEXT_SYMBOL_HITS = 25
MAX_CONTEXT_PER_SYMBOL = 3
MAX_CONTEXT_INSPECT = 128
_PEEK_BYTES = 8192
_UTF16_32_BOMS = (b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00", b"\xff\xfe", b"\xfe\xff")

_REGULAR_MODES = frozenset({"100644", "100755"})
_DENIED_NAMES = (
    b".env", b".env.*", b"*.env", b"*.pem", b"*.key", b"*.p12", b"*.pfx", b"*.kdbx",
    b"*.tfvars", b"*.tfvars.*", b"*.tfstate", b"*.tfstate.*", b"*.ppk", b"*.jks", b"*.keystore",
    b".npmrc", b".pypirc", b".netrc", b"_netrc", b".pgpass", b".git-credentials",
    b"id_rsa*", b"id_ed25519*", b"id_ecdsa*", b"id_dsa*",
)
_DENIED_TAILS = (b"/.aws/credentials", b"/.kube/config", b"/.docker/config.json", b"/.dockercfg")
_ENV_TEMPLATES = frozenset({b".env.example", b".env.sample", b".env.template", b".env.schema"})
_SENSITIVE_DATA_SUFFIXES = frozenset({
    b".yaml", b".yml", b".json", b".toml", b".ini", b".cfg", b".conf", b".properties", b".txt", b".env",
})
_LANG_BY_SUFFIX = {
    suffix: ("swift" if suffix == ".swift" else "kotlin") if lang == "mobile" else lang
    for lang in AUTO_LANGS for suffix in LANG_REGISTRY[lang][0]
}
_DEF_LINE_RE = re.compile(
    r"^\s*(?:(?:pub(?:\([^)]*\))?|export|default|async|static|final|abstract|public|private|protected|"
    r"internal|open|override|inline|constexpr|extern|virtual|unsafe|const)\s+)*"
    r"(?:def|class|fn|struct|enum|trait|interface|type|protocol|func|fun|function|namespace|object|record|mod)\s+"
    r"([A-Za-z_][A-Za-z0-9_]{3,})\b"
)
_ASSIGN_DEF_RE = re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]{3,})\s*=")
_CPP_DECL_RE = re.compile(
    r"^\s*(?!(?:return|co_return|throw|new|delete|case)\b)"
    r"[A-Za-z_]\w*(?:[ \t]+[A-Za-z_]\w*)*[ \t*&]+([A-Za-z_]\w{3,})\s*\("
)
_SKIP_SYMBOLS = frozenset({"self", "this", "None", "True", "False", "true", "false", "init", "main", "test"})


class PackGitError(RuntimeError):
    """Raised on git repository, revision, shallow-clone, or target-resolution failures (exit 2)."""


class PackScopeRefusal(SecretRefusal):
    """Raised when outbound pack scope or hard byte/member limits refuse dispatch (exit 3)."""


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(map(_freeze, value))
    return value


@dataclass(frozen=True, slots=True)
class EvidencePack:
    """Sealed, secret-cleared Evidence Pack v2 ready for dry-run inspection or blind provider dispatch."""

    base: str
    head: str
    digest: str
    manifest: Mapping[str, Any]
    files: Mapping[str, Cleared]
    has_required: bool
    omitted: tuple[Mapping[str, Any], ...]
    non_text: tuple[Mapping[str, Any], ...]

    def __post_init__(self) -> None:
        for name in ("manifest", "files", "omitted", "non_text"):
            object.__setattr__(self, name, _freeze(getattr(self, name)))


@dataclass
class _Budget:
    max_bytes: int
    max_files: int
    rem_bytes: int
    files_used: int = 1
    ctx_max_bytes: int = MAX_CONTEXT_BYTES
    ctx_max_files: int = MAX_CONTEXT_FILES
    ctx_used_bytes: int = 0
    ctx_used_files: int = 0

    def to_dict(self, used_bytes: int | None = None) -> dict[str, int]:
        return {
            "max_bytes": self.max_bytes, "max_files": self.max_files,
            "used_bytes": (self.max_bytes - self.rem_bytes) if used_bytes is None else used_bytes,
            "used_files": self.files_used,
            "context_max_bytes": self.ctx_max_bytes, "context_max_files": self.ctx_max_files,
            "context_used_bytes": self.ctx_used_bytes, "context_used_files": self.ctx_used_files,
        }


@dataclass
class _Entry:
    num: int
    eid: str
    raw_path: bytes
    enc_path: str
    status: str
    same_blob: bool
    mode: dict[str, str]
    oid: dict[str, str]
    kind: dict[str, str]
    nbytes: dict[str, int | None]
    lines: dict[str, int | None]

    def to_dict(self) -> dict[str, Any]:
        kb, kh = self.kind["base"], self.kind["head"]
        required = ("text", "symlink", "omitted")
        req = self.status != "context" and (kb in required or kh in required)
        return {
            "id": self.eid, "path": self.enc_path, "status": self.status,
            "required": req, "same_blob": self.same_blob,
            "mode_base": None if kb == "absent" else self.mode["base"],
            "mode_head": None if kh == "absent" else self.mode["head"],
            "oid_base": None if kb == "absent" else self.oid["base"],
            "oid_head": None if kh == "absent" else self.oid["head"],
            "kind_base": kb, "kind_head": kh,
            "bytes_base": self.nbytes["base"], "bytes_head": self.nbytes["head"],
            "lines_base": self.lines["base"], "lines_head": self.lines["head"],
        }


def encode_manifest_path(raw: bytes) -> str:
    """Percent-encodes `%` and any byte outside `0x21..0x7E` as uppercase `%XX`."""
    return "".join(chr(b) if (0x21 <= b <= 0x7E and b != 0x25) else f"%{b:02X}" for b in raw)


def count_lines(data: bytes) -> int:
    """Counts `\\n` plus an unterminated final line (`0` for empty byte buffers)."""
    return 0 if not data else data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


def compute_pack_digest(files: Mapping[str, Cleared]) -> str:
    """Computes deterministic SHA-256 over path-sorted pack files (8B BE path len + path + 8B BE body len + body)."""
    h = hashlib.sha256()
    for rel in sorted(files):
        pb, bb = rel.encode("utf-8"), files[rel].data
        h.update(struct.pack(">Q", len(pb)) + pb + struct.pack(">Q", len(bb)) + bb)
    return h.hexdigest()


def _is_absent(mode: str, oid: str) -> bool:
    return mode == "000000" or (bool(oid) and not oid.strip("0"))


def _is_strict_utf8_text(data: bytes) -> bool:
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return False
    return True


def _classify_blob(data: bytes, mode: str) -> str:
    return "binary" if not _is_strict_utf8_text(data) else ("symlink" if mode == "120000" else "text")


def _has_asset_prefix(data: bytes) -> bool:
    return b"\x00" in data[:_PEEK_BYTES] and not data.startswith((*_UTF16_32_BOMS, b"#!"))


def _asset_mode_path(mode: str, path: bytes) -> bool:
    return mode == "100644" and _raw_suffix(path) not in _LANG_BY_SUFFIX


def _is_asset(data: bytes, mode: str, path: bytes) -> bool:
    return _asset_mode_path(mode, path) and _has_asset_prefix(data)


def _peek_blob_kind(repo: Path, oid: str, cache: dict[str, str]) -> str:
    if oid not in cache:
        prefix, err = peek_blob_prefix(repo, oid, _PEEK_BYTES)
        if err is not None:
            raise PackGitError("git blob prefix read failed")
        if _has_asset_prefix(prefix):
            cache[oid] = "asset"
        elif b"\x00" in prefix:
            cache[oid] = "binary"
        else:
            try:
                utf_8_decode(prefix, "strict", len(prefix) < _PEEK_BYTES)
            except UnicodeDecodeError:
                cache[oid] = "binary"
            else:
                cache[oid] = "text"
    return cache[oid]


def _non_text_entries(entries: list[_Entry]) -> list[dict[str, Any]]:
    return [
        {"id": e.eid, "path": e.enc_path, "kind_base": e.kind["base"], "kind_head": e.kind["head"]}
        for e in entries
        if e.kind["base"] not in ("text", "symlink", "omitted") and e.kind["head"] not in ("text", "symlink", "omitted")
    ]


def _serialize_manifest(
    base_oid: str, head_oid: str, budget: _Budget, patch_name: str | None,
    entries: list[_Entry], ctx_entries: list[_Entry],
    omitted: list[dict[str, Any]], dropped: list[str], body_bytes: int,
    *, files_used: int | None = None,
) -> tuple[dict[str, Any], bytes, list[dict[str, Any]]]:
    non_text = _non_text_entries(entries)
    manifest: dict[str, Any] = {
        "schema": PACK_SCHEMA, "base": base_oid, "head": head_oid,
        "budget": budget.to_dict(body_bytes), "patch": patch_name,
        "entries": [e.to_dict() for e in (entries + ctx_entries)],
        "non_text": non_text, "omitted": omitted, "context_dropped_symbols": dropped,
    }
    if files_used is not None:
        manifest["budget"]["used_files"] = files_used
    est = 0
    raw = b""
    for _ in range(4):
        manifest["budget"]["used_bytes"] = body_bytes + est
        raw = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        if len(raw) == est:
            return manifest, raw, non_text
        est = len(raw)
    manifest["budget"]["used_bytes"] = body_bytes + len(raw)
    raw = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    return manifest, raw, non_text


def _raw_suffix(raw: bytes) -> str:
    return posixpath.splitext(raw.rsplit(b"/", 1)[-1].decode("utf-8", "surrogateescape"))[1].lower()


def _extract_base_symbols(entries: list[_Entry], files: Mapping[str, Cleared]) -> dict[str, set[str]]:
    symbols: dict[str, set[str]] = {}
    for entry in entries:
        language = _LANG_BY_SUFFIX.get(_raw_suffix(entry.raw_path))
        if not language or entry.kind["base"] != "text":
            continue
        side = "head" if entry.same_blob else "base"
        for line in files[f"b/{entry.num:04d}.{side}"].data.decode("utf-8").splitlines():
            m = _DEF_LINE_RE.match(line) or _ASSIGN_DEF_RE.match(line)
            if m is None and language == "cpp":
                m = _CPP_DECL_RE.match(line)
            if m is not None and m.group(1) not in _SKIP_SYMBOLS:
                symbols.setdefault(m.group(1), set()).add(language)
    return {name: symbols[name] for name in sorted(symbols)[:MAX_CONTEXT_SYMBOLS]}


def _sensitive_name(name: bytes) -> bool:
    return b"secret" in name or b"credential" in name


def _denied_path(raw: bytes) -> bool:
    path = raw.lower()
    if (b"/" + path).endswith(_DENIED_TAILS):
        return True
    name = path.rsplit(b"/", 1)[-1]
    if name not in _ENV_TEMPLATES and any(fnmatchcase(name, pattern) for pattern in _DENIED_NAMES):
        return True
    return _sensitive_name(name) and posixpath.splitext(name)[1] in _SENSITIVE_DATA_SUFFIXES


def _merge_base_config(repo: Path, base_oid: str) -> GoodfenceConfig:
    rc, out, _ = run_git_bytes(repo, ["--literal-pathspecs", "ls-tree", "-z", "-l", base_oid, "--", CONFIG_REL])
    if rc:
        raise PackGitError("cannot list merge-base config")
    if not out:
        return GoodfenceConfig()
    metadata, _, name = out.partition(b"\t")
    fields = metadata.split()
    if name != CONFIG_REL.encode() + b"\x00" or len(fields) != 4:
        raise PackGitError("invalid merge-base config tree entry")
    mode, kind, oid, size_text = fields
    if mode.decode("ascii", "replace") not in _REGULAR_MODES or kind != b"blob" or not size_text.isdigit():
        raise PackGitError("merge-base config must be a regular Git blob")
    size = int(size_text)
    if size > MAX_USER_CONFIG_BYTES:
        raise PackGitError("merge-base config exceeds the size limit")
    oid_text = oid.decode("ascii", "replace")
    blobs, err = read_blobs_batch(repo, [oid_text])
    if err is not None or oid_text not in blobs or len(blobs[oid_text]) != size:
        raise PackGitError("cannot read merge-base config blob")
    try:
        cfg, _ = parse_config(blobs[oid_text].decode("utf-8"))
    except UnicodeDecodeError:
        raise PackGitError("merge-base config is not valid UTF-8") from None
    if cfg is None:
        raise PackGitError("cannot parse merge-base config")
    return cfg


def _context_excluded(raw: bytes, dirs: set[str], globs: tuple[str, ...]) -> bool:
    parts = raw.split(b"/")
    return (
        _denied_path(raw)
        or any(_sensitive_name(part.lower()) for part in parts)
        or any(os.fsdecode(part) in dirs for part in parts[:-1])
        or matches_any_glob(os.fsdecode(raw), globs)
    )


def _has_path_overlap(paths: set[bytes]) -> bool:
    for path in paths:
        end = path.find(b"/")
        while end != -1:
            if path[:end] in paths:
                return True
            end = path.find(b"/", end + 1)
    return False


def _fill_side_phase(
    repo: Path, entries: list[_Entry], side: str, sizes: dict[str, int],
    blob_cache: dict[str, bytes], peek_kinds: dict[str, str], files: dict[str, Cleared],
    added_bodies: list[tuple[_Entry, str, str, int]], omitted: list[dict[str, Any]],
    allowlist: frozenset[str], budget: _Budget,
) -> None:
    """Reads and stores one side (`head` or `base`, smallest first); 8 KiB-peeks oversize blobs for binary."""
    pending = sorted(
        (sizes[e.oid[side]], idx, e.oid[side])
        for idx, e in enumerate(entries)
        if e.kind[side] == "pending" and (side == "head" or not e.same_blob)
    )

    def _omit(ent: _Entry, size: int, reason: str) -> None:
        ent.kind[side] = "omitted"
        if side == "head" and ent.same_blob and ent.kind["base"] == "pending":
            ent.kind["base"] = "omitted"
        omitted.append({"id": ent.eid, "path": ent.enc_path, "side": side, "bytes": size, "reason": reason})

    def _apply_binary(ent: _Entry, size: int, asset: bool) -> None:
        blob_cache.pop(ent.oid[side], None)
        shared = side == "head" and ent.same_blob
        if not asset or (shared and not _asset_mode_path(ent.mode["base"], ent.raw_path)):
            return _omit(ent, size, "non-utf8")
        ent.kind[side] = "binary"
        if shared:
            ent.kind["base"] = "binary"

    def _apply(ent: _Entry, raw: bytes) -> None:
        kind = _classify_blob(raw, ent.mode[side])
        size = len(raw)
        if kind == "binary":
            return _apply_binary(ent, size, _is_asset(raw, ent.mode[side], ent.raw_path))
        if size > budget.rem_bytes or budget.files_used >= budget.max_files:
            return _omit(ent, size, "budget-bytes" if size > budget.rem_bytes else "budget-files")
        key = f"b/{ent.num:04d}.{side}"
        files[key] = clear(raw, f"{ent.eid}:{side}", allowlist=allowlist)
        added_bodies.append((ent, side, key, size))
        budget.rem_bytes -= size
        budget.files_used += 1
        n_lines = count_lines(raw)
        ent.kind[side], ent.lines[side] = kind, n_lines
        if side == "head" and ent.same_blob and ent.kind["base"] == "pending":
            ent.kind["base"], ent.lines["base"] = _classify_blob(raw, ent.mode["base"]), n_lines

    def _oversize_or_omit(ent: _Entry, size: int, oid: str, reason: str) -> None:
        kind = _peek_blob_kind(repo, oid, peek_kinds)
        if kind == "text":
            _omit(ent, size, reason)
        else:
            _apply_binary(ent, size, kind == "asset" and _asset_mode_path(ent.mode[side], ent.raw_path))

    while pending:
        batch: list[tuple[int, int, str]] = []
        batch_bytes = 0
        next_pending: list[tuple[int, int, str]] = []
        for item in pending:
            size, idx, oid = item
            if oid in blob_cache:
                _apply(entries[idx], blob_cache[oid])
            elif size > budget.rem_bytes or budget.files_used >= budget.max_files:
                reason = "budget-bytes" if size > budget.rem_bytes else "budget-files"
                _oversize_or_omit(entries[idx], size, oid, reason)
            elif batch_bytes + size <= budget.rem_bytes and len(batch) < (budget.max_files - budget.files_used):
                batch.append(item)
                batch_bytes += size
            else:
                next_pending.append(item)
        if not batch:
            for size, idx, oid in next_pending:
                reason = "budget-files" if budget.files_used >= budget.max_files else "budget-bytes"
                _oversize_or_omit(entries[idx], size, oid, reason)
            break
        blobs, berr = read_blobs_batch(repo, [it[2] for it in batch])
        if berr is not None:
            raise PackGitError("git blob read failed")
        blob_cache.update(blobs)
        for _sz, idx, oid in batch:
            _apply(entries[idx], blobs[oid])
        del blobs
        pending = next_pending


def _filter_text_context_cands(
    repo: Path, cands: list[tuple[bytes, str, str]], size_cache: dict[str, int],
    blob_cache: dict[str, bytes], text_ok: dict[str, bool], peek_kinds: dict[str, str],
    ctx_max_bytes: int,
) -> tuple[list[tuple[bytes, str, str]], bool]:
    """Filters `cands` (bounded by `MAX_CONTEXT_INSPECT`) to NUL-free strict UTF-8 text hits, stopping past 25."""
    inspect = cands[:MAX_CONTEXT_INSPECT]
    missing = [oid for _, _, oid in inspect if oid not in size_cache]
    if missing:
        meta, cerr = cat_file_batch_check(repo, missing)
        if cerr is not None:
            raise PackGitError("git context blob size check failed")
        size_cache.update({o: sz for o, (_t, sz) in meta.items()})

    text_cands: list[tuple[bytes, str, str]] = []
    pos = 0
    while pos < len(inspect) and len(text_cands) <= MAX_CONTEXT_SYMBOL_HITS:
        batch_oids: list[str] = []
        batch_seen: set[str] = set()
        batch_bytes = 0
        scan = pos
        while scan < len(inspect) and len(batch_oids) < MAX_CONTEXT_SYMBOL_HITS + 1:
            oid = inspect[scan][2]
            if oid not in text_ok and oid not in blob_cache and size_cache[oid] <= ctx_max_bytes:
                if batch_oids and batch_bytes + size_cache[oid] > (1 << 20):
                    break
                if oid not in batch_seen:
                    batch_seen.add(oid)
                    batch_oids.append(oid)
                    batch_bytes += size_cache[oid]
            scan += 1
        if batch_oids:
            blobs, berr = read_blobs_batch(repo, batch_oids)
            if berr is not None:
                raise PackGitError("git blob read failed")
            for boid, raw in blobs.items():
                text_ok[boid] = _is_strict_utf8_text(raw)
            del blobs

        while pos < scan and len(text_cands) <= MAX_CONTEXT_SYMBOL_HITS:
            item = inspect[pos]
            pos += 1
            oid = item[2]
            if oid in text_ok:
                is_txt = text_ok[oid]
            elif oid in blob_cache:
                is_txt = text_ok.setdefault(oid, _is_strict_utf8_text(blob_cache[oid]))
            else:
                is_txt = _peek_blob_kind(repo, oid, peek_kinds) == "text"
                text_ok[oid] = is_txt
            if is_txt:
                text_cands.append(item)
    truncated = len(cands) > MAX_CONTEXT_INSPECT and len(text_cands) <= MAX_CONTEXT_SYMBOL_HITS
    return text_cands, truncated


def _collect_context(
    repo: Path, base_oid: str, head_oid: str, entries: list[_Entry], files: dict[str, Cleared],
    blob_cache: dict[str, bytes], peek_kinds: dict[str, str], allowlist: frozenset[str], budget: _Budget,
) -> tuple[list[_Entry], list[str]]:
    """Selects bounded unchanged text context files matching base-side defined symbols."""
    if budget.ctx_max_files <= 0 or budget.ctx_max_bytes <= 0:
        return [], []
    symbols = _extract_base_symbols(entries, files)
    if not symbols:
        return [], []
    changed_raw = {e.raw_path for e in entries}
    defaults, cfg = GoodfenceConfig(), _merge_base_config(repo, base_oid)
    exclude_dirs = set(defaults.exclude_dirs + cfg.exclude_dirs)
    exclude_globs = tuple(dict.fromkeys(defaults.generated_globs + cfg.generated_globs + cfg.vendor_globs))
    head_tree, tree_err = list_tree_entries_raw(repo, head_oid)
    if tree_err is not None:
        raise PackGitError("git head tree read failed")

    dropped: list[str] = []
    selected: dict[bytes, tuple[str, str, bytes]] = {}
    size_cache: dict[str, int] = {}
    text_ok: dict[str, bool] = {}

    for sym, languages in symbols.items():
        raw_hits, gerr = git_grep_literal_word_z(repo, head_oid, sym)
        if gerr is not None:
            raise PackGitError("git context symbol search failed")
        cands = [
            (rp, ti[0], ti[2])
            for rp in raw_hits
            if rp not in changed_raw and _LANG_BY_SUFFIX.get(_raw_suffix(rp)) in languages
            and not _context_excluded(rp, exclude_dirs, exclude_globs)
            and (ti := head_tree.get(rp)) is not None and ti[1] == "blob" and ti[0] in _REGULAR_MODES
        ]
        if not cands:
            continue
        text_cands, truncated = _filter_text_context_cands(
            repo, cands, size_cache, blob_cache, text_ok, peek_kinds, budget.ctx_max_bytes
        )
        if len(text_cands) > MAX_CONTEXT_SYMBOL_HITS or truncated:
            dropped.append(sym)
            continue
        if not text_cands:
            continue
        to_pick: list[tuple[bytes, str, str]] = []
        picked = 0
        rem_ctx_bytes = budget.ctx_max_bytes - budget.ctx_used_bytes
        rem_total_bytes = budget.rem_bytes
        rem_ctx_files = budget.ctx_max_files - budget.ctx_used_files
        rem_total_files = budget.max_files - budget.files_used
        for rp, mode, oid in text_cands:
            if picked >= MAX_CONTEXT_PER_SYMBOL or rem_ctx_files <= 0 or rem_total_files <= 0:
                break
            if rp in selected:
                picked += 1
                continue
            sz = size_cache[oid]
            if sz > min(rem_ctx_bytes, rem_total_bytes):
                continue
            to_pick.append((rp, mode, oid))
            rem_ctx_bytes -= sz
            rem_total_bytes -= sz
            rem_ctx_files -= 1
            rem_total_files -= 1
            picked += 1
        need_oids = [oid for _, _, oid in to_pick if oid not in blob_cache]
        picked_blobs: dict[str, bytes] = {}
        if need_oids:
            picked_blobs, berr = read_blobs_batch(repo, need_oids)
            if berr is not None:
                raise PackGitError("git blob read failed")
        for rp, mode, oid in to_pick:
            raw = blob_cache[oid] if oid in blob_cache else picked_blobs[oid]
            selected[rp] = (mode, oid, raw)
            sz = len(raw)
            budget.rem_bytes -= sz
            budget.files_used += 1
            budget.ctx_used_bytes += sz
            budget.ctx_used_files += 1

    ctx_entries: list[_Entry] = []
    for num, rp in enumerate(sorted(selected), start=len(entries) + 1):
        mode, oid, raw = selected[rp]
        eid, n_lines = f"E{num:04d}", count_lines(raw)
        clear(rp, f"path:{eid}", allowlist=allowlist)
        files[f"b/{num:04d}.head"] = clear(raw, f"{eid}:head", allowlist=allowlist)
        ctx_entries.append(_Entry(
            num, eid, rp, encode_manifest_path(rp), "context", True,
            {"base": mode, "head": mode}, {"base": oid, "head": oid}, {"base": "text", "head": "text"},
            {"base": len(raw), "head": len(raw)}, {"base": n_lines, "head": n_lines},
        ))
    return ctx_entries, sorted(dropped)


def _reconcile_manifest_budget(
    base_oid: str, head_oid: str, budget: _Budget, patch_name: str | None,
    entries: list[_Entry], ctx_entries: list[_Entry],
    omitted: list[dict[str, Any]], dropped: list[str],
    files: dict[str, Cleared], pop_one: Callable[[], int | None],
) -> tuple[dict[str, Any], bytes, list[dict[str, Any]], int]:
    """Serializes manifest and pops entries via `pop_one` until `body_bytes + len(manifest) <= max_bytes`."""
    body_bytes = sum(len(c) for c in files.values())
    manifest, m_raw, non_text = _serialize_manifest(
        base_oid, head_oid, budget, patch_name, entries, ctx_entries, omitted, dropped, body_bytes
    )
    while body_bytes + len(m_raw) > budget.max_bytes:
        popped = pop_one()
        if popped is None:
            break
        body_bytes -= popped
        budget.files_used -= 1
        manifest, m_raw, non_text = _serialize_manifest(
            base_oid, head_oid, budget, patch_name, entries, ctx_entries, omitted, dropped, body_bytes
        )
    return manifest, m_raw, non_text, body_bytes


def _resolve_base_head(root: Path, target_ref: str | None, head_ref: str) -> tuple[str, str]:
    if not is_git_repo(root):
        raise PackGitError("not a git repository")
    if is_shallow_repo(root):
        raise PackGitError("shallow clone detected (`--is-shallow-repository=true`): fetch full history first")
    head_oid, head_err = resolve_commit(root, head_ref)
    if head_err or head_oid is None:
        raise PackGitError("cannot resolve review head")
    resolved_target, t_err = resolve_target_ref(root, cli_target=target_ref)
    if t_err or resolved_target is None:
        raise PackGitError(
            "cannot determine target ref: pass `--target <ref>` or configure `refs/remotes/origin/HEAD` "
            "(refusing unsafe HEAD~1/@{upstream} fallback)"
        )
    rc_mb, out_mb, _ = run_git(root, ["merge-base", "--", head_oid, resolved_target])
    if rc_mb != 0 or not out_mb.strip():
        raise PackGitError("cannot resolve git merge-base")
    return out_mb.strip(), head_oid


def pack_inventory(pack: EvidencePack) -> list[tuple[str, str, str, int]]:
    """Deterministic `(encoded_path, status, side, packed_bytes)` inventory for dry-run inspection."""
    rows: list[tuple[str, str, str, int]] = []
    other_members = set(pack.files)
    for entry in pack.manifest["entries"]:
        prefix = f"b/{entry['id'][1:]}"
        for side in ("base", "head"):
            kind = entry[f"kind_{side}"]
            if kind == "absent":
                continue
            status, size = entry["status"], 0
            member = f"{prefix}.{side}"
            if member in pack.files:
                size = len(pack.files[member])
                other_members.remove(member)
            elif side == "base" and entry["same_blob"] and f"{prefix}.head" in pack.files:
                status += ":same_blob"
            else:
                status += f":{kind}"
            rows.append((entry["path"], status, side, size))
    rows.extend((name, "member", "pack", len(pack.files[name])) for name in other_members)
    return sorted(rows)


def build_evidence_pack(
    repo: Path, *, target_ref: str | None = None, head_ref: str = "HEAD",
    allowlist: frozenset[str] = frozenset(), max_bytes: int = MAX_PACK_BYTES,
    max_files: int = MAX_PACK_FILES, max_context_bytes: int = MAX_CONTEXT_BYTES,
    max_context_files: int = MAX_CONTEXT_FILES, include_context: bool = False,
) -> EvidencePack:
    """Builds a deterministic, secret-cleared `goodfence-pack/2` between `merge-base(head, target)` and `head`."""
    root = repo.resolve()
    base_oid, head_oid = _resolve_base_head(root, target_ref, head_ref)
    raw_entries, diff_err = git_diff_raw_z(root, base_oid, head_oid)
    if diff_err is not None:
        raise PackGitError("git diff metadata failed")
    changed_paths = {item[-1] for item in raw_entries}
    if any(_denied_path(path) for path in changed_paths):
        raise PackScopeRefusal("changed path matches the review denylist")

    entries: list[_Entry] = []
    blob_oids: list[str] = []
    for idx, (mb, mh, ob, oh, st_code, raw_path) in enumerate(raw_entries, start=1):
        eid = f"E{idx:04d}"
        clear(raw_path, f"path:{eid}", allowlist=allowlist)
        kb = "absent" if _is_absent(mb, ob) else ("gitlink" if mb == "160000" else "pending")
        kh = "absent" if _is_absent(mh, oh) else ("gitlink" if mh == "160000" else "pending")
        same_blob = kb == "pending" and kh == "pending" and ob == oh
        entries.append(_Entry(
            idx, eid, raw_path, encode_manifest_path(raw_path), st_code, same_blob,
            {"base": mb, "head": mh}, {"base": ob, "head": oh}, {"base": kb, "head": kh},
            {"base": None, "head": None}, {"base": None, "head": None},
        ))
        if kh == "pending":
            blob_oids.append(oh)
        if kb == "pending" and not same_blob:
            blob_oids.append(ob)

    sizes: dict[str, int] = {}
    if blob_oids:
        meta, check_err = cat_file_batch_check(root, blob_oids)
        if check_err is not None:
            raise PackGitError("git changed blob size check failed")
        for oid, (obj_type, sz) in meta.items():
            if obj_type != "blob":
                raise PackGitError("git changed object is not a blob")
            sizes[oid] = sz
    for ent in entries:
        for side in ("base", "head"):
            if ent.kind[side] == "pending":
                ent.nbytes[side] = sizes[ent.oid[side]]

    files: dict[str, Cleared] = {}
    added_bodies: list[tuple[_Entry, str, str, int]] = []
    omitted: list[dict[str, Any]] = []
    blob_cache: dict[str, bytes] = {}
    peek_kinds: dict[str, str] = {}
    budget = _Budget(max_bytes, max_files, max_bytes, files_used=1,
                     ctx_max_bytes=max_context_bytes, ctx_max_files=max_context_files)
    _, floor_raw, _ = _serialize_manifest(base_oid, head_oid, budget, None, [], [], [], [], 0)
    budget.rem_bytes = max(0, max_bytes - len(floor_raw))

    for side in ("head", "base"):
        _fill_side_phase(root, entries, side, sizes, blob_cache, peek_kinds, files, added_bodies,
                         omitted, allowlist, budget)
    for ent in entries:
        for side, other in (("head", "base"), ("base", "head")):
            if ent.kind[side] == "binary" and ent.kind[other] in ("text", "symlink"):
                ent.kind[side] = "omitted"
                omitted.append({
                    "id": ent.eid, "path": ent.enc_path, "side": side,
                    "bytes": ent.nbytes[side], "reason": "text-binary",
                })

    def _pop_required_body() -> int | None:
        if not added_bodies:
            return None
        ent, side, key, sz = added_bodies.pop()
        files.pop(key)
        ent.kind[side], ent.lines[side] = "omitted", None
        if side == "head" and ent.same_blob:
            ent.kind["base"], ent.lines["base"] = "omitted", None
        omitted.append({"id": ent.eid, "path": ent.enc_path, "side": side, "bytes": sz, "reason": "budget-bytes"})
        return sz

    _, m_raw, _, body_bytes = _reconcile_manifest_budget(
        base_oid, head_oid, budget, None, entries, [], omitted, [], files, _pop_required_body
    )
    budget.rem_bytes = max(0, budget.max_bytes - body_bytes - len(m_raw))

    patch_name: str | None = None
    if not omitted and not _has_path_overlap(changed_paths):
        patch_paths = [
            e.raw_path for e in entries
            if all(k in ("absent", "text", "symlink") for k in (e.kind["base"], e.kind["head"]))
            and any(k in ("text", "symlink") for k in (e.kind["base"], e.kind["head"]))
        ]
        patch_b, perr = git_diff_literal_patch(root, base_oid, head_oid, patch_paths)
        if perr is not None:
            raise PackGitError("git patch generation failed")
        if patch_b and budget.files_used < budget.max_files:
            _, m_patch, _ = _serialize_manifest(
                base_oid, head_oid, budget, "patch", entries, [], omitted, [],
                body_bytes + len(patch_b), files_used=budget.files_used + 1,
            )
            if body_bytes + len(patch_b) + len(m_patch) <= budget.max_bytes:
                files["patch"] = clear(patch_b, "patch", allowlist=allowlist)
                body_bytes += len(patch_b)
                budget.files_used += 1
                patch_name = "patch"
                m_raw = m_patch
                budget.rem_bytes = max(0, budget.max_bytes - body_bytes - len(m_raw))

    ctx_entries, dropped = [], []
    if include_context and not omitted:
        ctx_entries, dropped = _collect_context(
            root, base_oid, head_oid, entries, files, blob_cache, peek_kinds, allowlist, budget
        )

    def _pop_context_entry() -> int | None:
        if not ctx_entries:
            return None
        ce = ctx_entries.pop()
        csz = len(files.pop(f"b/{ce.num:04d}.head"))
        budget.ctx_used_files -= 1
        budget.ctx_used_bytes -= csz
        return csz

    manifest, m_raw, non_text, _ = _reconcile_manifest_budget(
        base_oid, head_oid, budget, patch_name, entries, ctx_entries, omitted, dropped, files, _pop_context_entry
    )

    used_bytes = len(m_raw) + sum(len(member) for member in files.values())
    used_files = len(files) + 1
    if (used_bytes, used_files) != (manifest["budget"]["used_bytes"], manifest["budget"]["used_files"]):
        raise PackScopeRefusal("serialized evidence pack does not match its budget counters")
    if used_bytes > min(max_bytes, MAX_PACK_BYTES) or used_files > min(max_files, MAX_PACK_FILES):
        raise PackScopeRefusal("serialized evidence pack exceeds its byte or member limit")
    files["MANIFEST.json"] = clear(m_raw, "MANIFEST.json", allowlist=allowlist)
    return EvidencePack(
        base_oid, head_oid, compute_pack_digest(files), manifest, files,
        any(e["required"] for e in manifest["entries"]), tuple(omitted), tuple(non_text),
    )


def materialize_pack(pack: EvidencePack, dest_dir: Path) -> None:
    """Writes all cleared files of `pack` into a private `0700` directory using `O_NOFOLLOW | O_EXCL`."""
    dest_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(dest_dir, 0o700)
    b_dir = dest_dir / "b"
    if any(rel.startswith("b/") for rel in pack.files):
        os.mkdir(b_dir, 0o700)
    o_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    d_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    for rel in sorted(pack.files):
        parts = rel.split("/")
        if len(parts) == 1:
            parent_path, fname = dest_dir, parts[0]
        elif len(parts) == 2 and parts[0] == "b":
            parent_path, fname = b_dir, parts[1]
        else:
            raise ValueError(f"unexpected pack member path: {rel!r}")
        pfd = os.open(str(parent_path), d_flags)
        try:
            with os.fdopen(os.open(fname, o_flags, 0o400, dir_fd=pfd), "wb") as fh:
                fh.write(pack.files[rel].data)
        finally:
            os.close(pfd)
