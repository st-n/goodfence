"""Deterministic Evidence Pack v2 (`goodfence-pack/2`) builder with size preflight and secret choke point."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import struct
from typing import Any

from goodfence.git_io import (
    cat_file_batch_check, git_diff_literal_patch, git_diff_raw_z, git_grep_literal_word_z,
    is_git_repo, is_shallow_repo, list_tree_entries_raw, peek_blob_prefix, read_blobs_batch,
    resolve_commit, resolve_target_ref, run_git,
)
from goodfence.review.secrets import Cleared, clear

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
_DEF_LINE_RE = re.compile(
    r"^\s*(?:(?:pub(?:\([^)]*\))?|export|default|async|static|final|abstract|public|private|protected|"
    r"internal|open|override|inline|constexpr|extern|virtual|unsafe|const)\s+)*"
    r"(?:def|class|fn|struct|enum|trait|interface|type|protocol|func|fun|function|namespace|object|record|mod)\s+"
    r"([A-Za-z_][A-Za-z0-9_]{3,})\b"
)
_ASSIGN_DEF_RE = re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]{3,})\s*=")
_SKIP_SYMBOLS = frozenset({"self", "this", "None", "True", "False", "true", "false", "init", "main", "test"})


class PackGitError(RuntimeError):
    """Raised on git repository, revision, shallow-clone, or target-resolution failures (exit 2)."""


@dataclass(frozen=True)
class EvidencePack:
    """Sealed, secret-cleared Evidence Pack v2 ready for dry-run inspection or blind provider dispatch."""

    base: str
    head: str
    digest: str
    manifest: dict[str, Any]
    files: Mapping[str, Cleared]
    has_required: bool
    omitted: tuple[dict[str, Any], ...]
    non_text: tuple[dict[str, Any], ...]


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
        req = self.status != "context" and (kb in ("text", "symlink", "omitted") or kh in ("text", "symlink", "omitted"))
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


def _peek_is_binary(repo: Path, oid: str, cache: dict[str, bool]) -> bool:
    if oid not in cache:
        prefix, err = peek_blob_prefix(repo, oid, _PEEK_BYTES)
        if err is not None:
            raise PackGitError(err)
        cache[oid] = (not prefix.startswith(_UTF16_32_BOMS)) and (b"\x00" in prefix)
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


def _extract_base_symbols(base_texts: list[bytes]) -> list[str]:
    syms: set[str] = set()
    for raw in base_texts:
        for line in raw.decode("utf-8", errors="strict").splitlines():
            m = _DEF_LINE_RE.match(line) or _ASSIGN_DEF_RE.match(line)
            if m is not None and m.group(1) not in _SKIP_SYMBOLS:
                syms.add(m.group(1))
    return sorted(syms)[:MAX_CONTEXT_SYMBOLS]


def _fill_side_phase(
    repo: Path, entries: list[_Entry], side: str, sizes: dict[str, int],
    blob_cache: dict[str, bytes], peek_bin: dict[str, bool], files: dict[str, Cleared],
    added_bodies: list[tuple[_Entry, str, str, int]], omitted: list[dict[str, Any]],
    allowlist: frozenset[str], budget: _Budget,
) -> None:
    """Reads and stores one side (`head` or `base`, smallest first); 8 KiB-peeks oversize blobs for binary."""
    pending = sorted(
        (sizes[e.oid[side]], idx, e.oid[side])
        for idx, e in enumerate(entries)
        if e.kind[side] == "pending" and (side == "head" or not e.same_blob)
    )

    def _mark_binary(ent: _Entry) -> None:
        ent.kind[side] = "binary"
        if side == "head" and ent.same_blob and ent.kind["base"] == "pending":
            ent.kind["base"] = "binary"

    def _omit(ent: _Entry, size: int, reason: str) -> None:
        ent.kind[side] = "omitted"
        if side == "head" and ent.same_blob and ent.kind["base"] == "pending":
            ent.kind["base"] = "omitted"
        omitted.append({"id": ent.eid, "path": ent.enc_path, "side": side, "bytes": size, "reason": reason})

    def _apply(ent: _Entry, raw: bytes) -> None:
        kind = _classify_blob(raw, ent.mode[side])
        if kind == "binary":
            return _mark_binary(ent)
        size = len(raw)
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
        if size > budget.rem_bytes and _peek_is_binary(repo, oid, peek_bin):
            _mark_binary(ent)
        else:
            _omit(ent, size, reason)

    while pending:
        batch: list[tuple[int, int, str]] = []
        batch_bytes = 0
        next_pending: list[tuple[int, int, str]] = []
        for item in pending:
            size, idx, oid = item
            if oid in blob_cache:
                _apply(entries[idx], blob_cache[oid])
            elif size > budget.rem_bytes or budget.files_used >= budget.max_files:
                _oversize_or_omit(entries[idx], size, oid, "budget-bytes" if size > budget.rem_bytes else "budget-files")
            elif batch_bytes + size <= budget.rem_bytes and len(batch) < (budget.max_files - budget.files_used):
                batch.append(item)
                batch_bytes += size
            else:
                next_pending.append(item)
        if not batch:
            for size, idx, oid in next_pending:
                _oversize_or_omit(entries[idx], size, oid, "budget-files" if budget.files_used >= budget.max_files else "budget-bytes")
            break
        blobs, berr = read_blobs_batch(repo, [it[2] for it in batch])
        if berr is not None:
            raise PackGitError(berr)
        blob_cache.update(blobs)
        for _sz, idx, oid in batch:
            _apply(entries[idx], blob_cache[oid])
        pending = next_pending


def _filter_text_context_cands(
    repo: Path, cands: list[tuple[bytes, str, str]], size_cache: dict[str, int],
    blob_cache: dict[str, bytes], text_ok: dict[str, bool], peek_bin: dict[str, bool],
    ctx_max_bytes: int,
) -> tuple[list[tuple[bytes, str, str]], bool]:
    """Filters `cands` (bounded by `MAX_CONTEXT_INSPECT`) to NUL-free strict UTF-8 text hits, stopping past 25."""
    inspect = cands[:MAX_CONTEXT_INSPECT]
    missing = [oid for _, _, oid in inspect if oid not in size_cache]
    if missing:
        meta, cerr = cat_file_batch_check(repo, missing)
        if cerr is not None:
            raise PackGitError(cerr)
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
                raise PackGitError(berr)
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
                is_txt = not _peek_is_binary(repo, oid, peek_bin)
                text_ok[oid] = is_txt
            if is_txt:
                text_cands.append(item)
    truncated = len(cands) > MAX_CONTEXT_INSPECT and len(text_cands) <= MAX_CONTEXT_SYMBOL_HITS
    return text_cands, truncated


def _collect_context(
    repo: Path, head_oid: str, entries: list[_Entry], files: dict[str, Cleared],
    blob_cache: dict[str, bytes], peek_bin: dict[str, bool], allowlist: frozenset[str], budget: _Budget,
) -> tuple[list[_Entry], list[str]]:
    """Selects bounded unchanged text context files matching base-side defined symbols."""
    changed_raw = {e.raw_path for e in entries}
    suffixes = {_raw_suffix(e.raw_path) for e in entries if "text" in (e.kind["base"], e.kind["head"])} - {""}
    base_texts = [
        files[k].data
        for e in entries
        if e.kind["base"] == "text"
        for k in (f"b/{e.num:04d}.head" if e.same_blob else f"b/{e.num:04d}.base",)
        if k in files
    ]
    symbols = _extract_base_symbols(base_texts) if (base_texts and suffixes and budget.ctx_max_files > 0 and budget.ctx_max_bytes > 0) else []
    if not symbols:
        return [], []
    head_tree, tree_err = list_tree_entries_raw(repo, head_oid)
    if tree_err is not None:
        raise PackGitError(tree_err)

    dropped: list[str] = []
    selected: dict[bytes, tuple[str, str, bytes]] = {}
    size_cache: dict[str, int] = {}
    text_ok: dict[str, bool] = {}

    for sym in symbols:
        raw_hits, gerr = git_grep_literal_word_z(repo, head_oid, sym)
        if gerr is not None:
            raise PackGitError(gerr)
        cands = [
            (rp, ti[0], ti[2])
            for rp in raw_hits
            if rp not in changed_raw and _raw_suffix(rp) in suffixes
            and (ti := head_tree.get(rp)) is not None and ti[1] == "blob" and ti[0] in _REGULAR_MODES
        ]
        if not cands:
            continue
        text_cands, truncated = _filter_text_context_cands(
            repo, cands, size_cache, blob_cache, text_ok, peek_bin, budget.ctx_max_bytes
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
                raise PackGitError(berr)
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
        raise PackGitError(f"not a git repository: {root}")
    if is_shallow_repo(root):
        raise PackGitError("shallow clone detected (`--is-shallow-repository=true`): fetch full history first")
    head_oid, head_err = resolve_commit(root, head_ref)
    if head_err or head_oid is None:
        raise PackGitError(head_err or f"cannot resolve `{head_ref}`")
    resolved_target, t_err = resolve_target_ref(root, cli_target=target_ref)
    if t_err or resolved_target is None:
        raise PackGitError(
            "cannot determine target ref: pass `--target <ref>` or configure `refs/remotes/origin/HEAD` "
            "(refusing unsafe HEAD~1/@{upstream} fallback)"
        )
    rc_mb, out_mb, err_mb = run_git(root, ["merge-base", head_oid, resolved_target])
    if rc_mb != 0 or not out_mb.strip():
        raise PackGitError(f"cannot resolve `git merge-base {head_ref} {resolved_target}`: {err_mb.strip() or 'unrelated'}")
    return out_mb.strip(), head_oid


def build_evidence_pack(
    repo: Path, *, target_ref: str | None = None, head_ref: str = "HEAD",
    allowlist: frozenset[str] = frozenset(), max_bytes: int = MAX_PACK_BYTES,
    max_files: int = MAX_PACK_FILES, max_context_bytes: int = MAX_CONTEXT_BYTES,
    max_context_files: int = MAX_CONTEXT_FILES,
) -> EvidencePack:
    """Builds a deterministic, secret-cleared `goodfence-pack/2` between `merge-base(head, target)` and `head`."""
    root = repo.resolve()
    base_oid, head_oid = _resolve_base_head(root, target_ref, head_ref)
    raw_entries, diff_err = git_diff_raw_z(root, base_oid, head_oid)
    if diff_err is not None:
        raise PackGitError(diff_err)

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
            raise PackGitError(check_err)
        for oid, (obj_type, sz) in meta.items():
            if obj_type != "blob":
                raise PackGitError(f"expected blob for `{oid}`, got `{obj_type}`")
            sizes[oid] = sz
    for ent in entries:
        for side in ("base", "head"):
            if ent.kind[side] == "pending":
                ent.nbytes[side] = sizes[ent.oid[side]]

    files: dict[str, Cleared] = {}
    added_bodies: list[tuple[_Entry, str, str, int]] = []
    omitted: list[dict[str, Any]] = []
    blob_cache: dict[str, bytes] = {}
    peek_bin: dict[str, bool] = {}
    budget = _Budget(max_bytes, max_files, max_bytes, files_used=1, ctx_max_bytes=max_context_bytes, ctx_max_files=max_context_files)
    _, floor_raw, _ = _serialize_manifest(base_oid, head_oid, budget, None, [], [], [], [], 0)
    budget.rem_bytes = max(0, max_bytes - len(floor_raw))

    _fill_side_phase(root, entries, "head", sizes, blob_cache, peek_bin, files, added_bodies, omitted, allowlist, budget)
    _fill_side_phase(root, entries, "base", sizes, blob_cache, peek_bin, files, added_bodies, omitted, allowlist, budget)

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
    if not omitted:
        patch_paths = [
            e.raw_path for e in entries
            if all(k in ("absent", "text", "symlink") for k in (e.kind["base"], e.kind["head"]))
            and any(k in ("text", "symlink") for k in (e.kind["base"], e.kind["head"]))
        ]
        patch_b, perr = git_diff_literal_patch(root, base_oid, head_oid, patch_paths)
        if perr is not None:
            raise PackGitError(perr)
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

    ctx_entries, dropped = _collect_context(root, head_oid, entries, files, blob_cache, peek_bin, allowlist, budget) if not omitted else ([], [])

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
