"""Advisory differential line compression, metric v1."""

from __future__ import annotations

import posixpath
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from heapq import heappush, heappushpop

from goodfence import git_io
from goodfence.blob_facts import decode_legacy_source
from goodfence.compression_streams import (
    _CPP_RAW, _DEFINE, _SPACE, _block_lines, _cpp, _depth, _javascript, _python, _python_tokens, _streams, _tokens,
)
from goodfence.config_values import SHADER_LANGS
from goodfence.langs._cfamily_lex import TYPESCRIPT_EXTS
from goodfence.langs.cpp import CPP_EXTS
from goodfence.langs.jsts import JSTS_EXTS, JSX_EXTS
from goodfence.langs.python import PYTHON_EXTS
from goodfence.model import Finding, ScanSnapshot

_LIMITS = {"python": (36, 12), "rust": (36, 12), "cpp": (40, 14), "jsts": (48, 10)}
_LIMITS.update(dict.fromkeys(SHADER_LANGS, (48, 14)))
_EXTS = {"python": PYTHON_EXTS, "rust": {".rs"}, "cpp": CPP_EXTS, "jsts": JSTS_EXTS}
_EXTS.update({
    "wgsl": {".wgsl", ".wesl"},
    "hlsl": {".hlsl", ".hlsli", ".ush", ".usf", ".fxh", ".cginc", ".compute"},
    "gdshader": {".gdshader", ".gdshaderinc"},
})
_MAX_TOKENS = 2_000_000
_MAX_BYTES = 16 << 20
_MAX_TARGET = 128 << 20


@dataclass(frozen=True, slots=True)
class Metrics:
    L: int
    T: int
    Q: int
    E: int
    P: int
    C: int
    lines: tuple[tuple[int, int, int], ...] = ()  # (line, excess, tokens)


def _ceil(x, y):
    return (x + y - 1) // y


def measure(lang: str, path: str, text: str) -> Metrics:
    """Measure each stream with fresh delimiter state, sharing physical line totals."""
    divisor, _ = _LIMITS[lang]
    if len(text) > _MAX_BYTES or len(text.encode()) > _MAX_BYTES:
        raise ValueError("compression file byte limit exceeded")
    physical = text.count("\n") + int(bool(text) and not text.endswith("\n"))
    src = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    rows = defaultdict(lambda: [0, 0, 0, 0])
    total = 0
    for stream in _streams(lang, path, src):
        stack = []
        last = 0
        prev = pending = ""
        for line, raw, ident in stream:
            total += 1
            if total > _MAX_TOKENS:
                raise ValueError("compression token limit exceeded")
            row = rows[line]
            row[0] += 1
            row[1] += min(32, len(raw))
            if last != line:
                pending = prev = ""
            if pending == ";" and raw not in (";", ")", "]", "}"):
                row[2] += 1
            if pending == "call" and raw == "(":
                row[3] += 1
            pending = "call" if pending == "," and ident else ""
            if not stack or stack[-1] == "{":
                if raw == ";" or (raw == "," and prev == ")"):
                    pending = raw
            if raw in ("(", "[", "{"):
                stack.append(raw)
                _depth(len(stack))
            elif raw in (")", "]", "}") and stack:
                stack.pop()
            last, prev = line, raw

    q = semi = comma = 0
    top = []
    for line, (n, w, p, c) in rows.items():
        units = max(_ceil(n, divisor), _ceil(w, 120), 1 + (p if p >= 2 else 0))
        q += units
        semi += p
        comma += c
        push = heappush if len(top) < 3 else heappushpop
        push(top, (units - 1, n, -line))
    lines = tuple((-neg, e, n) for e, n, neg in sorted(top, reverse=True))
    return Metrics(physical, total, q, q - len(rows), semi, comma, lines)


def _projection(old, new):
    return _ceil(old.L * new.T, old.T) if old and old.L and old.T else None


def shader_dense(m: Metrics, limit: int) -> bool:
    lc = max(1, m.Q - m.E)
    return m.T >= 256 and (
        (m.P >= 32 and (2 * m.P >= lc or m.L <= limit < m.L + m.P))
        or (m.E >= 8 and (
            m.T > 64 * lc or m.P >= max(8, (lc + 15) // 16)
        ))
    )


def compare(old: Metrics | None, new: Metrics, *, lang: str, limit: int) -> tuple[str, ...]:
    """Return all warning reasons for a single effective threshold."""
    cap = _LIMITS[lang][1] * limit
    projected = _projection(old, new)
    if projected is None:
        reasons = {"abs": new.T > cap, "q": new.Q > limit}
    else:
        near = 5 * max(old.L, new.L) >= 4 * limit
        growth = new.T - old.T >= max(24, _ceil(old.T, 100))
        slack = max(4, _ceil(limit, 50))
        q_cap = limit if not old.E else _ceil(limit * old.Q, old.L)
        dq = new.Q - old.Q
        reasons = {
            "abs": new.T > max(old.T, cap),
            "proj": near and growth and projected > limit + slack,
            "q": near and growth and new.Q > max(old.Q, q_cap),
            "refill": near and growth and old.L + dq > limit and dq - (new.L - old.L) >= 4,
            "pack": near and new.E - old.E >= 8,
            "semi": near and new.P - old.P >= 8,
            "comma": near and new.C - old.C >= 8,
        }
    if lang in SHADER_LANGS:
        reasons["dense"] = shader_dense(new, limit) and (old is None or not shader_dense(old, limit))
    return tuple(sorted(tag for tag, fired in reasons.items() if fired))


def _dialect(lang, path):
    ext = posixpath.splitext(path)[1]
    if ext.lower() not in _EXTS[lang]:
        return None
    if lang in SHADER_LANGS:
        return ext.lower()
    if lang == "cpp":
        return "c" if ext == ".c" else "cpp"
    if lang == "jsts":
        return ext.lower() in TYPESCRIPT_EXTS, ext.lower() in JSX_EXTS
    return lang


def _changes(snap, entries, pairs, fail_lines):
    eligible = {path: lang for lang, files in snap.files_by_lang.items() if lang in _LIMITS
                for path in files if path in snap.file_line_counts and snap.file_line_counts[path] <= fail_lines
                and _dialect(lang, path) is not None}
    if entries is None:
        entries = [("A", path, path) for path in eligible]
    entries = tuple(entries)
    pairs = dict(pairs)
    destinations = Counter(pairs.values())
    sources = Counter(old for status, old, _ in entries if status.startswith(("R", "C")))
    changes = {}
    for status, old, path in entries:
        if status == "D" or path not in eligible:
            continue
        lang = eligible[path]
        origin = path if status in ("M", "T") else None
        if (re.fullmatch(r"R(?:0?9[0-9]|100)", status) and pairs.get(old) == path
                and destinations[path] == sources[old] == 1 and _dialect(lang, old) == _dialect(lang, path)):
            origin = old
        changes[path] = (lang, origin if path not in changes else None)
    return changes


def _targets(repo, target_oid, paths):
    """Return regular blob bytes or an explicit error. A type change may gain eligibility."""
    if not paths or not target_oid:
        return {}
    entries, error = git_io.list_tree_entries(repo, target_oid)
    if error:
        return dict.fromkeys(paths, error)
    listed = {path: (mode, kind, oid) for mode, kind, oid, path in entries if path in paths}
    wanted = {p: oid for p, (mode, kind, oid) in listed.items()
              if mode in ("100644", "100755") and kind == "blob"}
    results = dict.fromkeys(paths - listed.keys(), "missing target entry")
    if not wanted:
        return results
    sizes, error = git_io.cat_file_batch_check(repo, sorted(set(wanted.values())))
    if error:
        return dict.fromkeys(paths, error)
    remaining = _MAX_TARGET
    batch = set()
    for path, oid in sorted(wanted.items()):
        kind, size = sizes.get(oid, ("", 0))
        if kind != "blob":
            results[path] = "missing target blob"
        elif size > _MAX_BYTES:
            results[path] = "target file byte limit exceeded"
        elif oid not in batch and size > remaining:
            results[path] = "target batch byte limit exceeded"
        elif oid not in batch:
            batch.add(oid)
            remaining -= size
    if batch:
        blobs, error = git_io.read_blobs_batch(repo, sorted(batch))
        for path, oid in wanted.items():
            if oid in batch:
                results[path] = error or blobs.get(oid, "missing target blob")
    return results


def _unavailable(path, reason):
    return Finding("WARN", "goodfence-compression-unavailable", path, 1, path,
                   "compression measurement", reason, anchor=path)


def _summary(m):
    return "none" if m is None else f"L={m.L} T={m.T} Q={m.Q} E={m.E} P={m.P} C={m.C}"


def _warning(path, lang, old, new, warn, fail, preview):
    threshold = "fail_lines"
    reasons = compare(old, new, lang=lang, limit=fail)
    if not reasons and new.L <= warn and (old is None or old.L <= warn):
        threshold = "warn_lines"
        reasons = compare(old, new, lang=lang, limit=warn)
    note = "target history unavailable, absolute-only assessment" if preview else ""
    if not reasons:
        return _unavailable(path, note) if preview else None
    projection = _projection(old, new)
    lines = ", ".join(f"{i} (excess={e} tokens={n})" for i, e, n in new.lines)
    return Finding(
        "WARN", "goodfence-file-compression", path, 1, path,
        f"fail_lines={fail} warn_lines={warn}", f"{threshold} reasons={','.join(reasons)}",
        f"old {_summary(old)}, new {_summary(new)}, L_hat={projection if projection is not None else 'n/a'}, "
        f"top lines {lines}" + (f", {note}" if note else ""), anchor=path,
    )


def evaluate_compression(repo, snap: ScanSnapshot, *, target_oid, tree_oid, diff_entries,
                         rename_pairs, warn_lines, fail_lines) -> list[Finding]:
    """Use the already captured result (tree_oid or worktree) and only fetch target bytes."""
    changes = _changes(snap, diff_entries, rename_pairs, fail_lines)
    paths = {origin for _, origin in changes.values() if origin is not None}
    try:
        targets = _targets(repo, target_oid, paths)
    except Exception as exc:  # Advisory Git failures must not suppress independent additions.
        targets = dict.fromkeys(paths, f"target read failed ({type(exc).__name__})")
    findings = []
    for path, (lang, origin) in sorted(changes.items()):
        blob = targets.get(origin)
        if isinstance(blob, str):
            findings.append(_unavailable(path, blob))
            continue
        try:
            new = measure(lang, path, snap.files_by_lang[lang][path])
            old = None
            if blob is not None:
                src = decode_legacy_source(blob, origin, tree=True, raw_blobs=None)
                old = measure(lang, origin, src)
        except Exception as exc:  # Isolate failures in any one frontend to this path.
            reason = str(exc) if type(exc) is ValueError else f"lexical failure ({type(exc).__name__})"
            findings.append(_unavailable(path, reason))
            continue
        warning = _warning(path, lang, old, new, warn_lines, fail_lines, not target_oid)
        if warning:
            findings.append(warning)
    return findings
