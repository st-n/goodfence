#!/usr/bin/env python3
"""Independent clean-room export verifier (<= 300 lines, stdlib-only, `python3 -I -S` safe)."""
from __future__ import annotations

import argparse
import bz2
import codecs
import email
import gzip
import io
import json
import lzma
import re
import stat
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Any

DEFAULT_INVENTORY = Path(__file__).resolve().parent.parent / "export" / "INVENTORY.txt"
_RAW_ASCII = bytes(c if 0x20 <= c < 0x7F or c in (9, 10, 13) else 0x20 for c in range(256))
FORBIDDEN = frozenset({".git", "__pycache__", ".pytest_cache", ".venv", ".DS_Store", ".env"})
MAX_DEPTH, MAX_BYTES, MAX_MEMBERS, MAX_RATIO = 3, 32 << 20, 4096, 100
SDIST_ROOT_RE = re.compile(r"^goodfence-[0-9][A-Za-z0-9._-]*$")
WHEEL_DISTINFO_RE = re.compile(r"^goodfence-[0-9][A-Za-z0-9._-]*\.dist-info/")
DEFAULT_DENYLIST: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private-key", re.compile(r"-----BEGIN " r"(?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA)" r"[0-9A-Z]{16}\b")),
    ("gh-token", re.compile(r"\bgh[pousr]_" r"[A-Za-z0-9]{36,}\b")),
    ("api-key-sk", re.compile(r"\bsk-" r"[A-Za-z0-9_-]{24,}\b")),
    ("gcp-api-key", re.compile(r"\bAIza" r"[0-9A-Za-z_-]{35}\b")),
    ("abs-home-path", re.compile(r"(?<![A-Za-z0-9_.-])(?:/(?:home|Users)/" r"[A-Za-z0-9._-]+/|[A-Za-z]:\\Users\\" r"[A-Za-z0-9._-]+\\)")),
)

class _Budget:
    def __init__(self) -> None:
        self.rem_bytes, self.rem_members, self.findings = MAX_BYTES, MAX_MEMBERS, []
    def add(self, kind: str, loc: str, detail: str) -> None:
        self.findings.append({"kind": kind, "location": loc, "detail": detail})
    def read_stream(self, fh: Any, loc: str, comp_size: int = 0, declared_size: int | None = None) -> bytes | None:
        limit = min(self.rem_bytes, max(1 << 20, comp_size * MAX_RATIO)) if comp_size > 0 else self.rem_bytes
        if declared_size is not None and declared_size > limit:
            self.add("cap-exceeded", loc, f"declared size exceeds cap ({declared_size} > {limit})")
            return None
        chunks, total = [], 0
        while chunk := fh.read(min(65536, limit - total + 1)):
            total += len(chunk)
            self.rem_bytes = max(0, self.rem_bytes - len(chunk))
            if total > limit:
                self.add("cap-exceeded", loc, f"uncompressed byte/ratio cap exceeded ({total} > {limit})")
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    def read_file(self, path: Path, loc: str) -> bytes | None:
        try:
            st = path.stat()
            if not stat.S_ISREG(st.st_mode):
                self.add("non-regular-entry", loc, "input path is not a regular file")
                return None
            with path.open("rb") as fh:
                return self.read_stream(fh, loc, declared_size=st.st_size)
        except OSError as exc:
            self.add("unreadable-input", loc, f"cannot read input: {exc}")
            return None

def _load_denylist(path: Path | None, b: _Budget) -> list[tuple[str, re.Pattern[str]]]:
    pats = list(DEFAULT_DENYLIST)
    if path is not None:
        try:
            for s in (r.strip() for r in path.read_text(encoding="utf-8").splitlines()):
                if s and not s.startswith("#"):
                    pats.append((s[3:].strip(), re.compile(s[3:].strip(), re.IGNORECASE)) if s.startswith("re:") else (s, re.compile(re.escape(s), re.IGNORECASE)))
        except (OSError, UnicodeDecodeError, re.error) as exc:
            b.add("invalid-denylist", str(path), f"failed to load denylist: {exc}")
    return pats

def _load_inventory(path: Path, b: _Budget) -> dict[str, set[str]] | None:
    inv, cur = {"wheel": set(), "sdist": set()}, None
    try:
        for s in (r.strip() for r in path.read_text(encoding="utf-8").splitlines()):
            if s in ("[wheel]", "[sdist]"):
                cur = s[1:-1]
            elif cur and s and not s.startswith("#"):
                inv[cur].add(s)
    except (OSError, UnicodeDecodeError) as exc:
        b.add("invalid-inventory", str(path), f"missing or unreadable inventory: {exc}")
        return None
    return inv

def _scan_raw(data: bytes, loc: str, pats: list[tuple[str, re.Pattern[str]]], b: _Budget) -> None:
    text = data.translate(_RAW_ASCII).decode("ascii")
    for label, pat in pats:
        if pat.search(text):
            b.add("denylist-leak", f"{loc}!raw", f"matched `{label}`")

def _record_member(loc: str, name: str, seen: set[str], fold_map: dict[str, str], pats: list[tuple[str, re.Pattern[str]]], b: _Budget) -> bool:
    mloc = f"{loc}!{name}"
    b.rem_members -= 1
    if b.rem_members < 0:
        b.add("cap-exceeded", mloc, "member cap exceeded")
        return False
    if name in seen:
        b.add("duplicate-entry", mloc, f"duplicate member `{name}`")
    seen.add(name)
    fold = name.lower()
    if fold in fold_map and fold_map[fold] != name:
        b.add("case-collision", mloc, f"collides with `{fold_map[fold]}`")
    fold_map[fold] = name
    parts = [p for p in name.replace("\\", "/").split("/") if p]
    if name.startswith(("/", "\\")) or ".." in parts:
        b.add("forbidden-artifact", mloc, f"path traversal or absolute member `{name}`")
    for part in (p for p in parts if p in FORBIDDEN or p.startswith(("._", ".env."))):
        b.add("forbidden-artifact", mloc, f"forbidden path segment `{part}`")
    for label, pat in pats:
        if pat.search(mloc):
            b.add("denylist-path", mloc, f"path matched `{label}`")
    return True

def _decompress(data: bytes, loc: str, pats: list[tuple[str, re.Pattern[str]]], b: _Budget) -> bytes | None:
    op = gzip.open if data.startswith(b"\x1f\x8b") else (bz2.open if data.startswith(b"BZh") else (lzma.open if data.startswith(b"\xfd7zXZ\x00") else None))
    if op is None:
        return data
    _scan_raw(data, loc, pats, b)
    try:
        with op(io.BytesIO(data), "rb") as fh:
            return b.read_stream(fh, loc, comp_size=len(data))
    except Exception as exc:
        b.add("undecodable-archive", loc, f"decompression error: {exc}")
        return None

def _scan_bytes(data: bytes, loc: str, depth: int, pats: list[tuple[str, re.Pattern[str]]], b: _Budget) -> None:
    is_zip = data.startswith((b"PK\x03\x04", b"PK\x05\x06")) or (b"PK\x03\x04" in data[:65536] and zipfile.is_zipfile(io.BytesIO(data)))
    is_comp = data.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00"))
    is_tar = len(data) >= 265 and data[257:262] == b"ustar"
    if is_zip or is_comp or is_tar:
        if depth >= MAX_DEPTH:
            b.add("cap-exceeded", loc, f"archive recursion depth exceeded ({MAX_DEPTH})")
            return
        if is_zip:
            _scan_zip(data, loc, depth + 1, pats, b)
        elif not is_comp:
            _scan_tar(data, loc, depth + 1, pats, b)
        elif (raw := _decompress(data, loc, pats, b)) is not None:
            _scan_bytes(raw, loc, depth + 1, pats, b)
        return
    enc = "utf-32" if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)) else ("utf-16" if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) else ("utf-8-sig" if data.startswith(codecs.BOM_UTF8) else "utf-8"))
    try:
        text = data.decode(enc, errors="strict")
    except UnicodeDecodeError as exc:
        b.add("undecodable-text", loc, f"strict text decode failed: {exc}")
        text = data.decode("utf-8", errors="replace")
    for idx, line in enumerate(text.splitlines(), start=1):
        for label, pat in pats:
            if pat.search(line):
                b.add("denylist-leak", f"{loc}:{idx}", f"matched `{label}`")

def _scan_zip(data: bytes, loc: str, depth: int, pats: list[tuple[str, re.Pattern[str]]], b: _Budget, *, capture_meta: dict[str, bytes] | None = None) -> list[str]:
    _scan_raw(data, loc, pats, b)
    members, seen, fold_map = [], set(), {}
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            for info in zf.infolist():
                name, ftype = info.filename, (info.external_attr >> 16) & 0o170000
                if not _record_member(loc, name, seen, fold_map, pats, b):
                    break
                if ftype not in (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG):
                    b.add("non-regular-entry", f"{loc}!{name}", f"non-regular ZIP entry mode={oct(ftype)}")
                    continue
                if info.is_dir():
                    if info.file_size or info.compress_size:
                        b.add("non-regular-entry", f"{loc}!{name}", "ZIP directory entry carries data")
                    continue
                members.append(name)
                with zf.open(info, "r") as fh:
                    raw = b.read_stream(fh, f"{loc}!{name}", comp_size=max(info.compress_size, 1), declared_size=info.file_size)
                if raw is not None:
                    if capture_meta is not None and name.endswith(".dist-info/METADATA"):
                        capture_meta[name] = raw
                    _scan_bytes(raw, f"{loc}!{name}", depth, pats, b)
    except Exception as exc:
        b.add("undecodable-archive", loc, f"bad zip archive: {exc}")
    return members

def _scan_tar(data: bytes, loc: str, depth: int, pats: list[tuple[str, re.Pattern[str]]], b: _Budget) -> tuple[list[str], list[str]]:
    _scan_raw(data, loc, pats, b)
    members, all_names, seen, fold_map = [], [], set(), {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            while (ti := tf.next()) is not None:
                tf.members.clear()
                name = ti.name.removeprefix("./")
                all_names.append(name)
                if not _record_member(loc, name, seen, fold_map, pats, b):
                    break
                if ti.isdir():
                    continue
                if not ti.isreg():
                    b.add("non-regular-entry", f"{loc}!{name}", f"non-regular tar entry type={ti.type!r}")
                elif (fh := tf.extractfile(ti)) is None:
                    b.add("undecodable-archive", f"{loc}!{name}", "missing tar regular member stream")
                else:
                    members.append(name)
                    if (raw := b.read_stream(fh, f"{loc}!{name}", declared_size=ti.size)) is not None:
                        _scan_bytes(raw, f"{loc}!{name}", depth, pats, b)
    except Exception as exc:
        b.add("undecodable-archive", loc, f"bad tar archive: {exc}")
    return members, all_names

def _check_inv(kind: str, actual: set[str], inv: dict[str, set[str]] | None, loc: str, b: _Budget) -> None:
    if not any(m.endswith("_data/skills/goodfence/SKILL.md") for m in actual):
        b.add("missing-resource", loc, f"{kind} missing bundled SKILL.md")
    if not any(m.endswith("/LICENSE") or m == "LICENSE" for m in actual):
        b.add("missing-resource", loc, f"{kind} missing LICENSE")
    if inv is not None:
        for extra in sorted(actual - inv[kind]):
            b.add("inventory-unexpected", loc, f"unexpected {kind} member `{extra}`")
        for missing in sorted(inv[kind] - actual):
            b.add("inventory-missing", loc, f"missing {kind} member `{missing}`")

def _check_wheel_metadata(meta_blobs: dict[str, bytes], loc: str, b: _Budget) -> None:
    if len(meta_blobs) != 1:
        b.add("invalid-metadata", loc, f"expected 1 .dist-info/METADATA member, found {len(meta_blobs)}")
        return
    meta_name, raw = next(iter(meta_blobs.items()))
    try:
        msg = email.message_from_string(raw.decode("utf-8", errors="strict"))
    except Exception as exc:
        b.add("invalid-metadata", f"{loc}!{meta_name}", f"cannot parse METADATA: {exc}")
        return
    if reqs := (msg.get_all("Requires-Dist") or []):
        b.add("invalid-metadata", f"{loc}!{meta_name}", f"wheel METADATA declares Requires-Dist: {reqs}")
    if not msg.get("Name") or not msg.get("Version"):
        b.add("invalid-metadata", f"{loc}!{meta_name}", "wheel METADATA missing Name or Version header")

def verify_artifacts(wheel: Path | None, sdist: Path | None, inventory: Path | None, denylist: Path | None, scan_target: Path | None) -> list[dict[str, str]]:
    b = _Budget()
    pats = _load_denylist(denylist, b)
    inv_path = inventory or (DEFAULT_INVENTORY if (wheel or sdist) else None)
    inv = _load_inventory(inv_path, b) if inv_path is not None else None
    if wheel is not None and (wdata := b.read_file(wheel, wheel.name)) is not None:
        meta_blobs: dict[str, bytes] = {}
        w_members = _scan_zip(wdata, wheel.name, 0, pats, b, capture_meta=meta_blobs)
        exp_di = f"{wm.group(1)}.dist-info" if (wm := re.match(r"^(goodfence-[0-9][A-Za-z0-9._]*)-.+\.whl$", wheel.name)) else None
        dist_dirs = {m.split("/", 1)[0] for m in w_members if ".dist-info/" in m}
        if len(dist_dirs) != 1 or not WHEEL_DISTINFO_RE.match((di := next(iter(dist_dirs))) + "/") or (exp_di is not None and di != exp_di):
            b.add("invalid-metadata", wheel.name, f"wheel must have single `{exp_di or 'goodfence-<version>.dist-info'}`, found {sorted(dist_dirs)}")
        _check_inv("wheel", {WHEEL_DISTINFO_RE.sub("goodfence-<VERSION>.dist-info/", m) for m in w_members}, inv, wheel.name, b)
        _check_wheel_metadata(meta_blobs, wheel.name, b)
    if sdist is not None and (sdata := b.read_file(sdist, sdist.name)) is not None and (tar_bytes := _decompress(sdata, sdist.name, pats, b)) is not None:
        members, all_names = _scan_tar(tar_bytes, sdist.name, 0, pats, b)
        exp_root = sdist.name[:-7] if sdist.name.endswith(".tar.gz") and SDIST_ROOT_RE.match(sdist.name[:-7]) else None
        roots, norm_s, reg_set = set(), set(), set(members)
        for name in (n for n in all_names if n):
            top, _, rel = name.partition("/")
            roots.add(top if rel or name not in reg_set else "")
            if name in reg_set and rel:
                norm_s.add(f"goodfence-<VERSION>/{rel}" if SDIST_ROOT_RE.match(top) else name)
        if len(roots) != 1 or not SDIST_ROOT_RE.match(root := next(iter(roots))) or (exp_root is not None and root != exp_root):
            b.add("invalid-sdist-root", sdist.name, f"sdist must have single root `{exp_root or 'goodfence-<version>'}`, found {sorted(roots)}")
        _check_inv("sdist", norm_s, inv, sdist.name, b)
    if scan_target is not None and (tdata := b.read_file(scan_target, scan_target.name)) is not None:
        _scan_bytes(tdata, scan_target.name, 0, pats, b)
    return b.findings

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Clean-room export verifier (stdlib-only, -I -S safe)")
    for opt in ("--wheel", "--sdist", "--inventory", "--denylist"):
        ap.add_argument(opt, type=Path, default=None)
    ap.add_argument("--scan", "--path", dest="scan", type=Path, default=None)
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)
    if not (args.wheel or args.sdist or args.scan):
        ap.error("specify at least one of --wheel, --sdist, or --scan/--path")
    findings = verify_artifacts(args.wheel, args.sdist, args.inventory, args.denylist, args.scan)
    if args.as_json:
        print(json.dumps({"ok": not findings, "findings": findings}, indent=2))
    else:
        print("EXPORT VERIFY PASS: 0 findings" if not findings else f"EXPORT VERIFY FAIL: {len(findings)} finding(s)", file=sys.stdout if not findings else sys.stderr)
        for f in findings[:50]:
            print(f"  [{f['kind']}] {f['location']}: {f['detail']}", file=sys.stderr)
    return 1 if findings else 0

if __name__ == "__main__":
    raise SystemExit(main())
