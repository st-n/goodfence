#!/usr/bin/env python3
"""Independent clean-room export verifier (stdlib-only, safe under `python3 -I -S`).

Containers are never sniffed or recursed into. Each is parsed once, rebuilt from constants plus a few captured
fields, and must equal its input byte for byte. Every member is strict UTF-8 text except the platform binary.
"""
from __future__ import annotations
import argparse, base64, csv, email, errno, hashlib, io, json, os, re, stat, struct, sys, tomllib, zlib
from pathlib import Path

Patterns, Digests = list[tuple[str, re.Pattern[str]]], dict[str, tuple[bytes, int]]
DEFAULT_INVENTORY = Path(__file__).resolve().parent.parent / "export" / "INVENTORY.txt"
_RAW_ASCII = bytes(c if 0x20 <= c < 0x7F or c in (9, 10, 13) else 0x20 for c in range(256))
_NON_RAW = re.compile(r"[^\t\n\r\x20-\x7e]+")
FORBIDDEN = frozenset({".git", "__pycache__", ".pytest_cache", ".venv", ".DS_Store", ".env"})
MAX_BYTES, MAX_MEMBERS, MAX_RATIO = 32 << 20, 4096, 100
_N = r"(?:0|[1-9][0-9]*)"
_VERSION = rf"(?:[1-9][0-9]*!)?{_N}(?:\.{_N})*(?:(?:a|b|rc){_N})?(?:\.post{_N})?(?:\.dev{_N})?(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?"
_WHEEL_NAME = re.compile(rf"goodfence-({_VERSION})-py3-none-any\.whl")
_PLATFORM = re.compile(r"(?:manylinux\w*|musllinux\w*|linux_(?:x86_64|aarch64)|macosx_\d+_\d+_(?:arm64|x86_64|universal2)"
                       r"|win_amd64|win_arm64|win32)")
_PLAT_WHEEL = re.compile(rf"goodfence-({_VERSION})-(py3|cp3[0-9]+)-none-([a-z0-9_]+(?:\.[a-z0-9_]+)*)\.whl")
_SDIST_NAME = re.compile(rf"goodfence-({_VERSION})\.tar\.gz")
_PLAT_LIC = re.compile(r"(?:licenses/)?LICENSE(?:\.[A-Za-z0-9._-]+)?")
_WHEEL_META = (".dist-info/METADATA", ".dist-info/RECORD", ".dist-info/WHEEL", ".dist-info/entry_points.txt")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|" + chr(0xFEFF))
_SEGMENT = re.compile(r"\.?[A-Za-z0-9_](?:[A-Za-z0-9_.+-]*[A-Za-z0-9_+-])?")
_LFH, _CDH, _EOCD = struct.Struct("<4s5H3I2H"), struct.Struct("<4s6H3I5H2I"), struct.Struct("<4s4H2IH")
_ZIP_ATTRS = frozenset(mode << 16 for mode in (0o100644, 0o100755, 0o644, 0o755, 0o600))
_TAR_MODES, _GZIP = (b"0000644\0", b"0000755\0"), b"\x1f\x8b\x08"
DEFAULT_DENYLIST: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private-key", re.compile(r"-----BEGIN " r"(?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA)" r"[0-9A-Z]{16}\b", re.A)),
    ("gh-token", re.compile(r"\bgh[pousr]_" r"[A-Za-z0-9]{36,}\b", re.A)),
    ("api-key-sk", re.compile(r"\bsk-" r"[A-Za-z0-9_-]{24,}\b", re.A)),
    ("gcp-api-key", re.compile(r"\bAIza" r"[0-9A-Za-z_-]{35}\b", re.A)),
    ("abs-home-path", re.compile(r"(?<![A-Za-z0-9_.-])(?:/(?:home|Users)/" r"[A-Za-z0-9._-]+/|[A-Za-z]:\\Users\\" r"[A-Za-z0-9._-]+\\)")),
)

def _open_input(path: str, flags: int) -> int:
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_CLOEXEC"): raise OSError("no-follow input open unavailable")
    return os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY)

class _Budget:
    def __init__(self) -> None: self.rem_bytes, self.rem_members, self.findings = MAX_BYTES, MAX_MEMBERS, []
    def add(self, kind: str, loc: str, detail: str) -> None: self.findings.append({"kind": kind, "location": loc, "detail": detail})
    def _take(self, out: bytearray, chunk: bytes, limit: int, loc: str) -> bool:
        out.extend(chunk); self.rem_bytes = max(0, self.rem_bytes - len(chunk))
        return True if len(out) <= limit else bool(self.add("cap-exceeded", loc, "uncompressed byte/ratio cap exceeded"))
    def read_stream(self, fh: io.BufferedIOBase, loc: str, comp_size: int = 0, declared_size: int | None = None) -> bytes | None:
        limit = min(self.rem_bytes, max(1 << 20, comp_size * MAX_RATIO)) if comp_size > 0 else self.rem_bytes
        if declared_size is not None and declared_size > limit: return self.add("cap-exceeded", loc, "declared size exceeds cap")
        data = bytearray()
        while chunk := fh.read(min(65536, limit - len(data) + 1)):
            if not self._take(data, chunk, limit, loc): return None
        return bytes(data)
    def read_file(self, path: Path, error_kind: str | None = None) -> bytes | None:
        try:
            with open(path, "rb", opener=_open_input) as fh:
                st = os.fstat(fh.fileno())
                if not stat.S_ISREG(st.st_mode): return self.add(error_kind or "non-regular-entry", path.name, "not a regular file")
                return self.read_stream(fh, path.name, declared_size=st.st_size)
        except OSError as exc:
            kind = "non-regular-entry" if exc.errno in (errno.ELOOP, errno.EISDIR) else "unreadable-input"
            return self.add(error_kind or kind, path.name, f"cannot read input: {exc}")

def _lines(path, b, kind):
    if (data := b.read_file(path, kind)) is None: return None
    try: return [s for line in data.decode().splitlines() if (s := line.strip()) and not s.startswith("#")]
    except UnicodeError as exc: return b.add(kind, str(path), str(exc))
def _load_denylist(path, b):
    pats = list(DEFAULT_DENYLIST)
    for entry in (_lines(path, b, "invalid-denylist") if path else None) or ():
        label = entry.removeprefix("re:").strip()
        try: pats.append((label, re.compile(label if entry.startswith("re:") else re.escape(label), re.I)))
        except re.error as exc: b.add("invalid-denylist", str(path), str(exc))
    return pats
def _load_inventory(path, b):
    if (lines := _lines(path, b, "invalid-inventory")) is None: return None
    inv, cur = {"wheel": set(), "sdist": set()}, None
    for s in lines:
        if s in ("[wheel]", "[sdist]"): cur = s[1:-1]
        elif cur: inv[cur].add(s)
    return inv

def _scan_raw(data: bytes, loc: str, pats: Patterns, b: _Budget, reported: set[str] | None = None) -> None:
    found = set()
    for enc, offset in (("ascii", 0), ("utf-16le", 0), ("utf-16be", 0), ("utf-16le", 1), ("utf-16be", 1)):
        text = data.translate(_RAW_ASCII).decode("ascii") if enc == "ascii" else _NON_RAW.sub(" ", data[offset:].decode(enc, "replace"))
        found.update(label for label, pat in pats if pat.search(text))
    for label in sorted(found - (reported or set())): b.add("denylist-leak", f"{loc}!raw", f"matched `{label}`")

def _require(ok, why: str) -> None:
    if not ok: raise ValueError(why)

def _scan_text(data: bytes, loc: str, pats: Patterns, b: _Budget) -> None:
    reported = set()
    try: text = data.decode("utf-8")
    except UnicodeDecodeError as exc: b.add("undecodable-text", loc, f"strict UTF-8 decode failed: {exc}"); text = ""
    if b"\0" in data: b.add("nul-byte", loc, "NUL byte in text")
    elif m := _CONTROL.search(text): b.add("undecodable-text", loc, f"control character U+{ord(m[0]):04X} in text")
    for idx, line in enumerate(text.splitlines(), start=1):
        for label, pat in pats:
            if pat.search(line): b.add("denylist-leak", f"{loc}:{idx}", f"matched `{label}`"); reported.add(label)
    _scan_raw(data, loc, pats, b, reported)
    if b"\0" in data: _scan_raw(data.replace(b"\0", b""), loc, pats, b, reported)  # diagnostic view of rejected UTF-16/32

def _member(loc: str, raw_name: bytes, fold_map: dict[str, str], pats: Patterns, b: _Budget) -> str | None:
    name = raw_name.decode("latin-1"); mloc, parts, fold = f"{loc}!{name}", name.split("/"), name.lower()
    b.rem_members -= 1
    if b.rem_members < 0: raise OverflowError("member cap exceeded")
    if fold_map.get(fold) == name: b.add("duplicate-entry", mloc, f"duplicate member `{name}`")
    elif fold in fold_map: b.add("case-collision", mloc, f"collides with `{fold_map[fold]}`")
    fold_map[fold] = name
    if not all(_SEGMENT.fullmatch(p) for p in parts): b.add("forbidden-artifact", mloc, f"noncanonical member name `{name}`")
    for part in (p for p in parts if p in FORBIDDEN or p.startswith(("._", ".env."))):
        b.add("forbidden-artifact", mloc, f"forbidden path segment `{part}`")
    for label, pat in pats:
        if pat.search(mloc): b.add("denylist-path", mloc, f"path matched `{label}`")
    return name

def _inflate(data: bytes, b: _Budget, declared: int | None = None) -> tuple[bytes, bytes]:
    """Inflate one raw DEFLATE stream; return its output and whatever follows its final block."""
    limit = min(b.rem_bytes, max(1 << 20, len(data) * MAX_RATIO))
    if declared is not None and declared > limit: raise OverflowError("declared size exceeds cap")
    dec = zlib.decompressobj(-zlib.MAX_WBITS); out = dec.decompress(data, limit + 1)
    b.rem_bytes = max(0, b.rem_bytes - len(out))
    if len(out) > limit: raise OverflowError("uncompressed byte/ratio cap exceeded")
    _require(dec.eof, "truncated DEFLATE stream")
    return out, dec.unused_data

def _tar_checksum_valid(h: bytes) -> bool:
    """Match any checksum spelling a tar reader accepts, because tar readers test for a tar header before ZIP."""
    if len(h) < 512: return False
    rest, f = h[:148] + b" " * 8 + h[156:], h[148:156]
    sums = {sum(rest), sum(c - 256 if c > 127 else c for c in rest)}
    nums = {int(m[1], 8) for m in re.finditer(rb"(?=(-?[0-7]+))", f)}
    try: nums.add(int(f.split(b"\0", 1)[0].decode("ascii").strip() or "0", 8))
    except ValueError: pass
    for i, b0 in enumerate(f):
        if b0 & 0x80 and not f[:i].strip(b" \t\n\v\f\r\0"):
            nums.add(int.from_bytes(bytes([b0 if b0 & 0x40 else b0 & 0x7F]) + f[i + 1:], "big", signed=True))
    for m in re.finditer(rb"(?=([+-])([A-Za-z0-9+/]+))", f):
        v = int.from_bytes(base64.b64decode(b"A" * (-len(m[2]) % 4) + m[2]), "big")
        nums.add(-v if m[1] == b"-" else v)
    return not sums.isdisjoint(nums)

def _read_zip(data: bytes, loc: str, pats: Patterns, b: _Budget) -> dict[str, bytes]:
    members, fold_map, local, central, pos, before = {}, {}, [], [], 0, len(b.findings)
    while data[pos:pos + 4] == b"PK\3\4":
        _, _, _, method, mtime, mdate, crc, size, length, n, _ = _LFH.unpack_from(data, pos)
        raw_name, body = data[pos + 30:pos + 30 + n], data[pos + 30 + n:pos + 30 + n + size]
        local.append((pos, raw_name, (method, mtime, mdate, crc, size, length, n)))
        name = _member(loc, raw_name, fold_map, pats, b)
        if method == 0: raw = body; _require(size == length, "stored ZIP size mismatch"); b.rem_bytes -= size
        else:
            _require(method == 8, "unsupported ZIP method")
            raw, tail = _inflate(body, b, length); _require(not tail, "data after DEFLATE")
        if b.rem_bytes < 0: raise OverflowError("uncompressed byte cap exceeded")
        _require(len(body) == size and len(raw) == length and zlib.crc32(raw) == crc, "ZIP size or CRC mismatch")
        members[name], pos = raw, pos + 30 + n + size
    cd, out = pos, []
    for off, raw_name, (method, mtime, mdate, crc, size, length, n) in local:
        attr = _CDH.unpack_from(data, pos)[15]; pos += 46 + n
        if attr not in _ZIP_ATTRS: b.add("non-regular-entry", f"{loc}!{raw_name.decode('latin-1')}", f"ZIP external attributes {attr:#x}")
        fields = (20, 0, method, mtime, mdate, crc, size, length, n, 0)
        out += (_LFH.pack(b"PK\3\4", *fields), raw_name, data[off + 30 + n:off + 30 + n + size])
        central += (_CDH.pack(b"PK\1\2", 0x314, *fields, 0, 0, 0, attr, off), raw_name)
    out += (*central, _EOCD.pack(b"PK\5\6", 0, 0, len(local), len(local), pos - cd, cd, 0))
    _require(local and b"".join(out) == data, "noncanonical ZIP container")
    _require(data.count(b"PK\5\6") == 1 and not _tar_checksum_valid(data[:512]), "ambiguous ZIP container")
    return {} if len(b.findings) > before else members

def _read_targz(data: bytes, stem: str, loc: str, pats: Patterns, b: _Budget) -> dict[str, bytes]:
    _require(data.startswith(_GZIP), "sdist must be gzip-compressed")
    fname = stem.encode() + b"\0" if data[3:4] == b"\x08" else b""
    head = _GZIP + (b"\x08" if fname else b"\0") + data[4:8] + b"\x02\xff" + fname
    _require(data.startswith(head), "noncanonical gzip header")
    _require(b"PK\5\6" not in data, "ambiguous gzip container")
    tar, tail = _inflate(data[len(head):], b)
    _scan_raw(tar, loc, pats, b)
    _require(tail == struct.pack("<2I", zlib.crc32(tar), len(tar)), "gzip trailer mismatch or trailing data")
    members, fold_map, out, pos, before = {}, {}, [], 0, len(b.findings)
    while any(h := tar[pos:pos + 512]):
        raw_name, mode, size, mtime = h[:100].rstrip(b"\0"), h[100:108], h[124:136], h[136:148]
        _require(mode in _TAR_MODES and all(re.fullmatch(rb"[0-7]{11}\0", f) for f in (size, mtime)), "noncanonical tar header")
        raw = tar[pos + 512:pos + 512 + int(size[:11], 8)]
        new = bytearray(raw_name.ljust(100, b"\0") + mode + b"0000000\0" * 2 + size + mtime + b" " * 8 + b"0" + bytes(100)
                        + b"ustar\x0000" + bytes(247))
        new[148:156] = b"%06o\0 " % sum(new)
        members[_member(loc, raw_name, fold_map, pats, b)] = raw
        out += (new, raw, bytes(-len(raw) % 512)); pos += 512 + (len(raw) + 511) // 512 * 512
    body = b"".join(out)
    _require(members and tar == body + bytes(1024 + -(len(body) + 1024) % 10240), "noncanonical tar container")
    b.rem_bytes -= len(body)
    if b.rem_bytes < 0: raise OverflowError("uncompressed byte cap exceeded")
    return {} if len(b.findings) > before else members

def _read_container(data: bytes, path: Path, pats: Patterns, b: _Budget, binary: str = "") -> dict[str, bytes]:
    """Return the members of an exact container, scanning all but `binary` as text; any grammar error yields no members."""
    loc = path.name
    _scan_raw(data, loc, pats, b)
    try:
        if loc.endswith((".whl", ".zip")): members = _read_zip(data, loc, pats, b)
        else: members = _read_targz(data, loc.removesuffix(".gz"), loc, pats, b)
    except OverflowError as exc: b.add("cap-exceeded", loc, str(exc)); return {}
    except (ValueError, struct.error, zlib.error) as exc: b.add("undecodable-archive", loc, f"bad archive: {exc}"); return {}
    for name, raw in members.items(): (_scan_raw if name == binary else _scan_text)(raw, f"{loc}!{name}", pats, b)
    return members

def _valid_bin(raw: bytes, plat: str) -> bool:
    if plat.startswith("win") and len(raw) >= 64 and raw[:2] == b"MZ":
        off = struct.unpack_from("<I", raw, 60)[0]
        if off >= 64 and off + 6 <= len(raw) and raw[off:off + 4] == b"PE\x00\x00":
            m = struct.unpack_from("<H", raw, off + 4)[0]
            return m == (0xAA64 if "arm64" in plat else 0x8664 if "amd64" in plat else 0x014C if plat == "win32" else -1)
    if "linux" in plat and len(raw) >= 64 and raw[:4] == b"\x7fELF" and raw[4] == 2 and raw[5] in (1, 2):
        m = struct.unpack_from(("<" if raw[5] == 1 else ">") + "H", raw, 18)[0]
        return m == (183 if "aarch64" in plat else 62 if "x86_64" in plat else m)
    if plat.startswith("macosx_") and len(raw) >= 28:
        if raw[:4] == b"\xca\xfe\xba\xbe": return 1 <= struct.unpack_from(">I", raw, 4)[0] <= 16
        if raw[:4] == b"\xcf\xfa\xed\xfe":
            return struct.unpack_from("<I", raw, 4)[0] == (0x0100000C if "arm64" in plat else 0x01000007 if "x86_64" in plat else -1)
        return raw[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe")
    return False

def _check_inv(kind: str, members: set[str], expected: set[str] | None, loc: str, b: _Budget, *, plat_bin: bool = False) -> None:
    for suffix in (("/LICENSE",) if plat_bin else ("/_data/skills/goodfence/SKILL.md", "/LICENSE")):
        if not any(f"/{m}".endswith(suffix) for m in members): b.add("missing-resource", loc, f"{kind} missing {suffix.rsplit('/', 1)[-1]}")
    if expected is not None:
        for issue, paths in (("unexpected", members - expected), ("missing", expected - members)):
            for path in sorted(paths): b.add(f"inventory-{issue}", loc, f"{issue} {kind} member {path!r}")
def _check_metadata(meta: dict[str, bytes], path: str, version: str, loc: str, b: _Budget, *, wheel: bool) -> None:
    if set(meta) != {path}: return b.add("invalid-metadata", loc, f"expected one metadata member at {path!r}, found {sorted(meta)!r}")
    try:
        msg = email.message_from_string(meta[path].decode("utf-8"))
        if (msg.defects or len(msg.get_all("Metadata-Version", [])) > 1 or msg.get_all("Name") != ["goodfence"]
                or msg.get_all("Version") != [version]): raise ValueError("Name and Version must each appear once and match")
        if wheel and msg.get_all("Requires-Dist"): raise ValueError("wheel METADATA declares Requires-Dist")
    except ValueError as exc: b.add("invalid-metadata", f"{loc}!{path}", f"invalid release metadata: {exc}")
def _check_record(raw: bytes, record: str, digests: Digests, loc: str, b: _Budget) -> None:
    try:
        remaining = digests.copy()
        for name, checksum, size in csv.reader(io.StringIO(raw.decode("utf-8"), newline=""), strict=True):
            digest, length = remaining.pop(name)
            encoded = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
            if (checksum, size) != (("", "") if name == record else (f"sha256={encoded}", str(length))):
                raise ValueError(f"RECORD hash or size mismatch for {name!r}")
        if remaining or not raw: raise ValueError("missing wheel RECORD or incomplete member coverage")
    except (KeyError, ValueError, csv.Error) as exc: b.add("invalid-record", f"{loc}!{record}", str(exc))

def verify_artifacts(wheel: Path | None, sdist: Path | None, inventory: Path | None, denylist: Path | None,
                     scan_target: Path | None, *, platform_wheel: bool = False) -> list[dict[str, str]]:
    b, is_plat_bin = _Budget(), bool(platform_wheel and wheel is not None)
    pats = _load_denylist(denylist, b)
    inv = _load_inventory(inventory or DEFAULT_INVENTORY, b) if (inventory or sdist or (wheel and not is_plat_bin)) else None
    versions, normalized, w_pat = set(), {}, _PLAT_WHEEL if platform_wheel else _WHEEL_NAME
    for kind, artifact, pattern in (("wheel", wheel, w_pat), ("sdist", sdist, _SDIST_NAME)):
        if artifact is None: continue
        match = pattern.fullmatch(artifact.name)
        plat = match[3] if (match and kind == "wheel" and is_plat_bin) else ""
        if not match or (plat and not _PLATFORM.fullmatch(plat)):
            b.add("invalid-metadata", artifact.name, f"invalid goodfence {kind} release filename")
        version = match[1] if match else ""; versions.add(version)
        if (data := b.read_file(artifact)) is None: continue
        root = f"goodfence-{version}"
        if kind == "wheel":
            dist = f"{root}.dist-info"
            exp_bin = f"{root}.data/scripts/{'goodfence.exe' if plat.startswith('win') else 'goodfence'}" if is_plat_bin else ""
            members = _read_container(data, artifact, pats, b, exp_bin)
            digests = {m: (hashlib.sha256(raw).digest(), len(raw)) for m, raw in members.items()}
            meta = {m: raw for m, raw in members.items() if m.endswith(_WHEEL_META)}
            dirs = {m.split("/", 1)[0] for m in members if ".dist-info/" in m}
            if exp_bin in members and not _valid_bin(members[exp_bin], plat):
                b.add("invalid-binary", f"{artifact.name}!{exp_bin}", f"failed {plat} magic check")
            if dirs != {dist}: b.add("invalid-metadata", artifact.name, f"wheel must have a single {dist!r}, found {sorted(dirs)}")
            record, entry, wfile = f"{dist}/RECORD", f"{dist}/entry_points.txt", f"{dist}/WHEEL"
            ep, wraw = meta.pop(entry, None), meta.pop(wfile, None)
            if is_plat_bin:
                if ep is not None and (b"[console_scripts]" in ep or b"goodfence" in ep):
                    b.add("invalid-entry-points", f"{artifact.name}!{entry}", "platform wheel must not declare Python console shim")
                if exp_bin not in digests: b.add("missing-resource", artifact.name, f"platform wheel missing native binary {exp_bin!r}")
                try:
                    wm = email.message_from_string((wraw or b"").decode("utf-8"))
                    exp_tag = f"{match[2]}-none-{plat}" if match else ""
                    if wm.get("Root-Is-Purelib", "").lower() != "false" or (wm.get_all("Tag") or []) != [exp_tag]: raise ValueError
                except ValueError: b.add("invalid-metadata", f"{artifact.name}!{wfile}", "platform WHEEL tags or Root-Is-Purelib mismatch")
                allow = {exp_bin, f"{dist}/METADATA", wfile, record}
                for m in sorted(digests):
                    if m not in allow and not (m.startswith(f"{dist}/") and _PLAT_LIC.fullmatch(m.removeprefix(f"{dist}/"))):
                        b.add("inventory-unexpected", artifact.name, f"unexpected wheel member {m!r}")
            elif ep != b"[console_scripts]\ngoodfence = goodfence.cli:main\n":
                b.add("invalid-entry-points", f"{artifact.name}!{entry}", "expected the exact goodfence console entry point")
            _check_record(meta.pop(record, b""), record, digests, artifact.name, b)
            _check_metadata(meta, f"{dist}/METADATA", version, artifact.name, b, wheel=True)
            prefix = f"{dist}/"
        else:
            members = _read_container(data, artifact, pats, b)
            digests = {m: (hashlib.sha256(raw).digest(), len(raw)) for m, raw in members.items()}
            meta = {m: raw for m, raw in members.items() if m.count("/") == 1 and m.endswith(("/PKG-INFO", "/pyproject.toml"))}
            roots = {m.split("/", 1)[0] for m in members}
            if roots != {root} or root in digests: b.add("invalid-sdist-root", artifact.name, f"sdist must have a single root {root!r}")
            project_file = f"{root}/pyproject.toml"
            try:
                doc = tomllib.loads(meta.pop(project_file, b"").decode("utf-8"))
                proj, bsys, tool = doc.get("project"), doc.get("build-system"), doc.get("tool")
                bad_keys = not isinstance(proj, dict) or any(k in proj for k in ("dynamic", "gui-scripts", "entry-points",
                                                                                 "optional-dependencies"))
                exp_hatch = {"build": {"targets": {"wheel": {"packages": ["src/goodfence"]}, "sdist": {"include": [
                    "/src", "/tests", "/scripts", "/export", "/docs", "/README.md",
                    "/LICENSE", "/SECURITY.md", "/CONTRIBUTING.md", "/CHANGELOG.md", "/pyproject.toml"]}}}}
                if (bad_keys or bsys != {"requires": ["hatchling>=1.25"], "build-backend": "hatchling.build"}
                        or (proj.get("name"), proj.get("version"), proj.get("dependencies")) != ("goodfence", version, [])
                        or proj.get("scripts") != {"goodfence": "goodfence.cli:main"}
                        or not isinstance(tool, dict) or tool.get("hatch") != exp_hatch): raise ValueError
            except (ValueError, RecursionError):
                b.add("invalid-pyproject", f"{artifact.name}!{project_file}", "project or build-system metadata does not match")
            _check_metadata(meta, f"{root}/PKG-INFO", version, artifact.name, b, wheel=False)
            prefix = f"{root}/"
        normalized[kind] = {(m.replace(root, "goodfence-<VERSION>", 1) if m.startswith(prefix) else m): s for m, s in digests.items()}
        exp_inv = inv[kind] if inv is not None and not (kind == "wheel" and is_plat_bin and inventory is None) else None
        _check_inv(kind, set(normalized[kind]), exp_inv, artifact.name, b, plat_bin=(kind == "wheel" and is_plat_bin))
    if len(versions) > 1: b.add("invalid-metadata", "release pair", "wheel and sdist versions differ")
    if normalized.keys() == {"wheel", "sdist"}:
        wh, sh = normalized["wheel"], normalized["sdist"]
        shared = [(m, f"goodfence-<VERSION>/src/{m}") for m in wh if m.startswith("goodfence/")]
        shared += [(m, "goodfence-<VERSION>/LICENSE") for m in ("LICENSE", "goodfence-<VERSION>.dist-info/licenses/LICENSE") if m in wh]
        for name, counterpart in sorted(shared):
            if counterpart in sh and wh[name][0] != sh[counterpart][0]: b.add("artifact-mismatch", name, "SHA-256 digests differ")
    if scan_target is not None and (data := b.read_file(scan_target)) is not None:
        if scan_target.name.endswith((".whl", ".zip", ".tar.gz")): _read_container(data, scan_target, pats, b)
        else: _scan_text(data, scan_target.name, pats, b)
    return b.findings

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Clean-room export verifier (stdlib-only, -I -S safe)")
    for opt in ("--wheel", "--sdist", "--inventory", "--denylist"): ap.add_argument(opt, type=Path, default=None)
    ap.add_argument("--scan", "--path", dest="scan", type=Path, default=None)
    for opt in ("--platform-wheel", "--json"): ap.add_argument(opt, action="store_true")
    args = ap.parse_args(argv)
    if not (args.wheel or args.sdist or args.scan): ap.error("specify at least one of --wheel, --sdist, or --scan/--path")
    findings = verify_artifacts(args.wheel, args.sdist, args.inventory, args.denylist, args.scan, platform_wheel=args.platform_wheel)
    if args.json: print(json.dumps({"ok": not findings, "findings": findings}, indent=2))
    elif findings:
        print(f"EXPORT VERIFY FAIL: {len(findings)} finding(s)", file=sys.stderr)
        for f in findings[:50]: print(f"  [{f['kind']}] {ascii(f['location'])}: {ascii(f['detail'])}", file=sys.stderr)
    else: print("EXPORT VERIFY PASS: 0 findings")
    return 1 if findings else 0

if __name__ == "__main__": raise SystemExit(main())
