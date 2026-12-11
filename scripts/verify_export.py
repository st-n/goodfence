#!/usr/bin/env python3
"""Independent clean-room export verifier (stdlib-only, safe under `python3 -I -S`)."""
from __future__ import annotations
import argparse, base64, bz2, codecs, csv, email, gzip, hashlib, io, json, lzma, re, stat, sys, tarfile, tomllib, zipfile
from pathlib import Path

Patterns = list[tuple[str, re.Pattern[str]]]
Digests = dict[str, tuple[bytes, int]]

DEFAULT_INVENTORY = Path(__file__).resolve().parent.parent / "export" / "INVENTORY.txt"
_RAW_ASCII = bytes(c if 0x20 <= c < 0x7F or c in (9, 10, 13) else 0x20 for c in range(256))
FORBIDDEN = frozenset({".git", "__pycache__", ".pytest_cache", ".venv", ".DS_Store", ".env"})
MAX_DEPTH, MAX_BYTES, MAX_MEMBERS, MAX_RATIO = 3, 32 << 20, 4096, 100
_N = r"(?:0|[1-9][0-9]*)"
_VERSION = rf"(?:[1-9][0-9]*!)?{_N}(?:\.{_N})*(?:(?:a|b|rc){_N})?(?:\.post{_N})?(?:\.dev{_N})?(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?"
_WHEEL_NAME = re.compile(rf"goodfence-({_VERSION})-py3-none-any\.whl")
_SDIST_NAME = re.compile(rf"goodfence-({_VERSION})\.tar\.gz")
GZIP_MAGIC = b"\x1f\x8b"
_COMPRESSORS = {GZIP_MAGIC: gzip.open, b"BZh": bz2.open, b"\xfd7zXZ\x00": lzma.open}
DEFAULT_DENYLIST: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private-key", re.compile(r"-----BEGIN " r"(?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA)" r"[0-9A-Z]{16}\b")),
    ("gh-token", re.compile(r"\bgh[pousr]_" r"[A-Za-z0-9]{36,}\b")),
    ("api-key-sk", re.compile(r"\bsk-" r"[A-Za-z0-9_-]{24,}\b")),
    ("gcp-api-key", re.compile(r"\bAIza" r"[0-9A-Za-z_-]{35}\b")),
    ("abs-home-path", re.compile(
        r"(?<![A-Za-z0-9_.-])(?:/(?:home|Users)/" r"[A-Za-z0-9._-]+/|[A-Za-z]:\\Users\\" r"[A-Za-z0-9._-]+\\)"
    )),
)

class _Budget:
    def __init__(self) -> None:
        self.rem_bytes, self.rem_members, self.findings = MAX_BYTES, MAX_MEMBERS, []
    def add(self, kind: str, loc: str, detail: str) -> None:
        self.findings.append({"kind": kind, "location": loc, "detail": detail})
    def read_stream(self, fh: io.BufferedIOBase, loc: str, comp_size: int = 0, declared_size: int | None = None) -> bytes | None:
        limit = min(self.rem_bytes, max(1 << 20, comp_size * MAX_RATIO)) if comp_size > 0 else self.rem_bytes
        if declared_size is not None and declared_size > limit:
            self.add("cap-exceeded", loc, f"declared size exceeds cap ({declared_size} > {limit})")
            return None
        data = bytearray()
        while chunk := fh.read(min(65536, limit - len(data) + 1)):
            data.extend(chunk)
            self.rem_bytes = max(0, self.rem_bytes - len(chunk))
            if len(data) > limit:
                self.add("cap-exceeded", loc, f"uncompressed byte/ratio cap exceeded ({len(data)} > {limit})")
                return None
        return bytes(data)
    def read_file(self, path: Path) -> bytes | None:
        try:
            st = path.stat()
            if not stat.S_ISREG(st.st_mode):
                self.add("non-regular-entry", path.name, "input path is not a regular file")
                return None
            with path.open("rb") as fh:
                return self.read_stream(fh, path.name, declared_size=st.st_size)
        except OSError as exc:
            self.add("unreadable-input", path.name, f"cannot read input: {exc}")
            return None

def _load_denylist(path: Path | None, b: _Budget) -> Patterns:
    pats = list(DEFAULT_DENYLIST)
    if path is not None:
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                entry = line.strip()
                if entry and not entry.startswith("#"):
                    label = entry.removeprefix("re:").strip()
                    pattern = label if entry.startswith("re:") else re.escape(label)
                    pats.append((label, re.compile(pattern, re.IGNORECASE)))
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

def _scan_raw(data: bytes, loc: str, pats: Patterns, b: _Budget) -> None:
    text = data.translate(_RAW_ASCII).decode("ascii")
    for label, pat in pats:
        if pat.search(text):
            b.add("denylist-leak", f"{loc}!raw", f"matched `{label}`")

def _record_member(loc: str, name: str, fold_map: dict[str, str], pats: Patterns, b: _Budget) -> bool:
    mloc = f"{loc}!{name}"
    b.rem_members -= 1
    if b.rem_members < 0:
        b.add("cap-exceeded", mloc, "member cap exceeded")
        return False
    fold = name.lower()
    if fold_map.get(fold) == name:
        b.add("duplicate-entry", mloc, f"duplicate member `{name}`")
    elif fold in fold_map:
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

def _decompress(data: bytes, loc: str, pats: Patterns, b: _Budget) -> bytes | None:
    op = next(opener for magic, opener in _COMPRESSORS.items() if data.startswith(magic))
    _scan_raw(data, loc, pats, b)
    try:
        with op(io.BytesIO(data), "rb") as fh:
            return b.read_stream(fh, loc, comp_size=len(data))
    except Exception as exc:
        b.add("undecodable-archive", loc, f"decompression error: {exc}")
        return None

def _scan_bytes(data: bytes, loc: str, depth: int, pats: Patterns, b: _Budget) -> None:
    is_zip = data.startswith((b"PK\x03\x04", b"PK\x05\x06")) or (b"PK\x03\x04" in data[:65536] and zipfile.is_zipfile(io.BytesIO(data)))
    is_comp = data.startswith(tuple(_COMPRESSORS))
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
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        enc = "utf-32"
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        enc = "utf-16"
    else:
        enc = "utf-8-sig"
    try:
        text = data.decode(enc, errors="strict")
    except UnicodeDecodeError as exc:
        b.add("undecodable-text", loc, f"strict text decode failed: {exc}")
        text = data.decode("utf-8", errors="replace")
    for idx, line in enumerate(text.splitlines(), start=1):
        for label, pat in pats:
            if pat.search(line):
                b.add("denylist-leak", f"{loc}:{idx}", f"matched `{label}`")

def _scan_zip(data: bytes, loc: str, depth: int, pats: Patterns, b: _Budget, *,
              meta: dict[str, bytes] | None = None, digests: Digests | None = None) -> set[str]:
    _scan_raw(data, loc, pats, b)
    fold_map, dist_dirs = {}, set()
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            for info in zf.infolist():
                name, ftype = info.filename, (info.external_attr >> 16) & 0o170000
                if not _record_member(loc, name, fold_map, pats, b):
                    break
                if ".dist-info/" in name:
                    dist_dirs.add(name.split("/", 1)[0])
                if info.is_dir():
                    if ftype not in (0, stat.S_IFDIR) or info.file_size or info.compress_size:
                        b.add("non-regular-entry", f"{loc}!{name}", "invalid ZIP directory entry")
                    continue
                if ftype not in (0, stat.S_IFREG):
                    b.add("non-regular-entry", f"{loc}!{name}", f"non-regular ZIP entry mode={oct(ftype)}")
                    continue
                with zf.open(info, "r") as fh:
                    raw = b.read_stream(fh, f"{loc}!{name}", comp_size=max(info.compress_size, 1), declared_size=info.file_size)
                if raw is not None:
                    if meta is not None and name.endswith((".dist-info/METADATA", ".dist-info/RECORD", ".dist-info/entry_points.txt")):
                        meta[name] = raw
                    if digests is not None:
                        digests[name] = (hashlib.sha256(raw).digest(), len(raw))
                    _scan_bytes(raw, f"{loc}!{name}", depth, pats, b)
    except Exception as exc:
        b.add("undecodable-archive", loc, f"bad zip archive: {exc}")
    return dist_dirs

def _scan_tar(data: bytes, loc: str, depth: int, pats: Patterns, b: _Budget, *,
              meta: dict[str, bytes] | None = None, digests: Digests | None = None) -> set[str]:
    _scan_raw(data, loc, pats, b)
    roots, fold_map = set(), {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            while (ti := tf.next()) is not None:
                tf.members.clear()
                name = ti.name.removeprefix("./")
                roots.add(name.partition("/")[0])
                if not _record_member(loc, name, fold_map, pats, b):
                    break
                if ti.isdir():
                    continue
                if not ti.isreg():
                    b.add("non-regular-entry", f"{loc}!{name}", f"non-regular tar entry type={ti.type!r}")
                elif (fh := tf.extractfile(ti)) is None:
                    b.add("undecodable-archive", f"{loc}!{name}", "missing tar regular member stream")
                elif (raw := b.read_stream(fh, f"{loc}!{name}", declared_size=ti.size)) is not None:
                    if meta is not None and name.count("/") == 1 and name.endswith(("/PKG-INFO", "/pyproject.toml")):
                        meta[name] = raw
                    if digests is not None:
                        digests[name] = (hashlib.sha256(raw).digest(), len(raw))
                    _scan_bytes(raw, f"{loc}!{name}", depth, pats, b)
    except Exception as exc:
        b.add("undecodable-archive", loc, f"bad tar archive: {exc}")
    return roots

def _check_inv(kind: str, members: set[str], expected: set[str] | None, loc: str, b: _Budget) -> None:
    for suffix in ("/_data/skills/goodfence/SKILL.md", "/LICENSE"):
        if not any(f"/{m}".endswith(suffix) for m in members):
            b.add("missing-resource", loc, f"{kind} missing {suffix.rsplit('/', 1)[-1]}")
    if expected is not None:
        for issue, paths in (("unexpected", members - expected), ("missing", expected - members)):
            for path in sorted(paths):
                b.add(f"inventory-{issue}", loc, f"{issue} {kind} member {path!r}")

def _check_metadata(meta: dict[str, bytes], path: str, version: str, loc: str, b: _Budget, *, wheel: bool) -> None:
    if set(meta) != {path}:
        b.add("invalid-metadata", loc, f"expected one metadata member at {path!r}, found {sorted(meta)!r}")
        return
    try:
        msg = email.message_from_string(meta[path].decode("utf-8"))
        if (msg.defects or len(msg.get_all("Metadata-Version", [])) > 1
                or msg.get_all("Name") != ["goodfence"] or msg.get_all("Version") != [version]):
            raise ValueError("Name and Version must each appear once and match the artifact identity")
        if wheel and msg.get_all("Requires-Dist"):
            raise ValueError("wheel METADATA declares Requires-Dist")
    except ValueError as exc:
        b.add("invalid-metadata", f"{loc}!{path}", f"invalid release metadata: {exc}")

def _check_record(raw: bytes, record: str, digests: Digests, loc: str, b: _Budget) -> None:
    try:
        remaining = digests.copy()
        for name, checksum, size in csv.reader(io.StringIO(raw.decode("utf-8"), newline=""), strict=True):
            digest, length = remaining.pop(name)
            encoded = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
            expected = ("", "") if name == record else (f"sha256={encoded}", str(length))
            if (checksum, size) != expected:
                raise ValueError(f"RECORD hash or size mismatch for {name!r}")
        if remaining or not raw:
            raise ValueError("missing wheel RECORD or incomplete member coverage")
    except (KeyError, ValueError, csv.Error) as exc:
        b.add("invalid-record", f"{loc}!{record}", str(exc))

def verify_artifacts(
    wheel: Path | None, sdist: Path | None, inventory: Path | None, denylist: Path | None, scan_target: Path | None,
) -> list[dict[str, str]]:
    b = _Budget()
    pats = _load_denylist(denylist, b)
    inv = _load_inventory(inventory or DEFAULT_INVENTORY, b) if inventory or wheel or sdist else None
    versions = set()
    normalized: dict[str, Digests] = {}
    for kind, artifact, pattern in (("wheel", wheel, _WHEEL_NAME), ("sdist", sdist, _SDIST_NAME)):
        if artifact is None:
            continue
        match = pattern.fullmatch(artifact.name)
        version = match[1] if match else ""
        if not match:
            b.add("invalid-metadata", artifact.name, f"invalid goodfence {kind} release filename")
        versions.add(version)
        if (data := b.read_file(artifact)) is None:
            continue
        meta: dict[str, bytes] = {}
        digests: Digests = {}
        root = f"goodfence-{version}"
        if kind == "wheel":
            dist = f"{root}.dist-info"
            dirs = _scan_zip(data, artifact.name, 0, pats, b, meta=meta, digests=digests)
            if dirs != {dist}:
                b.add("invalid-metadata", artifact.name, f"wheel must have a single {dist!r}, found {sorted(dirs)}")
            record, entry = f"{dist}/RECORD", f"{dist}/entry_points.txt"
            if meta.pop(entry, None) != b"[console_scripts]\ngoodfence = goodfence.cli:main\n":
                b.add("invalid-entry-points", f"{artifact.name}!{entry}", "expected the exact goodfence console entry point")
            _check_record(meta.pop(record, b""), record, digests, artifact.name, b)
            _check_metadata(meta, f"{dist}/METADATA", version, artifact.name, b, wheel=True)
            prefix = f"{dist}/"
        else:
            if not data.startswith(GZIP_MAGIC):
                b.add("undecodable-archive", artifact.name, "sdist must be gzip-compressed")
                continue
            if (tar_bytes := _decompress(data, artifact.name, pats, b)) is None:
                continue
            roots = _scan_tar(tar_bytes, artifact.name, 0, pats, b, meta=meta, digests=digests)
            if roots != {root} or root in digests:
                b.add("invalid-sdist-root", artifact.name, f"sdist must have a single root {root!r}")
            project_file = f"{root}/pyproject.toml"
            try:
                doc = tomllib.loads(meta.pop(project_file, b"").decode("utf-8"))
                proj, bsys, tool = doc.get("project"), doc.get("build-system"), doc.get("tool")
                bad_keys = not isinstance(proj, dict) or any(
                    k in proj for k in ("dynamic", "gui-scripts", "entry-points", "optional-dependencies")
                )
                exp_hatch = {"build": {"targets": {"wheel": {"packages": ["src/goodfence"]}, "sdist": {"include": [
                    "/src", "/tests", "/scripts", "/export", "/docs", "/README.md",
                    "/LICENSE", "/SECURITY.md", "/CONTRIBUTING.md", "/CHANGELOG.md", "/pyproject.toml",
                ]}}}}
                if (bad_keys or bsys != {"requires": ["hatchling>=1.25"], "build-backend": "hatchling.build"}
                        or (proj.get("name"), proj.get("version"), proj.get("dependencies")) != ("goodfence", version, [])
                        or proj.get("scripts") != {"goodfence": "goodfence.cli:main"}
                        or not isinstance(tool, dict) or tool.get("hatch") != exp_hatch):
                    raise ValueError
            except (ValueError, RecursionError):
                b.add("invalid-pyproject", f"{artifact.name}!{project_file}", "project or build-system metadata does not match")
            _check_metadata(meta, f"{root}/PKG-INFO", version, artifact.name, b, wheel=False)
            prefix = f"{root}/"
        normalized[kind] = {
            (m.replace(root, "goodfence-<VERSION>", 1) if m.startswith(prefix) else m): signature
            for m, signature in digests.items()
        }
        _check_inv(kind, set(normalized[kind]), inv[kind] if inv is not None else None, artifact.name, b)
    if len(versions) > 1:
        b.add("invalid-metadata", "release pair", "wheel and sdist versions differ")
    if normalized.keys() == {"wheel", "sdist"}:
        wheel_hashes, sdist_hashes = normalized["wheel"], normalized["sdist"]
        shared = [(m, f"goodfence-<VERSION>/src/{m}") for m in wheel_hashes if m.startswith("goodfence/")]
        wheel_licenses = ("LICENSE", "goodfence-<VERSION>.dist-info/licenses/LICENSE")
        shared.extend((m, "goodfence-<VERSION>/LICENSE") for m in wheel_licenses if m in wheel_hashes)
        for name, counterpart in sorted(shared):
            if counterpart in sdist_hashes and wheel_hashes[name][0] != sdist_hashes[counterpart][0]:
                b.add("artifact-mismatch", name, "wheel and sdist SHA-256 digests differ")
    if scan_target is not None and (tdata := b.read_file(scan_target)) is not None:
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
    elif findings:
        print(f"EXPORT VERIFY FAIL: {len(findings)} finding(s)", file=sys.stderr)
        for f in findings[:50]:
            print(f"  [{f['kind']}] {ascii(f['location'])}: {ascii(f['detail'])}", file=sys.stderr)
    else:
        print("EXPORT VERIFY PASS: 0 findings")
    return 1 if findings else 0

if __name__ == "__main__":
    raise SystemExit(main())
