#!/usr/bin/env python3
"""Zero-failpoint gate (QA-M5-1), Authenticode verifier, platform wheel verifier, and companion -I -S launcher."""

from __future__ import annotations

import argparse, base64, codecs, csv, email, errno, hashlib, importlib.util, io, json, os, platform, re, stat, struct, subprocess, sys, tempfile, zlib
from pathlib import Path
from typing import Sequence

_N = r"(?:0|[1-9][0-9]*)"
_VERSION = (
    rf"(?:[1-9][0-9]*!)?{_N}(?:\.{_N})*(?:(?:a|b|rc){_N})?(?:\.post{_N})?(?:\.dev{_N})?"
    r"(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?"
)
_PLATFORM = re.compile(r"(?:manylinux\w*|musllinux\w*|linux_(?:x86_64|aarch64)|macosx_\d+_\d+_(?:arm64|x86_64|universal2)"
                       r"|win_amd64|win_arm64|win32)")
PLATFORM_WHEEL_RE = re.compile(
    rf"goodfence-({_VERSION})-(py3|cp3[0-9]+)-none-([a-z0-9_]+(?:\.[a-z0-9_]+)*)\.whl"
)
FORBIDDEN_SEGMENTS = frozenset({".git", "__pycache__", ".pytest_cache", ".venv", ".DS_Store", ".env"})
_RAW_ASCII = bytes(c if 0x20 <= c < 0x7F or c in (9, 10, 13) else 0x20 for c in range(256))
MAX_ZIP_BYTES, MAX_ZIP_MEMBERS, MAX_ZIP_RATIO = 32 << 20, 4096, 100
MAX_BINARY_BYTES = 256 << 20
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_UTF16_NON_ASCII_RE = re.compile(r"[^\x09\x0a\x0d\x20-\x7e]+")
_UTF32_BOMS = (codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)
_UTF16_BOMS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
_ZIP_LFH = struct.Struct("<4s5H3I2H")
_ZIP_CDH = struct.Struct("<4s6H3I5H2I")
_ZIP_EOCD = struct.Struct("<4s4H2IH")

NOTICES = ("LICENSE", "THIRD_PARTY_NOTICES.md", "COPYRIGHT-library.html")
_MODULE = Path(__file__).with_name("wheel_module.py").read_text(encoding="utf-8").encode()  # LF, however Git wrote it
PUBLISHER = "CN=Austin Speelman, O=Austin Speelman, L=Monroe, S=wa, C=US"
# `goodfence skills` prints this text, so every program holds it whole. It names the version without running the program.
_VERSION_MARK = re.compile(rb"goodfence ([0-9][0-9A-Za-z.+-]*)\nsha256 ")

FAILPOINT_MARKERS: tuple[str, ...] = (
    "GOODFENCE_FAILPOINTS_BUILD_ACTIVE",
    "GOODFENCE_FAILPOINT",
    "failpoints::",
    "goodfence_native::failpoints",
    "failpoint triggered",
    "failpoints.rs",
)
FAILPOINT_SYMBOL_RE = re.compile(r"(?:GOODFENCE_FAILPOINT|failpoints?(?:::|[._$\d]))", re.IGNORECASE)

HOSTILE_FAILPOINT_ENV: dict[str, str] = {
    "GOODFENCE_FAILPOINT": "1",
    "GOODFENCE_FAILPOINTS": "all=panic",
    "GOODFENCE_FAILPOINT_SPEC": (
        "version=panic,cli=panic,walk_enum=panic,walk_open=panic,walk_recheck=panic,sleep=sleep:5000"
    ),
}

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


def _load_companion_module():
    key = "_goodfence_native_companion"
    if key in sys.modules:
        return sys.modules[key]
    comp_path = Path(__file__).resolve().parent / "companion.py"
    spec = importlib.util.spec_from_file_location(key, comp_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {comp_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[key] = mod
    spec.loader.exec_module(mod)
    return mod


_companion = _load_companion_module()
CompanionIsolationError = _companion.CompanionIsolationError
CompanionSpec = _companion.CompanionSpec
_COMPANION_BOOTSTRAP = _companion._COMPANION_BOOTSTRAP
verify_companion_environment = _companion.verify_companion_environment
launch_verified_companion = _companion.launch_verified_companion


def versions_in(data: bytes) -> list[str]:
    return sorted({mark.decode("ascii") for mark in _VERSION_MARK.findall(data)})


def validate_native_binary_magic(data: bytes, expected_platform: str | None = None) -> str | None:
    """Validate strict ELF/PE(PE\\0\\0+COFF machine)/Mach-O headers and optional platform tag match."""
    plat = expected_platform.lower() if expected_platform else None
    if data.startswith(b"MZ"):
        if len(data) < 0x40:
            return "truncated PE DOS header"
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off < 0x40 or pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
            return "invalid PE header (missing PE\\0\\0 signature at e_lfanew)"
        machine = struct.unpack_from("<H", data, pe_off + 4)[0]
        if machine not in (0x8664, 0xAA64, 0x014C):
            return f"unsupported PE COFF machine 0x{machine:04x}"
        if plat is not None:
            if not plat.startswith("win"):
                return f"PE binary does not match non-Windows platform {expected_platform!r}"
            if "amd64" in plat and machine != 0x8664:
                return f"PE machine 0x{machine:04x} != 0x8664 for {expected_platform!r}"
            if "arm64" in plat and machine != 0xAA64:
                return f"PE machine 0x{machine:04x} != 0xAA64 for {expected_platform!r}"
            if plat == "win32" and machine != 0x014C:
                return f"PE machine 0x{machine:04x} != 0x014C for {expected_platform!r}"
        return None
    if data.startswith(b"\x7fELF"):
        if len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2) or (data[4] == 2 and len(data) < 64):
            return "truncated or malformed ELF header"
        endian = "<" if data[5] == 1 else ">"
        e_machine = struct.unpack_from(f"{endian}H", data, 18)[0]
        if plat is not None:
            if "linux" not in plat:
                return f"ELF binary does not match non-Linux platform {expected_platform!r}"
            if "x86_64" in plat and (data[4:6] != b"\2\1" or e_machine != 62):
                return f"ELF class/machine ({data[4]}, {e_machine}) != x86_64 for {expected_platform!r}"
            if "aarch64" in plat and (data[4:6] != b"\2\1" or e_machine != 183):
                return f"ELF class/machine ({data[4]}, {e_machine}) != aarch64 for {expected_platform!r}"
        return None
    if len(data) >= 28 and data[:4] in (
        b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
    ):
        if data[:4] == b"\xca\xfe\xba\xbe":
            nfat = struct.unpack_from(">I", data, 4)[0]
            if not (1 <= nfat <= 16):
                return f"invalid Mach-O fat header nfat_arch={nfat}"
        if plat is not None:
            if not plat.startswith("macosx_"):
                return f"Mach-O binary does not match non-macOS platform {expected_platform!r}"
            if "universal2" not in plat:
                if data[:4] != b"\xcf\xfa\xed\xfe":
                    return f"Mach-O file is not a 64-bit one for a single processor, as {expected_platform!r} needs"
                cpu = struct.unpack_from("<I", data, 4)[0]
                if "x86_64" in plat and cpu != 0x01000007:
                    return f"Mach-O cputype 0x{cpu:x} != x86_64 for {expected_platform!r}"
                if "arm64" in plat and cpu != 0x0100000C:
                    return f"Mach-O cputype 0x{cpu:x} != arm64 for {expected_platform!r}"
        return None
    return "file does not contain valid ELF, PE (PE\\0\\0), or Mach-O headers"


def is_native_binary_magic(data: bytes, expected_platform: str | None = None) -> bool:
    return validate_native_binary_magic(data, expected_platform) is None


def _plat_matches_host(plat_tag: str) -> bool:
    plat = plat_tag.lower()
    mach = platform.machine().lower()
    if sys.platform == "win32":
        if not plat.startswith("win"):
            return False
        return ("arm64" in plat) == ("arm" in mach or "aarch64" in mach)
    if sys.platform == "darwin":
        if not plat.startswith("macosx_"):
            return False
        return "universal2" in plat or (("arm64" in plat) == ("arm" in mach or "aarch64" in mach))
    if sys.platform.startswith("linux"):
        if "linux" not in plat:
            return False
        return ("aarch64" in plat) == (mach in ("aarch64", "arm64"))
    return False


def _parse_canonical_zip(data: bytes) -> list[tuple[bytes, int, int, int, int, int, bytes]]:
    """Parse strictly canonical ZIP framing: contiguous LFHs from 0, 1:1 CDHs, exact EOCD, zero bit-3/extras/trailing."""
    pos, size_total, local = 0, len(data), []
    while data[pos : pos + 4] == b"PK\x03\x04":
        if pos + 30 > size_total:
            raise ValueError("truncated ZIP local file header")
        _, ver, flags, method, mtime, mdate, crc, csize, usize, nlen, elen = _ZIP_LFH.unpack_from(data, pos)
        if flags != 0:
            raise ValueError(f"forbidden ZIP general-purpose flags 0x{flags:04x}")
        if elen != 0 or method not in (0, 8):
            raise ValueError("noncanonical ZIP local header (extra field or method)")
        start, end = pos + 30 + nlen, pos + 30 + nlen + csize
        if end > size_total:
            raise ValueError("truncated ZIP member payload")
        raw_name = data[pos + 30 : start]
        local.append((pos, (ver, flags, method, mtime, mdate, crc, csize, usize, raw_name), data[start:end]))
        pos = end
    if not local:
        raise ValueError("missing or prepended noncanonical data before ZIP local headers")
    cd_start, entries = pos, []
    for loff, meta, body in local:
        if data[pos : pos + 4] != b"PK\x01\x02" or pos + 46 > size_total:
            raise ValueError("unreferenced/interleaved ZIP local header or truncated central directory")
        _, _made, ver, flags, method, mtime, mdate, crc, csize, usize, nlen, elen, clen, disk, iattr, eattr, cd_loff = (
            _ZIP_CDH.unpack_from(data, pos)
        )
        cd_name = data[pos + 46 : pos + 46 + nlen]
        if elen or clen or disk or iattr or cd_loff != loff or (ver, flags, method, mtime, mdate, crc, csize, usize, cd_name) != meta:
            raise ValueError("ZIP local/central directory mismatch or forbidden extra/comment")
        entries.append((cd_name, method, crc, csize, usize, eattr, body))
        pos += 46 + nlen
    cd_size = pos - cd_start
    if pos + 22 != size_total or data[pos : pos + 4] != b"PK\x05\x06":
        raise ValueError("noncanonical ZIP EOCD or trailing bytes")
    _, disk, cd_disk, n_disk, n_tot, e_cd_size, e_cd_off, cmt_len = _ZIP_EOCD.unpack_from(data, pos)
    if (disk, cd_disk, n_disk, n_tot, e_cd_size, e_cd_off, cmt_len) != (0, 0, len(local), len(local), cd_size, cd_start, 0):
        raise ValueError("noncanonical ZIP EOCD fields or comment")
    if data.count(b"PK\x05\x06") != 1:
        raise ValueError("ambiguous duplicate ZIP EOCD signature")
    return entries


def _inflate_zip_entry(
    method: int, body: bytes, crc: int, usize: int, rem_bytes: list[int]
) -> tuple[bytes | None, str | None]:
    limit = min(rem_bytes[0], max(1 << 20, max(len(body), 1) * MAX_ZIP_RATIO))
    if usize > limit:
        return None, f"declared size exceeds cap ({usize} > {limit})"
    if method == 0:
        if len(body) != usize:
            raise ValueError("stored ZIP size mismatch")
        out = body
    else:
        dec = zlib.decompressobj(-zlib.MAX_WBITS)
        out = dec.decompress(body, limit + 1)
        if len(out) > limit:
            rem_bytes[0] = max(0, rem_bytes[0] - len(out))
            return None, f"uncompressed byte/ratio cap exceeded ({len(out)} > {limit})"
        if not dec.eof or dec.unused_data:
            raise ValueError("truncated or trailing DEFLATE stream")
    rem_bytes[0] = max(0, rem_bytes[0] - len(out))
    if len(out) != usize or zlib.crc32(out) != crc:
        raise ValueError("ZIP member size or CRC mismatch")
    return out, None


def _is_reparse_point(st: os.stat_result) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _open_regular_fd(path: Path) -> tuple[int, os.stat_result]:
    """Open input once with O_NOFOLLOW|O_CLOEXEC, fstat the handle, and require a regular file."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    flags = (os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0)
             | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))
    lst: os.stat_result | None = None
    if not nofollow:
        lst = os.lstat(path)
        if not stat.S_ISREG(lst.st_mode) or _is_reparse_point(lst):
            raise ValueError("input is non-regular or symlink")
    fd = os.open(os.fspath(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or _is_reparse_point(st):
            raise ValueError("input is not a regular file")
        # Only Windows gets here with an lstat result. st_ctime has another meaning in each call there, so it is left out.
        if lst is not None and (
            not os.path.samestat(lst, st)
            or lst.st_size != st.st_size
            or lst.st_mtime_ns != st.st_mtime_ns
        ):
            raise ValueError("input changed between lstat and open")
        return fd, st
    except Exception:
        os.close(fd)
        raise


def _stage_private_file(td: str, name: str, data: bytes, mode: int = 0o600) -> Path:
    """Create a fresh private staged copy with O_EXCL and exact mode (0600 before optional chmod)."""
    staged = Path(td) / name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    sfd = os.open(os.fspath(staged), flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(sfd, 0o600)
        with os.fdopen(sfd, "wb", closefd=True) as fh:
            sfd = -1
            fh.write(data)
            fh.flush()
        if os.name == "posix" and mode != 0o600:
            staged.chmod(mode)
    finally:
        if sfd >= 0:
            os.close(sfd)
    return staged


def _read_regular_file_capped(path: Path, max_bytes: int) -> tuple[bytes | None, str | None, str | None]:
    """Open path once without following symlinks, fstat regular file, and read under max_bytes."""
    try:
        fd, st = _open_regular_fd(path)
    except OSError as exc:
        kind = "non-regular" if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)) else "unreadable"
        return None, kind, (f"refusing symlink input: {exc}" if kind == "non-regular" else str(exc))
    except ValueError as exc:
        return None, "non-regular", str(exc)
    try:
        if st.st_size > max_bytes:
            return None, "cap-exceeded", f"file size {st.st_size} exceeds {max_bytes}"
        buf = bytearray()
        with os.fdopen(fd, "rb", closefd=True) as fh:
            fd = -1
            while chunk := fh.read(min(65536, max_bytes - len(buf) + 1)):
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    return None, "cap-exceeded", f"file read exceeded cap ({len(buf)} > {max_bytes})"
        return bytes(buf), None, None
    except OSError as exc:
        return None, "unreadable", str(exc)
    finally:
        if fd >= 0:
            os.close(fd)


def _sha256_file(path: Path) -> str:
    fd, _ = _open_regular_fd(path)
    h = hashlib.sha256()
    with os.fdopen(fd, "rb", closefd=True) as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _extract_elf_symbols(data: bytes) -> list[str]:
    """Pure-Python ELF32/ELF64 .symtab and .dynsym symbol extractor (zero external tool dependency)."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return []
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return []
    endian = "<" if ei_data == 1 else ">"
    symbols: list[str] = []
    try:
        if ei_class == 2:  # ELF64
            e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", data, 58)
            sh_fmt = f"{endian}IIQQQQIIQQ"
            sym_fmt, sym_size = f"{endian}IBBHQQ", 24
        else:  # ELF32
            e_shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
            e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", data, 46)
            sh_fmt = f"{endian}IIIIIIIIII"
            sym_fmt, sym_size = f"{endian}IIIBBH", 16
        if e_shoff == 0 or e_shnum == 0 or e_shentsize < struct.calcsize(sh_fmt):
            return []
        sections = []
        for idx in range(min(e_shnum, 4096)):
            off = e_shoff + idx * e_shentsize
            if off + struct.calcsize(sh_fmt) > len(data):
                break
            sections.append(struct.unpack_from(sh_fmt, data, off))
        for sh in sections:
            sh_type, sh_offset, sh_size, sh_link, sh_entsize = sh[1], sh[4], sh[5], sh[6], sh[9]
            if sh_type not in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
                continue
            if sh_link >= len(sections):
                continue
            str_sh = sections[sh_link]
            str_off, str_size = str_sh[4], str_sh[5]
            strtab = data[str_off : str_off + str_size]
            step = sh_entsize if sh_entsize >= sym_size else sym_size
            end = min(len(data), sh_offset + sh_size)
            for pos in range(sh_offset, end - sym_size + 1, step):
                st_name = struct.unpack_from(sym_fmt, data, pos)[0]
                if 0 < st_name < len(strtab):
                    nul = strtab.find(b"\x00", st_name)
                    raw_name = strtab[st_name : nul if nul != -1 else len(strtab)]
                    if raw_name:
                        symbols.append(raw_name.decode("utf-8", errors="replace"))
    except struct.error:
        return symbols
    return symbols


def _extract_pe_symbols(data: bytes) -> list[str]:
    """Pure-Python PE/COFF section & COFF symbol table name extractor."""
    if len(data) < 64 or data[:2] != b"MZ":
        return []
    symbols: list[str] = []
    try:
        pe_off = struct.unpack_from("<I", data, 60)[0]
        if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
            return []
        _, num_sections, _, sym_off, num_syms, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
        sec_base = pe_off + 24 + opt_size
        for i in range(min(num_sections, 256)):
            off = sec_base + i * 40
            if off + 8 <= len(data):
                name = data[off : off + 8].rstrip(b"\x00").decode("utf-8", errors="replace")
                if name:
                    symbols.append(name)
        if sym_off and num_syms and sym_off + num_syms * 18 <= len(data):
            strtab_off = sym_off + num_syms * 18
            strtab = data[strtab_off:]
            idx = 0
            while idx < min(num_syms, 65536):
                ent = sym_off + idx * 18
                short_name = data[ent : ent + 8]
                aux_count = data[ent + 17]
                zeros, str_idx = struct.unpack_from("<II", short_name, 0)
                if zeros == 0 and 4 <= str_idx < len(strtab):
                    nul = strtab.find(b"\x00", str_idx)
                    raw_name = strtab[str_idx : nul if nul != -1 else len(strtab)]
                else:
                    raw_name = short_name.rstrip(b"\x00")
                if raw_name:
                    symbols.append(raw_name.decode("utf-8", errors="replace"))
                idx += 1 + aux_count
    except struct.error:
        return symbols
    return symbols


def _scan_binary_failpoints_bytes(
    data: bytes, loc_name: str, expected_platform: str | None = None
) -> list[dict[str, str]]:
    """Static symbol-table + ASCII/UTF-16LE/UTF-16BE string scan for failpoint markers (`QA-M5-1`)."""
    findings: list[dict[str, str]] = []
    magic_err = validate_native_binary_magic(data, expected_platform)
    if magic_err is not None:
        findings.append({"kind": "invalid-binary", "location": loc_name, "detail": magic_err})
    for marker in FAILPOINT_MARKERS:
        if any(marker.encode(enc) in data for enc in ("ascii", "utf-16-le", "utf-16-be")):
            findings.append({"kind": "failpoint-string", "location": loc_name,
                             "detail": f"release binary contains forbidden failpoint marker {marker!r}"})
    symbols = _extract_elf_symbols(data) + _extract_pe_symbols(data)
    for sym in sorted({sym for sym in symbols if FAILPOINT_SYMBOL_RE.search(sym)})[:20]:
        findings.append({"kind": "failpoint-symbol", "location": loc_name,
                         "detail": f"release binary exposes forbidden failpoint symbol {sym!r}"})
    return findings


def scan_binary_failpoints(binary_path: Path, *, expected_platform: str | None = None) -> list[dict[str, str]]:
    """Static symbol-table + ASCII/UTF-16LE/UTF-16BE string scan for failpoint markers (`QA-M5-1`)."""
    data, err_kind, err_detail = _read_regular_file_capped(binary_path, MAX_BINARY_BYTES)
    if data is None:
        kind = "cap-exceeded" if err_kind == "cap-exceeded" else "invalid-binary"
        return [{"kind": kind, "location": str(binary_path), "detail": err_detail or "unreadable binary"}]
    return _scan_binary_failpoints_bytes(data, binary_path.name, expected_platform)


def _runtime_probe(binary: Path, timeout: float) -> list[dict[str, str]]:
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("GOODFENCE_FAILPOINT", "GIT_"))}
    clean.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    hostile = {**clean, **HOSTILE_FAILPOINT_ENV, "GOODFENCE_FAILPOINT": "lease_recheck=abort"}
    # The test build also understands the SPEC syntax and the panic action.
    hostile["GOODFENCE_FAILPOINT_SPEC"] += ",lease_recheck=panic"

    def run(cmd, env):
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout, check=False)

    findings = []
    try:
        with tempfile.TemporaryDirectory(prefix="gf_probe_") as td:
            root = Path(td) / "repo"
            root.mkdir(mode=0o700)
            lease = Path(td) / "lease.toml"
            lease.write_text("schema=1\nbase='HEAD'\nallow_globs=['**']\n", encoding="utf-8")
            (root / "probe").write_bytes(b"probe\n")
            for args in (["init", "-q", "--template="], ["add", "probe"],
                         ["-c", "user.name=Probe", "-c", "user.email=probe@example.invalid", "commit", "-qm", "probe"]):
                result = run(["git", "-C", str(root), *args], clean)
                if result.returncode:
                    raise ValueError(f"probe repository setup failed: {result.stderr}")
            if os.name == "posix":
                (root / ".git").chmod(0o700)
            scan = ["lease-check", "--root", str(root), "--lease", str(lease), "--format", "json", "--no-cache"]
            for args in (["--version"], scan):
                cmd = [str(binary), *args]
                baseline = run(cmd, clean)
                if baseline.returncode or not baseline.stdout.strip():
                    raise ValueError(f"clean {args[0]} failed rc={baseline.returncode}: {baseline.stderr}")
                if args == scan:
                    doc = json.loads(baseline.stdout)
                    if not isinstance(doc, dict) or doc.get("ok") is not True or doc.get("opens_count") != 1 or doc.get("touched") != []:
                        raise ValueError("unexpected lease-check receipt")
                trial = run(cmd, hostile)
                if (trial.returncode, trial.stdout, trial.stderr) != (0, baseline.stdout, baseline.stderr):
                    findings.append({"kind": "failpoint-env-active", "location": binary.name,
                                     "detail": f"failpoint environment altered {args[0]} rc={trial.returncode}"})
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        findings.append({"kind": "failpoint-runtime", "location": binary.name, "detail": str(exc)})
    return findings


def verify_zero_failpoints(
    binary_path: Path,
    *,
    check_runtime: bool = True,
    timeout_s: float = 10.0,
    expected_platform: str | None = None,
    expected_sha256: str | None = None,
    check_failpoints: bool = True,
    require_signature: bool = False,
    verify_signer_cmd: Sequence[str] | None = None,
    expected_subject: str | None = None,
    expected_thumbprint: str | None = None,
    denylist_path: Path | None = None,
) -> list[dict[str, str]]:
    """Bind signature, static checks and execution to a single private copy."""
    loc = str(binary_path)
    data, err_kind, err_detail = _read_regular_file_capped(binary_path, MAX_BINARY_BYTES)
    if data is None:
        kind = "cap-exceeded" if err_kind == "cap-exceeded" else "invalid-binary"
        return [{"kind": kind, "location": loc, "detail": err_detail or "unreadable binary"}]
    digest = hashlib.sha256(data).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256.lower():
        return [{"kind": "binary-digest-mismatch", "location": loc, "detail": f"binary SHA-256 {digest} != expected {expected_sha256}"}]
    with tempfile.TemporaryDirectory(prefix="gf_binary_") as td:
        bin_name = "goodfence.exe" if os.name == "nt" or data.startswith(b"MZ") else "goodfence"
        binary = _stage_private_file(td, bin_name, data, mode=0o500)
        findings = _scan_binary_failpoints_bytes(data, binary_path.name, expected_platform) if check_failpoints else []
        pats = _load_denylist(denylist_path, findings)
        _scan_raw_denylist(data, binary_path.name, pats, findings)
        runtime = check_runtime and check_failpoints and not any(f["kind"] == "invalid-binary" for f in findings)
        signed = require_signature or verify_signer_cmd is not None or (runtime and expected_sha256 is None and sys.platform == "win32")
        if signed:
            errors = verify_authenticode(binary, verify_cmd=verify_signer_cmd, expected_subject=expected_subject,
                                         expected_thumbprint=expected_thumbprint, _data=data)
            if errors:
                return findings + errors
        if runtime:
            if expected_sha256 is None and not (signed and sys.platform == "win32"):
                findings.append({"kind": "unauthenticated-binary", "location": loc, "detail": "runtime requires --expected-sha256"})
            else:
                findings.extend(_runtime_probe(binary, timeout_s))
        return findings


_PS_AUTHENTICODE_SCRIPT = (
    "$ErrorActionPreference = 'Stop'; "
    "$target = $env:GOODFENCE_AUTH_TARGET; "
    "if ([string]::IsNullOrEmpty($target)) { throw 'missing target' }; "
    "$item = Get-Item -LiteralPath $target -Force; "
    "if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'symlink refused' }; "
    "$s = Get-AuthenticodeSignature -LiteralPath $target; "
    "$tsValid = $false; "
    "if ($s.Status -eq 'Valid' -and $null -ne $s.TimeStamperCertificate) { "
    "$ekuOk = $false; "
    "foreach ($ext in $s.TimeStamperCertificate.Extensions) { "
    "if ($ext -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) { "
    "foreach ($oid in $ext.EnhancedKeyUsages) { if ($oid.Value -eq '1.3.6.1.5.5.7.3.8') { $ekuOk = $true } } } }; "
    "$chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain; "
    "$chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag; "
    "$chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online; "
    "$tsValid = [bool]($ekuOk -and $chain.Build($s.TimeStamperCertificate)) }; "
    "@{ status = [string]$s.Status; "
    "signer_subject = if ($s.SignerCertificate) { [string]$s.SignerCertificate.Subject } else { '' }; "
    "thumbprint = if ($s.SignerCertificate) { [string]$s.SignerCertificate.Thumbprint } else { '' }; "
    "timestamp_valid = $tsValid } | ConvertTo-Json -Compress"
)


def _parse_dn(dn: str) -> list[tuple[str, str]] | None:
    """Parse X.500/RFC 4514 Distinguished Name into exact (ATTR_UPPER, value) RDN pairs."""
    if not dn or not dn.strip():
        return None
    parts, buf, in_quotes, escaped = [], [], False, False
    for ch in dn:
        if escaped:
            buf.append(ch); escaped = False
        elif ch == "\\" and not in_quotes:
            escaped = True
        elif ch == '"':
            in_quotes = not in_quotes
        elif ch == "," and not in_quotes:
            parts.append("".join(buf)); buf = []
        else:
            buf.append(ch)
    if escaped or in_quotes:
        return None
    parts.append("".join(buf))
    rdns: list[tuple[str, str]] = []
    for raw in parts:
        seg = raw.strip()
        if not seg or "=" not in seg:
            return None
        key, val = seg.split("=", 1)
        k, v = key.strip().upper(), val.strip()
        if not k or not v:
            return None
        rdns.append((k, v))
    return rdns or None


def _subject_matches(subject: str, expected_subject: str) -> bool:
    """A whole expected name must match as a whole, since an additional part names somebody else. One part checks that part."""
    subj_rdns, exp = _parse_dn(subject), expected_subject.strip()
    exp_rdns = [("CN", exp)] if exp and "=" not in exp else _parse_dn(exp)
    if not subj_rdns or not exp_rdns:
        return False
    if len(exp_rdns) > 1:
        return subj_rdns == exp_rdns
    return [rdn for rdn in subj_rdns if rdn[0] == exp_rdns[0][0]] == exp_rdns


def verify_authenticode(
    binary_path: Path,
    *,
    verify_cmd: Sequence[str] | None = None,
    expected_subject: str | None = None,
    expected_thumbprint: str | None = None,
    require_timestamp: bool = True,
    _data: bytes | None = None,
) -> list[dict[str, str]]:
    """Verify Authenticode signature + RFC 3161 timestamp against a private 0600 copy of authenticated bytes."""
    findings: list[dict[str, str]] = []
    if _data is None:
        data, _, err_detail = _read_regular_file_capped(binary_path, MAX_BINARY_BYTES)
        if data is None:
            return [{"kind": "invalid-signature", "location": str(binary_path),
                     "detail": f"artifact invalid or symlink: {err_detail}"}]
    else:
        data = _data

    if verify_cmd is None and sys.platform != "win32":
        return [{
            "kind": "missing-signature-verifier",
            "location": binary_path.name,
            "detail": "Authenticode verification requires Windows or an explicit --verify-sign-cmd hook",
        }]

    suffix = binary_path.suffix.lower() if re.fullmatch(r"\.[a-z0-9]{1,8}", binary_path.suffix.lower()) else ""
    if not suffix and (os.name == "nt" or data.startswith(b"MZ")):
        suffix = ".exe"
    with tempfile.TemporaryDirectory(prefix="gf_auth_") as td:
        staged = _stage_private_file(td, f"artifact{suffix}", data, mode=0o600)
        staged_str = str(staged)
        env = {**os.environ, "GOODFENCE_AUTH_TARGET": staged_str}
        if verify_cmd is not None:
            cmd = [arg.replace("{artifact}", staged_str) for arg in verify_cmd]
            if not any(staged_str in arg for arg in cmd):
                cmd.append(staged_str)
        else:
            # NEVER pass staged path as a positional arg after PowerShell -Command!
            cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_AUTHENTICODE_SCRIPT]
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return [{"kind": "invalid-signature", "location": binary_path.name,
                 "detail": f"signature verifier exited {proc.returncode}: {(proc.stderr or proc.stdout).strip()}"}]

    out = proc.stdout.strip()
    try:
        doc = json.loads(out)
    except json.JSONDecodeError:
        return [{"kind": "invalid-signature", "location": binary_path.name,
                 "detail": f"signature verifier did not return structured JSON metadata: {out[:160]!r}"}]

    if not isinstance(doc, dict) or doc.get("status") != "Valid":
        findings.append({"kind": "invalid-signature", "location": binary_path.name,
                         "detail": f"signature status is not Valid: {doc.get('status')!r}"})
    subject = str(doc.get("signer_subject") or "")
    thumbprint = str(doc.get("thumbprint") or "").replace(":", "").replace(" ", "").strip().lower()
    if expected_subject is not None and not _subject_matches(subject, expected_subject):
        findings.append({"kind": "wrong-signer", "location": binary_path.name,
                         "detail": f"signer subject {subject!r} does not match expected {expected_subject!r}"})
    if expected_thumbprint is not None:
        exp_tp = expected_thumbprint.replace(":", "").replace(" ", "").strip().lower()
        if not thumbprint or thumbprint != exp_tp:
            findings.append({"kind": "wrong-signer", "location": binary_path.name,
                             "detail": f"signer thumbprint {thumbprint!r} != expected {expected_thumbprint!r}"})
    if require_timestamp and doc.get("timestamp_valid") is not True:
        findings.append({"kind": "missing-timestamp", "location": binary_path.name,
                         "detail": "RFC 3161 timestamp missing or invalid"})
    return findings


def _load_denylist(denylist_path: Path | None, findings: list[dict[str, str]] | None = None) -> list[tuple[str, re.Pattern[str]]]:
    pats = list(DEFAULT_DENYLIST)
    if denylist_path is None:
        return pats
    raw, _, err_detail = _read_regular_file_capped(denylist_path, MAX_ZIP_BYTES)
    if raw is None:
        detail = f"failed to load denylist: {err_detail}"
        if findings is None:
            raise ValueError(detail)
        findings.append({"kind": "invalid-denylist", "location": str(denylist_path), "detail": detail})
        return pats
    try:
        for line in raw.decode("utf-8").splitlines():
            entry = line.strip()
            if entry and not entry.startswith("#"):
                label = entry.removeprefix("re:").strip()
                pat = label if entry.startswith("re:") else re.escape(label)
                pats.append((label, re.compile(pat, re.IGNORECASE)))
    except (UnicodeDecodeError, re.error) as exc:
        detail = f"failed to parse denylist: {exc}"
        if findings is None:
            raise ValueError(detail) from exc
        findings.append({"kind": "invalid-denylist", "location": str(denylist_path), "detail": detail})
    return pats


def _scan_raw_denylist(
    data: bytes, loc: str, pats: Sequence[tuple[str, re.Pattern[str]]], findings: list[dict[str, str]]
) -> None:
    """Scan the full capped buffer as raw ASCII/UTF-8 plus UTF-16LE/BE at offsets 0 and 1."""
    if not data or not pats:
        return
    matched: set[str] = set()

    def scan_view(view_name: str, texts: tuple[str, ...]) -> None:
        suffix = "" if view_name == "raw" else f" ({view_name})"
        for label, pat in pats:
            if label not in matched and any(pat.search(t) for t in texts):
                matched.add(label)
                findings.append({"kind": "denylist-leak", "location": loc, "detail": f"matched `{label}`{suffix}"})

    scan_view("raw", (data.translate(_RAW_ASCII).decode("ascii"), data.decode("utf-8", errors="replace")))
    if len(matched) == len(pats):
        return
    for enc in ("utf-16-le", "utf-16-be"):
        for align in (0, 1):
            end = len(data) - ((len(data) - align) % 2)
            if end > align:
                raw_u16 = data[align:end].decode(enc, errors="replace")
                scan_view(f"{enc}@{align}", (_UTF16_NON_ASCII_RE.sub(" ", raw_u16), raw_u16))
                if len(matched) == len(pats):
                    return


def _noncanonical_member_reason(name: str, is_dir: bool) -> str | None:
    if not name or "\x00" in name or "\\" in name or name.startswith("/") or "//" in name:
        return "unsafe separator, leading slash, empty, or NUL"
    if _DRIVE_PREFIX_RE.match(name):
        return "drive prefix"
    body = name[:-1] if is_dir and name.endswith("/") else name
    for part in body.split("/"):
        if not part or part in (".", "..") or _DRIVE_PREFIX_RE.match(part) or part.endswith((".", " ")):
            return f"noncanonical component {part!r}"
    return None


def _scan_text_member(
    data: bytes, loc: str, pats: Sequence[tuple[str, re.Pattern[str]]], findings: list[dict[str, str]]
) -> None:
    has_u32 = data.startswith(_UTF32_BOMS)
    has_u16 = not has_u32 and data.startswith(_UTF16_BOMS)
    if not (has_u32 or has_u16) and b"\x00" in data:
        findings.append({"kind": "undecodable-text", "location": loc, "detail": "NUL byte in non-BOM text member"})
    enc = "utf-32" if has_u32 else ("utf-16" if has_u16 else "utf-8-sig")
    try:
        text = data.decode(enc, errors="strict")
    except UnicodeDecodeError as exc:
        findings.append({"kind": "undecodable-text", "location": loc, "detail": f"strict text decode failed: {exc}"})
        text = data.decode("utf-8", errors="replace")
    if (has_u32 or has_u16) and "\x00" in text:
        findings.append({"kind": "undecodable-text", "location": loc, "detail": "NUL character in text member"})
    matched: set[str] = set()
    for label, pat in pats:
        if pat.search(text):
            matched.add(label)
            findings.append({"kind": "denylist-leak", "location": loc, "detail": f"matched `{label}`"})
    rem = [p for p in pats if p[0] not in matched]
    if rem:
        _scan_raw_denylist(data, loc, rem, findings)


def _verify_record_bytes(raw_record: bytes, record_name: str, digests: dict[str, tuple[bytes, int]], loc: str) -> list[dict[str, str]]:
    if not raw_record:
        return [{"kind": "invalid-record", "location": f"{loc}!{record_name}", "detail": "missing RECORD"}]
    try:
        remaining = digests.copy()
        for row in csv.reader(io.StringIO(raw_record.decode("utf-8"), newline=""), strict=True):
            if len(row) != 3:
                raise ValueError(f"malformed RECORD row: {row!r}")
            name, checksum, size = row
            digest, length = remaining.pop(name)
            encoded = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
            expected = ("", "") if name == record_name else (f"sha256={encoded}", str(length))
            if (checksum, size) != expected:
                raise ValueError(f"RECORD hash or size mismatch for {name!r}")
        if remaining:
            raise ValueError(f"unrecorded wheel members: {sorted(remaining)!r}")
    except (KeyError, ValueError, UnicodeDecodeError, csv.Error) as exc:
        return [{"kind": "invalid-record", "location": f"{loc}!{record_name}", "detail": str(exc)}]
    return []


def verify_platform_wheel(
    wheel_path: Path, *, expected_binary_sha256: str | None = None, required_notices: Sequence[str] = ("LICENSE",),
    check_zero_failpoints: bool = True,
    check_failpoint_runtime: bool | None = None, verify_signer_cmd: Sequence[str] | None = None,
    expected_subject: str | None = None, expected_thumbprint: str | None = None,
    require_signature: bool | None = None, allow_unsigned_dev: bool = False,
    require_timestamp: bool = True, denylist_path: Path | None = None,
) -> list[dict[str, str]]:
    """Verify a `maturin bindings="bin"` platform wheel (RECORD, native binary, the one module, failpoints, signer)."""
    findings: list[dict[str, str]] = []
    loc = wheel_path.name
    match = PLATFORM_WHEEL_RE.fullmatch(loc)
    parts = match.group(3).split(".") if match else []
    if not match or len(parts) != 1 or not _PLATFORM.fullmatch(parts[0]):
        return [{"kind": "invalid-metadata", "location": loc,
                 "detail": f"invalid platform wheel filename (expected goodfence-<ver>-(py3|cp3X)-none-<platform>.whl): {loc!r}"}]

    version, py_tag, plat_tag = match.group(1), match.group(2), match.group(3)
    expected_tag = f"{py_tag}-none-{plat_tag}"
    dist_dir = f"goodfence-{version}.dist-info"
    expected_bin_name = "goodfence.exe" if plat_tag.startswith("win") else "goodfence"
    expected_bin_member = f"goodfence-{version}.data/scripts/{expected_bin_name}"

    raw_wheel, err_kind, err_detail = _read_regular_file_capped(wheel_path, MAX_ZIP_BYTES)
    if raw_wheel is None:
        kind = "cap-exceeded" if err_kind == "cap-exceeded" else "non-regular-entry"
        return [{"kind": kind, "location": loc, "detail": err_detail or "unreadable wheel"}]
    pats = _load_denylist(denylist_path, findings)
    _scan_raw_denylist(raw_wheel, f"{loc}!raw", pats, findings)
    if check_zero_failpoints:
        for marker in FAILPOINT_MARKERS:
            if any(marker.encode(enc) in raw_wheel for enc in ("ascii", "utf-16-le", "utf-16-be")):
                findings.append({"kind": "failpoint-string", "location": f"{loc}!raw",
                                 "detail": f"wheel raw bytes contain forbidden failpoint marker {marker!r}"})

    digests: dict[str, tuple[bytes, int]] = {}
    members: dict[str, bytes] = {}
    fold_map: dict[str, str] = {}
    dist_dirs: set[str] = set()
    rem_bytes, rem_members = [MAX_ZIP_BYTES], MAX_ZIP_MEMBERS

    try:
        for raw_name_b, method, crc, csize, usize, eattr, body in _parse_canonical_zip(raw_wheel):
            name = raw_name_b.decode("latin-1")
            mloc = f"{loc}!{name}"
            rem_members -= 1
            if rem_members < 0:
                findings.append({"kind": "cap-exceeded", "location": mloc, "detail": "member cap exceeded"})
                break
            fold = name.lower()
            if fold_map.get(fold) == name:
                findings.append({"kind": "duplicate-entry", "location": mloc, "detail": f"duplicate member {name!r}"})
            elif fold in fold_map:
                findings.append({"kind": "case-collision", "location": mloc, "detail": f"collides with {fold_map[fold]!r}"})
            fold_map[fold] = name
            if (nc_reason := _noncanonical_member_reason(name, name.endswith("/"))) is not None:
                findings.append({"kind": "forbidden-artifact", "location": mloc, "detail": f"noncanonical path {name!r}: {nc_reason}"})
            for part in (p for p in name.replace("\\", "/").split("/") if p):
                if part in FORBIDDEN_SEGMENTS or part.startswith(("._", ".env.")):
                    findings.append({"kind": "forbidden-artifact", "location": mloc, "detail": f"forbidden segment {part!r}"})
            if ".dist-info/" in name:
                dist_dirs.add(name.split("/", 1)[0])
            if name.endswith("/") or eattr != (0o100755 if name == expected_bin_member else 0o100644) << 16:
                findings.append({"kind": "non-regular-entry", "location": mloc, "detail": f"folder, or not the mode that we write: {eattr:#x}"})
                continue
            data, cap_err = _inflate_zip_entry(method, body, crc, usize, rem_bytes)
            if cap_err is not None or data is None:
                findings.append({"kind": "cap-exceeded", "location": mloc, "detail": cap_err or "cap exceeded"})
                continue
            digests[name] = (hashlib.sha256(data).digest(), len(data))
            members[name] = data
            (_scan_raw_denylist if name == expected_bin_member else _scan_text_member)(data, mloc, pats, findings)
    except (ValueError, struct.error, zlib.error) as exc:
        findings.append({"kind": "undecodable-archive", "location": loc, "detail": f"bad zip: {exc}"})
        return findings

    if dist_dirs != {dist_dir}:
        findings.append({"kind": "invalid-metadata", "location": loc, "detail": f"expected single {dist_dir!r}, got {sorted(dist_dirs)}"})
    record_name = f"{dist_dir}/RECORD"
    findings.extend(_verify_record_bytes(members.get(record_name, b""), record_name, digests, loc))

    meta_name = f"{dist_dir}/METADATA"
    if meta_name not in members:
        findings.append({"kind": "invalid-metadata", "location": loc, "detail": "missing METADATA"})
    else:
        try:
            msg = email.message_from_string(members[meta_name].decode("utf-8"))
            if msg.defects or msg.get_all("Name") != ["goodfence"] or msg.get_all("Version") != [version]:
                raise ValueError("Name/Version mismatch")
            if msg.get_all("Requires-Dist"):
                raise ValueError("platform wheel must declare zero Requires-Dist")
        except (ValueError, UnicodeDecodeError) as exc:
            findings.append({"kind": "invalid-metadata", "location": f"{loc}!{meta_name}", "detail": str(exc)})

    wheel_meta_name = f"{dist_dir}/WHEEL"
    if wheel_meta_name not in members:
        findings.append({"kind": "invalid-metadata", "location": loc, "detail": "missing WHEEL"})
    else:
        try:
            wmsg = email.message_from_string(members[wheel_meta_name].decode("utf-8"))
            if wmsg.get("Root-Is-Purelib", "").lower() != "false":
                findings.append({"kind": "invalid-metadata", "location": f"{loc}!{wheel_meta_name}", "detail": "Root-Is-Purelib must be false"})
            if (wmsg.get_all("Tag") or []) != [expected_tag]:
                findings.append({"kind": "invalid-metadata", "location": f"{loc}!{wheel_meta_name}", "detail": f"expected exact Tag: {expected_tag}"})
        except UnicodeDecodeError as exc:
            findings.append({"kind": "invalid-metadata", "location": f"{loc}!{wheel_meta_name}", "detail": str(exc)})

    ep_name = f"{dist_dir}/entry_points.txt"
    if ep_name in members:
        ep_text = members[ep_name].decode("utf-8", errors="replace")
        if "[console_scripts]" in ep_text or re.search(r"^\s*goodfence\s*=", ep_text, re.M):
            findings.append({"kind": "invalid-entry-points", "location": f"{loc}!{ep_name}",
                             "detail": "platform wheel must not declare Python console_scripts shims"})

    notices = {f"{dist_dir}/licenses/{name}" for name in required_notices}
    if members.get("goodfence.py") != _MODULE:
        findings.append({"kind": "unexpected-module", "location": loc, "detail": "goodfence.py is not the module that only starts the program"})
    allowed_members = {expected_bin_member, "goodfence.py", f"{dist_dir}/METADATA", f"{dist_dir}/WHEEL", f"{dist_dir}/RECORD", *notices}
    for extra in sorted(set(members) - allowed_members):
        findings.append({"kind": "unexpected-member", "location": f"{loc}!{extra}",
                         "detail": f"unexpected member in native platform wheel: {extra!r}"})
    for missing in sorted(n for n in notices if not members.get(n)):
        findings.append({"kind": "missing-resource", "location": loc, "detail": f"missing or empty {missing.rsplit('/', 1)[1]}"})
    if expected_bin_member not in members:
        findings.append({"kind": "missing-binary", "location": loc, "detail": f"missing native binary {expected_bin_member!r}"})
        return findings

    bin_bytes = members[expected_bin_member]
    magic_err = validate_native_binary_magic(bin_bytes, plat_tag)
    if magic_err is not None:
        findings.append({"kind": "invalid-binary", "location": f"{loc}!{expected_bin_member}", "detail": magic_err})
    if (carried := versions_in(bin_bytes)) and carried != [version]:
        findings.append({"kind": "wrong-version", "location": f"{loc}!{expected_bin_member}", "detail": f"program carries {carried}"})
    actual_bin_sha = hashlib.sha256(bin_bytes).hexdigest()
    if expected_binary_sha256 is not None and actual_bin_sha != expected_binary_sha256.lower():
        findings.append({"kind": "binary-digest-mismatch", "location": f"{loc}!{expected_bin_member}",
                         "detail": f"embedded binary sha256 {actual_bin_sha} != expected {expected_binary_sha256.lower()}"})

    eff_require_sig = require_signature if require_signature is not None else (plat_tag.startswith("win") and not allow_unsigned_dev)
    eff_runtime = check_failpoint_runtime if check_failpoint_runtime is not None else _plat_matches_host(plat_tag)

    if check_zero_failpoints or eff_require_sig or verify_signer_cmd is not None:
        with tempfile.TemporaryDirectory(prefix="gf_wheel_verify_") as td:
            extracted_bin = _stage_private_file(
                td, expected_bin_name, bin_bytes, mode=0o600 if expected_bin_name.endswith(".exe") else 0o500
            )
            # Authenticate BEFORE executing!
            if eff_require_sig or verify_signer_cmd is not None:
                findings.extend(verify_authenticode(
                    extracted_bin, verify_cmd=verify_signer_cmd, expected_subject=expected_subject,
                    expected_thumbprint=expected_thumbprint, require_timestamp=require_timestamp, _data=bin_bytes,
                ))
            if check_zero_failpoints:
                # Never execute a binary that failed any integrity/magic/digest/signature check!
                findings.extend(_scan_binary_failpoints_bytes(bin_bytes, expected_bin_name, plat_tag))
                if eff_runtime and not findings:
                    if expected_binary_sha256 is None and not (eff_require_sig or verify_signer_cmd is not None):
                        findings.append({"kind": "unauthenticated-binary", "location": loc, "detail": "runtime requires a pin or signature"})
                    else:
                        findings.extend(_runtime_probe(extracted_bin, 10.0))
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify Goodfence native binary zero-failpoint gate and platform wheel")
    ap.add_argument("--binary", type=Path, default=None)
    ap.add_argument("--wheel", type=Path, default=None)
    ap.add_argument("--expected-binary-sha256", "--expected-sha256", default=None)
    ap.add_argument("--check-failpoints", action=argparse.BooleanOptionalAction, default=True)
    runtime = ap.add_mutually_exclusive_group()
    runtime.add_argument("--no-runtime", action="store_true")
    runtime.add_argument("--runtime-env-noop", action="store_true")
    ap.add_argument("--verify-sign-cmd", nargs="+", default=None)
    ap.add_argument("--expected-subject", default=PUBLISHER)
    ap.add_argument("--expected-thumbprint", default=None)
    ap.add_argument("--require-signature", action="store_true")
    ap.add_argument("--allow-unsigned-dev", action="store_true")
    ap.add_argument("--denylist", type=Path, default=None)
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)
    if not args.binary and not args.wheel:
        ap.error("specify --binary and/or --wheel")

    findings: list[dict[str, str]] = []
    if args.runtime_env_noop and not args.check_failpoints:
        ap.error("--runtime-env-noop requires --check-failpoints")
    if args.binary is not None:
        findings.extend(verify_zero_failpoints(
            args.binary, check_runtime=not args.no_runtime, expected_sha256=args.expected_binary_sha256,
            check_failpoints=args.check_failpoints, require_signature=args.require_signature,
            verify_signer_cmd=args.verify_sign_cmd, expected_subject=args.expected_subject,
            expected_thumbprint=args.expected_thumbprint, denylist_path=args.denylist,
        ))
    if args.wheel is not None:
        findings.extend(verify_platform_wheel(
            args.wheel, expected_binary_sha256=args.expected_binary_sha256, required_notices=NOTICES,
            check_zero_failpoints=args.check_failpoints,
            check_failpoint_runtime=(False if args.no_runtime else None), verify_signer_cmd=args.verify_sign_cmd,
            expected_subject=args.expected_subject, expected_thumbprint=args.expected_thumbprint,
            require_signature=(True if args.require_signature else None), allow_unsigned_dev=args.allow_unsigned_dev,
            denylist_path=args.denylist,
        ))

    if args.as_json:
        print(json.dumps({"ok": not findings, "findings": findings}, indent=2, sort_keys=True))
    elif findings:
        print(f"NATIVE VERIFY FAIL: {len(findings)} finding(s)", file=sys.stderr)
        for f in findings:
            print(f"  [{f['kind']}] {f['location']}: {f['detail']}", file=sys.stderr)
    else:
        print("NATIVE VERIFY PASS: 0 findings")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
