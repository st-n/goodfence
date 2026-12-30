#!/usr/bin/env python3
"""Accept or refuse the native part of a release, as it lies in the files that will be published.

A release has a fixed list: these file names and no others, one line per file in the checksum lists that the build jobs
wrote, and in each archive one program and three notices. An archive must be, byte for byte, what our packer writes for
its contents; so nothing can lie beside them, and there is no list of tricks to look for. Each program must be a 64-bit
program for its system, carry the version of the release, contain no failpoints and no private paths, and on Windows be
signed by the publisher. The signature can only be judged on Windows, so the check fails elsewhere unless it is given a
verifier.

With --program it checks one program that a build job has just made. On Windows that one is not signed yet.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import struct
import sys
import tarfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

MAX_BYTES = 64 << 20
_GZIP_HEAD = b"\x1f\x8b\x08\0\0\0\0\0\x02\xff"  # no name, no date


class Refused(Exception):
    """The folder does not hold a release that may be published."""


@dataclass(frozen=True)
class Program:
    platform: str
    triple: str
    name: str
    data: bytes
    notices: dict[str, bytes]

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def load(name: str):
    """Load a sibling script. `python3 -I` leaves this folder out of sys.path, and PyPI has a module `packaging`."""
    key = f"goodfence_{name}"
    if key not in sys.modules:
        spec = importlib.util.spec_from_file_location(key, Path(__file__).with_name(f"{name}.py"))
        module = importlib.util.module_from_spec(spec)
        sys.modules[key] = module
        spec.loader.exec_module(module)
    return sys.modules[key]


NOTICES = load("verify_native").NOTICES


def _read(path: Path) -> bytes:
    data, _, detail = load("verify_native")._read_regular_file_capped(path, MAX_BYTES)
    if data is None:
        raise Refused(f"{path.name}: {detail}")
    return data


def _inflate(data: bytes, wbits: int) -> bytes:
    unpack = zlib.decompressobj(wbits)
    out = unpack.decompress(data, MAX_BYTES)
    if not unpack.eof or unpack.unused_data:
        raise ValueError("compressed data that is cut off, too large or followed by more")
    return out


def pack_tar(top: str, files: dict[str, bytes], epoch: int, folder: bool = True) -> bytes:
    """Return the tar file, not yet compressed, that release.yml packs from these files. `folder`: with an entry for `top`."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in [*([("", b"")] if folder else []), *sorted(files.items())]:
            info = tarfile.TarInfo(f"{top}/{name}")
            info.type, info.size, info.mtime = tarfile.REGTYPE if name else tarfile.DIRTYPE, len(data), epoch
            info.mode = 0o755 if name in ("", "goodfence") else 0o644
            tf.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def pack_gzip(raw: bytes) -> bytes:
    """Return the bytes that release.yml writes, with every Python: `gzip.compress` has another header before 3.13."""
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, compresslevel=9, mtime=0) as packed:
        packed.write(raw)
    return out.getvalue()


def pack_zip(files: dict[str, bytes], streams: dict[str, bytes]) -> bytes:
    """Return the zip file that release.yml packs from these files. The compressed streams come from the zip in question."""
    native, out, central = load("verify_native"), b"", b""
    for name, data in sorted(files.items()):
        # version 2.0, deflate, 1980-01-01, no extra field; in the directory also: Unix, plain file, rw-r--r--
        fields = (20, 0, 8, 0, 33, zlib.crc32(data), len(streams[name]), len(data), len(name), 0)
        central += native._ZIP_CDH.pack(b"PK\1\2", 0x314, *fields, 0, 0, 0, 0o100644 << 16, len(out)) + name.encode()
        out += native._ZIP_LFH.pack(b"PK\3\4", *fields) + name.encode() + streams[name]
    return out + central + native._ZIP_EOCD.pack(b"PK\5\6", 0, 0, len(files), len(files), len(central), len(out), 0)


def read_archive(archive: str, data: bytes, names: Sequence[str]) -> dict[str, bytes]:
    """Read each file where our packer puts it, pack the files again and compare every byte."""
    files, streams = {}, {}
    try:
        if archive.endswith(".zip"):
            pos = 0
            for name in sorted(names):
                start = pos + 30 + len(name)
                pos = start + struct.unpack_from("<I", data, pos + 18)[0]
                streams[name] = data[start:pos]
                files[name] = _inflate(streams[name], -zlib.MAX_WBITS)
            same = pack_zip(files, streams) == data
        else:
            raw, pos = _inflate(data, zlib.MAX_WBITS | 16), 512
            for name in sorted(names):
                size = int(raw[pos + 124:pos + 135], 8)
                files[name] = raw[pos + 512:pos + 512 + size]
                pos += 512 + -(-size // 512) * 512
            top = archive.removesuffix(".tar.gz")
            same = data.startswith(_GZIP_HEAD) and pack_tar(top, files, int(raw[136:147], 8)) == raw
    except (ValueError, OverflowError, struct.error, zlib.error):
        same = False
    if not same:
        raise Refused(f"{archive}: not the archive that we pack from {', '.join(sorted(names))}")
    return files


def read_programs(folder: Path, version: str) -> tuple[list[Program], dict[str, str]]:
    """Read the release out of a folder that holds exactly its files. Return the programs and the digest of each file."""
    targets = load("build_native").RELEASE_TARGETS
    archives = {p: f"goodfence-{version}-{p}" + (".zip" if p.startswith("win") else ".tar.gz") for p in targets}
    unix = sorted(name for name in archives.values() if name.endswith(".tar.gz"))
    # Each build job writes a list for its archive; a published release has one list for the three.
    joined = (folder / "SHA256SUMS-native.txt").exists()
    lists = {"SHA256SUMS-native.txt": unix} if joined else {f"{name}.sha256": [name] for name in unix}
    lists["SHA256SUMS-win.txt"] = sorted([archives["win-x64"], "goodfence.exe", *NOTICES])
    listed = [name for names in lists.values() for name in names]
    wanted, present = {*lists, *listed}, {path.name for path in folder.iterdir()}
    if wanted != present:
        raise Refused(f"missing: {', '.join(sorted(wanted - present)) or '-'}; not expected: {', '.join(sorted(present - wanted)) or '-'}")
    files = {name: _read(folder / name) for name in sorted(wanted)}
    digests = {name: hashlib.sha256(files[name]).hexdigest() for name in listed}
    for name, names in lists.items():
        if files[name] != "".join(f"{digests[n]}  {n}\n" for n in names).encode("ascii"):
            raise Refused(f"{name}: not exactly the checksums of {', '.join(names)}")
    programs = []
    for platform, triple in targets.items():
        program = "goodfence.exe" if platform.startswith("win") else "goodfence"
        members = read_archive(archives[platform], files[archives[platform]], (program, *NOTICES))
        if platform.startswith("win"):
            for name, data in members.items():
                if files[name] != data:
                    raise Refused(f"{name}: differs from the one in {archives[platform]}")
        programs.append(Program(platform, triple, program, members.pop(program), members))
    for name in NOTICES:
        texts = {p.notices[name] for p in programs}
        # The library notice belongs to the compiler of each system; the other two are ours and the same everywhere.
        if b"" in texts or (name != "COPYRIGHT-library.html" and len(texts) != 1):
            raise Refused(f"{name}: empty, or not the same in every archive")
    return programs, digests


def _is_program(data: bytes, platform: str) -> bool:
    """Tell a 64-bit program from a library, an object file or a file for several processors. The processor is judged elsewhere."""
    if len(data) < 64:
        return False
    if platform.startswith("linux"):
        return data[:7] == b"\x7fELF\2\1\1" and data[16:18] in (b"\2\0", b"\3\0")
    if platform.startswith("macos"):
        return data[:4] == b"\xcf\xfa\xed\xfe" and data[12:16] == b"\2\0\0\0"
    head = data[int.from_bytes(data[60:64], "little"):][:26]
    return len(head) == 26 and head[23] & 0x20 == 0 and head[22] & 2 == 2 and head[24:] == b"\x0b\2"


def find_faults(program: Program, version: str, verify_sign_cmd: Sequence[str] | None = None, *, signed: bool = True) -> list[str]:
    """Return what is wrong with one program. `signed` asks a Windows program for the publisher's signature."""
    native = load("verify_native")
    tag = load("build_native").default_platform_tag(program.triple)
    signed = signed and program.platform.startswith("win")
    with native.tempfile.TemporaryDirectory(prefix="gf_release_") as folder:
        path = native._stage_private_file(folder, program.name, program.data)
        faults = native.verify_zero_failpoints(
            path, check_runtime=native._plat_matches_host(tag), timeout_s=60.0, expected_platform=tag,
            expected_sha256=program.sha256, require_signature=signed, verify_signer_cmd=verify_sign_cmd if signed else None,
            expected_subject=native.PUBLISHER if signed else None)
    if not _is_program(program.data, program.platform):
        faults.append({"kind": "invalid-binary", "detail": f"not a 64-bit program for {program.platform}"})
    found = native.versions_in(program.data)
    if found != [version]:
        faults.append({"kind": "wrong-version", "detail": f"program carries version {', '.join(found) or 'unknown'}, expected {version}"})
    return [f"{program.platform}: [{fault['kind']}] {fault['detail']}" for fault in faults]


def accept(folder: Path, version: str, verify_sign_cmd: Sequence[str] | None = None) -> tuple[list[Program], dict[str, str]]:
    """Return the programs and the digest of every published file, or raise Refused with all faults."""
    programs, digests = read_programs(folder, version)
    faults = [fault for program in programs for fault in find_faults(program, version, verify_sign_cmd)]
    if faults:
        raise Refused("; ".join(faults))
    return programs, digests


def accept_build(path: Path, platform: str, sha256: str, version: str) -> None:
    """Check a program that was just built, before it goes into an archive or to the signing job."""
    program = Program(platform, load("build_native").RELEASE_TARGETS[platform], path.name, _read(path), {})
    if program.sha256 != sha256:
        raise Refused(f"{path.name}: SHA-256 {program.sha256} is not the expected {sha256}")
    if faults := find_faults(program, version, signed=False):
        raise Refused("; ".join(faults))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    what = ap.add_mutually_exclusive_group(required=True)
    what.add_argument("--folder", type=Path, help="exactly the native files of a release")
    what.add_argument("--program", type=Path, help="one program that was just built; needs --platform and --sha256")
    ap.add_argument("--version", required=True)
    ap.add_argument("--digests-out", type=Path, help="with --folder: new file for the digests of what was accepted")
    ap.add_argument("--programs-out", type=Path, help="with --folder: new file for the digests of what each wheel gets from its archive")
    ap.add_argument("--verify-sign-cmd", type=json.loads, default=None, help="JSON list; replaces the check by Windows")
    ap.add_argument("--platform", choices=sorted(load("build_native").RELEASE_TARGETS))
    ap.add_argument("--sha256")
    args = ap.parse_args()
    if args.program and not (args.platform and args.sha256) or args.folder and not args.digests_out:
        ap.error("--program needs --platform and --sha256; --folder needs --digests-out")
    try:
        if args.program:
            accept_build(args.program, args.platform, args.sha256, args.version)
            print(f"accepted: {args.program.name} for {args.platform}, version {args.version}, not signed")
            return 0
        programs, digests = accept(args.folder, args.version, args.verify_sign_cmd)
    except Refused as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1
    with args.digests_out.open("x", encoding="ascii", newline="\n") as out:
        out.writelines(f"{digest}  {name}\n" for name, digest in sorted(digests.items()))
    if args.programs_out:  # the other files of a wheel come from the commit, and scripts/verify_export.py compares them with it
        with args.programs_out.open("x", encoding="ascii", newline="\n") as out:
            for program in programs:
                tag, library = load("build_native").default_platform_tag(program.triple), program.notices["COPYRIGHT-library.html"]
                out.write(f"{program.sha256}  {tag}/{program.name}\n{hashlib.sha256(library).hexdigest()}  {tag}/COPYRIGHT-library.html\n")
    print(f"accepted: {len(digests)} files of version {args.version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
