"""Only the exact files of a release may be published or put into a wheel: one planted fault per case."""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import textwrap
import zipfile
import zlib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
NATIVE_DIR = REPO_ROOT / "packaging" / "native"


def _load_native(name: str):
    spec = importlib.util.spec_from_file_location(f"_release_acceptance_{name}", NATIVE_DIR / f"{name}.py")
    sys.modules[spec.name] = module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


VERSION = "0.12.0"
SYSTEMS = ("linux-x64", "linux-arm64", "macos-arm64", "win-x64")
wheels = _load_native("wheels")
release = wheels.release
native = release.load("verify_native")


def _windows_header(dlls: list[str], delayed: list[str] = [], tables: int = 16, address: int = 0x2000, room: int | None = None, cut: int | None = None,
                    kind: int = 0x22, flags: int = 0x8160, relocations: int = 12, text: int = 0x60000020) -> bytes:
    """The start of a Windows program. Its second section, at `address` and with `room`, holds its two lists of DLLs.

    `cut`: what follows this many bytes of the second section is a third one, next to it in memory and elsewhere in the file."""
    lists = {1: (20, 12, dlls), 13: (32, 4, delayed)}
    body = bytearray(sum(size * (len(names) + 1) for size, _, names in lists.values()))
    folders, entry = bytearray(16 * 8), 0
    struct.pack_into("<2I", folders, 5 * 8, 0x1000, relocations)
    for index, (size, name_at, names) in lists.items():
        if names:
            struct.pack_into("<2I", folders, index * 8, 0x2000 + entry, size * (len(names) + 1))
        for name in names:
            struct.pack_into("<I", body, entry + name_at, 0x2000 + len(body))
            body += name.encode("ascii") + b"\0"
            entry += size
        entry += size
    first, rest = bytes(body[:cut]), b"" if cut is None else bytes(body[cut:])
    optional = struct.pack("<H68xH36xI", 0x20B, flags, tables) + folders + bytes(8)
    head = (b"MZ" + bytes(58) + struct.pack("<I", 128)).ljust(128, b"\0") + b"PE\0\0" + struct.pack("<2H3I2H", 0x8664, 3, 0, 0, 0, len(optional), kind)
    sections = [(b".text", 0x100, 0x1000, 0x100, 0x200, text), (b".rdata", len(first), address, len(first) if room is None else room, 0x300, 0x40000040),
                (b".more", len(rest), address + len(first), len(rest), 0x380 + len(first), 0x40000040)]
    start = (head + optional + b"".join(struct.pack("<8s4I12xI", *section) for section in sections)).ljust(0x300, b"\0")
    return start + first + (bytes(0x80) + rest if rest else b"")


def _program(system: str, version: str = VERSION) -> bytes:
    """The header of a 64-bit program for the system, and the text that names the version."""
    if system.startswith("linux"):
        header = b"\x7fELF\2\1\1" + bytes(9) + struct.pack("<2H", 3, 62 if system == "linux-x64" else 183) + bytes(44)
    elif system == "macos-arm64":
        header = struct.pack("<4I", 0xFEEDFACF, 0x0100000C, 0, 2) + bytes(48)
    else:
        header = _windows_header(["KERNEL32.dll"])
    return header + f"goodfence {version}\nsha256 ".encode()


def _archive_name(system: str) -> str:
    return f"goodfence-{VERSION}-{system}" + (".zip" if system == "win-x64" else ".tar.gz")


def _members(system: str) -> dict[str, bytes]:
    return {"goodfence.exe" if system == "win-x64" else "goodfence": _program(system), "LICENSE": (REPO_ROOT / "LICENSE").read_bytes(),
            "THIRD_PARTY_NOTICES.md": (REPO_ROOT / "docs" / "THIRD_PARTY_NOTICES.md").read_bytes(), "COPYRIGHT-library.html": f"library of {system}\n".encode()}


def _write_release(folder: Path, changed: dict[str, dict[str, bytes]] | None = None) -> Path:
    """Write the files that the build jobs hand over: archives, loose Windows files and matching checksum files."""
    folder.mkdir()
    for system in SYSTEMS:
        members = {**_members(system), **(changed or {}).get(system, {})}
        name = _archive_name(system)
        if system == "win-x64":
            for member, data in members.items():
                (folder / member).write_bytes(data)
            streams = {member: _deflate(data) for member, data in members.items()}
            (folder / name).write_bytes(release.pack_zip(members, streams))
        else:
            raw = release.pack_tar(name.removesuffix(".tar.gz"), members, 1_700_000_000)
            (folder / name).write_bytes(release.pack_gzip(raw))
    _write_lists(folder)
    return folder


def _deflate(data: bytes) -> bytes:
    pack = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
    return pack.compress(data) + pack.flush()


def _write_lists(folder: Path) -> None:
    """Write checksum lists that are right for whatever lies in the folder now."""
    names = [p.name for p in folder.iterdir() if not p.name.endswith(".sha256") and not p.name.startswith("SHA256SUMS")]
    unix = [_archive_name(system) for system in SYSTEMS[:3]]
    for listing, listed in {"SHA256SUMS-win.txt": sorted(set(names) - set(unix)), **{f"{name}.sha256": [name] for name in unix}}.items():
        (folder / listing).write_bytes("".join(f"{_sha256((folder / n).read_bytes())}  {n}\n" for n in listed).encode())


def _signer(tmp_path: Path, **answer: object) -> list[str]:
    """Stands in for Windows, which alone can judge a signature. trials.yml asks the real one."""
    valid = {"status": "Valid", "signer_subject": native.PUBLISHER, "timestamp_valid": True}
    script = tmp_path / "signer.py"
    script.write_text(f"import json\nprint(json.dumps({({**valid, **answer})!r}))\n", encoding="utf-8")
    return [sys.executable, str(script), "{artifact}"]


@pytest.fixture
def make_release(tmp_path, monkeypatch):
    """Writes a release of made-up programs, which must not be started even if they are for this system."""
    monkeypatch.setattr(native, "_plat_matches_host", lambda tag: False)
    return lambda changed=None: _write_release(tmp_path / "release", changed)


def test_an_accepted_release_reports_the_digest_of_every_published_native_file(tmp_path, make_release, monkeypatch, capsys):
    folder, out = make_release(), tmp_path / "accepted.txt"
    argv = ["verify_release.py", "--folder", str(folder), "--version", VERSION, "--digests-out", str(out), "--programs-out", str(programs := tmp_path / "in"),
            "--verify-sign-cmd", str(_signer(tmp_path)).replace("'", '"')]
    monkeypatch.setattr(sys, "argv", argv)
    assert release.main() == 0, capsys.readouterr().err
    published = [*map(_archive_name, SYSTEMS), "goodfence.exe", *release.NOTICES]
    assert out.read_text() == "".join(f"{_sha256((folder / n).read_bytes())}  {n}\n" for n in sorted(published))
    assert programs.read_text() == _accepted(tmp_path).read_text()


_ELF, _MACHO, _PE = _program("linux-x64"), _program("macos-arm64"), _program("win-x64")
PLANTED = {
    "program of another system": ({"linux-arm64": {"goodfence": _ELF}}, "invalid-binary"),
    "32-bit ELF": ({"linux-x64": {"goodfence": _ELF[:4] + b"\1" + _ELF[5:]}}, "not a 64-bit program"),
    "big-endian ELF": ({"linux-x64": {"goodfence": _ELF[:5] + b"\2" + bytes(10) + b"\0\3\0\x3e" + _ELF[20:]}}, "not a 64-bit program"),
    "ELF object file": ({"linux-x64": {"goodfence": _ELF[:16] + b"\1" + _ELF[17:]}}, "not a 64-bit program"),
    "32-bit Mach-O": ({"macos-arm64": {"goodfence": b"\xce" + _MACHO[1:]}}, "not a 64-bit program"),
    "Mach-O for several processors": ({"macos-arm64": {"goodfence": b"\xca\xfe\xba\xbe\0\0\0\1" + _MACHO[8:]}}, "not a 64-bit program"),
    "Mach-O library": ({"macos-arm64": {"goodfence": _MACHO[:12] + b"\6" + _MACHO[13:]}}, "not a 64-bit program"),
    "Windows library": ({"win-x64": {"goodfence.exe": _PE[:151] + b"\x20" + _PE[152:]}}, "not a 64-bit program"),
    "32-bit Windows program": ({"win-x64": {"goodfence.exe": _PE[:152] + b"\x0b\1" + _PE[154:]}}, "not a 64-bit program"),
    "other version": ({"macos-arm64": {"goodfence": _program("macos-arm64", "0.11.0")}}, "wrong-version"),
    "no version": ({"linux-x64": {"goodfence": _ELF[:64]}}, "wrong-version"),
    "failpoints": ({"linux-x64": {"goodfence": _ELF + b"GOODFENCE_FAILPOINT"}}, "failpoint-string"),
    "private path": ({"win-x64": {"goodfence.exe": _PE + rb" C:\Us" + rb"ers\somebody\src "}}, "denylist-leak"),
    "file that nobody expects": ({"win-x64": {"version.dll": b"MZ"}}, "not expected: version.dll"),
    "file that nobody expects in an archive": ({"linux-x64": {"evil.so": b"x"}}, "not the archive that we pack"),
    "empty notice": ({"linux-x64": {"LICENSE": b""}}, "LICENSE: empty"),
    "notice that differs between systems": ({"linux-x64": {"THIRD_PARTY_NOTICES.md": b"none\n"}}, "not the same"),
}


def _refused(tmp_path: Path, folder: Path, expected: str) -> None:
    """Refused before attesting and for the wheels, and no wheel is left behind."""
    with pytest.raises(release.Refused, match=expected):
        release.accept(folder, VERSION, _signer(tmp_path))
    with pytest.raises(release.Refused, match=expected):
        wheels.build_wheels(folder, VERSION, tmp_path / "out", 1_700_000_000, _signer(tmp_path))
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("fault", sorted(PLANTED))
def test_a_planted_fault_with_correct_checksums_is_refused(tmp_path, make_release, fault):
    changed, expected = PLANTED[fault]
    _refused(tmp_path, make_release(changed), expected)


def _tar_with(edit) -> bytes:
    """The archive for linux-x64 after a change of its uncompressed bytes."""
    top = _archive_name("linux-x64").removesuffix(".tar.gz")
    return release.pack_gzip(edit(release.pack_tar(top, _members("linux-x64"), 1_700_000_000)))


def _tar_field(member: int, offset: int, value: bytes):
    """Change a header field of one of the five members and repair the checksum of the header."""
    def edit(raw: bytes) -> bytes:
        raw = bytearray(raw)
        head = [i for i in range(0, len(raw), 512) if raw[i + 257:i + 262] == b"ustar"][member]
        raw[head + offset:head + offset + len(value)] = value
        raw[head + 148:head + 156] = b" " * 8
        raw[head + 148:head + 156] = b"%06o\0 " % sum(raw[head:head + 512])
        return bytes(raw)
    return edit


def _zip_with(change=lambda info: None, extra: tuple[str, ...] = (), order: int = 1) -> bytes:
    """The Windows archive, written by the zip library with another form."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name, data in [*sorted(_members("win-x64").items())[::order], *((name, b"") for name in extra)]:
            info = zipfile.ZipInfo(name)
            info.compress_type, info.create_system, info.external_attr = zipfile.ZIP_DEFLATED, 3, 0o100644 << 16
            change(info)
            zf.writestr(info, data)
    return out.getvalue()


def _hidden_zip_member() -> bytes:
    """A local file that the central directory does not mention, in front of the listed ones."""
    out = io.BytesIO()
    hidden = b"PK\3\4" + struct.pack("<5H3I2H", 20, 0, 0, 0, 33, zlib.crc32(b"MZ"), 2, 2, 11, 0) + b"version.dllMZ"
    out.write(hidden)
    with zipfile.ZipFile(out, "a", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name, data in sorted(_members("win-x64").items()):
            info = zipfile.ZipInfo(name)
            info.compress_type, info.create_system, info.external_attr = zipfile.ZIP_DEFLATED, 3, 0o100644 << 16
            zf.writestr(info, data)
    return out.getvalue()


ODD_ARCHIVES = {
    "zip: hidden member": ("win-x64", _hidden_zip_member),
    "zip: no file kind": ("win-x64", lambda: _zip_with(lambda i: setattr(i, "external_attr", 0))),
    "zip: set-user-id": ("win-x64", lambda: _zip_with(lambda i: setattr(i, "external_attr", 0o104777 << 16))),
    "zip: link": ("win-x64", lambda: _zip_with(lambda i: setattr(i, "external_attr", 0o120777 << 16))),
    "zip: made on DOS": ("win-x64", lambda: _zip_with(lambda i: setattr(i, "create_system", 0))),
    "zip: not compressed": ("win-x64", lambda: _zip_with(lambda i: setattr(i, "compress_type", zipfile.ZIP_STORED))),
    "zip: comment": ("win-x64", lambda: _zip_with(lambda i: setattr(i, "comment", b"x"))),
    "zip: folder": ("win-x64", lambda: _zip_with(extra=("goodfence/",))),
    "zip: other order": ("win-x64", lambda: _zip_with(order=-1)),
    "zip: bytes at the end": ("win-x64", lambda: _zip_with() + b"x"),
    "zip: not a zip": ("win-x64", lambda: b"x"),
    "tar: folder twice": ("linux-x64", lambda: _tar_with(lambda raw: raw[:512] + raw)),
    "tar: member twice": ("linux-x64", lambda: _tar_with(lambda raw: raw[:1536] + raw[512:])),
    "tar: link": ("linux-x64", lambda: _tar_with(_tar_field(2, 156, b"2"))),
    "tar: set-user-id": ("linux-x64", lambda: _tar_with(_tar_field(4, 100, b"0004755"))),
    "tar: owner": ("linux-x64", lambda: _tar_with(_tar_field(4, 108, b"0001750"))),
    "tar: bytes after the end": ("linux-x64", lambda: _tar_with(lambda raw: raw[:-1] + b"x")),
    "tar: size that is no number": ("linux-x64", lambda: _tar_with(_tar_field(1, 124, b"zzzzzzzzzzz"))),
    "gzip: file name in the header": ("linux-x64", lambda: b"\x1f\x8b\x08\x08\0\0\0\0\x02\xffx\0" + _tar_with(bytes)[10:]),
    "gzip: second stream": ("linux-x64", lambda: _tar_with(bytes) + release.pack_gzip(b"x")),
    "gzip: cut off": ("linux-x64", lambda: _tar_with(bytes)[:-9]),
}


@pytest.mark.parametrize("fault", sorted(ODD_ARCHIVES))
def test_an_archive_in_another_form_is_refused(tmp_path, make_release, fault):
    system, write = ODD_ARCHIVES[fault]
    folder = make_release()
    (folder / _archive_name(system)).write_bytes(write())
    _write_lists(folder)
    _refused(tmp_path, folder, f"{_archive_name(system)}: not the archive that we pack")


def test_the_packers_of_the_release_workflow_write_the_accepted_form(tmp_path, make_release):
    folder, workflow = make_release(), (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    pack_tar = textwrap.dedent(re.search(r"GF_ARCHIVE_PY: \|\n(.*?)\n  #", workflow, re.S)[1])
    pack_zip = textwrap.dedent(" " * 10 + re.search(r"ZIP_PY='(.*?)'", workflow, re.S)[1])
    for system in SYSTEMS:
        (stage := tmp_path / system).mkdir()
        for name, data in _members(system).items():
            (stage / name).write_bytes(data)
        script, stage_args = (pack_zip, ()) if system == "win-x64" else (pack_tar, (".",))
        env = {**os.environ, "VERSION": VERSION, "PLATFORM": system, "SOURCE_DATE_EPOCH": "1700000001"}
        subprocess.run([sys.executable, "-I", "-S", "-c", script, *stage_args, str(folder / _archive_name(system))], cwd=stage, env=env, check=True)
    _write_lists(folder)
    release.accept(folder, VERSION, _signer(tmp_path))
    published = [folder / f"{_archive_name(system)}.sha256" for system in SYSTEMS[:3]]
    (folder / "SHA256SUMS-native.txt").write_bytes(b"".join(sorted((p.read_bytes() for p in published), key=lambda line: line[66:])))
    for path in published:
        path.unlink()
    release.accept(folder, VERSION, _signer(tmp_path))  # the same files, with the one list of a published release


def _add(name: str, data: bytes = b"", listed: bool = False):
    def plant(folder: Path) -> None:
        (folder / name).write_bytes(data)
        if listed:
            _write_lists(folder)
    return plant


def _edit(name: str, change):
    return lambda folder: (folder / name).write_bytes(change((folder / name).read_bytes()))


_LINUX_LIST, _WIN_LIST = f"{_archive_name('linux-x64')}.sha256", "SHA256SUMS-win.txt"
ODD_FOLDERS = {
    "extra library with a checksum": (_add("version.dll", b"MZ", listed=True), "not expected: version.dll"),
    "empty checksum file": (_add("other.sha256"), "not expected: other.sha256"),
    "hidden file": (_add(".planted"), "not expected: .planted"),
    "name in other letters": (lambda f: (f / "goodfence.exe").rename(f / "Goodfence.exe"), "not expected: Goodfence.exe"),
    "missing notice": (lambda f: (f / "LICENSE").unlink(), "missing: LICENSE"),
    "missing list": (lambda f: (f / _LINUX_LIST).unlink(), f"missing: {_LINUX_LIST}"),
    "link": (lambda f: ((f / "LICENSE").unlink(), (f / "LICENSE").symlink_to("THIRD_PARTY_NOTICES.md")), "LICENSE: "),
    "line twice": (_edit(_LINUX_LIST, lambda b: b * 2), f"{_LINUX_LIST}: not exactly"),
    "line for a file that is not there": (_edit(_WIN_LIST, lambda b: b + b"0" * 64 + b"  ghost.exe\n"), f"{_WIN_LIST}: not exactly"),
    "line of another form": (_edit(_WIN_LIST, lambda b: b.replace(b"  LICENSE", b" *LICENSE")), f"{_WIN_LIST}: not exactly"),
    "wrong checksum": (_edit(_LINUX_LIST, lambda b: b"0" * 64 + b[64:]), f"{_LINUX_LIST}: not exactly"),
    "empty list": (_edit(_LINUX_LIST, lambda b: b""), f"{_LINUX_LIST}: not exactly"),
    "loose program that is not the one in the archive": (lambda f: (_edit("goodfence.exe", lambda b: b + b"x")(f), _write_lists(f)), "goodfence.exe: differs"),
}


@pytest.mark.parametrize("fault", sorted(ODD_FOLDERS))
def test_a_folder_that_is_not_exactly_the_release_is_refused(tmp_path, make_release, fault):
    plant, expected = ODD_FOLDERS[fault]
    folder = make_release()
    plant(folder)
    _refused(tmp_path, folder, re.escape(expected))


@pytest.mark.parametrize("answer, expected", [
    ({"status": "NotSigned", "signer_subject": ""}, "invalid-signature"), ({"status": "HashMismatch"}, "invalid-signature"),
    ({"signer_subject": "CN=Somebody Else"}, "wrong-signer"), ({"signer_subject": native.PUBLISHER + ", OU=Other"}, "wrong-signer"), ({"timestamp_valid": False}, "missing-timestamp")])
def test_a_windows_program_without_our_valid_signature_is_refused(tmp_path, make_release, answer, expected):
    with pytest.raises(release.Refused, match=expected):
        release.accept(make_release(), VERSION, _signer(tmp_path, **answer))


def test_the_signature_is_never_skipped_where_it_cannot_be_checked(make_release, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(release.Refused, match="missing-signature-verifier"):
        release.accept(make_release(), VERSION)


@pytest.mark.parametrize("name", [*map(_archive_name, SYSTEMS), "goodfence.exe", "LICENSE"])
def test_a_file_that_changed_after_its_checksum_was_made_is_refused(tmp_path, make_release, name):
    folder = make_release()
    (folder / name).write_bytes((folder / name).read_bytes() + b"\n")
    with pytest.raises(release.Refused, match="not exactly the checksums"):
        release.accept(folder, VERSION, _signer(tmp_path))


@pytest.mark.parametrize("platform, version, digest, expected", [
    ("win-x64", VERSION, None, None), ("linux-x64", VERSION, None, "invalid-binary"),
    ("win-x64", "0.11.0", None, "wrong-version"), ("win-x64", VERSION, "0" * 64, "is not the expected")])
def test_a_build_job_checks_its_unsigned_program(tmp_path, make_release, platform, version, digest, expected):
    program = make_release() / "goodfence.exe"
    arguments = (program, platform, digest or _sha256(program.read_bytes()), version)
    if expected is None:
        release.accept_build(*arguments)
        return
    with pytest.raises(release.Refused, match=expected):
        release.accept_build(*arguments)


@pytest.mark.parametrize("header, fault", [
    (_windows_header(["KERNEL32.dll", "ntdll.dll", "api-ms-win-core-synch-l1-2-0.dll", "api-ms-win-crt-heap-l1-1-0.dll"], ["ADVAPI32.dll"]), None),
    (_windows_header(["KERNEL32.dll", "VCRUNTIME140.dll"]), r"needs vcruntime140\.dll\."),
    (_windows_header(["KERNEL32.dll", "libunwind.dll"]), r"needs libunwind\.dll\."),
    (_windows_header(["KERNEL32.dll", "api-ms-win-crt-conio-l1-1-0.dll"]), r"needs api-ms-win-crt-conio-l1-1-0\.dll\."),
    (_windows_header(["KERNEL32.dll"], ["USERENV.dll", "MSVCP140.dll"]), r"needs msvcp140\.dll, userenv\.dll\..*add it to WINDOWS_DLLS"),
    (_windows_header(["KERNEL32.dll", "api-ms-win-core-other-l1-1-0.dll"]), r"needs api-ms-win-core-other-l1-1-0\.dll\."),
    (_windows_header([]), "names no DLL at all"),
    (_windows_header(["KERNEL32.dll"], tables=1), "names no DLL at all"),
    (_windows_header(["KERNEL32.dll", "VCRUNTIME140.dll"], cut=20), r"needs vcruntime140\.dll\."),
    (_windows_header(["KERNEL32.dll"], ["ADVAPI32.dll", "MSVCP140.dll"], cut=72), r"needs msvcp140\.dll\."),
    (_windows_header(["KERNEL32.dll", "ntdll.dll"], cut=34), "unreadable: address 0x2020: a section ends inside an entry"),
    (_windows_header(["KERNEL32.dll"], cut=76), "unreadable: address 0x2048: a section ends inside a name"),
    (_windows_header(["KERNEL32.dll"], address=0x9000), "unreadable: address 0x200c is in no section"),
    (_windows_header(["KERNEL32.dll"], room=72), "unreadable: address 0x2048 is in no section"),
    (_windows_header(["KERNEL32.dll"])[:0x310], "unreadable"),
    (_windows_header(["KERNEL32.dll"]).replace(struct.pack("<4I", 0x100, 0x1000, 0x100, 0x200), struct.pack("<4I", 0x9000, 0x1000, 0x9000, 0x200)),
     "unreadable: cut off at byte"),
    (_windows_header(["KERNEL32.dll"])[:0x100], "unreadable"),
], ids=["what Windows brings", "Microsoft's runtime", "LLVM's runtime", "unknown part of the C library", "delay-loaded", "unknown system DLL", "no DLL", "no list",
        "list across two sections", "delay-loaded across two sections", "entry across two sections", "name across two sections", "list elsewhere",
        "name past its section", "list cut off", "section cut off", "cut off in the header"])
def test_a_windows_build_may_need_only_known_dlls_of_windows(tmp_path, header, fault):
    program = tmp_path / "goodfence.exe"
    program.write_bytes(header + f"goodfence {VERSION}\nsha256 ".encode())
    arguments = (program, "win-x64", _sha256(program.read_bytes()), VERSION)
    if fault is None:
        release.accept_build(*arguments)
        return
    with pytest.raises(release.Refused, match=rf"(foreign-dll|unreadable-program)\] .*{fault}"):
        release.accept_build(*arguments)


@pytest.mark.parametrize("lost, fault", [
    ({"flags": 0x8140}, "lacks HIGH_ENTROPY_VA"), ({"flags": 0x8120}, "lacks DYNAMIC_BASE"), ({"flags": 0x8060}, "lacks NX_COMPAT"),
    ({"kind": 0x23}, "lacks relocations"), ({"relocations": 0}, "lacks relocations"), ({"relocations": 0x101}, "lacks relocations"),
    ({"text": 0xE0000020}, "lacks sections that are never both writable and executable")],
    ids=["64-bit addresses", "moved at the start", "data never runs", "marked as fixed", "no relocations", "relocations cut off", "writable code"])
def test_a_windows_program_keeps_the_usual_protections_when_built_and_when_published(tmp_path, make_release, lost, fault):
    program = tmp_path / "goodfence.exe"
    program.write_bytes(_windows_header(["KERNEL32.dll"], **lost) + f"goodfence {VERSION}\nsha256 ".encode())
    with pytest.raises(release.Refused) as built:
        release.accept_build(program, "win-x64", _sha256(program.read_bytes()), VERSION)
    with pytest.raises(release.Refused) as published:
        release.accept(make_release({"win-x64": {"goodfence.exe": program.read_bytes()}}), VERSION, _signer(tmp_path))
    for refused in built, published:
        assert str(refused.value).startswith(f"win-x64: [no-hardening] {fault}") and str(refused.value).count("lacks") == 1


@pytest.mark.parametrize("version, signed, known", [("0.19.2", True, True), ("0.19.2", False, False), ("0.19.3", True, False), ("0.19.1", True, False)])
def test_only_the_published_0_19_2_may_need_microsofts_runtime(tmp_path, version, signed, known):
    data = _windows_header(["KERNEL32.dll", "VCRUNTIME140.dll"]) + f"goodfence {version}\nsha256 ".encode()
    program = release.Program("win-x64", "x86_64-pc-windows-gnullvm", "goodfence.exe", data, {})
    faults = release.find_faults(program, version, _signer(tmp_path), signed=signed)
    assert faults == [] if known else len(faults) == 1 and "[foreign-dll] needs vcruntime140.dll." in faults[0]


@pytest.mark.parametrize("system", ["linux-x64", "linux-arm64", "macos-arm64"])
def test_only_windows_programs_are_asked_for_their_dlls(tmp_path, monkeypatch, system):
    monkeypatch.setattr(native, "_plat_matches_host", lambda tag: False)  # the made-up program must not be started
    program = tmp_path / "goodfence"
    program.write_bytes(_program(system))
    release.accept_build(program, system, _sha256(program.read_bytes()), VERSION)


def _build(tmp_path: Path, make_release) -> list[Path]:
    return wheels.build_wheels(make_release(), VERSION, tmp_path / "out", 1_700_000_000, _signer(tmp_path))


def test_each_wheel_holds_the_accepted_program_and_all_notices(tmp_path, make_release):
    """The wheel names must not promise older systems than release.yml builds for."""
    *built, source = _build(tmp_path, make_release)
    assert source.name == f"goodfence-{VERSION}.tar.gz"
    assert [w.name for w in built] == [f"goodfence-{VERSION}-py3-none-{tag}.whl" for tag in (
        "manylinux_2_28_x86_64", "manylinux_2_28_aarch64", "macosx_13_0_arm64", "win_amd64")]
    for wheel, system in zip(built, SYSTEMS, strict=True):
        with zipfile.ZipFile(wheel) as zf:
            packed = {name.rpartition("/")[2]: zf.read(name) for name in zf.namelist()}
        assert {name: packed[name] for name in _members(system)} == _members(system)
    workflow = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert 'GLIBC_MAX: "2.28"' in workflow and 'MACOSX_DEPLOYMENT_TARGET: "13.0"' in workflow


def _export_verifier(*args: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-I", "-S", str(REPO_ROOT / "scripts" / "verify_export.py"), *map(str, args)], capture_output=True, text=True)


def _accepted(folder: Path) -> Path:
    """What verify_release.py --programs-out writes for the made-up programs."""
    tags = {"linux-x64": "manylinux_2_28_x86_64", "linux-arm64": "manylinux_2_28_aarch64", "macos-arm64": "macosx_13_0_arm64", "win-x64": "win_amd64"}
    (path := folder / "programs.txt").write_text("".join(
        f"{_sha256(data)}  {tags[system]}/{name}\n" for system in SYSTEMS for name, data in _members(system).items() if "goodfence" in name or "library" in name))
    return path


def _entries(package: Path) -> list[dict]:
    if package.suffix == ".whl":
        with zipfile.ZipFile(package) as zf:
            return [{"name": i.filename, "mode": i.external_attr >> 16, "date": i.date_time, "data": zf.read(i)} for i in zf.infolist()]
    with tarfile.open(package) as tar:
        return [{"name": m.name, "mode": m.mode, "date": m.mtime, "data": tar.extractfile(m).read()} for m in tar]


def _write_entries(entries: list[dict], package: Path, level: int = 6) -> None:
    """Write the entries in the form that the verifier can read, a wheel with a RECORD that is right for them."""
    record = next((e for e in entries if e["name"].endswith(".dist-info/RECORD")), None)
    if record and "own" not in record:
        files = {e["name"]: e["data"] for e in entries}
        record["data"] = release.load("build_native")._format_wheel_record(files, record["name"])
    if package.suffix == ".whl":
        with zipfile.ZipFile(package, "w") as zf:
            for entry in entries:
                info = zipfile.ZipInfo(entry["name"], entry["date"])
                info.external_attr, info.create_system = entry["mode"] << 16, 3
                zf.writestr(info, entry["data"], zipfile.ZIP_DEFLATED if level else zipfile.ZIP_STORED, level or None)
        return
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for entry in entries:
            info = tarfile.TarInfo(entry["name"])
            info.size, info.mtime, info.mode = len(entry["data"]), entry["date"], entry["mode"] & 0o777
            if entry["mode"] >> 12 == 0o12:
                info.type, info.linkname, info.size = tarfile.SYMTYPE, "/etc/passwd", 0
            tar.addfile(info, io.BytesIO(entry["data"]))
    package.write_bytes(release.pack_gzip(raw.getvalue()))


def _renamed(entry: dict) -> str:
    folder, slash, name = entry["name"].rpartition("/")
    return f"{folder}{slash}x{name}"


# Each is done to every entry of a package once, and what the verifier must say then.
FAULTS = {
    "line added": ("source-mismatch|not-accepted", lambda entries, e: e.update(data=e["data"] + b"\n# one more\n", own=True)),
    "empty": ("source-mismatch|not-accepted|invalid-binary", lambda entries, e: e.update(data=b"", own=True)),
    "dropped": ("source-mismatch|invalid-binary", lambda entries, e: entries.remove(e)),
    "twice": ("duplicate-entry", lambda entries, e: entries.insert(entries.index(e), dict(e))),
    "another one before it": ("inventory-unexpected", lambda entries, e: entries.insert(entries.index(e), {**e, "name": _renamed(e), "own": True})),
    "renamed": ("inventory-unexpected|invalid-binary", lambda entries, e: e.update(name=_renamed(e))),
    "for another version": ("inventory-unexpected|invalid-binary", lambda entries, e: e.update(name=e["name"].replace(VERSION, "0.11.0") if VERSION in e["name"] else "a.py")),
    "another mode": ("source-mismatch|undecodable-archive", lambda entries, e: e.update(mode=e["mode"] ^ 0o111)),
    "link": ("non-regular-entry|undecodable-archive", lambda entries, e: e.update(mode=0o120777, data=b"/etc/passwd")),
    "another date": ("source-mismatch", lambda entries, e: e.update(date=(2020, 1, 1, 0, 0, 0) if isinstance(e["date"], tuple) else 1_600_000_000)),
    "at the other end": ("source-mismatch", lambda entries, e: entries.insert(0 if e is entries[-1] else len(entries), entries.pop(entries.index(e)))),
}


@pytest.mark.filterwarnings("ignore:Duplicate name")
@pytest.mark.parametrize("fault", FAULTS)
@pytest.mark.parametrize("which", [0, 3, 4], ids=["linux", "windows", "source"])
def test_a_package_that_the_commit_does_not_pack_is_refused(tmp_path, make_release, which, fault):
    """The checksums inside a changed wheel are right again, so only the comparison with the commit can find most of these."""
    package = _build(tmp_path, make_release)[which]
    kind, accepted, (said, plant) = ("--sdist" if which == 4 else "--wheel"), _accepted(tmp_path), FAULTS[fault]
    (changed := tmp_path / "changed").mkdir()
    names = [e["name"] for e in _entries(package)]
    assert len(names) == (4 if which == 4 else 8)
    for name in names:
        plant(entries := _entries(package), next(e for e in entries if e["name"] == name))
        _write_entries(entries, changed / package.name)
        done = _export_verifier("--platform-wheel", "--accepted", accepted, "--source-date-epoch", 1_700_000_000, kind, changed / package.name)
        assert done.returncode == 1 and re.search(rf"\[({said})\]", done.stderr), f"{name}: {done.stdout}{done.stderr}"


def test_the_export_verifier_accepts_what_the_commit_packs(tmp_path, make_release):
    """Also with Windows line ends in the checkout, and compressed by another zlib: both differ between systems."""
    checkout = tmp_path / "checkout"
    for path in ("packaging/native", "docs/THIRD_PARTY_NOTICES.md", "LICENSE", "README.md", "pyproject.toml"):
        for file in (REPO_ROOT / path).rglob("*.*") if (REPO_ROOT / path).is_dir() else [REPO_ROOT / path]:
            (copy_ := checkout / file.relative_to(REPO_ROOT)).parent.mkdir(parents=True, exist_ok=True)
            copy_.write_bytes(file.read_bytes().replace(b"\n", b"\r\n") if file.suffix != ".pyc" else b"")
    accepted, packages = _accepted(tmp_path), _build(tmp_path, make_release)
    for package in packages:
        kind = "--sdist" if package.suffix == ".gz" else "--wheel"
        for source in (REPO_ROOT, checkout):
            if kind == "--wheel":
                _write_entries(_entries(package), package, level=1)
            done = _export_verifier("--platform-wheel", "--source", source, "--accepted", accepted, "--source-date-epoch", 1_700_000_000, kind, package)
            assert done.returncode == 0 and "not compared" not in done.stdout, done.stdout + done.stderr
        assert _export_verifier("--platform-wheel", "--source", tmp_path, kind, package).returncode == 1  # not a checkout
        for file, old, new in (("README.md", b"goodfence", b"badfence"), ("LICENSE", b"Apache", b"Apachi")):
            whole = (checkout / file).read_bytes()
            (checkout / file).write_bytes(whole.replace(old, new, 1))
            assert _export_verifier("--platform-wheel", "--source", checkout, kind, package).returncode == 1  # of another commit
            (checkout / file).write_bytes(whole)


@pytest.mark.parametrize("fault", ["every date", "stored", "notice of another system", "only LICENSE", "date of the gzip file"])
def test_a_change_that_no_single_entry_shows_is_refused(tmp_path, make_release, fault):
    linux, *_, source = _build(tmp_path, make_release)
    package, entries = (source if "gzip" in fault else linux), _entries(linux)
    if fault == "only LICENSE":  # as scripts/release.py packs it, right in itself
        (tmp_path / "goodfence").write_bytes(_program("linux-x64"))
        package = release.load("build_native").build_platform_wheel(
            binary_path=tmp_path / "goodfence", version=VERSION, platform_tag="manylinux_2_28_x86_64", license_path=REPO_ROOT / "LICENSE",
            out_dir=tmp_path / "local", source_date_epoch=1_700_000_000)
        assert _export_verifier("--platform-wheel", "--wheel", package).returncode == 0
    elif fault == "date of the gzip file":
        package.write_bytes(source.read_bytes()[:4] + b"\1" + source.read_bytes()[5:])
    else:
        for entry in entries:
            if fault == "every date":
                entry["date"] = (2020, 1, 1, 0, 0, 0)
            elif fault != "stored" and entry["name"].endswith("library.html"):
                entry["data"] = _members("linux-arm64")["COPYRIGHT-library.html"]
        _write_entries(entries, package, level=0 if fault == "stored" else 6)
    done = _export_verifier("--platform-wheel", "--accepted", _accepted(tmp_path), "--source-date-epoch", 1_700_000_000,
                            "--sdist" if package == source else "--wheel", package)
    assert done.returncode == 1 and re.search(r"\[(source-mismatch|not-accepted)\]", done.stderr), done.stdout + done.stderr


@pytest.mark.parametrize("planted", ["", "/home/" + "somebody/key", "ghp_" + 36 * "A"])
def test_the_export_verifier_scans_the_source_package(tmp_path, make_release, monkeypatch, planted):
    """As packed it passes. A private path or a key in one of its files is found, although the file is compressed."""
    pack = release.pack_tar
    monkeypatch.setattr(release, "pack_tar", lambda top, files, *args, **kw: pack(
        top, {n: d + planted.encode() if n == "no_program.py" else d for n, d in files.items()}, *args, **kw))
    source = _build(tmp_path, make_release)[-1]
    done = _export_verifier("--scan", source)
    assert (done.returncode, "no_program.py" in done.stdout + done.stderr) == ((1, True) if planted else (0, False)), done.stdout + done.stderr


@pytest.mark.parametrize("system, tag, header", [
    ("linux-x64", "manylinux_2_28_x86_64", _ELF[:5] + b"\2" + bytes(10) + b"\0\3\0\x3e" + _ELF[20:]),
    ("macos-arm64", "macosx_13_0_arm64", b"\xce" + _MACHO[1:]),
    ("macos-arm64", "macosx_13_0_arm64", b"\xca\xfe\xba\xbe\0\0\0\1" + _MACHO[8:])], ids=["big-endian", "32-bit", "several processors"])
def test_both_wheel_checks_refuse_a_program_of_another_kind(tmp_path, system, tag, header):
    for name, data in {**_members(system), "goodfence": header}.items():
        (tmp_path / name).write_bytes(data)
    wheel = release.load("build_native").build_platform_wheel(
        binary_path=tmp_path / "goodfence", version=VERSION, platform_tag=tag, license_path=tmp_path / "LICENSE",
        notice_paths=[tmp_path / name for name in release.NOTICES[1:]], out_dir=tmp_path / "out")
    assert "invalid-binary" in _native_cli(wheel, []).stderr
    export = _export_verifier("--platform-wheel", "--wheel", wheel)
    assert export.returncode == 1 and "binary" in export.stdout + export.stderr, export.stdout


@pytest.mark.parametrize("kind", ["folder", "link"])
def test_wheels_never_write_into_something_that_exists(tmp_path, make_release, kind):
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep").write_text("mine")
    (tmp_path / "out").symlink_to(victim, target_is_directory=True) if kind == "link" else victim.rename(tmp_path / "out")
    with pytest.raises(release.Refused, match="exists already"):
        _build(tmp_path, make_release)
    assert [p.name for p in (tmp_path / "out").iterdir()] == ["keep"]


def test_no_wheel_is_left_when_a_later_one_is_refused(tmp_path, make_release, monkeypatch):
    before, verify = set(tmp_path.iterdir()), native.verify_platform_wheel
    monkeypatch.setattr(native, "verify_platform_wheel", lambda wheel, **kw: [{"kind": "bad"}] if "win" in wheel.name else verify(wheel, **kw))
    with pytest.raises(release.Refused, match="bad"):
        _build(tmp_path, make_release)
    assert set(tmp_path.iterdir()) - before == {tmp_path / "release", tmp_path / "signer.py"}


def _native_cli(wheel: Path, signer: list[str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-I", "-B", str(NATIVE_DIR / "verify_native.py"), "--wheel", str(wheel), "--no-runtime", *args,
                           *(["--verify-sign-cmd", *signer] if signer else [])], capture_output=True, text=True)


def test_the_command_that_checks_a_wheel_wants_the_same_things(tmp_path, make_release):
    """All notices, the version of the name, plain file modes, no folders, and our signature."""
    linux, *_, windows, _source = _build(tmp_path, make_release)
    good = _signer(tmp_path)
    assert (done := _native_cli(linux, [])).returncode == 0, done.stderr
    assert (done := _native_cli(windows, good)).returncode == 0, done.stderr
    assert "wrong-signer" in _native_cli(windows, _signer(tmp_path, signer_subject="CN=Evil")).stderr
    with zipfile.ZipFile(linux) as zf:
        packed = {info.filename: (info, zf.read(info)) for info in zf.infolist()}

    def rewrite(name: str, change=lambda info, data: data, drop: str = "-", extra: tuple[str, ...] = ()) -> str:
        (tmp_path / name).mkdir()
        with zipfile.ZipFile(tmp_path / name / linux.name, "w") as out:
            for info, data in packed.values():
                if not info.filename.endswith(drop):
                    info = copy.copy(info)
                    data = change(info, data)
                    out.writestr(info, data)
            for added in map(zipfile.ZipInfo, extra):
                added.external_attr = 0o100644 << 16
                out.writestr(added, b"")
        done = _native_cli(tmp_path / name / linux.name, [])
        assert done.returncode == 1
        return done.stderr

    assert "wrong-version" in rewrite("version", lambda info, data: data.replace(b"goodfence 0.12.0\n", b"goodfence 0.11.0\n"))
    assert "non-regular-entry" in rewrite("mode", lambda info, data: setattr(info, "external_attr", 0o104755 << 16) or data)
    assert "non-regular-entry" in rewrite("folder", extra=("goodfence/",))
    other_module = rewrite("module", lambda info, data: data + b"print('OK')\n" if info.filename == "goodfence.py" else data)
    assert "unexpected-module" in other_module and "unexpected-module" in rewrite("no-module", drop="goodfence.py")
    assert "unexpected member" in rewrite("engine", extra=("goodfence/cli.py",))
    assert "missing or empty COPYRIGHT-library.html" in rewrite("notice", drop="COPYRIGHT-library.html")


def _pack_script(tmp_path: Path, version: str, text: str) -> Path:
    """A wheel for this system around a script, which stands in for the program."""
    (folder := tmp_path / f"program-{version}").mkdir()
    (folder / "goodfence").write_text(text)
    tag = "macosx_11_0_universal2" if sys.platform == "darwin" else f"linux_{os.uname().machine}"
    return release.load("build_native").build_platform_wheel(
        binary_path=folder / "goodfence", version=version, platform_tag=tag, license_path=REPO_ROOT / "LICENSE", out_dir=tmp_path / "index")


def _uv(tmp_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "UV_OFFLINE": "1", "UV_CACHE_DIR": str(tmp_path / "cache")}
    return subprocess.run(["uv", *args], env=env, capture_output=True, text=True)


def _install(tmp_path: Path, *args: str) -> tuple[subprocess.CompletedProcess[str], Path]:
    python = tmp_path / "env/bin/python"
    if not python.exists():
        assert (made := _uv(tmp_path, "venv", "--python", sys.executable, str(tmp_path / "env"))).returncode == 0, made.stderr
    return _uv(tmp_path, "pip", "install", "--python", str(python), "--no-index", "--find-links", str(tmp_path / "index"), *args), python


@pytest.mark.skipif(os.name == "nt", reason="reproducer: the stand-in is a shell script; release.yml installs the real wheel on Windows")
def test_the_module_starts_the_program_of_its_own_installation(tmp_path):
    """Input, arguments and exit code pass through, whatever PATH or the current folder offer under the same name."""
    _pack_script(tmp_path, VERSION, '#!/bin/sh\nread line\necho "own $line $*"\nexit 7\n')
    installed, python = _install(tmp_path, "goodfence")
    assert installed.returncode == 0, installed.stderr
    for name in ("goodfence", "goodfence.py"):
        (tmp_path / name).write_text("#!/bin/sh\necho 'raise SystemExit(0)'\n")
        (tmp_path / name).chmod(0o755)
    call = [str(python), "-E", "-P", "-m", "goodfence", "hook", "pre-push", "a b"]
    env = {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}
    done = subprocess.run(call, input="refs\n", cwd=tmp_path, env=env, capture_output=True, text=True)
    assert (done.returncode, done.stdout) == (7, "own refs hook pre-push a b\n"), done.stderr
    (python.parent / "goodfence").unlink()
    done = subprocess.run(call, input="refs\n", cwd=tmp_path, env=env, capture_output=True, text=True)
    assert (done.returncode, done.stdout) == (2, "") and "install goodfence again" in done.stderr


@pytest.mark.parametrize("refusal", [True, False])
def test_a_system_without_a_program_gets_a_sentence_and_no_older_engine(tmp_path, make_release, refusal):
    """Without the source package, the installer takes the older version that fits everywhere."""
    index = tmp_path / "index"
    old = _pack_script(tmp_path, "0.11.0", "#!/bin/sh\n")
    old.rename(index / "goodfence-0.11.0-py3-none-any.whl")
    for package in _build(tmp_path, make_release):
        if "linux" not in package.name and "macos" not in package.name and (refusal or package.suffix != ".gz"):
            package.rename(index / package.name)
    done, _ = _install(tmp_path, "goodfence")
    assert (done.returncode == 0) == ("goodfence==0.11.0" in done.stderr) == (not refusal), done.stderr
    said = " ".join(done.stderr.split())  # uv breaks long lines where the terminal is narrow
    assert ("error: goodfence was not installed: there is no program for this system" in said) == refusal, done.stderr
    if refusal:  # also for somebody who wants no wheels
        done, _ = _install(tmp_path, "--no-binary", ":all:", f"goodfence=={VERSION}")
        assert done.returncode == 1 and "there is no program for this system" in " ".join(done.stderr.split()), done.stderr


def test_the_packages_describe_themselves_and_hold_no_engine(tmp_path, make_release):
    *built, source = _build(tmp_path, make_release)
    readme, tagged = (REPO_ROOT / "README.md").read_text(encoding="utf-8"), f"](https://github.com/st-n/goodfence/blob/v{VERSION}/"

    def describes(metadata):
        """The README word for word, but each link to a file of the repository leads to that file at the tag."""
        text = metadata.decode().split("\n\n", 1)[1]
        links = re.findall(r"\]\(([^)\s]+)\)", text)
        assert f"{tagged}docs/HOOKS.md)" in text and all(link.startswith(("https://", "#")) for link in links), links
        return text.replace(tagged, "](") == readme

    for wheel in built:
        with zipfile.ZipFile(wheel) as zf:
            assert [n for n in zf.namelist() if n.endswith(".py")] == ["goodfence.py"]
            assert describes(zf.read(f"goodfence-{VERSION}.dist-info/METADATA"))
    with tarfile.open(source) as archive:
        packed = {m.name.partition("/")[2]: archive.extractfile(m).read() for m in archive if m.isfile()}
    assert set(packed) == {"LICENSE", "PKG-INFO", "no_program.py", "pyproject.toml"} and describes(packed["PKG-INFO"])


# The way of the files through release.yml: each job starts in an empty folder and gets only what its downloads name.
_spec = importlib.util.spec_from_file_location("_release_supply_chain", REPO_ROOT / "tests" / "test_release_supply_chain.py")
_spec.loader.exec_module(supply := importlib.util.module_from_spec(_spec))
TAG = f"v{VERSION}"
NEEDS_THE_REAL_WORLD = {  # a toolchain, a program that starts, or the network
    "Install the pinned Rust toolchain and assert its identity", "Install the packages with pip and start the program both ways",
    "Install it with pip and start the program both ways", "Verify the publish action's container digest against the reviewed value"}
PYTHON_STAND_IN = """
import importlib.util, json, pathlib, runpy, sys
script, *args = [a for a in sys.argv[1:] if a not in ("-I", "-B", "-S")]
if script == "-c":
    sys.argv = ["-c", *args[1:]]
    exec(args[0])
elif script.endswith("native_sbom.py"):  # reads the archives of all crates
    pathlib.Path(args[args.index("--out") + 1]).write_text("{}\\n")
else:
    if script.endswith(("verify_release.py", "wheels.py")):  # Windows judges the signature, and the programs do not start
        spec = importlib.util.spec_from_file_location("goodfence_verify_native", "packaging/native/verify_native.py")
        spec.loader.exec_module(module := importlib.util.module_from_spec(spec))
        module._plat_matches_host = lambda tag: False
        sys.modules[spec.name] = module
        args += ["--verify-sign-cmd", json.dumps(SIGNER)]
    sys.argv = [script, *args]
    runpy.run_path(script, run_name="__main__")
"""
GH_STAND_IN = """
import fnmatch, hashlib, pathlib, shutil, sys
site, args = pathlib.Path(SITE), sys.argv[1:]
if args[:2] == ["release", "create"]:
    site.mkdir()
    for name in args[args.index("--notes-file") + 2:]:
        shutil.copy(name, site)
elif args[:2] == ["release", "view"]:
    print('{"isDraft": false, "tagName": "%s"}' % args[2])
elif args[:2] == ["release", "download"]:
    wanted = [args[i + 1] for i, a in enumerate(args) if a == "--pattern"]
    for path in site.iterdir():
        if any(fnmatch.fnmatch(path.name, p) for p in wanted):
            shutil.copy(path, args[args.index("--dir") + 1])
elif args[:2] == ["attestation", "verify"]:
    digest = hashlib.sha256(pathlib.Path(args[2]).read_bytes()).hexdigest()
    sys.exit(digest not in (site.parent / "attested").read_text())
"""


class _Release:
    def __init__(self, root: Path):
        self.root, self.artifacts, self.outputs = root, root / "artifacts", {}
        (root / "bin").mkdir(parents=True)
        self.artifacts.mkdir()
        python = f"#!{sys.executable}\nSIGNER = {_signer(root)!r}\n{PYTHON_STAND_IN}"
        for name, text in {"python": python, "python3": python, "cargo": "#!/bin/sh\n", "gh": f"#!{sys.executable}\nSITE = {str(root / 'site')!r}\n{GH_STAND_IN}"}.items():
            (root / "bin" / name).write_text(text)
            (root / "bin" / name).chmod(0o755)

    def _checkout(self, job: Path) -> None:
        for name in ("packaging/native", "scripts/verify_export.py", "docs/THIRD_PARTY_NOTICES.md", "pyproject.toml", "README.md", "LICENSE"):
            source, target = REPO_ROOT / name, job / name
            target.parent.mkdir(parents=True, exist_ok=True)
            (shutil.copytree if source.is_dir() else shutil.copy)(source, target)
        (job / "rust").mkdir()
        (job / "rust/Cargo.toml").write_text(f'[package]\nversion = "{VERSION}"\n')
        (job / "CHANGELOG.md").write_text(f"## [{VERSION}]\n\n- notes\n")
        dates = {f"GIT_{who}_DATE": "1700000001 +0000" for who in ("AUTHOR", "COMMITTER")}  # every job checks out the same commit
        for args in (["init", "-q", "-b", "main"], ["remote", "add", "origin", "."], ["add", "-A"], ["commit", "-qm", "all"]):
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args], cwd=job, check=True, env={**os.environ, **dates})

    def play(self, name: str) -> Path:
        """Run the steps of one job as the runner does, and return its folder."""
        (job := self.root / name).mkdir()
        (runner := self.root / f"{name}.temp").mkdir()
        known = {"github.ref_name": TAG, "github.token": "none", "runner.temp": str(runner), **self.outputs}
        fill = lambda text: re.sub(r"\$\{\{ ([\w.-]+) \}\}", lambda m: known[m[1]], text)
        spec = supply.parse_workflow(supply._texts()["release.yml"])["jobs"][name]
        env = supply._bash_env(self.root, GITHUB_REF_NAME=TAG, GITHUB_REF_TYPE="tag", GITHUB_REPOSITORY="st-n/goodfence", GITHUB_WORKSPACE=str(job),
                               RUNNER_TEMP=str(runner), GITHUB_ENV=str(runner / "env"), GITHUB_OUTPUT=str(runner / "out"))
        env["PATH"] = f"{self.root / 'bin'}{os.pathsep}{env['PATH']}"
        env |= {k: fill(v) for k, v in spec.get("env", {}).items()}
        for step in spec["steps"]:
            uses, given = step.get("uses", ""), {k: fill(v) for k, v in step.get("with", {}).items() if isinstance(v, str)}
            paths = [p for line in given.get("path", given.get("subject-path", "")).split() for p in sorted(job.glob(line) if not line.startswith("/") else [Path(line)])]
            if "/checkout@" in uses:
                self._checkout(job)
            elif "/download-artifact@" in uses:
                assert (self.artifacts / given["name"]).is_dir(), f"{name}: no earlier job hands over {given['name']}"
                shutil.copytree(self.artifacts / given["name"], job / given["path"], dirs_exist_ok=True)
            elif "/upload-artifact@" in uses:
                (kept := self.artifacts / given["name"]).mkdir()
                files = [f for p in paths for f in (p.iterdir() if p.is_dir() else [p]) if not f.name.startswith(".")]
                assert files, f"{name}: nothing to upload as {given['name']}"
                for file in files:
                    shutil.copy(file, kept)
            elif "/attest@" in uses:
                assert paths and ("sbom-path" not in given or (job / given["sbom-path"]).is_file()), step["name"]
                subjects = [{"name": p.name, "digest": {"sha256": _sha256(p.read_bytes())}} for p in paths]
                if "sbom-path" not in given:
                    payload = base64.b64encode(json.dumps({"subject": subjects}).encode()).decode()
                    (runner / "bundle").write_text(json.dumps({"dsseEnvelope": {"payload": payload}, "verificationMaterial": {"x": 1}}))
                    (self.root / "attested").write_text(json.dumps(subjects))
                    known[f"steps.{step['id']}.outputs.bundle-path"] = str(runner / "bundle")
            elif "run" in step and step["name"] not in NEEDS_THE_REAL_WORLD:
                done = subprocess.run(["bash", "-c", step["run"]], cwd=job, env={**env, **{k: fill(v) for k, v in step.get("env", {}).items()}},
                                      capture_output=True, text=True)
                assert done.returncode == 0, f"{name}: {step['name']}\n{done.stdout}{done.stderr}"
                env |= dict(line.split("=", 1) for line in _lines(runner / "env"))
                text = "\n".join(_lines(runner / "out"))
                found = dict(re.findall(r"^([\w-]+)=(.*)$", text, re.M)) | {m[1]: m[3] for m in re.finditer(r"^(\w+)<<(\w+)\n(.*?)\n\2$", text, re.M | re.S)}
                known |= {f"steps.{step.get('id')}.outputs.{k}": v for k, v in found.items()}
        self.outputs |= {f"needs.{name}.outputs.{k}": fill(v) for k, v in spec.get("outputs", {}).items()}
        return job


def _lines(path: Path) -> list[str]:
    return path.read_text().splitlines() if path.exists() else []


def _hand_over_the_programs(run: _Release, folder: Path) -> None:
    """What the jobs before `verify-native` upload. They need compilers for three systems and a signature."""
    for system in SYSTEMS[:3]:
        (kept := run.artifacts / f"native-{system}").mkdir()
        for file in folder.glob(f"*-{system}.tar.gz*"):
            shutil.copy(file, kept)
    (kept := run.artifacts / "native-win-final").mkdir()
    for name in ("goodfence.exe", *release.NOTICES, _archive_name("win-x64"), "SHA256SUMS-win.txt"):
        shutil.copy(folder / name, kept)


def _build_with_the_python_engine(run: _Release) -> None:
    (kept := run.artifacts / "release-dist").mkdir()
    names = [f"goodfence-{VERSION}{end}" for end in ("-native.cdx.json", "-py3-none-any.whl", ".cdx.json", ".tar.gz")]
    for name in names:
        (kept / name).write_text(f"{name}\n")
    (kept / "SHA256SUMS.txt").write_text(supply._sums(kept, names))
    (notes := run.artifacts / "release-notes").mkdir()
    (notes / "RELEASE_NOTES.md").write_text("notes\n")


def _up_to_the_attestation(root: Path, folder: Path) -> _Release:
    run = _Release(root)
    _hand_over_the_programs(run, folder)
    if supply.NATIVE_PACKAGES:
        run.play("build")
    else:
        _build_with_the_python_engine(run)
    for job in ("verify-native", *(["try-packages"] if supply.NATIVE_PACKAGES else []), "attest"):
        run.play(job)
    return run


@pytest.mark.skipif(os.name == "nt", reason="reproducer: the stand-ins for gh and Python are scripts with a shebang")
@pytest.mark.parametrize("lost", [None, "SHA256SUMS.txt", "SHA256SUMS-native.txt", f"goodfence-{VERSION}-native.cdx.json", f"goodfence-{VERSION}.sigstore.json"])
def test_a_release_gets_from_the_first_job_to_the_package_site(tmp_path, make_release, lost):
    """Each job works with what the earlier ones upload. Without one of these files nothing is published."""
    run = _up_to_the_attestation(tmp_path / "run", make_release())
    if lost:
        for file in run.artifacts.glob(f"*/{lost}"):
            file.unlink()
        with pytest.raises(AssertionError, match="publish-release: Compare every file"):
            run.play("publish-release")
        return
    run.play("publish-release")
    packages = {*supply.PYPI_FILES, f"goodfence-{VERSION}.tar.gz"}
    assert {p.name for p in (run.root / "site").iterdir()} == {
        *packages, *map(_archive_name, SYSTEMS), "goodfence.exe", *release.NOTICES, "SHA256SUMS.txt", "SHA256SUMS-native.txt", "SHA256SUMS-win.txt",
        *(f"goodfence-{VERSION}{end}" for end in ("-native.cdx.json", ".sigstore.json", *([] if supply.NATIVE_PACKAGES else [".cdx.json"])))}
    assert {p.name for p in (run.play("publish-pypi") / "dist").iterdir()} == packages


@pytest.mark.skipif(os.name == "nt", reason="reproducer: the stand-ins for gh and Python are scripts with a shebang")
def test_an_attested_package_under_another_name_does_not_get_to_the_package_site(tmp_path, make_release):
    run = _up_to_the_attestation(tmp_path / "run", make_release())
    run.play("publish-release")
    wheel = run.root / "site" / supply.PYPI_FILES[-1]
    wheel.rename(wheel.with_name(f"goodfence-{VERSION}-py3-none-win32.whl"))
    with pytest.raises(AssertionError, match="publish-pypi: (Verify attestations|Download)"):
        run.play("publish-pypi")


def test_each_download_names_an_upload_of_a_job_that_has_ended():
    jobs = supply.parse_workflow(supply._texts()["release.yml"])["jobs"]
    needs = {name: set(re.findall(r"[\w-]+", str(job.get("needs", "")))) for name, job in jobs.items()}

    def before(name: str) -> set[str]:
        return needs[name].union(*map(before, needs[name]))

    def names(job: str, kind: str) -> list[str]:
        return [s["with"]["name"] for s in jobs[job].get("steps") or [] if f"/{kind}-artifact@" in s.get("uses", "")]

    makers = [(artifact, job) for job in jobs for artifact in names(job, "upload")]
    assert len(dict(makers)) == len(makers) > 5  # no job replaces what another one made
    for job in jobs:
        for artifact in names(job, "download"):
            assert dict(makers).get(artifact) in before(job), f"{job}: no earlier job hands over {artifact}"
