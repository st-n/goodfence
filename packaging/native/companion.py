"""Qualified Python companion `-I -S -B` verifier and launcher (`QA-M4-4`)."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import stat
import shutil
import tempfile
import subprocess
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

grp: Any = None
pwd: Any = None
try:
    import grp
    import pwd
except ImportError:  # Windows
    pass

FORBIDDEN_SEGMENTS = frozenset({".git", "__pycache__", ".pytest_cache", ".venv", ".DS_Store", ".env"})
MAX_ZIP_BYTES, MAX_ZIP_MEMBERS, MAX_ZIP_RATIO = 32 << 20, 4096, 100


class CompanionIsolationError(RuntimeError):
    """Raised when companion Python runtime, wheel, or extracted inventory verification fails."""


@dataclass(frozen=True)
class CompanionSpec:
    python_exe: Path
    wheel_path: Path
    wheel_sha256: str
    extracted_root: Path
    verified_files: int
    python_version: tuple[int, int, int] = (0, 0, 0)


def _has_windowsapps_component(path: Path) -> bool:
    return any(part.lower() == "windowsapps" for part in path.parts)


def _check_node(path: Path, directory: bool, *, private: bool = False) -> os.stat_result:
    st = os.lstat(path)
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(st.st_mode) or getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise CompanionIsolationError(f"invalid companion file or directory: {path}")
    if os.name == "posix":
        if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
            raise CompanionIsolationError(f"untrusted companion ownership or writable permissions: {path}")
        if private and (st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700):
            raise CompanionIsolationError(f"private staging directory required: {path}")
    return st


def _check_ancestors(path: Path, *, inventory: bool = False) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise CompanionIsolationError(f"absolute companion path required: {path}")
    for parent in path.parents:
        # A sticky ceiling is permitted only for the comparison inventory, never for imports.
        if inventory and os.name == "posix" and os.lstat(parent).st_mode & 0o1002 == 0o1002:
            break
        _check_node(parent, True)


def _read_regular(path: Path, expected: os.stat_result, limit: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if os.name == "posix":
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as fp:
        opened = os.fstat(fp.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(opened, expected):
            raise CompanionIsolationError(f"file changed before open: {path}")
        data = fp.read(limit + 1)
        if len(data) > limit:
            raise CompanionIsolationError(f"file exceeds size limit: {path}")
        return data


def _check_posix_non_writable(path: Path, label: str) -> None:
    """Reject world-writable, foreign-owned, or shared-group-writable executables/parent dirs on POSIX."""
    if os.name != "posix":
        return
    try:
        st = os.stat(path)
    except OSError as exc:
        raise CompanionIsolationError(f"cannot stat {label}: {path} ({exc})") from exc
    euid, egid = os.geteuid(), os.getegid()
    if st.st_uid not in (0, euid):
        raise CompanionIsolationError(f"refusing {label} owned by foreign uid {st.st_uid}: {path}")
    if st.st_mode & stat.S_IWOTH:
        raise CompanionIsolationError(f"refusing world-writable {label} ({oct(st.st_mode)}): {path}")
    if st.st_mode & stat.S_IWGRP:
        # On macOS, Python.org and Apple framework binaries/dirs are root:admin or root:wheel 0775.
        is_darwin_root_admin = False
        if sys.platform == "darwin" and st.st_uid == 0 and st.st_gid in (0, 80) and grp is not None:
            try:
                is_darwin_root_admin = grp.getgrgid(st.st_gid).gr_name in ("wheel", "admin")
            except KeyError:
                is_darwin_root_admin = False
        # Allow standard Linux User Private Group (owner==euid, gid==egid, no other group members).
        is_upg = st.st_uid == euid and st.st_gid == egid
        if is_upg and grp is not None and pwd is not None:
            try:
                user_name = pwd.getpwuid(euid).pw_name
                members = set(grp.getgrgid(st.st_gid).gr_mem) - {user_name}
                is_upg = len(members) == 0
            except KeyError:
                is_upg = False
        if not (is_upg or is_darwin_root_admin):
            raise CompanionIsolationError(f"refusing group-writable {label} ({oct(st.st_mode)}): {path}")


def _verify_record_bytes(raw_record: bytes, record_name: str, digests: dict[str, tuple[bytes, int]]) -> None:
    if not raw_record:
        raise CompanionIsolationError("companion wheel missing RECORD")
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
        raise CompanionIsolationError(f"companion wheel RECORD invalid: {exc}") from exc


def _read_companion_wheel(wheel_bytes: bytes) -> dict[str, bytes]:
    """Read companion wheel with zip-bomb caps, rejecting duplicates, symlinks, traps, and bad RECORD."""
    digests: dict[str, tuple[bytes, int]] = {}
    members: dict[str, bytes] = {}
    fold_map: dict[str, str] = {}
    record_name: str | None = None
    record_raw = b""
    rem_bytes, rem_members = MAX_ZIP_BYTES, MAX_ZIP_MEMBERS

    with zipfile.ZipFile(io.BytesIO(wheel_bytes)) as zf:
        for info in zf.infolist():
            name = info.filename
            rem_members -= 1
            if rem_members < 0:
                raise CompanionIsolationError("companion wheel member cap exceeded")
            fold = name.lower()
            if fold_map.get(fold) == name:
                raise CompanionIsolationError(f"duplicate member in companion wheel: {name!r}")
            if fold in fold_map:
                raise CompanionIsolationError(f"case-colliding member in companion wheel: {name!r}")
            fold_map[fold] = name

            parts = [p for p in name.replace("\\", "/").split("/") if p]
            if (info.orig_filename != name or "\\" in name or ":" in name or not parts
                    or any(p in (".", "..") or p.endswith((" ", ".")) for p in parts)
                    or "/".join(parts) != name.removesuffix("/")):
                raise CompanionIsolationError(f"unsafe path in companion wheel: {name!r}")
            for part in parts:
                if part in FORBIDDEN_SEGMENTS or part.startswith(("._", ".env.")):
                    raise CompanionIsolationError(f"forbidden segment in companion wheel: {name!r}")
            if info.is_dir():
                continue
            ftype = (info.external_attr >> 16) & 0o170000
            if ftype not in (0, stat.S_IFREG):
                raise CompanionIsolationError(f"non-regular member in companion wheel: {name!r}")
            leaf = parts[-1] if parts else name
            if name.endswith((".pth", ".pyc", ".pyo")) or leaf in ("sitecustomize.py", "usercustomize.py"):
                raise CompanionIsolationError(f"forbidden startup/bytecode file in companion wheel: {name!r}")

            comp = max(info.compress_size, 1)
            limit = min(rem_bytes, max(1 << 20, comp * MAX_ZIP_RATIO))
            if info.file_size > limit:
                raise CompanionIsolationError(f"companion wheel declared size exceeds cap for {name!r}")
            buf = bytearray()
            with zf.open(info, "r") as fh:
                while chunk := fh.read(min(65536, limit - len(buf) + 1)):
                    buf.extend(chunk)
                    rem_bytes = max(0, rem_bytes - len(chunk))
                    if len(buf) > limit:
                        raise CompanionIsolationError(f"companion wheel byte/ratio cap exceeded for {name!r}")
            raw = bytes(buf)
            members[name] = raw
            digests[name] = (hashlib.sha256(raw).digest(), len(raw))
            if name.endswith(".dist-info/RECORD"):
                record_name = name
                record_raw = raw

    if record_name is None:
        raise CompanionIsolationError("companion wheel missing .dist-info/RECORD")
    _verify_record_bytes(record_raw, record_name, digests)
    return members


def _probe_interpreter(
    resolved_py: Path,
    *,
    expected_python_realpath: Path | None,
    expected_python_version: tuple[int, ...] | None,
) -> tuple[int, int, int]:
    if expected_python_realpath is not None and resolved_py != expected_python_realpath.resolve():
        raise CompanionIsolationError(
            f"companion python realpath {resolved_py} != expected {expected_python_realpath.resolve()}"
        )
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON") and k not in ("VIRTUAL_ENV", "CONDA_PREFIX")}
    clean_env["PYTHONDONTWRITEBYTECODE"] = "1"
    probe_src = "import json, os, sys; print(json.dumps({'exe': os.path.realpath(sys.executable), 'ver': list(sys.version_info[:3])}))"
    proc = subprocess.run([str(resolved_py), "-I", "-S", "-B", "-c", probe_src], env=clean_env, capture_output=True, text=True, timeout=15.0, check=False)
    if proc.returncode != 0:
        raise CompanionIsolationError(f"companion python identity probe failed ({proc.returncode}): {proc.stderr.strip()}")
    try:
        doc = json.loads(proc.stdout.strip())
        exe = Path(doc["exe"]).resolve()
        ver = tuple(int(x) for x in doc["ver"])
    except Exception as exc:
        raise CompanionIsolationError(f"invalid companion python identity probe output: {exc}") from exc
    if exe != resolved_py:
        raise CompanionIsolationError(f"companion python realpath mismatch: reported {exe} != {resolved_py}")
    if len(ver) != 3 or ver < (3, 11, 0):
        raise CompanionIsolationError(f"companion python version unsupported (<3.11): {ver}")
    if expected_python_version is not None and ver[: len(expected_python_version)] != tuple(expected_python_version):
        raise CompanionIsolationError(f"companion python version {ver} != pinned {expected_python_version}")
    return (ver[0], ver[1], ver[2])


def verify_companion_environment(
    python_exe: Path,
    wheel_path: Path,
    expected_wheel_sha256: str,
    extracted_root: Path,
    *,
    expected_python_realpath: Path | None = None,
    expected_python_version: tuple[int, ...] | None = None,
) -> CompanionSpec:
    """Verify pinned CPython binary, wheel SHA-256 + RECORD, and extracted package inventory (`QA-M4-4`)."""
    spec, _ = _verify(
        python_exe, wheel_path, expected_wheel_sha256, extracted_root,
        expected_python_realpath=expected_python_realpath, expected_python_version=expected_python_version,
    )
    return spec


def _verify(
    python_exe: Path,
    wheel_path: Path,
    expected_wheel_sha256: str,
    extracted_root: Path,
    *,
    expected_python_realpath: Path | None = None,
    expected_python_version: tuple[int, ...] | None = None,
) -> tuple[CompanionSpec, dict[str, bytes]]:
    """Verify pinned CPython binary, wheel SHA-256 + RECORD, and extracted package inventory (`QA-M4-4`)."""
    if not python_exe.is_absolute():
        raise CompanionIsolationError(f"companion python executable must be an absolute path: {python_exe}")
    if _has_windowsapps_component(python_exe):
        raise CompanionIsolationError(f"refusing WindowsApps stub interpreter: {python_exe}")
    if not python_exe.exists() or not python_exe.is_file():
        raise CompanionIsolationError(f"companion python executable missing: {python_exe}")
    resolved_py = python_exe.resolve()
    if _has_windowsapps_component(resolved_py):
        raise CompanionIsolationError(f"refusing interpreter resolving into WindowsApps: {resolved_py}")
    if not os.access(resolved_py, os.X_OK):
        raise CompanionIsolationError(f"companion python executable is not executable: {resolved_py}")
    _check_posix_non_writable(resolved_py, "companion python executable")
    _check_posix_non_writable(resolved_py.parent, "companion python parent directory")
    py_ver = _probe_interpreter(
        resolved_py,
        expected_python_realpath=expected_python_realpath,
        expected_python_version=expected_python_version,
    )

    try:
        wst = os.lstat(wheel_path)
    except OSError as exc:
        raise CompanionIsolationError(f"companion wheel missing: {wheel_path}") from exc
    if not stat.S_ISREG(wst.st_mode):
        raise CompanionIsolationError(f"companion wheel is non-regular or symlink: {wheel_path}")
    if wst.st_size > MAX_ZIP_BYTES:
        raise CompanionIsolationError(f"companion wheel exceeds max size: {wst.st_size}")
    wheel_bytes = _read_regular(wheel_path, wst, MAX_ZIP_BYTES)
    actual_whl_sha = hashlib.sha256(wheel_bytes).hexdigest()
    if actual_whl_sha != expected_wheel_sha256.lower():
        raise CompanionIsolationError(
            f"companion wheel SHA-256 mismatch: got {actual_whl_sha}, expected {expected_wheel_sha256.lower()}"
        )
    members = _read_companion_wheel(wheel_bytes)
    _verify_inventory(extracted_root, members)
    return CompanionSpec(resolved_py, wheel_path.absolute(), actual_whl_sha, extracted_root, len(members), py_ver), members


def _verify_inventory(resolved_root: Path, members: dict[str, bytes]) -> None:
    _check_ancestors(resolved_root, inventory=True)
    _check_node(resolved_root, True)
    if _has_windowsapps_component(resolved_root):
        raise CompanionIsolationError(f"refusing extracted_root under WindowsApps: {resolved_root}")

    found_files: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dp = Path(dirpath)
        for d in dirnames:
            sub = dp / d
            _check_node(sub, True)
            if d in FORBIDDEN_SEGMENTS or d.startswith(("._", ".env.")):
                raise CompanionIsolationError(f"forbidden directory in extracted companion: {sub}")
        for fn in filenames:
            fp = dp / fn
            _check_node(fp, False)
            rel = fp.relative_to(resolved_root).as_posix()
            if rel.endswith((".pth", ".pyc", ".pyo")) or fn in ("sitecustomize.py", "usercustomize.py"):
                raise CompanionIsolationError(f"forbidden startup/trap file in extracted companion: {rel}")
            found_files[rel] = fp

    expected_files, actual_files = set(members), set(found_files)
    if missing := sorted(expected_files - actual_files):
        raise CompanionIsolationError(f"companion extracted inventory missing files: {missing[:5]}")
    if extra := sorted(actual_files - expected_files):
        raise CompanionIsolationError(f"companion extracted inventory has unexpected files: {extra[:5]}")
    for rel, fp in sorted(found_files.items()):
        if _read_regular(fp, _check_node(fp, False), MAX_ZIP_BYTES) != members[rel]:
            raise CompanionIsolationError(f"companion extracted file digest mismatch: {rel!r}")


def _stage(root: Path, members: dict[str, bytes]) -> str:
    _check_ancestors(root)
    before = _check_node(root, True, private=True)
    manifest = {}
    for name, data in members.items():
        dest = root / name
        current = root
        for component in dest.relative_to(root).parts[:-1]:
            current /= component
            current.mkdir(mode=0o700, exist_ok=True)
            _check_node(current, True, private=True)
        with dest.open("xb") as out:
            out.write(data)
        if os.name == "posix":
            dest.chmod(0o400)
        manifest[name] = hashlib.sha256(data).hexdigest()
    if not os.path.samestat(before, _check_node(root, True, private=True)):
        raise CompanionIsolationError("staging directory replaced")
    _verify_inventory(root, members)
    if os.name == "posix":
        for path, _, _ in os.walk(root, topdown=False):
            os.chmod(path, 0o500)
    return hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()


_COMPANION_BOOTSTRAP = r"""
import hashlib, json, os, stat, sys
from pathlib import Path

assert sys.flags.isolated == 1 and sys.flags.no_site == 1, "companion must run with -I -S"
assert "site" not in sys.modules, "site module must not be imported"
assert "sitecustomize" not in sys.modules, "sitecustomize must not be imported"
assert "usercustomize" not in sys.modules, "usercustomize must not be imported"

verified_root = Path(sys.argv[1])
mode = sys.argv[2]
_manifest, _pin_exe, _pin_ver = sys.argv[3:6] if len(sys.argv) >= 6 else ("", "", "")
rest = sys.argv[6:]

_raw_bases = tuple(
    os.path.normpath(p)
    for p in dict.fromkeys((sys.base_prefix, sys.base_exec_prefix))
    if p and os.path.isabs(p)
)
base_roots = tuple(
    os.path.realpath(p)
    for p in _raw_bases
)
_BAD_PARTS = frozenset({"site-packages", "dist-packages", "windowsapps", "__pycache__"})

def _trusted_stdlib_entry(entry: str) -> bool:
    if not entry or not os.path.isabs(entry):
        return False
    norm = os.path.normpath(entry)
    if any(part.lower() in _BAD_PARTS for part in Path(norm).parts):
        return False
    matched_raw = next((rb for rb in _raw_bases if norm == rb or norm.startswith(rb + os.sep)), None)
    if matched_raw is None:
        return False
    if os.path.islink(entry) or os.path.islink(norm):
        return False
    cur = norm
    while True:
        if os.path.islink(cur):
            return False
        if cur == matched_raw:
            break
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent
    rp = os.path.realpath(norm)
    if any(part.lower() in _BAD_PARTS for part in Path(rp).parts):
        return False
    return any(rp == root or rp.startswith(root + os.sep) for root in base_roots) and os.path.exists(rp)

trusted_paths = [os.path.realpath(p) for p in sys.path if _trusted_stdlib_entry(p)]
sys.path[:] = list(dict.fromkeys(trusted_paths))

if _pin_exe and os.path.realpath(sys.executable) != _pin_exe:
    raise RuntimeError("companion python executable pin mismatch")
if _pin_ver and ".".join(map(str, sys.version_info[:3])) != _pin_ver:
    raise RuntimeError("companion python version pin mismatch")

if not _manifest or not sys.flags.dont_write_bytecode:
    raise RuntimeError("missing inventory pin or -B")

def check(path, directory, staged=True):
    st = os.lstat(path)
    if not (stat.S_ISDIR if directory else stat.S_ISREG)(st.st_mode):
        raise RuntimeError(f"unexpected entry before import: {path}")
    if getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise RuntimeError(f"reparse point before import: {path}")
    if os.name == "posix":
        if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
            raise RuntimeError(f"untrusted path before import: {path}")
        if staged and (st.st_uid != os.geteuid() or st.st_mode & 0o277):
            raise RuntimeError(f"private read-only stage required: {path}")
    return st

for parent in verified_root.parents:
    check(parent, True, False)
root_stat = check(verified_root, True)
manifest = {}
for dp, dirs, files in os.walk(verified_root, followlinks=False):
    for name in dirs:
        check(Path(dp) / name, True)
    for name in files:
        fp = Path(dp) / name
        expected = check(fp, False)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if os.name == "posix":
            flags |= os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(fp, flags), "rb") as f:
            if not os.path.samestat(expected, os.fstat(f.fileno())):
                raise RuntimeError("file replaced before import")
            manifest[fp.relative_to(verified_root).as_posix()] = hashlib.file_digest(f, "sha256").hexdigest()
if hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest() != _manifest:
    raise RuntimeError("companion inventory drifted before import")
if not os.path.samestat(root_stat, check(verified_root, True)):
    raise RuntimeError("staging directory changed before import")
sys.path.append(str(verified_root))

import goodfence
gf_file = Path(goodfence.__file__).resolve()
try:
    gf_file.relative_to(verified_root)
except ValueError as exc:
    raise RuntimeError(f"goodfence imported from untrusted path: {gf_file}") from exc

if mode == "--probe":
    root_ro = os.name != "posix" or ((os.stat(verified_root).st_mode & 0o222) == 0)
    print(json.dumps({
        "ok": True,
        "flags": {"isolated": sys.flags.isolated, "no_site": sys.flags.no_site},
        "dont_write_bytecode": sys.flags.dont_write_bytecode,
        "sys_path": list(sys.path),
        "goodfence_file": str(gf_file),
        "extracted_readonly": root_ro,
        "site_loaded": "site" in sys.modules,
        "sitecustomize_loaded": "sitecustomize" in sys.modules,
        "usercustomize_loaded": "usercustomize" in sys.modules,
        "cwd": os.getcwd(),
        "argv": list(sys.argv),
    }, sort_keys=True))
    raise SystemExit(0)

from goodfence.cli import main as gf_main
raise SystemExit(gf_main(["review", *rest]))
"""


def launch_verified_companion(
    python_exe: Path,
    wheel_path: Path,
    expected_wheel_sha256: str,
    extracted_root: Path,
    subcommand: str,
    extra_args: Sequence[str] = (),
    *,
    cwd: Path | None = None,
    probe_only: bool = False,
    injected_env_for_trap_test: Mapping[str, str] | None = None,
    timeout_s: float = 30.0,
    expected_python_realpath: Path | None = None,
    expected_python_version: tuple[int, ...] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Launch pinned CPython with `-I -S -B` after verifying wheel + extracted inventory (explicit `review` only)."""
    if subcommand != "review":
        raise CompanionIsolationError(
            f"only explicit `review` may launch the qualified Python companion (refused {subcommand!r})"
        )
    spec, members = _verify(
        python_exe,
        wheel_path,
        expected_wheel_sha256,
        extracted_root,
        expected_python_realpath=expected_python_realpath,
        expected_python_version=expected_python_version,
    )

    strip_prefixes = ("PYTHON", "GOODFENCE_FAILPOINT")
    strip_exact = {"VIRTUAL_ENV", "CONDA_PREFIX"}
    env = {k: v for k, v in os.environ.items() if k not in strip_exact and not k.startswith(strip_prefixes)}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if injected_env_for_trap_test:
        env.update(injected_env_for_trap_test)

    mode_arg = "--probe" if probe_only else "--run"
    # Never add the caller's inventory or the wheel pathname to the child's import path.
    parent = Path(pwd.getpwuid(os.geteuid()).pw_dir) if os.name == "posix" else Path(tempfile.gettempdir())
    _check_ancestors(parent)
    _check_node(parent, True)
    root = Path(tempfile.mkdtemp(prefix=".gf-companion-", dir=parent))
    try:
        digest = _stage(root, members)
        cmd = [
            str(spec.python_exe), "-I", "-S", "-B", "-c", _COMPANION_BOOTSTRAP,
            str(root), mode_arg, digest, str(spec.python_exe), ".".join(map(str, spec.python_version)), *extra_args,
        ]
        return subprocess.run(
            cmd, cwd=str(cwd.resolve()) if cwd is not None else None, env=env,
            capture_output=True, text=True, timeout=timeout_s, check=False,
        )
    finally:
        if os.name == "posix":
            for path, _, _ in os.walk(root, followlinks=False):
                os.chmod(path, 0o700, follow_symlinks=False)
        shutil.rmtree(root)
