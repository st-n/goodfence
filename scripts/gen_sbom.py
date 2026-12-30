#!/usr/bin/env python3
"""Deterministic CycloneDX 1.6 SBOM for a goodfence release pair (stdlib-only, safe under `python3 -I -S`).

Lists the wheel and sdist (SHA-256/512), the hashed build closure as `excluded` libraries and zero
runtime dependencies. Output depends only on the artifacts, the constraints file and SOURCE_DATE_EPOCH.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
import time
import uuid
import zipfile
from pathlib import Path

REPO_URL = "https://github.com/st-n/goodfence"
SERIAL_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, REPO_URL + "/sbom")
_VERSION = r"[0-9][0-9A-Za-z.+!]*"
_WHEEL = re.compile(rf"goodfence-({_VERSION})-py3-none-any\.whl")
_SDIST = re.compile(rf"goodfence-({_VERSION})\.tar\.gz")
_PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9A-Za-z.+!-]+)")
_HASH = re.compile(r"--hash=sha256:([0-9a-f]{64})")
_MAX_ARTIFACT = 64 << 20
_MAX_METADATA = 1 << 20


class SbomError(Exception):
    """A refusal: the inputs cannot produce a trustworthy SBOM."""


def _read_regular(path: Path, limit: int) -> bytes:
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise SbomError(f"{path.name}: must be a regular file of at most {limit} bytes")
        return path.read_bytes()
    except OSError as exc:
        raise SbomError(f"{path.name}: cannot read ({exc.strerror})") from None


def _metadata_version(raw: bytes, where: str) -> str:
    for line in raw.decode("utf-8", "replace").split("\n\n", 1)[0].splitlines():
        if line.startswith("Version: "):
            return line[len("Version: "):].strip()
    raise SbomError(f"{where}: no Version header")


def _wheel_version(name: str, data: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        names = [n for n in zf.namelist() if re.fullmatch(r"goodfence-[^/]+\.dist-info/METADATA", n)]
        if len(names) != 1 or zf.getinfo(names[0]).file_size > _MAX_METADATA:
            raise SbomError(f"{name}: expected exactly one bounded dist-info/METADATA")
        return _metadata_version(zf.read(names[0]), name)


def _sdist_version(name: str, data: bytes) -> str:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        member = tf.getmember(f"{name[:-len('.tar.gz')]}/PKG-INFO")
        stream = tf.extractfile(member) if member.isreg() and member.size <= _MAX_METADATA else None
        if stream is None:
            raise SbomError(f"{name}: PKG-INFO must be a bounded regular file")
        return _metadata_version(stream.read(), name)


def release_version(wheel: tuple[str, bytes], sdist: tuple[str, bytes]) -> str:
    """Return the single version shared by both file names and both embedded metadata files."""
    wm, sm = _WHEEL.fullmatch(wheel[0]), _SDIST.fullmatch(sdist[0])
    if wm is None or sm is None:
        raise SbomError("artifact names must be goodfence-<V>-py3-none-any.whl and goodfence-<V>.tar.gz")
    try:
        found = {wm.group(1), sm.group(1), _wheel_version(*wheel), _sdist_version(*sdist)}
    except (OSError, KeyError, EOFError, zipfile.BadZipFile, tarfile.TarError) as exc:
        raise SbomError(f"cannot read release metadata: {type(exc).__name__}") from None
    if len(found) != 1:
        raise SbomError(f"wheel and sdist versions are inconsistent: {sorted(found)}")
    return found.pop()


def parse_constraints(text: str) -> list[tuple[str, str, list[str]]]:
    """Parse a `uv pip compile --generate-hashes` file into sorted (name, version, sha256s) rows."""
    logical: list[str] = []
    pending = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not pending and (not line or line.startswith("#")):
            continue
        line = line.split(" #", 1)[0].rstrip() if not line.startswith("--hash") else line
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        logical.append(pending + line)
        pending = ""
    if pending:
        raise SbomError("constraints file ends with a dangling line continuation")
    rows: dict[str, tuple[str, str, list[str]]] = {}
    for entry in logical:
        head, *opts = entry.split()
        pin = _PIN.fullmatch(head)
        hashes = [m.group(1) for opt in opts if (m := _HASH.fullmatch(opt))]
        if pin is None or not hashes or len(hashes) != len(opts):
            raise SbomError(f"constraint {head!r} needs an exact name==version pin and only --hash=sha256 options")
        name = re.sub(r"[-_.]+", "-", pin.group(1)).lower()
        if name in rows:
            raise SbomError(f"duplicate constraint for {name!r}")
        rows[name] = (name, pin.group(2), sorted(set(hashes)))
    if not rows:
        raise SbomError("constraints file pins no build requirements")
    return [rows[k] for k in sorted(rows)]


def _source_date(value: str | None) -> str:
    if value is None or not re.fullmatch(r"[0-9]{1,12}", value):
        raise SbomError("SOURCE_DATE_EPOCH must be set to a non-negative integer")
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(value)))


def build_sbom(wheel: Path, sdist: Path, constraints: Path, source_date_epoch: str | None) -> dict:
    pair = [(p.name, _read_regular(p, _MAX_ARTIFACT)) for p in (wheel, sdist)]
    version = release_version(pair[0], pair[1])
    timestamp = _source_date(source_date_epoch)
    try:
        closure = parse_constraints(_read_regular(constraints, _MAX_METADATA).decode("utf-8"))
    except UnicodeDecodeError:
        raise SbomError("constraints file is not UTF-8") from None
    files, digests = [], []
    for name, data in pair:
        sha256, sha512 = hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest()
        digests.append(sha256)
        files.append({
            "type": "file", "bom-ref": f"file:{name}", "name": name, "version": version,
            "hashes": [{"alg": "SHA-256", "content": sha256}, {"alg": "SHA-512", "content": sha512}],
        })
    libraries = [{
        "type": "library", "bom-ref": f"pkg:pypi/{name}@{ver}", "name": name, "version": ver,
        "purl": f"pkg:pypi/{name}@{ver}", "scope": "excluded",
        "hashes": [{"alg": "SHA-256", "content": h} for h in hashes],
        "properties": [{"name": "goodfence:role", "value": "build-backend-closure"}],
    } for name, ver, hashes in closure]
    tool_sha = hashlib.sha256(_read_regular(Path(__file__), _MAX_METADATA)).hexdigest()
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid5(SERIAL_NAMESPACE, ','.join(sorted(digests)))}",
        "metadata": {
            "timestamp": timestamp,
            "tools": {"components": [{
                "type": "application", "group": "goodfence", "name": "gen_sbom.py", "version": version,
                "hashes": [{"alg": "SHA-256", "content": tool_sha}],
            }]},
            "component": {
                "type": "application", "bom-ref": "goodfence", "name": "goodfence", "version": version,
                "purl": f"pkg:pypi/goodfence@{version}",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "externalReferences": [{"type": "vcs", "url": REPO_URL}],
            },
        },
        "components": files + libraries,
        "dependencies": [{"ref": "goodfence", "dependsOn": []}],
    }


def render(sbom: dict) -> bytes:
    return (json.dumps(sbom, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def _write_new(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags, 0o644)
    except OSError as exc:
        raise SbomError(f"cannot create {path.name} ({exc.strerror}); refusing to overwrite") from None
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate a deterministic CycloneDX 1.6 SBOM for goodfence")
    for opt in ("--wheel", "--sdist", "--constraints", "--out"):
        ap.add_argument(opt, type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        sbom = build_sbom(args.wheel, args.sdist, args.constraints, os.environ.get("SOURCE_DATE_EPOCH"))
        _write_new(args.out, render(sbom))
    except SbomError as exc:
        print(f"gen_sbom: error: {ascii(str(exc))[1:-1]}", file=sys.stderr)
        return 1
    print(f"SBOM written: {args.out.name} ({len(sbom['components'])} components)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
