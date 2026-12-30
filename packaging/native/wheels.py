#!/usr/bin/env python3
"""Write the packages of a release for PyPI: one wheel per system, and a source package that only says "no program for this system".

It starts from the published archives and never builds: verify_release.py must accept them first, with the checksums
that were made for the release, and the program in a wheel is byte for byte the accepted one.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Sequence


def _load_verify_release():
    # `python3 -I` leaves the script's folder out of sys.path.
    spec = importlib.util.spec_from_file_location("goodfence_verify_release", Path(__file__).with_name("verify_release.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


release = _load_verify_release()


def pack_refusal(version: str, license_text: bytes, epoch: int) -> bytes:
    """Return the source package. It holds no engine; its build backend ends with a sentence for the person."""
    files = {
        "LICENSE": license_text,
        "PKG-INFO": release.load("build_native").package_metadata(version, ["LICENSE"]),
        "no_program.py": Path(__file__).with_name("no_program.py").read_text(encoding="utf-8").encode(),
        "pyproject.toml": b'[build-system]\nrequires = []\nbuild-backend = "no_program"\nbackend-path = ["."]\n',
    }
    # Without an entry for the folder: scripts/verify_export.py scans source packages, and it reads only plain files.
    return release.pack_gzip(release.pack_tar(f"goodfence-{version}", files, epoch, folder=False))


def build_wheels(folder: Path, version: str, out_dir: Path, source_date_epoch: int,
                 verify_sign_cmd: Sequence[str] | None = None) -> list[Path]:
    """Write all packages into the new folder `out_dir`, or none: they move there together after the last one is checked."""
    build, native = release.load("build_native"), release.load("verify_native")
    programs, _ = release.accept(folder, version, verify_sign_cmd)
    if os.path.lexists(out_dir):
        raise release.Refused(f"{out_dir} exists already")
    with tempfile.TemporaryDirectory(prefix=".gf_wheels_", dir=out_dir.parent) as temp:
        (fresh := Path(temp) / "wheels").mkdir()
        names = []
        for program in programs:
            windows = program.platform.startswith("win")
            (stage := Path(temp) / program.platform).mkdir()
            for name, data in {program.name: program.data, **program.notices}.items():
                (stage / name).write_bytes(data)
            wheel = build.build_platform_wheel(
                binary_path=stage / program.name, version=version, platform_tag=build.default_platform_tag(program.triple),
                license_path=stage / "LICENSE", notice_paths=[stage / n for n in release.NOTICES if n != "LICENSE"],
                out_dir=fresh, source_date_epoch=source_date_epoch)
            findings = native.verify_platform_wheel(
                wheel, expected_binary_sha256=program.sha256, required_notices=release.NOTICES,
                verify_signer_cmd=verify_sign_cmd if windows else None, expected_subject=native.PUBLISHER if windows else None)
            if findings:
                raise release.Refused(f"{wheel.name}: {findings}")
            names.append(wheel.name)
        names.append(f"goodfence-{version}.tar.gz")
        (fresh / names[-1]).write_bytes(pack_refusal(version, programs[0].notices["LICENSE"], source_date_epoch))
        fresh.rename(out_dir)
    return [out_dir / name for name in names]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--archives", type=Path, required=True, help="folder with exactly the native files of a release")
    ap.add_argument("--version", required=True)
    ap.add_argument("--out-dir", type=Path, required=True, help="new folder")
    ap.add_argument("--digests-out", type=Path, required=True, help="new file for the digests of the packages")
    ap.add_argument("--source-date-epoch", type=int, required=True)
    ap.add_argument("--verify-sign-cmd", type=json.loads, default=None, help="JSON list; replaces the check by Windows")
    args = ap.parse_args()
    try:
        packages = build_wheels(args.archives, args.version, args.out_dir, args.source_date_epoch, args.verify_sign_cmd)
    except release.Refused as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1
    with args.digests_out.open("x", encoding="ascii", newline="\n") as out:
        out.writelines(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(packages))
    print(*packages, sep="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
