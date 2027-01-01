#!/usr/bin/env python3
"""Write one CycloneDX 1.6 component list for all native programs of a release. Offline, stdlib only.

Every package of rust/Cargo.lock is listed with the checksum that Cargo enforces. `goodfence:linked-into` names the
programs that contain it; a package without it only takes part in the build, or belongs to a system we do not ship.
The output depends on the lock file, the crate archives, the toolchains and SOURCE_DATE_EPOCH, not on the programs:
the attestation of the release binds this list to their digests.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
import tomllib
import uuid
from pathlib import Path

REPO_URL = "https://github.com/st-n/goodfence"


def _load(name: str):
    # `python3 -I` leaves the script's folder out of sys.path, and PyPI also has a module named `packaging`.
    spec = importlib.util.spec_from_file_location(f"goodfence_{name}", Path(__file__).with_name(f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _compiler() -> str:
    text = subprocess.run(["rustc", "-vV"], check=True, capture_output=True, text=True).stdout
    return re.search(r"^release: (\S+)$", text, re.M).group(1)


def _library(name: str, version: str, license_expression: str, platforms: list[str], **extra: object) -> dict:
    purl = f"pkg:cargo/{name}@{version}"
    row = {"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl,
           "licenses": [{"expression": license_expression}], "scope": "required" if platforms else "excluded", **extra}
    if platforms:
        row["properties"] = [{"name": "goodfence:linked-into", "value": p} for p in platforms]
    return row


def _windows_runtimes(platforms: list[str], release: str) -> list[dict]:
    """The libraries of llvm-mingw that the linker puts into the Windows program. Their version is the one of llvm-mingw."""
    rows = []
    for name, licenses, what in (
            ("mingw-w64-runtime", [{"license": {"id": "ZPL-2.1"}}, {"license": {"name": "gdtoa notice of Lucent Technologies"}}], "start of the program and C functions"),
            ("libunwind", [{"expression": "Apache-2.0 WITH LLVM-exception"}], "stack unwinder of LLVM")):
        purl = f"pkg:github/mstorsjo/llvm-mingw@{release}#{name}"
        rows.append({**_library(name, release, "", platforms), "purl": purl, "bom-ref": purl, "licenses": licenses,
                     "description": f"{what}, linked from llvm-mingw {release}"})
    return rows


def build(root: Path, cache: list[str], source_date_epoch: str | None) -> dict:
    notices, native = _load("gen_notices"), _load("build_native")
    targets = native.RELEASE_TARGETS
    if source_date_epoch is None or not re.fullmatch(r"[0-9]{1,12}", source_date_epoch):
        notices.stop("SOURCE_DATE_EPOCH must be set to a non-negative integer")
    raw = (root / "rust/Cargo.lock").read_bytes()
    packages = tomllib.loads(raw.decode())["package"]
    own = [p for p in packages if "source" not in p]
    if len(own) != 1:
        notices.stop(f"expected one package of our own, found {[p['name'] for p in own]}")
    version = own[0]["version"]
    linked = notices.linked(root / "rust/Cargo.toml", targets)
    libraries = []
    for p in sorted((p for p in packages if "source" in p), key=lambda p: (p["name"], p["version"])):
        meta, _ = notices.archive(p, cache)
        libraries.append(_library(p["name"], p["version"], notices.spdx(meta["license"]), linked.pop((p["name"], p["version"]), []),
                                  hashes=[{"alg": "SHA-256", "content": p["checksum"]}]))
    linked.pop((own[0]["name"], version), None)
    if linked:
        notices.stop(f"linked but not in Cargo.lock: {sorted(linked)}")
    compiler = _compiler()
    std = {**_library("std", compiler, "MIT OR Apache-2.0", list(targets)), "purl": f"pkg:generic/rust-std@{compiler}",
           "bom-ref": f"pkg:generic/rust-std@{compiler}", "description": "Rust standard library, linked by the compiler"}
    # It has a license of its own. COPYRIGHT-library.html does not mention it, docs/THIRD_PARTY_NOTICES.md does.
    builtins = {**_library("compiler_builtins", compiler, "MIT AND Apache-2.0 WITH LLVM-exception AND (MIT OR Apache-2.0)", list(targets)),
                "purl": f"pkg:generic/rust-compiler_builtins@{compiler}", "bom-ref": f"pkg:generic/rust-compiler_builtins@{compiler}",
                "description": "Arithmetic and other helpers that the Rust compiler calls, a part of its toolchain"}
    parts = [std, builtins, *_windows_runtimes([p for p in targets if p.startswith("win")], native.LLVM_MINGW), *libraries]
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'{REPO_URL}/native-sbom/{version}/{hashlib.sha256(raw).hexdigest()}')}",
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(source_date_epoch))),
            "component": {"type": "application", "bom-ref": "goodfence-native", "name": "goodfence-native", "version": version,
                          "licenses": [{"license": {"id": "Apache-2.0"}}], "externalReferences": [{"type": "vcs", "url": REPO_URL}]},
            "properties": [{"name": "goodfence:cargo-lock-sha256", "value": hashlib.sha256(raw).hexdigest()}],
        },
        "components": parts,
        "dependencies": [{"ref": "goodfence-native", "dependsOn": sorted(c["bom-ref"] for c in parts if c["scope"] == "required")}],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--cache", action="append", default=[])
    args = ap.parse_args()
    cache = args.cache or [os.path.join(os.environ.get("CARGO_HOME", "~/.cargo"), "registry/cache/*")]
    sbom = build(args.root, cache, os.environ.get("SOURCE_DATE_EPOCH"))
    with args.out.open("x", encoding="ascii", newline="\n") as out:
        out.write(json.dumps(sbom, sort_keys=True, indent=2, ensure_ascii=True) + "\n")
    linked = sum(c["scope"] == "required" for c in sbom["components"])
    print(f"component list written: {args.out.name} ({len(sbom['components'])} components, {linked} linked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
