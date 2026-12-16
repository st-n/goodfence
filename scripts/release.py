#!/usr/bin/env python3
"""Lean release builder for goodfence: pure-Python wheel+sdist OR --native reproducible Rust supply chain."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Sequence


def _run(cmd: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(cwd), text=True, capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_release(
    *,
    repo: Path,
    out_dir: Path,
    denylist: Path | None = None,
    skip_tests: bool = False,
) -> tuple[Path, Path]:
    repo_abs = repo.resolve()
    out_abs = out_dir.resolve()
    out_abs.mkdir(parents=True, exist_ok=True)

    st = _run(["git", "--no-optional-locks", "status", "--porcelain"], cwd=repo_abs)
    if st.stdout.strip():
        raise RuntimeError(f"working tree is dirty; commit or clean changes first:\n{st.stdout}")

    if not skip_tests:
        _run(["uv", "run", "--locked", "pytest", "-q"], cwd=repo_abs)

    constraints = repo_abs / ".github" / "release" / "build-constraints.txt"
    _run(
        [
            "uv",
            "build",
            "--no-create-gitignore",
            "--build-constraints",
            str(constraints),
            "--require-hashes",
            "--out-dir",
            str(out_abs),
        ],
        cwd=repo_abs,
    )
    wheels = sorted(out_abs.glob("*.whl"))
    sdists = sorted(out_abs.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise RuntimeError(f"expected 1 wheel and 1 sdist in {out_abs}, found wheels={wheels} sdists={sdists}")

    wheel, sdist = wheels[0], sdists[0]
    verify_cmd = [
        sys.executable,
        "-I",
        "-S",
        str(repo_abs / "scripts" / "verify_export.py"),
        "--wheel",
        str(wheel),
        "--sdist",
        str(sdist),
        "--inventory",
        str(repo_abs / "export" / "INVENTORY.txt"),
    ]
    if denylist is not None:
        verify_cmd.extend(["--denylist", str(denylist.resolve())])
    vproc = _run(verify_cmd, cwd=repo_abs)
    print(vproc.stdout.strip())

    sums = [f"{_sha256(p)}  {p.name}\n" for p in (wheel, sdist)]
    (out_abs / "SHA256SUMS").write_text("".join(sums), encoding="utf-8")
    print(f"Release artifacts verified:\n  {wheel}\n  {sdist}\n  {out_abs / 'SHA256SUMS'}")
    return wheel, sdist


def _load_native_modules(repo_abs: Path):
    """Load packaging/native/*.py directly by path (immune to PyPA `packaging` shadowing)."""
    import importlib.util

    native_dir = repo_abs / "packaging" / "native"
    loaded = []
    for mod_name in ("build_native", "verify_native", "manifests"):
        full_name = f"_goodfence_native_{mod_name}"
        if full_name in sys.modules:
            loaded.append(sys.modules[full_name])
            continue
        spec = importlib.util.spec_from_file_location(full_name, native_dir / f"{mod_name}.py")
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load {native_dir / f'{mod_name}.py'}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[full_name] = mod
        spec.loader.exec_module(mod)
        loaded.append(mod)
    return tuple(loaded)


def build_native_release(
    *,
    repo: Path,
    out_dir: Path,
    target_triple: str | None = None,
    platform_tag: str | None = None,
    python_tag: str = "py3",
    denylist: Path | None = None,
    sign_cmd: Sequence[str] | None = None,
    verify_sign_cmd: Sequence[str] | None = None,
    expected_signer_subject: str | None = None,
    expected_signer_thumbprint: str | None = None,
    require_signed: bool = False,
    allow_unsigned_dev: bool = False,
    release_base_url: str = "https://github.com/st-n/goodfence/releases/download",
    source_date_epoch: int | None = None,
    skip_dirty_check: bool = False,
    offline: bool = False,
) -> dict[str, object]:
    """Orchestrate native double-build, Authenticode verification, zero-failpoint gate, wheel/ZIP staging, and manifests."""
    repo_abs = repo.resolve()
    out_abs = out_dir.resolve()
    out_abs.mkdir(parents=True, exist_ok=True)

    if not skip_dirty_check:
        st = _run(["git", "--no-optional-locks", "status", "--porcelain"], cwd=repo_abs)
        if st.stdout.strip():
            raise RuntimeError(f"working tree is dirty; commit or clean changes first:\n{st.stdout}")

    build_native, verify_native, manifests = _load_native_modules(repo_abs)
    epoch = source_date_epoch if source_date_epoch is not None else build_native.DEFAULT_SOURCE_DATE_EPOCH
    rust_dir = repo_abs / "rust"
    resolved_target = target_triple or build_native.host_target_triple()
    resolved_plat = platform_tag or build_native.default_platform_tag(resolved_target)
    is_win = "windows" in resolved_target.lower() or resolved_plat.startswith("win")
    effective_require_signed = require_signed or (is_win and not allow_unsigned_dev)

    receipt = build_native.build_reproducible_native(
        rust_dir=rust_dir,
        out_dir=out_abs,
        target_triple=target_triple,
        source_date_epoch=epoch,
        sign_cmd=sign_cmd,
        require_signed=effective_require_signed,
        emit_pe_templates=True,
        offline=offline,
    )
    binary_path = Path(receipt.binary_path)

    # Authenticate BEFORE executing binary! Never emit signed=true unless verify_authenticode returned 0 findings.
    verified_signed = False
    if receipt.signed or effective_require_signed or verify_sign_cmd is not None:
        sig_findings = verify_native.verify_authenticode(
            binary_path,
            verify_cmd=verify_sign_cmd,
            expected_subject=expected_signer_subject,
            expected_thumbprint=expected_signer_thumbprint,
            require_timestamp=True,
        )
        if sig_findings:
            raise RuntimeError(f"Authenticode verification failed: {json.dumps(sig_findings)}")
        verified_signed = True

    check_runtime = target_triple is None or target_triple == build_native.host_target_triple()
    fp_findings = verify_native.verify_zero_failpoints(
        binary_path, check_runtime=check_runtime, expected_platform=resolved_plat, expected_sha256=receipt.sha256
    )
    if fp_findings:
        raise RuntimeError(f"QA-M5-1 zero-failpoint gate failed: {json.dumps(fp_findings)}")

    license_path = repo_abs / "LICENSE"
    readme_path = repo_abs / "README.md"

    wheel_path = build_native.build_platform_wheel(
        binary_path=binary_path,
        version=receipt.version,
        platform_tag=resolved_plat,
        python_tag=python_tag,
        license_path=license_path,
        out_dir=out_abs,
        source_date_epoch=epoch,
        binary_name=receipt.binary_name,
    )
    zip_path = build_native.build_release_zip(
        binary_path=binary_path,
        version=receipt.version,
        target_triple=receipt.target_triple,
        license_path=license_path,
        readme_path=readme_path if readme_path.is_file() else None,
        out_dir=out_abs,
        source_date_epoch=epoch,
        binary_name=receipt.binary_name,
    )

    # Clean-room export verification under python -I -S with --platform-wheel
    verify_cmd = [
        sys.executable,
        "-I",
        "-S",
        str(repo_abs / "scripts" / "verify_export.py"),
        "--wheel",
        str(wheel_path),
        "--platform-wheel",
    ]
    if denylist is not None:
        verify_cmd.extend(["--denylist", str(denylist.resolve())])
    vproc = _run(verify_cmd, cwd=repo_abs)
    print(vproc.stdout.strip())

    pw_findings = verify_native.verify_platform_wheel(
        wheel_path,
        expected_binary_sha256=receipt.sha256,
        check_zero_failpoints=True,
        check_failpoint_runtime=check_runtime,
        verify_signer_cmd=verify_sign_cmd,
        expected_subject=expected_signer_subject,
        expected_thumbprint=expected_signer_thumbprint,
        require_signature=effective_require_signed,
        allow_unsigned_dev=allow_unsigned_dev,
        denylist_path=denylist,
    )
    if pw_findings:
        raise RuntimeError(f"Platform wheel native verification failed: {json.dumps(pw_findings)}")

    zip_sha = _sha256(zip_path)
    archive_url = f"{release_base_url.rstrip('/')}/v{receipt.version}/{zip_path.name}"
    manifest_spec = manifests.ChannelManifestInputs(
        version=receipt.version,
        target_triple=receipt.target_triple,
        binary_name=receipt.binary_name,
        binary_sha256=receipt.sha256,
        archive_name=zip_path.name,
        archive_sha256=zip_sha,
        archive_url=archive_url,
        signer_subject=expected_signer_subject if verified_signed else None,
        signer_thumbprint=expected_signer_thumbprint if verified_signed else None,
        signed=verified_signed,
    )
    manifest_files = manifests.write_channel_manifests(manifest_spec, out_abs / "manifests")

    staged_files = sorted(
        [binary_path, wheel_path, zip_path, *manifest_files.values()],
        key=lambda p: p.relative_to(out_abs).as_posix(),
    )
    sums = [f"{_sha256(p)}  {p.relative_to(out_abs).as_posix()}\n" for p in staged_files]
    sums_path = out_abs / "SHA256SUMS"
    sums_path.write_text("".join(sums), encoding="utf-8", newline="\n")

    print(
        f"Native release artifacts verified:\n"
        f"  binary: {binary_path} (sha256={receipt.sha256})\n"
        f"  wheel:  {wheel_path}\n"
        f"  zip:    {zip_path}\n"
        f"  sums:   {sums_path}"
    )
    return {
        "version": receipt.version,
        "pep440_version": receipt.pep440_version,
        "target_triple": receipt.target_triple,
        "binary": str(binary_path),
        "binary_sha256": receipt.sha256,
        "wheel": str(wheel_path),
        "zip": str(zip_path),
        "zip_sha256": zip_sha,
        "manifests": {k: str(v) for k, v in manifest_files.items()},
        "sha256sums": str(sums_path),
        "signed": verified_signed,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build and verify goodfence pure-Python or --native release artifacts")
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent)
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--denylist", type=Path, default=None)
    ap.add_argument("--skip-tests", action="store_true")
    ap.add_argument("--native", action="store_true", help="Build reproducible native Rust binary, platform wheel, ZIP & manifests")
    ap.add_argument("--target", default=None, help="Rust target triple for --native mode")
    ap.add_argument("--platform-tag", default=None, help="PEP 425 wheel platform tag for --native mode")
    ap.add_argument("--python-tag", default="py3", help="PEP 425 wheel python tag (py3 or cp311)")
    ap.add_argument("--sign-cmd", nargs="+", default=None, help="Owner-controlled signing command (use {artifact})")
    ap.add_argument("--verify-sign-cmd", nargs="+", default=None, help="Signature verification command (use {artifact})")
    ap.add_argument("--expected-signer-subject", default=None)
    ap.add_argument("--expected-signer-thumbprint", default=None)
    ap.add_argument("--require-signed", action="store_true")
    ap.add_argument("--allow-unsigned-dev", action="store_true")
    ap.add_argument("--release-base-url", default="https://github.com/st-n/goodfence/releases/download")
    ap.add_argument("--source-date-epoch", type=int, default=None)
    ap.add_argument("--skip-dirty-check", action="store_true")
    ap.add_argument("--offline", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.native:
            build_native_release(
                repo=args.repo,
                out_dir=args.out_dir,
                target_triple=args.target,
                platform_tag=args.platform_tag,
                python_tag=args.python_tag,
                denylist=args.denylist,
                sign_cmd=args.sign_cmd,
                verify_sign_cmd=args.verify_sign_cmd,
                expected_signer_subject=args.expected_signer_subject,
                expected_signer_thumbprint=args.expected_signer_thumbprint,
                require_signed=args.require_signed,
                allow_unsigned_dev=args.allow_unsigned_dev,
                release_base_url=args.release_base_url,
                source_date_epoch=args.source_date_epoch,
                skip_dirty_check=args.skip_dirty_check,
                offline=args.offline,
            )
        else:
            build_release(repo=args.repo, out_dir=args.out_dir, denylist=args.denylist, skip_tests=args.skip_tests)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
