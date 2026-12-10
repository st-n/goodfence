#!/usr/bin/env python3
"""Lean release builder for goodfence: builds wheel + sdist, verifies clean-room export, writes SHA256SUMS."""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path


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
        _run(["uv", "run", "pytest", "-q"], cwd=repo_abs)

    _run(["uv", "build", "--out-dir", str(out_abs)], cwd=repo_abs)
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build and verify goodfence wheel and sdist")
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent)
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--denylist", type=Path, default=None)
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args(argv)
    try:
        build_release(repo=args.repo, out_dir=args.out_dir, denylist=args.denylist, skip_tests=args.skip_tests)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
