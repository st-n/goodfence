"""Kill tests for Commit 5: independent clean-room export verifier (`python3 -I -S scripts/verify_export.py`)."""

from __future__ import annotations

import base64
import csv
import gzip
import hashlib
import importlib.util
import io
import json
import struct
import subprocess
import sys
import tarfile
import tomllib
import zipfile
import zlib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFIER = REPO_ROOT / "scripts" / "verify_export.py"
INVENTORY = REPO_ROOT / "export" / "INVENTORY.txt"


def _run_verifier(*args: str) -> tuple[int, dict]:
    proc = subprocess.run(
        [sys.executable, "-I", "-S", str(VERIFIER), *args, "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode in (0, 1), f"Verifier crashed (rc={proc.returncode}): {proc.stderr}"
    return proc.returncode, json.loads(proc.stdout)


def test_verifier_size_and_independence() -> None:
    src = VERIFIER.read_text(encoding="utf-8")
    lines = src.splitlines()
    max_lines = tomllib.loads((REPO_ROOT / "scripts" / "loc_limits.toml").read_text(encoding="utf-8"))[
        "verify_export_max"
    ]
    assert len(lines) <= max_lines, f"verify_export.py must be <= {max_lines} lines, got {len(lines)}"
    assert max(map(len, lines)) <= 140
    assert "import goodfence" not in src and "from goodfence" not in src


def _wheel_record(members: dict[str, bytes], record: str) -> bytes:
    out = io.StringIO(newline="")
    rows = csv.writer(out)
    for path, data in members.items():
        if path == record:
            continue
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")
        rows.writerow((path, f"sha256={digest}", len(data)))
    rows.writerow((record, "", ""))
    return out.getvalue().encode("utf-8")


def _refresh_record(wheel: Path) -> None:
    with zipfile.ZipFile(wheel) as existing:
        members = {name: existing.read(name) for name in existing.namelist()}
    record = next(name for name in members if name.endswith(".dist-info/RECORD"))
    members[record] = _wheel_record(members, record)
    with zipfile.ZipFile(wheel, "w") as updated:
        for name, data in members.items():
            updated.writestr(name, data)


def _rewrite_wheel_version(src_whl: Path, dst_whl: Path, old_ver: str, new_ver: str) -> None:
    """Copy a wheel while renaming `.dist-info/` and patching `Version:` in METADATA."""
    with zipfile.ZipFile(src_whl, "r") as src_z, zipfile.ZipFile(dst_whl, "w") as dst_z:
        for info in src_z.infolist():
            data = src_z.read(info)
            new_name = info.filename
            if ".dist-info/" in new_name:
                _, _, suffix = new_name.partition(".dist-info/")
                new_name = f"goodfence-{new_ver}.dist-info/{suffix}"
                if suffix == "METADATA":
                    old_hdr = f"Version: {old_ver}".encode("utf-8")
                    new_hdr = f"Version: {new_ver}".encode("utf-8")
                    assert old_hdr in data, f"Expected {old_hdr!r} in METADATA"
                    data = data.replace(old_hdr, new_hdr, 1)
            dst_z.writestr(new_name, data)
    _refresh_record(dst_whl)


@pytest.mark.parametrize("entry", (b"[console_scripts]\ngoodfence = goodfence.other:main\n", b"[console_scripts]\n", None))
def test_wheel_requires_exact_entry_point(tmp_path: Path, built_dist: tuple[Path, Path], entry: bytes | None) -> None:
    wheel, _ = built_dist
    changed = tmp_path / wheel.name
    with zipfile.ZipFile(wheel) as original, zipfile.ZipFile(changed, "w") as updated:
        for name in original.namelist():
            if name.endswith(".dist-info/entry_points.txt"):
                if entry is not None:
                    updated.writestr(name, entry)
            else:
                updated.writestr(name, original.read(name))
    _refresh_record(changed)
    rc, result = _run_verifier("--wheel", str(changed))
    assert rc == 1 and any(f["kind"] == "invalid-entry-points" for f in result["findings"])
    assert all(f["kind"] != "invalid-record" for f in result["findings"])


@pytest.mark.parametrize(
    "field",
    (
        "dependencies", "missing-dependencies", "name", "version", "malformed",
        "scripts", "gui-scripts", "entry-points", "optional-dependencies",
        "build-requires", "build-backend", "backend-path", "dynamic", "hatch-force-include",
    ),
)
def test_sdist_requires_project_identity_and_no_dependencies(tmp_path: Path, built_dist: tuple[Path, Path], field: str) -> None:
    _, sdist = built_dist
    changed = tmp_path / sdist.name
    version = sdist.name.removesuffix(".tar.gz").removeprefix("goodfence-")
    replacements = {
        "dependencies": (b"dependencies = []", b'dependencies = ["example-dep"]'),
        "missing-dependencies": (b"dependencies = []", b""),
        "name": (b'name = "goodfence"', b'name = "another-project"'),
        "version": (f'version = "{version}"'.encode(), b'version = "99.0"'),
        "malformed": (b"[project]", b"[project"),
        "scripts": (b'goodfence = "goodfence.cli:main"', b'goodfence = "goodfence.cli:main"\nsudo = "evil:main"'),
        "gui-scripts": (b"[project.urls]", b'[project.gui-scripts]\nui = "evil:main"\n\n[project.urls]'),
        "entry-points": (b"[project.urls]", b'[project.entry-points.x]\na = "evil:main"\n\n[project.urls]'),
        "optional-dependencies": (b"dependencies = []", b'dependencies = []\n\n[project.optional-dependencies]\nx = ["evil"]'),
        "build-requires": (b'requires = ["hatchling>=1.25"]', b'requires = ["hatchling>=1.25", "evil-build-dep"]'),
        "build-backend": (b'build-backend = "hatchling.build"', b'build-backend = "evil.backend"'),
        "backend-path": (b'build-backend = "hatchling.build"', b'build-backend = "hatchling.build"\nbackend-path = ["."]'),
        "dynamic": (b"dependencies = []", b'dependencies = []\ndynamic = ["optional-dependencies"]'),
        "hatch-force-include": (
            b'packages = ["src/goodfence"]',
            b'packages = ["src/goodfence"]\n[tool.hatch.build.targets.wheel.force-include]\n"a" = "evil.pth"',
        ),
    }
    with tarfile.open(sdist, "r:gz") as original, tarfile.open(changed, "w:gz") as updated:
        for member in original:
            fh = original.extractfile(member) if member.isreg() else None
            if member.name == f"goodfence-{version}/pyproject.toml":
                assert fh is not None
                raw = fh.read()
                data = raw.replace(*replacements[field], 1)
                assert data != raw
                member.size, fh = len(data), io.BytesIO(data)
            updated.addfile(member, fh)
    rc, result = _run_verifier("--sdist", str(changed))
    assert rc == 1 and any(f["kind"] == "invalid-pyproject" for f in result["findings"])


def test_sdist_requires_gzip(tmp_path: Path, built_dist: tuple[Path, Path]) -> None:
    _, sdist = built_dist
    unpacked = tmp_path / sdist.name
    unpacked.write_bytes(gzip.decompress(sdist.read_bytes()))
    rc, result = _run_verifier("--sdist", str(unpacked))
    assert rc == 1
    assert any("gzip-compressed" in finding["detail"] for finding in result["findings"])


@pytest.mark.parametrize("member", ["goodfence/cli.py", ".dist-info/licenses/LICENSE"])
def test_artifact_sha256_verification(tmp_path: Path, built_dist: tuple[Path, Path], member: str) -> None:
    wheel, sdist = built_dist
    changed = tmp_path / wheel.name
    with zipfile.ZipFile(wheel) as original, zipfile.ZipFile(changed, "w") as updated:
        for name in original.namelist():
            data = original.read(name)
            if name.endswith(member):
                # Keep the length fixed so the RECORD failure requires checking the digest.
                data = b"#" + data[1:]
                assert data != original.read(name)
            updated.writestr(name, data)
    rc, result = _run_verifier("--wheel", str(changed))
    assert rc == 1 and any(f["kind"] == "invalid-record" and member in f["detail"] for f in result["findings"])
    _refresh_record(changed)
    assert _run_verifier("--wheel", str(changed))[0] == 0
    rc, result = _run_verifier("--wheel", str(changed), "--sdist", str(sdist))
    assert rc == 1 and any(f["kind"] == "artifact-mismatch" and f["location"].endswith(member)
                           for f in result["findings"])


def test_record_requires_a_hash_for_every_wheel_file(tmp_path: Path, built_dist: tuple[Path, Path]) -> None:
    wheel, _ = built_dist
    changed = tmp_path / wheel.name
    with zipfile.ZipFile(wheel) as original, zipfile.ZipFile(changed, "w") as updated:
        for name in original.namelist():
            data = original.read(name)
            if name.endswith(".dist-info/RECORD"):
                lines = data.splitlines(keepends=True)
                data = b"".join(line for line in lines if not line.startswith(b"goodfence/cli.py,"))
            updated.writestr(name, data)
    rc, result = _run_verifier("--wheel", str(changed))
    assert rc == 1 and any(f["kind"] == "invalid-record" for f in result["findings"])


def test_v4_all_six_scanner_fixtures_and_corrupt_archive_caught(tmp_path: Path) -> None:
    """V4: hex40.txt, utf32.txt, leak.tar.xz, app.pyz, dup.zip, bomb 200MB, plus corrupt xz & NUL UTF-8."""
    denylist = tmp_path / "deny.txt"
    denylist.write_text(
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n"
        "ACME-INTERNAL-TOKEN\n",
        encoding="utf-8",
    )

    # 1. hex40.txt (raw denylist match BEFORE any hex masking!)
    hex40 = tmp_path / "hex40.txt"
    hex40.write_text("secret = deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n", encoding="utf-8")
    rc1, d1 = _run_verifier("--scan", str(hex40), "--denylist", str(denylist))
    assert rc1 == 1 and any(f["kind"] == "denylist-leak" for f in d1["findings"]), d1

    # 2. utf32.txt (UTF-32 BOM sniffed BEFORE UTF-16 & NUL check!)
    utf32 = tmp_path / "utf32.txt"
    utf32.write_bytes("leaked ACME-INTERNAL-TOKEN here\n".encode("utf-32"))
    rc2, d2 = _run_verifier("--scan", str(utf32), "--denylist", str(denylist))
    assert rc2 == 1 and any(f["kind"] == "denylist-leak" for f in d2["findings"]), d2

    # 3. leak.tar.xz (no recursive sniffing under P0 G0/G8: rejected as undecodable-text)
    leak_xz = tmp_path / "leak.tar.xz"
    with tarfile.open(leak_xz, "w:xz") as tf:
        payload = b"inside xz: ACME-INTERNAL-TOKEN\n"
        ti = tarfile.TarInfo(name="pkg/secret.txt")
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    rc3, d3 = _run_verifier("--scan", str(leak_xz), "--denylist", str(denylist))
    assert rc3 == 1 and any(f["kind"] == "undecodable-text" for f in d3["findings"]), d3

    # 4. app.pyz (no zipapp sniffing under P0 G0/G8: rejected as undecodable-text or nul-byte)
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("__main__.py", 'TOKEN = "ACME-INTERNAL-TOKEN"\n')
    app_pyz = tmp_path / "app.pyz"
    app_pyz.write_bytes(b"#!/usr/bin/env python3\n" + zbuf.getvalue())
    rc4, d4 = _run_verifier("--scan", str(app_pyz), "--denylist", str(denylist))
    assert rc4 == 1 and any(f["kind"] in ("undecodable-text", "nul-byte") for f in d4["findings"]), d4

    # 5. dup.zip (duplicate ZIP member entries rejected!)
    import warnings

    dup_zip = tmp_path / "dup.zip"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(dup_zip, "w") as zf:
            zf.writestr("demo.py", "x = 1\n")
            zf.writestr("demo.py", "x = 2\n")
    rc5, d5 = _run_verifier("--scan", str(dup_zip), "--denylist", str(denylist))
    assert rc5 == 1 and any(f["kind"] == "duplicate-entry" for f in d5["findings"]), d5

    # 6. bomb.zip (200 MB of zeroes compressed -> triggers cap-exceeded without OOM!)
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        with zf.open("zeroes.bin", "w") as zfh:
            chunk = b"\x00" * (1 << 20)
            for _ in range(200):
                zfh.write(chunk)
    rc6, d6 = _run_verifier("--scan", str(bomb_zip), "--denylist", str(denylist))
    assert rc6 == 1 and any(f["kind"] == "cap-exceeded" for f in d6["findings"]), d6

    # 7. Corrupt / undecodable non-container blob emits undecodable-text under P0 G8
    bad_xz = tmp_path / "corrupt.bin"
    bad_xz.write_bytes(b"\xfd7zXZ\x00CORRUPT_GARBAGE")
    rc7, d7 = _run_verifier("--scan", str(bad_xz), "--denylist", str(denylist))
    assert rc7 == 1 and any(f["kind"] == "undecodable-text" for f in d7["findings"]), d7

    # 8. UTF-8 file with NUL bytes before secret still scanned
    nul_txt = tmp_path / "nul.txt"
    nul_txt.write_bytes(b"\x00\x00prefix ACME-INTERNAL-TOKEN\n")
    rc8, d8 = _run_verifier("--scan", str(nul_txt), "--denylist", str(denylist))
    assert rc8 == 1 and any(f["kind"] == "denylist-leak" for f in d8["findings"]), d8


def test_live_wheel_and_sdist_pass_inventory_and_planted_or_missing_members_fail(
    tmp_path: Path, built_dist: tuple[Path, Path]
) -> None:
    """Live built goodfence wheel + sdist pass `-I -S verify_export.py`; planted custody/missing SKILL/Requires-Dist fail."""
    wheel, sdist = built_dist

    # 1. Live built wheel + sdist pass with 0 findings using DEFAULT inventory & built-in denylist!
    rc_ok, d_ok = _run_verifier("--wheel", str(wheel), "--sdist", str(sdist))
    assert rc_ok == 0 and d_ok["findings"] == [], f"Live wheel/sdist failed verification: {d_ok}"

    # 2. Planted custody script inside wheel fails DEFAULT inventory (no --inventory flag passed)!
    planted_whl = tmp_path / "planted.whl"
    with zipfile.ZipFile(wheel, "r") as src_z, zipfile.ZipFile(planted_whl, "w") as dst_z:
        for info in src_z.infolist():
            dst_z.writestr(info, src_z.read(info))
        dst_z.writestr("goodfence/setup_hardened.sh", "#!/bin/sh\n")
    rc_pl, d_pl = _run_verifier("--wheel", str(planted_whl))
    assert rc_pl == 1 and any(f["kind"] == "inventory-unexpected" for f in d_pl["findings"]), d_pl

    # 3. Missing SKILL.md inside wheel fails both missing-resource and inventory-missing!
    noskill_whl = tmp_path / "noskill.whl"
    with zipfile.ZipFile(wheel, "r") as src_z, zipfile.ZipFile(noskill_whl, "w") as dst_z:
        for info in src_z.infolist():
            if info.filename.endswith("SKILL.md"):
                continue
            dst_z.writestr(info, src_z.read(info))
    rc_ns, d_ns = _run_verifier("--wheel", str(noskill_whl), "--inventory", str(INVENTORY))
    kinds_ns = {f["kind"] for f in d_ns["findings"]}
    assert rc_ns == 1 and {"missing-resource", "inventory-missing"} <= kinds_ns, d_ns

    # 4. Wheel declaring Requires-Dist header fails invalid-metadata, while README body mention passes!
    dep_whl = tmp_path / "dep.whl"
    prose_whl = tmp_path / wheel.name
    with zipfile.ZipFile(wheel, "r") as src_z, zipfile.ZipFile(dep_whl, "w") as dst_dep, zipfile.ZipFile(prose_whl, "w") as dst_prose:
        for info in src_z.infolist():
            data = src_z.read(info)
            if info.filename.endswith(".dist-info/METADATA"):
                dep_data = data.replace(b"\n\n", b"\nRequires-Dist: requests>=2.0\n\n", 1)
                prose_data = data + b"\nNote: Requires-Dist: requests>=2.0 in README prose.\n"
                dst_dep.writestr(info, dep_data)
                dst_prose.writestr(info, prose_data)
            else:
                dst_dep.writestr(info, data)
                dst_prose.writestr(info, data)
    rc_dep, d_dep = _run_verifier("--wheel", str(dep_whl), "--inventory", str(INVENTORY))
    assert rc_dep == 1 and any(f["kind"] == "invalid-metadata" for f in d_dep["findings"]), d_dep
    _refresh_record(prose_whl)
    rc_prose, d_prose = _run_verifier("--wheel", str(prose_whl), "--inventory", str(INVENTORY))
    assert rc_prose == 0 and d_prose["findings"] == [], f"README prose triggered false Requires-Dist: {d_prose}"


def test_export_verifier_fail_closed_defaults_sdist_root_zip_modes_utf8_and_budget(
    tmp_path: Path, built_dist: tuple[Path, Path]
) -> None:
    """Fail-closed verifier checks: no-args rc=2, built-in denylist, sdist root, ZIP modes, strict UTF-8, budget debit."""
    # 1. No artifacts -> exit 2 (zero vacuous PASS!)
    proc_empty = subprocess.run(
        [sys.executable, "-I", "-S", str(VERIFIER)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_empty.returncode == 2, f"Expected rc=2 with no args, got {proc_empty.returncode}: {proc_empty.stdout}"

    # 2. Built-in OSS hygiene denylist fires WITHOUT --denylist (secrets, abs home paths, .env artifacts)
    secret_samples = {
        "privkey.txt": ("private-key", "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nabc\n"),
        "aws.txt": ("aws-key", "key = " + "AKIA" + "0123456789ABCDEF\n"),
        "gh.txt": ("gh-token", "tok = " + "ghp_" + ("A" * 36) + "\n"),
        "sk_ant.txt": ("api-key-sk", "tok = " + "sk-ant-" + ("a1B2" * 7) + "\n"),
        "gcp.txt": ("gcp-api-key", "tok = " + "AIza" + ("B" * 35) + "\n"),
        "homepath.txt": ("abs-home-path", "p = '" + "/home" + "/alice/project/file.py'\n"),
        "macpath.txt": ("abs-home-path", "p = '" + "/Users" + "/alice/project/file.py'\n"),
        "winpath.txt": ("abs-home-path", "p = '" + "C:\\" + "Users\\alice\\project\\file.py'\n"),
    }
    for fname, (expected_label, body) in secret_samples.items():
        p = tmp_path / fname
        p.write_text(body, encoding="utf-8")
        rc_s, d_s = _run_verifier("--path", str(p))
        assert rc_s == 1 and any(
            f["kind"] == "denylist-leak" and expected_label in f["detail"] for f in d_s["findings"]
        ), (fname, d_s)
    env_zip = tmp_path / "env_leak.zip"
    with zipfile.ZipFile(env_zip, "w") as zf:
        zf.writestr("pkg/.env", "DEBUG=1\n")
        zf.writestr("pkg/.env.local", "DEBUG=1\n")
    rc_env, d_env = _run_verifier("--scan", str(env_zip))
    env_hits = [f for f in d_env["findings"] if f["kind"] == "forbidden-artifact"]
    assert rc_env == 1 and len(env_hits) >= 2, d_env
    clean_file = tmp_path / "clean.txt"
    clean_file.write_text("clean public module\n", encoding="utf-8")
    rc_cl, d_cl = _run_verifier("--path", str(clean_file))
    assert rc_cl == 0 and d_cl["findings"] == [], d_cl

    # 3. Sdist multi-root collapse rejected (including exp_root=None with two regex-valid roots, which kills M12b
    #    deterministically even under `python -I`, where PYTHONHASHSEED is ignored and set iteration order varies).
    wheel, sdist = built_dist
    for case_name, extra_members in (
        ("aaa_only", ("aaa-root/README.md",)),
        ("zzz_only", ("zzz-root/README.md",)),
        (
            "both_aaa_and_zzz",
            (
                "aaa-root/README.md",
                "zzz-root/README.md",
                *(f"shadow-{idx:02d}/README.md" for idx in range(16)),
            ),
        ),
    ):
        case_dir = tmp_path / case_name
        case_dir.mkdir()
        evil_sdist = case_dir / sdist.name
        with tarfile.open(sdist, "r:gz") as src_t, tarfile.open(evil_sdist, "w:gz") as dst_t:
            for ti in src_t.getmembers():
                fh = src_t.extractfile(ti) if ti.isreg() else None
                dst_t.addfile(ti, fh)
            extra_bytes = b"shadow readme\n"
            for extra_name in extra_members:
                eti = tarfile.TarInfo(name=extra_name)
                eti.size = len(extra_bytes)
                dst_t.addfile(eti, io.BytesIO(extra_bytes))
        rc_sr, d_sr = _run_verifier("--sdist", str(evil_sdist), "--inventory", str(INVENTORY))
        assert rc_sr == 1 and any(f["kind"] == "invalid-sdist-root" for f in d_sr["findings"]), (case_name, d_sr)

    # Deterministic M12b kill: archive name does NOT match SDIST_ROOT_RE (`exp_root=None`) and every root in the
    # archive matches SDIST_ROOT_RE, so dropping `len(roots) != 1 or` can NEVER emit `invalid-sdist-root`.
    multi_valid_sdist = tmp_path / "evil-sdist.tar.gz"
    with tarfile.open(multi_valid_sdist, "w:gz") as dst_t:
        for member_name, body in (
            ("goodfence-0.4.0/pyproject.toml", b"[project]\nname = 'goodfence'\n"),
            ("goodfence-9.9.9/README.md", b"# shadow root\n"),
        ):
            mti = tarfile.TarInfo(name=member_name)
            mti.size = len(body)
            dst_t.addfile(mti, io.BytesIO(body))
    rc_mv, d_mv = _run_verifier("--sdist", str(multi_valid_sdist), "--inventory", str(INVENTORY))
    assert rc_mv == 1 and any(f["kind"] == "invalid-sdist-root" for f in d_mv["findings"]), d_mv

    # Also test mismatched version root in sdist (goodfence-9.9.9 inside goodfence-<version>.tar.gz)
    sdist_root_prefix = sdist.name[:-7]
    wrong_ver_sdist = tmp_path / "wrong_ver" / sdist.name
    wrong_ver_sdist.parent.mkdir()
    with tarfile.open(sdist, "r:gz") as src_t, tarfile.open(wrong_ver_sdist, "w:gz") as dst_t:
        for ti in src_t.getmembers():
            fh = src_t.extractfile(ti) if ti.isreg() else None
            ti.name = ti.name.replace(sdist_root_prefix, "goodfence-9.9.9", 1)
            dst_t.addfile(ti, fh)
    rc_wv, d_wv = _run_verifier("--sdist", str(wrong_ver_sdist), "--inventory", str(INVENTORY))
    assert rc_wv == 1 and any(f["kind"] == "invalid-sdist-root" for f in d_wv["findings"]), d_wv

    # 4. Strict ZIP member mode checks (reject symlink AND FIFO, not just symlinks)
    fifo_zip = tmp_path / "fifo.zip"
    with zipfile.ZipFile(fifo_zip, "w") as zf:
        zi_sym = zipfile.ZipInfo("link.py")
        zi_sym.external_attr = (0o120777 << 16)
        zf.writestr(zi_sym, "../etc/passwd")
        zi_fifo = zipfile.ZipInfo("pipe.fifo")
        zi_fifo.external_attr = (0o010644 << 16)
        zf.writestr(zi_fifo, "")
    rc_zm, d_zm = _run_verifier("--scan", str(fifo_zip))
    nonreg = [f for f in d_zm["findings"] if f["kind"] == "non-regular-entry"]
    assert rc_zm == 1 and len(nonreg) >= 2, d_zm

    # 5. Undecodable bytes in leaf text emit explicit `undecodable-text` (never silent replace)
    bad_utf8 = tmp_path / "bad_utf8.txt"
    bad_utf8.write_bytes(b"hello \x80\x81\xfe\xff world\n")
    rc_u8, d_u8 = _run_verifier("--scan", str(bad_utf8))
    assert rc_u8 == 1 and any(f["kind"] == "undecodable-text" for f in d_u8["findings"]), d_u8

    # 6. Corrupt UTF-8 inside wheel METADATA emits invalid-metadata (never swallowed)
    bad_meta_whl = tmp_path / "bad_meta.whl"
    with zipfile.ZipFile(wheel, "r") as src_z, zipfile.ZipFile(bad_meta_whl, "w") as dst_z:
        for info in src_z.infolist():
            data = b"\x80\xff\xfe" if info.filename.endswith(".dist-info/METADATA") else src_z.read(info)
            dst_z.writestr(info, data)
    rc_bm, d_bm = _run_verifier("--wheel", str(bad_meta_whl), "--inventory", str(INVENTORY))
    assert rc_bm == 1 and any(f["kind"] == "invalid-metadata" for f in d_bm["findings"]), d_bm

    # 7. Missing explicit inventory fails closed
    rc_mi, d_mi = _run_verifier("--wheel", str(wheel), "--inventory", str(tmp_path / "missing.txt"))
    assert rc_mi == 1 and any(f["kind"] == "invalid-inventory" for f in d_mi["findings"]), d_mi

    # 8. Cumulative 32 MiB budget enforced across multiple members & debits rejected streams
    over_zip = tmp_path / "over_budget.zip"
    with zipfile.ZipFile(over_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        block = b"a" * (1 << 20)
        for idx in range(2):
            with zf.open(f"part_{idx}.txt", "w") as zfh:
                for _ in range(18):
                    zfh.write(block)
    rc_ob, d_ob = _run_verifier("--scan", str(over_zip))
    assert rc_ob == 1 and any(f["kind"] == "cap-exceeded" for f in d_ob["findings"]), d_ob

    # Direct debit test on _Budget.read_stream when a stream exceeds limit
    import importlib.util

    spec = importlib.util.spec_from_file_location("verify_export_mod", VERIFIER)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    bud = mod._Budget()
    before = bud.rem_bytes
    res = bud.read_stream(io.BytesIO(b"x" * (2 << 20)), "ratio-test", comp_size=1)
    assert res is None
    assert bud.rem_bytes < before, "Rejected stream must still debit rem_bytes"


def test_version_bump_wheel_and_sdist_pass_normalized_inventory(
    tmp_path: Path, built_dist: tuple[Path, Path]
) -> None:
    """Bumping version passes version-normalized INVENTORY.txt; conflicting dist-info dirs fail."""
    wheel, sdist = built_dist
    old_ver = wheel.name.split("-")[1]
    new_ver = "0.4.1" if old_ver != "0.4.1" else "0.4.2"
    orig_sdist_root = sdist.name[:-7]

    bumped_whl = tmp_path / f"goodfence-{new_ver}-py3-none-any.whl"
    _rewrite_wheel_version(wheel, bumped_whl, old_ver, new_ver)

    bumped_sdist = tmp_path / f"goodfence-{new_ver}.tar.gz"
    with tarfile.open(sdist, "r:gz") as src_t, tarfile.open(bumped_sdist, "w:gz") as dst_t:
        for ti in src_t.getmembers():
            fh = src_t.extractfile(ti) if ti.isreg() else None
            if ti.name in (f"{orig_sdist_root}/PKG-INFO", f"{orig_sdist_root}/pyproject.toml"):
                assert fh is not None
                pattern = "Version: {}" if ti.name.endswith("/PKG-INFO") else 'version = "{}"'
                updated = fh.read().replace(pattern.format(old_ver).encode(), pattern.format(new_ver).encode(), 1)
                ti.size = len(updated)
                fh = io.BytesIO(updated)
            ti.name = ti.name.replace(orig_sdist_root, f"goodfence-{new_ver}", 1)
            dst_t.addfile(ti, fh)

    rc_bump, d_bump = _run_verifier("--wheel", str(bumped_whl), "--sdist", str(bumped_sdist), "--inventory", str(INVENTORY))
    assert rc_bump == 0 and d_bump["findings"] == [], f"Version bump {new_ver} failed normalized inventory: {d_bump}"

    # Conflicting dual .dist-info directories in a single wheel must fail closed!
    dual_whl = tmp_path / "dual_distinfo.whl"
    with zipfile.ZipFile(wheel, "r") as src_z, zipfile.ZipFile(dual_whl, "w") as dst_z:
        for info in src_z.infolist():
            dst_z.writestr(info, src_z.read(info))
        dst_z.writestr(f"goodfence-{new_ver}.dist-info/WHEEL", "Wheel-Version: 1.0\n")
    rc_dual, d_dual = _run_verifier("--wheel", str(dual_whl), "--inventory", str(INVENTORY))
    assert rc_dual == 1 and any(f["kind"] == "invalid-metadata" for f in d_dual["findings"]), d_dual


def test_export_verifier_rejects_dir_payload_mismatched_distinfo_and_raw_container_secrets(
    tmp_path: Path, built_dist: tuple[Path, Path]
) -> None:
    """Regression: ZIP dir payloads (incl. forged file_size=0), dist-info binding, and raw archive/gzip/PAX secrets."""
    import gzip
    import struct

    wheel, _ = built_dist
    old_ver = wheel.name.split("-")[1]
    secret_tok = "sk-" + "ant-" + ("a1B2" * 7)
    secret_bytes = secret_tok.encode("utf-8")

    # 1. ZIP directory entry carrying nonzero payload fails closed (both normal & forged file_size=0); empty dir passes
    dir_payload_zip = tmp_path / "dir_payload.zip"
    with zipfile.ZipFile(dir_payload_zip, "w") as zf:
        zi_dir = zipfile.ZipInfo("goodfence/hidden/")
        zi_dir.external_attr = 0o040755 << 16
        zf.writestr(zi_dir, secret_bytes)
    rc_dp, d_dp = _run_verifier("--scan", str(dir_payload_zip))
    assert rc_dp == 1 and any(f["kind"] == "non-regular-entry" for f in d_dp["findings"]), d_dp

    # W8c: forged uncompressed file_size=0 with nonzero stored compress_size still fails closed
    forged_bytes = bytearray(dir_payload_zip.read_bytes())
    sz_le = struct.pack("<I", len(secret_bytes))
    zero_le = struct.pack("<I", 0)
    # Local header offset 22 = uncompressed size; Central directory header offset 24 = uncompressed size
    lh_idx = forged_bytes.index(b"PK\x03\x04")
    cd_idx = forged_bytes.index(b"PK\x01\x02")
    assert forged_bytes[lh_idx + 22 : lh_idx + 26] == sz_le
    assert forged_bytes[cd_idx + 24 : cd_idx + 28] == sz_le
    forged_bytes[lh_idx + 22 : lh_idx + 26] = zero_le
    forged_bytes[cd_idx + 24 : cd_idx + 28] = zero_le
    forged_dir_zip = tmp_path / "forged_dir_payload.zip"
    forged_dir_zip.write_bytes(bytes(forged_bytes))
    rc_fd, d_fd = _run_verifier("--scan", str(forged_dir_zip))
    kinds_fd = {f["kind"] for f in d_fd["findings"]}
    assert rc_fd == 1 and {"undecodable-archive", "denylist-leak"} <= kinds_fd, d_fd

    empty_dir_zip = tmp_path / "empty_dir.zip"
    with zipfile.ZipFile(empty_dir_zip, "w") as zf:
        zi_ok = zipfile.ZipInfo("goodfence/empty/")
        zi_ok.external_attr = 0o040755 << 16
        zf.writestr(zi_ok, b"")
        zf.writestr("goodfence/empty/ok.txt", "clean\n")
    rc_ed, d_ed = _run_verifier("--scan", str(empty_dir_zip))
    assert rc_ed == 1 and any(f["kind"] == "non-regular-entry" for f in d_ed["findings"]), d_ed

    # 2. Wheel filename goodfence-<old_ver>-*.whl containing goodfence-9.9.9.dist-info/ fails closed (invalid-metadata)
    mismatch_dir = tmp_path / "mismatch"
    mismatch_dir.mkdir()
    mismatch_whl = mismatch_dir / wheel.name
    _rewrite_wheel_version(wheel, mismatch_whl, old_ver, "9.9.9")
    rc_mm, d_mm = _run_verifier("--wheel", str(mismatch_whl), "--inventory", str(INVENTORY))
    assert rc_mm == 1 and any(f["kind"] == "invalid-metadata" for f in d_mm["findings"]), d_mm

    # 3. Secrets in ZIP archive comment, member comment, extra field (W11), and prepended prefix (W12) fail closed
    arch_comment_zip = tmp_path / "arch_comment.zip"
    with zipfile.ZipFile(arch_comment_zip, "w") as zf:
        zf.writestr("clean.txt", "ok\n")
        zf.comment = f"note {secret_tok}".encode("utf-8")
    rc_ac, d_ac = _run_verifier("--scan", str(arch_comment_zip))
    assert rc_ac == 1 and any(f["kind"] == "denylist-leak" for f in d_ac["findings"]), d_ac

    entry_comment_zip = tmp_path / "entry_comment.zip"
    with zipfile.ZipFile(entry_comment_zip, "w") as zf:
        zi_c = zipfile.ZipInfo("clean.txt")
        zi_c.comment = f"member {secret_tok}".encode("utf-8")
        zf.writestr(zi_c, "ok\n")
    rc_ec, d_ec = _run_verifier("--scan", str(entry_comment_zip))
    assert rc_ec == 1 and any(f["kind"] == "denylist-leak" for f in d_ec["findings"]), d_ec

    extra_field_zip = tmp_path / "extra_field.zip"
    with zipfile.ZipFile(extra_field_zip, "w") as zf:
        zi_x = zipfile.ZipInfo("clean.txt")
        zi_x.extra = struct.pack("<HH", 0xCAFE, len(secret_bytes)) + secret_bytes
        zf.writestr(zi_x, "ok\n")
    rc_ef, d_ef = _run_verifier("--scan", str(extra_field_zip))
    assert rc_ef == 1 and any(f["kind"] == "denylist-leak" for f in d_ef["findings"]), d_ef

    prepend_zip = tmp_path / "prepend.zip"
    prepend_zip.write_bytes(b"# " + secret_bytes + b"\n" + empty_dir_zip.read_bytes())
    rc_pz, d_pz = _run_verifier("--scan", str(prepend_zip))
    assert rc_pz == 1 and any(f["kind"] == "denylist-leak" for f in d_pz["findings"]), d_pz

    # 4. Secrets in member PAX, global PAX, overwritten global PAX (S6c), trailing tar bytes (S8), and gzip FCOMMENT (S9)
    member_pax_tar = tmp_path / "member_pax.tar.gz"
    with tarfile.open(member_pax_tar, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        payload = b"clean body\n"
        ti = tarfile.TarInfo(name="pkg/clean.txt")
        ti.size = len(payload)
        ti.pax_headers = {"comment": secret_tok}
        tf.addfile(ti, io.BytesIO(payload))
    rc_mp, d_mp = _run_verifier("--scan", str(member_pax_tar))
    assert rc_mp == 1 and any(f["kind"] == "denylist-leak" for f in d_mp["findings"]), d_mp

    global_pax_tar = tmp_path / "global_pax.tar.gz"
    with tarfile.open(global_pax_tar, "w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": secret_tok}) as tf:
        payload = b"clean body\n"
        ti = tarfile.TarInfo(name="pkg/clean.txt")
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    rc_gp, d_gp = _run_verifier("--scan", str(global_pax_tar))
    assert rc_gp == 1 and any(f["kind"] == "denylist-leak" for f in d_gp["findings"]), d_gp

    # S6c: second global PAX header overwrites the first secret comment key in tarfile's merged dict
    def _pax_block(key: str, val: str) -> bytes:
        rec = f"{key}={val}\n".encode("utf-8")
        n = len(rec) + 1
        while True:
            cand = f"{n} ".encode("ascii") + rec
            if len(cand) == n:
                break
            n = len(cand)
        ti_g = tarfile.TarInfo("pax_global_header")
        ti_g.type = tarfile.XGLTYPE
        ti_g.size = len(cand)
        pad = (-len(cand)) % 512
        return ti_g.tobuf(format=tarfile.PAX_FORMAT) + cand + (b"\x00" * pad)

    base_tar_buf = io.BytesIO()
    with tarfile.open(fileobj=base_tar_buf, mode="w:", format=tarfile.PAX_FORMAT) as tf:
        body = b"clean body\n"
        ti = tarfile.TarInfo(name="pkg/clean.txt")
        ti.size = len(body)
        tf.addfile(ti, io.BytesIO(body))
    overwritten_pax = tmp_path / "overwritten_pax.tar.gz"
    overwritten_pax.write_bytes(
        gzip.compress(_pax_block("comment", secret_tok) + _pax_block("comment", "benign") + base_tar_buf.getvalue())
    )
    rc_op, d_op = _run_verifier("--scan", str(overwritten_pax))
    assert rc_op == 1 and any(f["kind"] == "denylist-leak" for f in d_op["findings"]), d_op

    # S8: secret appended after tar end-of-archive blocks
    trailing_tar = tmp_path / "trailing.tar.gz"
    trailing_tar.write_bytes(gzip.compress(base_tar_buf.getvalue() + b" " + secret_bytes + b"\n"))
    rc_tr, d_tr = _run_verifier("--scan", str(trailing_tar))
    assert rc_tr == 1 and any(f["kind"] == "denylist-leak" for f in d_tr["findings"]), d_tr

    # S9: secret in gzip FCOMMENT header (FLG bit 0x10)
    raw_gz = gzip.compress(base_tar_buf.getvalue())
    fcomment_gz = bytearray(raw_gz[:10])
    fcomment_gz[3] |= 0x10
    fcomment_gz.extend(secret_bytes + b"\x00")
    fcomment_gz.extend(raw_gz[10:])
    gz_comment_tar = tmp_path / "gz_fcomment.tar.gz"
    gz_comment_tar.write_bytes(bytes(fcomment_gz))
    rc_gc, d_gc = _run_verifier("--scan", str(gz_comment_tar))
    assert rc_gc == 1 and any(f["kind"] == "denylist-leak" for f in d_gc["findings"]), d_gc


# --- P0 canonical re-emission negative controls (G0-G9, Fable §2/§4, Opus Probe A, Sol G0) ---

def _load_verifier_mod():
    spec = importlib.util.spec_from_file_location("verify_export_p0", VERIFIER)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def _rd(data: bytes, level: int = 6) -> bytes:
    comp = zlib.compressobj(level, 8, -15)
    return comp.compress(data) + comp.flush()

def _gz(tar_bytes: bytes, fname: bytes = b"", trail: bytes = b"") -> bytes:
    flg, fn = (b"\x08", fname + b"\x00") if fname else (b"\x00", b"")
    return b"\x1f\x8b\x08" + flg + bytes(4) + b"\x02\xff" + fn + _rd(tar_bytes, 9) + struct.pack("<2I", zlib.crc32(tar_bytes), len(tar_bytes)) + trail

def _tar_hdr(name: bytes, *, kind: bytes = b"0", size: int = 0, link: bytes = b"",
             magic: bytes = b"ustar\x0000", chk=None, mode: bytes = b"0000644\0", pfx: bytes = b"") -> bytes:
    h = bytearray(512)
    h[: len(name)], h[100:124] = name, mode + b"0000000\0" * 2
    h[124:157] = (b"%011o\0" % size) + b"00000000000\0" + b" " * 8 + kind
    h[157 : 157 + len(link)], h[257:265], h[345 : 345 + len(pfx)] = link, magic, pfx
    h[148:156] = (chk or (lambda s: b"%06o\0 " % s))(sum(h))
    return bytes(h)

def _tar_mem(name: bytes, data: bytes = b"", **kw) -> bytes:
    return _tar_hdr(name, size=len(data), **kw) + data + bytes(-len(data) % 512)

def _tar_pad(body: bytes) -> bytes:
    return body + bytes(1024 + -(len(body) + 1024) % 10240)

def _pax_mem(**kv: str) -> bytes:
    out = b""
    for k, v in kv.items():
        rec = f" {k}={v}\n".encode("utf-8")
        n = len(rec) + 1
        while len(str(n)) + len(rec) != n:
            n += 1
        out += str(n).encode("ascii") + rec
    return _tar_mem(b"././@PaxHeader", out, kind=b"x")

def _zip_ent(name: bytes, data: bytes, *, flags: int = 0, attr: int = 0o100644 << 16, comp: bytes | None = None,
             lname: bytes | None = None, extra: bytes = b"", comment: bytes = b"", ver: int = 0x314, method: int = 8) -> dict:
    return dict(n=name, d=data, flags=flags, attr=attr, method=method, lname=name if lname is None else lname,
                comp=(data if method == 0 else _rd(data)) if comp is None else comp, extra=extra, comment=comment, ver=ver)

def _mk_zip(entries: list[dict], *, base: int = 0, comment: bytes = b"", clen: int | None = None) -> bytes:
    out, cd = b"", b""
    for e in entries:
        f = (20, e["flags"], e["method"], 0, 0x5B90, zlib.crc32(e["d"]), len(e["comp"]), len(e["d"]), len(e["n"]))
        cd += struct.pack("<4s6H3I5H2I", b"PK\1\2", e["ver"], *f, len(e["extra"]), len(e["comment"]), 0, 0, e["attr"], base + len(out)) + e["n"] + e["extra"] + e["comment"]
        out += struct.pack("<4s5H3I2H", b"PK\3\4", *f, 0) + e["lname"] + e["comp"]
    return out + cd + struct.pack("<4s4H2IH", b"PK\5\6", 0, 0, len(entries), len(entries), len(cd), base + len(out), len(comment) if clen is None else clen) + comment

def _huffman_eocd_gzip(sdist_bytes: bytes, secret: bytes) -> bytes:
    """Embed a valid ZIP with PK\\5\\6 inside gzip DEFLATE padding while keeping decompressed tar identical."""
    tar = gzip.decompress(sdist_bytes)
    end = len(tar.rstrip(b"\0"))
    end += -end % 512
    lens_map = {0: 3, **{s: 3 for s in range(257, 263)}, 263: 4, 264: 5,
                **{s: l for s, l in zip(range(265, 274), range(6, 15))}, 256: 15, 274: 15}
    base_len = {**{s: s - 254 for s in range(257, 265)}, 265: 11, 266: 13, 267: 15, 268: 17,
                269: 19, 270: 23, 271: 27, 272: 31, 273: 35, 274: 43}
    def _codes(tbl: dict[int, int]) -> dict[int, str]:
        c, prev, res = 0, 0, {}
        for l, s in sorted((l, s) for s, l in tbl.items()):
            c <<= l - prev
            prev, res[s] = l, format(c, f"0{l}b")
            c += 1
        return res
    le = lambda v, n: format(v, f"0{n}b")[::-1]
    C, lens = _codes(lens_map), [lens_map.get(i, 0) for i in range(275)] + [1, 1]
    D, others = {v: k for k, v in C.items()}, [s for s in set(lens) if s]
    cl = {0: 1, **{s: (4 if i < 16 - len(others) else 5) for i, s in enumerate(others)}}
    CC = _codes(cl)
    order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]
    hdr_bits = ("101" + le(275 - 257, 5) + le(1, 5) + le(15, 4)
                + "".join(le(cl.get(s, 0), 3) for s in order) + "".join(CC[l] for l in lens))
    def _gadget(prefix: bytes, make_pl, total: int, slow: int) -> bytes:
        bits, out = hdr_bits + C[0] * 2, 2
        while len(bits) % 8:
            bits, out = bits + C[0], out + 1
        pl = make_pl(len(prefix) + len(bits) // 8)
        i, bits = len(bits), bits + "".join(le(b, 8) for b in pl)
        while i < len(bits):
            j = i + 1
            while bits[i:j] not in D:
                if j >= len(bits):
                    bits += "0"
                j += 1
            s = D[bits[i:j]]
            assert s != 256
            if s == 0:
                out, i = out + 1, j
            else:
                x = 0 if s < 265 else (s - 261) // 4
                bits += "0" * max(0, j + x + 1 - len(bits))
                out, i = out + base_len[s] + (int(bits[j : j + x][::-1], 2) if x else 0), j + x + 1
        assert out <= total
        bits, out = bits + C[0] * (slow * 10), out + slow * 10
        while total - out >= 13:
            bits, out = bits + C[264] + "0", out + 10
        bits += C[0] * (total - out) + C[256]
        bits += "0" * (-len(bits) % 8)
        return bytes(int(bits[k : k + 8][::-1], 2) for k in range(0, len(bits), 8))
    comp = zlib.compressobj(9, 8, -15)
    pre = sdist_bytes[:10] + comp.compress(tar[:end]) + comp.flush(zlib.Z_SYNC_FLUSH)
    trl = struct.pack("<2I", zlib.crc32(tar), len(tar))
    def _try(slack: int, slow: int) -> tuple[bytes, int]:
        g = _gadget(pre, lambda off: _mk_zip([_zip_ent(b"../../evil.pth", secret)], base=off, clen=slack), len(tar) - end, slow)
        r = pre + g + trl
        return r, len(r) - (r.index(b"PK\5\6") + 22)
    e0 = _try(0, 0)[1]
    for slack in range(e0 + 8, e0 + 40):
        for slow in range(16):
            r, e = _try(slack, slow)
            if e == slack:
                assert gzip.decompress(r) == tar
                return r
    raise AssertionError("failed to build gzip EOCD fixpoint")

def _mk_printable_zip_tar_polyglot(underscored: bool = False) -> bytes:
    """Canonical stored ZIP whose first 512 bytes also carry a valid tar checksum (octal or Python tarfile.nti)."""
    nm = bytearray(b"a" * 70 + b"0000644a" + b"0000000a" * 2 + b"00000001000a" + b"00000000000a" + b"0" * 8 + b"0")
    base_body = b"#" * (512 - 30 - len(nm))
    if underscored:
        raw0 = _mk_zip([_zip_ent(bytes(nm), base_body + b"0000\n", method=0)])[:512]
        q, r = divmod(0o64024 - (sum(raw0[:148]) + 256 + sum(raw0[156:])), 70)
        tuned = bytearray(base_body)
        for idx in range(q):
            tuned[idx] += 70
        tuned[q] += r
        body = next(b for salt in range(5000)
                    if (b := bytes(tuned) + f"{salt:04d}\n".encode())
                    and (h := _mk_zip([_zip_ent(bytes(nm), b, method=0)])[:512])
                    and sum(h[:148]) + 256 + sum(h[156:]) == 0o64024)
        nm[118:126] = b"6_4_0_24"
    else:
        body = base_body + b"x=1\n"
        h = _mk_zip([_zip_ent(bytes(nm), body, method=0)])[:512]
        nm[118:126] = b"%08o" % (sum(h[:148]) + 256 + sum(h[156:]))
    return _mk_zip([_zip_ent(bytes(nm), body, method=0)])

def test_p0_text_nul_bom_controls_and_utf16_platform_binary(tmp_path: Path) -> None:
    """P0 G2/G7: NUL/BOM/control rejection, UTF-16LE/BE even+odd scan in members & platform binaries."""
    aws = "AKIA" + "0123456789ABCDEF"
    for fname, raw in (
        ("plain_nul.txt", b"hello\x00world\n"),
        ("nul_member.zip", _mk_zip([_zip_ent(b"pkg/a.txt", b"hello\x00world\n")])),
        ("nul_member.tar.gz", _gz(_tar_pad(_tar_mem(b"pkg/a.txt", b"hello\x00world\n")))),
    ):
        (p := tmp_path / fname).write_bytes(raw)
        rc, res = _run_verifier("--scan", str(p))
        assert rc == 1 and any(f["kind"] == "nul-byte" for f in res["findings"]), (fname, res)
    for fname, payload in (
        ("utf16le_bom.txt", "clean text\n".encode("utf-16-le")),
        ("utf16be_bom.txt", b"\xfe\xff" + "clean text\n".encode("utf-16-be")),
        ("utf16_bom.txt", "clean text\n".encode("utf-16")),
        ("utf8_bom.txt", b"\xef\xbb\xbfclean text\n"),
        ("esc_ctrl.txt", b"x\x1b[2K\n"),
        ("del_ctrl.txt", b"x\x7fy\n"),
    ):
        (p := tmp_path / fname).write_bytes(payload)
        rc, res = _run_verifier("--scan", str(p))
        assert rc == 1 and any(f["kind"] in ("undecodable-text", "nul-byte") for f in res["findings"]), (fname, res)
    elf_clean = b"\x7fELF\x02\x01" + bytes(12) + struct.pack("<H", 62) + bytes(44)
    ver, plat = "0.12.0", "manylinux_2_17_x86_64"
    dist, bin_path = f"goodfence-{ver}.dist-info", f"goodfence-{ver}.data/scripts/goodfence"
    def _build_plat_wheel(bin_bytes: bytes, dest: Path) -> None:
        rec = f"{dist}/RECORD"
        module = REPO_ROOT / "packaging" / "native" / "wheel_module.py"  # not in the source archive of the repository
        members = {bin_path: bin_bytes, **({"goodfence.py": module.read_bytes()} if module.exists() else {}), f"{dist}/LICENSE": b"Apache-2.0\n",
                   f"{dist}/METADATA": f"Metadata-Version: 2.1\nName: goodfence\nVersion: {ver}\n".encode("utf-8"),
                   f"{dist}/WHEEL": f"Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: py3-none-{plat}\n".encode("utf-8")}
        members[rec] = _wheel_record(members, rec)
        dest.write_bytes(_mk_zip([_zip_ent(k.encode(), v, attr=(0o100755 if k == bin_path else 0o100644) << 16) for k, v in members.items()]))
    clean_pw = tmp_path / f"goodfence-{ver}-py3-none-{plat}.whl"
    _build_plat_wheel(elf_clean, clean_pw)
    # Our packer did not make this wheel, so it is refused, but not for a leak. tools/qual/tests hold one that is accepted.
    rc, res = _run_verifier("--wheel", str(clean_pw), "--platform-wheel")
    assert rc == 1 and not any(f["kind"] == "denylist-leak" for f in res["findings"]), res
    for enc in ("utf-16le", "utf-16be"):
        for pad in (b"", b"!"):
            tok_bytes = pad + aws.encode(enc)
            for fname, blob in ((f"m_{enc}_{len(pad)}.zip", _mk_zip([_zip_ent(b"pkg/a.txt", tok_bytes)])),
                                (f"t_{enc}_{len(pad)}.tar.gz", _gz(_tar_pad(_tar_mem(b"pkg/a.txt", tok_bytes))))):
                (p := tmp_path / fname).write_bytes(blob)
                rc, res = _run_verifier("--scan", str(p))
                assert rc == 1 and any(f["kind"] == "denylist-leak" for f in res["findings"]), (fname, res)
            sub = tmp_path / f"pw_{enc}_{len(pad)}"
            sub.mkdir()
            _build_plat_wheel(elf_clean + tok_bytes, pw := sub / clean_pw.name)
            rc, res = _run_verifier("--wheel", str(pw), "--platform-wheel")
            assert rc == 1 and any(f["kind"] == "denylist-leak" for f in res["findings"]), (enc, len(pad), res)

def test_p0_symlink_refusal_and_open_read_swap_immunity(tmp_path: Path) -> None:
    """P0 G9: symlinked input refused via O_NOFOLLOW; swapping path to symlink after open cannot redirect read."""
    clean, secret = tmp_path / "clean.txt", tmp_path / "secret.txt"
    clean.write_text("clean content\n", encoding="utf-8")
    secret.write_text("k = AKIA" + "0123456789ABCDEF\n", encoding="utf-8")
    (link := tmp_path / "link.txt").symlink_to(clean)
    rc, res = _run_verifier("--scan", str(link))
    assert rc == 1 and any(f["kind"] == "non-regular-entry" for f in res["findings"]), res
    mod = _load_verifier_mod()
    (swapped := tmp_path / "swap.txt").write_text("clean content\n", encoding="utf-8")
    orig_read_stream, did_swap = mod._Budget.read_stream, False
    def _swap_during_read(self, fh, loc, comp_size=0, declared_size=None):
        nonlocal did_swap
        if loc == swapped.name and not did_swap:
            did_swap = True
            swapped.unlink()
            swapped.symlink_to(secret)
        return orig_read_stream(self, fh, loc, comp_size, declared_size)
    mod._Budget.read_stream = _swap_during_read
    try:
        findings = mod.verify_artifacts(None, None, None, None, swapped)
    finally:
        mod._Budget.read_stream = orig_read_stream
    assert did_swap and findings == [], f"Swap redirected read or failed: {findings}"
    rc2, res2 = _run_verifier("--scan", str(swapped))
    assert rc2 == 1 and any(f["kind"] == "non-regular-entry" for f in res2["findings"]), res2

@pytest.mark.parametrize(
    "bad_name",
    [b"pkg\\a.py", b"pkg//a.py", b"pkg/./a.py", b"pkg/../a.py", b"C:foo.txt", b"/pkg/a.py", b"pkg/foo.", b"pkg/foo "],
)
def test_p0_noncanonical_member_names_rejected_in_zip_and_tar(tmp_path: Path, bad_name: bytes) -> None:
    """P0 G3: every noncanonical member-name form rejected in both ZIP and sdist tar.gz."""
    for fname, raw in (("bad.zip", _mk_zip([_zip_ent(bad_name, b"ok\n")])), ("bad.tar.gz", _gz(_tar_pad(_tar_mem(bad_name, b"ok\n"))))):
        (p := tmp_path / fname).write_bytes(raw)
        rc, res = _run_verifier("--scan", str(p))
        assert rc == 1 and any(f["kind"] == "forbidden-artifact" for f in res["findings"]), (bad_name, fname, res)

def test_p0_fable_section2_attacks_opus_probe_a_and_sol_g0(tmp_path: Path, built_dist: tuple[Path, Path]) -> None:
    """Every Fable §2 attack row, Opus Probe A (underscored octal 6_4_0_24), and Sol G0 empty-members check."""
    wheel, sdist = built_dist
    sec, sb = b'K="AK' + b'IA0123456789ABCDEF"\n', sdist.read_bytes()
    tar, root = gzip.decompress(sb), sdist.name[:-7]
    end, readme = len(tar.rstrip(b"\0")), f"{root}/README.md"
    end += -end % 512
    def _retar(fn) -> bytes:
        out, pos = b"", 0
        while pos < end:
            h = tar[pos : pos + 512]
            nxt = pos + 512 + (int(h[124:135], 8) + 511) // 512 * 512
            out += fn(h[:100].rstrip(b"\0").decode("ascii")[len(root) + 1 :], tar[pos:nxt])
            pos = nxt
        return _tar_pad(out)
    _rep_rd = lambda b: _gz(_retar(lambda n, m: _tar_mem(m[:100].rstrip(b"\0"), b) if n == "README.md" else m))
    with zipfile.ZipFile(wheel) as wz:
        we = [_zip_ent(i.filename.encode("ascii"), wz.read(i)) for i in wz.infolist()]
    vic = we[0]
    _mw = lambda i, **kw: _mk_zip([{**e, **(kw if j == i else {})} for j, e in enumerate(we)])
    orphan = _mk_zip([_zip_ent(b"../../evil.pth", sec)]).split(b"PK\1\2")[0]
    dd = struct.pack("<4s3I", b"PK\7\x08", 0, len(vic["comp"]), len(vic["d"]))
    v7 = lambda chk: _gz(_tar_pad(_tar_mem(b"\xff\xfepkg/a.txt", b"ok!\n", magic=bytes(8), chk=chk)
                                  + _tar_mem(b"../../evil.pth", kind=b"2", link=b"/etc/passwd", magic=bytes(8))))
    z_in = _mk_zip([_zip_ent(b"../../evil.pth", sec)], base=512, clen=0)
    z_poly = _gz(_tar_pad(_tar_mem(b"pkg/data.txt", _mk_zip([_zip_ent(b"../../evil.pth", sec)], base=512, clen=(-len(z_in) % 512) + 1024))))
    seen = [False]
    ustar_dir = _gz(_retar(lambda n, m: (seen.__setitem__(0, True) or _tar_hdr(b"/", kind=b"5", pfx=root.encode())) + m if not seen[0] else m))
    cases = [
        ("R1 USTAR prefix '//' dir", "s", ustar_dir, "undecodable-archive"),
        ("R1 PAX path trailing '/'", "s", _gz(_retar(lambda n, m: (_pax_mem(path=readme + "/") if n == "README.md" else b"") + m)), "undecodable-archive"),
        ("R1 0x7075 unicode-path extra", "z", _mk_zip([_zip_ent(b"pkg/a.py", b"x\n", extra=struct.pack("<HHBI", 0x7075, 28, 1, 0) + b"pkg/a.py\0../../evil.pth")]), "undecodable-archive"),
        ("R1 LFH/CD name mismatch", "w", _mw(0, lname=b"../" + vic["n"][3:]), "undecodable-archive"),
        ("R1 BOM UTF-16 text member", "s", _rep_rd(("\ufeffaws = AKIA" + "0123456789ABCDEF\n").encode("utf-16-le")), "denylist-leak"),
        ("R2 double PAX x", "s", _gz(_retar(lambda n, m: (_pax_mem(path=readme) + _pax_mem(path=root + "/src/evil.pth") if n == "README.md" else b"") + m)), "undecodable-archive"),
        ("R2 PAX path + USTAR ../evil", "s", _gz(_retar(lambda n, m: (_pax_mem(path=readme) + _tar_mem(b"../evil.txt", m[512 : 512 + int(m[124:135], 8)]) if n == "README.md" else m))), "undecodable-archive"),
        ("R2 old-GNU magic @345", "s", _gz(_retar(lambda n, m: (_tar_hdr(m[:100].rstrip(b"\0"), size=int(m[124:135], 8), magic=b"ustar  \0", pfx=b"x") + m[512:] if n == "README.md" else m))), "undecodable-archive"),
        ("R2 orphan LFH prepended", "w", orphan + _mk_zip([dict(e) for e in we], base=len(orphan)), "undecodable-archive"),
        ("R3 CP437/UTF-8 name pair", "z", _mk_zip([_zip_ent("pkg/é.txt".encode(), b"a\n", flags=0x800), _zip_ent("pkg/é.txt".encode(), b"b\n")]), "undecodable-archive"),
        ("R3 DEFLATE tail hides entry", "w", _mw(0, comp=vic["comp"] + dd + orphan), "undecodable-archive"),
        ("R3 tar/ZIP polyglot member", "t", z_poly, "nul-byte"),
        ("R4 EOCD inside gzip", "s", _huffman_eocd_gzip(next(c for c in (sb, _rep_rd(b"p\n" * 1024), _rep_rd(b"p\n" * 2048)) if len(t := gzip.decompress(c)) - (len(t.rstrip(b"\0")) + (-len(t.rstrip(b"\0")) % 512)) >= 2048), sec), "undecodable-archive"),
        ("R4 V7 checksum leading NUL", "t", v7(lambda s: b"\0%06o\0" % s), "undecodable-archive"),
        ("R4 V7 checksum leading TAB", "t", v7(lambda s: b"\t%05o  " % s), "undecodable-archive"),
        ("R4 PAX linkpath on type 0", "s", _gz(_retar(lambda n, m: (_pax_mem(linkpath=root + "/src/goodfence/cli.py") if n == "README.md" else b"") + m)), "undecodable-archive"),
        ("R4 DOS volume label made_by=0x314", "w", _mw(0, attr=0x08, ver=0x314), "non-regular-entry"),
        ("Printable ZIP/V7 tar polyglot", "z", _mk_printable_zip_tar_polyglot(False), "undecodable-archive"),
        ("Opus Probe A tarfile.nti 6_4_0_24", "z", _mk_printable_zip_tar_polyglot(True), "undecodable-archive"),
        ("ESC control in README", "s", _rep_rd(b"x\x1b[2K\n"), "undecodable-text"),
        ("Foreign gzip FNAME", "s", _gz(tar, fname=b"evil.py"), "undecodable-archive"),
        ("Second gzip member", "s", sb + gzip.compress(sec), "undecodable-archive"),
        ("Gzip trailer CRC flip", "s", sb[:-8] + bytes([sb[-8] ^ 1]) + sb[-7:], "undecodable-archive"),
        ("EOCD comment", "w", _mk_zip([dict(e) for e in we], comment=b"hello"), "undecodable-archive"),
    ]
    for idx, (label, kind, data, exp) in enumerate(cases):
        (d := tmp_path / f"atk_{idx}").mkdir()
        (p := d / {"s": sdist.name, "w": wheel.name, "z": "x.zip", "t": "x.tar.gz"}[kind]).write_bytes(data)
        args = {"s": ("--wheel", str(wheel), "--sdist", str(p), "--inventory", str(INVENTORY)),
                "w": ("--wheel", str(p), "--sdist", str(sdist), "--inventory", str(INVENTORY))}.get(kind, ("--scan", str(p)))
        rc, res = _run_verifier(*args)
        assert rc == 1 and any(f["kind"] == exp for f in res["findings"]), (label, res)
    mod = _load_verifier_mod()
    bad_zip_attr = _mk_zip([_zip_ent(b"pkg/a.txt", b"ok\x00\n", attr=0x08, ver=0x314)])
    b1, b2 = mod._Budget(), mod._Budget()
    assert mod._read_zip(bad_zip_attr, "a.zip", mod.DEFAULT_DENYLIST, b1) == {} and any(f["kind"] == "non-regular-entry" for f in b1.findings)
    (p_g0 := tmp_path / "g0_attr.zip").write_bytes(bad_zip_attr)
    rc_g0, res_g0 = _run_verifier("--scan", str(p_g0))
    assert rc_g0 == 1 and {f["kind"] for f in res_g0["findings"]} == {"non-regular-entry"}, res_g0
    bad_tar = _gz(_tar_pad(_tar_mem(b"pkg/.env", b"ok\x00\n")))
    assert mod._read_targz(bad_tar, "a.tar", "a.tar.gz", mod.DEFAULT_DENYLIST, b2) == {} and any(f["kind"] == "forbidden-artifact" for f in b2.findings)
