"""T6 platform wheel verification, tamper/signer rejection, verify_export --platform-wheel, and channel manifests."""

from __future__ import annotations

import base64
import csv
import hashlib
import importlib.util
import io
import json
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
NATIVE_DIR = REPO_ROOT / "packaging" / "native"
VERIFY_EXPORT = REPO_ROOT / "scripts" / "verify_export.py"
LICENSE_PATH = REPO_ROOT / "LICENSE"


def _load_native(name: str):
    key = f"_goodfence_native_test_{name}"
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, NATIVE_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[key] = mod
    spec.loader.exec_module(mod)
    return mod


_bn = _load_native("build_native")
_mn = _load_native("manifests")
_vn = _load_native("verify_native")
build_platform_wheel = _bn.build_platform_wheel
sha256_bytes = _bn.sha256_bytes
ChannelManifestInputs = _mn.ChannelManifestInputs
render_github_release_zip_manifest = _mn.render_github_release_zip_manifest
render_scoop_manifest = _mn.render_scoop_manifest
render_winget_manifests = _mn.render_winget_manifests
write_channel_manifests = _mn.write_channel_manifests
verify_platform_wheel = _vn.verify_platform_wheel


def _run_verify_export(*args: str) -> tuple[int, dict]:
    proc = subprocess.run(
        [sys.executable, "-I", "-S", str(VERIFY_EXPORT), *args, "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode in (0, 1), f"verify_export crashed ({proc.returncode}): {proc.stderr}"
    return proc.returncode, json.loads(proc.stdout)


def _refresh_record(wheel: Path) -> None:
    with zipfile.ZipFile(wheel, "r") as zf:
        members = {name: zf.read(name) for name in zf.namelist()}
    rec = next(n for n in members if n.endswith(".dist-info/RECORD"))
    buf = io.StringIO(newline="")
    w = csv.writer(buf, lineterminator="\n")
    for name in sorted(members):
        if name == rec:
            continue
        raw = members[name]
        b64 = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
        w.writerow((name, f"sha256={b64}", str(len(raw))))
    w.writerow((rec, "", ""))
    members[rec] = buf.getvalue().encode("utf-8")
    with zipfile.ZipFile(wheel, "w") as out:
        for name in sorted(members):
            zi = zipfile.ZipInfo(name)
            zi.external_attr = 0o100755 << 16 if ".data/scripts/" in name else 0o100644 << 16
            out.writestr(zi, members[name], compress_type=zipfile.ZIP_DEFLATED)


def _make_fake_pe(path: Path, payload: bytes = b"GOODFENCE-WIN-PE-PAYLOAD", machine: int = 0x8664) -> str:
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", machine, 0, 0, 0, 0, 0, 0)
    data = bytes(dos) + coff + payload
    path.write_bytes(data)
    return sha256_bytes(data)


def _make_fake_elf(path: Path, payload: bytes = b"GOODFENCE-LINUX-ELF-PAYLOAD", e_machine: int = 62) -> str:
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4:7] = b"\x02\x01\x01"
    struct.pack_into("<H", hdr, 18, e_machine)
    data = bytes(hdr) + payload
    path.write_bytes(data)
    return sha256_bytes(data)


def _write_signer_stub(path: Path, payload: dict, rc: int = 0) -> list[str]:
    path.write_text(
        f"import json, sys\nprint(json.dumps({payload!r}))\nraise SystemExit({rc})\n",
        encoding="utf-8",
    )
    return [sys.executable, str(path), "{artifact}"]


def test_platform_wheel_passes_both_verifiers_and_preserves_py3_none_any_strictness(tmp_path: Path) -> None:
    """Valid Windows cp311-none-win_amd64 and Linux py3-none-manylinux wheels pass; without flag rejected."""
    pe_bin = tmp_path / "goodfence.exe"
    pe_sha = _make_fake_pe(pe_bin)
    win_whl = build_platform_wheel(
        binary_path=pe_bin,
        version="0.12.0-ng.1",
        platform_tag="win_amd64",
        python_tag="cp311",
        license_path=LICENSE_PATH,
        out_dir=tmp_path / "dist_win",
    )
    assert win_whl.name == "goodfence-0.12.0.dev1-cp311-none-win_amd64.whl"

    # Without --platform-wheel, verify_export.py strictly rejects non-py3-none-any wheels!
    rc_strict, res_strict = _run_verify_export("--wheel", str(win_whl))
    assert rc_strict == 1 and any(f["kind"] == "invalid-metadata" for f in res_strict["findings"])

    # With --platform-wheel, verify_export.py passes cleanly!
    rc_plat, res_plat = _run_verify_export("--wheel", str(win_whl), "--platform-wheel")
    assert rc_plat == 0 and res_plat["findings"] == [], res_plat

    # Full native wheel verifier with valid signer stub passes!
    good_signer = _write_signer_stub(
        tmp_path / "good_signer.py",
        {
            "status": "Valid",
            "signer_subject": "CN=Goodfence Trusted Signing",
            "thumbprint": "0123456789abcdef0123456789abcdef01234567",
            "timestamp_valid": True,
        },
    )
    findings = verify_platform_wheel(
        win_whl,
        expected_binary_sha256=pe_sha,
        check_zero_failpoints=True,
        check_failpoint_runtime=False,
        verify_signer_cmd=good_signer,
        expected_subject="Goodfence Trusted Signing",
        expected_thumbprint="0123456789abcdef0123456789abcdef01234567",
        require_signature=True,
    )
    assert findings == [], findings

    # Linux py3-none-manylinux_2_17_x86_64 wheel also passes
    elf_bin = tmp_path / "goodfence"
    elf_sha = _make_fake_elf(elf_bin)
    linux_whl = build_platform_wheel(
        binary_path=elf_bin,
        version="0.12.0",
        platform_tag="manylinux_2_17_x86_64",
        python_tag="py3",
        license_path=LICENSE_PATH,
        out_dir=tmp_path / "dist_linux",
    )
    rc_lx, res_lx = _run_verify_export("--wheel", str(linux_whl), "--platform-wheel")
    assert rc_lx == 0 and res_lx["findings"] == [], res_lx
    assert verify_platform_wheel(linux_whl, expected_binary_sha256=elf_sha, check_failpoint_runtime=False) == []


def test_platform_wheel_rejects_tampered_binary_record_signer_extra_file_and_shim(tmp_path: Path) -> None:
    """Negative controls: tampered binary, tampered RECORD, wrong signer, extra file, Python shim, symlink."""
    pe_bin = tmp_path / "goodfence.exe"
    pe_sha = _make_fake_pe(pe_bin)
    base_whl = build_platform_wheel(
        binary_path=pe_bin,
        version="0.12.0",
        platform_tag="win_amd64",
        python_tag="cp311",
        license_path=LICENSE_PATH,
        out_dir=tmp_path / "base",
    )

    # 1. Tampered binary byte (same length, RECORD not updated -> invalid-record; RECORD updated -> digest mismatch)
    tampered_bin_whl = tmp_path / "t1" / base_whl.name
    tampered_bin_whl.parent.mkdir()
    with zipfile.ZipFile(base_whl, "r") as src, zipfile.ZipFile(tampered_bin_whl, "w") as dst:
        for info in src.infolist():
            raw = src.read(info)
            if info.filename.endswith("goodfence.exe"):
                raw = raw[:-1] + bytes([raw[-1] ^ 0xFF])
            dst.writestr(info, raw)
    f_rec = verify_platform_wheel(tampered_bin_whl, expected_binary_sha256=pe_sha, allow_unsigned_dev=True)
    assert any(f["kind"] == "invalid-record" for f in f_rec), f_rec
    rc_ve, res_ve = _run_verify_export("--wheel", str(tampered_bin_whl), "--platform-wheel")
    assert rc_ve == 1 and any(f["kind"] == "source-mismatch" and f["location"].endswith("/RECORD") for f in res_ve["findings"])

    _refresh_record(tampered_bin_whl)
    f_dig = verify_platform_wheel(tampered_bin_whl, expected_binary_sha256=pe_sha, allow_unsigned_dev=True)
    assert any(f["kind"] == "binary-digest-mismatch" for f in f_dig), f_dig

    # 2. Tampered RECORD (drop binary entry from RECORD)
    bad_rec_whl = tmp_path / "t2" / base_whl.name
    bad_rec_whl.parent.mkdir()
    with zipfile.ZipFile(base_whl, "r") as src, zipfile.ZipFile(bad_rec_whl, "w") as dst:
        for info in src.infolist():
            raw = src.read(info)
            if info.filename.endswith("/RECORD"):
                raw = b"".join(l for l in raw.splitlines(keepends=True) if b"goodfence.exe" not in l)
            dst.writestr(info, raw)
    assert any(f["kind"] == "invalid-record" for f in verify_platform_wheel(bad_rec_whl, allow_unsigned_dev=True))

    # 3. Wrong signer subject / thumbprint / missing RFC 3161 timestamp
    wrong_signer = _write_signer_stub(
        tmp_path / "wrong_signer.py",
        {
            "status": "Valid",
            "signer_subject": "CN=Evil Untrusted Corp",
            "thumbprint": "ffffffffffffffffffffffffffffffffffffffff",
            "timestamp_valid": False,
        },
    )
    f_sig = verify_platform_wheel(
        base_whl,
        expected_binary_sha256=pe_sha,
        verify_signer_cmd=wrong_signer,
        expected_subject="Goodfence Trusted Signing",
        expected_thumbprint="0123456789abcdef0123456789abcdef01234567",
        require_signature=True,
    )
    sig_kinds = {f["kind"] for f in f_sig}
    assert {"wrong-signer", "missing-timestamp"} <= sig_kinds, f_sig

    # 4. Extra unexpected file inside platform wheel (even with refreshed RECORD!)
    extra_whl = tmp_path / "t4" / base_whl.name
    extra_whl.parent.mkdir()
    with zipfile.ZipFile(base_whl, "r") as src, zipfile.ZipFile(extra_whl, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, src.read(info))
        dst.writestr("goodfence/sneaky.py", "print('sneaky')\n")
    _refresh_record(extra_whl)
    f_extra = verify_platform_wheel(extra_whl, expected_binary_sha256=pe_sha, allow_unsigned_dev=True)
    assert any(f["kind"] == "unexpected-member" for f in f_extra), f_extra

    # 5. Python console_scripts shim injected into entry_points.txt -> rejected by BOTH verifiers!
    shim_whl = tmp_path / "t5" / base_whl.name
    shim_whl.parent.mkdir()
    with zipfile.ZipFile(base_whl, "r") as src, zipfile.ZipFile(shim_whl, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, src.read(info))
        dst.writestr("goodfence-0.12.0.dist-info/entry_points.txt", "[console_scripts]\ngoodfence = goodfence.cli:main\n")
    _refresh_record(shim_whl)
    f_shim = verify_platform_wheel(shim_whl, expected_binary_sha256=pe_sha, allow_unsigned_dev=True)
    assert any(f["kind"] == "invalid-entry-points" for f in f_shim), f_shim
    rc_sh, res_sh = _run_verify_export("--wheel", str(shim_whl), "--platform-wheel")
    assert rc_sh == 1 and any(f["kind"] == "inventory-unexpected" and "entry_points.txt" in f["detail"] for f in res_sh["findings"]), res_sh

    # 6. Spoofed Python text script masquerading as native binary -> rejected by BOTH verifiers!
    spoof_whl = tmp_path / "t6" / base_whl.name
    spoof_whl.parent.mkdir()
    with zipfile.ZipFile(base_whl, "r") as src, zipfile.ZipFile(spoof_whl, "w") as dst:
        for info in src.infolist():
            raw = b"#!/usr/bin/env python3\nprint('spoof')\n" if info.filename.endswith("goodfence.exe") else src.read(info)
            dst.writestr(info, raw)
    _refresh_record(spoof_whl)
    assert any(f["kind"] == "invalid-binary" for f in verify_platform_wheel(spoof_whl, allow_unsigned_dev=True))
    rc_sp, res_sp = _run_verify_export("--wheel", str(spoof_whl), "--platform-wheel")
    assert rc_sp == 1 and any(f["kind"] == "invalid-binary" for f in res_sp["findings"]), res_sp


def test_channel_manifests_are_deterministic_and_pin_exact_sha256(tmp_path: Path) -> None:
    """GitHub Releases ZIP, WinGet YAML, and Scoop JSON manifests pin exact SHA-256 and reject invalid inputs."""
    bin_sha = "a" * 64
    arc_sha = "b" * 64
    spec = ChannelManifestInputs(
        version="0.12.0",
        target_triple="x86_64-pc-windows-msvc",
        binary_name="goodfence.exe",
        binary_sha256=bin_sha,
        archive_name="goodfence-0.12.0-x86_64-pc-windows-msvc.zip",
        archive_sha256=arc_sha,
        archive_url="https://github.com/st-n/goodfence/releases/download/v0.12.0/goodfence-0.12.0-x86_64-pc-windows-msvc.zip",
        signer_subject="CN=Goodfence Signing",
        signer_thumbprint="c" * 40,
        signed=True,
    )
    w1 = write_channel_manifests(spec, tmp_path / "m1")
    w2 = write_channel_manifests(spec, tmp_path / "m2")
    assert set(w1) == set(w2)
    for key in w1:
        assert w1[key].read_bytes() == w2[key].read_bytes()

    gh_doc = json.loads(render_github_release_zip_manifest(spec))
    assert gh_doc["binary"]["sha256"] == bin_sha and gh_doc["archive"]["sha256"] == arc_sha and gh_doc["binary"]["signed"] is True

    winget = render_winget_manifests(spec)
    assert f"InstallerSha256: {arc_sha.upper()}" in winget["st-n.goodfence.installer.yaml"]
    assert "RelativeFilePath: goodfence.exe" in winget["st-n.goodfence.installer.yaml"]

    scoop = json.loads(render_scoop_manifest(spec))
    assert scoop["architecture"]["64bit"]["hash"] == f"sha256:{arc_sha}"
    assert scoop["bin"] == "goodfence.exe"

    # Negative controls: bad SHA-256 or non-HTTPS URL rejected
    with pytest.raises(ValueError, match="SHA-256"):
        render_scoop_manifest(ChannelManifestInputs(**{**spec.__dict__, "archive_sha256": "not-a-sha"}))
    with pytest.raises(ValueError, match="https://"):
        render_winget_manifests(ChannelManifestInputs(**{**spec.__dict__, "archive_url": "http://insecure.example/a.zip"}))


def _make_valid_pe(path: Path, machine: int = 0x8664, payload: bytes = b"GOODFENCE-WIN-PE-PAYLOAD") -> str:
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", machine, 0, 0, 0, 0, 0, 0)
    data = bytes(dos) + coff + payload
    path.write_bytes(data)
    return sha256_bytes(data)


def test_f4_verify_export_platform_wheel_strict_allowlist_any_rejection_and_zip_caps(tmp_path: Path) -> None:
    """F4/B09 + F2/F3: Reject *-any.whl, evil.pth/goodfence/__init__.py, bare MZ spoof, arch mismatch, unsigned win, zip bomb."""
    pe_bin = tmp_path / "goodfence.exe"
    pe_sha = _make_valid_pe(pe_bin, machine=0x8664)
    base_whl = build_platform_wheel(
        binary_path=pe_bin,
        version="0.12.0",
        platform_tag="win_amd64",
        python_tag="cp311",
        license_path=LICENSE_PATH,
        out_dir=tmp_path / "base_valid",
    )

    # 1. verify_export.py --platform-wheel MUST reject *-any.whl (cp311-none-any.whl & py3-none-any.whl)!
    any_whl = tmp_path / "goodfence-0.12.0-cp311-none-any.whl"
    any_whl.write_bytes(base_whl.read_bytes())
    rc_any, res_any = _run_verify_export("--wheel", str(any_whl), "--platform-wheel")
    assert rc_any == 1 and any(f["kind"] == "invalid-metadata" for f in res_any["findings"]), res_any

    # 2. verify_export.py --platform-wheel MUST reject evil.pth and goodfence/__init__.py even with refreshed RECORD!
    evil_whl = tmp_path / "evil_extra" / base_whl.name
    evil_whl.parent.mkdir()
    with zipfile.ZipFile(base_whl, "r") as src, zipfile.ZipFile(evil_whl, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, src.read(info))
        dst.writestr("evil.pth", "import os\n")
        dst.writestr("goodfence/__init__.py", "print('shadow')\n")
    _refresh_record(evil_whl)
    rc_ev, res_ev = _run_verify_export("--wheel", str(evil_whl), "--platform-wheel")
    assert rc_ev == 1 and any(f["kind"] == "inventory-unexpected" for f in res_ev["findings"]), res_ev

    # 3. Bare 64-byte MZ\0... spoof (missing PE\0\0) rejected by BOTH verify_export and verify_platform_wheel!
    mz_bin = tmp_path / "spoof_mz.exe"
    mz_bin.write_bytes(b"MZ" + b"\x00" * 62)
    mz_whl = build_platform_wheel(
        binary_path=mz_bin,
        version="0.12.0",
        platform_tag="win_amd64",
        python_tag="cp311",
        license_path=LICENSE_PATH,
        out_dir=tmp_path / "mz_spoof",
        binary_name="goodfence.exe",
    )
    rc_mz, res_mz = _run_verify_export("--wheel", str(mz_whl), "--platform-wheel")
    assert rc_mz == 1 and any(f["kind"] == "invalid-binary" for f in res_mz["findings"]), res_mz
    f_mz = verify_platform_wheel(mz_whl, allow_unsigned_dev=True)
    assert any(f["kind"] == "invalid-binary" for f in f_mz), f_mz

    # 4. Arch mismatch (win_amd64 PE packed into win_arm64 wheel) rejected by BOTH!
    arm_whl = build_platform_wheel(
        binary_path=pe_bin,
        version="0.12.0",
        platform_tag="win_arm64",
        python_tag="cp311",
        license_path=LICENSE_PATH,
        out_dir=tmp_path / "arch_mismatch",
        binary_name="goodfence.exe",
    )
    rc_arm, res_arm = _run_verify_export("--wheel", str(arm_whl), "--platform-wheel")
    assert rc_arm == 1 and any(f["kind"] == "invalid-binary" for f in res_arm["findings"]), res_arm
    f_arm = verify_platform_wheel(arm_whl, allow_unsigned_dev=True)
    assert any(f["kind"] == "invalid-binary" for f in f_arm), f_arm

    # 5. Default require_signature=True for win_* wheels unless allow_unsigned_dev=True!
    f_unsig = verify_platform_wheel(base_whl, expected_binary_sha256=pe_sha)
    assert any(f["kind"] in ("missing-signature-verifier", "invalid-signature") for f in f_unsig), f_unsig
    assert verify_platform_wheel(base_whl, expected_binary_sha256=pe_sha, allow_unsigned_dev=True) == []

    # 6. Zip-bomb cap in verify_platform_wheel rejects oversized/high-ratio compressed member!
    bomb_whl = tmp_path / "bomb" / base_whl.name
    bomb_whl.parent.mkdir()
    with zipfile.ZipFile(base_whl, "r") as src, zipfile.ZipFile(bomb_whl, "w", compression=zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            raw = (b"\x00" * (40 << 20)) if info.filename.endswith("goodfence.exe") else src.read(info)
            dst.writestr(info, raw)
    f_bomb = verify_platform_wheel(bomb_whl, allow_unsigned_dev=True)
    assert any(f["kind"] == "cap-exceeded" for f in f_bomb), f_bomb

    # 7. Authenticate-before-execute: digest mismatch in verify_platform_wheel MUST execute 0 times!
    elf_bin = tmp_path / "goodfence"
    _make_fake_elf(elf_bin)
    lx_whl = build_platform_wheel(
        binary_path=elf_bin,
        version="0.12.0",
        platform_tag="manylinux_2_17_x86_64",
        python_tag="py3",
        license_path=LICENSE_PATH,
        out_dir=tmp_path / "lx_digest_mismatch",
    )
    f_dig_lx = verify_platform_wheel(
        lx_whl,
        expected_binary_sha256="0" * 64,
        check_zero_failpoints=True,
        check_failpoint_runtime=True,
    )
    # If runtime had tried to exec the synthetic ELF, it would have emitted failpoint-runtime (OSError)!
    assert any(f["kind"] == "binary-digest-mismatch" for f in f_dig_lx), f_dig_lx
    assert not any(f["kind"] == "failpoint-runtime" for f in f_dig_lx), f"Binary executed despite digest mismatch: {f_dig_lx}"


@pytest.mark.parametrize("tag", [
    "linux_x86_64.any", "any.linux_x86_64", "any.macosx_11_0_arm64.win_amd64.linux_x86_64",
    "linux_x86_64.win_amd64", "freebsd_x86_64",
])
def test_platform_rejects_compressed_or_unknown_tags(tmp_path, tag):
    binary = tmp_path / "goodfence"
    _make_fake_elf(binary)
    original = build_platform_wheel(binary_path=binary, version="0.12.0", platform_tag="linux_x86_64",
                                    python_tag="py3", license_path=LICENSE_PATH, out_dir=tmp_path)
    wheel = tmp_path / original.name.replace("linux_x86_64", tag)
    with zipfile.ZipFile(original) as src, zipfile.ZipFile(wheel, "w") as dst:
        for member in src.infolist():
            data = src.read(member)
            if member.filename.endswith("/WHEEL"):
                data = data.replace(b"linux_x86_64", tag.encode())
            dst.writestr(member, data)
    _refresh_record(wheel)
    findings = verify_platform_wheel(wheel, check_failpoint_runtime=False)
    assert any(f["kind"] == "invalid-metadata" and "filename" in f["detail"] for f in findings)
    rc, doc = _run_verify_export("--wheel", str(wheel), "--platform-wheel")
    assert rc == 1
    assert any(f["kind"] == "invalid-metadata" and "filename" in f["detail"] for f in doc["findings"])


@pytest.mark.parametrize("enc", ("utf-16-le", "utf-16-be"))
@pytest.mark.parametrize("align", (0, 1))
def test_n4b_denylist_utf16_even_and_odd_offsets_in_binary_and_wheel(
    tmp_path: Path, enc: str, align: int
) -> None:
    """N4b-1: Denylisted token in UTF-16LE/BE at even & odd byte offsets triggers finding in binary and wheel."""
    token = "AKIA" + "0123456789ABCDEF"
    encoded = token.encode(enc)
    pad = b"\xaa\xbb" if align == 0 else b"\xaa"
    elf_bin = tmp_path / "goodfence"
    _make_fake_elf(elf_bin, payload=pad + encoded + b"\xcc\xdd")
    raw = elf_bin.read_bytes()
    pos = raw.find(encoded)
    assert pos != -1 and pos % 2 == align and token.encode("ascii") not in raw

    bin_findings = _vn.verify_zero_failpoints(elf_bin, check_runtime=False)
    assert any(
        f["kind"] == "denylist-leak" and "aws-key" in f["detail"] and f"({enc}@{align})" in f["detail"]
        for f in bin_findings
    ), bin_findings

    whl = build_platform_wheel(
        binary_path=elf_bin,
        version="0.12.0",
        platform_tag="manylinux_2_17_x86_64",
        python_tag="py3",
        license_path=LICENSE_PATH,
        out_dir=tmp_path / f"whl_{enc}_{align}",
    )
    whl_findings = verify_platform_wheel(whl, allow_unsigned_dev=True, check_failpoint_runtime=False)
    assert any(
        f["kind"] == "denylist-leak"
        and f["location"].endswith("/goodfence")
        and "aws-key" in f["detail"]
        and f"({enc}@{align})" in f["detail"]
        for f in whl_findings
    ), whl_findings


@pytest.mark.parametrize(
    "bad_name",
    [
        "pkg\\evil.txt",
        "goodfence-0.12.0.dist-info//EXTRA",
        "goodfence-0.12.0.dist-info/./EXTRA",
        "goodfence-0.12.0.dist-info/../evil.txt",
        "C:evil.txt",
        "/goodfence-0.12.0.dist-info/EXTRA",
        "goodfence-0.12.0.dist-info/EXTRA.",
        "goodfence-0.12.0.dist-info/EXTRA ",
    ],
)
def test_n4b_rejects_noncanonical_archive_member_names(tmp_path: Path, bad_name: str) -> None:
    """N4b-3a: Noncanonical ZIP member names (backslash, //, ./.., drive prefix, leading /, trailing ./space) rejected."""
    elf_bin = tmp_path / "goodfence"
    _make_fake_elf(elf_bin)
    base_whl = build_platform_wheel(
        binary_path=elf_bin,
        version="0.12.0",
        platform_tag="manylinux_2_17_x86_64",
        python_tag="py3",
        license_path=LICENSE_PATH,
        out_dir=tmp_path / "base",
    )
    bad_whl = tmp_path / "mut" / base_whl.name
    bad_whl.parent.mkdir()
    with zipfile.ZipFile(base_whl, "r") as src, zipfile.ZipFile(bad_whl, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, src.read(info))
        zi = zipfile.ZipInfo(bad_name)
        zi.external_attr = 0o100644 << 16
        dst.writestr(zi, b"noncanonical\n", compress_type=zipfile.ZIP_DEFLATED)

    findings = verify_platform_wheel(bad_whl, allow_unsigned_dev=True, check_failpoint_runtime=False)
    assert any(
        f["kind"] == "forbidden-artifact" and "noncanonical" in f["detail"] for f in findings
    ), (bad_name, findings)


def test_n4b_nul_in_non_bom_text_member_rejected_and_utf16_bom_control(tmp_path: Path) -> None:
    """N4b-3b: NUL in non-BOM text member emits undecodable-text; valid BOM UTF-16 passes; BOM UTF-16 NUL fails."""
    elf_bin = tmp_path / "goodfence"
    elf_sha = _make_fake_elf(elf_bin)
    base_whl = build_platform_wheel(
        binary_path=elf_bin,
        version="0.12.0",
        platform_tag="manylinux_2_17_x86_64",
        python_tag="py3",
        license_path=LICENSE_PATH,
        out_dir=tmp_path / "base",
    )

    def _rewrite_license(tag: str, new_license: bytes) -> list[dict[str, str]]:
        out_whl = tmp_path / tag / base_whl.name
        out_whl.parent.mkdir()
        with zipfile.ZipFile(base_whl, "r") as src, zipfile.ZipFile(out_whl, "w") as dst:
            for info in src.infolist():
                data = new_license if info.filename.endswith("/licenses/LICENSE") else src.read(info)
                dst.writestr(info, data)
        _refresh_record(out_whl)
        return verify_platform_wheel(
            out_whl, expected_binary_sha256=elf_sha, allow_unsigned_dev=True, check_failpoint_runtime=False
        )

    f_nul = _rewrite_license("nul_text", b"MIT License\x00hidden\n")
    assert any(f["kind"] == "undecodable-text" and "NUL" in f["detail"] for f in f_nul), f_nul

    f_bom_ok = _rewrite_license("bom_u16_ok", "MIT License\n".encode("utf-16"))
    assert f_bom_ok == [], f_bom_ok

    f_bom_nul = _rewrite_license("bom_u16_nul", "MIT\x00License\n".encode("utf-16"))
    assert any(f["kind"] == "undecodable-text" and "NUL" in f["detail"] for f in f_bom_nul), f_bom_nul


# ---- P2.5: the Python package refuses Windows with one line, before anything imports fcntl ----

_WIN_COMMANDS = [["check"], ["init"], ["doctor"], ["hook", "pre-push"], ["hook", "pre-push", "origin", "https://example.invalid/r.git"], ["--help"]]
_WIN_DRIVER = ("import sys; sys.path.insert(0, sys.argv[1]); import goodfence.cli as cli; "
               "sys.modules['fcntl'] = None; sys.platform = 'win32'; sys.exit(cli.main(sys.argv[2:]))")


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_windows_guard_prints_version_and_exits_zero(monkeypatch, capsys, flag):
    from goodfence import __version__, cli

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setitem(sys.modules, "fcntl", None)
    assert cli.main([flag]) == 0
    out, err = capsys.readouterr()
    assert (out, err) == (f"goodfence {__version__}\n", "")


@pytest.mark.parametrize("args", _WIN_COMMANDS, ids=" ".join)
def test_windows_guard_names_winget_and_wsl_and_exits_two(monkeypatch, capsys, args):
    from goodfence import cli

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setitem(sys.modules, "fcntl", None)
    assert cli.main(args) == 2
    out, err = capsys.readouterr()
    assert out == "" and err.count("\n") == 1
    assert "winget install st-n.goodfence" in err and "WSL" in err


@pytest.mark.parametrize("args,code", [(["--version"], 0), (["check"], 2), (["hook", "pre-push"], 2), (["doctor"], 2)])
def test_windows_guard_in_a_fresh_interpreter_never_reaches_fcntl(args, code):
    proc = subprocess.run([sys.executable, "-I", "-c", _WIN_DRIVER, str(REPO_ROOT / "src"), *args],
                          capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    assert proc.returncode == code, proc.stderr
    assert "ModuleNotFoundError" not in proc.stderr and "Traceback" not in proc.stderr
    assert ("winget install st-n.goodfence" in proc.stderr) == bool(code)


def test_non_windows_behaviour_is_unchanged_by_the_guard(monkeypatch, capsys):
    from goodfence import __version__, cli

    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out == f"goodfence {__version__}\n"


def test_pyproject_classifiers_state_the_supported_operating_systems():
    import tomllib

    classifiers = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["classifiers"]
    assert [c for c in classifiers if c.startswith("Operating System")] == [
        "Operating System :: MacOS", "Operating System :: Microsoft :: Windows", "Operating System :: POSIX :: Linux"]


def _mingw_build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, linker: str) -> list[list[str]]:
    """Start the Windows build with this linker in Cargo's variable, and return the calls of Cargo."""
    triple, calls = _bn.RELEASE_TARGETS["win-x64"], []

    def fake_run(cmd, *, cwd, **_):
        calls.append(list(cmd))
        out = Path(cwd) / "target" / triple / "release" / "goodfence.exe"
        out.parent.mkdir(parents=True)
        out.write_bytes(b"MZ")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(_bn.subprocess, "check_output", lambda *a, **k: "/fake-sysroot\n")
    monkeypatch.setattr(_bn.subprocess, "run", fake_run)
    monkeypatch.setenv("CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER", linker)
    _bn.build_single_native(REPO_ROOT / "rust", tmp_path / "work", target_triple=triple)
    return calls


def test_the_windows_release_is_linked_by_llvm_mingw_without_foreign_dlls_or_dates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import tomllib

    linker = tmp_path / "x86_64-w64-mingw32-clang"
    linker.write_bytes(b"")
    (call,) = _mingw_build(tmp_path, monkeypatch, str(linker))
    settings = [value for option, value in zip(call, call[1:]) if option == "--config"]
    (setting,) = (s for s in settings if s.startswith("target."))
    assert tomllib.loads(setting) == {"target": {"x86_64-pc-windows-gnullvm": {"linker": str(linker)}}}
    flags = json.loads(next(s for s in settings if s.startswith("build.rustflags=")).split("=", 1)[1])
    after_c = [value for option, value in zip(flags, flags[1:]) if option == "-C"]
    assert after_c == ["link-arg=-Wl,--no-insert-timestamp", "target-feature=+crt-static"]


@pytest.mark.parametrize("linker", ["", "x86_64-w64-mingw32-clang", "{folder}/missing/x86_64-w64-mingw32-clang"])
def test_the_windows_release_build_without_the_path_of_llvm_mingw_says_what_to_do(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, linker: str) -> None:
    (tmp_path / "x86_64-w64-mingw32-clang").write_bytes(b"")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))  # a name alone does not count, even if it can be found
    with pytest.raises(FileNotFoundError, match=rf"_GNULLVM_LINKER=.*: unpack llvm-mingw {_bn.LLVM_MINGW} .* absolute path"):
        _mingw_build(tmp_path, monkeypatch, linker.format(folder=tmp_path))
    assert not (tmp_path / "work").exists()
