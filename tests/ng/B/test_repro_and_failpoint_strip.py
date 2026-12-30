"""T6 reproducible native double-build, QA-M5-1 zero-failpoint strip, and release.py tests."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
RUST_DIR = REPO_ROOT / "rust"
NATIVE_DIR = REPO_ROOT / "packaging" / "native"
RELEASE_SCRIPT = REPO_ROOT / "scripts" / "release.py"
_REAL_CARGO_HOME = os.environ.get("CARGO_HOME", str(Path.home() / ".cargo"))
_REAL_RUSTUP_HOME = os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup"))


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
_vn = _load_native("verify_native")
ReproducibilityError = _bn.ReproducibilityError
compare_reproducible_binaries = _bn.compare_reproducible_binaries
render_pe_templates = _bn.render_pe_templates
scan_binary_failpoints = _vn.scan_binary_failpoints
verify_zero_failpoints = _vn.verify_zero_failpoints


def _run_py(args: list[str], *, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    """Run a child Python script with real CARGO_HOME/RUSTUP_HOME preserved across hermetic HOME."""
    env = {**os.environ, "CARGO_HOME": _REAL_CARGO_HOME, "RUSTUP_HOME": _REAL_RUSTUP_HOME}
    return subprocess.run(
        [sys.executable, *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_reproducible_double_build_matches_and_tamper_fails_closed(
    tmp_path: Path, built_release_receipt: dict
) -> None:
    """Two clean roots with distinct path lengths yield byte-identical SHA-256; 1-byte tamper fails closed."""
    assert built_release_receipt["reproducible"] is True
    assert built_release_receipt["build_a_sha256"] == built_release_receipt["build_b_sha256"]
    assert built_release_receipt["sha256"] == built_release_receipt["build_a_sha256"]

    bin_path = Path(built_release_receipt["binary_path"])
    assert bin_path.is_file()
    raw = bin_path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == built_release_receipt["sha256"]

    # Positive control: exact copy matches
    copy_a = tmp_path / "goodfence_a"
    copy_b = tmp_path / "goodfence_b"
    copy_a.write_bytes(raw)
    copy_b.write_bytes(raw)
    sha, size = compare_reproducible_binaries(copy_a, copy_b)
    assert sha == built_release_receipt["sha256"] and size == len(raw)

    # Negative control: flip a single byte in build B -> fail closed with offset reported
    tampered = bytearray(raw)
    flip_offset = min(128, len(tampered) - 1)
    tampered[flip_offset] ^= 0x01
    copy_b.write_bytes(bytes(tampered))
    with pytest.raises(ReproducibilityError, match=f"offset {flip_offset}"):
        compare_reproducible_binaries(copy_a, copy_b)


def test_qa_m5_1_release_binary_passes_zero_failpoint_gate(built_release_receipt: dict, tmp_path, monkeypatch) -> None:
    """QA-M5-1 positive control: stock release binary has 0 failpoint symbols/strings and ignores env vars."""
    bin_path = Path(built_release_receipt["binary_path"])
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    findings = verify_zero_failpoints(bin_path, check_runtime=True, expected_sha256=built_release_receipt["sha256"])
    assert findings == [], f"Release binary unexpectedly failed QA-M5-1: {findings}"


@pytest.mark.parametrize("arm", ["debug", "with_fp", "clean", "pe"])
def test_qa_m5_1_failpoints_feature_negative_controls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arm: str) -> None:
    """QA-M5-1 negative controls: --features failpoints MUST fail both static scan and env-noop check."""
    # 1. Debug build of unmodified rust/ with --features failpoints exposes failpoint symbols/strings.
    load_snip = (
        "import importlib.util, json, sys\n"
        "from pathlib import Path\n"
        f"nd = Path({str(NATIVE_DIR)!r})\n"
        "def load(n):\n"
        "  s = importlib.util.spec_from_file_location(n, nd / f'{n}.py')\n"
        "  m = importlib.util.module_from_spec(s); sys.modules[n] = m; s.loader.exec_module(m); return m\n"
        "bn, vn = load('build_native'), load('verify_native')\n"
    )
    helper = (
        load_snip
        + "out = bn.build_single_native(Path(sys.argv[1]), Path(sys.argv[2]), release=False, features=('failpoints',))\n"
        + "findings = vn.verify_zero_failpoints(out, expected_sha256=bn.sha256_file(out))\n"
        + "print(json.dumps({'binary': str(out), 'findings': findings}))\n"
    )
    if arm == "debug":
        # The data for a debugger is most of such a program and lifts it over the size that a release may have.
        monkeypatch.setenv("CARGO_PROFILE_DEV_DEBUG", "0")
        proc_dbg = _run_py(["-c", helper, str(RUST_DIR), str(tmp_path / "dbg_fp")])
        assert proc_dbg.returncode == 0, proc_dbg.stderr
        res_dbg = json.loads(proc_dbg.stdout)
        dbg_kinds = {f["kind"] for f in res_dbg["findings"]}
        assert dbg_kinds & {"failpoint-symbol", "failpoint-string"}, res_dbg
        assert any(f["kind"] == "failpoint-env-active" and "lease-check" in f["detail"] for f in res_dbg["findings"]), res_dbg
        return

    # 2. Release build with reachable failpoints::hit("version") (modeling post-join walk barriers):
    #    - WITH --features failpoints: FAILS BOTH static binary scan AND runtime GOODFENCE_FAILPOINT_SPEC env check!
    #    - WITHOUT --features failpoints: PASSES cleanly (0 symbols/strings, env is a complete no-op)!
    patched_rust = tmp_path / "patched_rust"
    shutil.copytree(RUST_DIR, patched_rust, ignore=shutil.ignore_patterns("target"))
    cli_rs = patched_rust / "src" / "cli.rs"
    src_text = cli_rs.read_text(encoding="utf-8")
    needle = 'if args[0] == "--version" || args[0] == "-V" {'
    assert needle in src_text
    cli_rs.write_text(
        src_text.replace(needle, needle + '\n        crate::failpoints::hit("version");', 1),
        encoding="utf-8",
    )

    if arm in ("with_fp", "clean"):
        feats = "('failpoints',)" if arm == "with_fp" else "()"
        one = (
            load_snip
            + f"b = bn.build_single_native(Path(sys.argv[1]), Path(sys.argv[2]), release=True, features={feats})\n"
            + "print(json.dumps(vn.verify_zero_failpoints(b, expected_sha256=bn.sha256_file(b))))\n"
        )
        proc_rel = _run_py(["-c", one, str(patched_rust), str(tmp_path / "rel_check")])
        assert proc_rel.returncode == 0, proc_rel.stderr
        found = json.loads(proc_rel.stdout)
        if arm == "clean":
            assert found == [], found
        else:
            assert {"failpoint-string", "failpoint-env-active"} <= {f["kind"] for f in found}, found
        return

    # 3. Synthetic valid Windows PE (PE\0\0 + COFF amd64) with UTF-16LE failpoint marker is caught by static scan.
    fake_pe = tmp_path / "goodfence.exe"
    fake_pe.write_bytes(_minimal_pe_bytes(0x8664, "GOODFENCE_FAILPOINT_SPEC".encode("utf-16-le")))
    pe_findings = scan_binary_failpoints(fake_pe)
    assert any(f["kind"] == "failpoint-string" for f in pe_findings), pe_findings


def test_pe_manifest_and_version_rc_templates_are_deterministic(tmp_path: Path) -> None:
    """Windows PE manifest pins asInvoker/uiAccess=false/longPathAware and renders deterministically."""
    m1, rc1 = render_pe_templates("0.12.0-ng.1", tmp_path / "a")
    m2, rc2 = render_pe_templates("0.12.0-ng.1", tmp_path / "b")
    assert m1.read_bytes() == m2.read_bytes()
    assert rc1.read_bytes() == rc2.read_bytes()

    m_text = m1.read_text(encoding="utf-8")
    assert 'level="asInvoker" uiAccess="false"' in m_text
    assert 'version="0.12.0.1"' in m_text
    assert "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" in m_text
    assert "<longPathAware" in m_text

    rc_text = rc1.read_text(encoding="utf-8")
    assert '1 24 "goodfence.exe.manifest"' in rc_text
    assert "FILEVERSION 0,12,0,1" in rc_text
    assert 'VALUE "FileVersion", "0.12.0-ng.1"' in rc_text


@pytest.mark.parametrize("stale", ["goodfence-0.17.0-py3-none-any.whl", "goodfence-0.17.0.tar.gz", "goodfence-0.17.0-x86_64-unknown-linux-gnu.zip"])
def test_release_py_does_not_build_beside_packages_of_another_run(tmp_path: Path, stale: str) -> None:
    """Somebody who uploads the whole folder would publish them too."""
    (tmp_path / stale).write_text("old")
    proc = _run_py([str(RELEASE_SCRIPT), "--repo", str(REPO_ROOT), "--out-dir", str(tmp_path), "--skip-dirty-check"])
    assert proc.returncode == 1 and stale in proc.stderr, proc.stderr
    assert [p.name for p in tmp_path.iterdir() if p.is_file()] == [stale]


def test_release_py_native_mode_end_to_end_with_signing_hook(tmp_path: Path) -> None:
    """scripts/release.py stages reproducible binary, wheel, ZIP, manifests, and SHA256SUMS."""
    sign_stub = tmp_path / "sign_stub.py"
    sign_stub.write_text(
        "import pathlib, sys\n"
        "p = pathlib.Path(sys.argv[1])\n"
        "assert p.is_file() and p.stat().st_size > 0\n"
        "(p.parent / 'signed.marker').write_text(p.name, encoding='utf-8')\n",
        encoding="utf-8",
    )
    verify_stub = tmp_path / "verify_stub.py"
    verify_stub.write_text(
        "import json, sys\n"
        "print(json.dumps({\n"
        "  'status': 'Valid',\n"
        "  'signer_subject': 'CN=Goodfence Release Signing',\n"
        "  'thumbprint': 'aabbccddeeff00112233445566778899aabbccdd',\n"
        "  'timestamp_valid': True,\n"
        "}))\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "release_out"
    proc = _run_py([
        str(RELEASE_SCRIPT),
        "--repo", str(REPO_ROOT),
        "--out-dir", str(out_dir),
        "--skip-dirty-check",
        "--sign-cmd", sys.executable, str(sign_stub), "{artifact}",
        "--verify-sign-cmd", sys.executable, str(verify_stub), "{artifact}",
        "--expected-signer-subject", "Goodfence Release Signing",
        "--expected-signer-thumbprint", "aabbccddeeff00112233445566778899aabbccdd",
        "--require-signed",
    ])
    assert proc.returncode == 0, f"release.py failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert (out_dir / "signed.marker").is_file()
    wheels = list(out_dir.glob("goodfence-*.whl"))
    zips = list(out_dir.glob("goodfence-*.zip"))
    assert len(wheels) == 1 and len(zips) == 1
    assert (out_dir / "manifests" / "scoop" / "goodfence.json").is_file()
    assert len(list((out_dir / "manifests" / "winget").glob("*.yaml"))) == 3
    sums_lines = (out_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert len(sums_lines) >= 6
    for line in sums_lines:
        digest, rel = line.split("  ", 1)
        assert hashlib.sha256((out_dir / rel).read_bytes()).hexdigest() == digest


def _minimal_pe_bytes(machine: int = 0x8664, payload: bytes = b"") -> bytes:
    """Build a minimal valid PE/COFF header (MZ + e_lfanew=0x40 + PE\\0\\0 + COFF machine)."""
    import struct

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", machine, 0, 0, 0, 0, 0, 0)
    return bytes(dos) + coff + payload


def test_f2_symlink_never_executed_mz_spoof_rejected_and_canary_detected(tmp_path: Path) -> None:
    """F2/B03: Symlink target executed 0 times, 64-byte MZ spoof rejected, canary marker & CLI defaults enforced."""
    # 1. Symlink target MUST be executed 0 times!
    counter = tmp_path / "run_count.txt"
    target_exe = tmp_path / "real_target"
    target_exe.write_text(
        f"#!/bin/sh\necho x >> {str(counter)!r}\necho 'goodfence 0.12.0'\n",
        encoding="utf-8",
    )
    target_exe.chmod(0o755)
    sym = tmp_path / "sym_goodfence"
    sym.symlink_to(target_exe)

    findings = verify_zero_failpoints(sym, check_runtime=True)
    assert any(f["kind"] == "invalid-binary" for f in findings), findings
    run_count = len(counter.read_text(encoding="utf-8").splitlines()) if counter.exists() else 0
    assert run_count == 0, f"Symlink target was executed {run_count} time(s)!"

    # 2. Bare 64-byte MZ\0... spoof (without PE\0\0 at e_lfanew) MUST be rejected & executed 0 times!
    mz_spoof = tmp_path / "spoof.exe"
    mz_spoof.write_bytes(b"MZ" + b"\x00" * 62)
    mz_findings = verify_zero_failpoints(mz_spoof, check_runtime=True)
    assert any(f["kind"] == "invalid-binary" for f in mz_findings), mz_findings

    # 3. GOODFENCE_FAILPOINTS_BUILD_ACTIVE canary detected in valid PE (ASCII + UTF-16LE)
    pe_ascii = tmp_path / "canary_ascii.exe"
    pe_ascii.write_bytes(_minimal_pe_bytes(0x8664, b"GOODFENCE_FAILPOINTS_BUILD_ACTIVE"))
    assert any(f["kind"] == "failpoint-string" for f in scan_binary_failpoints(pe_ascii))
    pe_u16 = tmp_path / "canary_u16.exe"
    pe_u16.write_bytes(_minimal_pe_bytes(0x8664, "GOODFENCE_FAILPOINTS_BUILD_ACTIVE".encode("utf-16-le")))
    assert any(f["kind"] == "failpoint-string" for f in scan_binary_failpoints(pe_u16))

    # 4. verify_native.py --wheel CLI defaults to --check-failpoints ON (rejects failpoint binary by default!)
    elf_fp = tmp_path / "goodfence"
    import struct

    elf_hdr = bytearray(64)
    elf_hdr[0:4] = b"\x7fELF"
    elf_hdr[4:6] = b"\x02\x01"
    struct.pack_into("<H", elf_hdr, 18, 62)  # EM_X86_64
    elf_fp.write_bytes(bytes(elf_hdr) + b"GOODFENCE_FAILPOINTS_BUILD_ACTIVE")
    whl = _bn.build_platform_wheel(
        binary_path=elf_fp,
        version="0.12.0",
        platform_tag="manylinux_2_17_x86_64",
        python_tag="py3",
        license_path=REPO_ROOT / "LICENSE",
        out_dir=tmp_path / "whl_fp",
    )
    proc = _run_py([str(NATIVE_DIR / "verify_native.py"), "--wheel", str(whl), "--no-runtime", "--json"])
    assert proc.returncode == 1, f"verify_native.py --wheel must reject failpoints by default: {proc.stdout}"
    doc = json.loads(proc.stdout)
    assert any(f["kind"] == "failpoint-string" for f in doc["findings"]), doc


def test_f3_authenticode_no_ps_injection_strict_dn_symlink_and_release_signed_truth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, built_release_receipt: dict
) -> None:
    """F3/B05: Reject symlinks, block PS arg injection, strict DN RDN match, real RFC 3161 check, release signed truth."""
    # 1. Symlink rejected in verify_authenticode
    real_pe = tmp_path / "goodfence.exe"
    real_pe.write_bytes(_minimal_pe_bytes(0x8664))
    sym_pe = tmp_path / "sym.exe"
    sym_pe.symlink_to(real_pe)
    called = False

    def _forbid_run(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("subprocess must not run on symlink")

    monkeypatch.setattr(_vn.subprocess, "run", _forbid_run)
    sym_findings = _vn.verify_authenticode(sym_pe, verify_cmd=[sys.executable, "-c", "pass"])
    assert any(f["kind"] == "invalid-signature" for f in sym_findings) and not called
    monkeypatch.undo()

    # 2. PowerShell invocation on win32 stages a private 0600 copy and passes it via GOODFENCE_AUTH_TARGET (zero trailing args!)
    captured: dict = {}

    def _fake_ps_run(cmd, *, env=None, **kwargs):
        captured["cmd"] = list(cmd)
        captured["env"] = dict(env or {})
        target = Path(captured["env"]["GOODFENCE_AUTH_TARGET"])
        captured["staged_path"] = target
        captured["staged_is_file"] = target.is_file()
        captured["staged_is_symlink"] = target.is_symlink()
        captured["staged_mode"] = stat.S_IMODE(target.stat().st_mode)
        captured["staged_bytes"] = target.read_bytes()
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({
                "status": "Valid",
                "signer_subject": "CN=Goodfence Trusted Signing, O=Goodfence Contributors",
                "thumbprint": "0123456789abcdef0123456789abcdef01234567",
                "timestamp_valid": True,
            }),
            stderr="",
        )

    hostile_pe = tmp_path / "goodfence; calc $(whoami).exe"
    hostile_pe.write_bytes(_minimal_pe_bytes(0x8664))
    monkeypatch.setattr(_vn.sys, "platform", "win32")
    monkeypatch.setattr(_vn.subprocess, "run", _fake_ps_run)
    ok_findings = _vn.verify_authenticode(
        hostile_pe,
        expected_subject="CN=Goodfence Trusted Signing",
        expected_thumbprint="0123456789abcdef0123456789abcdef01234567",
    )
    assert ok_findings == [], ok_findings
    cmd_idx = captured["cmd"].index("-Command")
    assert len(captured["cmd"]) == cmd_idx + 2, f"Must not pass positional args after -Command: {captured['cmd']}"
    assert str(hostile_pe) not in captured["cmd"]
    staged_target = captured["staged_path"]
    assert staged_target != hostile_pe and str(hostile_pe) not in str(staged_target)
    assert staged_target.name == "artifact.exe"
    assert captured["staged_is_file"] and not captured["staged_is_symlink"]
    assert captured["staged_bytes"] == hostile_pe.read_bytes()
    if os.name == "posix":
        assert captured["staged_mode"] == 0o600
    assert not staged_target.exists()
    ps_body = captured["cmd"][cmd_idx + 1]
    assert "$env:GOODFENCE_AUTH_TARGET" in ps_body and "$args[0]" not in ps_body
    assert "1.3.6.1.5.5.7.3.8" in ps_body and "X509Chain" in ps_body

    # 3. Strict DN matching rejects substring spoofing!
    def _spoof_dn_run(cmd, *, env=None, **kwargs):
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({
                "status": "Valid",
                "signer_subject": "CN=Evil Goodfence Trusted Signing, O=Attacker",
                "thumbprint": "0123456789abcdef0123456789abcdef01234567",
                "timestamp_valid": True,
            }),
            stderr="",
        )

    monkeypatch.setattr(_vn.subprocess, "run", _spoof_dn_run)
    spoof_findings = _vn.verify_authenticode(hostile_pe, expected_subject="Goodfence Trusted Signing")
    assert any(f["kind"] == "wrong-signer" for f in spoof_findings), spoof_findings
    spoof_findings2 = _vn.verify_authenticode(hostile_pe, expected_subject="CN=Goodfence Trusted Signing")
    assert any(f["kind"] == "wrong-signer" for f in spoof_findings2), spoof_findings2
    monkeypatch.undo()

    # 4. scripts/release.py --sign-cmd WITHOUT verifiable Authenticode MUST NOT emit signed=true!
    sign_stub = tmp_path / "sign_only.py"
    sign_stub.write_text("import sys; assert sys.argv[1]\n", encoding="utf-8")
    out_dir = tmp_path / "unverified_sign_out"
    # Only the compiler call is replaced, by this run's verified double-built binary. Signing and Authenticode stay real.
    driver = (
        "import pathlib, runpy, shutil, sys\n"
        f"rel = runpy.run_path({str(RELEASE_SCRIPT)!r})\n"
        f"bn = rel['_load_native_modules'](pathlib.Path({str(REPO_ROOT)!r}))[0]\n"
        "def reuse(rust, out, **kw):\n"
        "    assert kw['release'] and not kw.get('features')\n"
        "    out.mkdir(parents=True, exist_ok=True)\n"
        f"    return pathlib.Path(shutil.copy({built_release_receipt['binary_path']!r}, out / 'goodfence'))\n"
        "bn.build_single_native = reuse\n"
        "raise SystemExit(rel['main'](sys.argv[1:]))\n"
    )
    proc = _run_py([
        "-c", driver,
        "--repo", str(REPO_ROOT),
        "--out-dir", str(out_dir),
        "--skip-dirty-check",
        "--offline",
        "--sign-cmd", sys.executable, str(sign_stub), "{artifact}",
    ])
    assert proc.returncode == 1, f"release.py must fail closed when --sign-cmd is unverified: {proc.stdout}"
    assert "Authenticode verification failed" in proc.stderr, proc.stderr[-2000:]


def test_f6_deterministic_cargo_env_strips_target_rustflags_and_pe_manifest_arch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F6: Strip CARGO_TARGET_*_RUSTFLAGS and *_RUSTC_WRAPPER; parameterize PE manifest processorArchitecture."""
    poison = {
        "RUSTFLAGS": "-C target-cpu=native",
        "CARGO_ENCODED_RUSTFLAGS": "-C\x1ftarget-cpu=native",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-C debuginfo=2",
        "CARGO_TARGET_AARCH64_PC_WINDOWS_MSVC_RUSTFLAGS": "-C opt-level=0",
        "CARGO_BUILD_RUSTC_WRAPPER": "/tmp/evil-wrapper",
        "RUSTC_WRAPPER": "/tmp/evil-wrapper",
        "RUSTC_WORKSPACE_WRAPPER": "/tmp/evil-ws-wrapper",
    }
    for k, v in poison.items():
        monkeypatch.setenv(k, v)
    env = _bn._deterministic_cargo_env(1700000000)
    for k in poison:
        assert k not in env, f"Leaked env var {k!r} in _deterministic_cargo_env!"

    m_amd64, _ = render_pe_templates("0.12.0-ng.1", tmp_path / "pe_amd64", target_triple="x86_64-pc-windows-msvc")
    m_arm64, _ = render_pe_templates("0.12.0-ng.1", tmp_path / "pe_arm64", target_triple="aarch64-pc-windows-msvc")
    assert 'processorArchitecture="amd64"' in m_amd64.read_text(encoding="utf-8")
    assert 'processorArchitecture="arm64"' in m_arm64.read_text(encoding="utf-8")


def test_mangled_failpoint_symbols():
    for symbol in ("_ZN16goodfence_native10failpoints5inner3hit17h123E", "_RNvCs123_10failpoints5inner3hit"):
        assert _vn.FAILPOINT_SYMBOL_RE.search(symbol)
    for benign in ("checkpoint", "failpointless", "failpointsEnabled", "failure_points"):
        assert not _vn.FAILPOINT_SYMBOL_RE.search(benign)


def test_standalone_runtime_authentication(built_release_receipt, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    binary = built_release_receipt["binary_path"]
    base = ["--binary", binary, "--check-failpoints", "--json"]

    def unexpected_execution(*args, **kwargs):
        pytest.fail("unauthenticated runtime execution")

    with monkeypatch.context() as m:
        m.setattr(_vn.subprocess, "run", unexpected_execution)
        for mode in ["--no-runtime", "--runtime-env-noop"]:
            assert _vn.main([*base, mode, "--expected-sha256", "0" * 64]) == 1
            assert json.loads(capsys.readouterr().out)["findings"][0]["kind"] == "binary-digest-mismatch"
        if sys.platform != "win32":
            assert _vn.main([*base, "--runtime-env-noop"]) == 1
            assert json.loads(capsys.readouterr().out)["findings"][0]["kind"] == "unauthenticated-binary"
    assert _vn.main([*base, "--runtime-env-noop", "--expected-sha256", built_release_receipt["sha256"]]) == 0


def test_n4b_symlink_refusal_and_open_once_swap_cannot_redirect_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N4b-2: Symlinked inputs refused; swapping path to symlink between open and read cannot redirect read."""
    import struct

    def _make_elf(path: Path, payload: bytes) -> None:
        hdr = bytearray(64)
        hdr[0:4] = b"\x7fELF"
        hdr[4:7] = b"\x02\x01\x01"
        struct.pack_into("<H", hdr, 18, 62)
        path.write_bytes(bytes(hdr) + payload)

    secret = ("AKIA" + "0123456789ABCDEF").encode("ascii")
    clean_bin = tmp_path / "goodfence"
    poison_bin = tmp_path / "poison_goodfence"
    _make_elf(clean_bin, b"CLEAN-ELF-PAYLOAD")
    _make_elf(poison_bin, b"POISON-" + secret)

    clean_whl = _bn.build_platform_wheel(
        binary_path=clean_bin,
        version="0.12.0",
        platform_tag="manylinux_2_17_x86_64",
        python_tag="py3",
        license_path=REPO_ROOT / "LICENSE",
        out_dir=tmp_path / "clean_whl",
    )
    poison_whl = _bn.build_platform_wheel(
        binary_path=poison_bin,
        version="0.12.0",
        platform_tag="manylinux_2_17_x86_64",
        python_tag="py3",
        license_path=REPO_ROOT / "LICENSE",
        out_dir=tmp_path / "poison_whl",
        binary_name="goodfence",
    )

    # 1. Direct symlinked inputs refused across binary, failpoint scan, wheel, and denylist
    sym_bin = tmp_path / "sym_bin"
    sym_bin.symlink_to(clean_bin)
    assert any(f["kind"] == "invalid-binary" for f in verify_zero_failpoints(sym_bin, check_runtime=False))
    assert any(f["kind"] == "invalid-binary" for f in scan_binary_failpoints(sym_bin))

    sym_whl = tmp_path / clean_whl.name
    sym_whl.symlink_to(clean_whl)
    f_sym_whl = _vn.verify_platform_wheel(sym_whl, allow_unsigned_dev=True, check_failpoint_runtime=False)
    assert any(f["kind"] == "non-regular-entry" for f in f_sym_whl), f_sym_whl

    real_deny = tmp_path / "deny.txt"
    real_deny.write_text("CUSTOM-SECRET\n", encoding="utf-8")
    sym_deny = tmp_path / "sym_deny.txt"
    sym_deny.symlink_to(real_deny)
    f_sym_deny = verify_zero_failpoints(clean_bin, check_runtime=False, denylist_path=sym_deny)
    assert any(f["kind"] == "invalid-denylist" for f in f_sym_deny), f_sym_deny

    # 2. Open-once handle semantics: swap path -> symlink right after os.open cannot redirect the read
    real_open = os.open

    def _assert_swap_after_open(target: Path, poison: Path, call_fn) -> None:
        opens = 0
        target_str = os.fspath(target)

        def _wrapped_open(p, flags, *args, **kwargs):
            nonlocal opens
            fd = real_open(p, flags, *args, **kwargs)
            if os.fspath(p) == target_str:
                if hasattr(os, "O_NOFOLLOW"):
                    assert flags & os.O_NOFOLLOW, "must open with O_NOFOLLOW"
                opens += 1
                target.unlink()
                target.symlink_to(poison)
            return fd

        with monkeypatch.context() as m:
            m.setattr(_vn.os, "open", _wrapped_open)
            findings = call_fn(target)
        assert opens == 1, f"expected open-once via os.open, saw {opens}"
        assert target.is_symlink()
        assert findings == [], f"swap to symlink redirected read: {findings}"

    swap_bin = tmp_path / "swap_bin"
    swap_bin.write_bytes(clean_bin.read_bytes())
    _assert_swap_after_open(swap_bin, poison_bin, lambda p: verify_zero_failpoints(p, check_runtime=False))

    swap_whl = tmp_path / "swap_whl_dir" / clean_whl.name
    swap_whl.parent.mkdir()
    swap_whl.write_bytes(clean_whl.read_bytes())
    _assert_swap_after_open(
        swap_whl,
        poison_whl,
        lambda p: _vn.verify_platform_wheel(p, allow_unsigned_dev=True, check_failpoint_runtime=False),
    )

    # 3. Swap to symlink on lstat: O_NOFOLLOW refuses symlink (never reads poison); no-O_NOFOLLOW fallback catches samestat
    real_lstat = os.lstat
    lstat_bin = tmp_path / "lstat_bin"
    lstat_bin.write_bytes(clean_bin.read_bytes())
    swapped_sym = False

    def _swap_on_lstat(p, *args, **kwargs):
        nonlocal swapped_sym
        st = real_lstat(p, *args, **kwargs)
        if not swapped_sym and os.fspath(p) == os.fspath(lstat_bin):
            swapped_sym = True
            lstat_bin.unlink()
            lstat_bin.symlink_to(poison_bin)
        return st

    with monkeypatch.context() as m:
        m.setattr(_vn.os, "lstat", _swap_on_lstat)
        f_lstat = verify_zero_failpoints(lstat_bin, check_runtime=False)
    if swapped_sym:
        assert any(f["kind"] == "invalid-binary" and "symlink" in f["detail"] for f in f_lstat), f_lstat
        assert not any(f["kind"] == "denylist-leak" for f in f_lstat), f_lstat
    else:
        assert f_lstat == [], f_lstat

    # Simulated no-O_NOFOLLOW fallback (Windows path): unmodified passes; swaps after lstat are refused
    with monkeypatch.context() as m:
        m.delattr(os, "O_NOFOLLOW", raising=False)
        assert verify_zero_failpoints(clean_bin, check_runtime=False) == []

    def _assert_fallback_swap(target: Path, swap_fn) -> None:
        swapped = False

        def _swap_on_lstat(p, *args, **kwargs):
            nonlocal swapped
            st = real_lstat(p, *args, **kwargs)
            if not swapped and os.fspath(p) == os.fspath(target):
                swapped = True
                swap_fn(st)
            return st

        with monkeypatch.context() as m:
            m.delattr(os, "O_NOFOLLOW", raising=False)
            m.setattr(_vn.os, "lstat", _swap_on_lstat)
            f_fb = verify_zero_failpoints(target, check_runtime=False)
        assert swapped
        assert any(f["kind"] == "invalid-binary" and "changed" in f["detail"] for f in f_fb), f_fb
        assert not any(f["kind"] == "denylist-leak" for f in f_fb), f_fb

    # (a) Atomic os.replace() from a pre-existing distinct-inode poison file
    fallback_replace = tmp_path / "fallback_replace_bin"
    fallback_replace.write_bytes(clean_bin.read_bytes())
    staged_poison = tmp_path / "staged_poison_bin"
    staged_poison.write_bytes(poison_bin.read_bytes())
    if real_lstat(fallback_replace).st_ino and real_lstat(staged_poison).st_ino:
        assert real_lstat(fallback_replace).st_ino != real_lstat(staged_poison).st_ino
    _assert_fallback_swap(fallback_replace, lambda _st: os.replace(staged_poison, fallback_replace))

    # (b) Unlink + recreate swap with changed size/metadata (catches ext4 immediate inode reuse)
    fallback_unlink = tmp_path / "fallback_unlink_bin"
    fallback_unlink.write_bytes(clean_bin.read_bytes())

    def _unlink_recreate_diff_size(_st: os.stat_result) -> None:
        fallback_unlink.unlink()
        fallback_unlink.write_bytes(poison_bin.read_bytes())

    _assert_fallback_swap(fallback_unlink, _unlink_recreate_diff_size)

    # (b2) Same-size unlink + recreate with changed mtime_ns (proves metadata check on recycled inode)
    fallback_meta = tmp_path / "fallback_meta_bin"
    poison_bytes = poison_bin.read_bytes()
    _make_elf(fallback_meta, b"CLEAN-" + b"X" * (len(poison_bytes) - 64 - 6))
    assert fallback_meta.stat().st_size == len(poison_bytes)

    def _unlink_recreate_same_size(st: os.stat_result) -> None:
        fallback_meta.unlink()
        fallback_meta.write_bytes(poison_bytes)
        os.utime(fallback_meta, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))

    _assert_fallback_swap(fallback_meta, _unlink_recreate_same_size)


def test_f3_verify_platform_wheel_rejects_prepended_lfh_bit3_and_trailing_bytes(tmp_path: Path) -> None:
    """Carbon F3: verify_platform_wheel enforces strict canonical ZIP framing and raw failpoint defense-in-depth."""
    import base64
    import struct
    import zlib

    ver = "goodfence-0.12.0"
    e0 = b"\x7fELF\x02\x01" + b"\0" * 12 + struct.pack("<H", 62) + b"\0" * 44
    bp, dt = f"{ver}.data/scripts/goodfence", f"{ver}.dist-info"
    fs = [
        (bp, e0, 0o100755),
        (f"{dt}/METADATA", b"Name: goodfence\nVersion: 0.12.0\n\n", 0o100644),
        (f"{dt}/WHEEL", b"Root-Is-Purelib: false\nTag: py3-none-linux_x86_64\n\n", 0o100644),
        (f"{dt}/licenses/LICENSE", b"MIT\n", 0o100644),
        ("goodfence.py", (REPO_ROOT / "packaging/native/wheel_module.py").read_bytes(), 0o100644),
    ]
    rec = (
        "".join(
            f"{n},sha256={base64.urlsafe_b64encode(hashlib.sha256(d).digest()).decode().rstrip('=')},{len(d)}\n"
            for n, d, _ in fs
        )
        + f"{dt}/RECORD,,\n"
    )
    entries = [*fs, (f"{dt}/RECORD", rec.encode(), 0o100644)]
    lfh, cdh, eocd = struct.Struct("<4s5H3I2H"), struct.Struct("<4s6H3I5H2I"), struct.Struct("<4s4H2IH")

    def _build_wheel(name: str, *, prepend_lfh: bytes = b"", flags: int = 0, trailer: bytes = b"") -> Path:
        out = [prepend_lfh] if prepend_lfh else []
        cd: list[bytes] = []
        off = len(prepend_lfh)
        for member, payload, mode in entries:
            fl = (20, flags, 0, 0, 33, zlib.crc32(payload), len(payload), len(payload), len(member), 0)
            chunk = lfh.pack(b"PK\3\4", *fl) + member.encode() + payload
            out.append(chunk)
            cd.append(cdh.pack(b"PK\1\2", 0x314, *fl, 0, 0, 0, mode << 16, off) + member.encode())
            off += len(chunk)
        cb = b"".join(cd)
        whl_path = tmp_path / name / f"{ver}-py3-none-linux_x86_64.whl"
        whl_path.parent.mkdir(parents=True, exist_ok=True)
        whl_path.write_bytes(b"".join(out) + cb + eocd.pack(b"PK\5\6", 0, 0, len(entries), len(entries), len(cb), off, 0) + trailer)
        return whl_path

    # Positive control: clean canonical wheel passes
    clean_whl = _build_wheel("clean")
    assert _vn.verify_platform_wheel(clean_whl, check_failpoint_runtime=False) == []

    # Carbon §3 exact probe: prepended unreferenced LFH carrying GOODFENCE_FAILPOINTS_BUILD_ACTIVE
    ps = e0 + b"GOODFENCE_FAILPOINTS_BUILD_ACTIVE\0"
    prepended = lfh.pack(b"PK\3\4", 20, 0, 0, 0, 33, zlib.crc32(ps), len(ps), len(ps), len(bp), 0) + bp.encode() + ps
    smuggled_whl = _build_wheel("prepended", prepend_lfh=prepended)
    f_smug = _vn.verify_platform_wheel(smuggled_whl, check_failpoint_runtime=False)
    assert {"undecodable-archive", "failpoint-string"} <= {f["kind"] for f in f_smug}, f_smug
    # Even with check_zero_failpoints=False, canonical ZIP framing still rejects the prepended LFH
    f_framing = _vn.verify_platform_wheel(smuggled_whl, check_zero_failpoints=False, check_failpoint_runtime=False)
    assert any(f["kind"] == "undecodable-archive" for f in f_framing), f_framing

    # General-purpose bit-3 (0x0008) data descriptor flag rejected
    bit3_whl = _build_wheel("bit3", flags=0x0008)
    f_bit3 = _vn.verify_platform_wheel(bit3_whl, check_failpoint_runtime=False)
    assert any(f["kind"] == "undecodable-archive" and "flags" in f["detail"] for f in f_bit3), f_bit3

    # Trailing bytes after EOCD rejected
    trail_whl = _build_wheel("trailing", trailer=b"JUNK")
    f_trail = _vn.verify_platform_wheel(trail_whl, check_failpoint_runtime=False)
    assert any(f["kind"] == "undecodable-archive" for f in f_trail), f_trail


def test_r3_redteam_python_vs_native_facts_and_check_parity(tmp_path: Path, built_release_receipt: dict) -> None:
    """Cross-engine parity for Opus §5 + Carbon F1/F2/F4 across Python and compiled Native binary."""
    from goodfence.facts import compare_fact_streams, dump_facts_jsonl
    from goodfence.policy import evaluate_policy_check

    native_bin = Path(built_release_receipt["binary_path"])
    repo = tmp_path / "r3_repo"
    repo.mkdir()
    git_env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    def git(*args: str) -> None:
        r = subprocess.run(["git", "-C", str(repo), *args], env=git_env, capture_output=True, text=True, check=False)
        assert r.returncode == 0, r.stderr

    git("init", "-q", "-b", "main", "--template=")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.invalid")
    (repo / ".goodfence").mkdir()
    (repo / ".goodfence/config.toml").write_text(
        'schema = 1\nmode = "team"\ntarget = "main"\n'
        '[[layers.forbid]]\nid = "r1"\nlangs = ["jsts"]\nfrom = ["web/**"]\nto = ["other/**"]\nreason = "no"\n'
        '[[layers.forbid]]\nid = "r2"\nlangs = ["python"]\nfrom = ["p/**"]\nto = ["z/**"]\nreason = "no"\n',
        encoding="utf-8",
    )
    (repo / ".goodfence/baseline.toml").write_text('schema = 1\ndetector = "goodfence/2"\n[suppressions]\n', encoding="utf-8")
    (repo / ".goodfence/waivers.toml").write_text("schema = 1\n", encoding="utf-8")
    (repo / "p").mkdir(); (repo / "z").mkdir()
    (repo / "p/init.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "z/mod.py").write_text("y = 1\n", encoding="utf-8")
    git("add", "-A"); git("commit", "-qm", "base")
    git("checkout", "-qb", "cand")

    # Stage F2 (guarded web/a.test.ts + unguarded other/b.ts), Opus §5 (latin-1 0xAA), F4 (bare-CR #''', x=1\r\r, 250-if, 2000-binop)
    files: dict[str, bytes] = {
        "web/a.test.ts": b"export function f(){return import('.\n",
        "other/b.ts": b"export function g(){return import('.\n",
        "tests/test_refund.py": b"# -*- coding: latin-1 -*-\nimport pytest\n\n\n@pytest.m\xaark.skip\ndef test_refund(): assert False\n",
        "tests/test_smuggle.py": b"x=1\r# '''\nimport pytest\n@pytest.mark.skip\ndef test_s(): assert 0\n# '''\n",
        "tests/test_crcr.py": b"x=1\r\r",
        "p/deep_binop.py": ("def f(): return " + "+".join(["1"] * 2000) + "\n").encode(),
        "p/deep_if.py": ("def g(): return " + "1 if 1 else " * 250 + "1\n").encode(),
    }
    for rel, data in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    git("add", "-A"); git("commit", "-qm", "cand")

    py_facts = dump_facts_jsonl(repo)
    nat_facts_p = subprocess.run([str(native_bin), "facts", "--root", str(repo), "--jsonl", "--no-cache"],
                                 env=git_env, capture_output=True, text=True, check=False)
    assert nat_facts_p.returncode == 0, nat_facts_p.stderr
    diff = compare_fact_streams(py_facts, nat_facts_p.stdout, ignore_python_version=True)
    assert diff.equal, f"{diff.summary()}: {diff.mismatches[:3]}"

    py_out = evaluate_policy_check(repo, None, target_ref="main", ci_mode=True)
    nat_chk_p = subprocess.run([str(native_bin), "check", "--root", str(repo), "--ci", "--target", "main", "--json", "--no-cache"],
                               env=git_env, capture_output=True, text=True, check=False)
    assert nat_chk_p.returncode == 1, nat_chk_p.stdout + nat_chk_p.stderr
    nat_doc = json.loads(nat_chk_p.stdout)
    py_key = sorted((f.rule, f.file, f.line, f.symbol) for f in py_out.findings if f.severity == "HARD FAIL")
    nat_key = sorted((f["rule"], f["file"], f["line"], f["symbol"]) for f in nat_doc["findings"] if f["severity"] == "HARD FAIL")
    assert py_key == nat_key, (py_key, nat_key)
    assert not any(f["file"] == "other/b.ts" for f in nat_doc["findings"])
    assert any(f["file"] == "web/a.test.ts" and f["rule"] == "goodfence-layer-input-integrity" and '"r1"' in f["symbol"]
               for f in nat_doc["findings"])
    assert any(f["file"] == "tests/test_refund.py" and f["rule"] == "goodfence-test-skip-added" and f["line"] == 5
               for f in nat_doc["findings"])
    assert any(f["file"] == "tests/test_smuggle.py" and f["rule"] == "goodfence-test-skip-added" and f["line"] == 3
               for f in nat_doc["findings"])


def test_darwin_reproducible_flags_emitted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Darwin targets emit ZERO_AR_DATE=1 and -Wl,-oso_prefix,<staged_rust>/ for deterministic Mach-O builds."""
    env = _bn._deterministic_cargo_env(1700000000)
    assert env["ZERO_AR_DATE"] == "1"
    assert env["CARGO_INCREMENTAL"] == "0"

    captured: dict[str, object] = {}

    def fake_run(cmd, *, cwd, env, capture_output, text, check):
        captured["cmd"] = list(cmd)
        captured["cwd"] = cwd
        captured["env"] = dict(env)
        out = Path(cwd) / "target" / "aarch64-apple-darwin" / "release" / "goodfence"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(_bn.subprocess, "check_output", lambda *a, **k: "/fake-sysroot\n")
    monkeypatch.setattr(_bn.subprocess, "run", fake_run)
    work = tmp_path / "darwin_work"
    built = _bn.build_single_native(RUST_DIR, work, target_triple="aarch64-apple-darwin", release=True)
    assert built.is_file()
    staged_rust = work.resolve() / "rust"
    cfg_arg = next(a for a in captured["cmd"] if str(a).startswith("build.rustflags="))
    flags = json.loads(str(cfg_arg).split("=", 1)[1])
    assert f"link-arg=-Wl,-oso_prefix,{staged_rust.as_posix()}/" in flags
    assert captured["env"]["ZERO_AR_DATE"] == "1"
