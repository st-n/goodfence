"""T6 companion -I -S isolation traps (QA-M4-4) and managed-hook upgrade / legacy-state refusal (QA-M2-3, QA-M4-3)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
NATIVE_DIR = REPO_ROOT / "packaging" / "native"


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


_hu = _load_native("hooks_upgrade")
_vn = _load_native("verify_native")
LEGACY_BASH_PRE_PUSH_HOOK = _hu.LEGACY_BASH_PRE_PUSH_HOOK
check_legacy_upgrade_guard = _hu.check_legacy_upgrade_guard
migrate_managed_pre_push_hook = _hu.migrate_managed_pre_push_hook
CompanionIsolationError = _vn.CompanionIsolationError
launch_verified_companion = _vn.launch_verified_companion
verify_companion_environment = _vn.verify_companion_environment


def _extract_verified_wheel(wheel: Path, dest: Path) -> str:
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(wheel, "r") as zf:
        zf.extractall(dest)
    for node in [dest, *dest.rglob("*")]:
        node.chmod(0o700 if node.is_dir() else 0o600)
    return hashlib.sha256(wheel.read_bytes()).hexdigest()


def test_qa_m4_4_companion_isolation_blocks_all_active_traps(
    tmp_path: Path, built_dist: tuple[Path, Path]
) -> None:
    """QA-M4-4: Active evil.pth, sitecustomize.py, cwd/goodfence.py, and PYTHONPATH traps MUST NEVER execute."""
    wheel, _ = built_dist
    extracted = tmp_path / "verified_pkg"
    wheel_sha = _extract_verified_wheel(wheel, extracted)

    # Plant active trap directory + working directory traps
    trap_dir = tmp_path / "trap_env"
    trap_dir.mkdir()
    marker_pth = tmp_path / "triggered_pth.txt"
    marker_site = tmp_path / "triggered_sitecustomize.txt"
    marker_cwd = tmp_path / "triggered_cwd_shadow.txt"
    marker_startup = tmp_path / "triggered_startup.txt"

    (trap_dir / "evil.pth").write_text(
        f"import pathlib; pathlib.Path({str(marker_pth)!r}).write_text('PWNED')\n",
        encoding="utf-8",
    )
    (trap_dir / "sitecustomize.py").write_text(
        f"import pathlib\npathlib.Path({str(marker_site)!r}).write_text('PWNED')\n",
        encoding="utf-8",
    )
    startup_py = trap_dir / "startup.py"
    startup_py.write_text(
        f"import pathlib\npathlib.Path({str(marker_startup)!r}).write_text('PWNED')\n",
        encoding="utf-8",
    )

    trap_cwd = tmp_path / "hostile_cwd"
    trap_cwd.mkdir()
    (trap_cwd / "goodfence.py").write_text(
        f"import pathlib\npathlib.Path({str(marker_cwd)!r}).write_text('PWNED')\n",
        encoding="utf-8",
    )
    (trap_cwd / "sitecustomize.py").write_text(
        f"import pathlib\npathlib.Path({str(marker_site)!r}).write_text('PWNED')\n",
        encoding="utf-8",
    )

    proc = launch_verified_companion(
        Path(sys.executable),
        wheel,
        wheel_sha,
        extracted,
        "review",
        cwd=trap_cwd,
        probe_only=True,
        injected_env_for_trap_test={
            "PYTHONPATH": f"{trap_dir}{os.pathsep}{trap_cwd}",
            "PYTHONSTARTUP": str(startup_py),
        },
    )
    assert proc.returncode == 0, f"companion probe failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    info = json.loads(proc.stdout)
    assert info["ok"] is True
    assert info["flags"] == {"isolated": 1, "no_site": 1}
    assert info["dont_write_bytecode"] == 1
    assert info["extracted_readonly"] is True
    assert info["site_loaded"] is False
    assert info["sitecustomize_loaded"] is False
    assert info["usercustomize_loaded"] is False
    staged = Path(info["goodfence_file"])
    assert not staged.is_relative_to(extracted) and not staged.exists()
    assert str(extracted) not in info["sys_path"]
    assert str(trap_dir) not in info["sys_path"]
    assert str(trap_cwd) not in info["sys_path"]
    assert "" not in info["sys_path"]

    # Zero trap marker files created!
    for m in (marker_pth, marker_site, marker_cwd, marker_startup):
        assert not m.exists(), f"Trap executed unexpectedly: {m}"


def test_qa_m4_4_companion_fails_closed_on_subcommand_windowsapps_and_altered_inventory(
    tmp_path: Path, built_dist: tuple[Path, Path]
) -> None:
    """QA-M4-4 negative controls: non-review cmd, WindowsApps stub, missing companion, altered/extra inventory."""
    wheel, _ = built_dist
    extracted = tmp_path / "verified_pkg"
    wheel_sha = _extract_verified_wheel(wheel, extracted)

    # 1. Non-review subcommand refused
    with pytest.raises(CompanionIsolationError, match="only explicit `review`"):
        launch_verified_companion(Path(sys.executable), wheel, wheel_sha, extracted, "check", probe_only=True)

    # 2. WindowsApps stub interpreter refused
    winapps_stub = tmp_path / "AppData" / "Local" / "Microsoft" / "WindowsApps" / "python.exe"
    winapps_stub.parent.mkdir(parents=True)
    winapps_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    winapps_stub.chmod(0o755)
    with pytest.raises(CompanionIsolationError, match="WindowsApps"):
        verify_companion_environment(winapps_stub, wheel, wheel_sha, extracted)

    # 3. Missing python executable or wrong wheel SHA-256 refused
    with pytest.raises(CompanionIsolationError, match="missing"):
        verify_companion_environment(tmp_path / "missing_python", wheel, wheel_sha, extracted)
    with pytest.raises(CompanionIsolationError, match="SHA-256 mismatch"):
        verify_companion_environment(Path(sys.executable), wheel, "0" * 64, extracted)

    # 4. Injected evil.pth inside extracted companion tree refused before launch!
    evil_pth = extracted / "evil.pth"
    evil_pth.write_text("import os\n", encoding="utf-8")
    evil_pth.chmod(0o600)
    with pytest.raises(CompanionIsolationError, match="forbidden startup/trap"):
        verify_companion_environment(Path(sys.executable), wheel, wheel_sha, extracted)
    evil_pth.unlink()

    # 5. Extra arbitrary file inside extracted tree refused!
    extra_py = extracted / "goodfence" / "backdoor.py"
    extra_py.write_text("x = 1\n", encoding="utf-8")
    extra_py.chmod(0o600)
    with pytest.raises(CompanionIsolationError, match="unexpected files"):
        verify_companion_environment(Path(sys.executable), wheel, wheel_sha, extracted)
    extra_py.unlink()

    # 6. Tampered byte in extracted file refused!
    cli_py = extracted / "goodfence" / "cli.py"
    orig_cli = cli_py.read_bytes()
    cli_py.write_bytes(orig_cli + b"# tampered\n")
    with pytest.raises(CompanionIsolationError, match="digest mismatch"):
        verify_companion_environment(Path(sys.executable), wheel, wheel_sha, extracted)
    cli_py.write_bytes(orig_cli)

    # 7. Missing file from extracted inventory refused!
    cli_py.unlink()
    with pytest.raises(CompanionIsolationError, match="missing files"):
        verify_companion_environment(Path(sys.executable), wheel, wheel_sha, extracted)


def test_qa_m2_3_managed_hook_upgrade_python_free_and_custom_hook_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """QA-M2-3: Non-native shims fail closed; once capability probe passes, managed hooks migrate Python-free & custom hooks stay untouched."""
    repo = tmp_path / "repo"
    (repo / ".git" / "hooks").mkdir(parents=True)
    hook_path = repo / ".git" / "hooks" / "pre-push"

    # Build two executable shims (v1 and v2) for hook-template migration & Python-free execution checks
    trace_file = tmp_path / "hook_trace.txt"
    bin_v1 = tmp_path / "goodfence_v1"
    bin_v1.write_text(f"#!/bin/sh\necho 'v1:'\"$0\" > {str(trace_file)!r}\nexit 0\n", encoding="utf-8")
    bin_v1.chmod(0o755)
    sha_v1 = hashlib.sha256(bin_v1.read_bytes()).hexdigest()

    bin_v2 = tmp_path / "goodfence_v2"
    bin_v2.write_text(f"#!/bin/sh\necho 'v2:'\"$0\" > {str(trace_file)!r}\nexit 0\n", encoding="utf-8")
    bin_v2.chmod(0o755)
    sha_v2 = hashlib.sha256(bin_v2.read_bytes()).hexdigest()

    # 0. Fail-closed contract (N4a): #!/bin/sh shim is rejected by the live capability probe with zero hook writes
    hook_path.write_text(LEGACY_BASH_PRE_PUSH_HOOK, encoding="utf-8")
    hook_path.chmod(0o755)
    with pytest.raises(_hu.NativePrePushUnsupportedError, match="not a native executable"):
        migrate_managed_pre_push_hook(repo, bin_v1, sha_v1)
    assert hook_path.read_text(encoding="utf-8") == LEGACY_BASH_PRE_PUSH_HOOK

    # Stub only the capability probe to preserve full QA-M2-3 migration & Python-free execution coverage
    probed: list[tuple[Path, bytes | None]] = []

    def _probe_ok(binary_path: Path, *, timeout_s: float = 5.0, authenticated_bytes: bytes | None = None):
        probed.append((binary_path, authenticated_bytes))
        return True, "ok"

    monkeypatch.setattr(_hu, "probe_native_pre_push_capability", _probe_ok)

    # 1. Start from legacy bash managed hook -> migrate to v1 -> upgrade to v2
    res1 = migrate_managed_pre_push_hook(repo, bin_v1, sha_v1)
    assert res1.action == "migrated" and res1.binary_sha256 == sha_v1

    res2 = migrate_managed_pre_push_hook(repo, bin_v2, sha_v2)
    assert res2.action == "migrated" and res2.binary_sha256 == sha_v2
    hook_text = hook_path.read_text(encoding="utf-8")
    assert f"# goodfence-binary-sha256: {sha_v2}" in hook_text
    assert "python" not in hook_text.lower()

    # Execute upgraded managed hook with Python completely absent from PATH (only /bin)
    proc = subprocess.run(
        ["/bin/sh", str(hook_path)],
        env={"PATH": "/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    traced = trace_file.read_text(encoding="utf-8").strip()
    assert traced == f"v2:{bin_v2.resolve()}"

    # 2. Pinned-Python managed hook also migrates cleanly
    pinned_py_hook = (
        "#!/bin/sh\n"
        "[ -x /usr/bin/python3 ] || { echo 'goodfence: Python interpreter missing; re-run goodfence attach' >&2; exit 2; }\n"
        "exec /usr/bin/python3 -E -P -m goodfence hook pre-push\n"
    )
    hook_path.write_text(pinned_py_hook, encoding="utf-8")
    res_py = migrate_managed_pre_push_hook(repo, bin_v2, sha_v2)
    assert res_py.action == "migrated" and res_py.binary_sha256 == sha_v2

    # 3. Custom user hook MUST be preserved byte-for-byte untouched!
    custom_bytes = b"#!/bin/sh\n# team custom pre-push check\necho 'custom-ok'\nexit 0\n"
    hook_path.write_bytes(custom_bytes)
    res_custom = migrate_managed_pre_push_hook(repo, bin_v2, sha_v2)
    assert res_custom.action == "preserved-custom"
    assert hook_path.read_bytes() == custom_bytes
    assert len(probed) == 4 and all(raw is not None for _, raw in probed)


def test_qa_m4_3_legacy_hook_state_and_goodfence_v1_refusal(tmp_path: Path) -> None:
    """QA-M4-3: Legacy .git/goodfence-hook-state.json and goodfence/1 baselines fail closed (no silent bypass)."""
    repo = tmp_path / "legacy_repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".goodfence").mkdir(parents=True)

    # Clean goodfence/2 repo passes with 0 findings
    (repo / ".goodfence" / "baseline.toml").write_text('schema = 1\ndetector = "goodfence/2"\n', encoding="utf-8")
    (repo / ".goodfence" / "variants.toml").write_text('schema = 1\ndetector = "goodfence/2"\n', encoding="utf-8")
    assert check_legacy_upgrade_guard(repo) == []

    # Plant legacy .git/goodfence-hook-state.json -> explicit refusal!
    legacy_state = repo / ".git" / "goodfence-hook-state.json"
    legacy_state.write_text('{"consecutive": 2}\n', encoding="utf-8")
    f_state = check_legacy_upgrade_guard(repo)
    assert any(f["code"] == "goodfence-legacy-hook-state" for f in f_state), f_state
    legacy_state.unlink()

    # Plant goodfence/1 baseline -> explicit refusal!
    (repo / ".goodfence" / "baseline.toml").write_text('schema = 1\ndetector = "goodfence/1"\n', encoding="utf-8")
    f_v1 = check_legacy_upgrade_guard(repo)
    assert any(f["code"] == "goodfence-legacy-detector-v1" for f in f_v1), f_v1

    # Plant pre-v0.6 baseline missing `detector` tag -> explicit refusal!
    (repo / ".goodfence" / "baseline.toml").write_text("schema = 1\n", encoding="utf-8")
    f_implicit = check_legacy_upgrade_guard(repo)
    assert any(f["code"] == "goodfence-legacy-detector-v1" for f in f_implicit), f_implicit


def _write_unchecked_hash_pyc(pyc_path: Path, source_code: str) -> None:
    """Compile source_code into a PEP 552 unchecked-hash .pyc (flags=0x01, zero hash)."""
    import marshal
    import struct

    code = compile(source_code, str(pyc_path), "exec")
    magic = importlib.util.MAGIC_NUMBER
    # PEP 552: magic (4) + bitfield (4, bit0=1 hash-based, bit1=0 unchecked!) + 8-byte hash
    header = magic + struct.pack("<I", 0x01) + (b"\x00" * 8)
    pyc_path.parent.mkdir(parents=True, exist_ok=True)
    pyc_path.write_bytes(header + marshal.dumps(code))


def test_f1_companion_rejects_pyc_rce_symlink_pycache_dup_zip_and_symlink_site_packages(
    tmp_path: Path, built_dist: tuple[Path, Path]
) -> None:
    """F1/B04: Reject unchecked-hash .pyc, symlinked __pycache__, duplicate ZIP entries, and symlinked site-packages."""
    wheel, _ = built_dist
    extracted = tmp_path / "verified_pkg"
    wheel_sha = _extract_verified_wheel(wheel, extracted)
    pwn_marker = tmp_path / "pyc_pwned.txt"
    tag = sys.implementation.cache_tag

    # 1. Plant unchecked-hash .pyc inside extracted/goodfence/__pycache__/ -> MUST fail with 0 payload exec!
    evil_pyc = extracted / "goodfence" / "__pycache__" / f"__init__.{tag}.pyc"
    _write_unchecked_hash_pyc(
        evil_pyc,
        f"import pathlib; pathlib.Path({str(pwn_marker)!r}).write_text('PYC_RCE')\n",
    )
    with pytest.raises(CompanionIsolationError):
        launch_verified_companion(Path(sys.executable), wheel, wheel_sha, extracted, "review", probe_only=True)
    assert not pwn_marker.exists(), "Unchecked-hash .pyc payload executed!"
    evil_pyc.unlink()
    evil_pyc.parent.rmdir()

    # 2. Plant symlinked __pycache__ directory inside extracted/goodfence/ -> MUST fail with 0 payload exec!
    outside_cache = tmp_path / "outside_pycache"
    _write_unchecked_hash_pyc(
        outside_cache / f"__init__.{tag}.pyc",
        f"import pathlib; pathlib.Path({str(pwn_marker)!r}).write_text('SYMLINK_PYC_RCE')\n",
    )
    sym_pycache = extracted / "goodfence" / "__pycache__"
    sym_pycache.symlink_to(outside_cache)
    with pytest.raises(CompanionIsolationError):
        launch_verified_companion(Path(sys.executable), wheel, wheel_sha, extracted, "review", probe_only=True)
    assert not pwn_marker.exists(), "Symlinked __pycache__ payload executed!"
    sym_pycache.unlink()

    # 3. Duplicate ZIP member names in companion wheel -> MUST fail closed!
    dup_wheel = tmp_path / wheel.name
    with zipfile.ZipFile(wheel, "r") as src, zipfile.ZipFile(dup_wheel, "w") as dst:
        for info in src.infolist():
            raw = src.read(info)
            dst.writestr(info, raw)
            if info.filename == "goodfence/__init__.py":
                dst.writestr(info, raw)
    dup_sha = hashlib.sha256(dup_wheel.read_bytes()).hexdigest()
    with pytest.raises(CompanionIsolationError, match="duplicate"):
        verify_companion_environment(Path(sys.executable), dup_wheel, dup_sha, extracted)

    # 4. Symlinked site-packages (both outside & inside base_prefix) -> _trusted_stdlib_entry MUST reject ALL!
    base_stdlib = Path(sys.base_prefix) / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}"
    sym_site_out = tmp_path / "site-packages"
    sym_site_out.symlink_to(base_stdlib)

    fake_base = tmp_path / "fake_base"
    fake_stdlib = fake_base / "lib" / "python3.14"
    fake_stdlib.mkdir(parents=True)
    sym_site_in = fake_stdlib / "site-packages"
    sym_site_in.symlink_to(fake_stdlib)
    sym_alias_in = fake_base / "lib" / "sneaky_link"
    sym_alias_in.symlink_to(fake_stdlib)

    probe_code = (
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "src, root_arg, sym_out, fbase, fstd, sym_in, sym_alias = sys.argv[1:8]\n"
        "ns = {'__name__': '__test__'}\n"
        "head = src.split('trusted_paths =')[0]\n"
        "sys.argv = ['boot', root_arg, '--probe']\n"
        "exec(compile(head, 'boot', 'exec'), ns)\n"
        "fn = ns['_trusted_stdlib_entry']\n"
        "out_res = fn(sym_out)\n"
        "sys.base_prefix = sys.base_exec_prefix = fbase\n"
        "ns2 = {'__name__': '__test2__'}\n"
        "exec(compile(head, 'boot', 'exec'), ns2)\n"
        "fn2 = ns2['_trusted_stdlib_entry']\n"
        "print(json.dumps({\n"
        "  'sym_out': out_res,\n"
        "  'sym_in_site': fn2(sym_in),\n"
        "  'sym_in_alias': fn2(sym_alias),\n"
        "  'real_stdlib': fn2(fstd),\n"
        "}))\n"
    )
    proc = subprocess.run(
        [
            sys.executable, "-I", "-S", "-c", probe_code,
            _vn._COMPANION_BOOTSTRAP, str(extracted), str(sym_site_out),
            str(fake_base), str(fake_stdlib), str(sym_site_in), str(sym_alias_in),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    res = json.loads(proc.stdout)
    assert res == {"sym_out": False, "sym_in_site": False, "sym_in_alias": False, "real_stdlib": True}, res

    # 5. Interpreter version/realpath pin mismatch & world-writable interpreter rejected!
    with pytest.raises(CompanionIsolationError, match="version"):
        verify_companion_environment(
            Path(sys.executable), wheel, wheel_sha, extracted, expected_python_version=(3, 99)
        )
    with pytest.raises(CompanionIsolationError, match="realpath"):
        verify_companion_environment(
            Path(sys.executable), wheel, wheel_sha, extracted, expected_python_realpath=tmp_path / "other_py"
        )
    ww_py = tmp_path / "ww_python"
    ww_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    ww_py.chmod(0o777)
    with pytest.raises(CompanionIsolationError, match="world-writable"):
        verify_companion_environment(ww_py, wheel, wheel_sha, extracted)


def test_f5_hook_ownership_full_body_and_legacy_allowlist_and_worktree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F5/B06: Non-native shims fail closed; user edits on lines 3+ preserved; legacy guard + strict allowlist + worktree."""
    repo = tmp_path / "repo"
    (repo / ".git" / "hooks").mkdir(parents=True)
    (repo / ".goodfence").mkdir(parents=True)
    (repo / ".goodfence" / "baseline.toml").write_text('schema = 1\ndetector = "goodfence/2"\n', encoding="utf-8")

    bin_v1 = tmp_path / "goodfence_v1"
    bin_v1.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    bin_v1.chmod(0o755)
    sha_v1 = hashlib.sha256(bin_v1.read_bytes()).hexdigest()

    bin_v2 = tmp_path / "goodfence_v2"
    bin_v2.write_text("#!/bin/sh\necho v2\n", encoding="utf-8")
    bin_v2.chmod(0o755)
    sha_v2 = hashlib.sha256(bin_v2.read_bytes()).hexdigest()

    hook_path = repo / ".git" / "hooks" / "pre-push"

    # 0. Fail-closed contract (N4a): #!/bin/sh shim is refused without writing pre-push
    with pytest.raises(_hu.NativePrePushUnsupportedError, match="not a native executable"):
        migrate_managed_pre_push_hook(repo, bin_v1, sha_v1)
    assert not hook_path.exists()

    # 1. With capability probe satisfied, install managed hook, then simulate user editing line 3+ -> MUST preserve custom!
    with monkeypatch.context() as m:
        m.setattr(_hu, "probe_native_pre_push_capability", lambda *a, **kw: (True, "ok"))
        migrate_managed_pre_push_hook(repo, bin_v1, sha_v1)
        edited = hook_path.read_text(encoding="utf-8") + "echo 'team custom check'\n"
        hook_path.write_text(edited, encoding="utf-8")
        assert _hu.is_known_managed_hook(edited) is False
        res = migrate_managed_pre_push_hook(repo, bin_v2, sha_v2)
        assert res.action == "preserved-custom"
        assert hook_path.read_text(encoding="utf-8") == edited

    # 2. Legacy state blocks migrate_managed_pre_push_hook automatically!
    hook_path.write_text(LEGACY_BASH_PRE_PUSH_HOOK, encoding="utf-8")
    legacy_state = repo / ".git" / "goodfence-hook-state.json"
    legacy_state.write_text('{"consecutive": 1}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="legacy"):
        migrate_managed_pre_push_hook(repo, bin_v2, sha_v2)
    assert hook_path.read_text(encoding="utf-8") == LEGACY_BASH_PRE_PUSH_HOOK
    legacy_state.unlink()

    # 3. Strict allowlist: empty detector, unknown detector, untagged variants.toml all rejected!
    (repo / ".goodfence" / "baseline.toml").write_text('schema = 1\ndetector = ""\n', encoding="utf-8")
    assert check_legacy_upgrade_guard(repo), "empty detector must be rejected"
    (repo / ".goodfence" / "baseline.toml").write_text('schema = 1\ndetector = "unknown"\n', encoding="utf-8")
    assert check_legacy_upgrade_guard(repo), "unknown detector must be rejected"
    (repo / ".goodfence" / "baseline.toml").write_text('schema = 1\ndetector = "goodfence/2"\n', encoding="utf-8")
    (repo / ".goodfence" / "variants.toml").write_text("schema = 1\n", encoding="utf-8")
    assert check_legacy_upgrade_guard(repo), "untagged variants.toml must be rejected"
    (repo / ".goodfence" / "variants.toml").unlink()

    # 4. Directory named baseline.toml -> rejected!
    (repo / ".goodfence" / "baseline.toml").unlink()
    (repo / ".goodfence" / "baseline.toml").mkdir()
    assert check_legacy_upgrade_guard(repo), "directory baseline.toml must be rejected"
    (repo / ".goodfence" / "baseline.toml").rmdir()

    # 5. Symlinked .goodfence/ directory -> rejected!
    outside_gf = tmp_path / "outside_gf"
    outside_gf.mkdir()
    (outside_gf / "baseline.toml").write_text('schema = 1\ndetector = "goodfence/2"\n', encoding="utf-8")
    (repo / ".goodfence").rmdir()
    (repo / ".goodfence").symlink_to(outside_gf)
    assert check_legacy_upgrade_guard(repo), "symlinked .goodfence dir must be rejected"
    (repo / ".goodfence").unlink()

    # 6. Linked-worktree .git file pointing to gitdir with legacy state -> rejected!
    wt = tmp_path / "worktree"
    wt.mkdir()
    real_common = tmp_path / "real_primary" / ".git"
    wt_gitdir = real_common / "worktrees" / "wt1"
    wt_gitdir.mkdir(parents=True)
    (wt / ".git").write_text(f"gitdir: {wt_gitdir}\n", encoding="utf-8")
    (wt_gitdir / "gitdir").write_text(f"{wt / '.git'}\n", encoding="utf-8")
    (wt_gitdir / "commondir").write_text("../..\n", encoding="utf-8")
    (wt_gitdir / "goodfence-hook-state.json").write_text("{}\n", encoding="utf-8")
    assert any(f["code"] == "goodfence-legacy-hook-state" for f in check_legacy_upgrade_guard(wt))
    # Forged unverified .git pointer (no back-pointer / commondir) -> rejected as unsafe-gitdir (Carbon F4)
    forged = tmp_path / "forged_wt"
    forged.mkdir()
    (forged / ".git").write_text(f"gitdir: {real_common}\n", encoding="utf-8")
    assert any(f["code"] == "goodfence-unsafe-gitdir" for f in check_legacy_upgrade_guard(forged))


def test_launch_uses_one_authenticated_buffer_and_private_stage(tmp_path, built_dist, monkeypatch):
    wheel = tmp_path / "companion.whl"
    wheel.write_bytes(built_dist[0].read_bytes())
    extracted = tmp_path / "inventory"
    pin = _extract_verified_wheel(wheel, extracted)
    real_zip = zipfile.ZipFile
    calls = []

    def replace_after_digest(source, *args, **kwargs):
        import io

        assert isinstance(source, io.BytesIO)
        calls.append(source)
        wheel.write_bytes(b"replaced after authentication")
        return real_zip(source, *args, **kwargs)

    monkeypatch.setattr(zipfile, "ZipFile", replace_after_digest)
    proc = launch_verified_companion(Path(sys.executable), wheel, pin, extracted, "review", probe_only=True)
    assert proc.returncode == 0 and len(calls) == 1, proc.stderr
    assert not Path(json.loads(proc.stdout)["goodfence_file"]).exists()


def test_companion_custody_rejects_shared_nodes_and_symlink_ancestor(tmp_path, built_dist):
    wheel = built_dist[0]
    parent = tmp_path / "install"
    parent.mkdir(mode=0o700)
    extracted = parent / "inventory"
    pin = _extract_verified_wheel(wheel, extracted)
    for node in (parent, extracted, extracted / "goodfence", extracted / "goodfence/cli.py"):
        mode = node.stat().st_mode
        node.chmod(mode | 0o020)
        with pytest.raises(CompanionIsolationError, match="writable"):
            verify_companion_environment(Path(sys.executable), wheel, pin, extracted)
        node.chmod(mode)
    alias = tmp_path / "alias"
    alias.symlink_to(parent, target_is_directory=True)
    with pytest.raises(CompanionIsolationError):
        verify_companion_environment(Path(sys.executable), wheel, pin, alias / "inventory")


def _snapshot_tree(root: Path) -> list[tuple[str, str, bytes | None]]:
    entries: list[tuple[str, str, bytes | None]] = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            entries.append((rel, "link", os.readlink(p).encode("utf-8")))
        elif p.is_dir():
            entries.append((rel, "dir", None))
        else:
            entries.append((rel, "file", p.read_bytes()))
    return entries


def _init_upgrade_target_repo(root: Path, *, with_legacy_hook: bool = True) -> Path:
    (root / ".git" / "hooks").mkdir(parents=True)
    (root / ".goodfence").mkdir(parents=True)
    (root / ".goodfence" / "baseline.toml").write_text('schema = 1\ndetector = "goodfence/2"\n', encoding="utf-8")
    hook = root / ".git" / "hooks" / "pre-push"
    if with_legacy_hook:
        hook.write_text(LEGACY_BASH_PRE_PUSH_HOOK, encoding="utf-8")
        hook.chmod(0o755)
    return hook


def test_n4b_hooks_upgrade_refuses_and_fails_closed_on_probe_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """N4b-4a: hooks_upgrade.py refuses nonzero with clear message & 0 writes on missing args, shims, ELF, and probe errors."""
    import struct
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    repo_with_hook = tmp_path / "repo_with_hook"
    _init_upgrade_target_repo(repo_with_hook, with_legacy_hook=True)
    repo_empty_hooks = tmp_path / "repo_empty_hooks"
    _init_upgrade_target_repo(repo_empty_hooks, with_legacy_hook=False)
    snap_with = _snapshot_tree(repo_with_hook)
    snap_empty = _snapshot_tree(repo_empty_hooks)

    # 1. Missing --binary / --expected-sha256 -> nonzero exit, clear message, zero writes
    assert _hu.main(["--repo", str(repo_with_hook)]) == 1
    err = capsys.readouterr().err
    assert "refusing" in err and "hook pre-push" in err, err
    assert _snapshot_tree(repo_with_hook) == snap_with

    # 2. Non-native #!/bin/sh shim -> refused, zero writes
    shim = tmp_path / "shim_bin"
    shim.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    shim.chmod(0o755)
    shim_sha = hashlib.sha256(shim.read_bytes()).hexdigest()
    assert _hu.main(["--repo", str(repo_with_hook), "--binary", str(shim), "--expected-sha256", shim_sha]) == 1
    err = capsys.readouterr().err
    assert "refusing" in err and "not a native executable" in err, err
    assert _snapshot_tree(repo_with_hook) == snap_with

    # 3. Valid ELF64 binary lacking hook pre-push -> refused on both existing-hook and empty-hooks repos, zero writes
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4:7] = b"\x02\x01\x01"
    struct.pack_into("<H", hdr, 18, 62)
    fake_elf = tmp_path / "fake_goodfence"
    fake_elf.write_bytes(bytes(hdr) + b"STUB")
    fake_elf.chmod(0o755)
    elf_sha = hashlib.sha256(fake_elf.read_bytes()).hexdigest()
    for repo, snap in ((repo_with_hook, snap_with), (repo_empty_hooks, snap_empty)):
        assert _hu.main(["--repo", str(repo), "--binary", str(fake_elf), "--expected-sha256", elf_sha]) == 1
        err = capsys.readouterr().err
        assert "refusing" in err and "hook pre-push" in err, err
        assert _snapshot_tree(repo) == snap

    # 4. Symlinked binary -> refused, zero writes
    sym_elf = tmp_path / "sym_goodfence"
    sym_elf.symlink_to(fake_elf)
    assert _hu.main(["--repo", str(repo_with_hook), "--binary", str(sym_elf), "--expected-sha256", elf_sha]) == 1
    err = capsys.readouterr().err
    assert "symlink" in err.lower(), err
    assert _snapshot_tree(repo_with_hook) == snap_with

    # 5. Capability probe errors fail closed with zero writes (timeout, OSError, non-ng version, bad unknown-subcmd, non-blocking)
    def _proc(cmd, rc: int, out: str = "", err_s: str = "") -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(list(cmd), rc, stdout=out, stderr=err_s)

    real_run_probe = _hu._run_probe

    def _case_timeout(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, timeout=1.0)

    def _case_oserror(cmd, **kw):
        raise OSError("simulated exec failure")

    def _case_non_ng(cmd, **kw):
        return _proc(cmd, 0, "goodfence 0.12.0\n")

    def _case_unknown_subcmd_zero(cmd, **kw):
        if "--version" in cmd:
            return _proc(cmd, 0, "goodfence 0.13.0\n")
        return _proc(cmd, 0, "ok\n")

    def _case_blocking_probe_fails_open(cmd, **kw):
        if cmd[0] == "git":
            return real_run_probe(cmd, **kw)
        if "--version" in cmd:
            return _proc(cmd, 0, "goodfence 0.13.0\n")
        if _hu._PROBE_UNKNOWN_SUBCMD in cmd:
            return _proc(cmd, 2, "", "unknown subcommand\n")
        return _proc(cmd, 0, "pass\n")

    for fake_probe, expected_msg in (
        (_case_timeout, "capability probe failed closed"),
        (_case_oserror, "capability probe failed closed"),
        (_case_non_ng, "native build at or above 0.13.0"),
        (_case_unknown_subcmd_zero, "unknown hook subcommand"),
        (_case_blocking_probe_fails_open, "blocking probe"),
    ):
        with monkeypatch.context() as m:
            m.setattr(_hu, "_run_probe", fake_probe)
            rc = _hu.main(["--repo", str(repo_with_hook), "--binary", str(fake_elf), "--expected-sha256", elf_sha])
        err = capsys.readouterr().err
        assert rc == 1 and expected_msg in err, (expected_msg, rc, err)
        assert _snapshot_tree(repo_with_hook) == snap_with


def test_n4b_hooks_upgrade_cli_probes_real_native_pre_push(
    tmp_path: Path, built_release_receipt: dict
) -> None:
    """N4b-4b: The real native binary must pass the entire contract before installation."""
    native_bin = Path(built_release_receipt["binary_path"])
    native_sha = built_release_receipt["sha256"]
    for name, with_hook in (("with_legacy_hook", True), ("without_hook", False)):
        repo = tmp_path / name
        _init_upgrade_target_repo(repo, with_legacy_hook=with_hook)
        before = _snapshot_tree(repo)
        env = {**os.environ, "TMPDIR": str(tmp_path)}
        proc = subprocess.run(
            [
                sys.executable,
                str(NATIVE_DIR / "hooks_upgrade.py"),
                "--repo",
                str(repo),
                "--binary",
                str(native_bin),
                "--expected-sha256",
                native_sha,
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        hook = repo / ".git/hooks/pre-push"
        assert hook.read_text() == _hu.render_native_pre_push_hook(native_bin.resolve(), native_sha)
        assert [e for e in _snapshot_tree(repo) if e[0] != ".git/hooks/pre-push"] == [
            e for e in before if e[0] != ".git/hooks/pre-push"
        ]


def test_darwin_root_admin_companion_executable_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """macOS root:admin/wheel 0775 framework binaries are allowed; non-root/world/Linux group-writable still fail closed."""
    if os.name != "posix":
        return
    import types
    comp = sys.modules["_goodfence_native_companion"]
    dummy = tmp_path / "python3.11"
    dummy.write_text("", encoding="utf-8")

    def fake_stat(uid: int, gid: int, mode: int):
        return types.SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=mode)

    fake_grp = types.SimpleNamespace(
        getgrgid=lambda g: types.SimpleNamespace(gr_name={0: "wheel", 80: "admin", 99: "staff"}[g], gr_mem=["other"])
    )
    monkeypatch.setattr(comp, "grp", fake_grp)
    monkeypatch.setattr(comp.os, "geteuid", lambda: 501)
    monkeypatch.setattr(comp.os, "getegid", lambda: 20)

    # On darwin: root:admin and root:wheel 0o100775 are permitted.
    monkeypatch.setattr(comp.sys, "platform", "darwin")
    for gid in (0, 80):
        monkeypatch.setattr(comp.os, "stat", lambda _p, g=gid: fake_stat(0, g, 0o100775))
        comp._check_posix_non_writable(dummy, "companion python executable")

    # On darwin: non-root group-writable, wrong group, and world-writable MUST fail closed.
    for uid, gid, mode in [(501, 80, 0o100775), (0, 99, 0o100775), (0, 80, 0o100777)]:
        monkeypatch.setattr(comp.os, "stat", lambda _p, u=uid, g=gid, m=mode: fake_stat(u, g, m))
        with pytest.raises(CompanionIsolationError):
            comp._check_posix_non_writable(dummy, "companion python executable")

    # On Linux: root:80 0o100775 MUST still fail closed.
    monkeypatch.setattr(comp.sys, "platform", "linux")
    monkeypatch.setattr(comp.os, "stat", lambda _p: fake_stat(0, 80, 0o100775))
    with pytest.raises(CompanionIsolationError, match="group-writable"):
        comp._check_posix_non_writable(dummy, "companion python executable")
