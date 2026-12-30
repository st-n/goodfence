"""Cross-check harness for Wave 1 Lane I (`R/sys`, `R/custody`, `T2`, `QA-M5-1`)."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RUST_DIR = ROOT / "rust"


def test_python_and_rust_portable_path_and_glob_parity():
    from goodfence import config_values, git_records

    bad_names = [
        "RUNNER~1.py", "a.py:stream", "leaf.", "dir /x", "NUL.log",
        "com\u00b9.py", "LPT9.log", "CONIN$", "aux.src", "x\uff1adata",
    ]
    for name in bad_names:
        try:
            git_records.validate_portable_paths(["ignored/" + name])
        except git_records.GitRecordError:
            pass
        else:
            raise AssertionError(f"Python oracle unexpectedly accepted {name!r}")

    folded = "\uff33\uff32\uff23/Guard.PY"
    assert not config_values.matches_any_glob(folded, ("src/*.py",))
    assert config_values.matches_guard(folded, ("src/*.py",))


def test_forbid_unsafe_and_zero_command_in_custody():
    custody_files = sorted((RUST_DIR / "src" / "custody").glob("*.rs"))
    assert custody_files, "expected custody source files"
    for path in custody_files:
        text = path.read_text(encoding="utf-8")
        assert "#![forbid(unsafe_code)]" in text, f"missing #![forbid(unsafe_code)] in {path}"
        assert not re.search(r"\bunsafe\s*(\{|fn\b|impl\b|trait\b|extern\b)", text), f"unexpected unsafe block in {path}"
        assert "Command::new" not in text, f"Command::new forbidden in {path}"

    for path in sorted((RUST_DIR / "src" / "sys").glob("*.rs")):
        text = path.read_text(encoding="utf-8")
        assert "Command::new" not in text, f"Command::new forbidden in {path}"


def test_release_binary_has_zero_failpoint_symbols_and_ignores_env(built_release_receipt):
    check_release_binary(Path(built_release_receipt["binary_path"]))


def check_release_binary(binary: Path):
    if not binary.exists():
        subprocess.run(
            ["cargo", "build", "--locked", "--manifest-path", str(RUST_DIR / "Cargo.toml"), "--release"],
            check=True,
            cwd=str(ROOT),
        )
    raw = binary.read_bytes()
    for needle in (
        b"GOODFENCE_FAILPOINT_SPEC",
        b"walk_enum",
        b"walk_open",
        b"walk_recheck",
        b"atomic_write_before_rename",
        b"failpoint triggered",
    ):
        assert needle not in raw, f"QA-M5-1 violation: failpoint string {needle!r} leaked into release binary!"

    env = dict(os.environ)
    env["GOODFENCE_FAILPOINT_SPEC"] = "walk_enum=panic,walk_open=panic,walk_recheck=panic"
    proc = subprocess.run([str(binary), "--version"], env=env, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"release binary failed with failpoint env set: {proc.stderr}"
    assert "goodfence " in proc.stdout


if __name__ == "__main__":
    test_python_and_rust_portable_path_and_glob_parity()
    test_forbid_unsafe_and_zero_command_in_custody()
    check_release_binary(RUST_DIR / "target" / "release" / "goodfence")
    print("ALL LANE I CROSS-CHECKS PASSED")


def test_tripwire_still_blocks_uname_after_platform_priming(tripwire):
    """platform.platform() is primed before arming; the allow-list itself must not have grown."""
    import platform
    import pytest
    import subprocess
    assert platform.platform()
    with pytest.raises(tripwire.error, match="goodfence-tripwire: subprocess.Popen: executable"):
        subprocess.run(["uname", "-p"], capture_output=True)
