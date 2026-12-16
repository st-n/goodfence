"""Private native builds for the Next-Gen integration tests."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def built_release_receipt(tmp_path_factory: pytest.TempPathFactory) -> dict:
    """Build once for both the packaging and custody checks, before HOME is isolated per test."""
    out = tmp_path_factory.mktemp("repro_native")
    builder = ROOT / "packaging/native/build_native.py"
    result = subprocess.run(
        [sys.executable, "-I", "-S", str(builder), "--out-dir", str(out), "--json"],
        cwd=ROOT, text=True, capture_output=True,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def cfamily_bridge(tmp_path_factory: pytest.TempPathFactory):
    """Build the parity bridge in pytest's private directory with the pinned oracle."""
    target = tmp_path_factory.mktemp("cfamily")
    driver = ROOT / "tests/ng/F/test_cfamily_parity.py"
    output = subprocess.check_output(
        ["python3.14", "-I", "-S", str(driver), "--build-bridge", str(target)], cwd=ROOT, text=True,
    )
    binary = Path(output.strip()).resolve(strict=True)
    assert binary.is_relative_to(target)
    return binary
