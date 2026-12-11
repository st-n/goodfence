"""Hermetic test fixtures ensuring tests never write to the real user HOME or ~/.local/state."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def built_dist(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """Build the wheel and sdist once per pytest session into a temporary directory."""
    dist_dir = tmp_path_factory.mktemp("dist")
    repo_root = Path(__file__).resolve().parent.parent
    subprocess.run(
        ["uv", "build", "--out-dir", str(dist_dir)],
        cwd=str(repo_root),
        check=True,
        capture_output=True,
        text=True,
    )
    wheels = sorted(dist_dir.glob("*.whl"))
    sdists = sorted(dist_dir.glob("*.tar.gz"))
    assert len(wheels) == 1, f"Expected 1 wheel, got {[w.name for w in wheels]}"
    assert len(sdists) == 1, f"Expected 1 sdist, got {[s.name for s in sdists]}"
    return wheels[0], sdists[0]


@pytest.fixture(autouse=True)
def _hermetic_home_and_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolates HOME, XDG_STATE_HOME, and GOODFENCE_STATE_DIR inside tmp_path without pre-creating `.local/state`."""
    fresh_home = (tmp_path / "_hermetic_home").resolve()
    fresh_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_root = fresh_home / ".local" / "state"
    monkeypatch.setenv("HOME", str(fresh_home))
    monkeypatch.setenv("XDG_STATE_HOME", str(state_root))
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(state_root / "goodfence"))


@pytest.fixture(autouse=True)
def _hermetic_review_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep review tests independent of system-wide policy."""
    from goodfence.review import egress_policy

    monkeypatch.setattr(egress_policy, "DEFAULT_POLICY_ROOT", Path("/etc/goodfence-pytest-policy-disabled"))
