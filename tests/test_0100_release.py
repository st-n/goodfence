"""Pinned architecture, package contents and development-only oracle gates."""

from hashlib import sha256
from pathlib import Path
import tarfile
import tomllib
import zipfile

import pytest

from goodfence import __version__
from scripts import check_architecture as arch

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "export/INVENTORY.txt"


def verify_activation():
    ranks, defense, pending, limits = arch.manifest(ROOT)
    assert not pending and set(ranks) == set(limits["runtime"]) and len(ranks) == 112
    assert set(ranks.values()) == set(range(16)) and len(defense) == 5
    section = arch.generate(ranks, defense).encode()
    assert sha256(section).hexdigest() == "952974ebdc02956fc2fc9d1375e4836f95ca04e8f1d135d8a5503fde0dc75a0e"
    config = (ROOT / ".goodfence/config.toml").read_bytes()
    assert config.endswith(section) and config.count(b"[[layers.forbid]]") == 21
    assert tomllib.loads(config.decode())["languages"] == "auto"
    assert sha256(INVENTORY.read_bytes()).hexdigest() == "714b51e4cd61ee5c512c7de334d336205442be97e17bec797375430339e79aec"


def test_activation_bytes():
    verify_activation()
    assert arch.RANK_HASH == "507bc3e88f519ba3c01886f4b0c2287bd46bb94d1ae08acf8947c87dc5996a57"
    assert arch.LOC_HASH == "b5ba58a7ff42686b5157cff53aee6f9db011d4a3228abf49509cbdeff7702a7c"
    ranks, defense, pending, limits = arch.manifest(ROOT)
    files, runtime, repo = arch.sources(ROOT, ranks, pending, limits)
    assert runtime <= 950 and repo < 1000
    assert arch.graph(files, ranks, defense)["explicit"]


def test_version_and_archives(built_dist):
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    packages = tomllib.loads((ROOT / "uv.lock").read_text())["package"]
    entry, = (p for p in packages if p["name"] == project["name"])
    assert __version__ == entry["version"] == project["version"]
    wheel, sdist = built_dist
    with zipfile.ZipFile(wheel) as archive:
        wheel_paths = archive.namelist()
    with tarfile.open(sdist) as archive:
        source_paths = [member.name for member in archive if member.isfile()]
    expected = INVENTORY.read_text().split("[wheel]\n")[1].strip().split("\n\n[sdist]\n")
    for paths, text, count in zip((wheel_paths, source_paths), expected, (119, 306), strict=True):
        assert len(paths) == count
        assert sorted(paths) == text.replace("<VERSION>", __version__).splitlines()
        assert not any("goodfence_oracle" in path for path in paths)


def test_registry_oracle():
    if not (ROOT / "tools" / "goodfence_oracle").is_dir():
        pytest.skip("development oracle tools are excluded from sdist (reproducer: OPUS-SC-1)")
    from tools.goodfence_oracle import engine

    result = engine.score_fixtures(engine.load_manifest())
    assert result["status"] == "ok", result
    assert result["observed"] == 44 and result["measured"] == 51
    assert not result["missing_observed"] and not result["false_certainty"]
    assert len(result["conservative_extras"]) == 7
    assert not result["unclassified_extras"] and not result["missing_retained"]
