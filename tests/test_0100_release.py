"""Pinned architecture, package contents and development-only oracle gates."""

from hashlib import sha256
from pathlib import Path
import re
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
    retired = limits["retired"]
    assert not pending and (set(ranks) | set(retired)) == set(limits["runtime"])
    assert len(ranks) + len(retired) == len(limits["runtime"]) == 126
    assert set(ranks.values()) == set(range(16)) and len(defense) == 5
    section = arch.generate(ranks, defense).encode()
    assert sha256(section).hexdigest() == "b95352ed2c9172e54e8ba906e2e3a95f6cfff6dee323fde1777f84ec99f603bd"
    config = (ROOT / ".goodfence/config.toml").read_bytes()
    assert config.endswith(section) and config.count(b"[[layers.forbid]]") == 21
    assert tomllib.loads(config.decode())["languages"] == "auto"
    assert sha256(INVENTORY.read_bytes()).hexdigest() == "4180ae4e73a78e12dc2a950a9fdada467ca5f81c92a00f764cc7ad8f9ad218e3"


def test_activation_bytes():
    verify_activation()
    assert arch.RANK_HASH == "9597929b247ef03ae1607bf976bf2ca91043284c8f5a6c95dce78c13f52d9e54"
    assert arch.LOC_HASH == "4915e454af361654e44f8f48673c6299f996d6bc97f6bf937e2c3a985a62857f"
    ranks, defense, pending, limits = arch.manifest(ROOT)
    files, runtime, repo = arch.sources(ROOT, ranks, pending, limits)
    assert runtime <= 950 and repo < 1000
    assert arch.graph(files, ranks, defense, limits["retired"])["explicit"]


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
    for paths, text, count in zip((wheel_paths, source_paths), expected, (133, 333), strict=True):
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


def test_release_documentation_versions():
    """Check active installation commands, preserving historical benchmark data."""
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    series = __version__.rsplit(".", 1)[0]
    assert f"| {series}.x | Yes |" in security
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert re.search(r"^## \[([^\]]+)\]", changelog, re.M)[1] == __version__
    for name in ("README.md", "SECURITY.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        blocks = re.findall(r"^```(?:bash|powershell)\b.*?\n(.*?)^```$", text, re.M | re.S)
        versions = set(re.findall(r"(?:\bv|goodfence-)(\d+\.\d+\.\d+)\b", "\n".join(blocks)))
        assert versions == {__version__}, (name, versions)


@pytest.mark.parametrize("scenario", ["trial", "team"])
def test_readme_quickstart(scenario, tmp_path, monkeypatch):
    """Exercise reviewed argv on fresh repositories. Never evaluate Markdown as shell code."""
    from goodfence.cli import main
    from tests._kit import git_init_and_commit, git_run

    repo = tmp_path / "sample project"
    git_init_and_commit(repo, {"example.py": "def total(xs):\n    return sum(xs)\n"})
    git_run(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    monkeypatch.chdir(repo)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    blocks = re.findall(rf"^```bash gf:run={scenario}\n(.*?)^```$", readme, re.M | re.S)
    target = ["--target", "origin/main"]
    if scenario == "trial":
        assert blocks == ["goodfence attach . --target origin/main\ngoodfence check --target origin/main\n"]
        assert main(["attach", ".", *target]) == 0
        assert main(["check", *target]) == 0
        assert not git_run(repo, "status", "--porcelain").stdout
    else:
        assert blocks == ['git switch -c add-goodfence origin/main\ngoodfence attach . --mode team --target origin/main\n'
                          'git add .goodfence\ngit commit -m "Add goodfence policy"\n']
        git_run(repo, "switch", "-c", "add-goodfence", "origin/main")
        assert main(["attach", ".", "--mode", "team", *target]) == 0
        git_run(repo, "add", ".goodfence")
        git_run(repo, "commit", "-m", "Add goodfence policy")
        assert ".goodfence/config.toml" in git_run(repo, "ls-files").stdout.splitlines()
        assert main(["check", "--ci", *target]) == 0
