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
    assert len(ranks) + len(retired) == len(limits["runtime"]) == 120
    assert set(ranks.values()) == set(range(16)) and len(defense) == 5
    section = arch.generate(ranks, defense).encode()
    assert sha256(section).hexdigest() == "698ea3d96a5cdfc43f1e683767ff7f6c2701bb8ec89cf08a907c5d95e2cd5e34"
    config = (ROOT / ".goodfence/config.toml").read_bytes()
    assert config.endswith(section) and config.count(b"[[layers.forbid]]") == 21
    assert tomllib.loads(config.decode())["languages"] == "auto"
    assert sha256(INVENTORY.read_bytes()).hexdigest() == "177bf10315b12f1dccb9f42acaaaabb6b475eebf4b0f7942ca9f781bab92d3f0"


def test_activation_bytes():
    verify_activation()
    assert arch.RANK_HASH == "5fb216f631610b9bf9d9daf76589ef0c7eb01b113c01327414024542563d2f0e"
    assert arch.LOC_HASH == "d2b1b32313fd9c74aca70856e8a95e93dcefaf63309a4e10af28854aef6805bf"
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
    for paths, text, count in zip((wheel_paths, source_paths), expected, (127, 390), strict=True):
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
    assert re.search(r"^## \[(?!Unreleased\])([^\]]+)\]", changelog, re.M)[1] == __version__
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
        # Two blocks, so that nobody pastes past the step between them, which only a person at a terminal can do.
        assert blocks == ["goodfence attach . --target origin/main\n", "goodfence check --target origin/main\n"]
        between = readme.split(blocks[0], 1)[1].split("```bash gf:run=trial\n", 1)[0]
        assert "**Now run `goodfence accept` at a terminal.**" in between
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
