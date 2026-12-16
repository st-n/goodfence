"""Prospective-merge regressions for the sense package move."""

from datetime import date

import pytest

from goodfence.baseline import BASELINE_REL, WAIVERS_REL, write_init_files
from goodfence.clones import detect_clones
from goodfence.config import CONFIG_REL, format_config
from goodfence.cycles import compute_all_cycles
from goodfence.langs.registry import scan_files
from goodfence.policy import evaluate_policy_check
from tests._kit import git_commit_all, git_init_and_commit, git_run

OLD = "tools/voxel-sense/sense"
NEW = "tools/voxel-sense/clu_sense"


def motion():
    body = "".join(f"    x = x.adjust_{i}(x)\n" for i in range(25)) + "    return x\n"
    body = body.replace("= x.", "= -x.", 1)
    return "".join(f"def track_{name}_window(x):\n{body}\n" for name in ("roi", "blind"))


def check(repo, target, day=14):
    result = evaluate_policy_check(repo, None, target_ref=target, ci_mode=True, as_of=date(2026, 12, day))
    assert not result.fatal_error, result
    return [f for f in result.findings if f.severity == "HARD FAIL"]


@pytest.fixture
def moved(tmp_path):
    files = {f"{OLD}/motion.py": motion(), f"{OLD}/__init__.py": ""}
    git_init_and_commit(tmp_path, {**files, CONFIG_REL: format_config(mode="team", target="main")})
    snapshot = scan_files(files)
    families = detect_clones(snapshot.functions)
    assert [f.id for f in families] == ["cf-9941c386"]
    assert families[0].tokens == 201
    write_init_files(tmp_path, families, compute_all_cycles(snapshot.graphs), snapshot.suppression_counts)
    git_commit_all(tmp_path, "before move")
    git_run(tmp_path, "checkout", "-b", "move")
    git_run(tmp_path, "mv", OLD, NEW)
    git_commit_all(tmp_path, "rename package")
    return tmp_path


def test_stale_rename_cannot_pass_merge(moved):
    for base in ("main", "HEAD"):
        assert any(f.rule == "goodfence-clone-new" and f.symbol == "cf-6d62d612"
                   for f in check(moved, base))


def test_self_authority_honors_waiver_through_expiry(tmp_path):
    git_init_and_commit(tmp_path, {"motion.py": motion(), CONFIG_REL: format_config(mode="team", target="main")})
    write_init_files(tmp_path, [], {}, {})
    (tmp_path / WAIVERS_REL).write_text(
        '[[waiver]]\nid="fixture"\nrule="goodfence-clone-new"\nreason="fixture"\nexpires="2026-12-14"\n'
    )
    base = git_commit_all(tmp_path, "dated policy")
    (tmp_path / "README").write_text("unrelated")
    git_commit_all(tmp_path, "follow on")
    assert not check(tmp_path, base)
    assert "goodfence-waiver-expired" in {f.rule for f in check(tmp_path, base, 15)}


def test_preview_persist_and_follow_on(moved):
    from goodfence.policy import rekey_preview

    path = moved / NEW / "motion.py"
    path.write_text("# background\n" * 300 + path.read_text())
    git_commit_all(moved, "below similarity threshold")
    preview = rekey_preview(moved, "main")
    assert preview == rekey_preview(moved, "main", "HEAD")
    assert b"cf-6d62d612" in preview and b"cf-9941c386" not in preview
    (moved / BASELINE_REL).write_bytes(preview)
    base = git_commit_all(moved, "persist rekey")
    assert not check(moved, "main")
    assert not check(moved, base)
    (moved / "README").write_text("unrelated")
    git_commit_all(moved, "follow-on")
    assert not check(moved, base)


@pytest.mark.parametrize("change", ["copy", "growth", "scc", "format", "cap", "id"])
def test_invalid_transitions(moved, change):
    from goodfence.policy import rekey_preview

    preview = rekey_preview(moved, "main")
    path = moved / NEW / "motion.py"
    if change == "copy":
        (path.parent / "copy.py").write_text(path.read_text())
    elif change == "growth":
        path.write_text(path.read_text().replace("return x", "x = x.adjust(x)\n    return x"))
    elif change == "scc":
        (path.parent / "__init__.py").write_text("from . import motion\n")
        path.write_text("import clu_sense\n" + path.read_text())
    elif change == "format":
        preview += b"\n"
    elif change == "cap":
        preview = preview.replace(b"tokens = 201", b"tokens = 202")
    else:
        preview = preview.replace(b"cf-6d62d612", b"cf-12345678")
    (moved / BASELINE_REL).write_bytes(preview)
    git_commit_all(moved, change)
    assert check(moved, "main")
    if change in {"copy", "growth", "scc"}:
        with pytest.raises(ValueError):
            rekey_preview(moved, "main")


def test_tighter_cap_must_cover_measurement(moved):
    from goodfence.policy import rekey_preview

    git_run(moved, "checkout", "main")
    baseline = moved / BASELINE_REL
    baseline.write_bytes(baseline.read_bytes().replace(b"tokens = 201", b"tokens = 250"))
    git_commit_all(moved, "higher protected ceiling")
    git_run(moved, "mv", OLD, NEW)
    git_commit_all(moved, "move")
    for cap in (200, 251):
        with pytest.raises(ValueError):
            rekey_preview(moved, "HEAD~1", caps={"cf-6d62d612": cap})
    result = rekey_preview(moved, "HEAD~1", caps={"cf-6d62d612": 220})
    assert b"tokens = 220" in result
    baseline.write_bytes(result)
    git_commit_all(moved, "tighten")
    assert not check(moved, "HEAD~2")


@pytest.mark.parametrize("change", ["ambiguous", "role"])
def test_no_ambiguous_or_cross_role_transport(tmp_path, change):
    from goodfence.policy import rekey_preview

    files = {"motion.py": motion()}
    if change == "ambiguous":
        files["second.py"] = motion()
    git_init_and_commit(tmp_path, {**files, CONFIG_REL: format_config(mode="team", target="main")})
    snapshot = scan_files(files)
    write_init_files(tmp_path, detect_clones(snapshot.functions), compute_all_cycles(snapshot.graphs), {})
    git_commit_all(tmp_path, "protect")
    git_run(tmp_path, "mv", "motion.py", "__init__.py" if change == "role" else "new.py")
    if change == "ambiguous":
        git_run(tmp_path, "mv", "second.py", "third.py")
    with pytest.raises(ValueError):
        rekey_preview(tmp_path, "HEAD")


def test_preview_cli_is_exact_and_write_free(moved, capsysbinary):
    from goodfence.cli import main
    from goodfence.policy import rekey_preview

    args = ["rekey", "--preview", "--root", str(moved), "--target"]
    before = (moved / BASELINE_REL).read_bytes()
    assert main([*args, "main"]) == 0
    assert capsysbinary.readouterr().out == rekey_preview(moved, "main")
    assert main([*args, "missing-ref"]) == 2
    assert capsysbinary.readouterr().out == b""
    assert (moved / BASELINE_REL).read_bytes() == before
    assert not git_run(moved, "status", "--porcelain").stdout


@pytest.mark.parametrize("unrelated_clone", ["none", "live", "stale"])
@pytest.mark.parametrize("kind", ["cycle", "suppression", "layer"])
def test_nonclone_rekey_requires_exact_preview(tmp_path, unrelated_clone, kind):
    from goodfence.config import GoodfenceConfig
    from goodfence.model import LayerRule
    from goodfence.policy import rekey_preview

    rules = ()
    if kind == "cycle":
        files = {"oldp/__init__.py": "", "oldp/a.py": "from . import b\n", "oldp/b.py": "from . import a\n"}
    elif kind == "suppression":
        files = {"oldp/m.py": "x=1  # noqa: F401\n"}
    else:
        rules = (LayerRule("boundary", ("python",), ("**/*.py",), (), ("secret",), (), True, "Keep private."),)
        files = {"oldp/m.py": "import secret\n"}
    if unrelated_clone == "live":
        files["keep/motion.py"] = motion()
    config = format_config(mode="team", target="main", layer_rules=rules)
    git_init_and_commit(tmp_path, {**files, CONFIG_REL: config})
    snapshot = scan_files(files, config=GoodfenceConfig(layer_rules=rules))
    families = detect_clones(snapshot.functions)
    if unrelated_clone == "stale":
        families = detect_clones(scan_files({"retired/motion.py": motion()}).functions)
    assert bool(families) == (unrelated_clone != "none")
    cycles = compute_all_cycles(snapshot.graphs) if kind == "cycle" else {}
    edges = snapshot.layers.edges if rules else ()
    assert any(c.cyclic for c in cycles.values()) == (kind == "cycle")
    assert any(snapshot.suppression_counts.values()) == (kind == "suppression")
    assert bool(edges) == (kind == "layer")
    write_init_files(tmp_path, families, cycles, snapshot.suppression_counts if kind == "suppression" else {}, layer_edges=edges)
    base = git_commit_all(tmp_path, "protected baseline")
    git_run(tmp_path, "mv", "oldp", "newp")
    git_commit_all(tmp_path, "move package")
    preview = rekey_preview(tmp_path, base)
    assert b"newp" in preview and b"oldp" not in preview
    assert all(f.id.encode() in preview for f in families)
    path = tmp_path / BASELINE_REL
    path.write_bytes(preview)
    git_commit_all(tmp_path, "persist exact preview")
    assert not check(tmp_path, base)
    path.write_bytes(preview + b"\n")
    git_commit_all(tmp_path, "extra newline")
    assert any(f.rule == "goodfence-policy-mixed" for f in check(tmp_path, base))
