"""Prospective merges: regressions for the sense package move, and Git's own merge in both CLIs."""

import json
import os
import subprocess
import sys
from datetime import date

import pytest

from goodfence.baseline import BASELINE_REL, WAIVERS_REL, write_init_files
from goodfence.clones import detect_clones
from goodfence.config import CONFIG_REL, format_config
from goodfence.cycles import compute_all_cycles
from goodfence.langs.registry import scan_files
from goodfence.policy import evaluate_policy_check
from tests._kit import BASELINE, both, git_commit_all, git_init_and_commit, git_run, policy_repo
from tests.ng.O.test_git_states_parity import INTRO, SKIP, TEST, diverge, edit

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


# `check --ci` takes Git's own merge, with the same answer with and without merge attributes.
def verdicts(repo, native, env=None):
    """Exit code and JSON of Python, then native. Native names the reason of a refusal on stderr only."""
    out = []
    for cli in ([sys.executable, "-P", "-m", "goodfence"], [native]):
        p = subprocess.run([*cli, "check", "--ci", "--json", "--root", repo, "--target", "main"],
                           text=True, capture_output=True, timeout=60, env={**os.environ, **(env or {})})
        out.append((p.returncode, json.loads(p.stdout) if p.stdout else {"ok": False, "error": p.stderr}))
    return out


BLOCK = "".join("x\n" for _ in range(6))
CLEAN_MERGES = {
    "rename-and-edit": ({"intro.md": INTRO}, {"intro.md": edit(INTRO, _2="two\n")},
                        {"intro.md": None, "guide.md": edit(INTRO, _28="end\n")}),
    "rename-on-target": ({"intro.md": INTRO}, {"intro.md": None, "guide.md": edit(INTRO, _2="two\n")},
                         {"intro.md": edit(INTRO, _28="end\n")}),
    "repeated-lines": ({"a.txt": "a\n" + BLOCK + "b\n" + BLOCK + "c\n"}, {"a.txt": "a\n" + BLOCK + "x\nb\n" + BLOCK + "c\n"},
                       {"a.txt": "a\n" + BLOCK + "b\n" + BLOCK + "x\nc\n"}),
    "directory-rename": ({"old/a.md": INTRO, "old/b.md": INTRO + "b\n"}, {"old/a.md": edit(INTRO, _3="three\n")},
                         {"old/a.md": None, "old/b.md": None, "new/a.md": INTRO, "new/b.md": INTRO + "b\n"}),
}


@pytest.mark.parametrize("case", CLEAN_MERGES)
def test_git_clean_merge_is_clean_in_both(tmp_path, shared_native_cli, case):
    repo = tmp_path / "repo"
    diverge(repo, *CLEAN_MERGES[case])
    git_run(repo, "merge-tree", "--write-tree", "main", "topic")
    python, native = verdicts(repo, shared_native_cli)
    assert python == native
    assert python[0] == 0 and python[1]["ok"] is True


def test_the_merged_text_is_what_gets_checked(tmp_path, shared_native_cli):
    repo = tmp_path / "repo"
    body = TEST + INTRO.replace("line", "# line")
    diverge(repo, {"tests/test_a.py": body}, {"tests/test_a.py": body + "# end\n"},
            {"tests/test_a.py": None, "tests/test_b.py": SKIP + body})
    python, native = verdicts(repo, shared_native_cli)
    assert [rc for rc, _ in (python, native)] == [1, 1]
    for _, verdict in (python, native):
        assert ("goodfence-test-skip-added", "tests/test_b.py") in [(f["rule"], f["file"]) for f in verdict["findings"]]


@pytest.mark.parametrize("attribute", ["merge=union", "-merge", "binary", None])
@pytest.mark.parametrize("path", ["notes.md", ".goodfence/waivers.toml"])
def test_attributes_never_turn_a_conflict_into_a_pass(tmp_path, shared_native_cli, attribute, path):
    repo = tmp_path / "repo"
    text = "schema = 1\n" + "".join(f"# line {i}\n" for i in range(1, 12))
    base = {path: text}
    topic = {path: edit(text, _5="# topic\n")}
    if attribute:
        topic[".gitattributes"] = f"{path} {attribute}\n"
    diverge(repo, base, {path: edit(text, _5="# main\n")}, topic)
    for rc, verdict in verdicts(repo, shared_native_cli):
        assert rc == 2 and verdict["ok"] is False
        assert "merge" in verdict["error"]


@pytest.mark.parametrize("attribute,rc", [("merge=union", 0), ("merge=ours", 0), ("-merge", 2)])
def test_attribute_on_a_merge_without_conflict(tmp_path, shared_native_cli, attribute, rc):
    repo = tmp_path / "repo"
    diverge(repo, {"notes.md": INTRO, ".gitattributes": f"notes.md {attribute}\n"},
            {"notes.md": edit(INTRO, _2="two\n")}, {"notes.md": edit(INTRO, _28="end\n")})
    python, native = verdicts(repo, shared_native_cli)
    assert (python[0], native[0]) == (rc, rc)


def test_planted_git_and_drivers_never_run(tmp_path, shared_native_cli):
    repo, ran = tmp_path / "repo", tmp_path / "ran"
    trap = f"#!/bin/sh\necho x >> {ran}\nexit 0\n"
    diverge(repo, {"notes.md": INTRO, "bin/git": trap}, {"notes.md": edit(INTRO, _2="two\n")},
            {"notes.md": edit(INTRO, _28="end\n"), ".gitattributes": "*.md merge=ours filter=x diff=x\n"})
    (repo / "bin/git").chmod(0o755)
    git_run(repo, "config", "filter.x.clean", str(repo / "bin/git"))
    git_run(repo, "config", "filter.x.smudge", str(repo / "bin/git"))
    env = {"PATH": f"{repo / 'bin'}{os.pathsep}{os.environ['PATH']}", "GIT_DIR": str(tmp_path / "elsewhere"),
           "GIT_EXTERNAL_DIFF": str(repo / "bin/git"), "GIT_EXEC_PATH": str(repo / "bin")}
    python, native = verdicts(repo, shared_native_cli, env)
    assert (python[0], native[0]) == (0, 0), (python, native)
    assert not ran.exists()
    git_run(repo, "config", "merge.ours.driver", str(repo / "bin/git"))
    python, native = verdicts(repo, shared_native_cli, env)
    assert (python[0], native[0]) == (2, 2)
    assert not ran.exists()


def test_merge_in_a_linked_worktree(tmp_path, shared_native_cli):
    repo = tmp_path / "repo"
    diverge(repo, {"intro.md": INTRO}, {"intro.md": edit(INTRO, _2="two\n")}, {"intro.md": edit(INTRO, _28="end\n")})
    git_run(repo, "switch", "-q", "main")
    git_run(repo, "worktree", "add", "-q", str(tmp_path / "linked"), "topic")
    python, native = verdicts(tmp_path / "linked", shared_native_cli)
    assert (python[0], native[0]) == (0, 0)


_CHECK = ("check", "--ci", "--target", "main", "--root", ".")
_EDIT = {"a.py": "def f(a):\n    return a + 1\n"}
_WRONG = [
    pytest.param('[shell]\ngate_commands = [" x"]\n', id="shell"), pytest.param('[powershell]\ngate_commands = [""]\n', id="powershell"),
    pytest.param("[hooks]\nfoo = 1\n", id="hooks"), pytest.param('[ci]\nworkflows = "x"\n', id="ci"),
    pytest.param('[tests.integrity]\noracle_globs = ["../x"]\n', id="tests"), pytest.param("foo = 1\n", id="top-level"),
]
_NEWER = "a newer goodfence may know it"


def is_unknown_key(wrong):
    """A later release may know the key, so native calls its removal no repair and cannot decide. Python passes it."""
    return "foo = 1" in wrong


@pytest.mark.parametrize("wrong", _WRONG)
def test_change_that_only_repairs_a_section_passes(tmp_path, shared_native_cli, wrong):
    good = {".goodfence/config.toml": "schema = 1\n"}
    policy_repo(tmp_path / "repo", "schema = 1\n" + wrong, change=good)
    policy_repo(tmp_path / "mixed", "schema = 1\n" + wrong, change={**good, **_EDIT})
    for ci in (_CHECK, _CHECK[:1] + _CHECK[2:]):
        python, (rc, out, err) = both(shared_native_cli, tmp_path / "repo", *ci)
        assert python[0] == 0, python
        python, native = both(shared_native_cli, tmp_path / "mixed", *ci)
        if is_unknown_key(wrong):
            assert rc == 2 and _NEWER in err, out + err
            assert python[0] != 0 and native[0] == 2 and _NEWER in native[2], native
        else:
            assert rc == 0 and "[OWNER REVIEW REQUIRED]" in out, out + err
            assert python[0] == native[0] != 0, native


@pytest.mark.parametrize("wrong", _WRONG)
@pytest.mark.parametrize("default", [False, True], ids=["no-default", "default-branch"])
@pytest.mark.parametrize("marker", [False, True], ids=["unattached", "attached"])
@pytest.mark.parametrize("mixed", [False, True], ids=["repair", "mixed"])
def test_push_that_only_repairs_the_settings_passes(tmp_path, shared_native_cli, wrong, default, marker, mixed):
    repo, remote = tmp_path / "repo", tmp_path / "remote"
    remote.mkdir()
    git_run(remote, "init", "-q", "--bare", "-b", "main")
    good = 'schema = 1\nmode = "team"\ntarget = "origin/main"\n'
    git_init_and_commit(repo, {"a.py": "x = 1\n", ".goodfence/config.toml": good + wrong, ".goodfence/baseline.toml": BASELINE})
    git_run(repo, "remote", "add", "origin", str(remote))
    git_run(repo, "push", "-q", "origin", "main")
    if default:
        git_run(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    if marker:
        (repo / ".git/goodfence-attached.json").write_text('{"schema": 1, "mode": "team", "target": "origin/main"}\n')
    git_run(repo, "switch", "-c", "topic")
    (repo / ".goodfence/config.toml").write_text(good)
    if mixed:
        (repo / "a.py").write_text("x = 2\n")
    git_commit_all(repo, "repair")
    rc, out, err = both(shared_native_cli, repo, "hook", "pre-push", "--head")[1]
    if default and not marker and not mixed:  # another branch must not take the place of the default branch
        (repo / ".goodfence/config.toml").write_text(good.replace("main", "other"))
        git_commit_all(repo, "other target")
        git_run(repo, "update-ref", "refs/remotes/origin/other", "HEAD")
        assert both(shared_native_cli, repo, "hook", "pre-push", "--head")[1][0] == 2
    if is_unknown_key(wrong):
        assert rc == 2 and _NEWER in err, out + err
        return
    assert rc == (2 if mixed else 0), out + err
    assert not mixed or "repair it in a push that changes only the policy" in err, err
