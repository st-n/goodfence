"""Offline managed Unity policy proposal, verification and publication."""

from types import SimpleNamespace
import tomllib

import pytest

from goodfence import import_session, terminal, unity_import
from goodfence.config import CONFIG_REL, parse_config
from goodfence.layer_config import LAYER_RULE_INTEGRITY
from goodfence.layers import LayerSnapshot
from goodfence.policy_diff import load_policy_from_worktree
from tests._kit import git_commit_all, git_init_and_commit, git_run

MARKER = "Assets/Game.asmdef"
SCRIPT = "Assets/Player.cs"
INITIAL = 'schema = 1\nmode = "team"\nlanguages = ["csharp"]\n'


def run(repo, *, write=False, verify=False):
    return unity_import.run_unity_import(SimpleNamespace(root=repo, write=write, verify=verify))


@pytest.fixture
def project(tmp_path, monkeypatch):
    tmp_path = tmp_path / "repo"
    monkeypatch.setattr(terminal, "_require_interactive_tty", lambda verb: True)
    git_init_and_commit(tmp_path, {
        CONFIG_REL: INITIAL, MARKER: '{"name":"Game","references":["Missing"]}', SCRIPT: "class Player {}",
    })
    return tmp_path


def test_proposal(project, capsys):
    assert run(project) == 0
    out, err = capsys.readouterr()
    cfg, error = parse_config(out)
    assert not error and cfg.engine.csharp.unity and len(cfg.layer_rules) == 4
    assert "runtime" in err and "unresolved" in err
    exact = {
        "editor": ("editor", [], "editor code"),
        "tests": ("tests", [], "test code"),
        "editor-sdk": (None, ["asm:UnityEditor", "ns:UnityEditor"], "editor APIs"),
        "test-sdk": (None, [
            "asm:UnityEditor.TestRunner", "asm:UnityEngine.TestRunner", "dll:nunit.framework.dll", "ns:NUnit",
        ], "test APIs"),
    }
    for rule in cfg.layer_rules:
        role, external, label = exact.pop(rule.id.removeprefix("unity-runtime-no-"))
        assert rule.id.startswith("unity-runtime-no-")
        assert rule.langs == ("csharp",) and rule.from_role == "runtime"
        assert rule.from_globs == ("Assets/**", "Packages/**")
        assert rule.to_globs == (rule.from_globs if role else ())
        assert rule.to_role == role and rule.to_external == tuple(external)
        assert not rule.waivable and not rule.except_from
        assert rule.reason == f"Runtime code cannot depend on {label}."
    assert not exact
    assert "unresolved=1" in err and "Missing" in err and "assemblies=1" in err
    assert "inventory" not in out and "Missing" not in out
    assert (project / CONFIG_REL).read_text() == INITIAL
    (project / MARKER).write_text('{"name":"Different","references":["UnityEditor"]}')
    assert run(project) == 0
    assert capsys.readouterr().out == out


MANUAL = """
[[layers.forbid]]
id = "custom"
langs = ["csharp"]
from = ["Tools/**"]
to = ["Assets/**"]
reason = "Extra rule."
"""


@pytest.mark.parametrize("newline", ["\r\n", "\n"])
def test_append_preserves_original_and_idempotent_noop(project, newline, capsys):
    file = project / CONFIG_REL
    old = (INITIAL + MANUAL + "# preserve this").replace("\n", newline).encode()
    file.write_bytes(old)
    file.chmod(0o755)
    assert run(project, write=True) == 0
    first = file.read_bytes()
    assert first.startswith(old) and file.stat().st_mode & 0o111
    if newline == "\r\n":
        assert b"\n" not in first.replace(b"\r\n", b"")
    assert len(tomllib.loads(first.decode())["layers"]["forbid"]) == 5
    stamp = file.stat()
    assert run(project, write=True) == 0
    assert file.read_bytes() == first and file.stat().st_ino == stamp.st_ino
    assert file.stat().st_mtime_ns == stamp.st_mtime_ns
    assert not capsys.readouterr().out


def test_existing_unity_settings_are_preserved(project):
    path = project / CONFIG_REL
    before = INITIAL + '[layers.csharp]\nunity = true\nexternal_assemblies = ["Missing"]\n' + MANUAL
    path.write_text(before)
    assert run(project, write=True) == 0
    assert path.read_text().startswith(before) and path.read_text().count("[layers.csharp]") == 1
    git_commit_all(project, "install")
    assert run(project, verify=True) == 0


@pytest.mark.parametrize("conflict", [
    "[layers.csharp]\nunity = false\n" + MANUAL,
    '[layers.csharp]\nexternal_namespaces = ["Example"]\n' + MANUAL,
    MANUAL.replace("custom", "unity-legacy"),
    "[layers.csharp]\nunity = true\n" + MANUAL.replace("custom", "unity-runtime-no-tests"),
])
def test_conflicting_manual_config_never_rewritten(project, conflict, capsys):
    path = project / CONFIG_REL
    path.write_text(INITIAL + conflict)
    assert run(project, write=True) == 1
    assert not capsys.readouterr().out
    assert path.read_text() == INITIAL + conflict
    bundle = load_policy_from_worktree(project)
    if "unity = true" in conflict:
        assert {f.rule for f in bundle.errors} == {LAYER_RULE_INTEGRITY}
    else:
        assert not bundle.errors


def test_append_only_compatible_missing_tables(project):
    path = project / CONFIG_REL
    assert run(project, write=True) == 0
    original = path.read_text()
    partial = original.rsplit("[[layers.forbid]]", 1)[0]
    path.write_text(partial)
    assert load_policy_from_worktree(project).errors
    assert run(project, write=True) == 0
    assert path.read_text().startswith(partial)
    assert not load_policy_from_worktree(project).errors
    assert tomllib.loads(path.read_text()) == tomllib.loads(original)


@pytest.mark.parametrize("count,code", [(252, 0), (253, 1)])
def test_combined_policy_cap(project, count, code):
    original = INITIAL + "".join(MANUAL.replace("custom", f"manual-{i}") for i in range(count))
    path = project / CONFIG_REL
    path.write_text(original)
    assert run(project) == code and run(project, write=True) == code
    if code:
        assert path.read_text() == original
    else:
        assert len(tomllib.loads(path.read_text())["layers"]["forbid"]) == 256


def test_verification_uses_head_and_exact_worktree_policy(project):
    assert run(project, verify=True) == 1
    assert run(project, write=True) == 0
    assert run(project, verify=True) == 1
    git_commit_all(project, "install")
    assert run(project, verify=True) == 0
    (project / MARKER).write_text("{")
    assert run(project, verify=True) == 0
    path = project / CONFIG_REL
    path.chmod(0o755)
    assert run(project, verify=True) == 1
    path.chmod(0o644)
    original = path.read_text()
    path.write_text(original + "# changed\n")
    assert run(project, verify=True) == 1
    path.write_text(original)
    (project / ".goodfence/waivers.toml").write_text("schema = 1")
    assert run(project, verify=True) == 1
    git_commit_all(project, "invalid inventory")
    assert run(project, verify=True) == 2


@pytest.mark.parametrize("change", ["reason", "exception", "waivable", "role", "incomplete", "extra"])
def test_managed_family_requires_exact_settings_on_head(project, change):
    assert run(project, write=True) == 0
    path = project / CONFIG_REL
    text = path.read_text()
    changed = {
        "reason": text.replace("editor code.", "different code."),
        "exception": text + 'except_from = ["Assets/Legacy/**"]\n',
        "waivable": text + "waivable = true\n",
        "role": text.replace('from_role = "runtime"', 'from_role = "default"', 1),
        "incomplete": text.rsplit("[[layers.forbid]]", 1)[0],
        "extra": text + MANUAL.replace("custom", "unity-custom"),
    }[change]
    path.write_text(changed)
    git_commit_all(project, change)
    assert run(project, verify=True) == 1
    assert {f.rule for f in load_policy_from_worktree(project).errors} == {LAYER_RULE_INTEGRITY}


@pytest.mark.parametrize("race", ["head", "metadata", "listing", "other-policy"])
def test_head_drift_and_publication_race(project, monkeypatch, race):
    original = import_session.safeio.safe_rmw_repo_file
    called = []

    def race_before_lock(*args, **kwargs):
        called.append(True)
        if race == "head":
            git_run(project, "commit", "--allow-empty", "-m", "move HEAD")
        elif race == "metadata":
            (project / MARKER).write_text('{"name":"Changed"}')
        elif race == "listing":
            (project / "Assets/Extra.cs").write_text("")
        else:
            (project / ".goodfence/waivers.toml").write_text("schema = 1")
        return original(*args, **kwargs)

    monkeypatch.setattr(import_session.safeio, "safe_rmw_repo_file", race_before_lock)
    assert run(project, write=True) == 2
    assert called and (project / CONFIG_REL).read_text() == INITIAL


def test_head_drift_during_verification(project, monkeypatch):
    assert run(project, write=True) == 0
    git_commit_all(project, "install")
    index = unity_import.unity_index

    def move(ctx):
        result = index(ctx)
        git_run(project, "commit", "--allow-empty", "-m", "switch")
        return result

    monkeypatch.setattr(unity_import, "unity_index", move)
    assert run(project, verify=True) == 2


def test_requires_interactive_activated_existing_config(project, monkeypatch):
    monkeypatch.setattr(terminal, "_require_interactive_tty", lambda verb: False)
    assert run(project, write=True) == 2
    monkeypatch.setattr(terminal, "_require_interactive_tty", lambda verb: True)
    assert run(project, write=True, verify=True) == 2
    file = project / CONFIG_REL
    assert file.read_text() == INITIAL
    file.write_text(INITIAL.replace("csharp", "python"))
    assert run(project, write=True) == 2
    file.unlink()
    assert run(project, write=True) == 2
    assert run(project) == 0 and not file.exists()


def test_invalid_inventory_diagnostics_are_bounded_and_escaped(project, capsys):
    (project / MARKER).write_text('{"name":"Game","references":["Other"]}')
    other = project / "Assets/Other/Other.asmdef"
    other.parent.mkdir()
    other.write_text('{"name":"Other","references":["Game"]}')
    assert run(project) == 2
    out, err = capsys.readouterr()
    assert not out and "cycle" in err and "Other" in err and "Game" in err
    other.write_text('{"name":"Other","secret":"do-not-print"}')
    assert run(project, write=True) == 2
    out, err = capsys.readouterr()
    assert not out and "do-not-print" not in err and len(err) < 2048
    assert (project / CONFIG_REL).read_text() == INITIAL


def test_offline_reads_only_metadata(project, monkeypatch):
    read = LayerSnapshot.read_bytes
    paths = []

    def record(self, path):
        paths.append(path)
        return read(self, path)

    monkeypatch.setattr(LayerSnapshot, "read_bytes", record)
    monkeypatch.setattr(LayerSnapshot, "source_bytes", lambda *args: pytest.fail("unexpected source bytes"))
    (project / SCRIPT).write_bytes(b"\xff")
    assert run(project) == 0 and paths == [MARKER]


def test_local_policy_pin_is_checked_and_never_advanced(project):
    from goodfence.policy_pins import verify_local_policy_pin, write_local_policy_pin

    path = project / CONFIG_REL
    original = INITIAL.replace("team", "local")
    path.write_text(original)
    assert run(project, write=True) == 2 and path.read_text() == original
    pin = write_local_policy_pin(project)
    assert pin
    saved = pin.read_bytes()
    assert run(project, write=True) == 0
    assert pin.read_bytes() == saved
    drift, = verify_local_policy_pin(project)
    assert drift.file == CONFIG_REL


def test_symlinked_descriptor_is_refused_without_writing(project):
    (project / MARKER).unlink()
    (project / MARKER).symlink_to("Player.cs")
    assert run(project, write=True) == 2
    assert (project / CONFIG_REL).read_text() == INITIAL
