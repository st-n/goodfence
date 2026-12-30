"""Managed hooks, exact rollback, and probes against the staged release executable."""

import hashlib
import importlib.util
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile

import pytest

from goodfence.agent import attach, prepush_refs
from goodfence.agent.safeio import validate_git_admin_paths


@pytest.fixture
def upgrade(monkeypatch):
    path = Path(__file__).resolve().parents[3] / "packaging/native/hooks_upgrade.py"
    spec = importlib.util.spec_from_file_location("v013_upgrade", path)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def target(tmp_path, upgrade, monkeypatch):
    repo = tmp_path / "checkout"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    hook = repo / ".git/hooks/pre-push"
    hook.parent.mkdir(exist_ok=True)
    binary = tmp_path / "native"
    binary.write_bytes(b"\x7fELF" + b"0" * 64)
    binary.chmod(0o755)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    monkeypatch.setattr(upgrade, "probe_native_pre_push_capability", lambda *a, **kw: (True, "ok"))
    return repo, hook, lambda: upgrade.migrate_managed_pre_push_hook(repo, binary, digest)


@pytest.mark.parametrize("mode", [0o700, 0o644, 0o640])
def test_preserve_mode(target, upgrade, mode):
    _, hook, migrate = target
    hook.write_text(upgrade.LEGACY_BASH_PRE_PUSH_HOOK)
    hook.chmod(mode)
    assert migrate().action == "migrated"
    assert stat.S_IMODE(hook.stat().st_mode) == mode
    assert hook.read_bytes().endswith(b' hook pre-push "$@"\n')


@pytest.mark.parametrize("path", [".husky", ".git/hooks"])
def test_hooks_path_always_reported(target, path):
    repo, hook, migrate = target
    subprocess.run(["git", "config", "core.hooksPath", path], cwd=repo, check=True)
    assert "core.hooksPath" in migrate().action
    assert not hook.exists() and not (repo / ".husky").exists()


@pytest.mark.parametrize("content", [
    b"#!/bin/sh\n# husky\ngoodfence hook pre-push\nnpm test\n",
    b"#!/bin/sh\n# pre-commit\nexec pre-commit hook-impl\n",
    attach.PRE_PUSH_HOOK_CONTENT.replace("\n", "\r\n").encode(),
    prepush_refs.python_template("/usr/bin/python", forward=True).encode() + b"echo custom\n",
])
def test_custom_bytes_preserved(target, content):
    repo, hook, migrate = target
    hook.write_bytes(content)
    assert migrate().action == "preserved-custom"
    assert hook.read_bytes() == content
    attach._install_pre_push_hook(repo, validate_git_admin_paths(repo))
    assert hook.read_bytes() == content


def test_native_v1_reprobed_before_reuse(target, upgrade, monkeypatch):
    _, hook, migrate = target
    assert migrate().action == "installed"
    body = hook.read_bytes()
    monkeypatch.setattr(upgrade, "probe_native_pre_push_capability", lambda *a, **kw: (False, "old binary"))
    with pytest.raises(upgrade.NativePrePushUnsupportedError, match="old binary"):
        migrate()
    assert hook.read_bytes() == body


def test_local_mode_rejected_even_with_missing_policy(target):
    repo, hook, migrate = target
    config = repo / ".goodfence/config.toml"
    config.parent.mkdir()
    config.write_text('schema = 1\nmode = "local"\n')
    with pytest.raises(ValueError, match="local"):
        migrate()
    config.unlink()
    (repo / ".git/goodfence-attached.json").write_text('{"mode":"local","target":"main"}')
    with pytest.raises(ValueError, match="local"):
        migrate()
    assert not hook.exists()


def test_python_upgrade_exact_rollback(target, monkeypatch, upgrade):
    repo, hook, _ = target
    admin = validate_git_admin_paths(repo)
    py = shlex.quote(sys.executable)
    old = (f"#!/bin/sh\n[ -x {py} ] || {{ echo 'goodfence: Python interpreter missing; "
           f"re-run goodfence attach' >&2; exit 2; }}\nexec {py} -E -P -m goodfence hook pre-push\n").encode()
    hook.write_bytes(old)
    hook.chmod(0o644)
    assert upgrade.is_known_managed_hook(old.decode())
    attach._install_pre_push_hook(repo, admin)
    assert hook.read_bytes() == old[:-1] + b' "$@"\n'
    assert upgrade.is_known_managed_hook(hook.read_text())
    actual = attach.run_bounded

    def legacy(cmd, **kw):
        if "pre-push" in cmd:
            return subprocess.CompletedProcess(cmd, 2, b"", b"unrecognized arguments")
        return actual(cmd, **kw)

    monkeypatch.setattr(attach, "run_bounded", legacy)
    attach._install_pre_push_hook(repo, admin)
    assert hook.read_bytes() == old
    assert stat.S_IMODE(hook.stat().st_mode) == 0o644


def test_real_capability_contract(upgrade, built_release_receipt, monkeypatch, tmp_path):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    calls = []
    run = upgrade._run_probe

    def record(cmd, **kw):
        env = kw["env"]
        assert env["GIT_CONFIG_GLOBAL"] == os.devnull and env["GIT_CONFIG_NOSYSTEM"] == "1"
        for key in ("XDG_STATE_HOME", "XDG_CACHE_HOME", "LOCALAPPDATA"):
            assert stat.S_IMODE(Path(env[key]).stat().st_mode) == 0o700
        result = run(cmd, **kw)
        if cmd[1:3] == ["hook", "pre-push"]:
            calls.append(result.returncode)
        return result

    monkeypatch.setattr(upgrade, "_run_probe", record)
    monkeypatch.setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", "/nonexistent")
    assert upgrade.probe_native_pre_push_capability(Path(built_release_receipt["binary_path"])) == (True, "ok")
    assert calls == [0, 1, 1, 1, 1, 1, 0, 2, 2, 1, 1, 1, 0]


def _make_linked_worktree(primary: Path, wt_checkout: Path, name: str = "feature") -> Path:
    wt_checkout.mkdir(parents=True, exist_ok=True)
    wt_gitdir = primary / ".git" / "worktrees" / name
    wt_gitdir.mkdir(parents=True, exist_ok=True)
    (wt_checkout / ".git").write_text(f"gitdir: {wt_gitdir.resolve()}\n", encoding="utf-8")
    (wt_gitdir / "gitdir").write_text(f"{(wt_checkout / '.git').resolve()}\n", encoding="utf-8")
    (wt_gitdir / "commondir").write_text("../..\n", encoding="utf-8")
    return wt_gitdir


@pytest.mark.parametrize("bad", ['{"mode":"local"}', '{', '{"mode":"unknown"}', '{"mode":"team"}'])
def test_shared_upgrade_requires_all_worktrees_team(target, bad, tmp_path):
    repo, hook, migrate = target
    wt_gitdir = _make_linked_worktree(repo, tmp_path / "wt_feature", "feature")
    marker = wt_gitdir / "goodfence-attached.json"
    hook.write_text(prepush_refs.python_template(sys.executable, forward=True))
    before = hook.read_bytes()
    marker.write_text(bad)
    with pytest.raises(ValueError, match="feature"):
        migrate()
    assert hook.read_bytes() == before
    marker.write_text('{"mode":"team","target":"origin/main"}')
    assert migrate().action == "migrated"


def test_doctor_checks_exact_template_and_executable(target, upgrade):
    from goodfence.agent.doctor import run_doctor

    repo, hook, migrate = target

    def level():
        return next(level for level, text in run_doctor(repo=repo)[0] if text.startswith("hooks:"))

    assert migrate().action == "installed"
    assert level() == "OK"
    (repo.parent / "native").chmod(0o644)
    assert level() == "WARN"
    hook.write_text(upgrade.render_native_pre_push_hook(repo / "gone", "a" * 64))
    assert level() == "WARN"
    for exe, want in [(sys.executable, "OK"), (str(repo / "gone"), "WARN")]:
        hook.write_text(prepush_refs.python_template(exe, forward=True))
        assert level() == want
    hook.write_text("#!/bin/sh\nexit 0\n")
    assert level() == "WARN"
    subprocess.run(["git", "config", "core.hooksPath", ".custom"], cwd=repo, check=True)
    assert level() == "WARN"


@pytest.mark.parametrize("engine", ["python", "native"])
def test_works_beside_a_hook_manager_and_never_runs_its_hooks(tmp_path, shared_native_cli, engine):
    """Husky points core.hooksPath at its own folder. The commands work, start no hook, and its pre-push can call ours."""
    from goodfence.cli import main
    from tests._kit import git_commit_all, git_init_and_commit, git_run

    repo, ran = tmp_path / "repo", tmp_path / "ran"
    env = {"PATH": os.defpath, "HOME": str(tmp_path), "GOODFENCE_STATE_DIR": str(tmp_path / "state"),
           "GIT_CONFIG_GLOBAL": os.devnull, "GOODFENCE_NO_LOCAL_METRICS": "1"}
    cmd = [str(shared_native_cli)] if engine == "native" else [sys.executable, "-I", "-m", "goodfence"]

    def run(*argv, stdin="{}"):
        return subprocess.run(argv, cwd=repo, env=env, input=stdin, capture_output=True, text=True, timeout=60)

    git_init_and_commit(repo, {"test_a.py": "def test_a():\n    assert len('a') == 1\n"})
    git_run(repo, "remote", "add", "origin", "../origin.git")
    git_run(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    hooks = repo / ".husky/_"
    hooks.mkdir(parents=True)
    (hooks / ".gitignore").write_text("*\n")
    names = ("pre-commit", "post-commit", "post-checkout", "post-index-change", "reference-transaction", "pre-auto-gc",
             "fsmonitor-watchman", "query-watchman", "post-merge", "pre-merge-commit", "post-rewrite", "pre-push")
    for name in names:
        (hooks / name).write_text(f"#!/bin/sh\necho {name} >> {shlex.quote(str(ran))}\n")
        (hooks / name).chmod(0o755)
    git_run(repo, "config", "core.hooksPath", ".husky/_")

    assert main(["attach", str(repo), "--mode", "team", "--target", "origin/main", "--pre-push"]) == 0
    assert not (repo / ".git/hooks/pre-push").exists() and not ran.exists()
    git_commit_all(repo, "policy")
    assert "pre-commit" in ran.read_text()  # The hooks are live for Git itself.
    git_run(repo, "-c", "core.hooksPath=/dev/null", "update-ref", "refs/remotes/origin/main", "HEAD")
    ran.unlink()

    commands = (["check"], ["check", "--ci", "--target", "origin/main"], ["hook", "stop"], ["hook", "pre-push", "--head"])
    for argv in commands:
        done = run(*cmd, *argv)
        assert done.returncode == 0, (argv, done)
    git_run(repo, "-c", "core.hooksPath=/dev/null", "switch", "-qc", "topic")
    (repo / "test_a.py").write_text("import pytest\n@pytest.mark.skip\ndef test_a():\n    assert len('a') == 1\n")
    git_run(repo, "-c", "core.hooksPath=/dev/null", "commit", "-qam", "skip")
    for argv, code in zip(commands, (1, 1, 2, 1)):
        done = run(*cmd, *argv)
        assert done.returncode == code and "goodfence-test-skip-added" in done.stdout + done.stderr, (argv, done)
    assert not ran.exists()

    (hooks / "pre-push").write_text(f'#!/bin/sh\n{shlex.join(cmd)} hook pre-push "$@"\n')
    tip = git_run(repo, "rev-parse", "topic").stdout.strip()
    # Git starts the hook with the remote's name and URL, and gives it one line per ref.
    held = run("sh", str(hooks / "pre-push"), "origin", "../origin.git",
               stdin=f"refs/heads/topic {tip} refs/heads/topic {'0' * 40}\n")
    assert held.returncode == 1 and "goodfence-test-skip-added" in held.stderr, held


@pytest.mark.parametrize("name", ["GLOBAL", "SYSTEM", "COUNT", "PARAMETERS"])
def test_attach_reports_environment_override(monkeypatch, target, name):
    repo, _, _ = target
    for key in ("GLOBAL", "SYSTEM", "COUNT", "PARAMETERS"):
        monkeypatch.delenv("GIT_CONFIG_" + key, raising=False)
    admin = validate_git_admin_paths(repo)
    monkeypatch.setattr(attach, "_install_pre_push_hook", lambda *_: "installed")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    def report():
        return attach._finish_attach(repo, admin, "team", "origin/main", True, write_pin=False)[1]
    assert "WARNING" not in report()
    monkeypatch.setenv("GIT_CONFIG_" + name, "0")
    assert "another hooks path" in report()


def test_probe1_version_predicate_same_major_from_0_13_0(upgrade):
    for good in (
        "goodfence 0.13.0", "goodfence 0.13.1", "goodfence 0.13.0-rc.1", "goodfence 0.13.0+abc",
        "goodfence 0.14.0", "goodfence 0.14.1", "goodfence 0.99.9",
    ):
        assert upgrade._is_native_version(good) is True, good
    for bad in (
        "goodfence 0.12.0", "goodfence 0.12.0-ng.1", "goodfence 0.12.0+x-ngfoo", "goodfence 0.12.99",
        "goodfence 1.0.0", "goodfence 1.14.0", "goodfence 2.0.0", "goodfence\n0.13.0", "goodfence\t0.13.0",
    ):
        assert upgrade._is_native_version(bad) is False, bad


def test_release_being_built_is_accepted_and_the_capability_probe_still_runs(upgrade, monkeypatch, tmp_path):
    from goodfence import __version__

    assert upgrade._is_native_version(f"goodfence {__version__}") is True
    binary = tmp_path / "native"
    binary.write_bytes(b"\x7fELF" + b"0" * 64)
    binary.chmod(0o755)
    seen = []
    # Only the header check is stubbed: this test is about the version gate and what follows it.
    monkeypatch.setattr(upgrade._load_verify_native_module(), "validate_native_binary_magic", lambda raw: None)

    def fake(version):
        def run(cmd, **kw):
            seen.append(cmd[1:])
            out = f"goodfence {version}\n" if cmd[1:] == ["--version"] else ""
            return subprocess.CompletedProcess(cmd, 0, out, "")
        return run

    # 0.14.0 passes the version gate and reaches the contract probes, which here refuse (rc 0).
    monkeypatch.setattr(upgrade, "_run_probe", fake("0.14.0"))
    ok, reason = upgrade.probe_native_pre_push_capability(binary)
    assert (ok, seen[0]) == (False, ["--version"]) and "unknown hook subcommand probe" in reason, reason
    assert len(seen) == 2
    # A different major version never reaches the contract probes.
    seen.clear()
    monkeypatch.setattr(upgrade, "_run_probe", fake("1.0.0"))
    ok, reason = upgrade.probe_native_pre_push_capability(binary)
    assert not ok and "native build at or above 0.13.0" in reason and seen == [["--version"]]


def test_carbon_f4_forged_gitdir_and_sibling_worktree_hardening(tmp_path, upgrade, monkeypatch):
    monkeypatch.setattr(upgrade, "probe_native_pre_push_capability", lambda *a, **kw: (True, "ok"))
    binary = tmp_path / "native"
    binary.write_bytes(b"\x7fELF" + b"0" * 64)
    binary.chmod(0o755)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()

    # Carbon F4: evil checkout e points .git -> ../v/.git (victim is local + goodfence/1)
    victim = tmp_path / "v"
    evil = tmp_path / "e"
    subprocess.run(["git", "init", "-q", str(victim)], check=True)
    (victim / ".goodfence").mkdir()
    (victim / ".goodfence/config.toml").write_text('schema=1\nmode="local"\n')
    (victim / ".goodfence/baseline.toml").write_text('schema=1\ndetector="goodfence/1"\n')
    (evil / ".goodfence").mkdir(parents=True)
    (evil / ".git").write_text("gitdir: ../v/.git\n")
    (evil / ".goodfence/config.toml").write_text('schema=1\nmode="team"\n')
    (evil / ".goodfence/baseline.toml").write_text('schema=1\ndetector="goodfence/2"\n')
    with pytest.raises(ValueError):
        upgrade.migrate_managed_pre_push_hook(evil, binary, digest)
    assert not (victim / ".git/hooks/pre-push").exists()

    # Normal linked worktree (negative control) migrates cleanly when both primary and linked are team + goodfence/2
    (victim / ".goodfence/config.toml").write_text('schema=1\nmode="team"\n')
    (victim / ".goodfence/baseline.toml").write_text('schema=1\ndetector="goodfence/2"\n')
    linked = tmp_path / "wt"
    wt_gitdir = _make_linked_worktree(victim, linked, "wt1")
    (linked / ".goodfence").mkdir()
    (linked / ".goodfence/config.toml").write_text('schema=1\nmode="team"\n')
    (linked / ".goodfence/baseline.toml").write_text('schema=1\ndetector="goodfence/2"\n')
    res = upgrade.migrate_managed_pre_push_hook(linked, binary, digest)
    assert res.action == "installed"

    # Oversized pointer file (> 4 KB) or symlinked gitdir refused
    (wt_gitdir / "commondir").write_text("../..\n" + " " * 5000)
    with pytest.raises(ValueError):
        upgrade.migrate_managed_pre_push_hook(linked, binary, digest)
    (wt_gitdir / "commondir").write_text("../..\n")

    # Sibling checkout with mode="local" refuses even when invoked from team worktree
    (victim / ".goodfence/config.toml").write_text('schema=1\nmode="local"\n')
    with pytest.raises(ValueError, match="local"):
        upgrade.migrate_managed_pre_push_hook(linked, binary, digest)


def test_doctor_warns_on_env_core_hooks_path_and_attach_uses_dash_b(target, monkeypatch, tmp_path):
    from goodfence.agent.doctor import run_doctor

    repo, _, migrate = target
    assert migrate().action == "installed"
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.hooksPath")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", str(tmp_path / "elsewhere"))
    hooks_row = next(row for row in run_doctor(repo=repo)[0] if row[1].startswith("hooks:"))
    assert hooks_row[0] == "WARN" and "core.hooksPath" in hooks_row[1]

    # HYG-1: attach probes pass -B so no .pyc is written
    seen_cmds = []
    real_run = attach.run_bounded

    def spy(cmd, **kw):
        seen_cmds.append(list(cmd))
        return real_run(cmd, **kw)

    monkeypatch.setattr(attach, "run_bounded", spy)
    monkeypatch.delenv("GIT_CONFIG_COUNT", raising=False)
    monkeypatch.delenv("GIT_CONFIG_KEY_0", raising=False)
    monkeypatch.delenv("GIT_CONFIG_VALUE_0", raising=False)
    attach._install_pre_push_hook(repo, validate_git_admin_paths(repo))
    assert seen_cmds and all("-B" in cmd for cmd in seen_cmds), seen_cmds
