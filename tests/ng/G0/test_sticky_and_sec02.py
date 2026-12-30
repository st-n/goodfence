"""Git executable custody, repository discovery boundaries and a Stop on the target itself."""

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from goodfence import git_io, lease_git
from tests._kit import git_commit_all, git_run, stop_team_repo


@pytest.mark.parametrize("writable", ["program", "directory", "ancestor"])
def test_group_write_disqualifies_git(tmp_path, monkeypatch, writable):
    shared = tmp_path / "shared"
    candidate = shared / "bin"
    fallback = tmp_path / "trusted"
    for folder in (candidate, fallback):
        folder.mkdir(parents=True)
        folder.chmod(0o755)
        (folder / "git").touch()
        (folder / "git").chmod(0o755)
    shared.chmod(0o755)
    path = os.pathsep.join(map(str, [candidate, fallback]))
    monkeypatch.setenv("PATH", path)
    for lookup in (lambda: git_io._pinned_git(path, ()), lambda: lease_git._pinned_git(())):
        assert Path(lookup()) == candidate / "git"
    {"program": candidate / "git", "directory": candidate, "ancestor": shared}[writable].chmod(0o775)
    assert git_io._pinned_git(path, ()) == lease_git._pinned_git(()) == str(fallback / "git")


def test_sticky_ceiling_and_broken_inner_marker(tmp_path, monkeypatch):
    from goodfence import cache_store
    from goodfence.agent import safeio
    from goodfence.source_io import git_ceiling

    shared = tmp_path / "shared"
    inner = shared / "inner"
    inner.mkdir(parents=True, mode=0o700)
    shared.chmod(0o1777)
    (shared / ".git").write_text("broken")
    assert git_ceiling(str(inner)) == {"GIT_CEILING_DIRECTORIES": str(shared)}
    assert git_io.discover_git_toplevel(inner) == (None, None)
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(inner / "state"))
    assert safeio.ensure_state_dir() == inner / "state"
    cache = inner / "state/cache/blobs"
    os.close(cache_store._open_root(cache, True))
    (inner / ".git").mkdir()
    assert git_io.discover_git_toplevel(inner)[1]
    with pytest.raises(safeio.UnsafePathError):
        safeio.ensure_state_dir()
    with pytest.raises(ValueError):
        cache_store._open_root(cache, False)


def test_sticky_subdir_in_failing_repo_blocks_stop_and_planted_sticky_ignored(tmp_path, monkeypatch):
    from goodfence.agent import hook
    from goodfence.baseline import write_init_files
    from goodfence.config import CONFIG_REL, format_config
    from tests._kit import git_commit_all, git_init_and_commit

    monkeypatch.setenv("GOODFENCE_NO_LOCAL_METRICS", "1")
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(tmp_path / "state"))

    repo = tmp_path / "repo"
    git_init_and_commit(repo, {CONFIG_REL: format_config(mode="team", target="main"), "code.py": "a = 1\n"})
    write_init_files(repo, [], {}, {})
    git_commit_all(repo, "team authority")
    (repo / "code.py").write_text("a = 1  # noqa: F401\n")

    normal = repo / "normal"
    normal.mkdir(mode=0o755)
    assert hook.run_hook_stop(repo=normal, payload={}) == 2

    sticky = repo / "sticky"
    sticky.mkdir()
    sticky.chmod(0o1777)
    deep = sticky / "deep"
    deep.mkdir(mode=0o755)
    for probe in (sticky, deep):
        top, err = git_io.discover_git_toplevel(probe)
        assert top is None and err
        assert hook.run_hook_stop(repo=probe, payload={}) == 2

    # Sticky parent outside any repo with its own planted .git is still ignored.
    planted = tmp_path / "planted"
    inner = planted / "inner"
    inner.mkdir(parents=True, mode=0o700)
    planted.chmod(0o1777)
    (planted / ".git").mkdir()
    for probe in (planted, inner):
        assert git_io.discover_git_toplevel(probe) == (None, None)
        assert hook.run_hook_stop(repo=probe, payload={}) == 0


def test_nested_sticky_outer_planted_git_ignored_and_repo_above_still_blocks(tmp_path, monkeypatch):
    from goodfence.agent import hook
    from goodfence.baseline import write_init_files
    from goodfence.config import CONFIG_REL, format_config
    from tests._kit import git_commit_all, git_init_and_commit

    monkeypatch.setenv("GOODFENCE_NO_LOCAL_METRICS", "1")
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(tmp_path / "state"))

    # Outer sticky ancestor with a planted .git above an inner sticky dir:
    # exercises `if not sticky_temp(info)` in `_after_sticky_boundary`.
    outer = tmp_path / "outer_sticky"
    inner = outer / "inner_sticky"
    work = inner / "work"
    work.mkdir(parents=True, mode=0o755)
    outer.chmod(0o1777)
    inner.chmod(0o1777)
    (outer / ".git").mkdir()
    for probe in (work, inner):
        assert git_io.discover_git_toplevel(probe) == (None, None)
        assert hook.run_hook_stop(repo=probe, payload={}) == 0

    # A real non-sticky failing repo ABOVE both sticky dirs still blocks Stop.
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {CONFIG_REL: format_config(mode="team", target="main"), "code.py": "a = 1\n"})
    write_init_files(repo, [], {}, {})
    git_commit_all(repo, "team authority")
    (repo / "code.py").write_text("a = 1  # noqa: F401\n")
    r_outer = repo / "outer_sticky"
    r_inner = r_outer / "inner_sticky"
    r_work = r_inner / "work"
    r_work.mkdir(parents=True, mode=0o755)
    r_outer.chmod(0o1777)
    r_inner.chmod(0o1777)
    (r_outer / ".git").mkdir()
    top, err = git_io.discover_git_toplevel(r_work)
    assert top is None and err
    assert hook.run_hook_stop(repo=r_work, payload={}) == 2


def test_sticky_repo_root_and_linked_worktree_block_stop_while_planted_stay_ignored(tmp_path, monkeypatch):
    from goodfence.agent import hook
    from goodfence.baseline import write_init_files
    from goodfence.config import CONFIG_REL, format_config
    from tests._kit import git_commit_all, git_init_and_commit, git_run

    monkeypatch.setenv("GOODFENCE_NO_LOCAL_METRICS", "1")
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(tmp_path / "state"))

    repo = tmp_path / "repo"
    git_init_and_commit(repo, {CONFIG_REL: format_config(mode="team", target="main"), "code.py": "a = 1\n"})
    write_init_files(repo, [], {}, {})
    git_commit_all(repo, "team authority")
    (repo / "code.py").write_text("a = 1  # noqa: F401\n")
    sub = repo / "sub"
    sub.mkdir(mode=0o755)
    assert hook.run_hook_stop(repo=repo, payload={}) == 2
    assert hook.run_hook_stop(repo=sub, payload={}) == 2

    # Making the repository root itself sticky world-writable must still block Stop.
    repo.chmod(0o1777)
    for probe in (repo, sub):
        top, err = git_io.discover_git_toplevel(probe)
        assert top is None and err
        assert hook.run_hook_stop(repo=probe, payload={}) == 2

    # A sticky linked worktree (.git file with gitdir: pointer) must also block Stop.
    repo.chmod(0o755)
    wt = tmp_path / "wt"
    git_run(repo, "worktree", "add", "-q", str(wt))
    (wt / "code.py").write_text("a = 1  # noqa: F401\n")
    wt_sub = wt / "sub"
    wt_sub.mkdir(mode=0o755)
    assert hook.run_hook_stop(repo=wt, payload={}) == 2
    wt.chmod(0o1777)
    for probe in (wt, wt_sub):
        top, err = git_io.discover_git_toplevel(probe)
        assert top is None and err
        assert hook.run_hook_stop(repo=probe, payload={}) == 2

    # Empty, malformed, or dangling planted .git markers in a sticky directory stay ignored.
    planted = tmp_path / "planted"
    (planted / "inner").mkdir(parents=True, mode=0o700)
    (planted / ".git").mkdir()
    planted.chmod(0o1777)
    broken = tmp_path / "broken"
    broken.mkdir(mode=0o700)
    (broken / ".git").write_text("not-a-gitdir")
    broken.chmod(0o1777)
    dangling = tmp_path / "dangling"
    dangling.mkdir(mode=0o700)
    (dangling / ".git").write_text("gitdir: /nonexistent/worktree\n")
    dangling.chmod(0o1777)
    for probe in (planted, planted / "inner", broken, dangling):
        assert git_io.discover_git_toplevel(probe) == (None, None)
        assert hook.run_hook_stop(repo=probe, payload={}) == 0

    # A foreign-owned real .git marker inside a sticky directory is ignored.
    real_uid = os.geteuid()
    if real_uid != 0:
        repo.chmod(0o1777)
        monkeypatch.setattr(os, "geteuid", lambda: real_uid + 1)
        assert git_io.discover_git_toplevel(repo) == (None, None)
        assert git_io.discover_git_toplevel(sub) == (None, None)


@pytest.mark.parametrize("host", ["claude", "claude-code", "codex", "antigravity", None])
def test_stop_says_that_nothing_was_compared(tmp_path, shared_native_cli, host):
    """A clean answer for work that is its own target looks like a pass. The user reads the line in the app, a held agent too."""
    line = "[NOT COMPARED] %s: the target is HEAD itself"
    nothing, changes = line % "nothing was compared", line % "commits on this branch are not compared, only changes since the last commit"
    repo = stop_team_repo(tmp_path / "repo")
    env = {**os.environ, "GOODFENCE_STATE_DIR": str(tmp_path / "state"), "GOODFENCE_NO_LOCAL_METRICS": "1"}

    def stop():
        payload = json.dumps({"session_id": "s", "conversationId": "s", "cwd": str(repo)})
        done = subprocess.run([shared_native_cli, "hook", "stop", *(["--host", host] if host else [])], cwd=repo, input=payload, text=True,
                              capture_output=True, env=env, timeout=60)
        return done.returncode, json.loads(done.stdout) if host and done.stdout else {}, done.stderr

    message = {"systemMessage": f"goodfence: {nothing}"} if host in ("claude", "claude-code", "codex") else {}
    assert stop() == (0, message, f"goodfence stop hook: {nothing}\n")
    (repo / "test_a.py").write_text("import pytest\n@pytest.mark.skip\ndef test_a():\n    assert f(1) == 1\n")
    rc, record, log = stop()
    assert rc == (0 if host else 2) and changes in log and "goodfence-test-skip-added" in log, log
    assert not host or (changes in record["reason"] and "decision" in record), record
    git_run(repo, "switch", "-qc", "topic")
    (repo / "test_a.py").write_text("def test_a():\n    assert f(1) == 1\n")
    git_commit_all(repo, "own commit")
    assert stop() == (0, {}, "")


def test_stop_is_silent_in_the_app_if_the_remote_has_everything(tmp_path, shared_native_cli):
    """After a push or in a fresh clone nothing is left to compare."""
    repo = stop_team_repo(tmp_path / "repo")
    config = repo / ".goodfence/config.toml"
    config.write_text(config.read_text().replace('target = "main"', 'target = "origin/main"'))
    git_commit_all(repo, "remote target")
    git_run(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    env = {**os.environ, "GOODFENCE_STATE_DIR": str(tmp_path / "state"), "GOODFENCE_NO_LOCAL_METRICS": "1"}
    done = subprocess.run([shared_native_cli, "hook", "stop", "--host", "claude-code"], cwd=repo, input="{}", text=True, capture_output=True, env=env, timeout=60)
    assert (done.returncode, done.stdout) == (0, "") and "[NOT COMPARED]" in done.stderr, done


_SKIP = "import pytest\n@pytest.mark.skip\ndef test_z():\n    assert len('z') == 1\n"


@pytest.fixture
def gated(tmp_path, shared_native_cli):
    """A repository with a team policy, and a runner for the program."""
    from goodfence.cli import main
    from tests._kit import git_commit_all, git_init_and_commit, git_run

    env = {"PATH": os.defpath, "HOME": str(tmp_path), "GOODFENCE_STATE_DIR": str(tmp_path / "state"),
           "GIT_CONFIG_GLOBAL": os.devnull, "GOODFENCE_NO_LOCAL_METRICS": "1"}
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"src/a.py": "x = 1\n", "test_a.py": "def test_a():\n    assert len('a') == 1\n"})
    git_run(repo, "remote", "add", "origin", "../origin.git")
    git_run(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    assert main(["attach", str(repo), "--mode", "team", "--target", "origin/main"]) == 0
    git_commit_all(repo, "policy")
    git_run(repo, "update-ref", "refs/remotes/origin/main", "HEAD")

    def run(*argv):
        return subprocess.run([shared_native_cli, *argv], cwd=repo, env=env, input="{}", capture_output=True, text=True, timeout=60)

    return repo, run


def test_a_repository_inside_is_left_out_as_git_leaves_it_out(gated):
    from tests._kit import git_init_and_commit, git_run

    repo, run = gated
    lease = repo.parent / "lease/lease.toml"
    lease.parent.mkdir(mode=0o700)
    lease.write_text(f'schema = 1\nbase = "{git_run(repo, "rev-parse", "HEAD").stdout.strip()}"\nallow_globs = ["**"]\n')
    lease.chmod(0o600)
    leased = "lease-check", "--root", str(repo), "--lease", str(lease)
    assert run(*leased).returncode == 0
    git_init_and_commit(repo / "vendor-lib", {"y.py": "y = 1\n", "test_z.py": _SKIP})
    assert run(*leased).returncode != 0  # A lease must see every file, so it still refuses.
    git_init_and_commit(repo / "deep/er/lib", {"y.py": "y = 1\n"})
    git_run(repo, "worktree", "add", "-q", ".worktrees/topic", "-b", "topic")
    done = run("check")
    assert done.returncode == 1 and "goodfence-entry-unreadable vendor-lib" in done.stdout, done
    # Stop names what is left out. Another worktree of the repository has a Stop of its own.
    done = run("hook", "stop")
    assert done.returncode == 2 and "vendor-lib:1" in done.stderr and "deep/er/lib:1" in done.stderr, done
    assert ".worktrees" not in done.stderr
    for folder in ("vendor-lib", "deep"):
        shutil.rmtree(repo / folder)
    done = run("hook", "stop")
    assert done.returncode == 0, done

    # A `.git` that is no repository hides nothing, and neither does one inside a tracked folder.
    for folder, marker in (("fake", "ref: refs/heads/main\n"), ("src", None)):
        if marker is None:
            git_run(repo, "init", "-q", "src")
        else:
            (repo / folder / ".git").mkdir(parents=True)
            (repo / folder / ".git/HEAD").write_text(marker)
        (repo / folder / "test_z.py").write_text(_SKIP)
        for argv, code in ((["check"], 1), (["hook", "stop"], 2)):
            done = run(*argv)
            assert done.returncode == code and f"{folder}/test_z.py" in done.stdout + done.stderr, (folder, argv, done)
        (repo / folder / "test_z.py").unlink()


def test_a_folder_in_the_policy_folder_fails_in_the_pull_request(gated):
    from tests._kit import git_commit_all, git_run

    repo, run = gated
    commands = (["check", "--ci", "--target", "origin/main"], ["hook", "pre-push", "--head"], ["check"], ["hook", "stop"])
    git_run(repo, "switch", "-qc", "topic")
    notes = repo / ".goodfence/notes/deep/x.md"
    notes.parent.mkdir(parents=True)
    notes.write_text("x\n")
    git_commit_all(repo, "notes")
    for argv, code in zip(commands, (1, 1, 1, 2)):
        done = run(*argv)
        assert done.returncode == code and "goodfence-policy-alias" in done.stdout + done.stderr, (argv, done)
        assert ".goodfence/notes" in done.stdout + done.stderr or argv[:2] == ["hook", "pre-push"]

    # Already merged: the pull request that takes it out again must pass.
    git_run(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git_run(repo, "rm", "-rq", ".goodfence/notes")
    (repo / ".goodfence/notes.md").write_text("A file is no problem.\n")
    git_commit_all(repo, "take it out")
    for argv in commands:
        done = run(*argv)
        assert done.returncode == 0, (argv, done)
