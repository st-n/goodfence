"""Git executable custody and repository discovery boundaries."""

import os
from pathlib import Path

import pytest

from goodfence import git_io, lease_git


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

