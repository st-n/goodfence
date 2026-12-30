"""Regression coverage for Git authority, local publication, hooks, and the release gate."""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import tarfile
import subprocess
import sys
import threading
import time
import venv
import zipfile

import pytest

from goodfence import cli, cli_full, git_io
from goodfence.agent import attach, doctor, hook, safeio, skills
from goodfence.agent.launch import run_bounded
from goodfence.baseline import BASELINE_REL, write_init_files
from goodfence.config import CONFIG_REL, format_config
from goodfence.policy import pin_file_path, verify_local_policy_pin, write_local_policy_pin
from goodfence.sarif import build_sarif_log, compute_fingerprint, safe_display_text
from tests._kit import chunked_resaver, git_commit_all, git_init_and_commit, git_run, observe_resave_scan, run_check_json

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    path = tmp_path / "repo"
    git_init_and_commit(path, {"pkg/sample.py": "def sample():\n    return 1\n"})
    return path


def test_git_launch_contract(repo, tmp_path, monkeypatch):
    gitconfig = tmp_path / "xdg" / "git" / "config"
    gitconfig.parent.mkdir(parents=True)
    ignores = tmp_path / "global-ignore"
    ignores.write_text("skip.py\n")
    gitconfig.write_text(f"[safe]\n    directory = *\n[core]\n    hooksPath = custom-hooks\n    excludesFile = {ignores}\n")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(gitconfig.parent.parent))
    oid, err = git_io.resolve_commit(repo, "HEAD")
    assert oid and err is None
    git_dir = repo / ".git"
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "unrelated"))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "9")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "unrelated-config"))
    children = []
    original = git_io.run_bounded

    def record(command, *, env, **kwargs):
        children.append((command, dict(env)))
        # Git's test switch simulates the foreign UID check on a runner with one UID.
        if "--show-toplevel" in command:
            env = dict(env, GIT_TEST_ASSUME_DIFFERENT_OWNER="1")
        return original(command, env=env, **kwargs)

    monkeypatch.setattr(git_io, "run_bounded", record)
    assert git_io.resolve_git_toplevel(repo) == repo.resolve()
    assert git_io.run_git(repo, ["rev-parse", "HEAD"])[1] == oid + "\n"
    assert git_io.run_git_bytes(repo, ["rev-parse", "HEAD"])[1] == oid.encode() + b"\n"
    entry = git_io.list_tree_entries_raw(repo, oid)[0][b"pkg/sample.py"]
    assert git_io.peek_blob_prefix(repo, entry[2], 3) == (b"def", None)
    assert git_io.git_diff_literal_patch(repo, oid, oid, [b"pkg/sample.py"]) == (b"", None)
    (repo / "skip.py").write_text("x = 1\n")
    assert "skip.py" not in git_io.walk_repo_files(repo, frozenset({".py"}))

    monkeypatch.delenv("GIT_DIR")
    monkeypatch.delenv("GIT_CONFIG_COUNT")
    assert attach.run_attach_cli(repo=repo, target="main", pre_push=True) == 0
    assert not (git_dir / "hooks" / "pre-push").exists()
    assert any("custom core.hooksPath=" in row for _, row in doctor.run_doctor(repo=repo)[0])
    seen = set()
    for cmd, env in children:
        assert Path(cmd[0]).is_absolute() and not Path(cmd[0]).is_relative_to(repo)
        assert "--no-optional-locks" in cmd and "core.fsmonitor=false" in cmd and "core.pager=cat" in cmd
        assert "GIT_DIR" not in env and "GIT_CONFIG_COUNT" not in env
        if "GIT_CONFIG_NOSYSTEM" not in env:
            if "--get-all" in cmd:
                assert cmd[cmd.index("-C") + 1] == "/"
            assert "GIT_CONFIG_GLOBAL" not in env and "core.hooksPath=/dev/null" not in cmd
            assert any(arg in cmd for arg in ("safe.directory", "core.excludesFile", "--git-path", "core.hooksPath"))
            continue
        assert "--no-replace-objects" in cmd
        for name, value in {
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_ALLOW_PROTOCOL": "",
            "GIT_GRAFT_FILE": "/dev/null", "GIT_ATTR_NOSYSTEM": "1",
        }.items():
            assert env[name] == value
        assert {"core.hooksPath=/dev/null", "protocol.allow=never", "diff.external="} <= set(cmd)
        if "--version" not in cmd:
            assert f"safe.directory={repo.resolve()}" in cmd and "safe.directory=*" not in cmd
        seen.update(cmd)
    assert {"--literal-pathspecs", "cat-file", "--show-toplevel", "--others"} <= seen


def test_git_lookup_prefers_trusted_path(repo, tmp_path):
    trusted = tmp_path / "trusted"
    writable = tmp_path / "writable"
    nested = repo / "bin"
    exe = shutil.which("git")
    assert exe
    for directory in (trusted, writable, nested):
        directory.mkdir()
        shutil.copyfile(exe, directory / "git")
        (directory / "git").chmod(0o755)
    writable.chmod(0o777)
    path = os.pathsep.join(("relative", str(nested), str(writable), str(trusted), os.defpath))
    assert git_io._pinned_git(path, (repo.resolve(),)) == str(trusted.resolve() / "git")


@pytest.mark.parametrize("layout", ["direct", "directory-link", "executable-link"])
@pytest.mark.parametrize("parent_mode", [0o777, 0o1777])
def test_git_lookup_checks_ancestors(repo, tmp_path, layout, parent_mode):
    writable = tmp_path / "shared"
    real_bin = writable / "local" / "bin" if layout != "directory-link" else tmp_path / "real" / "bin"
    real_bin.mkdir(parents=True)
    writable.mkdir(exist_ok=True)
    writable.chmod(parent_mode)
    real_bin.chmod(0o755)
    (real_bin / "git").write_text("#!/bin/sh\nexit 0\n")
    (real_bin / "git").chmod(0o755)
    entry = real_bin
    if layout == "directory-link":
        entry = writable / "linked-bin"
        entry.symlink_to(real_bin, target_is_directory=True)
    elif layout == "executable-link":
        entry = tmp_path / "bin"
        entry.mkdir()
        (entry / "git").symlink_to(real_bin / "git")
    fallback = tmp_path / "fallback"
    fallback.mkdir()
    shutil.copy2(real_bin / "git", fallback / "git")
    forbidden = (repo.resolve(),)
    expected_dir = real_bin if parent_mode & 0o1000 else fallback
    assert git_io._pinned_git(os.pathsep.join(map(str, (entry, fallback))), forbidden) == str(expected_dir.resolve() / "git")


def test_git_authority(repo, tmp_path, monkeypatch):
    other = tmp_path / "other"
    git_init_and_commit(other, {"different.py": "other = True\n"})
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    oid, _ = git_io.resolve_commit(repo, "HEAD")
    monkeypatch.delenv("GIT_DIR")
    (repo / "pkg/sample.py").write_text("different = True\n")
    git_commit_all(repo, "second")
    replacement, _ = git_io.resolve_commit(repo, "HEAD")
    assert oid and replacement
    git_run(repo, "replace", oid, replacement)
    assert git_io.read_git_file(repo, oid, "pkg/sample.py") == ("def sample():\n    return 1\n", None)
    git_run(repo, "config", "remote.offline.promisor", "true")
    git_run(repo, "config", "remote.offline.url", str(other))
    missing, err = git_io.read_blobs_batch(repo, ["a" * len(oid)])
    assert missing == {} and err


def test_lfs_drivers_neutralized(repo, monkeypatch):
    (repo / ".gitattributes").write_text("*.bin filter=lfs merge=lfs\n")
    asset = repo / "asset.bin"
    asset.write_bytes(b"original\n")
    git_commit_all(repo, "asset")
    base, _ = git_io.resolve_commit(repo, "HEAD")
    git_run(repo, "checkout", "-b", "candidate")
    asset.write_bytes(b"candidate\n")
    git_commit_all(repo, "candidate")
    git_run(repo, "checkout", "main")
    asset.write_bytes(b"target\n")
    git_commit_all(repo, "target")
    tip, _ = git_io.resolve_commit(repo, "HEAD")
    assert base and tip
    git_run(repo, "config", "--local", "extensions.worktreeConfig", "true")
    git_run(repo, "config", "--worktree", "filter.lfs.clean", "false")
    git_run(repo, "config", "--worktree", "filter.lfs.required", "true")
    git_run(repo, "config", "merge.lfs.driver", "true")
    captured = []
    launch = git_io.run_bounded

    def record(cmd, **kwargs):
        env = kwargs["env"]
        overrides = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"] for i in range(int(env.get("GIT_CONFIG_COUNT", 0)))}
        captured.append((cmd, overrides))
        return launch(cmd, **kwargs)

    monkeypatch.setattr(git_io, "run_bounded", record)
    asset.write_bytes(b"dirty\n")
    assert "merge.driver" in git_io.git_added_lines_by_file(repo, tip)[1]
    assert "merge.driver" in git_io.compute_prospective_merge_tree(repo, tip, "candidate")[1]
    assert not captured
    git_run(repo, "config", "--unset", "merge.lfs.driver")
    assert git_io.git_added_lines_by_file(repo, tip)[0]["asset.bin"] == [(1, "dirty")]
    proposed, error = git_io.compute_prospective_merge_tree(repo, tip, "candidate")
    assert proposed is None and error and "merge conflict" in error
    for action in ("diff", "merge-tree"):
        cmd, overrides = next(pair for pair in captured if action in pair[0])
        assert set(cmd) >= {"merge.default=", "merge.renormalize=false"}
        assert overrides == {"filter.lfs.clean": "", "filter.lfs.smudge": "",
                             "filter.lfs.process": "", "filter.lfs.required": "false"}


@pytest.mark.parametrize("out,valid", [("a" * 40 + "\n", True), ("b" * 64 + "\n", True),
                                      ("c" * 41 + "\n", False), ("d" * 40 + "\nextra\n", False)])
def test_ref_snapshot(repo, out, valid, monkeypatch):
    calls = []

    def resolve(_repo, args, **kwargs):
        calls.append(args)
        return 0, out.encode(), b""

    monkeypatch.setattr(git_io, "run_git_bytes", resolve)
    with git_io.git_revision_snapshot():
        first = git_io.resolve_commit(repo, "HEAD")
        assert first == git_io.resolve_commit(repo, "HEAD")
    assert calls == [["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"]]
    assert (first[0] is not None) == valid


def test_option_shaped_target_refused(repo, capsys):
    assert cli.main(["check", "--ci", "--root", str(repo), "--target=--independent"]) == 2
    assert "ERROR" in capsys.readouterr().err


@pytest.mark.parametrize("bad", [b"worktree /fake\0", b"worktree /fake\0\0", b""])
def test_discovery(tmp_path, bad, monkeypatch):
    repo = tmp_path / " repo\nwith spaces "
    git_init_and_commit(repo, {"code.py": "value = 1\n"})
    paths, err = git_io.resolve_git_worktree_paths(repo)
    assert paths[0] == repo.resolve() and err is None
    original = git_io.run_git_bytes

    def read(path, args, **kwargs):
        if args[:2] == ["worktree", "list"]:
            return 0, bad, b""
        if args == ["rev-parse", "--is-shallow-repository"]:
            return 0, b"unknown\n", b""
        return original(path, args, **kwargs)

    monkeypatch.setattr(git_io, "run_git_bytes", read)
    assert git_io.resolve_git_worktree_paths(repo)[1]
    assert git_io.shallow_status(repo)[1]
    assert attach.run_attach_cli(repo=repo, target="main") == 2
    assert not (repo / ".goodfence").exists()


def _commit_raw_paths(repo: Path, parent_oid: str, paths: list[bytes], body: bytes) -> str:
    git_cfg = ["git", "-c", "user.name=test", "-c", "user.email=test@example.com", "-C", str(repo)]
    blob_oid = subprocess.run(
        [*git_cfg, "hash-object", "-w", "--stdin"], input=body, capture_output=True, check=True
    ).stdout.decode().strip()
    pkg_entries = b"".join(
        b"100644 blob " + blob_oid.encode() + b"\t" + p.removeprefix(b"pkg/") + b"\0" for p in paths
    )
    pkg_tree = subprocess.run(
        [*git_cfg, "mktree", "-z"], input=pkg_entries, capture_output=True, check=True
    ).stdout.decode().strip()
    root_tree = subprocess.run(
        [*git_cfg, "mktree", "-z"],
        input=b"040000 tree " + pkg_tree.encode() + b"\tpkg\0",
        capture_output=True,
        check=True,
    ).stdout.decode().strip()
    return subprocess.run(
        [*git_cfg, "commit-tree", root_tree, "-p", parent_oid, "-m", "distinct paths"],
        capture_output=True,
        check=True,
    ).stdout.decode().strip()


def test_paths_and_limits(repo, monkeypatch):
    oid, _ = git_io.resolve_commit(repo, "HEAD")
    assert oid
    paths = [b"pkg/byte_\xfe.py", b"pkg/byte_\xff.py", b"pkg/byte_\\xff.py"]
    body = b"value = '\xff'\n"
    try:
        for path in paths:
            (repo / os.fsdecode(path)).write_bytes(body)
    except (OSError, UnicodeEncodeError) as exc:
        if isinstance(exc, OSError) and exc.errno not in (errno.EILSEQ, errno.EINVAL):
            raise
        head_rev = _commit_raw_paths(repo, oid, paths, body)
        added, err = git_io.git_added_lines_by_file(repo, oid, head_tree=head_rev)
    else:
        added, err = git_io.git_added_lines_by_file(repo, oid)
        git_commit_all(repo, "distinct paths")
        head_rev = "HEAD"
    assert err is None and set(added) == {os.fsdecode(p) for p in paths}
    assert all("�" in lines[0][1] for lines in added.values())
    blobs, err = git_io.walk_tree_files(repo, head_rev, frozenset({".py"}))
    assert not blobs and "nonportable Git path" in err
    portable = _commit_raw_paths(repo, oid, paths[:2], body)
    blobs, err = git_io.walk_tree_files(repo, portable, frozenset({".py"}))
    assert not err and set(blobs) >= {os.fsdecode(p) for p in paths[:2]}

    calls = []

    def oversized(_repo, args, **kw):
        calls.append(args)
        return 0, f"{oid} blob {128 * 1024**2 + 1}\n".encode(), b""

    monkeypatch.setattr(git_io, "_git", oversized)
    assert git_io.read_blobs_batch(repo, [oid])[1]
    assert calls == [["cat-file", "--batch-check"]]


def test_tree_entry_limit_names_cap(repo, monkeypatch):
    monkeypatch.setattr(git_io, "run_git_bytes", lambda *_: (0, b"x\0" * 100_001, b""))
    assert git_io.list_tree_entries_raw(repo, "HEAD") == ({}, "git ls-tree exceeds 100000 entries")


@pytest.mark.parametrize("kind", ["directory", "worktree", "tree"])
def test_policy_directory_exclusion_is_root_only(tmp_path, monkeypatch, kind):
    files = {".goodfence/private.py": "private = True\n", "web/.goodfence/x.py": "public = True\n"}
    if kind == "directory":
        monkeypatch.setattr(git_io, "discover_git_toplevel", lambda _: (None, None))
        for rel, body in {**files, "web/.git/admin.py": "private = True\n"}.items():
            path = tmp_path / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
    else:
        git_init_and_commit(tmp_path, files)
    expected = {"web/.goodfence/x.py": files["web/.goodfence/x.py"]}
    if kind == "tree":
        assert git_io.walk_tree_files(tmp_path, "HEAD", frozenset({".py"})) == (expected, None)
    else:
        assert git_io.walk_repo_files(tmp_path, frozenset({".py"})) == expected


@pytest.mark.parametrize("error", [errno.EACCES, errno.ENOENT, errno.ENOTDIR])
def test_directory_walk_handles_scan_errors(tmp_path, monkeypatch, error):
    blocked = tmp_path.resolve() / "blocked"
    blocked.mkdir()
    (tmp_path / "ok.py").write_text("x = 1\n")
    scandir = os.scandir

    def fail(path):
        if path == str(blocked):
            raise OSError(error, os.strerror(error), path)
        return scandir(path)

    monkeypatch.setattr(os, "scandir", fail)
    monkeypatch.setattr(git_io, "discover_git_toplevel", lambda _: (None, None))
    if error == errno.EACCES:
        with pytest.raises(ValueError, match="cannot read worktree source `blocked`:.*Permission denied"):
            git_io.walk_repo_files(tmp_path, frozenset({".py"}))
    else:
        assert git_io.walk_repo_files(tmp_path, frozenset({".py"})) == {"ok.py": "x = 1\n"}


def test_batch_streams_both_directions(repo):
    data = b"".join(f"sample {n}\n".encode() for n in range(2300))
    paths = []
    for index, line in enumerate(data.splitlines(keepends=True)):
        name = f"sample{index}"
        (repo / name).write_bytes(line)
        paths.append(name)
    result = subprocess.run(["git", "-C", str(repo), "hash-object", "-w", "--stdin-paths"],
                            input=("\n".join(paths) + "\n").encode(), capture_output=True, check=True)
    oids = result.stdout.decode().splitlines()
    assert len(result.stdout) > 65536
    blobs, err = git_io.read_blobs_batch(repo, oids)
    assert err is None and len(blobs) == len(oids)
    assert b"".join(blobs[oid] for oid in oids) == data


def test_git_diff_with_truncated_crlf_warnings_still_returns_added_lines(tmp_path):
    names = [f"{idx:03}-{'x' * 125}.py" for idx in range(400)]
    git_init_and_commit(tmp_path, {".gitattributes": "*.py text eol=crlf\n", **dict.fromkeys(names, "x = 1\n")})
    git_run(tmp_path, "config", "core.safecrlf", "warn")
    for name in names:
        (tmp_path / name).write_text("x = 2\n")
    rc, _, err = git_io.run_git_bytes(tmp_path, ["diff", "--no-ext-diff", "HEAD"])
    assert rc == 0 and b"LF will be replaced by CRLF" in err and err.endswith(b"\n... [stderr truncated]")
    added, error = git_io.git_added_lines_by_file(tmp_path, "HEAD")
    assert error is None and added == dict.fromkeys(names, [(1, "x = 2")])


def test_fd_custody(tmp_path, monkeypatch):
    parent, renamed, other = [tmp_path / p for p in ("parent", "renamed", "outside")]
    parent.mkdir(mode=0o775)
    other.mkdir()
    (other / "result").write_text("sentinel")
    replace = safeio._replace_at

    def swap(fd, name, data, mode):
        parent.rename(renamed)
        parent.symlink_to(other)
        replace(fd, name, data, mode)

    monkeypatch.setattr(safeio, "_replace_at", swap)
    safeio.safe_write_output_file(parent / "result", "updated")
    assert (renamed / "result").read_text() == "updated"
    assert (other / "result").read_text() == "sentinel"


@pytest.mark.parametrize("kind", ["fifo", "hardlink", "mode"])
def test_unsafe_locks_refused(repo, kind):
    locks = safeio.ensure_state_dir("locks", repo=repo)
    target = repo / "change.txt"
    name = hashlib.sha256(os.fsencode(f"repo:{target}")).hexdigest() + ".lock"
    lock = locks / name
    if kind == "fifo":
        os.mkfifo(lock, 0o600)
    else:
        lock.write_text("keep")
        lock.chmod(0o600 if kind == "hardlink" else 0o644)
        if kind == "hardlink":
            os.link(lock, locks / "alias")
    with pytest.raises(safeio.UnsafePathError):
        safeio.safe_rmw_repo_file(repo, target.name, lambda _: "updated")
    assert not target.exists()


@pytest.mark.parametrize("state", ["relative", "inside", "admin"])
def test_state_containment(repo, state, monkeypatch):
    base = {"relative": Path("relative-state"), "inside": repo / "stash", "admin": repo / ".git" / "stash"}[state]
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(base))
    with pytest.raises(safeio.UnsafePathError):
        safeio.ensure_state_dir("pins", repo=repo)
    assert not base.exists()


def test_pin_lookup_no_writes(repo, tmp_path, monkeypatch):
    moved = tmp_path / "separate.git"
    (repo / ".git").rename(moved)
    (repo / ".git").write_text(f"gitdir: {moved}\n")
    base = safeio.state_dir_path()
    pin = pin_file_path(repo)
    assert pin and not base.exists()
    assert verify_local_policy_pin(repo) and not base.exists()
    assert write_local_policy_pin(repo) == pin
    assert pin.stat().st_mode & 0o077 == 0
    snapshot = [(p, p.stat().st_mode, p.stat().st_mtime_ns) for p in (base, *base.rglob("*"))]
    assert verify_local_policy_pin(repo) == []
    assert [(p, p.stat().st_mode, p.stat().st_mtime_ns) for p, _, _ in snapshot] == snapshot


def test_attach_and_skill_preservation(repo, tmp_path):
    config = repo / CONFIG_REL
    config.parent.mkdir()
    config.write_text("schema = [\n")
    assert attach.run_attach_cli(repo=repo, target="main") == 2
    assert not (repo / BASELINE_REL).exists() and not (repo / ".git" / attach.MARKER_REL).exists()
    exact_config = format_config(target="main", mode="team").encode() + b"# custom setting\n"
    config.write_bytes(exact_config)
    assert attach.run_attach_cli(repo=repo, target="main") == 0
    assert config.read_bytes() == exact_config
    original = (repo / BASELINE_REL).read_bytes()
    with pytest.raises(FileExistsError):
        write_init_files(repo, [], {}, {})
    assert (repo / BASELINE_REL).read_bytes() == original

    home = tmp_path / "home"
    links = home / ".claude" / "skills"
    links.mkdir(parents=True)
    custom = tmp_path / "custom"
    custom.mkdir()
    (links / "goodfence").symlink_to(custom)
    actions = skills.install_skills(home_dir=home)
    assert any("unrelated entry preserved" in row for row in actions)
    assert (links / "goodfence").resolve() == custom
    assert not (home / ".claude" / "CLAUDE.md").exists()
    plain = tmp_path / "plain.md"
    plain.write_text("Skill\n")
    (custom / "SKILL.md").symlink_to(plain)
    with pytest.raises(OSError):
        skills.materialize_skill_dir(home, explicit_source=custom, dry_run=True)


def test_installed_hook(repo, tmp_path, monkeypatch):
    envdir = tmp_path / "persistent env"
    venv.EnvBuilder(with_pip=False).create(envdir)
    site_dir = next(envdir.glob("lib/python*/site-packages"))
    (site_dir / "goodfence.pth").write_text(str(ROOT / "src") + "\n")
    python = envdir / "bin" / "python"
    hook_file = repo / ".git" / "hooks" / "pre-push"
    hook_file.parent.mkdir(exist_ok=True)
    hook_file.write_text(attach.PRE_PUSH_HOOK_CONTENT)
    hook_file.chmod(0o755)
    monkeypatch.setattr(sys, "executable", str(python))
    assert attach.run_attach_cli(repo=repo, target="main", mode="team", pre_push=True) == 0
    assert hook_file.read_text().startswith("#!/bin/sh\n")
    shadow = tmp_path / "shadow"
    shadow.mkdir()
    (shadow / "goodfence.py").write_text("raise RuntimeError('shadow module')\n")
    child_env = dict(os.environ, PYTHONPATH=str(shadow), PATH=os.defpath)
    ran = subprocess.run([str(hook_file)], cwd=repo, env=child_env, capture_output=True, text=True, timeout=15)
    assert ran.returncode == 0 and not ran.stdout and not ran.stderr
    assert hook_file.read_bytes().endswith(b'hook pre-push "$@"\n')
    python.unlink()
    ran = subprocess.run([str(hook_file)], cwd=repo, env=child_env, capture_output=True, text=True, timeout=15)
    assert ran.returncode == 2 and "re-run goodfence attach" in ran.stderr


@pytest.mark.parametrize("source", ["regular", "devnull", "pipe", "closed"])
def test_hook_bounds_and_retry(repo, tmp_path, source):
    payload = tmp_path / "payload.json"
    payload.write_text('{"session_id":"vendor","stop_hook_active":false,"hook_event_name":"Stop","cwd":"/"}')
    assert attach.run_attach_cli(repo=repo, target="main", mode="team") == 0
    git_commit_all(repo, "bind team policy")
    cmd = [sys.executable, "-E", "-P", "-m", "goodfence", "hook", "stop", "--repo", str(repo)]
    if source == "pipe":
        proc = subprocess.run(cmd, input=payload.read_bytes(), capture_output=True, timeout=10)
    elif source == "closed":
        script = (
            "import os; from pathlib import Path; from goodfence.agent.hook import run_hook_stop; "
            f"os.close(0); raise SystemExit(run_hook_stop(repo=Path({str(repo)!r})))"
        )
        proc = subprocess.run([sys.executable, "-P", "-c", script], capture_output=True, timeout=10)
    else:
        with (payload if source == "regular" else Path(os.devnull)).open("rb") as stdin:
            proc = subprocess.run(cmd, stdin=stdin, capture_output=True, timeout=10)
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize("raw", ['{"stop_hook_active":"false"}', "[" * 5000, '{"n":' + "1" * 5000 + '}',
                                " " * (1024**2 + 1)])
def test_bad_stop_payload_always_blocks(repo, raw, capsys):
    assert attach.run_attach_cli(repo=repo, target="main", mode="team") == 0
    assert hook.run_hook_stop(repo=repo, raw_stdin=raw) == 2
    assert hook.run_hook_stop(repo=repo, raw_stdin=raw) == 2
    capsys.readouterr()
    assert hook.stop_transport("claude-code", repo=repo, raw_stdin=raw) == 0
    halt = json.loads(capsys.readouterr().out)
    assert halt["continue"] is False and "malformed hook JSON" in halt["stopReason"]


def test_stdin_missing_object_skips_fstat_and_other_errors_propagate(monkeypatch):
    fstat = os.fstat

    def error_on_stdin(fd):
        if fd == 0:
            raise OSError(errno.EACCES, "stdin refused")
        return fstat(fd)

    monkeypatch.setattr(os, "fstat", error_on_stdin)
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    with pytest.raises(PermissionError, match="stdin refused"):
        hook._read_stdin(float("inf"))
    monkeypatch.setattr(sys, "stdin", None)
    assert hook._read_stdin(float("inf")) == b""


def test_bounded_child_and_pre_push_discovery(repo, tmp_path):
    env = dict(os.environ)
    with pytest.raises(OSError, match="stdout exceeds"):
        run_bounded([sys.executable, "-c", "print('x' * 1024)"], cwd="/", env=env, stdout_limit=64)
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        run_bounded([sys.executable, "-c", "import time; time.sleep(10)"], cwd="/", env=env,
                    stdout_limit=64, timeout_s=0.1, process_group=True)
    assert time.monotonic() - start < 5
    assert hook.run_hook_pre_push(repo=repo) == 0
    broken = tmp_path / "error"
    broken.mkdir()
    (broken / ".git").write_text("not a gitfile\n")
    assert hook.run_hook_pre_push(repo=broken) == 2


@pytest.mark.parametrize(("size", "exit_code"), [(65536, 7), (1024**2, 0)])
def test_bounded_child_drains_stderr_and_preserves_status(size, exit_code):
    script = f"import sys; sys.stderr.buffer.write(b'x' * {size}); print('finished'); sys.exit({exit_code})"
    proc = run_bounded([sys.executable, "-c", script], cwd="/", env=os.environ, stdout_limit=64, timeout_s=5)
    marker = b"\n... [stderr truncated]" if size > 65536 else b""
    assert proc.stderr == b"x" * 65536 + marker
    assert proc.stdout == b"finished\n" and proc.returncode == exit_code


@pytest.mark.parametrize("escape", [False, True])
def test_bounded_child_kills_group_before_reaping_and_drains(tmp_path, monkeypatch, escape):
    helper_pid = tmp_path / "helper"
    has_waitid = hasattr(os, "waitid")
    spawn_helper = (
        f"child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], start_new_session={escape})\n"
        f"Path({str(helper_pid)!r}).write_text(str(child.pid))\n"
        if has_waitid else ""
    )
    script = f"""
import subprocess, sys
from pathlib import Path
{spawn_helper}sys.stdout.buffer.write(b'x' * (3 * 1024**2))
sys.stderr.buffer.write(b'done')
sys.exit(7)
"""
    reaped = []
    killpg = os.killpg

    def check_leader(pid, sig):
        try:
            if has_waitid:
                state = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                assert state is not None and state.si_pid == pid
            reaped.append(pid)
        finally:
            killpg(pid, sig)

    monkeypatch.setattr(os, "killpg", check_leader)
    try:
        proc = run_bounded([sys.executable, "-c", script], cwd="/", env=os.environ,
                           stdout_limit=4 * 1024**2, timeout_s=5, process_group=True)
        assert proc.stdout == b"x" * (3 * 1024**2) and proc.stderr == b"done"
        assert proc.returncode == 7
        if has_waitid:
            assert len(reaped) == 1
            with pytest.raises(ChildProcessError):
                os.waitpid(reaped[0], os.WNOHANG)
    finally:
        if escape and helper_pid.exists():
            killpg(int(helper_pid.read_text()), signal.SIGKILL)


@pytest.mark.parametrize("entrypoint", ["stop", "pre_push"])
@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP])
def test_signalled_hook_reaps_detached_checker(tmp_path, entrypoint, sig):
    ready = tmp_path / "checker"
    checker = (
        f"import os, time; from pathlib import Path; p = Path({str(ready)!r}); "
        "p.with_suffix('.tmp').write_text(str(os.getpid())); p.with_suffix('.tmp').rename(p); time.sleep(60)"
    )
    args = ", payload={}" if entrypoint == "stop" else ""
    script = f"""
import sys
from pathlib import Path
from goodfence.agent import hook, launch
hook.discover_git_toplevel = lambda root: (root, None)
hook._check_worktree_attachment = lambda root: (True, None, None)
launch.build_safe_cmd = lambda *a, **kw: [sys.executable, '-c', {checker!r}]
raise SystemExit(hook.run_hook_{entrypoint}(repo=Path({str(tmp_path)!r}){args}))
"""
    pid = None
    with subprocess.Popen([sys.executable, "-P", "-c", script], stderr=subprocess.PIPE) as parent:
        try:
            until = time.monotonic() + 5
            while not ready.exists():
                assert parent.poll() is None, parent.stderr.read()
                assert time.monotonic() < until, "checker never started"
                time.sleep(0.01)
            pid = int(ready.read_text())
            assert os.getpgid(pid) == pid
            parent.send_signal(sig)
            _, stderr = parent.communicate(timeout=5)
            assert parent.returncode == 128 + sig, stderr
            with pytest.raises(ProcessLookupError):
                os.kill(pid, 0)
            pid = None
        finally:
            if parent.poll() is None:
                parent.kill()
            if pid is not None:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def test_display_and_fatal_output(repo, tmp_path, capsys):
    path = "file_\udcfe_\ud800.py"
    text = "\x1b\x7f\x85\r\n\u202e\u2028" + path
    expected = r"\x1b\x7f\x85\r\n\u202e\u2028file_\xfe_\ud800.py"
    assert safe_display_text(text) == expected
    assert compute_fingerprint("rule", path) == hashlib.sha256(b"goodfence-fp/1\0rule\0file_\xfe_\xed\xa0\x80.py").hexdigest()
    notice = build_sarif_log(fatal_error=text)["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]
    assert notice["message"]["text"] == expected
    output = tmp_path / "report"
    output.write_text("stale")
    assert cli._emit_error(text, exit_code=2, output_path=output) == 2
    assert output.read_text() == f"ERROR: {expected}\n"
    link = tmp_path / "link"
    link.symlink_to(output)
    assert cli._emit_error("replacement", exit_code=2, output_path=link) == 2
    assert output.read_text() == f"ERROR: {expected}\n"
    assert "symlink" in capsys.readouterr().err
    assert cli._emit_error(text, exit_code=2, fmt="json") == 2
    assert json.loads(capsys.readouterr().out)["error"] == text


def test_release_pair_and_wiring(repo, built_dist, tmp_path, monkeypatch):
    wheel, sdist = built_dist
    verify = [sys.executable, "-I", "-S", str(ROOT / "scripts" / "verify_export.py")]
    command = [*verify, "--wheel", str(wheel), "--sdist", str(sdist)]
    assert subprocess.run(command, capture_output=True).returncode == 0
    wrong = tmp_path / "goodfence-9.9.9rc1.tar.gz"
    old_root, new_root = sdist.name[:-7], wrong.name[:-7]
    with tarfile.open(sdist, "r:gz") as original, tarfile.open(wrong, "w:gz") as updated:
        for entry in original:
            stream = original.extractfile(entry) if entry.isreg() else None
            if entry.name == f"{old_root}/PKG-INFO":
                assert stream is not None
                raw = stream.read().replace(f"Version: {old_root.removeprefix('goodfence-')}".encode(),
                                            b"Version: 9.9.9rc1", 1)
                entry.size = len(raw)
                stream = io.BytesIO(raw)
            elif entry.name == f"{old_root}/pyproject.toml":
                assert stream is not None
                raw = stream.read().replace(f'version = "{old_root.removeprefix("goodfence-")}"'.encode(),
                                            b'version = "9.9.9rc1"', 1)
                entry.size = len(raw)
                stream = io.BytesIO(raw)
            entry.name = entry.name.replace(old_root, new_root, 1)
            updated.addfile(entry, stream)
    assert subprocess.run([*verify, "--sdist", str(wrong)], capture_output=True).returncode == 0
    bad_pair = subprocess.run([*command[:-1], str(wrong)], capture_output=True, text=True)
    assert bad_pair.returncode == 1 and "wheel and sdist versions differ" in bad_pair.stderr
    malformed = tmp_path / "goodfence-release\x1b.whl"
    shutil.copyfile(wheel, malformed)
    rejected = subprocess.run([*verify, "--wheel", str(malformed)], capture_output=True, text=True)
    assert rejected.returncode == 1 and "\x1b" not in rejected.stderr and r"\x1b" in rejected.stderr
    duplicate = tmp_path / wheel.name
    with zipfile.ZipFile(wheel) as original, zipfile.ZipFile(duplicate, "w") as updated:
        for entry in original.infolist():
            raw = original.read(entry)
            if entry.filename.endswith(".dist-info/METADATA"):
                raw = b"Name: goodfence\n" + raw
            updated.writestr(entry.filename, raw)
    rejected = subprocess.run([*verify, "--wheel", str(duplicate)], capture_output=True, text=True)
    assert rejected.returncode == 1 and "must each appear once" in rejected.stderr

    captured = {}

    def review(_root, **kwargs):
        captured.update(kwargs)
        return 0

    monkeypatch.setattr(cli_full, "run_review_cli", review)
    assert cli.main(["review", "--root", str(repo), "--include-context", "--dry-run"]) == 0
    assert captured["include_context"] is True
    assert cli.main(["review", "--root", str(repo), "--dry-run"]) == 0
    assert captured["include_context"] is False
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    # Action pins, job permissions and run-body hygiene are linted in tests/test_release_supply_chain.py.
    uv_builds = re.findall(r"uv build[^\n]*", workflow)
    constrained_builds = re.findall(r"uv build .*--build-constraints \S+/build-constraints\.txt --require-hashes", workflow)
    assert len(uv_builds) >= 2 and len(constrained_builds) == len(uv_builds)
    assert workflow.count("nullglob dotglob") == 2 and workflow.count("--no-create-gitignore") == len(uv_builds)
    block = workflow.split("      - name: Validate candidate artifact directory", 1)[1].split("      - name:", 1)[0]
    script = "\n".join(line.removeprefix("          ") for line in block.split("run: |\n", 1)[1].splitlines())
    dist = tmp_path / "dist"
    dist.mkdir()
    for artifact in (wheel, sdist):
        (dist / artifact.name).touch()
    assert subprocess.run(["bash", "-c", script], cwd=tmp_path, capture_output=True).returncode == 0
    (dist / ".extra").touch()
    assert subprocess.run(["bash", "-c", script], cwd=tmp_path, capture_output=True).returncode == 1


def test_mount_boundary_and_redirected_toplevel(repo, tmp_path, monkeypatch):
    repo = repo.resolve()
    probe = repo / "mount"
    probe.mkdir()
    real_stat = Path.stat

    def different_device(path, **kwargs):
        st = real_stat(path, **kwargs)
        if path == probe:
            fields = list(st)
            fields[2] += 1
            return os.stat_result(fields)
        return st

    with monkeypatch.context() as patch:
        patch.setattr(Path, "stat", different_device)
        assert git_io.discover_git_toplevel(probe) == (None, None)

    other = tmp_path / "other"
    other.mkdir()
    git_path = git_io._git_path

    def redirect(path, args, **kwargs):
        if args == ["--show-toplevel"]:
            return other, None
        return git_path(path, args, **kwargs)

    monkeypatch.setattr(git_io, "_git_path", redirect)
    assert attach.run_attach_cli(repo=repo, target="main") == 2
    assert not (repo / ".goodfence").exists()
    assert not (other / ".goodfence").exists()


def test_cli_attach_and_stop_from_relative_repo(repo):
    command = [sys.executable, "-m", "goodfence"]
    attached = subprocess.run([*command, "attach", "--target", "main"], cwd=repo, capture_output=True, text=True)
    assert attached.returncode == 0, attached.stderr
    (repo / "large.py").write_text("x = 1\n" * 6000)
    stopped = subprocess.run([*command, "hook", "stop", "--repo", "."], cwd=repo, capture_output=True,
                             text=True, input='{"stop_hook_active":false}')
    assert stopped.returncode == 2 and "HARD FAIL" in stopped.stderr, stopped.stderr


def test_unusable_git_file_listing_fails_report_and_check(repo, capsys, monkeypatch):
    assert cli.main(["attach", str(repo), "--target", "main"]) == 0
    (Path.home() / ".gitconfig").write_text("[core]\n    excludesFile = ~goodfence-no-such-user/ignore\n")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(Path.home() / ".config"))
    capsys.readouterr()
    for command in ("report", "check"):
        assert cli.main([command, "--root", str(repo)]) == 2
        captured = capsys.readouterr()
        assert "goodfence-no-such-user/ignore" in captured.err and not captured.out


def test_repeated_checks_during_torn_saves_never_pass(repo, capsys, monkeypatch):
    assert cli.main(["attach", str(repo), "--target", "main", "--mode", "local"]) == 0
    capsys.readouterr()
    source = repo / "pkg/sample.py"
    contents = b"x = 1\n" * 3000
    source.write_bytes(contents)
    identity = source.stat()
    fstat = os.fstat
    remaining_tears = 0

    def non_atomic_save(fd):
        nonlocal remaining_tears
        st = fstat(fd)
        if remaining_tears and (st.st_dev, st.st_ino) == (identity.st_dev, identity.st_ino):
            if st.st_size == len(contents):
                source.write_bytes(contents[:6])
            else:
                source.write_bytes(contents)
                remaining_tears -= 1
        return st

    monkeypatch.setattr(os, "fstat", non_atomic_save)
    for attempt in range(30):
        remaining_tears = attempt % 4
        rc, result = run_check_json(repo, "--target", "main", capsys=capsys)
        if attempt % 4 == 3:
            assert rc == 2 and "pkg/sample.py`: file modified during read" in result["error"], result
        elif attempt % 4 in (1, 2):
            assert rc == 2 and "pkg/sample.py`: file modified during check" in result["error"], result
        else:
            assert rc == 1 and any(f["severity"] == "HARD FAIL" for f in result["findings"]), result
        assert remaining_tears == 0 and source.read_bytes() == contents


def test_safe_directory_lookup_is_scoped_to_revision_snapshot(repo, monkeypatch):
    lookup = git_io._safe_directory
    calls = []

    def track(exe, root):
        calls.append((exe, root))
        return lookup(exe, root)

    monkeypatch.setattr(git_io, "_safe_directory", track)
    for count in (1, 2):
        with git_io.git_revision_snapshot():
            assert git_io.discover_git_toplevel(repo)[0] == repo
            assert git_io.resolve_commit(repo, "HEAD")[0]
            assert git_io.resolve_git_common_dir(repo)[0]
        assert len(calls) == count


def test_linked_admin_identity_is_rechecked(repo, tmp_path):
    linked = tmp_path / "linked"
    git_run(repo, "worktree", "add", "-b", "linked", str(linked))
    info = safeio.validate_git_admin_paths(linked)
    replacement = info.worktree_git_dir
    replacement.rename(replacement.with_name("old-linked-admin"))
    replacement.mkdir()
    sentinel = replacement / "sentinel"
    sentinel.write_text("original")
    with pytest.raises(safeio.UnsafePathError, match="changed since validation"):
        safeio.safe_write_repo_file(replacement, "sentinel", "replacement", root_identity=info.identity)
    assert sentinel.read_text() == "original"


def test_stop_idle_pipe_and_held_state_lock(repo, monkeypatch):
    import fcntl

    assert attach.run_attach_cli(repo=repo, target="main", mode="team") == 0
    git_commit_all(repo, "bind team policy")
    args = [sys.executable, "-E", "-P", "-m", "goodfence", "hook", "stop", "--repo", str(repo)]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            assert proc.wait(timeout=8) == 2
            assert proc.stderr and b"stdin deadline exceeded" in proc.stderr.read()
        finally:
            if proc.poll() is None:
                proc.kill()
    checker = subprocess.CompletedProcess(
        args, 1, '{"ok":false,"mode":"team","hard_fail":1,"findings":[{"severity":"HARD FAIL","rule":"goodfence-clone-new",'
        '"line":1,"file":"pkg/sample.py","symbol":"x","expected":"unique","actual":"clone","detail":""}]}', "",
    )
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *_a, **_kw: checker)
    fd = os.open(hook._resolve_hook_state_target(repo)[0], os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        start = time.monotonic()
        assert hook.run_hook_stop(repo=repo, timeout_s=0.5, payload={"stop_hook_active": True}) == 2
        assert time.monotonic() - start < 2
    finally:
        os.close(fd)


def test_allowlist_hash_preserves_stdin_bytes(monkeypatch, capsys):
    data = b"fixture\r\n"
    stdin = io.TextIOWrapper(io.BytesIO(data))
    monkeypatch.setattr(sys, "stdin", stdin)

    def fixture(raw):
        assert raw == data
        return ["fixture:" + hashlib.sha256(raw).hexdigest()]

    monkeypatch.setattr(cli_full, "fixture_allowlist", fixture)
    assert cli.main(["allowlist-hash"]) == 0
    assert capsys.readouterr().out == f"fixture:{hashlib.sha256(data).hexdigest()}\n"


def test_unreadable_untracked_directory_fails_closed(repo, capsys):
    assert cli.main(["attach", str(repo), "--target", "main", "--mode", "team"]) == 0
    git_commit_all(repo, "init policy")
    capsys.readouterr()
    locked = repo / "pkg" / "locked"
    locked.mkdir(parents=True)
    (locked / "huge.py").write_text("x = 1\n" * 2600, encoding="utf-8")
    locked.chmod(0o000)
    try:
        rc, result = run_check_json(repo, "--target", "main", capsys=capsys)
        if os.geteuid() == 0:
            assert rc == 1 and any(f["severity"] == "HARD FAIL" for f in result["findings"]), result
        else:
            assert rc == 2 and "could not open directory" in result["error"], result
    finally:
        locked.chmod(0o700)
    rc_ok, result_ok = run_check_json(repo, "--target", "main", capsys=capsys)
    assert rc_ok == 1 and any(f["severity"] == "HARD FAIL" for f in result_ok["findings"]), result_ok


@pytest.mark.parametrize("mode", ("team", "local"))
@pytest.mark.parametrize("tracked", (False, True))
def test_slow_paused_non_atomic_resave_never_silently_passes(repo, capsys, monkeypatch, mode, tracked):
    assert cli.main(["attach", str(repo), "--target", "main", "--mode", mode]) == 0
    if mode == "team":
        git_commit_all(repo, "init policy")
    capsys.readouterr()
    rel = "pkg/tracked_big.py" if tracked else "pkg/untracked_big.py"
    target = repo / rel
    payload = "".join(f"x_{i} = {i}\n" for i in range(2600)).encode("utf-8")
    target.write_bytes(payload)
    if tracked:
        git_commit_all(repo, "add big tracked file")
        target.write_bytes(payload + b"y = 1\n")
    # Every completed tracked resave must stay modified against main (2,601 lines), never byte-identical to it.
    final_payload = payload + b"y = 1\n" if tracked else payload
    with chunked_resaver(target, final_payload, pause_s=0.00005) as snapshot:
        events = observe_resave_scan(monkeypatch, rel, snapshot)
        verified = attempts = 0
        while verified < 10 and attempts < 80:
            attempts += 1
            events["read_before"] = events["read_after"] = events["verify"] = None
            rc, result = run_check_json(repo, "--target", "main", capsys=capsys)
            rb, ra, vb = events["read_before"], events["read_after"], events["verify"]
            complete = rb is not None and ra is not None and rb[1] and ra[1] and rb[0] == ra[0]
            mid_scan = ra is not None and vb is not None and vb[0] > ra[0]
            if vb is not None and not complete and not mid_scan:
                continue
            verified += 1
            assert rc != 0, f"silent rc=0 pass ({mode=}, {tracked=}, {rb=}, {ra=}, {vb=}): {result}"
            if rc == 2:
                assert "file modified during" in result["error"] or "signal" in result["error"], result
        assert verified == 10, f"writer stalled too often ({verified=}, {attempts=})"


@pytest.mark.parametrize("mode", ("local", "team"))
@pytest.mark.parametrize(("rel", "extra"), (("tests/test_a.py", ()), ("tests/test_a.py", ("--langs", "rust")), ("build/tests/test_a.py", ())))
def test_torn_diff_restored_before_lstat_never_passes(repo, capsys, monkeypatch, mode, rel, extra):
    test_file = repo / rel
    test_file.parent.mkdir(parents=True, exist_ok=True)
    base = "def test_ok():\n    assert True\n"
    viol = base + "\n@pytest.mark.skip\ndef test_z():\n    pass\n"
    test_file.write_text(base, encoding="utf-8")
    git_commit_all(repo, "add test")
    assert cli.main(["attach", str(repo), "--target", "main", "--mode", mode]) == 0
    if mode == "team":
        git_commit_all(repo, "init policy")
    capsys.readouterr()
    test_file.write_text(viol, encoding="utf-8")
    real_git = git_io.run_git_bytes

    def tear_during_u0(root, args, *a, **kw):
        if "--unified=0" in args:
            test_file.write_text("", encoding="utf-8")
            try:
                return real_git(root, args, *a, **kw)
            finally:
                test_file.write_text(viol, encoding="utf-8")
        return real_git(root, args, *a, **kw)

    monkeypatch.setattr(git_io, "run_git_bytes", tear_during_u0)
    rc, result = run_check_json(repo, "--target", "main", *extra, capsys=capsys)
    assert rc == 2 and "file modified during check" in result["error"], result
