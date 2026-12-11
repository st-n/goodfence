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
import tarfile
import subprocess
import sys
import time
import venv
import zipfile

import pytest

from goodfence import cli, git_io
from goodfence.agent import attach, doctor, hook, safeio, skills
from goodfence.agent.launch import run_bounded
from goodfence.baseline import BASELINE_REL, write_init_files
from goodfence.config import CONFIG_REL, format_config
from goodfence.policy import pin_file_path, verify_local_policy_pin, write_local_policy_pin
from goodfence.sarif import build_sarif_log, compute_fingerprint, safe_display_text
from tests._kit import git_commit_all, git_init_and_commit, git_run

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
            assert any(arg in cmd for arg in ("safe.directory", "core.excludesFile", "--git-path"))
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
        captured.append(cmd)
        return launch(cmd, **kwargs)

    monkeypatch.setattr(git_io, "run_bounded", record)
    asset.write_bytes(b"dirty\n")
    assert git_io.git_added_lines_by_file(repo, tip)[0]["asset.bin"] == [(1, "dirty")]
    proposed, error = git_io.compute_prospective_merge_tree(repo, tip, "candidate")
    assert proposed is None and error and "merge conflict" in error
    for cmd in (next(c for c in captured if "diff" in c), next(c for c in captured if "merge-tree" in c)):
        assert set(cmd) >= {"filter.lfs.clean=", "filter.lfs.smudge=", "filter.lfs.process=",
                           "filter.lfs.required=false", "merge.lfs.driver=false", "merge.default=",
                           "merge.renormalize=false"}


@pytest.mark.parametrize("out,valid", [("a" * 40 + "\n", True), ("b" * 64 + "\n", True),
                                      ("c" * 41 + "\n", False), ("d" * 40 + "\nextra\n", False)])
def test_ref_snapshot(repo, out, valid, monkeypatch):
    calls = []

    def resolve(_repo, args, **kwargs):
        calls.append(args)
        return 0, out.encode(), b""

    monkeypatch.setattr(git_io, "run_git_bytes", resolve)
    with git_io.git_revision_snapshot():
        first = git_io.resolve_commit(repo, "candidate")
        assert first == git_io.resolve_commit(repo, "candidate")
    assert calls == [["rev-parse", "--verify", "--end-of-options", "candidate^{commit}"]]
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
    assert err is None and set(blobs) >= set(added)

    calls = []

    def oversized(_repo, args, **kw):
        calls.append(args)
        return 0, f"{oid} blob {128 * 1024**2 + 1}\n".encode(), b""

    monkeypatch.setattr(git_io, "_git", oversized)
    assert git_io.read_blobs_batch(repo, [oid])[1]
    assert calls == [["cat-file", "--batch-check"]]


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
    assert ran.returncode == 0 and "goodfence check: OK" in ran.stdout
    python.unlink()
    ran = subprocess.run([str(hook_file)], cwd=repo, env=child_env, capture_output=True, text=True, timeout=15)
    assert ran.returncode == 2 and "re-run goodfence attach" in ran.stderr


@pytest.mark.parametrize("source", ["regular", "devnull", "pipe"])
def test_hook_bounds_and_retry(repo, tmp_path, source):
    payload = tmp_path / "payload.json"
    payload.write_text('{"session_id":"vendor","stop_hook_active":false,"hook_event_name":"Stop","cwd":"/"}')
    assert attach.run_attach_cli(repo=repo, target="main", mode="team") == 0
    cmd = [sys.executable, "-E", "-P", "-m", "goodfence", "hook", "stop", "--repo", str(repo)]
    if source == "pipe":
        proc = subprocess.run(cmd, input=payload.read_bytes(), capture_output=True, timeout=10)
    else:
        with (payload if source == "regular" else Path(os.devnull)).open("rb") as stdin:
            proc = subprocess.run(cmd, stdin=stdin, capture_output=True, timeout=10)
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize("raw", ['{"stop_hook_active":"false"}', "[" * 5000, '{"n":' + "1" * 5000 + '}',
                                " " * (1024**2 + 1)])
def test_bad_stop_payload_blocks_once(repo, raw):
    assert attach.run_attach_cli(repo=repo, target="main", mode="team") == 0
    assert hook.run_hook_stop(repo=repo, raw_stdin=raw) == 2
    assert hook.run_hook_stop(repo=repo, raw_stdin=raw) == 0


def test_bounded_child_and_pre_push_discovery(repo, tmp_path):
    env = dict(os.environ)
    with pytest.raises(OSError, match="stdout exceeds"):
        run_bounded([sys.executable, "-c", "print('x' * 1024)"], cwd="/", env=env, stdout_limit=64)
    with pytest.raises(OSError, match="stderr exceeds"):
        run_bounded([sys.executable, "-c", "import sys; sys.stderr.write('x' * 65537)"],
                    cwd="/", env=env, stdout_limit=64)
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

    monkeypatch.setattr(cli, "run_review_cli", review)
    assert cli.main(["review", "--root", str(repo), "--include-context", "--dry-run"]) == 0
    assert captured["include_context"] is True
    assert cli.main(["review", "--root", str(repo), "--dry-run"]) == 0
    assert captured["include_context"] is False
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    actions = re.findall(r"^\s*uses: (.+)$", workflow, re.MULTILINE)
    assert len(actions) == 8 and all(re.fullmatch(r"[^@]+@[0-9a-f]{40} # v[0-9.]+", a) for a in actions)
    assert workflow.count("nullglob dotglob") == 2 and workflow.count("--no-create-gitignore") == 2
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
    args = [sys.executable, "-E", "-P", "-m", "goodfence", "hook", "stop", "--repo", str(repo)]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as proc:
        try:
            assert proc.wait(timeout=8) == 2
            assert proc.stderr and b"malformed hook JSON" in proc.stderr.read()
        finally:
            if proc.poll() is None:
                proc.kill()
    checker = subprocess.CompletedProcess(
        args, 1, '{"ok": false, "findings": [{"severity":"HARD FAIL","line":1}]}', "",
    )
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *_a, **_kw: checker)
    fd = os.open(repo / ".git", os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        start = time.monotonic()
        assert hook.run_hook_stop(repo=repo, timeout_s=0.25, payload={"stop_hook_active": True}) == 0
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

    monkeypatch.setattr(cli, "fixture_allowlist", fixture)
    assert cli.main(["allowlist-hash"]) == 0
    assert capsys.readouterr().out == f"fixture:{hashlib.sha256(data).hexdigest()}\n"
