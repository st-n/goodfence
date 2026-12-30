"""Git data boundaries, portable spellings and folded policy guards."""

import os
import subprocess
import sys

import pytest

from goodfence import git_io, git_records
from tests._kit import git_commit_all, git_commit_tree_files, git_init_and_commit, git_run


@pytest.mark.parametrize("name", ["RUNNER~1.py", "a.py:stream", "leaf.", "dir /x", "NUL.log",
                                  "com¹.py", "LPT9.log", "CONIN$", "aux.src", "x：data"])
def test_nonportable_component(name):
    with pytest.raises(git_records.GitRecordError):
        git_records.validate_portable_paths(["ignored/" + name])


@pytest.mark.parametrize("left,right", [("App/x", "app/y"), ("K.txt", "K.txt"), ("é/a", "é/b")])
def test_full_tree_index_and_live_collisions(tmp_path, left, right):
    root = tmp_path / "repo"
    git_commit_tree_files(root, {"vendor/" + left: "", "vendor/" + right: ""})
    assert git_io.list_tree_entries_raw(root, "HEAD")[1]
    assert git_io.list_worktree_paths_raw(root)[1]
    with pytest.raises(git_records.GitRecordError):
        git_records.validate_git_index((root / ".git/index").read_bytes(), oid_len=20)
    with pytest.raises(ValueError):
        git_io.walk_repo_files(root, frozenset({".py"}))


def test_only_authority_guards_fold():
    from goodfence.config_values import matches_any_glob
    from goodfence.lease import Lease, evaluate_lease
    from goodfence.lockfile_config import parse_cargo_policy
    from goodfence.policy_layers import _protected_changes

    path = "ＳＲＣ/Guard.PY"
    assert not matches_any_glob(path, ("src/*.py",))
    assert _protected_changes({path, "other"}, ("src/*.py",), ())[0]
    comparison = git_records.Comparison("HEAD", None, (), (), frozenset({path}))
    lease = Lease("HEAD", ("**",), ("src/*.py",), None, False)
    assert evaluate_lease(lease, comparison, frozenset()).issues[0].actual == "explicitly denied"
    with pytest.raises(ValueError):
        parse_cargo_policy({"cargo": {"enabled": True, "paths": ["ＳＲＣ/Cargo.lock", "src/Cargo.lock"]}})


@pytest.mark.parametrize("leaf", ["config", "config.worktree"])
@pytest.mark.parametrize("snippet", [
    "[include]\npath=other", '[includeIf "gitdir:other"]\npath=other',
    "[CORE]\nfsmonitor = helper", "[diff]\nexternal = helper",
    '[merge "custom"]\ndriver=helper', "[extensions]\nunknown=true",
])
def test_config_rejected_before_any_git(tmp_path, monkeypatch, leaf, snippet):
    from goodfence import lease_git

    git_init_and_commit(tmp_path, {"a.py": ""})
    with (tmp_path / ".git" / leaf).open("a") as stream:
        stream.write("\n" + snippet + "\n")
    monkeypatch.setattr(git_io, "run_bounded", lambda *a, **k: pytest.fail("spawned Git before audit"))
    assert git_io.discover_git_toplevel(tmp_path)[1]
    with pytest.raises(lease_git.LeaseInputError):
        lease_git._inspect_repo_admin(str(tmp_path))


# The first setting stands for all of them in the attached repositories: there each one is refused anyway.
_REFUSED = {
    "external": "[diff]\nexternal = trap", "hooksPath": "[core]\nhooksPath = .husky/_", "include": "[include]\npath = other",
    "driver": '[merge "x"]\ndriver = trap', "includeIf": '[includeIf "gitdir:~/x/"]\npath = other',
    "partial": '[extensions]\npartialclone = origin\n[remote "origin"]\nurl = /missing\npromisor = true',
    "fsmonitor": "[core]\nfsmonitor = trap",
}


def test_refused_config_is_silent_only_without_attachment(tmp_path, shared_native_cli):
    import os
    import subprocess
    from tests._kit import git_run

    env = {"PATH": os.defpath, "HOME": str(tmp_path), "GOODFENCE_STATE_DIR": str(tmp_path / "state"),
           "GIT_CONFIG_GLOBAL": os.devnull, "GOODFENCE_NO_LOCAL_METRICS": "1"}

    def stop(name, setting, *signs):
        repo = tmp_path / name
        git_init_and_commit(repo, {"a.py": "x = 1\n"})
        policy = {".goodfence/config.toml": 'schema = 1\nmode = "team"\ntarget = "origin/main"\n',
                  ".goodfence/baseline.toml": 'schema = 1\ndetector = "goodfence/2"\n'}
        if "marker" in signs:
            (repo / ".git/goodfence-attached.json").write_text('{"schema":1,"mode":"local","target":"main"}\n')
        if "live" in signs:
            (repo / ".goodfence").mkdir()
            (repo / ".goodfence/baseline.toml").write_text(policy[".goodfence/baseline.toml"])
        if "remote" in signs:
            tip = git_run(repo, "rev-parse", "HEAD").stdout.strip()
            git_commit_tree_files(repo, {"a.py": "x = 1\n", **policy}, init=False)
            git_run(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
            git_run(repo, "update-ref", "HEAD", "HEAD" if "head" in signs else tip)
        with (repo / ".git/config").open("a") as stream:
            stream.write(f"\n{setting}\n")
        return subprocess.run([shared_native_cli, "hook", "stop"], cwd=repo, env=env, input="{}", capture_output=True, text=True, timeout=60)

    for name, setting in _REFUSED.items():
        done = stop(name, setting)
        assert (done.returncode, done.stdout, done.stderr) == (0, "", ""), name
    refusal = "unsupported setting `diff.external` in the Git configuration of this repository"
    for signs in (("marker",), ("live",), ("remote",), ("remote", "head")):
        done = stop("-".join(signs), _REFUSED["external"], *signs)
        assert done.returncode == 2 and refusal in done.stderr, (signs, done)


@pytest.mark.parametrize("source", ["environment", "alternates", "http-alternates"])
def test_no_alternates(tmp_path, monkeypatch, source):
    from goodfence import lease_git

    git_init_and_commit(tmp_path, {"a.py": ""})
    if source == "environment":
        monkeypatch.setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", str(tmp_path))
    else:
        (tmp_path / ".git/objects/info" / source).touch()
    assert "alternates" in git_io.discover_git_toplevel(tmp_path)[1]
    with pytest.raises(lease_git.LeaseInputError, match="alternates"):
        lease_git._inspect_repo_admin(str(tmp_path))


def test_inert_config_and_missing_object(tmp_path):
    git_init_and_commit(tmp_path, {"a.py": ""})
    with (tmp_path / ".git/config").open("a") as stream:
        stream.write('[core]\nfsmonitor = false\npager = false\nsshCommand = false\n[filter "lfs"]\nprocess = false\n')
    assert git_io.discover_git_toplevel(tmp_path) == (tmp_path, None)
    assert git_io.read_blobs_batch(tmp_path, ["a" * 40])[1]


@pytest.mark.parametrize("attr", ["filter=example", "working-tree-encoding=UTF-8"])
def test_effective_transforms_in_tree_index_worktree_and_lease(tmp_path, attr):
    from goodfence.lease_git import LeaseSession, check_lease
    from tests._kit import git_commit_all

    repo = tmp_path / "app"
    base = git_init_and_commit(repo, {"src/a.py": "x = 1"})
    attrs = repo / "src/.gitattributes"
    attrs.write_text(f"*.py {attr}\n")
    with pytest.raises(ValueError, match="attribute"):
        git_io.walk_repo_files(repo, frozenset({".py"}))
    git_commit_all(repo, "attributes")
    attrs.unlink()
    assert git_io.list_tree_entries_raw(repo, "HEAD")[1]
    assert git_io.list_worktree_paths_raw(repo)[1]
    ext = tmp_path / "ext"
    ext.mkdir(mode=0o700)
    lease = ext / "job.toml"
    lease.write_text(f'schema=1\nbase="{base}"\nallow_globs=["**"]\n')
    lease.chmod(0o600)
    with LeaseSession(str(repo), str(lease)) as session:
        assert "filter" in check_lease(session).issues[0].detail


_POLICY = [f".goodfence/{name}.toml" for name in ("config", "baseline", "variants", "waivers")]


@pytest.mark.parametrize("eol,autocrlf,omit", [
    (b"\n", "true", None), (b"\r\n", "true", None),
    (b"\n", "false", None), (b"\r\n", "false", None),
    *((b"\n", "true", path) for path in _POLICY),
])
def test_documented_team_checkout(tmp_path, shared_native_cli, eol, autocrlf, omit):
    import os
    from pathlib import Path
    import re
    import subprocess
    import sys
    from goodfence.cli import main
    from tests._kit import git_run

    docs = (Path(__file__).resolve().parents[3] / "docs/HOOKS.md").read_text(encoding="utf-8")
    recipe, = re.findall(r"^```gitattributes\n(.*?)^```$", docs, re.M | re.S)
    lines = recipe.splitlines(keepends=True)
    assert sorted(lines) == sorted(f"/{path} -text\n" for path in _POLICY)
    if omit:
        lines.remove(f"/{omit} -text\n")

    seed, repo = tmp_path / "seed", tmp_path / "fresh"
    sample = "import pytest\n\ndef test_demo():\n    assert True\n"
    git_init_and_commit(seed, {"test_demo.py": sample})
    git_run(seed, "update-ref", "refs/remotes/origin/main", "HEAD")
    assert main(["attach", str(seed), "--mode", "team", "--target", "origin/main"]) == 0
    # Write exact historical blobs without letting the seed's Git settings normalize them.
    policy = {p: (seed / p).read_bytes().replace(b"\n", eol) for p in _POLICY}
    git_commit_tree_files(seed, {**policy, ".gitattributes": "".join(lines), "test_demo.py": sample}, init=False)
    git_run(tmp_path, "clone", "--config", f"core.autocrlf={autocrlf}", str(seed), str(repo))
    assert not git_run(repo, "status", "--porcelain").stdout
    for path, blob in policy.items():
        assert (repo / path).read_bytes() == (blob.replace(b"\n", b"\r\n") if path == omit else blob)

    def stop(code, python="", rust="", *, rust_code=None):
        engines = ("python", [sys.executable, "-I", "-m", "goodfence"], python, code), ("rust", [shared_native_cli], rust or python, code if rust_code is None else rust_code)
        for engine, cmd, reason, code in engines:
            env = {**os.environ, "GOODFENCE_STATE_DIR": str(tmp_path / engine)}
            result = subprocess.run([*cmd, "hook", "stop"], cwd=repo, env=env, input="{}", text=True, capture_output=True)
            assert result.returncode == code and (code == 0 or reason in result.stderr), result

    if omit:
        # Git only wrote other line ends. For native, as for Git, that is no edit, and one more character is.
        stop(2, f"team policy content changed at {omit}", rust_code=0)
        (repo / omit).write_bytes((repo / omit).read_bytes() + b" ")
        stop(2, f"team policy content changed at {omit}", f"[goodfence-policy-drift] {omit}:1 ")
        return
    stop(0)
    test = repo / "test_demo.py"
    clean = test.read_bytes()
    test.write_bytes(clean.replace(b"assert True", b"pytest.skip('demo')"))
    stop(2, "[goodfence-test-skip-added] test_demo.py:4 ")
    test.write_bytes(clean)
    baseline = repo / ".goodfence/baseline.toml"
    baseline.write_bytes(baseline.read_bytes() + b" ")
    stop(2, "team policy content changed at .goodfence/baseline.toml", "[goodfence-policy-drift] .goodfence/baseline.toml:1 ")


def test_a_push_reads_only_the_store_of_the_repository(tmp_path, shared_native_cli):
    policy = {_POLICY[0]: 'schema = 1\nmode = "team"\ntarget = "origin/main"\n', _POLICY[1]: 'schema = 1\ndetector = "goodfence/2"\n'}
    head = git_init_and_commit(tmp_path, {**policy, "a.py": "x = 1\n"})
    git_run(tmp_path, "update-ref", "refs/remotes/origin/main", head)
    line = f"HEAD {head} refs/heads/topic {'0' * 40}\n"
    # An empty value names no other store. Native reads it as Git does; Python refuses the bare name.
    for value, codes in (("", [2, 0]), ("/nonexistent", [2, 2])):
        env = {**os.environ, "GIT_ALTERNATE_OBJECT_DIRECTORIES": value}
        runs = [subprocess.run([*cli, "hook", "pre-push"], cwd=tmp_path, env=env, input=line, text=True, capture_output=True)
                for cli in ([sys.executable, "-P", "-m", "goodfence"], [shared_native_cli])]
        assert [run.returncode for run in runs] == codes, (value, runs)


def test_invalid_commondir_cannot_fall_back_to_unchecked_admin(tmp_path, monkeypatch):
    git_init_and_commit(tmp_path, {"a.py": ""})
    (tmp_path / ".git/commondir").symlink_to("missing")
    monkeypatch.setattr(git_io, "run_bounded", lambda *a, **k: pytest.fail("spawned Git before audit"))
    assert git_io.discover_git_toplevel(tmp_path)[1]


def _external_lease(tmp_path, base):
    path = tmp_path / "scope.toml"
    path.write_text(f'schema=1\nbase="{base}"\nallow_globs=["**"]\n')
    path.chmod(0o600)
    return str(path)


@pytest.mark.parametrize("location", ["home", "xdg", "system"])
def test_ambient_include_denied_before_git(tmp_path, monkeypatch, location):
    from pathlib import Path
    from goodfence import lease_git

    repo = tmp_path / "repo"
    lease = _external_lease(tmp_path, git_init_and_commit(repo, {"a.py": ""}))
    config = Path.home() / (".gitconfig" if location == "home" else ".config/git/config")
    if location == "system":
        config = tmp_path / "system-config"
        system, xdg, home = git_records.ambient_paths()
        assert system == "/etc/gitconfig"
        monkeypatch.setattr(git_records, "ambient_paths", lambda: (str(config), xdg, home))
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(f"[include]\npath = {tmp_path / 'included'}\n")
    (tmp_path / "included").write_text("[safe]\ndirectory=*\n")

    def unexpected(*args, **kwargs):
        pytest.fail("spawned Git before rejecting ambient include")

    monkeypatch.setattr(git_io, "run_bounded", unexpected)
    monkeypatch.setattr(lease_git, "_run_git_batch", unexpected)
    assert "include" in git_io.discover_git_toplevel(repo)[1]
    with lease_git.open_lease_session(repo, lease) as session:
        assert "include" in lease_git.check_lease(session).issues[0].detail


@pytest.mark.parametrize("path", ["NUL.py", "src/app.py", "Cargo.lock", "Cargo.toml", ".goodfence/config.toml"])
def test_direct_candidate_tree_checks_even_reused_comparison(tmp_path, path):
    from goodfence import lease_git
    from tests._kit import git_commit_all, git_run

    repo = tmp_path / "repo"
    base = git_init_and_commit(repo, {"a.py": ""})
    (repo / path).parent.mkdir(exist_ok=True)
    (repo / path).write_text("x=1\n")
    if path != "NUL.py":
        (repo / ".gitattributes").write_text(f"{path} filter=evil\n")
    git_commit_all(repo, "candidate")
    tree = git_run(repo, "rev-parse", "HEAD^{tree}").stdout.strip()
    git_run(repo, "checkout", base)
    lease = _external_lease(tmp_path, base)
    for comparison in (None, git_records.Comparison(base, tree, (), (), frozenset())):
        with lease_git.open_lease_session(repo, lease) as session:
            result = lease_git.check_lease(session, candidate_tree=tree, comparison=comparison)
            assert result.issues[0].rule == "goodfence-lease-invalid"
            assert ("nonportable" if path == "NUL.py" else "filter") in result.issues[0].detail


def test_lfs_assets_allowed_and_monitored_source_denied(tmp_path):
    from goodfence import lease_git
    from goodfence.agent.hook import run_hook_stop
    from goodfence.baseline import write_init_files
    from goodfence.cli import main
    from goodfence.config import CONFIG_REL, format_config
    from tests._kit import git_commit_all, git_run

    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"src/app.py": "x=1\n", CONFIG_REL: format_config(mode="team", target="main")})
    write_init_files(repo, [], {}, {})
    base = git_commit_all(repo, "protected")
    lease = _external_lease(tmp_path, base)
    attrs = repo / ".gitattributes"
    attrs.write_text("*.png filter=lfs\n")
    (repo / "art.png").write_text("version https://git-lfs.github.com/spec/v1\noid sha256:" + "0"*64 + "\nsize 10\n")
    git_commit_all(repo, "asset pointer")
    tree = git_run(repo, "rev-parse", "HEAD^{tree}").stdout.strip()
    args = ["check", "--root", str(repo), "--target", base]
    assert main(args) == run_hook_stop(repo=repo, payload={}) == 0
    for candidate in (None, tree):
        with lease_git.open_lease_session(repo, lease) as session:
            assert not lease_git.check_lease(session, candidate_tree=candidate).issues
    attrs.write_text("src/app.py filter=evil\n")
    assert main(args) == run_hook_stop(repo=repo, payload={}) == 2


def test_attribute_filter_covers_registry_and_lockfiles():
    from goodfence.langs.registry import ALL_LANGS, _ext_to_lang

    for ext in _ext_to_lang(ALL_LANGS):
        path = "Cargo.toml" if ext == ".toml" else "src/app" + ext
        assert git_records.monitored_path(path) and git_records.monitored_path(path.upper().encode())
    for path in (".goodfence/variants.toml", "nested/Cargo.lock", "package-lock.json", "uv.lock"):
        assert git_records.monitored_path(path)
    assert not git_records.monitored_path("assets/art.png")


def test_symref_no_recurse_single_hop_and_git_239_fallback(tmp_path):
    """Single-hop symref fallback for Git < 2.40 preserves non-recursive, dangling, and symlink-ref safety."""
    import os
    from pathlib import Path
    from goodfence.agent import prepush_refs
    from tests._kit import git_run

    repo = tmp_path / "repo"
    head = git_init_and_commit(repo, {"a.txt": "hi\n"})
    git_run(repo, "update-ref", "refs/remotes/origin/main", head)
    git_run(repo, "symbolic-ref", "refs/remotes/origin/hop1", "refs/remotes/origin/main")
    git_run(repo, "symbolic-ref", "refs/remotes/origin/hop2", "refs/remotes/origin/hop1")
    git_run(repo, "symbolic-ref", "refs/remotes/origin/dangling", "refs/remotes/origin/missing")

    common = repo / ".git"
    calls: list[list[str]] = []

    def fake_git_239(argv):
        calls.append(argv)
        return 129, b"", b"error: unknown option `no-recurse'\n"

    fake_exe = f"/fake/apple-git-2.39-{id(tmp_path)}"
    try:
        # Chained symref A -> B -> C MUST return B (single hop), NOT C!
        rc, out, _ = prepush_refs.symref_no_recurse(
            fake_exe, common, common, "refs/remotes/origin/hop2", fake_git_239, git_io._read_at
        )
        assert (rc, out) == (0, b"refs/remotes/origin/hop1\n")
        assert len(calls) == 1
        # Cached: subsequent calls skip spawning unsupported git --no-recurse.
        rc2, out2, _ = prepush_refs.symref_no_recurse(
            fake_exe, common, common, "refs/remotes/origin/dangling", fake_git_239, git_io._read_at
        )
        assert (rc2, out2) == (0, b"refs/remotes/origin/missing\n")
        assert len(calls) == 1
        # Regular (non-symbolic) ref returns rc=1.
        rc3, out3, _ = prepush_refs.symref_no_recurse(
            fake_exe, common, common, "refs/remotes/origin/main", fake_git_239, git_io._read_at
        )
        assert (rc3, out3) == (1, b"")
        # Trailing whitespace matches git symbolic-ref trimming.
        (common / "refs/remotes/origin/trail").write_bytes(b"ref: refs/remotes/origin/main  \n")
        assert prepush_refs.read_loose_symref(common, common, "refs/remotes/origin/trail", git_io._read_at) == (
            0, b"refs/remotes/origin/main\n", b""
        )
        # Linked worktree reads HEAD from $GIT_DIR and refs/remotes/* from $GIT_COMMON_DIR.
        wt = tmp_path / "wt"
        git_run(repo, "worktree", "add", "-b", "feat", str(wt))
        wt_admin = Path((wt / ".git").read_text(encoding="utf-8").split(":", 1)[1].strip())
        assert prepush_refs.read_loose_symref(common, wt_admin, "HEAD", git_io._read_at) == (0, b"refs/heads/feat\n", b"")
        assert prepush_refs.read_loose_symref(common, wt_admin, "refs/remotes/origin/hop1", git_io._read_at) == (
            0, b"refs/remotes/origin/main\n", b""
        )
        # Symlinked leaf AND symlinked intermediate directory fail closed via O_NOFOLLOW.
        if os.name == "posix":
            sym = common / "refs/remotes/origin/symref_link"
            sym.symlink_to(common / "refs/remotes/origin/hop1")
            with pytest.raises(OSError):
                prepush_refs.read_loose_symref(common, common, "refs/remotes/origin/symref_link", git_io._read_at)
            evil_dir = common / "refs/remotes/evil_remote"
            evil_dir.symlink_to(common / "refs/remotes/origin")
            with pytest.raises(OSError, match="refusing symlink in Git refs"):
                prepush_refs.read_loose_symref(common, common, "refs/remotes/evil_remote/hop1", git_io._read_at)
    finally:
        prepush_refs._SYMREF_NO_RECURSE_UNSUPPORTED.discard(fake_exe)
