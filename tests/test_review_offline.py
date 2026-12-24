"""Tests for offline review extraction (`review/storage.py`, `review/offline.py`, `review pack`)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import errno
import io
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys

import pytest

from goodfence import git_io
from goodfence.cli import main as cli_main
from goodfence.review import offline, storage
from goodfence.review.pack import PackGitError, PackScopeRefusal, build_evidence_pack, compute_pack_digest
from goodfence.review.secrets import SecretRefusal, UserConfigError, fixture_allowlist
from tests._kit import git_commit_all, git_init_and_commit, git_run
from tests.test_k13_zero_network import (
    FORBIDDEN_ROOTS,
    FORBIDDEN_SUBMODULES,
    REMOVED_NETWORKED_MODULE_NAMES,
    collect_imported_modules,
    find_forbidden_network_imports,
)

ROOT = Path(__file__).resolve().parents[1]
GOLDEN_BASE_OID = "0afb0a2acf9ea4de60f24fda33e583476124d647"
GOLDEN_HEAD_OID = "a49c50c40a22a9a8b023c661b17b989a60ba346b"
GOLDEN_PACK_SHA256 = "9680e316f72de6a13303a30ea96739cf30fedca02ef3be138a5c9fd3608040dc"
GOLDEN_PACK_WITH_CONTEXT_SHA256 = "8dae61b7384f6777e6d3e7e53d846a42da1e1a26276b32707228f1ebc69adb57"
_FIXED_GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test Dev",
    "GIT_AUTHOR_EMAIL": "dev@example.com",
    "GIT_COMMITTER_NAME": "Test Dev",
    "GIT_COMMITTER_EMAIL": "dev@example.com",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00+0000",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00+0000",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
}


def _git_fixed(root: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(_FIXED_GIT_ENV)
    subprocess.run(
        [
            "git", "--no-optional-locks", "-c", "commit.gpgsign=false",
            "-c", "core.autocrlf=false", "-c", "core.filemode=false", "-C", str(root), *args,
        ],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )


def _make_golden_repo(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in {
        "pkg/calc.py": "def scale_metric(v):\n    return v * 2\n",
        "pkg/app.py": "from pkg.calc import scale_metric\n\ndef compute_score(x):\n    return scale_metric(x) + 1\n",
        "pkg/caller.py": "from pkg.app import compute_score\n\ndef run_case():\n    return compute_score(4)\n",
    }.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8"))
    _git_fixed(root, "init", "-b", "main")
    _git_fixed(root, "config", "user.email", "dev@example.com")
    _git_fixed(root, "config", "user.name", "Test Dev")
    _git_fixed(root, "add", "-A")
    _git_fixed(root, "commit", "-m", "init")
    _git_fixed(root, "checkout", "-b", "feat/change")
    (root / "pkg/app.py").write_bytes(
        b"from pkg.calc import scale_metric\n\ndef compute_score(x):\n    return scale_metric(x) + 2\n"
    )
    _git_fixed(root, "add", "-A")
    _git_fixed(root, "commit", "-m", "change compute_score")
    return root


def _extract_pack_sha256(stdout: str) -> str:
    for line in stdout.splitlines():
        if line.strip().startswith("pack_sha256:"):
            return line.split(":", 1)[1].strip()
    raise AssertionError(f"pack_sha256 not found in output:\n{stdout}")


@pytest.mark.parametrize(
    ("include_context", "expected_digest"),
    [
        (False, GOLDEN_PACK_SHA256),
        (True, GOLDEN_PACK_WITH_CONTEXT_SHA256),
    ],
)
def test_review_pack_and_dry_run_alias_match_golden_pack_digest(
    tmp_path: Path, capsys, include_context: bool, expected_digest: str,
) -> None:
    repo = _make_golden_repo(tmp_path / "repo")
    golden = build_evidence_pack(repo, target_ref="main", include_context=include_context)
    assert golden.base == GOLDEN_BASE_OID
    assert golden.head == GOLDEN_HEAD_OID
    assert golden.digest == expected_digest
    extra = ["--include-context"] if include_context else []
    pack_out = tmp_path / ("pack_out_ctx" if include_context else "pack_out_default")

    for argv, expected_header in (
        (["review", "pack", "--root", str(repo), "--target", "main", *extra], "goodfence review pack: OK"),
        (["review", "pack", "--root", str(repo), "--target", "main", "--dry-run", *extra], "goodfence review pack --dry-run: OK"),
        (["review", "pack", "--root", str(repo), "--target", "main", "--out", str(pack_out), *extra], "goodfence review pack: OK"),
        (["review", "--root", str(repo), "--target", "main", "--dry-run", *extra], "goodfence review --dry-run: OK"),
    ):
        rc = cli_main(argv)
        out = capsys.readouterr()
        assert rc == 0, out.err
        assert expected_header in out.out
        assert _extract_pack_sha256(out.out) == expected_digest

    written_files = {
        rel: (pack_out / rel).read_bytes() for rel in golden.files
    }
    assert {rel: len(data) for rel, data in written_files.items()} == {
        rel: len(cleared.data) for rel, cleared in golden.files.items()
    }
    assert compute_pack_digest(golden.files) == expected_digest
    for rel, cleared in golden.files.items():
        assert written_files[rel] == cleared.data


def test_review_pack_materializes_confined_output_and_refuses_unsafe_out(tmp_path: Path, capsys) -> None:
    main_repo = _make_golden_repo(tmp_path / "main_repo")
    wt = tmp_path / "linked_wt"
    git_run(main_repo, "worktree", "add", "-b", "feat/wt", str(wt))
    (wt / "pkg/app.py").write_text(
        "from pkg.calc import scale_metric\n\ndef compute_score(x):\n    return scale_metric(x) + 3\n",
        encoding="utf-8",
    )
    git_commit_all(wt, "edit in worktree")
    golden = build_evidence_pack(wt, target_ref="main")

    # --dry-run with a safe --out validates confinement without creating anything.
    dry_out = tmp_path / "dry_out"
    assert cli_main(["review", "pack", "--root", str(wt), "--target", "main", "--dry-run", "--out", str(dry_out)]) == 0
    assert _extract_pack_sha256(capsys.readouterr().out) == golden.digest
    assert not dry_out.exists()

    # Non-dry-run with a safe --out writes cleared pack members atomically via dir_fd.
    pack_out = tmp_path / "pack_out"
    assert cli_main(["review", "pack", "--root", str(wt), "--target", "main", "--out", str(pack_out)]) == 0
    out = capsys.readouterr().out
    assert _extract_pack_sha256(out) == golden.digest
    assert f"out:         {pack_out}" in out
    assert stat.S_IMODE(pack_out.stat().st_mode) == 0o700
    for rel, cleared in golden.files.items():
        written = pack_out / rel
        assert written.read_bytes() == cleared.data
        assert stat.S_IMODE(written.stat().st_mode) == 0o400

    # Refuses overwrite on re-run to same --out.
    assert cli_main(["review", "pack", "--root", str(wt), "--target", "main", "--out", str(pack_out)]) == 2
    assert "overwrite" in capsys.readouterr().err

    # Refuses --out inside repo, linked worktree, or symlink.
    sym_out = tmp_path / "sym_out"
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_out.symlink_to(real_dir)
    for bad_out in (main_repo / "out", wt / "out", sym_out):
        assert cli_main(["review", "pack", "--root", str(wt), "--target", "main", "--out", str(bad_out)]) == 2
        capsys.readouterr()
    assert not (main_repo / "out").exists() and not (wt / "out").exists()


def test_secret_refusal_exits_3_never_leaks_and_honors_allowlist_hash(tmp_path: Path, capsys, monkeypatch) -> None:
    repo = tmp_path / "repo"
    synth_secret = "AKIA" + "0123456789ABCDEF"
    git_init_and_commit(repo, {"pkg/a.py": "x = 1\n"}, "init")
    git_run(repo, "checkout", "-b", "feat/sec")
    payload = f'KEY = "{synth_secret}"\n'
    (repo / "pkg/a.py").write_text(payload, encoding="utf-8")
    git_commit_all(repo, "add synthetic secret")

    for argv in (
        ["review", "pack", "--root", str(repo), "--target", "main"],
        ["review", "pack", "--root", str(repo), "--target", "main", "--dry-run"],
        ["review", "--root", str(repo), "--target", "main", "--dry-run"],
    ):
        rc = cli_main(argv)
        captured = capsys.readouterr()
        assert rc == 3
        assert "REFUSED:" in captured.err
        assert synth_secret not in captured.out and synth_secret not in captured.err

    # Feed fixture through `goodfence allowlist-hash` and confirm offline path honors review-allowlist.txt.
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(payload.encode("utf-8"))))
    assert cli_main(["allowlist-hash"]) == 0
    allow_out = capsys.readouterr().out.strip()
    assert allow_out.splitlines() == fixture_allowlist(payload.encode("utf-8"))

    cfg_dir = Path.home() / ".config" / "goodfence"
    cfg_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(cfg_dir, 0o700)
    allow_file = cfg_dir / "review-allowlist.txt"
    allow_file.write_text(allow_out + "\n", encoding="utf-8")
    os.chmod(allow_file, 0o600)

    assert cli_main(["review", "pack", "--root", str(repo), "--target", "main", "--dry-run"]) == 0
    assert "goodfence review pack --dry-run: OK" in capsys.readouterr().out


def test_omitted_body_refusal_exits_3_on_offline_commands(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"pkg/a.py": "x = 1\n"}, "init")
    git_run(repo, "checkout", "-b", "feat/big")
    (repo / "big.txt").write_bytes(b"line\n" * ((3 << 20) // 5))
    git_commit_all(repo, "add oversized text file")

    for argv in (
        ["review", "pack", "--root", str(repo), "--target", "main"],
        ["review", "pack", "--root", str(repo), "--target", "main", "--dry-run"],
        ["review", "--root", str(repo), "--target", "main", "--dry-run"],
    ):
        rc = cli_main(argv)
        captured = capsys.readouterr()
        assert rc == 3
        assert "REFUSED:" in captured.err and "omitted" in captured.err


def test_offline_modules_have_zero_network_or_networked_review_imports(tmp_path: Path) -> None:
    # Self-check: relative imports resolve into full module paths.
    assert "goodfence.review.providers" in collect_imported_modules("from . import providers\n", "goodfence.review")
    assert "goodfence.review.providers" in collect_imported_modules("from .providers import run_provider\n", "goodfence.review")

    # 1. Static AST verification on review/storage.py and review/offline.py.
    for rel in ("src/goodfence/review/storage.py", "src/goodfence/review/offline.py"):
        package = "goodfence" + "".join("." + p for p in Path(rel.removeprefix("src/goodfence/")).parent.parts)
        src = (ROOT / rel).read_text("utf-8")
        assert find_forbidden_network_imports(src, package, filename=rel) == []
        imported = collect_imported_modules(src, package, filename=rel)
        assert not (imported & REMOVED_NETWORKED_MODULE_NAMES), (rel, imported & REMOVED_NETWORKED_MODULE_NAMES)

    # 2. Fresh-process runtime sys.modules verification for all offline CLI entrypoints.
    repo = _make_golden_repo(tmp_path / "repo")
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    probe = (
        "import sys\n"
        "from goodfence.cli import main\n"
        "rc = main(sys.argv[1:])\n"
        f"roots = set({sorted(FORBIDDEN_ROOTS)!r})\n"
        f"subs = tuple({sorted(FORBIDDEN_SUBMODULES)!r})\n"
        f"exact = set({sorted(REMOVED_NETWORKED_MODULE_NAMES)!r})\n"
        "loaded = sorted(m for m in sys.modules if m in exact "
        "or m.split('.', 1)[0] in roots "
        "or any(m == s or m.startswith(s + '.') for s in subs))\n"
        "assert rc == 0, rc\n"
        "assert not loaded, f'unexpected modules loaded: {loaded}'\n"
    )
    for argv in (
        ["review", "pack", "--root", str(repo), "--target", "main"],
        ["review", "pack", "--root", str(repo), "--target", "main", "--dry-run"],
        ["review", "--root", str(repo), "--target", "main", "--dry-run"],
    ):
        res = subprocess.run([sys.executable, "-P", "-B", "-c", probe, *argv], env=env, capture_output=True, text=True)
        assert res.returncode == 0, res.stderr + res.stdout


def test_storage_open_storage_dir_and_run_guarded_unit_contracts(tmp_path: Path, capsys) -> None:
    safe_dir = tmp_path / "safe"
    with storage.open_storage_dir(safe_dir, (), create=True) as (fd, target):
        assert target == safe_dir.resolve()
        assert stat.S_ISDIR(os.fstat(fd).st_mode)

    link = tmp_path / "leaf_link"
    link.symlink_to(safe_dir)
    with pytest.raises(PermissionError, match="refusing symlink"):
        with storage.open_storage_dir(link, (), create=False):
            pass

    repo_root = tmp_path / "git_root"
    repo_root.mkdir()
    with pytest.raises(PermissionError, match="strictly outside git"):
        with storage.open_storage_dir(repo_root / "sub", (repo_root,), create=True):
            pass

    assert offline.run_guarded(lambda _sig: 0) == 0
    assert offline.run_guarded(lambda _sig: (_ for _ in ()).throw(SecretRefusal("secret\x1b[31m"))) == 3
    err = capsys.readouterr().err
    assert "REFUSED:" in err and "\x1b" not in err
    assert offline.run_guarded(lambda _sig: (_ for _ in ()).throw(PackScopeRefusal("scope"))) == 3
    capsys.readouterr()
    assert offline.run_guarded(lambda _sig: (_ for _ in ()).throw(PackGitError("git fail"))) == 2
    assert "ERROR:" in capsys.readouterr().err
    assert offline.run_guarded(lambda _sig: (_ for _ in ()).throw(UserConfigError("bad cfg"))) == 2
    assert "ERROR:" in capsys.readouterr().err
    with pytest.raises(TypeError):
        offline.run_review_dry_run(tmp_path, misspelled_kwarg=True)


def test_storage_world_writable_dir_and_foreign_owner_uid_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ported storage trust controls: world-writable dirs, non-root sticky, foreign UID, and symlink leaf via `..`."""
    # 1. World-writable directory (non-sticky 0o777) rejected as ancestor and as target.
    ww_parent = tmp_path / "ww_parent"
    ww_parent.mkdir(mode=0o700)
    ww_child = ww_parent / "out"
    ww_parent.chmod(0o777)
    try:
        with pytest.raises(PermissionError, match="untrusted owner or permissions"):
            with storage.open_storage_dir(ww_child, (), create=True):
                pass
        assert not ww_child.exists()
    finally:
        ww_parent.chmod(0o700)

    ww_target = tmp_path / "ww_target"
    ww_target.mkdir(mode=0o700)
    ww_target.chmod(0o777)
    try:
        with pytest.raises(PermissionError, match="untrusted owner or permissions"):
            with storage.open_storage_dir(ww_target, (), create=False):
                pass
        # Non-root sticky world-writable (0o1777 owned by current non-root user) is still rejected.
        if os.geteuid() != 0:
            ww_target.chmod(0o1777)
            with pytest.raises(PermissionError, match="untrusted owner or permissions"):
                with storage.open_storage_dir(ww_target, (), create=False):
                    pass
    finally:
        ww_target.chmod(0o700)

    # 2. Foreign-owner UID on ancestor or target rejected by _check_trust.
    foreign_dir = tmp_path / "foreign_dir"
    foreign_dir.mkdir(mode=0o700)
    real_fstat = os.fstat
    target_ino = foreign_dir.stat().st_ino

    def _foreign_fstat(fd: int):
        st = real_fstat(fd)
        if st.st_ino == target_ino:
            fields = list(st)
            fields[4] = 42424
            return os.stat_result(fields)
        return st

    with monkeypatch.context() as patch:
        patch.setattr(storage.os, "fstat", _foreign_fstat)
        with pytest.raises(PermissionError, match="untrusted owner or permissions"):
            with storage.open_storage_dir(foreign_dir / "nested", (), create=True):
                pass
    assert not (foreign_dir / "nested").exists()

    # 3. Symlink leaf reached via `child/..` traversal is still refused.
    alias = tmp_path / "alias"
    real_target = tmp_path / "real_target"
    (real_target / "child").mkdir(parents=True)
    alias.symlink_to(real_target, target_is_directory=True)
    with pytest.raises(PermissionError, match="refusing symlink"):
        with storage.open_storage_dir(alias / "child" / "..", (), create=False):
            pytest.fail("followed a storage leaf symlink via ..")


def test_validate_out_dir_owner_check_and_relative_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """`validate_out_dir` rejects non-current-UID (e.g. root-owned) `--out` and escapes control chars."""
    root_owned = tmp_path / "root_owned_out"
    root_owned.mkdir(mode=0o755)
    target_ino = root_owned.stat().st_ino
    real_fstat = os.fstat

    def _root_fstat(fd: int):
        st = real_fstat(fd)
        if st.st_ino == target_ino:
            fields = list(st)
            fields[4] = 0  # Passes _walk (uids includes 0) but must fail validate_out_dir owner check.
            return os.stat_result(fields)
        return st

    if os.geteuid() != 0:
        with monkeypatch.context() as patch:
            patch.setattr(storage.os, "fstat", _root_fstat)
            with pytest.raises(UserConfigError, match="not owned by current user"):
                offline.validate_out_dir(root_owned, (), create=False)

    # Relative --out outside repo succeeds with escaped terminal display; inside repo fails escaped.
    repo = _make_golden_repo(tmp_path / "rel_repo")
    monkeypatch.chdir(repo)
    name = "pack-\x1b\u202e"
    outside = Path("..") / name
    assert cli_main(["review", "pack", "--root", ".", "--target", "main", "--out", str(outside)]) == 0
    stdout = capsys.readouterr().out
    assert (outside / "MANIFEST.json").is_file()
    assert r"../pack-\x1b\u202e" in stdout and "\x1b" not in stdout and "\u202e" not in stdout
    assert cli_main(["review", "pack", "--root", ".", "--target", "main", "--out", name]) == 2
    stderr = capsys.readouterr().err
    assert r"pack-\x1b\u202e" in stderr and "\x1b" not in stderr and "\u202e" not in stderr


@pytest.mark.parametrize("failure", ["file-open", "file-sync", "dir-sync", "signal"])
def test_interrupted_pack_write_cleans_up_partial_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str,
) -> None:
    """Interrupted or failing `_write_pack_to_dir_fd` cleans up every partial member and allows clean retry."""
    repo = _make_golden_repo(tmp_path / "repo")
    out = tmp_path / "out_cleanup"
    real_open = os.open
    real_fsync = os.fsync
    file_opens = 0

    def _fail_eio(*_a, **_kw):
        raise OSError(errno.EIO, "injected write failure")

    with monkeypatch.context() as patch:
        if failure == "file-open":
            def _open_fail(path, flags, *args, **kwargs):
                nonlocal file_opens
                if flags == offline._PACK_FILE_FLAGS:
                    file_opens += 1
                    if file_opens == 2:
                        _fail_eio()
                return real_open(path, flags, *args, **kwargs)
            patch.setattr(offline.os, "open", _open_fail)
        elif failure == "file-sync":
            syncs = 0
            def _fsync_file_fail(fd: int):
                nonlocal syncs
                if not stat.S_ISDIR(os.fstat(fd).st_mode):
                    syncs += 1
                    if syncs == 2:
                        _fail_eio()
                return real_fsync(fd)
            patch.setattr(offline.os, "fsync", _fsync_file_fail)
        elif failure == "dir-sync":
            def _fsync_dir_fail(fd: int):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    _fail_eio()
                return real_fsync(fd)
            patch.setattr(offline.os, "fsync", _fsync_dir_fail)
        elif failure == "signal":
            def _fsync_sig(fd: int):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
                return real_fsync(fd)
            patch.setattr(offline.os, "fsync", _fsync_sig)

        rc = offline.run_offline_pack(repo, target_ref="main", out_dir=out)
        assert rc == (128 + signal.SIGTERM if failure == "signal" else 2)

    # All partially created files and `b/` must be rolled back completely.
    assert out.is_dir() and list(out.iterdir()) == []
    # Retry into the cleaned directory succeeds cleanly.
    assert offline.run_offline_pack(repo, target_ref="main", out_dir=out) == 0
    assert (out / "MANIFEST.json").is_file() and (out / "b").is_dir()


def test_review_signals_thread_safe_and_preserves_sig_ign(tmp_path: Path) -> None:
    """Worker threads run offline pack cleanly and ignored SIGHUP stays ignored."""
    repo = _make_golden_repo(tmp_path / "repo")
    with ThreadPoolExecutor(1) as pool:
        assert pool.submit(offline.run_offline_pack, repo, target_ref="main", dry_run=True).result() == 0
    previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        with offline._review_signals():
            assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGHUP, previous)


def test_review_cli_help_and_removed_network_flags(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`review --help` documents `review pack`; removed networked flags and bare `review` exit 2."""
    with pytest.raises(SystemExit) as help_exc:
        cli_main(["review", "--help"])
    assert help_exc.value.code == 0
    help_out = capsys.readouterr().out
    assert "review pack" in help_out
    for removed in ("--with", "--arbitrate", "--allow-self-arbitration", "--timeout", "providers.toml"):
        assert removed not in help_out

    with pytest.raises(SystemExit) as pack_help_exc:
        cli_main(["review", "pack", "--help"])
    assert pack_help_exc.value.code == 0
    assert "goodfence review pack" in capsys.readouterr().out

    # Bare `goodfence review` without `pack` or `--dry-run` exits 2 with guidance.
    repo = _make_golden_repo(tmp_path / "repo")
    assert cli_main(["review", "--root", str(repo), "--target", "main"]) == 2
    assert "review pack" in capsys.readouterr().err

    # Removed networked flags fail closed with argparse exit 2 on both `review` and `review pack`.
    for bad_argv in (
        ["review", "--with", "alpha", "--root", str(repo), "--target", "main"],
        ["review", "--arbitrate", "judge", "--root", str(repo), "--target", "main"],
        ["review", "--allow-self-arbitration", "--root", str(repo), "--target", "main"],
        ["review", "--timeout", "10", "--dry-run", "--root", str(repo), "--target", "main"],
        ["review", "--providers", "x.toml", "--dry-run", "--root", str(repo), "--target", "main"],
        ["review", "--policy", "p.toml", "--dry-run", "--root", str(repo), "--target", "main"],
        ["review", "pack", "--with", "alpha", "--root", str(repo), "--target", "main"],
        ["review", "pack", "--arbitrate", "judge", "--root", str(repo), "--target", "main"],
        ["review", "pack", "--allow-self-arbitration", "--root", str(repo), "--target", "main"],
        ["review", "pack", "--timeout", "10", "--root", str(repo), "--target", "main"],
        ["review", "pack", "--providers", "x.toml", "--root", str(repo), "--target", "main"],
        ["review", "pack", "--policy", "p.toml", "--root", str(repo), "--target", "main"],
    ):
        with pytest.raises(SystemExit) as bad_exc:
            cli_main(bad_argv)
        assert bad_exc.value.code == 2
        capsys.readouterr()


def test_b_dir_open_failure_rolls_back_created_b_and_preserves_preexisting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`os.open('b')` failure after `os.mkdir('b')` removes the new `b/` so retry succeeds; pre-existing `b/` stays."""
    repo = _make_golden_repo(tmp_path / "repo")
    out = tmp_path / "retry_out"
    real_open = os.open

    def _fail_b_open(path, flags, *args, **kwargs):
        if path == "b" and flags == offline._DIR_FLAGS:
            raise OSError(errno.EIO, "injected open('b') failure")
        return real_open(path, flags, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(offline.os, "open", _fail_b_open)
        first_rc = offline.run_offline_pack(repo, target_ref="main", out_dir=out)
    assert first_rc == 2
    assert os.listdir(out) == []

    retry_rc = offline.run_offline_pack(repo, target_ref="main", out_dir=out)
    assert retry_rc == 0
    assert (out / "MANIFEST.json").is_file() and (out / "b").is_dir()

    # Pre-existing `b/` (racing writer before mkdir) is never deleted on FileExistsError rollback.
    preexisting = tmp_path / "preexisting_out"
    (preexisting / "b").mkdir(parents=True, mode=0o700)
    (preexisting / "b" / "keep").write_bytes(b"keep")
    pack = build_evidence_pack(repo, target_ref="main")
    dir_fd = os.open(preexisting, offline._DIR_FLAGS)
    try:
        with pytest.raises(FileExistsError):
            offline._write_pack_to_dir_fd(dir_fd, pack, offline.RunSignals())
    finally:
        os.close(dir_fd)
    assert (preexisting / "b" / "keep").read_bytes() == b"keep"


@pytest.mark.parametrize(
    "verb",
    [["review", "--dry-run"], ["review", "pack", "--dry-run"], ["review", "pack"]],
)
def test_worktree_and_detached_admin_refusal_matrix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], verb: list[str],
) -> None:
    """Refuse `--out` inside main repo, linked worktree, both Git admin roots, detached gitdir, reverse dir, or failed discovery."""
    repo = _make_golden_repo(tmp_path / "repo")
    wt = tmp_path / "linked_wt"
    git_run(repo, "worktree", "add", "-b", "wt", str(wt))
    roots, err = git_io.resolve_git_worktree_paths(wt)
    assert err is None and len(roots) == 4

    # 1. All 4 roots from linked worktree (main repo, linked wt, main .git, worktree gitdir) + reverse main->wt.
    targets = [(wt, r / "out") for r in roots] + [(repo, wt / "rev_out")]
    for root, bad in targets:
        assert cli_main([*verb, "--root", str(root), "--target", "main", "--out", str(bad)]) == 2
        assert "strictly outside git" in capsys.readouterr().err
        assert not bad.exists()

    # 2. Detached bare admin root outside every worktree toplevel so a toplevel-only check cannot satisfy confinement.
    bare_git = tmp_path / "detached_admin.git"
    git_run(tmp_path, "clone", "--bare", str(repo), str(bare_git))
    bare_wt = tmp_path / "bare_wt"
    git_run(bare_git, "worktree", "add", "-b", "wt-bare", str(bare_wt), "feat/change")
    bare_roots, bare_err = git_io.resolve_git_worktree_paths(bare_wt)
    assert bare_err is None and bare_git.resolve() in bare_roots
    for detached_admin in (bare_git / "out", bare_git / "worktrees" / "bare_wt" / "out"):
        assert cli_main([*verb, "--root", str(bare_wt), "--target", "main", "--out", str(detached_admin)]) == 2
        assert "strictly outside git" in capsys.readouterr().err
        assert not detached_admin.exists()

    # 3. Failed `git worktree list` discovery fails closed with exit 2 and creates nothing.
    real_git = git_io.run_git_bytes
    ext_out = tmp_path / "ext_unlistable"
    with monkeypatch.context() as patch:
        patch.setattr(
            git_io,
            "run_git_bytes",
            lambda r, a, **k: (1, b"", b"failed") if a[:2] == ["worktree", "list"] else real_git(r, a, **k),
        )
        assert cli_main([*verb, "--root", str(wt), "--target", "main", "--out", str(ext_out)]) == 2
        capsys.readouterr()
    assert not ext_out.exists()


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP])
def test_delivered_signal_rolls_back_and_restores_handler(tmp_path: Path, signum: signal.Signals) -> None:
    """Real SIGTERM/SIGHUP delivery latches, rolls back partial output, restores prior handler, and exits 128+sig."""
    repo, out = _make_golden_repo(tmp_path / "repo"), tmp_path / "out"
    code = (
        "import os, signal, stat, sys\nfrom pathlib import Path\nfrom goodfence.review import offline\n"
        "repo, out, sig = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])\n"
        "signal.signal(sig, signal.SIG_DFL); sync = os.fsync\n"
        "def hit(fd):\n    if stat.S_ISDIR(os.fstat(fd).st_mode): os.kill(os.getpid(), sig)\n    return sync(fd)\n"
        "os.fsync = hit\nrc = offline.run_offline_pack(repo, target_ref='main', out_dir=out)\n"
        "assert signal.getsignal(sig) == signal.SIG_DFL\nraise SystemExit(rc)\n"
    )
    res = subprocess.run(
        [sys.executable, "-P", "-B", "-c", code, str(repo), str(out), str(int(signum))],
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 128 + signum, res.stderr
    assert list(out.iterdir()) == []


def test_keyboard_interrupt_rolls_back_partial_pack(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """SIGINT (`KeyboardInterrupt`, BaseException) rolls back partial pack files."""
    repo, out, seen = _make_golden_repo(tmp_path / "repo"), tmp_path / "out", []
    sync = os.fsync

    def _hit(fd: int) -> None:
        seen.append(fd)
        if len(seen) == 2:
            raise KeyboardInterrupt
        sync(fd)

    monkeypatch.setattr(offline.os, "fsync", _hit)
    with pytest.raises(KeyboardInterrupt):
        offline.run_offline_pack(repo, target_ref="main", out_dir=out)
    assert list(out.iterdir()) == []


def test_created_storage_dirs_are_private_under_any_umask(tmp_path: Path) -> None:
    """`storage.open_storage_dir(..., create=True)` creates every directory 0700 even under umask 0."""
    old = os.umask(0)
    try:
        with storage.open_storage_dir(tmp_path / "a" / "b", (), create=True):
            pass
    finally:
        os.umask(old)
    assert [stat.S_IMODE((tmp_path / p).stat().st_mode) for p in ("a", "a/b")] == [0o700, 0o700]


def test_closed_stdout_pipe_after_publication_exits_zero(tmp_path: Path) -> None:
    """A closed stdout pipe does not turn a published pack or summary print into exit 120 / BrokenPipeError."""
    repo, out = _make_golden_repo(tmp_path / "repo"), tmp_path / "closed_out"
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONDONTWRITEBYTECODE": "1"}

    # 1. Full CLI `review pack --out` with closed stdout pipe publishes pack and exits 0.
    r_fd, w_fd = os.pipe()
    os.close(r_fd)
    try:
        res = subprocess.run(
            [sys.executable, "-P", "-B", "-m", "goodfence", "review", "pack",
             "--root", str(repo), "--target", "main", "--out", str(out)],
            env=env,
            stdout=w_fd,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
    finally:
        os.close(w_fd)
    assert res.returncode == 0, res.stderr
    assert (out / "MANIFEST.json").is_file()

    # 2. Direct `print_dry_run_summary` on a closed stdout pipe also exits 0 (not 120).
    r_fd2, w_fd2 = os.pipe()
    os.close(r_fd2)
    try:
        res2 = subprocess.run(
            [sys.executable, "-P", "-B", "-c",
             "import sys; from pathlib import Path; "
             "from goodfence.review.pack import build_evidence_pack; "
             "from goodfence.review.offline import print_dry_run_summary; "
             "print_dry_run_summary(build_evidence_pack(Path(sys.argv[1]), target_ref='main'))",
             str(repo)],
            env=env,
            stdout=w_fd2,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
    finally:
        os.close(w_fd2)
    assert res2.returncode == 0, res2.stderr
