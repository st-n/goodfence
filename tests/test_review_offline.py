"""Tests for offline review extraction (`review/storage.py`, `review/offline.py`, `review pack`)."""

from __future__ import annotations

import ast
import io
import os
from pathlib import Path
import stat
import subprocess
import sys

import pytest

from goodfence.cli import main as cli_main
from goodfence.review import offline, storage
from goodfence.review.pack import PackGitError, PackScopeRefusal, build_evidence_pack
from goodfence.review.secrets import SecretRefusal, UserConfigError, fixture_allowlist
from tests._kit import git_commit_all, git_init_and_commit, git_run

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_STDLIB_NET = frozenset({
    "socket", "ssl", "http", "urllib.request", "urllib.error", "ftplib", "smtplib", "xmlrpc",
})
NETWORKED_REVIEW_MODULES = frozenset({
    "goodfence.review.providers",
    "goodfence.review.runner",
    "goodfence.review.arbitrate",
    "goodfence.review.arbitration_contract",
    "goodfence.review.http_child",
    "goodfence.review.egress_policy",
})


def _make_golden_repo(root: Path) -> Path:
    git_init_and_commit(
        root,
        {
            "pkg/calc.py": "def scale_metric(v):\n    return v * 2\n",
            "pkg/app.py": "from pkg.calc import scale_metric\n\ndef compute_score(x):\n    return scale_metric(x) + 1\n",
            "pkg/caller.py": "from pkg.app import compute_score\n\ndef run_case():\n    return compute_score(4)\n",
        },
        "init",
    )
    git_run(root, "checkout", "-b", "feat/change")
    (root / "pkg/app.py").write_text(
        "from pkg.calc import scale_metric\n\ndef compute_score(x):\n    return scale_metric(x) + 2\n",
        encoding="utf-8",
    )
    git_commit_all(root, "change compute_score")
    return root


def _extract_pack_sha256(stdout: str) -> str:
    for line in stdout.splitlines():
        if line.strip().startswith("pack_sha256:"):
            return line.split(":", 1)[1].strip()
    raise AssertionError(f"pack_sha256 not found in output:\n{stdout}")


@pytest.mark.parametrize("include_context", [False, True])
def test_review_pack_and_dry_run_alias_match_golden_pack_digest(tmp_path: Path, capsys, include_context: bool) -> None:
    repo = _make_golden_repo(tmp_path / "repo")
    golden = build_evidence_pack(repo, target_ref="main", include_context=include_context)
    extra = ["--include-context"] if include_context else []

    for argv, expected_header in (
        (["review", "pack", "--root", str(repo), "--target", "main", *extra], "goodfence review pack: OK"),
        (["review", "pack", "--root", str(repo), "--target", "main", "--dry-run", *extra], "goodfence review pack --dry-run: OK"),
        (["review", "--root", str(repo), "--target", "main", "--dry-run", *extra], "goodfence review --dry-run: OK"),
    ):
        rc = cli_main(argv)
        out = capsys.readouterr()
        assert rc == 0, out.err
        assert expected_header in out.out
        assert _extract_pack_sha256(out.out) == golden.digest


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
    # 1. Static AST verification on review/storage.py and review/offline.py.
    for rel in ("src/goodfence/review/storage.py", "src/goodfence/review/offline.py"):
        tree = ast.parse((ROOT / rel).read_text("utf-8"), filename=rel)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
                for alias in node.names:
                    imported.add(f"{node.module}.{alias.name}")
        for name in imported:
            root_mod = name.split(".", 1)[0]
            assert name not in FORBIDDEN_STDLIB_NET and root_mod not in FORBIDDEN_STDLIB_NET, (rel, name)
            assert name not in NETWORKED_REVIEW_MODULES, (rel, name)

    # 2. Fresh-process runtime sys.modules verification for all offline CLI entrypoints.
    repo = _make_golden_repo(tmp_path / "repo")
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    probe = (
        "import json, sys\n"
        "from goodfence.cli import main\n"
        "rc = main(sys.argv[1:])\n"
        "loaded = sorted(m for m in sys.modules if m in "
        f"{sorted(NETWORKED_REVIEW_MODULES | FORBIDDEN_STDLIB_NET)!r} "
        "or m.split('.', 1)[0] in {'socket', 'ssl', 'http', 'ftplib', 'smtplib', 'xmlrpc'})\n"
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
