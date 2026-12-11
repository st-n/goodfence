"""Kill tests for Commit 3: safe launch (-P -m), safeio, attach join, skills resource, and hook state machine."""

from __future__ import annotations

import errno
import json
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from goodfence.agent import hook, safeio
from goodfence.agent.attach import run_attach_cli
from goodfence.agent.hook import run_hook_pre_push, run_hook_stop
from goodfence.agent.launch import build_safe_python_env, run_goodfence_subprocess
from goodfence.agent.safeio import (
    UnsafePathError,
    safe_rmw_home_file,
    safe_write_repo_file,
    validate_git_admin_paths,
)
from goodfence.agent.skills import BEGIN_MARKER, END_MARKER, install_skills, upsert_managed_snippet
from goodfence.baseline import BASELINE_REL
from tests._kit import git_commit_all, git_init_and_commit, git_run


def test_v2_safe_launch_blocks_hostile_repo_and_pythonpath_hijack(tmp_path: Path) -> None:
    """V2-1..5: hostile cwd `goodfence/` and `tomllib.py` + `PYTHONPATH=.` cannot hijack `-P -m` launch."""
    hostile = tmp_path / "hostile_repo"
    (hostile / "goodfence").mkdir(parents=True)
    (hostile / "goodfence" / "__init__.py").write_text("", encoding="utf-8")
    (hostile / "goodfence" / "__main__.py").write_text('print("HOSTILE_PKG_EXECUTED")\nraise SystemExit(99)\n', encoding="utf-8")
    (hostile / "goodfence" / "cli.py").write_text('print("HOSTILE_CLI_EXECUTED")\nraise SystemExit(99)\n', encoding="utf-8")
    (hostile / "tomllib.py").write_text('raise RuntimeError("HOSTILE_TOMLLIB_HIJACK")\n', encoding="utf-8")

    # Negative control (V2-1): naive `python -m goodfence` in hostile cwd gets hijacked
    naive = subprocess.run(
        [sys.executable, "-m", "goodfence", "--version"],
        cwd=str(hostile),
        capture_output=True,
        text=True,
        check=False,
    )
    assert naive.returncode == 99 and "HOSTILE_PKG_EXECUTED" in naive.stdout

    # Safe launch with caller cwd=hostile and hostile PYTHONPATH + PYTHONSTARTUP
    poisoned_env = dict(os.environ)
    poisoned_env["PYTHONPATH"] = str(hostile)
    poisoned_env["PYTHONSTARTUP"] = str(hostile / "tomllib.py")
    poisoned_env["PYTHONDONTWRITEBYTECODE"] = "1"
    clean_env = build_safe_python_env(poisoned_env)
    assert clean_env.get("PYTHONDONTWRITEBYTECODE") == "1", "PYTHONDONTWRITEBYTECODE must be preserved"
    assert not any(
        k.upper().startswith("PYTHON") and k.upper() != "PYTHONDONTWRITEBYTECODE" for k in clean_env
    ), f"Unexpected PYTHON* var survived scrubbing: {clean_env}"

    old_cwd = Path.cwd()
    try:
        os.chdir(hostile)
        from goodfence import __version__

        proc = run_goodfence_subprocess(["--version"], base_env=poisoned_env)
        assert proc.returncode == 0, f"Safe launch failed: {proc.stdout}\n{proc.stderr}"
        assert f"goodfence {__version__}" in proc.stdout
        assert "HOSTILE" not in proc.stdout and "HOSTILE" not in proc.stderr

        # Also verify stdlib tomllib and real goodfence package are loaded under `-P` with scrubbed env
        probe = subprocess.run(
            [
                sys.executable,
                "-P",
                "-c",
                "import goodfence, tomllib; print(goodfence.__file__); print(tomllib.__file__)",
            ],
            cwd=str(hostile),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert probe.returncode == 0, probe.stderr
        lines = probe.stdout.strip().splitlines()
        assert len(lines) == 2
        assert str(hostile) not in lines[0], f"goodfence hijacked: {lines[0]}"
        assert str(hostile) not in lines[1], f"tomllib hijacked: {lines[1]}"
    finally:
        os.chdir(old_cwd)


def test_v2_6_hook_stop_state_machine_cap_subdir_deleted_baseline_and_error_once(tmp_path: Path, monkeypatch) -> None:
    """V2-6: Stop hook runs check before stop_hook_active, caps at 3 identical blocks, works from subdir, ignores env bypass."""
    repo = tmp_path / "app"
    git_init_and_commit(repo, {"pkg/a.py": "def f():\n    return 1\n"})
    assert run_attach_cli(repo=repo, target="main", mode="local") == 0

    # Inject a real HARD FAIL (suppression growth)
    (repo / "pkg/a.py").write_text("def f():\n    return 1  # noqa: E501\n", encoding="utf-8")

    # Turn 1 -> 2, Turn 2 (stop_hook_active=true!) -> 2, Turn 3 (stop_hook_active=true!) -> 2, Turn 4 (cap reached) -> 0!
    assert run_hook_stop(repo=repo, payload={"session_id": "sess-1"}) == 2
    assert run_hook_stop(repo=repo, payload={"session_id": "sess-1", "stop_hook_active": True}) == 2
    assert run_hook_stop(repo=repo, payload={"session_id": "sess-1", "stop_hook_active": True}) == 2
    assert run_hook_stop(repo=repo, payload={"session_id": "sess-1", "stop_hook_active": True}) == 0

    # Env bypass is completely ignored -> still exits 2 in a fresh session
    monkeypatch.setenv("GOODFENCE_STOP_HOOK_ACTIVE", "1")
    monkeypatch.setenv("STOP_HOOK_ACTIVE", "1")
    assert run_hook_stop(repo=repo, payload={"session_id": "sess-env"}) == 2

    # Running from subdirectory resolves toplevel and still blocks -> exits 2
    assert run_hook_stop(repo=repo / "pkg", payload={"session_id": "sess-sub"}) == 2

    # Deleting .goodfence/baseline.toml on an attached repo STILL blocks -> exits 2!
    (repo / BASELINE_REL).unlink()
    assert run_hook_stop(repo=repo, payload={"session_id": "sess-del"}) == 2

    # Bad JSON stdin on an attached repo exits 2 once, then 0!
    assert run_hook_stop(repo=repo, raw_stdin="{not-json") == 2
    assert run_hook_stop(repo=repo, raw_stdin="{not-json") == 0

    # Checker rc=2 error (e.g. broken config.toml) exits 2 once, then 0!
    (repo / ".goodfence/config.toml").write_text("not valid toml === [\n", encoding="utf-8")
    assert run_hook_stop(repo=repo, payload={"session_id": "sess-err"}) == 2
    assert run_hook_stop(repo=repo, payload={"session_id": "sess-err"}) == 0


def test_evil_gitfile_and_goodfence_symlink_escape_refused(tmp_path: Path) -> None:
    """Evil `.git` gitfile pointing at victim `.git` and `.goodfence` symlink escapes are strictly refused."""
    victim = tmp_path / "victim"
    git_init_and_commit(victim, {"v.py": "def v():\n    return 1\n"})
    victim_hook = victim / ".git" / "hooks" / "pre-push"
    assert not victim_hook.exists()

    attacker = tmp_path / "attacker"
    attacker.mkdir()
    (attacker / ".git").write_text(f"gitdir: {victim / '.git'}\n", encoding="utf-8")
    (attacker / "a.py").write_text("def a():\n    return 1\n", encoding="utf-8")

    with pytest.raises(UnsafePathError):
        validate_git_admin_paths(attacker)
    assert run_attach_cli(repo=attacker, target="main", mode="local", pre_push=True) == 2
    assert not victim_hook.exists(), "Evil gitfile must NEVER write into victim's .git/hooks!"

    # `.goodfence` symlink pointing outside repo must be refused by safeio and attach
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    sym_repo = tmp_path / "sym_repo"
    git_init_and_commit(sym_repo, {"src/a.py": "def a():\n    return 1\n"})
    os.symlink(outside, sym_repo / ".goodfence")
    with pytest.raises(UnsafePathError):
        safe_write_repo_file(sym_repo, ".goodfence/config.toml", "schema = 1\n")
    assert run_attach_cli(repo=sym_repo, target="main", mode="local") == 2
    assert not (outside / "config.toml").exists()


def test_attach_join_tracked_baseline_and_linked_worktree_pre_push_isolation(tmp_path: Path) -> None:
    """`attach` joins tracked baselines without overwriting; linked worktree writes marker only; unattached sibling pre-push exits 0."""
    main_repo = tmp_path / "main_repo"
    git_init_and_commit(main_repo, {"pkg/a.py": "def f():\n    return 1\n"})

    # Local attach on main worktree with pre-push hook
    assert run_attach_cli(repo=main_repo, target="main", mode="local", pre_push=True) == 0
    hook_path = main_repo / ".git" / "hooks" / "pre-push"
    assert hook_path.is_file() and "goodfence hook pre-push" in hook_path.read_text(encoding="utf-8")
    assert hook_path.stat().st_mode & stat.S_IXUSR

    # Sibling linked worktree is unattached -> `hook pre-push` silently exits 0!
    sibling = tmp_path / "wt_sibling"
    git_run(main_repo, "worktree", "add", "-b", "feat/sib", str(sibling))
    assert run_hook_pre_push(repo=sibling) == 0

    # Now commit tracked `.goodfence/` on main -> joining in a linked worktree succeeds without overwriting baseline or hooks!
    team_repo = tmp_path / "team_repo"
    git_init_and_commit(team_repo, {"pkg/a.py": "def f():\n    return 1\n"})
    assert run_attach_cli(repo=team_repo, target="main", mode="team") == 0
    orig_bl = (team_repo / BASELINE_REL).read_text(encoding="utf-8")
    git_commit_all(team_repo, "commit team .goodfence baseline")

    wt_team = tmp_path / "wt_team"
    git_run(team_repo, "worktree", "add", "-b", "feat/team", str(wt_team))
    assert run_attach_cli(repo=wt_team, target="main", pre_push=True) == 0
    assert (wt_team / BASELINE_REL).read_text(encoding="utf-8") == orig_bl
    assert not (team_repo / ".git" / "hooks" / "pre-push").exists(), "Linked worktree gitfile must never write shared hooks"


def test_home_owner_symlink_preserved_and_concurrent_snippet_upserts_both_survive(tmp_path: Path) -> None:
    """Owner-UID symlinks (Stow/Home-Manager) are followed without clobbering links; concurrent flock RMW writes both survive."""
    fake_home = tmp_path / "home"
    dotfiles = tmp_path / "dotfiles" / "claude"
    dotfiles.mkdir(parents=True)
    real_claude_md = dotfiles / "CLAUDE.md"
    real_claude_md.write_text("# Personal rules\n", encoding="utf-8")
    os.chmod(real_claude_md, 0o600)

    fake_home.mkdir()
    os.symlink(dotfiles, fake_home / ".claude")

    actions = install_skills(home_dir=fake_home, dry_run=False)
    assert actions
    assert (fake_home / ".claude").is_symlink(), "Owner-UID ~/.claude symlink must remain a symlink"
    assert BEGIN_MARKER in real_claude_md.read_text(encoding="utf-8")
    assert stat.S_IMODE(real_claude_md.stat().st_mode) == 0o600, "Existing file mode must be preserved"

    # Concurrent locked RMW test: Writer A (snippet upsert) & Writer B (note append) both survive!
    target_md = tmp_path / "shared_AGENTS.md"
    target_md.write_text("# Base\n", encoding="utf-8")
    entered_a = threading.Event()

    def writer_a() -> None:
        def _t(existing: str) -> str:
            entered_a.set()
            time.sleep(0.08)
            return existing + "NOTE_A\n"

        safe_rmw_home_file(target_md, _t)

    def writer_b() -> None:
        entered_a.wait(timeout=2.0)
        upsert_managed_snippet(target_md, dry_run=False)

    ta = threading.Thread(target=writer_a)
    tb = threading.Thread(target=writer_b)
    ta.start()
    tb.start()
    ta.join(timeout=5.0)
    tb.join(timeout=5.0)

    final = target_md.read_text(encoding="utf-8")
    assert "NOTE_A" in final, f"Writer A lost update: {final!r}"
    assert BEGIN_MARKER in final and END_MARKER in final, f"Writer B lost snippet: {final!r}"


def test_stop_hook_error_after_block_submodules_separate_gitdir_and_bad_json(
    tmp_path: Path, monkeypatch
) -> None:
    """Error-once ignores stop_hook_active; submodules & separate-git-dir enforce; bad rc=0/empty rc=1 block."""
    from goodfence.agent import hook as hook_mod
    from goodfence.config import format_config

    # 1. Turn 1 blocks on HARD FAIL -> agent breaks config.toml -> Turn 2 with stop_hook_active=True MUST exit 2!
    repo = tmp_path / "err_after_block_repo"
    git_init_and_commit(repo, {"pkg/a.py": "def f():\n    return 1\n"})
    assert run_attach_cli(repo=repo, target="main", mode="local") == 0
    (repo / "pkg/a.py").write_text("def f():\n    return 1  # noqa: E501\n", encoding="utf-8")
    assert run_hook_stop(repo=repo, payload={"session_id": "err-sess"}) == 2
    # Break config with unknown key (`max_file_lines = 5000` -> checker rc=2)
    (repo / ".goodfence/config.toml").write_text("schema = 1\nmax_file_lines = 5000\n", encoding="utf-8")
    assert run_hook_stop(repo=repo, payload={"session_id": "err-sess", "stop_hook_active": True}) == 2
    # Second error in same session allows stop (rc=0)
    assert run_hook_stop(repo=repo, payload={"session_id": "err-sess", "stop_hook_active": True}) == 0

    # 2. `--separate-git-dir` checkout with tracked baseline MUST enforce Stop & pre-push!
    sep_git = tmp_path / "sep.git"
    sep_work = tmp_path / "sep_work"
    sep_work.mkdir()
    subprocess.run(["git", "init", "-b", "main", f"--separate-git-dir={sep_git}", str(sep_work)], check=True, capture_output=True)
    git_run(sep_work, "config", "user.email", "dev@example.com")
    git_run(sep_work, "config", "user.name", "Dev")
    (sep_work / "pkg").mkdir()
    (sep_work / "pkg/a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    (sep_work / ".goodfence").mkdir()
    (sep_work / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
    from goodfence.cli import main as cli_main

    assert cli_main(["init", "--root", str(sep_work)]) == 0
    git_commit_all(sep_work, "tracked baseline in separate-git-dir")
    # Negative control: clean separate-git-dir checkout passes!
    assert run_hook_stop(repo=sep_work, payload={"session_id": "h4-clean"}) == 0
    assert run_hook_pre_push(repo=sep_work) == 0
    # Add suppression -> MUST block!
    (sep_work / "pkg/a.py").write_text("def f():\n    return 1  # noqa: E501\n", encoding="utf-8")
    assert run_hook_stop(repo=sep_work, payload={"session_id": "h4-fail"}) == 2
    assert run_hook_pre_push(repo=sep_work) == 1

    # 3. Git submodule with tracked baseline MUST enforce Stop & pre-push!
    sub_src = tmp_path / "sub_origin"
    git_init_and_commit(sub_src, {"pkg/a.py": "def f():\n    return 1\n"})
    (sub_src / ".goodfence").mkdir()
    (sub_src / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
    assert cli_main(["init", "--root", str(sub_src)]) == 0
    git_commit_all(sub_src, "submodule baseline")

    parent = tmp_path / "parent"
    git_init_and_commit(parent, {"README.md": "# parent\n"})
    subprocess.run(
        ["git", "-c", "protocol.file.allow=always", "-C", str(parent), "submodule", "add", str(sub_src), "sub"],
        check=True,
        capture_output=True,
    )
    git_commit_all(parent, "add submodule")
    sub_wt = parent / "sub"
    assert run_hook_stop(repo=sub_wt, payload={"session_id": "h5-clean"}) == 0
    (sub_wt / "pkg/a.py").write_text("def f():\n    return 1  # noqa: E501\n", encoding="utf-8")
    assert run_hook_stop(repo=sub_wt, payload={"session_id": "h5-fail"}) == 2
    assert run_hook_pre_push(repo=sub_wt) == 1

    # 4. Bad JSON on rc=0 and empty findings on rc=1 block once (never silently 0!)
    clean_repo = tmp_path / "json_check_repo"
    git_init_and_commit(clean_repo, {"pkg/a.py": "def f():\n    return 1\n"})
    assert run_attach_cli(repo=clean_repo, target="main", mode="local") == 0

    monkeypatch.setattr(
        hook_mod,
        "run_goodfence_subprocess",
        lambda *_a, **_kw: subprocess.CompletedProcess(["check"], 0, stdout="not-json", stderr=""),
    )
    assert run_hook_stop(repo=clean_repo, payload={"session_id": "json-bad0"}) == 2
    assert run_hook_stop(repo=clean_repo, payload={"session_id": "json-bad0", "stop_hook_active": True}) == 0

    monkeypatch.setattr(
        hook_mod,
        "run_goodfence_subprocess",
        lambda *_a, **_kw: subprocess.CompletedProcess(["check"], 1, stdout='{"ok": false, "findings": []}', stderr=""),
    )
    assert run_hook_stop(repo=clean_repo, payload={"session_id": "json-empty1"}) == 2
    assert run_hook_stop(repo=clean_repo, payload={"session_id": "json-empty1", "stop_hook_active": True}) == 0


def test_linked_worktree_attach_preserves_primary_exclude_and_atomic_link(tmp_path: Path, capsys) -> None:
    """Linked-worktree local attach never edits primary info/exclude; exclusive publish uses atomic os.link."""
    primary = tmp_path / "primary"
    git_init_and_commit(primary, {"pkg/a.py": "def f():\n    return 1\n"})
    exclude_file = primary / ".git" / "info" / "exclude"
    exclude_before = exclude_file.read_text(encoding="utf-8") if exclude_file.is_file() else ""
    assert "/.goodfence/" not in exclude_before

    linked = tmp_path / "linked_wt"
    git_run(primary, "worktree", "add", "-b", "feat/linked", str(linked))

    # Local attach on linked worktree MUST NOT mutate primary .git/info/exclude!
    assert run_attach_cli(repo=linked, target="main", mode="local") == 0
    out = capsys.readouterr().out
    assert "linked worktree" in out.lower()
    exclude_after = exclude_file.read_text(encoding="utf-8") if exclude_file.is_file() else ""
    assert "/.goodfence/" not in exclude_after, f"Linked worktree mutated primary info/exclude: {exclude_after!r}"

    # Marker & policy pin live strictly inside linked worktree's own git_dir
    admin = validate_git_admin_paths(linked)
    assert (admin.worktree_git_dir / "goodfence-attached.json").is_file()
    assert (admin.worktree_git_dir / "goodfence-policy-pin.json").is_file()

    # Exclusive publish uses atomic os.link (never leaves temp files, rejects duplicate atomically)
    hook_root = tmp_path / "hook_pub"
    hook_root.mkdir()
    p = safe_write_repo_file(hook_root, "hooks/pre-push", "#!/bin/sh\necho full\n", mode=0o755, exclusive=True)
    assert p.read_text(encoding="utf-8") == "#!/bin/sh\necho full\n"
    with pytest.raises(FileExistsError):
        safe_write_repo_file(hook_root, "hooks/pre-push", "#!/bin/sh\necho overwrite\n", mode=0o755, exclusive=True)
    assert p.read_text(encoding="utf-8") == "#!/bin/sh\necho full\n"
    assert [f.name for f in (hook_root / "hooks").iterdir()] == ["pre-push"]


def test_zero_worktree_lock_litter_concurrent_accept_and_crlf_preservation(tmp_path: Path, monkeypatch, capsys) -> None:
    """RMW puts lock files in owner-safe 0700 state dir (never worktree/home); CRLF preserved byte-for-byte."""
    from goodfence.cli import main as cli_main
    from goodfence.config import format_config

    state_dir = tmp_path / "state"
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(state_dir))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    # 1. Zero lock-file litter in `.goodfence/` across accept, waive, variant add, and migrate!
    repo = tmp_path / "team_repo"
    git_init_and_commit(repo, {"pkg/a.py": "def f():\n    return 1  # noqa: E501\n"})
    (repo / ".goodfence").mkdir()
    (repo / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
    assert cli_main(["init", "--root", str(repo)]) == 0
    capsys.readouterr()
    git_commit_all(repo, "baseline")

    # Tighten with `accept`
    (repo / "pkg/a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    assert cli_main(["accept", "--root", str(repo)]) == 0
    capsys.readouterr()
    assert not list((repo / ".goodfence").glob("*lock*")), list((repo / ".goodfence").iterdir())
    assert not any("lock" in ln for ln in git_run(repo, "status", "--short").stdout.splitlines())

    # Canonicalizing `migrate`
    bl_path = repo / ".goodfence/baseline.toml"
    bl_path.write_text(
        bl_path.read_text(encoding="utf-8").replace("[limits]\nwarn_lines = 1200\nhard_fail_lines = 2500\n\n", ""),
        encoding="utf-8",
    )
    assert cli_main(["migrate", "--root", str(repo)]) == 0
    capsys.readouterr()
    assert not list((repo / ".goodfence").glob("*lock*")), list((repo / ".goodfence").iterdir())

    # CRLF `.goodfence/waivers.toml` + policy-only `waive` in team repo must NOT trigger goodfence-policy-mixed!
    git_commit_all(repo, "commit tightened baseline before policy-only waive")
    waivers_path = repo / ".goodfence/waivers.toml"
    waivers_path.write_bytes(b"schema = 1\r\n# keep crlf\r\n")
    git_commit_all(repo, "commit crlf waivers file")
    assert (
        cli_main(
            [
                "waive",
                "--root",
                str(repo),
                "--id",
                "W-CRLF",
                "--rule",
                "goodfence-suppression-grown",
                "--reason",
                "keep crlf",
                "--expires",
                "2099-12-31",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert not list((repo / ".goodfence").glob("*lock*")), list((repo / ".goodfence").iterdir())
    waiver_bytes = waivers_path.read_bytes()
    assert b"schema = 1\r\n# keep crlf\r\n" in waiver_bytes, f"CRLF mangled in waivers.toml: {waiver_bytes!r}"
    from tests._kit import run_check_json

    rc_pol_only, data_pol_only = run_check_json(repo, capsys=capsys)
    assert rc_pol_only == 0, f"Policy-only waive falsely failed (lock litter?): {data_pol_only}"
    assert any("OWNER REVIEW REQUIRED" in n for n in data_pol_only["notices"]), data_pol_only

    assert (
        cli_main(
            [
                "variant",
                "add",
                "--root",
                str(repo),
                "--tokens",
                "250",
                "--members",
                "pkg/a.py::f1,pkg/a.py::f2",
                "--reason",
                "split",
                "--parity",
                "tests/t.py",
                "--signed",
                "owner 2026-12-09",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert not list((repo / ".goodfence").glob("*lock*")), list((repo / ".goodfence").iterdir())

    # Locks live in owner-safe 0700 state_dir/locks
    locks_dir = state_dir / "locks"
    assert locks_dir.is_dir() and stat.S_IMODE(locks_dir.stat().st_mode) == 0o700
    assert list(locks_dir.glob("*.lock"))

    # Concurrent `accept` passes cleanly with zero lock litter
    errors: list[int] = []

    def _run_accept() -> None:
        rc = cli_main(["accept", "--root", str(repo)])
        if rc != 0:
            errors.append(rc)

    threads = [threading.Thread(target=_run_accept) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)
    capsys.readouterr()
    assert not errors and not list((repo / ".goodfence").glob("*lock*"))

    # 2. CRLF `~/.claude/CLAUDE.md` preserves `\r\n` and leaves zero lock litter beside CLAUDE.md
    fake_home = tmp_path / "crlf_home"
    claude_dir = fake_home / ".claude"
    claude_dir.mkdir(parents=True)
    claude_md = claude_dir / "CLAUDE.md"
    claude_md.write_bytes(b"# Personal Rules\r\nKeep CRLF.\r\n")
    install_skills(home_dir=fake_home, dry_run=False)
    md_bytes = claude_md.read_bytes()
    assert md_bytes.startswith(b"# Personal Rules\r\nKeep CRLF.\r\n"), f"CRLF mangled in CLAUDE.md: {md_bytes!r}"
    assert b"goodfence:begin" in md_bytes
    assert not list(claude_dir.glob("*lock*")), list(claude_dir.iterdir())


def test_stop_hook_submodule_cap_turn_reset_total_cap_fallback_and_json_error_detail(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """Submodule caps at 3, new turn/clean pass resets cap, changing digests cap at 6, OSError fallback, real rc=2 error."""
    from goodfence.agent import hook as hook_mod
    from goodfence.cli import main as cli_main
    from goodfence.config import format_config

    state_dir = tmp_path / "hook_state"
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(state_dir))

    # 1. `--separate-git-dir` & submodule cap at 3 identical blocks (`2, 2, 2, 0`), never pinned at 1/3 forever!
    sep_git = tmp_path / "sep.git"
    sep_work = tmp_path / "sep_work"
    sep_work.mkdir()
    subprocess.run(["git", "init", "-b", "main", f"--separate-git-dir={sep_git}", str(sep_work)], check=True, capture_output=True)
    git_run(sep_work, "config", "user.email", "dev@example.com")
    git_run(sep_work, "config", "user.name", "Dev")
    (sep_work / "pkg").mkdir()
    (sep_work / "pkg/a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    (sep_work / ".goodfence").mkdir()
    (sep_work / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
    assert cli_main(["init", "--root", str(sep_work)]) == 0
    capsys.readouterr()
    git_commit_all(sep_work, "baseline")
    (sep_work / "pkg/a.py").write_text("def f():\n    return 1  # noqa: E501\n", encoding="utf-8")

    rcs = [
        run_hook_stop(repo=sep_work, payload={"session_id": "sub-s1", "stop_hook_active": False}),
        run_hook_stop(repo=sep_work, payload={"session_id": "sub-s1", "stop_hook_active": True}),
        run_hook_stop(repo=sep_work, payload={"session_id": "sub-s1", "stop_hook_active": True}),
        run_hook_stop(repo=sep_work, payload={"session_id": "sub-s1", "stop_hook_active": True}),
    ]
    assert rcs == [2, 2, 2, 0], f"separate-git-dir did not cap at 3 blocks: {rcs}"

    # Real git submodule also caps at 3 identical blocks (`2, 2, 2, 0`)!
    sub_src = tmp_path / "sub_cap_origin"
    git_init_and_commit(sub_src, {"pkg/a.py": "def f():\n    return 1\n"})
    (sub_src / ".goodfence").mkdir()
    (sub_src / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
    assert cli_main(["init", "--root", str(sub_src)]) == 0
    capsys.readouterr()
    git_commit_all(sub_src, "sub baseline")
    parent = tmp_path / "sub_cap_parent"
    git_init_and_commit(parent, {"README.md": "# p\n"})
    subprocess.run(
        ["git", "-c", "protocol.file.allow=always", "-C", str(parent), "submodule", "add", str(sub_src), "sub"],
        check=True,
        capture_output=True,
    )
    git_commit_all(parent, "add sub")
    sub_wt = parent / "sub"
    (sub_wt / "pkg/a.py").write_text("def f():\n    return 1  # noqa: E501\n", encoding="utf-8")
    sub_rcs = [
        run_hook_stop(repo=sub_wt, payload={"session_id": "git-sub", "stop_hook_active": False}),
        run_hook_stop(repo=sub_wt, payload={"session_id": "git-sub", "stop_hook_active": True}),
        run_hook_stop(repo=sub_wt, payload={"session_id": "git-sub", "stop_hook_active": True}),
        run_hook_stop(repo=sub_wt, payload={"session_id": "git-sub", "stop_hook_active": True}),
    ]
    assert sub_rcs == [2, 2, 2, 0], f"git submodule did not cap at 3 blocks: {sub_rcs}"

    # 2. New user turn (`stop_hook_active=False`) AND clean pass both reset the block cap!
    assert run_hook_stop(repo=sep_work, payload={"session_id": "sub-s1", "stop_hook_active": False}) == 2
    (sep_work / "pkg/a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    assert run_hook_stop(repo=sep_work, payload={"session_id": "sub-s1", "stop_hook_active": True}) == 0
    (sep_work / "pkg/a.py").write_text("def f():\n    return 1  # noqa: E501\n", encoding="utf-8")
    assert run_hook_stop(repo=sep_work, payload={"session_id": "sub-s1", "stop_hook_active": True}) == 2

    # 3. Changing digests across retries in ONE stop cycle hits the total per-cycle cap (6)!
    repo = tmp_path / "cycle_cap_repo"
    git_init_and_commit(repo, {"tests/test_a.py": "def test_ok():\n    assert True\n"})
    assert run_attach_cli(repo=repo, target="main", mode="local") == 0
    capsys.readouterr()
    cycle_rcs: list[int] = []
    for idx in range(7):
        (repo / "tests/test_a.py").write_text(
            "import pytest\n" + ("\n" * idx) + "@pytest.mark.skip(reason='flaky')\ndef test_ok():\n    assert True\n",
            encoding="utf-8",
        )
        cycle_rcs.append(
            run_hook_stop(repo=repo, payload={"session_id": "cycle-s", "stop_hook_active": idx > 0})
        )
    assert cycle_rcs == [2, 2, 2, 2, 2, 2, 0], f"Changing digests must hit per-cycle total cap 6: {cycle_rcs}"

    # 4. Fallback: if state persistence raises OSError, `stop_hook_active=True` prevents infinite loop!
    monkeypatch.setattr(hook_mod, "safe_rmw_repo_file", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("ro fs")))
    assert run_hook_stop(repo=repo, payload={"session_id": "ro-s", "stop_hook_active": False}) == 2
    assert run_hook_stop(repo=repo, payload={"session_id": "ro-s", "stop_hook_active": True}) == 0

    # 5. rc=2 checker JSON `"error"` field is extracted instead of printing `{`!
    monkeypatch.undo()
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(state_dir))
    (repo / ".goodfence/config.toml").write_text("schema = 1\nmax_file_lines = 5000\n", encoding="utf-8")
    capsys.readouterr()
    rc_bad_cfg = run_hook_stop(repo=repo, payload={"session_id": "infra-err", "stop_hook_active": False})
    err_txt = capsys.readouterr().err
    assert rc_bad_cfg == 2
    assert "max_file_lines" in err_txt and "[size] fail_lines" in err_txt, f"Expected real error detail, got: {err_txt!r}"


def test_linked_worktree_attach_writes_goodfence_gitignore_and_passes_check(tmp_path: Path, capsys) -> None:
    """Linked worktree local attach writes `.goodfence/.gitignore` (`*\\n`), keeping git status clean and check rc=0."""
    from goodfence.cli import main as cli_main

    primary = tmp_path / "primary_sc6"
    git_init_and_commit(primary, {"pkg/a.py": "def f():\n    return 1\n"})
    linked = tmp_path / "linked_sc6"
    git_run(primary, "worktree", "add", "-b", "feat/linked-wt", str(linked))

    assert run_attach_cli(repo=linked, target="main", mode="local") == 0
    out = capsys.readouterr().out
    assert ".goodfence/.gitignore" in out
    assert (linked / ".goodfence/.gitignore").read_text(encoding="utf-8") == "*\n"
    assert git_run(linked, "status", "--porcelain").stdout.strip() == ""
    assert cli_main(["check", "--root", str(linked)]) == 0
    capsys.readouterr()


def _run_goodfence_pty(args: list[str], *, env: dict[str, str], cwd: Path) -> tuple[int, str]:
    """Runs `python -P -m goodfence <args>` attached to a real PTY so interactive TTY checks pass."""
    import pty
    import select

    master_fd, slave_fd = pty.openpty()
    try:
        proc = subprocess.Popen(
            [sys.executable, "-P", "-m", "goodfence", *args],
            cwd=str(cwd),
            env=env,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
        )
    finally:
        os.close(slave_fd)

    chunks: list[bytes] = []
    try:
        while True:
            rlist, _, _ = select.select([master_fd], [], [], 0.2)
            if master_fd in rlist:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)
            elif proc.poll() is not None:
                break
        rc = proc.wait(timeout=15)
    finally:
        os.close(master_fd)
    return rc, b"".join(chunks).decode("utf-8", errors="replace")


def test_fresh_home_without_local_state_supports_attach_accept_migrate_waive_and_submodule_stop_cap(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """Brand-new HOME with no ~/.local/state & unset XDG/STATE env works end-to-end; OSError exits 2."""
    from goodfence.agent import safeio as safeio_mod
    from goodfence.cli import main as cli_main
    from goodfence.config import format_config

    fresh_home = (tmp_path / "brand_new_home").resolve()
    fresh_home.mkdir()
    assert not (fresh_home / ".local").exists()

    base_env = build_safe_python_env(os.environ)
    base_env["HOME"] = str(fresh_home)
    base_env.pop("XDG_STATE_HOME", None)
    base_env.pop("GOODFENCE_STATE_DIR", None)

    def _run_sub(args: list[str], *, cwd: Path, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-P", "-m", "goodfence", *args],
            cwd=str(cwd),
            env=base_env,
            input=stdin_text,
            capture_output=True,
            text=True,
            check=False,
        )

    # 1. Normal repo: attach, accept, migrate, waive (real PTY) on fresh HOME with NO ~/.local/state!
    repo = tmp_path / "fresh_repo"
    git_init_and_commit(repo, {"pkg/a.py": "def f():\n    return 1  # noqa: E501\n"})

    res_att = _run_sub(["attach", str(repo), "--target", "main", "--mode", "local"], cwd=repo)
    assert res_att.returncode == 0, f"fresh-HOME attach failed: {res_att.stdout}\n{res_att.stderr}"
    state_gf = fresh_home / ".local" / "state" / "goodfence"
    assert state_gf.is_dir() and stat.S_IMODE(state_gf.stat().st_mode) == 0o700

    (repo / "pkg/a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    res_acc = _run_sub(["accept", "--root", str(repo)], cwd=repo)
    assert res_acc.returncode == 0, f"fresh-HOME accept failed: {res_acc.stdout}\n{res_acc.stderr}"

    res_mig = _run_sub(["migrate", "--root", str(repo)], cwd=repo)
    assert res_mig.returncode == 0, f"fresh-HOME migrate failed: {res_mig.stdout}\n{res_mig.stderr}"

    rc_waive, out_waive = _run_goodfence_pty(
        [
            "waive",
            "--root",
            str(repo),
            "--id",
            "W-FRESH",
            "--rule",
            "goodfence-suppression-grown",
            "--reason",
            "fresh home test",
            "--expires",
            "2099-12-31",
        ],
        env=base_env,
        cwd=repo,
    )
    assert rc_waive == 0, f"fresh-HOME waive failed (rc={rc_waive}): {out_waive}"

    # 2. Submodule with fresh HOME (wipe .local first!): `policy accept` + Stop-hook 3-block cap (`2, 2, 2, 0`)!
    fresh_home_sub = (tmp_path / "brand_new_home_sub").resolve()
    fresh_home_sub.mkdir()
    sub_env = dict(base_env, HOME=str(fresh_home_sub))

    sub_src = tmp_path / "sub_fresh_origin"
    git_init_and_commit(sub_src, {"pkg/a.py": "def f():\n    return 1\n"})
    parent = tmp_path / "sub_fresh_parent"
    git_init_and_commit(parent, {"README.md": "# p\n"})
    subprocess.run(
        ["git", "-c", "protocol.file.allow=always", "-C", str(parent), "submodule", "add", str(sub_src), "sub"],
        check=True,
        capture_output=True,
    )
    git_commit_all(parent, "add submodule")
    sub_wt = parent / "sub"
    (sub_wt / ".goodfence").mkdir()
    (sub_wt / ".goodfence/config.toml").write_text(format_config(target="main", mode="local"), encoding="utf-8")
    (sub_wt / ".goodfence/.gitignore").write_text("*\n", encoding="utf-8")
    res_init = subprocess.run(
        [sys.executable, "-P", "-m", "goodfence", "init", "--root", str(sub_wt)],
        cwd=str(sub_wt),
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_init.returncode == 0, f"fresh-HOME sub init failed: {res_init.stderr}"

    rc_pacc, out_pacc = _run_goodfence_pty(["policy", "accept", "--root", str(sub_wt)], env=sub_env, cwd=sub_wt)
    assert rc_pacc == 0, f"fresh-HOME submodule policy accept failed (rc={rc_pacc}): {out_pacc}"
    assert list((fresh_home_sub / ".local" / "state" / "goodfence" / "pins").glob("*.json"))

    (sub_wt / "pkg/a.py").write_text("def f():\n    return 1  # noqa: E501\n", encoding="utf-8")
    stop_rcs = []
    for idx in range(4):
        payload_s = f'{{"session_id": "fresh-sub", "stop_hook_active": {"true" if idx > 0 else "false"}}}'
        proc_st = subprocess.run(
            [sys.executable, "-P", "-m", "goodfence", "hook", "stop", "--repo", str(sub_wt)],
            cwd=str(sub_wt),
            env=sub_env,
            input=payload_s,
            capture_output=True,
            text=True,
            check=False,
        )
        stop_rcs.append(proc_st.returncode)
    assert stop_rcs == [2, 2, 2, 0], f"fresh-HOME submodule stop hook did not cap at 3 blocks: {stop_rcs}"

    # 3. Missing nested $XDG_STATE_HOME parents created with 0700
    deep_xdg = fresh_home / "deep" / "nested" / "xdg_state"
    monkeypatch.setenv("XDG_STATE_HOME", str(deep_xdg))
    monkeypatch.delenv("GOODFENCE_STATE_DIR", raising=False)
    created = safeio_mod.ensure_state_dir("locks")
    assert created == deep_xdg / "goodfence" / "locks"
    assert stat.S_IMODE((deep_xdg / "goodfence").stat().st_mode) == 0o700
    assert stat.S_IMODE(created.stat().st_mode) == 0o700

    # 4. OSError during state/file writes exits 2 with ERROR: in accept/migrate/waive/variant add/init (never traceback rc=1)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(fresh_home / "err_state"))
    err_repo = tmp_path / "err_exit2_repo"
    git_init_and_commit(err_repo, {"pkg/a.py": "def f():\n    return 1\n"})
    (err_repo / ".goodfence").mkdir()
    (err_repo / ".goodfence/config.toml").write_text(format_config(target="main", mode="team"), encoding="utf-8")
    assert cli_main(["init", "--root", str(err_repo)]) == 0
    capsys.readouterr()

    import goodfence.cli as cli_mod

    monkeypatch.setattr(cli_mod, "safe_rmw_repo_file", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("disk full")))
    monkeypatch.setattr(cli_mod, "write_init_files", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("disk full")))
    for argv in (
        ["accept", "--root", str(err_repo)],
        ["migrate", "--root", str(err_repo)],
        ["waive", "--root", str(err_repo), "--id", "W-E", "--rule", "goodfence-suppression-grown", "--reason", "r", "--expires", "2099-12-31"],
        ["variant", "add", "--root", str(err_repo), "--tokens", "250", "--members", "a.py::f,b.py::g", "--reason", "r", "--parity", "t.py", "--signed", "me"],
        ["init", "--root", str(err_repo), "--force"],
    ):
        rc_e = cli_main(argv)
        err_e = capsys.readouterr().err
        assert rc_e == 2 and "ERROR:" in err_e, (argv, rc_e, err_e)


def test_stop_hook_infra_error_rearms_on_fresh_user_turn(tmp_path: Path, capsys) -> None:
    """Fresh user turn (`stop_hook_active=False`) re-arms infra-error blocking after prior error or block."""
    repo = tmp_path / "rearm_repo"
    git_init_and_commit(repo, {"pkg/a.py": "def f():\n    return 1\n"})
    assert run_attach_cli(repo=repo, target="main", mode="local") == 0
    capsys.readouterr()

    # Break config with unknown key -> Turn 1 blocks (2), Turn 1 retry allows (0)
    (repo / ".goodfence/config.toml").write_text("schema = 1\nmax_file_lines = 5000\n", encoding="utf-8")
    assert run_hook_stop(repo=repo, payload={"session_id": "rearm-s1", "stop_hook_active": False}) == 2
    assert "max_file_lines" in capsys.readouterr().err
    assert run_hook_stop(repo=repo, payload={"session_id": "rearm-s1", "stop_hook_active": True}) == 0
    capsys.readouterr()

    # Turn 2 (fresh user turn: stop_hook_active=False) MUST re-arm and exit 2 with error detail!
    assert run_hook_stop(repo=repo, payload={"session_id": "rearm-s1", "stop_hook_active": False}) == 2
    assert "max_file_lines" in capsys.readouterr().err
    assert run_hook_stop(repo=repo, payload={"session_id": "rearm-s1", "stop_hook_active": True}) == 0
    capsys.readouterr()

    # Turn 3 (different error on fresh turn) MUST also block with new error detail!
    (repo / ".goodfence/config.toml").write_text("not valid toml === [\n", encoding="utf-8")
    assert run_hook_stop(repo=repo, payload={"session_id": "rearm-s1", "stop_hook_active": False}) == 2
    assert capsys.readouterr().err.strip()

    # Fix config, inject HARD FAIL on fresh turn -> clears infra-error -> breaking config on retry blocks once!
    from goodfence.config import format_config
    from goodfence.policy import write_local_policy_pin

    (repo / ".goodfence/config.toml").write_text(format_config(target="main", mode="local"), encoding="utf-8")
    write_local_policy_pin(repo)
    (repo / "pkg/a.py").write_text("def f():\n    return 1  # noqa: E501\n", encoding="utf-8")
    assert run_hook_stop(repo=repo, payload={"session_id": "rearm-s1", "stop_hook_active": False}) == 2
    capsys.readouterr()
    (repo / ".goodfence/config.toml").write_text("schema = 1\nmax_file_lines = 999\n", encoding="utf-8")
    assert run_hook_stop(repo=repo, payload={"session_id": "rearm-s1", "stop_hook_active": True}) == 2
    assert "max_file_lines" in capsys.readouterr().err


def test_attach_works_in_submodule_and_separate_git_dir_layouts(tmp_path: Path, capsys) -> None:
    """`goodfence attach` works in submodule & `--separate-git-dir` without mutating gitdir; refuses symlink `.git`."""
    from goodfence.cli import main as cli_main
    from goodfence.policy import pin_file_path

    # 1. `--separate-git-dir` layout
    sep_git = tmp_path / "attach_sep.git"
    sep_work = tmp_path / "attach_sep_work"
    sep_work.mkdir()
    subprocess.run(["git", "init", "-b", "main", f"--separate-git-dir={sep_git}", str(sep_work)], check=True, capture_output=True)
    git_run(sep_work, "config", "user.email", "dev@example.com")
    git_run(sep_work, "config", "user.name", "Dev")
    (sep_work / "pkg").mkdir()
    (sep_work / "pkg/a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    git_commit_all(sep_work, "initial sep")

    sep_exclude_before = (sep_git / "info" / "exclude").read_text(encoding="utf-8") if (sep_git / "info" / "exclude").is_file() else ""
    assert run_attach_cli(repo=sep_work, target="main", mode="local", pre_push=True) == 0
    out_sep = capsys.readouterr().out
    assert "skipped" in out_sep.lower() and ".goodfence/.gitignore" in out_sep
    assert (sep_work / ".goodfence/.gitignore").read_text(encoding="utf-8") == "*\n"
    assert not (sep_git / "hooks" / "pre-push").exists(), "separate-git-dir hooks must not be mutated"
    sep_exclude_after = (sep_git / "info" / "exclude").read_text(encoding="utf-8") if (sep_git / "info" / "exclude").is_file() else ""
    assert sep_exclude_after == sep_exclude_before
    assert git_run(sep_work, "status", "--porcelain").stdout.strip() == ""
    pin_sep = pin_file_path(sep_work)
    assert pin_sep is not None and pin_sep.is_file() and "pins" in pin_sep.parts
    assert cli_main(["check", "--root", str(sep_work)]) == 0
    assert cli_main(["policy", "status", "--root", str(sep_work)]) == 0
    capsys.readouterr()

    # 2. Git submodule layout
    sub_src = tmp_path / "attach_sub_origin"
    git_init_and_commit(sub_src, {"pkg/a.py": "def f():\n    return 1\n"})
    parent = tmp_path / "attach_sub_parent"
    git_init_and_commit(parent, {"README.md": "# p\n"})
    subprocess.run(
        ["git", "-c", "protocol.file.allow=always", "-C", str(parent), "submodule", "add", str(sub_src), "sub"],
        check=True,
        capture_output=True,
    )
    git_commit_all(parent, "add sub")
    sub_wt = parent / "sub"
    sub_git_dir = parent / ".git" / "modules" / "sub"

    assert run_attach_cli(repo=sub_wt, target="main", mode="local", pre_push=True) == 0
    out_sub = capsys.readouterr().out
    assert "skipped" in out_sub.lower() and ".goodfence/.gitignore" in out_sub
    assert (sub_wt / ".goodfence/.gitignore").read_text(encoding="utf-8") == "*\n"
    assert not (sub_git_dir / "hooks" / "pre-push").exists(), "submodule gitdir hooks must not be mutated"
    assert git_run(sub_wt, "status", "--porcelain").stdout.strip() == ""
    pin_sub = pin_file_path(sub_wt)
    assert pin_sub is not None and pin_sub.is_file() and "pins" in pin_sub.parts
    assert cli_main(["check", "--root", str(sub_wt)]) == 0
    assert cli_main(["policy", "status", "--root", str(sub_wt)]) == 0
    capsys.readouterr()

    # 3. Negative control: symlinked `.git` is STILL strictly refused!
    sym_git_repo = tmp_path / "sym_git_repo"
    sym_git_repo.mkdir()
    os.symlink(sep_git, sym_git_repo / ".git")
    (sym_git_repo / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    assert run_attach_cli(repo=sym_git_repo, target="main", mode="local", pre_push=True) == 2
    capsys.readouterr()

    # 4. Regression: gitfile pointing at a symlinked gitdir must be refused (`lstat` before `.resolve()`)
    sym_gitdir = tmp_path / "sym_target.git"
    os.symlink(sep_git, sym_gitdir)
    sym_gitfile_repo = tmp_path / "sym_gitfile_repo"
    sym_gitfile_repo.mkdir()
    (sym_gitfile_repo / ".git").write_text(f"gitdir: {sym_gitdir}\n", encoding="utf-8")
    (sym_gitfile_repo / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    assert run_attach_cli(repo=sym_gitfile_repo, target="main", mode="local", pre_push=True) == 2
    assert not (sym_gitfile_repo / ".goodfence").exists(), "symlinked gitdir attach must not create .goodfence"
    capsys.readouterr()


@pytest.mark.parametrize("operation", ["fsync", "replace"])
def test_safe_write_cleans_up_on_keyboard_interrupt(tmp_path, monkeypatch, operation):
    target = tmp_path / "target"
    target.write_text("old")
    entries = set(tmp_path.iterdir())
    interrupted_fds = []

    def interrupt(first_arg, *args, **kwargs):
        interrupted_fds.append(first_arg if operation == "fsync" else kwargs["src_dir_fd"])
        raise KeyboardInterrupt

    monkeypatch.setattr(os, operation, interrupt)
    with pytest.raises(KeyboardInterrupt):
        safe_write_repo_file(tmp_path, "target", "new")
    assert set(tmp_path.iterdir()) == entries and target.read_text() == "old"
    with pytest.raises(OSError) as exc:
        os.fstat(interrupted_fds[0])
    assert exc.value.errno == errno.EBADF


def test_flock_attempts_once_at_expired_deadline(tmp_path):
    with (tmp_path / "lock").open("wb") as held, (tmp_path / "lock").open("rb") as rival:
        with safeio._flock(held.fileno(), 0):
            with pytest.raises(TimeoutError, match="timed out acquiring state lock"):
                with safeio._flock(rival.fileno(), 0):
                    pytest.fail("acquired a contended lock")
        with safeio._flock(rival.fileno(), 0):
            pass


def test_hook_session_lru_keeps_active_block_count(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "repo"
    git_init_and_commit(repo, {"ok.py": "x = 1\n"})
    assert run_attach_cli(repo=repo, target="main", mode="local") == 0
    state = repo / ".git" / hook.STOP_STATE_REL
    active = "000-active"
    old = {f"session-{i:02}": {"infra-error": 1} for i in range(64)}
    state.write_text(json.dumps({"sessions": {active: {"legacy": True}, **old}}, sort_keys=True))
    finding = {"severity": "HARD FAIL", "line": 1}
    checker = subprocess.CompletedProcess([], 1, json.dumps({"ok": False, "findings": [finding]}), "")
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **kw: checker)
    for block in range(1, 5):
        payload = {"session_id": active, "stop_hook_active": True}
        assert run_hook_stop(repo=repo, payload=payload) == (2 if block <= 3 else 0)
        err = capsys.readouterr().err
        assert (f"block {block}/3" if block <= 3 else "reached loop cap") in err
        sessions = json.loads(state.read_text())["sessions"]
        assert len(sessions) == 64 and list(sessions)[-1] == active
        assert f"session-{block - 1:02}" not in sessions
        assert run_hook_stop(repo=repo, payload={"session_id": f"new-{block}"}) == 2
        capsys.readouterr()


@pytest.mark.parametrize(("remaining", "checker_budget"), [(0.4, 0.5), (5, 4.5), (20, 19)])
def test_hook_reserves_state_time_and_reports_bounded_stderr(tmp_path, monkeypatch, capsys, remaining, checker_budget):
    monkeypatch.setattr(hook, "discover_git_toplevel", lambda root: (root, None))
    monkeypatch.setattr(hook, "_check_worktree_attachment", lambda _: (True, None, None))
    now = time.monotonic()
    monkeypatch.setattr(hook, "time", SimpleNamespace(monotonic=lambda: now))

    def checker(*args, timeout_s):
        assert timeout_s == pytest.approx(checker_budget)
        return subprocess.CompletedProcess([], 1, "invalid output", "Traceback (most recent call last):\ndetail " + "x" * 5000 + " sentinel\n")

    monkeypatch.setattr(hook, "run_goodfence_subprocess", checker)
    assert hook._stop(tmp_path, now + remaining, 20, {"stop_hook_active": False}, None) == 2
    error = capsys.readouterr().err
    assert "checker emitted invalid JSON output: detail " in error
    assert "sentinel" not in error and "Traceback" not in error and len(error) < 1200


def test_hook_skips_ignored_signal_and_restores_custom_handler(tmp_path, monkeypatch):
    def previous(_sig, _frame):
        pass

    def discover(_path):
        assert signal.getsignal(signal.SIGTERM) is not previous
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
        return None, None

    monkeypatch.setattr(hook, "discover_git_toplevel", discover)
    term = signal.signal(signal.SIGTERM, previous)
    hup = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        assert run_hook_stop(repo=tmp_path) == 0
        assert signal.getsignal(signal.SIGTERM) is previous
        assert run_hook_pre_push(repo=tmp_path) == 0
        assert signal.getsignal(signal.SIGTERM) is previous
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGHUP, hup)
        signal.signal(signal.SIGTERM, term)
