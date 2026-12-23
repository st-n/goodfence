"""Tests for agent integration (`skills`, `attach`, `doctor`, `hook`) and wheel/sdist packaging."""

from __future__ import annotations

import email
import json
import os
import re
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path

import pytest

from goodfence import cli as cr_cli
from goodfence.agent.attach import run_attach_cli
from goodfence.agent.doctor import run_doctor
from goodfence.agent import hook, launch
from goodfence.agent.hook import run_hook_stop
from goodfence.agent.skills import BEGIN_MARKER, END_MARKER, install_skills, read_bundled_skill_text
from tests._kit import git_commit_all, git_init_and_commit, git_run, run_antigravity as agy, stop_answer_holds, stop_team_repo, stop_verdict as verdict

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_skills_install_dry_run_and_idempotent(tmp_path: Path) -> None:
    """`skills install` copies bundled SKILL.md, symlinks into public client dirs (no internal labels), and upserts snippets."""
    fake_home = tmp_path / "home"
    for d in (".claude", ".codex", ".gemini"):
        (fake_home / d).mkdir(parents=True)

    dry_actions = install_skills(home_dir=fake_home, dry_run=True)
    assert any("[dry-run]" in a for a in dry_actions)
    assert not (fake_home / ".claude" / "skills" / "goodfence").exists()

    actions = install_skills(home_dir=fake_home, dry_run=False)
    assert actions
    assert (fake_home / ".claude" / "skills" / "goodfence").is_symlink()
    assert (fake_home / ".codex" / "skills" / "goodfence").is_symlink()
    assert (fake_home / ".agents/skills/goodfence").is_symlink()
    assert (fake_home / ".gemini" / "skills" / "goodfence").is_symlink()
    assert ((fake_home / ".claude" / "skills" / "goodfence") / "SKILL.md").is_file()

    # Only public client labels (claude, codex, gemini) are registered
    assert all(a.split(":", 1)[0] in {"claude", "codex", "gemini"} for a in actions), actions
    assert not (fake_home / ".gemini" / "config" / "skills" / "goodfence").exists()

    claude_md = (fake_home / ".claude" / "CLAUDE.md").read_text(encoding="utf-8")
    assert BEGIN_MARKER in claude_md and END_MARKER in claude_md
    install_skills(home_dir=fake_home, dry_run=False)
    assert (fake_home / ".claude" / "CLAUDE.md").read_text(encoding="utf-8").count(BEGIN_MARKER) == 1


def test_attach_local_excludes_and_refuses_overwrite_and_shallow(tmp_path: Path) -> None:
    """`attach` sets local exclude, installs optional pre-push, never edits CLAUDE.md, and refuses shallow/overwrite."""
    repo = tmp_path / "app_repo"
    git_init_and_commit(repo, {"pkg/a.py": "def f():\n    return 1\n", "CLAUDE.md": "# Repo rules\n"})
    assert run_attach_cli(repo=repo, target="main", mode="local", pre_push=True) == 0
    assert (repo / ".goodfence" / "config.toml").is_file()
    assert (repo / ".goodfence" / "baseline.toml").is_file()
    assert "/.goodfence/" in (repo / ".git" / "info" / "exclude").read_text(encoding="utf-8")
    assert (repo / ".git" / "hooks" / "pre-push").is_file()
    assert (repo / "CLAUDE.md").read_text(encoding="utf-8") == "# Repo rules\n"

    hp = subprocess.run(["git", "-C", str(repo), "config", "--get", "core.hooksPath"], capture_output=True, text=True)
    assert hp.returncode != 0
    assert git_run(repo, "status", "--porcelain").stdout.strip() == ""

    # Re-running attach over an existing local baseline refuses overwrite
    assert run_attach_cli(repo=repo, target="main", mode="local") == 2

    # Shallow clone refused
    shallow = tmp_path / "shallow_att"
    subprocess.run(["git", "clone", "--depth=1", f"file://{repo}", str(shallow)], check=True, capture_output=True)
    assert run_attach_cli(repo=shallow, target="HEAD", mode="local") == 2


def test_doctor_health_checks_and_expired_waiver_fail(tmp_path: Path) -> None:
    """`doctor` outputs <= 15 lines, resolves repo from subdir, passes on healthy repo, fails on expired waiver."""
    fake_home = tmp_path / "home"
    (fake_home / ".claude").mkdir(parents=True)
    install_skills(home_dir=fake_home, dry_run=False)

    repo = tmp_path / "doc_repo"
    git_init_and_commit(repo, {"pkg/a.py": "def f():\n    return 1\n"})
    assert run_attach_cli(repo=repo, target="main", mode="local") == 0

    rows, rc_doc = run_doctor(repo=repo, home_dir=fake_home)
    assert rc_doc == 0 and 1 <= len(rows) <= 15

    # Subdir resolution works cleanly
    rows_sub, rc_sub = run_doctor(repo=repo / "pkg", home_dir=fake_home)
    assert rc_sub == 0 and any("goodfence: attached" in msg for _, msg in rows_sub)

    (repo / ".goodfence" / "waivers.toml").write_text(
        'schema = 1\n\n[[waiver]]\nid = "W-OLD"\nrule = "goodfence-suppression-grown"\n'
        'reason = "old"\nexpires = "2020-01-01"\n',
        encoding="utf-8",
    )
    rows_fail, rc_fail = run_doctor(repo=repo, home_dir=fake_home)
    assert rc_fail == 1 and any(lvl == "FAIL" for lvl, _ in rows_fail)


@pytest.mark.parametrize("branch", [None, "main", "release/old", "same-tip", "deleted", "direct", "direct-same", "foreign"])
def test_doctor_origin_head_disagreement_is_read_only(tmp_path: Path, branch: str | None) -> None:
    repo = tmp_path / "app"
    old = git_init_and_commit(repo, {".goodfence/config.toml": 'schema = 1\nmode = "team"\ntarget = "origin/main"\n'})
    (repo / "app.py").write_text("a = 1\n")
    tip = git_commit_all(repo, "advance main")
    git_run(repo, "update-ref", "refs/remotes/origin/main", tip)
    if branch in ("direct", "direct-same"):
        git_run(repo, "update-ref", "refs/remotes/origin/HEAD", old if branch == "direct" else tip)
    elif branch == "foreign":
        git_run(repo, "branch", "foreign", old)
        git_run(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/heads/foreign")
    elif branch:
        ref = f"refs/remotes/origin/{branch}"
        if branch != "deleted":
            git_run(repo, "update-ref", ref, old if branch == "release/old" else tip)
        git_run(repo, "symbolic-ref", "refs/remotes/origin/HEAD", ref)
    before = git_run(repo, "for-each-ref", "--format=%(refname) %(symref) %(objectname)").stdout
    rows, rc = run_doctor(repo=repo, home_dir=tmp_path / "home")
    assert rc == 0 and len(rows) <= 15
    assert git_run(repo, "for-each-ref", "--format=%(refname) %(symref) %(objectname)").stdout == before
    warnings = [(level, msg) for level, msg in rows if msg.startswith("git: origin/HEAD")]
    if branch in (None, "main", "direct-same", "foreign"):
        assert warnings == []
    else:
        (level, msg), = warnings
        assert level == "WARN" and "`git remote set-head origin -a`" in msg
        if branch == "deleted":
            assert "dangling" in msg and "origin/deleted" in msg
            assert git_run(repo, "symbolic-ref", "refs/remotes/origin/HEAD").stdout.strip() == ref
        else:
            label = "origin/HEAD" if branch == "direct" else f"origin/{branch}"
            actual = tip if branch == "same-tip" else old
            assert f"{label} {actual[:12]}" in msg and f"origin/main {tip[:12]}" in msg
            assert "intentional" in msg and "stale" in msg


@pytest.mark.parametrize("target", ["main", "refs/heads/main", "HEAD", "@", "upstream/main", "origin/HEAD",
                                    "refs/remotes/origin/main", "origin/main"])
def test_doctor_warns_only_for_explicit_origin_branch_at_same_tip(tmp_path, target):
    repo = tmp_path / "app"
    tip = git_init_and_commit(repo, {".goodfence/config.toml": f'schema = 1\nmode = "team"\ntarget = "{target}"\n'})
    for ref in ("origin/main", "upstream/main", "origin/old"):
        git_run(repo, "update-ref", "refs/remotes/" + ref, tip)
    for branch in ("main", "old"):
        git_run(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/" + branch)
        rows, rc = run_doctor(repo=repo, home_dir=tmp_path / "home")
        assert rc == 0 and ("OK", f"git merge-base: {tip[:12]}") in rows
        warned = any(level == "WARN" and msg.startswith("git: origin/HEAD") for level, msg in rows)
        assert warned == (branch == "old" and target in ("origin/main", "refs/remotes/origin/main"))


def test_doctor_warns_on_local_commit_drift_only_with_an_origin_head(tmp_path):
    repo = tmp_path / "app"
    old = git_init_and_commit(repo, {".goodfence/config.toml": 'schema = 1\ntarget = "main"\n'})
    git_run(repo, "update-ref", "refs/remotes/origin/main", old)
    (repo / "app.py").write_text("value = 1\n")
    current = git_commit_all(repo, "advance local main")
    rows, rc = run_doctor(repo=repo, home_dir=tmp_path / "home")
    assert rc == 0 and not any(msg.startswith("git: origin/HEAD") for _, msg in rows)
    git_run(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    rows, rc = run_doctor(repo=repo, home_dir=tmp_path / "home")
    warning, = [msg for level, msg in rows if level == "WARN" and msg.startswith("git: origin/HEAD")]
    assert rc == 0 and f"origin/main {old[:12]}" in warning and f"main {current[:12]}" in warning


def test_doctor_remote_only_main_and_bounded_dangling_warning(tmp_path):
    repo = tmp_path / "app"
    tip = git_init_and_commit(repo, {".goodfence/config.toml": 'schema = 1\ntarget = "main"\n'})
    git_run(repo, "branch", "-m", "topic")
    git_run(repo, "update-ref", "refs/remotes/origin/main", tip)
    git_run(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    rows, rc = run_doctor(repo=repo, home_dir=tmp_path / "home")
    assert rc == 0 and ("OK", f"git merge-base: {tip[:12]}") in rows
    assert not any(msg.startswith("git: origin/HEAD") for _, msg in rows)
    git_run(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/" + "\u202e" * 40)
    rows, rc = run_doctor(repo=repo, home_dir=tmp_path / "home")
    warning, = [msg for level, msg in rows if level == "WARN" and msg.startswith("git: origin/HEAD")]
    assert rc == 0 and "origin/" + r"\u202e" * 14 + "..." in warning


def test_policy_mixed_escapes_and_bounds_hostile_names(tmp_path: Path, capsys, monkeypatch) -> None:
    hostile = "bad\n\r\x1b[31m\u202e\u06dd" + "😀" * 5000
    cause = hook.policy_mixed(tmp_path / hostile, "a" * 40, hostile, "b" * 40, True)
    assert cause.count(r"bad\n\r\x1b[31m\u202e\u06dd") == 2 and len(cause) <= 1024
    assert "... bbbbbbbbbbbb" in cause and "git remote set-head origin -a" in cause
    monkeypatch.setattr(hook, "_supervise", lambda **kw: (2, cause))
    assert hook.stop_transport("codex") == 0
    record = capsys.readouterr().out
    assert record.isascii() and len(record) <= 4096
    assert json.loads(record) == {"continue": False, "stopReason": f"Owner required: {cause}"}


@pytest.mark.parametrize("host", ["claude-code", "codex"])
@pytest.mark.parametrize("raw,expected", [
    ("😀" * 1088, "😀" * 337),
    ("a" + "😀" * 1088, "a" + "😀" * 337),
    ("\udcff\ud800" + "😀" * 1088, r"\xff\ud800" + "😀" * 336),
    ("\x1b" * 1088, r"\x1b" * 256),
])
def test_halt_bounds_escaped_bytes_and_unicode(monkeypatch, capsys, host, raw, expected):
    monkeypatch.setattr(hook, "_supervise", lambda **kw: (2, raw))
    assert hook.stop_transport(host) == 0
    record = capsys.readouterr().out.encode("ascii")
    assert len(record) <= 4096 and record.endswith(b"\n")
    decoded = json.loads(record)
    decoded["stopReason"].encode("utf-8", errors="strict")
    assert decoded == {"continue": False, "stopReason": f"Owner required: {expected}"}


def test_hook_stop_basic_contract(tmp_path: Path) -> None:
    """`hook stop` exits 0 on unattached dir and exits 2 on real HARD FAIL."""
    repo = tmp_path / "hook_repo"
    git_init_and_commit(repo, {"pkg/a.py": "def f():\n    return 1\n"})
    assert run_attach_cli(repo=repo, target="main", mode="local") == 0
    assert run_hook_stop(repo=tmp_path, payload={}) == 0
    assert run_hook_stop(repo=repo, payload={}) == 0

    (repo / ".goodfence" / "waivers.toml").write_text(
        'schema = 1\n\n[[waiver]]\nid = "W-EXP"\nrule = "goodfence-suppression-grown"\n'
        'reason = "old"\nexpires = "2020-01-01"\n',
        encoding="utf-8",
    )
    assert run_hook_stop(repo=repo, payload={}) == 2
    assert cr_cli.build_parser().prog == "goodfence"


def test_line_count_budgets_and_skill_resource() -> None:
    """SKILL.md <= 80 lines, bundled via importlib.resources, and every .py < 1000 lines."""
    skill_text = read_bundled_skill_text()
    assert len(skill_text.splitlines()) <= 80
    assert "goodfence" in skill_text

    over_limit: list[str] = []
    for py_path in sorted(REPO_ROOT.rglob("*.py")):
        if any(part in {".git", ".venv", "__pycache__", ".pytest_cache", "dist", "build"} for part in py_path.parts):
            continue
        n_lines = len(py_path.read_text(encoding="utf-8").splitlines())
        if n_lines >= 1000:
            over_limit.append(f"{py_path.relative_to(REPO_ROOT).as_posix()}: {n_lines} lines")
    assert not over_limit, "Python files >= 1000 lines:\n" + "\n".join(over_limit)


def test_wheel_and_sdist_install_in_clean_venv_and_run_from_root(
    tmp_path: Path, built_dist: tuple[Path, Path]
) -> None:
    """Uses built wheel + sdist, verifies zero Requires-Dist, installs wheel in clean venv, runs doctor & skill check from `/`."""
    wheel, sdist = built_dist
    venv_dir = tmp_path / "venv"

    # Inspect wheel metadata & bundled SKILL.md
    with zipfile.ZipFile(wheel, "r") as zf:
        names = zf.namelist()
        assert any(n.endswith("_data/skills/goodfence/SKILL.md") for n in names), names
        meta_name = next(n for n in names if n.endswith(".dist-info/METADATA"))
        meta_text = zf.read(meta_name).decode("utf-8")
        meta_msg = email.message_from_string(meta_text)
        assert meta_msg.get_all("Requires-Dist") is None, f"Wheel must have zero dependencies:\n{meta_text}"

    with tarfile.open(sdist, "r:gz") as tf:
        sdist_names = tf.getnames()
        assert any(n.endswith("_data/skills/goodfence/SKILL.md") for n in sdist_names)

    subprocess.run(["uv", "venv", "--python", sys.executable, str(venv_dir)], check=True, capture_output=True, text=True)
    py_bin = venv_dir / "bin" / "python"
    subprocess.run(
        ["uv", "pip", "install", "--python", str(py_bin), str(wheel)],
        check=True,
        capture_output=True,
        text=True,
    )

    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    res_help = subprocess.run(
        [str(venv_dir / "bin" / "goodfence"), "--help"],
        cwd="/",
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_help.returncode == 0, res_help.stderr
    for verb in ("init", "check", "accept", "waive", "variant", "policy", "report", "migrate", "attach", "doctor", "hook", "skills"):
        assert verb in res_help.stdout

    res_doc = subprocess.run(
        [str(venv_dir / "bin" / "goodfence"), "doctor"],
        cwd="/",
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_doc.returncode == 0, f"doctor failed from /: {res_doc.stdout}\n{res_doc.stderr}"

    res_res = subprocess.run(
        [
            str(py_bin),
            "-P",
            "-c",
            "import importlib.resources as r; p = r.files('goodfence') / '_data/skills/goodfence/SKILL.md'; assert p.is_file() and 'goodfence' in p.read_text()",
        ],
        cwd="/",
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_res.returncode == 0, f"importlib.resources check failed from /: {res_res.stderr}"


def test_next_steps_block_is_exact_stderr_only_and_every_command_parses(tmp_path: Path, capsys) -> None:
    """The hint follows a successful attach and a real skills install, never JSON modes, dry runs or failures."""
    from goodfence.agent.next_steps import next_steps_text, print_next_steps, printed_commands, with_next_steps
    from goodfence.agent.skills import run_skills_install_cli

    want = (
        "goodfence next steps\n"
        "  Stop hook:      goodfence hook stop-config --host <claude-code|codex|antigravity>\n"
        "  Pre-push gate:  see `goodfence attach --help` (--pre-push)\n"
        "  Local counts:   goodfence impact --enable-local\n"
        "                  optional, off by default, never uploaded; a person must run it in a terminal\n"
    )
    assert next_steps_text() == want
    repo = tmp_path / "app"
    git_init_and_commit(repo, {"pkg/a.py": "def f():\n    return 1\n"})
    capsys.readouterr()
    assert run_attach_cli(repo=repo, target="main", mode="local") == 0
    out, err = capsys.readouterr()
    assert err == want and want not in out and "attached" in out
    assert with_next_steps(2) == 2 and capsys.readouterr().err == ""
    print_next_steps(json_mode=True)
    assert capsys.readouterr() == ("", "")
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    assert run_skills_install_cli(home_dir=home, dry_run=True) == 0 and capsys.readouterr().err == ""
    assert run_skills_install_cli(home_dir=home) == 0
    assert capsys.readouterr().err == want
    parser = cr_cli.build_parser()
    for argv in printed_commands():
        assert argv[0] == "goodfence"
        if argv[1:] == ["attach", "--help"]:
            continue
        if argv[1] == "impact":  # `impact` owns its flags: its own parser must accept them.
            from goodfence import impact
            assert impact._options(argv[2:])[0].enable_local
            continue
        parser.parse_args(argv[1:])  # The real CLI accepts every command the block prints.
    text = read_bundled_skill_text()
    assert all(" ".join(argv) in text for argv in printed_commands() if "--help" not in argv)
    assert "`goodfence attach --help` (`--pre-push`)" in text and "never run it yourself" in text
    assert len(text.splitlines()) <= 80


def test_skill_link_drift_is_classified_without_following_or_touching_links(tmp_path: Path) -> None:
    from goodfence import __version__
    from goodfence.agent.drift import classify, link_path, managed_root, scan_skill_links

    home = tmp_path / "home"
    for client in ("claude", "codex", "gemini"):
        link_path(home, client).parent.mkdir(parents=True)
    managed = managed_root(home)
    for version in (__version__, "0.0.1"):
        (managed / version).mkdir(parents=True)
        (managed / version / "SKILL.md").write_text("x")
    foreign = tmp_path / "mine"
    foreign.mkdir()
    link_path(home, "claude").symlink_to(managed / __version__)
    link_path(home, "codex").symlink_to(managed / "0.0.1")
    link_path(home, "gemini").symlink_to(foreign)
    assert scan_skill_links(home) == {"claude": ("current", __version__), "codex": ("stale", "0.0.1"), "gemini": ("foreign", "")}
    before = {c: link_path(home, c).readlink() for c in ("claude", "codex", "gemini")}
    rows, rc = run_doctor(repo=tmp_path / "none", install_only=True, home_dir=home)
    assert rc == 0 and ("OK", "skills: linked for claude, codex, gemini") in rows
    assert any(level == "WARN" and "stale link (codex 0.0.1" in msg and "`goodfence skills install`" in msg for level, msg in rows)
    assert {c: link_path(home, c).readlink() for c in before} == before  # Doctor never repairs, even a stale link.
    dangling = home / "gone"
    link_path(home, "gemini").unlink()
    link_path(home, "gemini").symlink_to(dangling)
    assert classify(link_path(home, "gemini"), home) == ("broken", "")
    rows, rc = run_doctor(repo=tmp_path / "none", install_only=True, home_dir=home)
    assert rc == 1 and ("FAIL", "skills: broken symlink(s): gemini") in rows
    link_path(home, "gemini").unlink()
    link_path(home, "gemini").mkdir()  # A real directory is the user's own copy: not a link, not reported.
    assert classify(link_path(home, "gemini"), home) is None and "gemini" not in scan_skill_links(home)
    assert classify(home / ".nothing" / "goodfence", home) is None


def _hook_settings(home: Path, host: str, command: str | None) -> Path:
    from goodfence.agent.drift import STOP_HOOK_FILES

    path = home / STOP_HOOK_FILES[host][1]
    path.parent.mkdir(parents=True, exist_ok=True)
    handler = {"type": "command", "command": command, "timeout": 30}
    if command is None:
        doc = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "goodfence x"}]}]}}
    elif host == "antigravity":
        doc = {"other": {"Stop": [{"type": "command", "command": "echo"}]}, "goodfence-stop": {"Stop": [handler]}}
    else:
        doc = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo"}]}, {"hooks": [handler]}]}}
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _stop_row(home: Path) -> tuple[str, str]:
    rows, rc = run_doctor(repo=home / "none", install_only=True, home_dir=home)
    assert rc == 0 and len(rows) <= 15  # A Stop-hook gap warns; it never fails doctor.
    row, = [row for row in rows if row[1].startswith("stop-hooks:")]
    return row


def test_doctor_stop_hooks_configured_missing_and_undetected(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    assert _stop_row(home) == ("OK", "stop-hooks: no supported agent harness detected")
    (home / ".gemini" / "skills").mkdir(parents=True)  # Gemini CLI alone is not Antigravity CLI
    assert _stop_row(home) == ("OK", "stop-hooks: no supported agent harness detected")
    (home / ".claude").mkdir()
    (home / ".gemini" / "config").mkdir()
    assert _stop_row(home) == ("WARN", "stop-hooks: missing for claude-code, antigravity "
                                       "(run `goodfence hook stop-config --host <host>`)")
    _hook_settings(home, "claude-code", "/usr/bin/python3 -I -m goodfence hook stop --host claude-code")
    _hook_settings(home, "antigravity", None)  # a goodfence command outside Stop does not count
    assert _stop_row(home) == ("WARN", "stop-hooks: missing for antigravity "
                                       "(run `goodfence hook stop-config --host antigravity`)")
    _hook_settings(home, "antigravity", "/opt/goodfence hook stop --host antigravity")
    (home / ".codex").mkdir()
    _hook_settings(home, "codex", "/opt/goodfence/bin/goodfence-native hook stop --host codex")
    assert _stop_row(home) == ("OK", "stop-hooks: configured for claude-code, codex, antigravity")
    _hook_settings(home, "codex", "/usr/bin/other-stop-hook")
    assert _stop_row(home)[1].startswith("stop-hooks: missing for codex (run `goodfence hook stop-config --host codex`)")


@pytest.mark.parametrize("damage", ["corrupt", "duplicate-shape", "symlink", "fifo", "directory", "oversize", "array"])
def test_doctor_stop_hooks_refuse_unsafe_settings_read_only(tmp_path: Path, damage: str) -> None:
    home = tmp_path / "home"
    path = _hook_settings(home, "codex", "goodfence hook stop --host codex")
    expected = {"corrupt": "codex (invalid JSON)", "symlink": None, "fifo": "codex (unreadable)",
                "directory": "codex (unreadable)", "oversize": "codex (unreadable)", "array": "codex",
                "duplicate-shape": "codex"}[damage]
    if damage == "corrupt":
        path.write_text('{"hooks": {"Stop": [', encoding="utf-8")
    elif damage == "duplicate-shape":  # Antigravity's flat shape in Codex's file is not a Codex Stop hook
        path.write_text(json.dumps({"goodfence-stop": {"Stop": [{"command": "goodfence hook stop"}]}}))
    elif damage == "symlink":
        real = tmp_path / "real.json"
        path.rename(real)
        path.symlink_to(real)
    elif damage == "fifo":
        path.unlink()
        os.mkfifo(path)
    elif damage == "directory":
        path.unlink()
        path.mkdir()
    elif damage == "oversize":
        path.write_text(" " * (1024**2 + 1) + "{}", encoding="utf-8")
    else:
        path.write_text('[{"hooks": {"Stop": []}}]', encoding="utf-8")
    before = sorted((str(p), p.lstat().st_mode, p.lstat().st_mtime_ns) for p in home.rglob("*"))
    level, message = _stop_row(home)  # a FIFO would hang a reader that opened it blocking
    assert (level, message) == ("WARN", f"stop-hooks: missing for {expected} "
                                        "(run `goodfence hook stop-config --host codex`)" if expected else
                                "stop-hooks: cannot verify (symlinked) for codex")
    assert sorted((str(p), p.lstat().st_mode, p.lstat().st_mtime_ns) for p in home.rglob("*")) == before


@pytest.mark.parametrize("host, doc", [
    ("claude-code", {"hooks": {"Stop": [{"hooks": [{"command": "/usr/bin/python3 -I -m goodfence hook stop --host claude"}]}]}}),
    ("antigravity", {"goodfence-stop": {"enabled": False, "Stop": [{"command": "goodfence hook stop --host antigravity"}]}}),
    ("antigravity", {"goodfence-stop": {"enabled": "yes", "Stop": [{"command": "goodfence hook stop --host antigravity"}]}}),
    ("antigravity", {"goodfence-stop": {"Stop": [{"command": "/opt/goodfence hook stop --host claude-code"}]}}),
    ("antigravity", {"goodfence-stop": {"Stop": [{"command": "/opt/goodfence hook stop"}]}}),
    ("codex", {"hooks": {"Stop": [{"hooks": [{"command": "echo goodfence-off"}]}]}}),
    ("codex", {"hooks": {"Stop": [{"hooks": [{"command": "goodfence hook stop --host antigravity"}]}]}}),
    ("claude-code", {"hooks": {"Stop": [{"hooks": [{"command": "goodfence hook stop-config --host claude-code"}]}]}}),
    ("antigravity", {"goodfence-stop": {"Stop": [{"command": "echo goodfence hook stop --host antigravity"}]}}),
    ("antigravity", {"goodfence-stop": {"Stop": [{"command": "/opt/example-goodfence-helper hook stop --host antigravity"}]}}),
    ("antigravity", {"goodfence-stop": {"Stop": [{"command": "python3 -Ic -m goodfence hook stop --host antigravity"}]}}),
    ("antigravity", {"goodfence-stop": {"Stop": [{"command": "python3 - -m goodfence hook stop --host antigravity"}]}}),
    ("claude-code", {"hooks": {"Stop": [{"hooks": [{"command": "/srv/goodfence/bin/run hook stop"}]}]}}),
])
def test_doctor_stop_hooks_need_an_enabled_goodfence_stop_for_the_host(tmp_path: Path, host: str, doc) -> None:
    from goodfence.agent.drift import STOP_HOOK_FILES

    home = tmp_path / "home"
    path = home / STOP_HOOK_FILES[host][1]
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert _stop_row(home) == ("WARN", f"stop-hooks: missing for {host} (run `goodfence hook stop-config --host {host}`)")


@pytest.mark.parametrize("host, command", [
    ("antigravity", "/opt/goodfence/bin/goodfence-native hook stop --host antigravity"),
    ("antigravity", "'/opt/my tools/python3' -I -m goodfence hook stop --host=antigravity"),
    ("claude-code", "uvx goodfence hook stop"),
    ("codex", '"C:\\Program Files\\goodfence\\goodfence.exe" hook stop --host codex'),
])
def test_doctor_stop_hooks_accept_goodfence_stop_spellings(tmp_path: Path, host: str, command: str) -> None:
    home = tmp_path / "home"
    _hook_settings(home, host, command)
    assert _stop_row(home) == ("OK", f"stop-hooks: configured for {host}")


def test_doctor_stop_hooks_symlinked_settings_are_unverified_not_missing(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _hook_settings(home, "codex", "goodfence hook stop --host codex")
    path = _hook_settings(home, "claude-code", "goodfence hook stop --host claude-code")
    real = tmp_path / "dotfiles" / "settings.json"  # a dotfile manager (stow) links the leaf into place
    real.parent.mkdir()
    path.rename(real)
    path.symlink_to(real)
    assert _stop_row(home) == ("WARN", "stop-hooks: cannot verify (symlinked) for claude-code")
    (home / ".gemini" / "config").mkdir(parents=True)
    assert _stop_row(home) == ("WARN", "stop-hooks: missing for antigravity (run `goodfence hook stop-config "
                                       "--host antigravity`); cannot verify (symlinked) for claude-code")


@pytest.fixture
def team(tmp_path, monkeypatch):
    monkeypatch.setenv("GOODFENCE_NO_LOCAL_METRICS", "1")
    return stop_team_repo(tmp_path / "repo")


def broken_pipe(_data):
    raise BrokenPipeError(32, "can't open")


@pytest.mark.parametrize("host", ["claude-code", "claude", "codex", None])
@pytest.mark.parametrize("text", ["test_x[can't open]", "tests/No Such File/test_a.py"])
@pytest.mark.parametrize("answer", ["block", "halt"])
@pytest.mark.parametrize("stdout", ["open", "broken"])
def test_no_text_releases_the_agent(team, monkeypatch, capsys, host, text, answer, stdout):
    found = verdict("test-skip-added")
    if answer == "block":
        found.stdout = found.stdout.replace('"symbol": "x"', f'"symbol": {json.dumps(text)}')
        assert text in found.stdout
    else:
        found = subprocess.CompletedProcess([], 2, "", text)
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: found)
    capsys.readouterr()
    if stdout == "broken":
        monkeypatch.setattr(sys.stdout, "write", broken_pipe)
    rc = hook.stop_transport(host, repo=team, payload={}) if host else hook.run_hook_stop(repo=team, payload={})
    out, err = capsys.readouterr()
    assert stop_answer_holds(rc, out, err), (rc, out, err)
    assert (text in out + err) == (stdout == "open")
    assert rc == (0 if host and stdout == "open" else 2)


@pytest.mark.parametrize("host", ["claude-code", "antigravity", "cursor"])
@pytest.mark.parametrize("total, name", [
    (2, lambda i: "short"), (17, lambda i: "short"), (25, lambda i: "short"), (25, lambda i: "long/" * 40 + "t.py"),
    (25, lambda i: "\u0442\u0435\u0441\u0442 \U0001f600" * 12), (25, lambda i: "\u540d" * (1000 if i % 2 else 9)),
    (3, lambda i: "x" * 5000),
])
def test_a_long_block_shows_whole_findings_and_counts_the_rest(team, monkeypatch, capsys, host, total, name):
    rows = [{"severity": "HARD FAIL", "rule": "goodfence-test-skip-added", "line": i, "file": name(i), "symbol": "x",
             "expected": "clean", "actual": "violation", "detail": ""} for i in range(1, total + 1)]
    result = json.dumps({"ok": False, "mode": "team", "hard_fail": total, "findings": rows})
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: subprocess.CompletedProcess([], 1, result, ""))
    capsys.readouterr()
    assert hook.stop_transport(host, repo=team, payload={"cwd": str(team), "status": "completed"}) == 0
    out = capsys.readouterr().out
    assert len(out) <= 4096
    record = json.loads(out)
    head, *shown = (record.get("reason") or record["followup_message"]).split("\n")
    assert f": {total} HARD FAIL(s) detected" in head
    rest = re.fullmatch(r"  \.\.\. \((\d+) more; run `goodfence check` for full output\)", shown[-1] if shown else "")
    shown = shown[:-1] if rest else shown
    assert len(shown) + int(rest[1] if rest else 0) == total
    assert set(shown) <= {f"  - [{r['rule']}] {r['file']}:{r['line']} x: clean -> violation" for r in rows}
    if len(name(1)) < 20:
        assert len(shown) == min(total, 17)
    elif total == 25:  # As many as fit, not just a few.
        assert len(shown) >= 5


def test_antigravity_clean_block_and_session_caps(team, monkeypatch, capsys):
    rule = []
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: verdict(*rule))
    payload = {"conversationId": "conv-1", "cwd": str(team), "terminationReason": "NO_TOOL_CALL",
               "workspacePaths": [str(team)], "continuationActive": False, "fullyIdle": True}
    again = {**payload, "continuationActive": True}  # the agent continued because of the previous block
    assert agy(capsys, payload=payload)[:2] == (0, {})
    rule.append("clone-new")
    for n, turn in ((1, payload), (2, again), (3, again)):
        rc, record, err = agy(capsys, payload=turn)
        assert rc == 0 and set(record) == {"decision", "reason"} and record["decision"] == "continue"
        assert f"(block {n}/3, total {n}/6)" in record["reason"] and "[goodfence-clone-new] code.py:1" in record["reason"]
        assert "HARD FAIL" in err
    rc, record, err = agy(capsys, payload=again)  # the 4th identical block is a terminal halt: allow, log
    assert (rc, record) == (0, {}) and "Stop correction limit reached for goodfence-clone-new" in err
    other = {**payload, "conversationId": "conv-2"}
    assert agy(capsys, payload=other)[1]["decision"] == "continue"  # conversations are isolated
    rule.clear()
    assert agy(capsys, payload=again)[:2] == (0, {})  # a clean pass resets the cycle
    rule.append("clone-new")
    assert "(block 1/3, total 1/6)" in agy(capsys, payload=again)[1]["reason"]


def test_antigravity_new_turn_rearms_after_the_cap(team, monkeypatch, capsys):
    """`continuationActive` is Antigravity's `stop_hook_active`: `false` on the same conversation is a new turn."""
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: verdict("clone-new"))
    turn = {"conversationId": "rearm", "cwd": str(team), "terminationReason": "NO_TOOL_CALL", "continuationActive": False}
    again = {**turn, "continuationActive": True}
    for n, payload in ((1, turn), (2, again), (3, again)):
        assert f"(block {n}/3, total {n}/6)" in agy(capsys, payload=payload)[1]["reason"]
    rc, record, err = agy(capsys, payload=again)
    assert (rc, record) == (0, {}) and "Stop correction limit reached" in err
    rc, record, _ = agy(capsys, payload=turn)  # Turn 2: checked and blocked again, not allowed by turn 1's cap
    assert rc == 0 and record["decision"] == "continue" and "(block 1/3, total 1/6)" in record["reason"]
    absent = {k: v for k, v in turn.items() if k != "continuationActive"}  # absent is not a new turn
    assert "(block 2/3, total 2/6)" in agy(capsys, payload=absent)[1]["reason"]


def test_antigravity_stdin_and_gate_share_one_deadline(team, monkeypatch, capsys):
    seen = {}

    def slow_stdin(deadline):
        seen["stdin"] = deadline
        time.sleep(0.3)  # a slow host pipe spends the shared budget
        return json.dumps({"cwd": str(team)}).encode()

    def checker(*args, timeout_s, **kwargs):
        seen["checker"], seen["timeout"] = launch._deadline.get(), timeout_s
        return verdict()

    monkeypatch.setattr(hook, "_read_stdin", slow_stdin)
    monkeypatch.setattr(hook, "run_goodfence_subprocess", checker)
    start = time.monotonic()
    rc, rec, err = agy(capsys, timeout_s=10.0)
    assert (rc, rec, err) == (0, {}, ""), f"unexpected halt before checker: {err!r}"
    assert seen["stdin"] <= start + 10.0 + 0.2
    assert seen["checker"] == seen["stdin"], "stdin + checker did not share one --timeout deadline"
    assert seen["timeout"] < 10.0 - 0.3


def test_antigravity_record_is_at_most_4096_bytes(team, monkeypatch, capsys):
    rows = [{"severity": "HARD FAIL", "rule": "goodfence-clone-new", "line": 1, "file": f"f{i}.py",
             "symbol": "\u00e9" * 40 + "\U0001F600", "expected": "clean", "actual": "violation", "detail": ""}
            for i in range(17)]
    result = {"ok": False, "mode": "team", "hard_fail": 17, "findings": rows}
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: subprocess.CompletedProcess([], 1, json.dumps(result), ""))
    capsys.readouterr()
    assert hook.stop_transport("antigravity", payload={"cwd": str(team)}) == 0
    out, err = capsys.readouterr()
    assert out.isascii() and 3500 < len(out.encode()) <= 4096 and out.endswith("}\n")
    reason = json.loads(out)["reason"]
    assert err == reason + "\n" and reason.endswith(" more; run `goodfence check` for full output)")


def test_antigravity_broken_stderr_still_delivers_the_block(team, monkeypatch, capsys):
    class Broken:
        def write(self, text):
            raise BrokenPipeError(32, "EPIPE")

        def flush(self):
            raise BrokenPipeError(32, "EPIPE")

    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: verdict("clone-new"))
    capsys.readouterr()
    monkeypatch.setattr(sys, "stderr", Broken())
    assert hook.stop_transport("antigravity", payload={"cwd": str(team)}) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "continue"


def test_antigravity_reads_the_process_cwd_only_without_a_workspace(team, monkeypatch, capsys):
    class NoCwd(type(Path())):
        @classmethod
        def cwd(cls):
            raise FileNotFoundError(2, "process cwd was deleted")

    monkeypatch.setattr(hook, "Path", NoCwd)
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: verdict("clone-new"))
    assert agy(capsys, payload={"cwd": str(team)})[1]["decision"] == "continue"
    assert agy(capsys, repo=team, payload={})[1]["decision"] == "continue"
    rc, record, err = agy(capsys, payload={})  # no workspace: the cwd lookup fails inside the gate, logged
    assert (rc, record) == (0, {}) and "process cwd was deleted" in err


def test_antigravity_infrastructure_halt_allows_and_logs(team, monkeypatch, capsys):
    monkeypatch.setattr(hook, "run_goodfence_subprocess", lambda *a, **k: subprocess.CompletedProcess([], 32, "", "boom"))
    rc, record, err = agy(capsys, payload={"cwd": str(team)})
    assert (rc, record) == (0, {}) and "checker configuration/git error" in err
