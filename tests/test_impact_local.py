"""`goodfence impact` opt-in local counts: consent, vetoes, private state, check/Stop observation and export."""

from __future__ import annotations

import ast
import errno
import fcntl
import hashlib
import io
import json
import os
import subprocess
import sys
import threading
import time
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace

import pytest

from goodfence import impact, terminal
from goodfence.agent import hook, safeio
from goodfence.agent.attach import run_attach_cli
from goodfence.agent.hook import run_hook_stop
from goodfence.agent.safeio import state_dir_path
from tests._kit import cli_main, git_commit_all, git_init_and_commit, git_run

LOCKED_ENABLE_COPY = (  # FABLE_CONSENT_LOCKED s3(a), verbatim.
    "Local impact counts are on: agent blocks and paired clears, stored only on this machine.\n"
    "These counts are never uploaded. Turn off anytime: goodfence impact --disable-local\n"
    "The public CI Scoreboard is separate and stays off unless you set it up in a repository.\n"
)
NETWORK_MODULES = frozenset({
    "socket", "ssl", "select", "selectors", "asyncio", "urllib", "http", "httplib", "requests", "httpx", "aiohttp", "smtplib",
    "ftplib", "telnetlib", "xmlrpc", "webbrowser", "ctypes", "cffi", "multiprocessing", "concurrent",
})
CLEAN, NOISY = "def f():\n    return 1\n", "def f():\n    return 1  # noqa: E501\n"
SUPP = "goodfence-suppression-grown"
FINDING = SimpleNamespace(rule=SUPP, file="pkg/a.py", severity="HARD FAIL")


def now() -> str:
    return impact._month_str(impact._month())


def state() -> Path:
    return state_dir_path("impact")


def counts() -> list | None:
    path = state() / impact.COUNTS
    return json.loads(path.read_text()) if path.exists() else None


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = impact.run_impact_cli(list(argv))
    return rc, out.getvalue(), err.getvalue()


def attached(tmp_path: Path, name: str = "app", rel: str = "pkg/a.py") -> Path:
    repo = tmp_path / name
    git_init_and_commit(repo, {rel: CLEAN})
    assert run_attach_cli(repo=repo, target="main", mode="local") == 0
    return repo


def enable(monkeypatch, cwd: Path) -> None:
    """Grant consent from `cwd`, or from a neutral non-Git directory beside it when `cwd` would contain the state."""
    if state().is_relative_to(cwd) and not (cwd / ".git").exists():
        (cwd := cwd / "cwd").mkdir(exist_ok=True)
    monkeypatch.setattr(terminal, "_require_interactive_tty", lambda verb: True)
    monkeypatch.chdir(cwd)
    assert run("--enable-local") == (0, LOCKED_ENABLE_COPY, "")


def check(repo: Path, *args: str, capsys) -> tuple[int, str]:
    capsys.readouterr()
    rc = cli_main(["check", "--root", str(repo), *args])
    return rc, capsys.readouterr().out


def seed_counts(text: str) -> None:
    (state() / impact.COUNTS).write_text(text)
    os.chmod(state() / impact.COUNTS, 0o600)


def test_enable_needs_a_tty_and_no_veto_then_writes_private_consent(tmp_path, monkeypatch, capsys):
    repo = attached(tmp_path)
    monkeypatch.chdir(repo)
    assert run("--enable-local")[0] == 2 and not state().exists()
    monkeypatch.setattr(terminal, "_require_interactive_tty", lambda verb: True)
    for var, value in (("CI", "true"), ("GOODFENCE_NO_LOCAL_METRICS", "0")):
        monkeypatch.setenv(var, value)
        assert run("--enable-local") == (2, "", f"goodfence impact: {impact.VETOED}\n") and not state().exists()
        monkeypatch.delenv(var)
    (repo / impact.MARKER).write_text("")
    assert run("--enable-local")[0] == 2 and not state().exists()
    git_commit_all(repo, "opt out")
    (repo / impact.MARKER).unlink()
    assert run("--enable-local")[0] == 2 and not state().exists()
    enable(monkeypatch, attached(tmp_path, "other"))
    assert (state() / impact.ENABLED).read_bytes() == b"1\n"
    assert (os.stat(state()).st_mode & 0o777, os.stat(state() / impact.ENABLED).st_mode & 0o777) == (0o700, 0o600)


def test_relative_xdg_is_ignored_and_absolute_xdg_is_used(tmp_path, monkeypatch):
    monkeypatch.delenv("GOODFENCE_STATE_DIR")
    for relative in ("relative/state", "~/state", "~"):  # Checked before any `~` expansion.
        monkeypatch.setenv("XDG_STATE_HOME", relative)
        assert state() == Path.home() / ".local/state/goodfence/impact"
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    assert state() == tmp_path / "xdg/goodfence/impact"


def test_check_counts_first_rule_once_without_changing_any_output(tmp_path, monkeypatch, capsys):
    repo = attached(tmp_path)
    (repo / "pkg/a.py").write_text(NOISY)
    before = {fmt: check(repo, "--format", fmt, capsys=capsys) for fmt in ("text", "json", "sarif")}
    assert all(rc == 1 for rc, _ in before.values()) and not state().exists()  # Unconsented: zero writes.
    enable(monkeypatch, tmp_path)
    after = {fmt: check(repo, "--format", fmt, capsys=capsys) for fmt in ("text", "json", "sarif")}
    assert after == before
    assert counts() == [[now(), 1, "python", SUPP, "blocked", 3]]
    (repo / "pkg/a.py").write_text(CLEAN)
    assert check(repo, capsys=capsys)[0] == 0 and counts()[0][5] == 3  # Passing checks earn nothing.


def test_two_repositories_share_user_wide_totals(tmp_path, monkeypatch, capsys):
    one, two = attached(tmp_path, "one"), attached(tmp_path, "two", "lib/b.py")
    enable(monkeypatch, tmp_path)
    for repo, rel in ((one, "pkg/a.py"), (two, "lib/b.py")):
        (repo / rel).write_text(NOISY)
        assert check(repo, capsys=capsys)[0] == 1
    rc, out, _ = run("--local-only", "--json")
    doc = json.loads(out)
    assert rc == 0 and doc["measured"] == {"git": None, "local": {"blocked_checks": 2, "paired_clears": 0}}
    assert doc["coverage"]["local"]["last_month"] == now()
    assert run("--local-only", "--export-anonymous") == (0, '{"v":1,"user_at_least":{"blocked_checks":1}}\n', "")
    rc, text, _ = run("--root", str(one))
    assert "Local · this OS user, all participating repositories" in text and "Checks blocked                   2" in text


@pytest.mark.parametrize("veto", ["CI", "GOODFENCE_NO_LOCAL_METRICS", "worktree", "committed", "ci-flag"])
def test_vetoes_skip_collection_and_reports(tmp_path, monkeypatch, capsys, veto):
    repo = attached(tmp_path)
    enable(monkeypatch, tmp_path)
    if veto in ("CI", "GOODFENCE_NO_LOCAL_METRICS"):
        monkeypatch.setenv(veto, "0")
    elif veto != "ci-flag":
        (repo / impact.MARKER).write_text("")
        if veto == "committed":
            git_commit_all(repo, "opt out")
            (repo / impact.MARKER).unlink()
    (repo / "pkg/a.py").write_text(NOISY)
    assert check(repo, *(["--ci"] if veto == "ci-flag" else []), capsys=capsys)[0] in (1, 2)
    assert counts() is None
    if veto != "ci-flag":
        assert json.loads(run("--root", str(repo), "--json")[1])["measured"]["local"] is None
        assert run("--local-only")[0] == (2 if veto in ("CI", "GOODFENCE_NO_LOCAL_METRICS") else 0)


def test_ci_never_imports_impact_and_unconsented_runs_never_write(tmp_path):
    repo = attached(tmp_path)
    (repo / "pkg/a.py").write_text(NOISY)
    script = ("import sys; from pathlib import Path; from goodfence.cli import main; from goodfence.agent.hook import run_hook_stop; "
              f"rc = main(['check', '--root', {str(repo)!r}]); "
              f"stop = run_hook_stop(repo=Path({str(repo)!r}), payload={{'session_id': 's'}}); "
              "print(rc, stop, 'goodfence.impact' in sys.modules, file=sys.stderr)")
    for env, imported in (({"CI": "1"}, "False"), ({"GOODFENCE_NO_LOCAL_METRICS": "1"}, "False"), ({}, "True")):
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=120,
                              env={k: v for k, v in os.environ.items() if k not in ("CI", "GOODFENCE_NO_LOCAL_METRICS")} | env)
        assert proc.stderr.splitlines()[-1] == f"1 2 {imported}"
    assert not state().exists()
    assert run("--root", str(repo))[0] == 0 and not state().exists()


def test_retention_prunes_on_mutation_and_reports_filter_by_month(tmp_path, monkeypatch, capsys):
    cur = impact._month()
    rows = [[impact._month_str(m), 1, "rust", SUPP, "blocked", 7] for m in (cur - 12, cur - 11)]
    rows += [[impact._month_str(cur + 1), 1, "rust", SUPP, "fixed", 5]]
    repo = attached(tmp_path)
    enable(monkeypatch, tmp_path)
    seed_counts(impact.dump_counts({(r[0], *r[2:5]): r[5] for r in rows}))
    doc = json.loads(run("--local-only", "--json")[1])
    assert doc["measured"]["local"] == {"blocked_checks": 7, "paired_clears": 0}  # Reports never prune.
    assert doc["coverage"]["local"] == {"first_month": impact._month_str(cur - 11), "last_month": now()}
    assert len(counts()) == 3
    (repo / "pkg/a.py").write_text(NOISY)
    assert check(repo, capsys=capsys)[0] == 1
    assert counts() == sorted([rows[1], [now(), 1, "python", SUPP, "blocked", 1]])
    day = impact.datetime.datetime.now(impact.datetime.UTC).date()
    first = day.replace(day=1).isoformat()
    assert json.loads(run("--local-only", "--json", "--since", first)[1])["measured"]["local"]["blocked_checks"] == 1
    mid = json.loads(run("--local-only", "--json", "--since", day.replace(day=2).isoformat())[1])
    assert mid["coverage"]["local"] == {"first_month": None, "last_month": None}
    assert mid["measured"]["local"] == {"blocked_checks": 0, "paired_clears": 0}


def test_disable_keeps_counts_reset_keeps_consent_and_both_work_on_missing_state(tmp_path, monkeypatch):
    (tmp_path / "cwd").mkdir()
    monkeypatch.chdir(tmp_path / "cwd")
    for flags in (["--disable-local"], ["--reset-local"], ["--disable-local", "--reset-local"]):
        assert run(*flags) == (0, "", "") and not state().exists()
    enable(monkeypatch, tmp_path)
    seed_counts(impact.dump_counts({(now(), "rust", SUPP, "blocked"): 4}))
    monkeypatch.setenv("CI", "1")  # Administration works under a veto.
    assert run("--disable-local")[0] == 0 and not (state() / impact.ENABLED).exists()
    assert run("--local-only", "--json")[0] == 2
    monkeypatch.delenv("CI")
    assert json.loads(run("--local-only", "--json")[1])["measured"]["local"]["blocked_checks"] == 4
    enable(monkeypatch, tmp_path)
    seed_counts("corrupt")
    assert run("--reset-local")[0] == 0 and not (state() / impact.COUNTS).exists()
    assert (state() / impact.ENABLED).read_bytes() == b"1\n"
    seed_counts("[]\n")
    assert run("--disable-local", "--reset-local")[0] == 0 and sorted(os.listdir(state())) == []


@pytest.mark.parametrize("make", ["symlink", "hardlink", "mode"])
def test_reset_refuses_unsafe_entries(tmp_path, monkeypatch, make):
    enable(monkeypatch, tmp_path)
    (tmp_path / "victim").write_text("keep\n")
    os.chmod(tmp_path / "victim", 0o644 if make == "mode" else 0o600)
    if make == "mode":
        os.replace(tmp_path / "victim", state() / impact.COUNTS)
    else:
        (os.symlink if make == "symlink" else os.link)(tmp_path / "victim", state() / impact.COUNTS)
    rc, out, err = run("--reset-local")
    assert (rc, out) == (2, "") and "unsafe" in err and (state() / impact.COUNTS).read_text() == "keep\n"


def test_admin_verbs_and_local_only_work_from_home(tmp_path, monkeypatch):
    for var in ("GOODFENCE_STATE_DIR", "XDG_STATE_HOME"):
        monkeypatch.delenv(var)
    monkeypatch.chdir(Path.home())  # The default state lives under $HOME, which is no checked root here.
    monkeypatch.setattr(terminal, "_require_interactive_tty", lambda verb: True)
    assert state() == Path.home() / ".local/state/goodfence/impact" and run("--enable-local")[0] == 0
    seed_counts(impact.dump_counts({(now(), "rust", SUPP, "blocked"): 2}))
    assert json.loads(run("--local-only", "--json")[1])["measured"]["local"]["blocked_checks"] == 2
    assert run("--disable-local") == (0, "", "") and not (state() / impact.ENABLED).exists()
    assert run("--reset-local") == (0, "", "") and os.listdir(state()) == []


def test_late_veto_under_the_lock_blocks_reports_and_consent(tmp_path, monkeypatch, capsys):
    repo = attached(tmp_path)
    enable(monkeypatch, tmp_path)
    seed_counts(impact.dump_counts({(now(), "rust", SUPP, "blocked"): 2}))
    real, locked = impact._flock, []
    def late_veto(fd, deadline):
        locked.append(os.path.samestat(os.fstat(fd), os.stat(state())))
        (repo / impact.MARKER).write_text("")  # The veto lands after the unlocked probe, before the lock is held.
        return real(fd, deadline)
    monkeypatch.setattr(impact, "_flock", late_veto)
    monkeypatch.chdir(repo)
    assert run("--local-only") == (2, "", f"goodfence impact: {impact.VETOED}\n") and locked == [True]
    (repo / impact.MARKER).unlink()
    assert json.loads(run("--root", str(repo), "--json")[1])["measured"]["local"] is None
    (repo / impact.MARKER).unlink()
    assert run("--disable-local")[0] == 0 and (repo / impact.MARKER).exists()  # Revocation still works under a veto.
    (repo / impact.MARKER).unlink()
    monkeypatch.setattr(safeio, "_flock", late_veto)  # Enable's private update lock.
    assert run("--enable-local") == (2, "", f"goodfence impact: {impact.VETOED}\n")
    assert not (state() / impact.ENABLED).exists()


@pytest.mark.parametrize("body,mode", [("1\n", 0o644), ("1\n\n", 0o600), ("0\n", 0o600)])
def test_bump_never_leaks_its_state_directory_fd(tmp_path, monkeypatch, body, mode):
    repo = _bump(tmp_path, monkeypatch)
    (state() / impact.ENABLED).write_text(body)
    os.chmod(state() / impact.ENABLED, mode)
    fd_dir = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
    before = sorted(os.listdir(fd_dir))
    for _ in range(3):
        try:
            impact._bump(repo, "python", SUPP, "blocked")
        except OSError:
            pass
    assert sorted(os.listdir(fd_dir)) == before and counts() is None


def _bump(tmp_path: Path, monkeypatch) -> Path:
    repo = attached(tmp_path)
    enable(monkeypatch, tmp_path)
    return repo


@pytest.mark.parametrize("make", ["symlink", "hardlink", "fifo", "mode", "corrupt", "deep", "oversize", "rows", "empty", "nan"])
def test_unsafe_or_corrupt_counts_are_never_followed_or_rewritten(tmp_path, monkeypatch, make):
    repo = _bump(tmp_path, monkeypatch)
    target = state() / impact.COUNTS
    valid = impact.dump_counts({(now(), "rust", SUPP, "blocked"): 1})
    if make in ("symlink", "hardlink"):
        (tmp_path / "elsewhere").write_text(valid)
        os.chmod(tmp_path / "elsewhere", 0o600)
        (os.symlink if make == "symlink" else os.link)(tmp_path / "elsewhere", target)
    elif make == "fifo":
        os.mkfifo(target, 0o600)
    else:
        bodies = {"mode": valid, "corrupt": valid.replace(",1]", ",01]"), "deep": "[" * 100_000 + "]" * 100_000 + "\n",
                  "oversize": " " * (impact.COUNTS_CAP + 1), "rows": impact.dump_counts(
                      {(f"{2000 + i // 12:04d}-{i % 12 + 1:02d}", "rust", SUPP, "blocked"): 1 for i in range(impact.ROWS_CAP + 1)}),
                  "empty": "", "nan": "NaN\n"}
        seed_counts(bodies[make])
        os.chmod(target, 0o644 if make == "mode" else 0o600)
    snapshot = None if make == "fifo" else target.read_bytes()
    started = time.monotonic()
    impact.observe_check(repo, [FINDING])
    assert time.monotonic() - started < 3
    assert (None if make == "fifo" else target.read_bytes()) == snapshot
    assert (tmp_path / "elsewhere").read_text() == valid if make in ("symlink", "hardlink") else True
    assert run("--local-only", "--json")[0] == 2
    assert json.loads(run("--root", str(repo), "--json")[1])["measured"]["local"] is None


@pytest.mark.parametrize("fault", ["fsync", "erofs", "enospc", "eio-temp"])
def test_failed_writes_leave_complete_old_or_new_bytes(tmp_path, monkeypatch, fault):
    repo = _bump(tmp_path, monkeypatch)
    old = impact.dump_counts({(now(), "rust", SUPP, "blocked"): 1})
    new = impact.dump_counts({(now(), "python", SUPP, "blocked"): 1, (now(), "rust", SUPP, "blocked"): 1})
    seed_counts(old)
    real_fsync, real_replace = os.fsync, os.replace
    def fail(code):
        def raiser(*a, **k):
            raise OSError(code, os.strerror(code))
        return raiser
    if fault == "fsync":  # Directory fsync after the rename fails: the new bytes are already complete.
        monkeypatch.setattr(safeio.os, "fsync", lambda fd: real_fsync(fd) if not os.path.isdir(f"/proc/self/fd/{fd}") else fail(errno.EIO)())
    elif fault == "erofs":
        monkeypatch.setattr(safeio.os, "replace", fail(errno.EROFS))
    elif fault == "enospc":
        monkeypatch.setattr(safeio, "_write_temp_in_dir_fd", fail(errno.ENOSPC))
    else:
        monkeypatch.setattr(safeio.os, "fsync", fail(errno.EIO))
    impact.observe_check(repo, [FINDING])
    monkeypatch.setattr(safeio.os, "fsync", real_fsync)
    monkeypatch.setattr(safeio.os, "replace", real_replace)
    assert (state() / impact.COUNTS).read_text() == (new if fault == "fsync" else old)
    assert sorted(os.listdir(state())) == [impact.COUNTS, impact.ENABLED]  # No temporary leftovers.


def test_observer_reuses_pinned_head_and_honors_the_caller_deadline(tmp_path, monkeypatch, capsys):
    from goodfence import git_io
    from goodfence.agent.launch import subprocess_deadline
    repo = _bump(tmp_path, monkeypatch)
    (repo / "pkg/a.py").write_text(NOISY)
    real, heads = git_io.run_git, []
    monkeypatch.setattr(git_io, "run_git", lambda r, args, **kw: heads.extend(a for a in args if a == "HEAD^{commit}") or real(r, args, **kw))
    assert check(repo, capsys=capsys)[0] == 1 and counts() == [[now(), 1, "python", SUPP, "blocked", 1]]
    assert heads == ["HEAD^{commit}"]  # The worker thread inherits cmd_check's pinned snapshot.
    monkeypatch.setattr(impact, "_bump", lambda *a: time.sleep(2))
    with subprocess_deadline(0.015):
        started = time.monotonic()
        impact.observe_check(repo, [FINDING])
        assert time.monotonic() - started < 0.2
        time.sleep(0.02)
        impact.observe_check(repo, [FINDING])  # An expired caller deadline spawns nothing.


def test_worker_start_failure_never_changes_check(tmp_path, monkeypatch, capsys):
    repo = _bump(tmp_path, monkeypatch)
    (repo / "pkg/a.py").write_text(NOISY)
    expected = check(repo, "--json", capsys=capsys)
    class Broken:
        def __init__(self, **kw):
            pass
        def start(self):
            raise RuntimeError("can't start new thread")
    monkeypatch.setattr(impact, "threading", SimpleNamespace(Thread=Broken))
    assert check(repo, "--json", capsys=capsys) == expected and counts()[0][5] == 1
    impact.Ready(repo, time.monotonic() + 5).observe(time.monotonic() + 5, [SUPP, "python"], "fixed")


def test_export_failures_print_one_fixed_line(tmp_path, monkeypatch):
    enable(monkeypatch, tmp_path)
    seed_counts("corrupt")
    assert run("--local-only", "--export-anonymous") == (2, "", impact.CARD_FAIL)
    monkeypatch.setenv("CI", "1")
    assert run("--local-only", "--export-anonymous") == (2, "", impact.CARD_FAIL)


def test_stalled_lock_or_git_never_delays_or_changes_check(tmp_path, monkeypatch, capsys):
    repo = _bump(tmp_path, monkeypatch)
    (repo / "pkg/a.py").write_text(NOISY)
    expected = check(repo, "--json", capsys=capsys)
    fd = os.open(state(), os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        started = time.monotonic()
        assert check(repo, "--json", capsys=capsys) == expected
        assert time.monotonic() - started < 10  # The metrics lock is tried once; the held lock skips this count.
        assert counts() == [[now(), 1, "python", SUPP, "blocked", 1]]
    finally:
        os.close(fd)
    monkeypatch.setattr(impact, "repo_veto", lambda root: time.sleep(5) or False)
    started = time.monotonic()
    impact.observe_check(repo, [FINDING])
    assert time.monotonic() - started < 2


def test_state_inside_a_worktree_or_checked_root_is_rejected(tmp_path, monkeypatch, capsys):
    repo = attached(tmp_path)
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(repo / ".state"))
    monkeypatch.setattr(terminal, "_require_interactive_tty", lambda verb: True)
    monkeypatch.chdir(repo)
    assert run("--enable-local")[0] == 2 and not (repo / ".state").exists()
    plain = tmp_path / "plain"
    plain.mkdir()
    monkeypatch.setenv("GOODFENCE_STATE_DIR", str(plain / "state"))
    monkeypatch.chdir(plain)  # Administration is user-wide; only an observed or explicit checked root bounds the state.
    assert run("--enable-local")[0] == 0 and run("--local-only")[0] == 0
    impact.observe_check(plain, [FINDING])
    assert counts() is None and sorted(os.listdir(state())) == [impact.ENABLED]


@pytest.mark.parametrize("rows,expected", [
    ([], None),
    ([(SUPP, "a.py", "WARN")], None),
    ([(SUPP, "a.py", "HARD FAIL"), ("goodfence-cycle-new", "b.ts", "HARD FAIL")], ("goodfence-cycle-new", "jsts")),
    ([("goodfence-layer-forbidden", "crates/x/Cargo.toml", "HARD FAIL")], ("goodfence-layer-forbidden", "rust")),
    ([(SUPP, "a.py", "HARD FAIL"), (SUPP, "b.rs", "HARD FAIL")], (SUPP, "unknown")),
    ([(SUPP, None, "HARD FAIL")], (SUPP, "unknown")), ([(SUPP, "a.CPP", "HARD FAIL")], (SUPP, "cpp")),
    ([(SUPP, "a.TS", "HARD FAIL")], (SUPP, "jsts")), ([(SUPP, "A.PY", "HARD FAIL"), (SUPP, "b.py", "HARD FAIL")], (SUPP, "python")),
    ([(SUPP, "lib.RS", "HARD FAIL")], (SUPP, "rust")),
    ([("goodfence-policy-mixed", "a.py", "HARD FAIL")], None),
    ([("goodfence-test-skip-added", "T.kt", "HARD FAIL"), ("goodfence-file-size-limit", "a.py", "HARD FAIL")],
     ("goodfence-test-skip-added", "kotlin")),
])
def test_attribution_selects_the_first_exact_rule(rows, expected):
    assert impact.attribute(rows) == expected


def test_counts_serializer_enumerates_every_enum_and_rejects_noncanonical_text():
    every = {(now(), lang, rule, event): 1 + i for i, (lang, rule, event) in enumerate(
        (lang, rule, event) for lang in impact.LANGS for rule in impact.RULES for event in impact.EVENTS)}
    text = impact.dump_counts(every)
    assert impact.parse_counts(text) == every and text.isascii() and text.endswith("]\n") and impact.parse_counts(None) == {}
    row = f'["{now()}",1,"rust","{SUPP}","blocked",1]'
    for bad in ("", f"[{row}]", f"[{row}, {row}]\n", f"[{row},{row}]\n", f"[ {row}]\n", "[" + row.replace(",1,", ",2,") + "]\n",
                "[" + row.replace("rust", "go") + "]\n", "[" + row.replace("blocked", "denied") + "]\n",
                "[" + row.replace(now(), "2026-13") + "]\n", "[" + row.replace(now(), "0000-01") + "]\n",
                "[" + row.replace(",1]", ",0]") + "]\n", "[" + row.replace(",1]", ",2147483648]") + "]\n",
                "[" + row.replace(",1]", ",true]") + "]\n", "[" + row.replace(",1]", ",1.0]") + "]\n",
                "[" + row.replace("rust", "r\\u00fcst") + "]\n", "{}\n", "[" * 5000 + "]" * 5000 + "\n"):
        with pytest.raises(ValueError):
            impact.parse_counts(bad)
    with pytest.raises(ValueError):
        impact.parse_counts(impact.dump_counts({**every, (now(), "rust", SUPP, "fixed"): impact.COUNT_MAX + 1}))


def _session(repo: Path, sid: str) -> dict:
    root, _, _ = hook._resolve_hook_state_target(repo)
    return json.loads((root / (hashlib.sha256(sid.encode()).hexdigest() + ".json")).read_text())


def test_stop_pairs_one_blocked_cycle_with_one_fixed_clear(tmp_path, monkeypatch):
    repo = _bump(tmp_path, monkeypatch)
    (repo / "pkg/a.py").write_text(NOISY)
    assert run_hook_stop(repo=repo, payload={"session_id": "s1", "stop_hook_active": False}) == 2
    assert _session(repo, "s1")["impact"] == [SUPP, "python"]
    assert counts() == [[now(), 1, "python", SUPP, "blocked", 1]]  # The child checker never counts for itself.
    assert run_hook_stop(repo=repo, payload={"session_id": "s1", "stop_hook_active": True}) == 2
    (repo / "pkg/a.py").write_text(CLEAN)
    assert run_hook_stop(repo=repo, payload={"session_id": "s1", "stop_hook_active": True}) == 0
    assert run_hook_stop(repo=repo, payload={"session_id": "s1", "stop_hook_active": False}) == 0
    assert counts() == [[now(), 1, "python", SUPP, "blocked", 2], [now(), 1, "python", SUPP, "fixed", 1]]
    assert "impact" not in _session(repo, "s1")
    (repo / "pkg/a.py").write_text(NOISY)  # The fallback session counts blocks but never pairs.
    assert run_hook_stop(repo=repo, payload={}) == 2 and "impact" not in _session(repo, "default")
    (repo / "pkg/a.py").write_text(CLEAN)
    assert run_hook_stop(repo=repo, payload={}) == 0
    assert counts()[-1] == [now(), 1, "python", SUPP, "fixed", 1]
    rc, text, _ = run("--local-only")
    assert rc == 0 and "Paired clears                    1" in text


def test_stop_loop_cap_and_withdrawn_consent_create_no_pair(tmp_path, monkeypatch):
    repo = _bump(tmp_path, monkeypatch)
    (repo / "pkg/a.py").write_text(NOISY)
    assert [run_hook_stop(repo=repo, payload={"session_id": "s", "stop_hook_active": i > 0}) for i in range(4)] == [2] * 4
    assert counts() == [[now(), 1, "python", SUPP, "blocked", 4]]
    assert run_hook_stop(repo=repo, payload={"session_id": "t", "stop_hook_active": False}) == 2
    assert run("--disable-local")[0] == 0
    (repo / "pkg/a.py").write_text(CLEAN)
    assert run_hook_stop(repo=repo, payload={"session_id": "t", "stop_hook_active": True}) == 0
    assert "impact" not in _session(repo, "t") and [r[4] for r in counts()] == ["blocked"]


def test_stop_new_turn_and_loop_cap_halts_never_pair(tmp_path, monkeypatch):
    repo = _bump(tmp_path, monkeypatch)
    (repo / "pkg/a.py").write_text(NOISY)
    assert run_hook_stop(repo=repo, payload={"session_id": "n", "stop_hook_active": False}) == 2
    (repo / "pkg/a.py").write_text(CLEAN)  # A fresh user turn passes: the earlier denial is discarded.
    assert run_hook_stop(repo=repo, payload={"session_id": "n", "stop_hook_active": False}) == 0
    assert "impact" not in _session(repo, "n") and [r[4] for r in counts()] == ["blocked"]
    (repo / "pkg/a.py").write_text(NOISY)
    assert [run_hook_stop(repo=repo, payload={"session_id": "s", "stop_hook_active": i > 0}) for i in range(4)] == [2] * 4
    assert "impact" not in _session(repo, "s") and _session(repo, "s")["total_blocks"] == 4
    (repo / "pkg/a.py").write_text(CLEAN)
    for active in (True, False):
        assert run_hook_stop(repo=repo, payload={"session_id": "s", "stop_hook_active": active}) == 0
    target = hook._resolve_hook_state_target(repo, hook._check_worktree_attachment(repo)[1])
    deadline = time.monotonic() + 30
    for k in range(hook.MAX_TOTAL_BLOCKS_PER_CYCLE + 1):  # Six distinct denials, then the total cap halts the seventh.
        hook._record_block_counts(target, "s", f"d{k}", reset_cycle=k == 0, deadline=deadline, repo=repo, seed=[SUPP, "python"])
        assert ("impact" in _session(repo, "s")) is (k < hook.MAX_TOTAL_BLOCKS_PER_CYCLE)
    assert run_hook_stop(repo=repo, payload={"session_id": "s", "stop_hook_active": True}) == 0
    assert [r[4] for r in counts()] == ["blocked"]


def test_racing_passes_consume_the_pair_once(tmp_path):
    repo = attached(tmp_path)
    target = hook._resolve_hook_state_target(repo, hook._check_worktree_attachment(repo)[1])
    deadline = time.monotonic() + 30
    hook._record_block_counts(target, "s", "d", reset_cycle=True, deadline=deadline, repo=repo, seed=[SUPP, "python"])
    hook._record_block_counts(target, "s", "e", reset_cycle=False, deadline=deadline, repo=repo, seed=["goodfence-cycle-new", "rust"])
    barrier, taken = threading.Barrier(4), []
    def worker():
        barrier.wait()
        taken.append(hook._reset_session_state(target, "s", deadline=deadline, repo=repo))
    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(taken, key=str) == [None, None, None, [SUPP, "python"]]


def test_equal_projections_give_identical_bytes_without_canaries(tmp_path, monkeypatch, capsys):
    results = []
    for canary in ("ALPHA7", "OMEGA9"):
        repo = tmp_path / canary
        git_init_and_commit(repo, {f"pkg/{canary}.py": CLEAN})
        assert run_attach_cli(repo=repo, target="main", mode="local") == 0
        (repo / ".goodfence/waivers.toml").write_text(
            f'schema = 1\n[[waiver]]\nid = "W-{canary}"\nrule = "goodfence-cycle-new"\nsymbol = "{canary}"\n'
            f'reason = "{canary}"\nexpires = "2099-01-01"\n')
        git_run(repo, "commit", "-q", "--allow-empty", "-m", f"commit {canary}")
        (repo / f"pkg/{canary}.py").write_text(NOISY.replace("1", f"'{canary}'"))
        enable(monkeypatch, tmp_path)
        assert check(repo, capsys=capsys)[0] == 1
        results.append(((state() / impact.COUNTS).read_bytes(), run("--local-only", "--export-anonymous")[1]))
        assert run("--reset-local")[0] == 0
    assert results[0] == results[1]
    assert not any(c in blob for c in ("ALPHA7", "OMEGA9", "pkg", "W-") for blob in map(str, results[0]))


def test_enable_copy_is_the_locked_text_and_impact_has_no_network_code_path():
    assert "\n".join(impact.ENABLE_COPY) + "\n" == LOCKED_ENABLE_COPY
    tree = ast.parse(Path(impact.__file__).read_text("utf-8"))
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and not n.level}
    assert not imported & NETWORK_MODULES, imported & NETWORK_MODULES
    dynamic = {"__import__", "import_module", "eval", "exec", "urlopen", "create_connection", "getaddrinfo", "gethostbyname"}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not names & dynamic, names & dynamic
