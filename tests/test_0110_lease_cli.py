"""Standalone CLI, JSON/text formatting, state independence, and import-graph tests (S1)."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import pytest

from goodfence.lease_git import LEASE_DEADLINE_SECONDS, run_lease_check
from tests._kit import git_init_and_commit, git_run, git_stage_blob

_BANNED_EXACT = (
    "dataclasses", "pathlib", "concurrent.futures",
    "goodfence.git_io", "goodfence.cli_full", "goodfence.cli_parser",
    "goodfence.model", "goodfence.config", "goodfence.baseline",
    "goodfence.policy", "goodfence.policy_diff", "goodfence.policy_changes",
    "goodfence.policy_eval", "goodfence.ratchet", "goodfence.layers",
    "goodfence.cache_store", "goodfence.impact", "goodfence.sarif",
    "goodfence.waivers", "goodfence.lockfile_config", "goodfence.lockfile_cargo",
    "goodfence.lockfile_snapshot",
)
_BANNED_PREFIXES = ("goodfence.agent", "goodfence.langs", "goodfence.review")


def _make_ext_lease(
    tmp_path: Path, base: str, allow: list[str], *, deny: list[str] | None = None, name: str = "lease.toml",
) -> Path:
    ext = tmp_path / "ext"
    ext.mkdir(mode=0o700, exist_ok=True)
    os.chmod(ext, 0o700)
    lines = ["schema = 1", f'base = "{base}"', f"allow_globs = {allow!r}"]
    if deny is not None:
        lines.append(f"deny_globs = {deny!r}")
    p = ext / name
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(p, 0o600)
    return p


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--root", "/tmp"],
        ["--lease"],
        ["--lease", ""],
        ["--lease="],
        ["--lease", "/x", "--root"],
        ["--lease", "/x", "--root", ""],
        ["--lease", "/x", "--root="],
        ["--lease", "/x", "--lease", "/y"],
        ["--lease", "/x", "--root", "/a", "--root", "/b"],
        ["--lease", "/x", "--json", "--json"],
        ["--leas", "/x"],
        ["-l", "/x"],
        ["--lease", "/x", "extra_positional"],
        ["--lease", "/x", "--output", "/tmp/out.json"],
        ["--lease", "/x", "--ci"],
        ["--lease", "/x", "--target", "main"],
        ["--lease", "/x", "--format", "json"],
        ["--lease"] * 17,
    ],
)
def test_cli_argument_validation_errors(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    """§3.1: Strict hand-written parser rejects abbreviations, duplicates, unknowns, and positionals with exit 2."""
    rc = run_lease_check(argv)
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "ERROR:" in captured.err and "usage: goodfence lease-check" in captured.err


def test_cli_help_does_not_open_files(capsys: pytest.CaptureFixture[str]) -> None:
    """§3.1: -h / --help prints usage and returns 0 without reading repo or lease."""
    for flag in ("-h", "--help"):
        rc = run_lease_check([flag])
        cap = capsys.readouterr()
        assert rc == 0 and "usage: goodfence lease-check" in cap.out and cap.err == ""


def test_cli_json_and_text_outputs_exit_codes_and_l89_l90(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    """§5.5, L89, L90: Exact JSON/text schemas, ASCII safety, control-char sanitization, fresh auth on repeat calls."""
    repo = tmp_path / "repo"
    head = git_init_and_commit(repo, {"src/ok.py": "x = 1\n", "docs/a.md": "hi\n"})
    lease = _make_ext_lease(tmp_path, head, ["src/**"])

    # Clean pass with equals-attached flags
    rc = run_lease_check([f"--root={repo}", f"--lease={lease}", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert set(out.keys()) == {"ok", "mode", "base", "touched_files", "hard_fail", "warn", "findings"}
    assert out == {
        "ok": True, "mode": "lease", "base": head, "touched_files": 0,
        "hard_fail": 0, "warn": 0, "findings": [],
    }

    # Default --root uses os.getcwd() + text mode OK
    with monkeypatch.context() as mp:
        mp.chdir(repo)
        rc_cwd = run_lease_check(["--lease", str(lease)])
    txt_ok = capsys.readouterr().out
    assert rc_cwd == 0 and f"goodfence lease-check: OK (base={head}, touched_files=0, hard_fail=0, warn=0)" in txt_ok

    # L90: Edit src/ok.py (allowed -> rc=0), then tighten external lease to docs/** -> immediate exit 1 (no auth cache)
    (repo / "src" / "ok.py").write_text("x = 2\n", encoding="utf-8")
    assert run_lease_check(["--root", str(repo), "--lease", str(lease), "--json"]) == 0
    capsys.readouterr()
    _make_ext_lease(tmp_path, head, ["docs/**"])
    rc_viol = run_lease_check(["--root", str(repo), "--lease", str(lease), "--json"])
    viol = json.loads(capsys.readouterr().out)
    assert rc_viol == 1 and viol["ok"] is False and viol["hard_fail"] == 1 and viol["warn"] == 0
    assert viol["touched_files"] == 1 and viol["base"] == head
    assert len(viol["findings"]) == 1
    f0 = viol["findings"][0]
    assert set(f0.keys()) == {"severity", "rule", "file", "line", "symbol", "expected", "actual", "detail"}
    assert "anchor" not in f0
    assert f0["severity"] == "HARD FAIL" and f0["line"] == 1 and f0["symbol"] == "task-scope"
    assert f0["rule"] == "goodfence-lease-out-of-scope" and f0["file"] == "src/ok.py"

    # Invalid lease JSON has null base and null touched_files
    bad_lease = _make_ext_lease(tmp_path, head, ["src/**"], name="bad.toml")
    bad_lease.write_text("schema = 99\n", encoding="utf-8")
    rc_inv = run_lease_check(["--root", str(repo), "--lease", str(bad_lease), "--json"])
    inv = json.loads(capsys.readouterr().out)
    assert rc_inv == 1 and inv["ok"] is False and inv["base"] is None and inv["touched_files"] is None
    assert [f["rule"] for f in inv["findings"]] == ["goodfence-lease-invalid"]
    assert inv["findings"][0]["actual"] == "invalid-schema"

    # Control characters sanitized in text mode; L89 non-UTF-8 path serialized as ASCII ./@bytes/<hex> in JSON
    ctrl_name = "bad\x1b[31mfile.py"
    (repo / ctrl_name).write_text("ansi\n", encoding="utf-8")
    rc_txt = run_lease_check(["--root", str(repo), "--lease", str(lease)])
    txt_fail = capsys.readouterr().out
    assert rc_txt == 1 and "goodfence lease-check: FAIL" in txt_fail
    assert "\x1b" not in txt_fail
    (repo / ctrl_name).unlink()

    raw_bytes = b"nonutf_\xff.py"
    try:
        (repo / os.fsdecode(raw_bytes)).write_bytes(b"x\n")
    except OSError as exc:
        if exc.errno != errno.EILSEQ:
            raise
        git_stage_blob(repo, raw_bytes, b"x\n")
    rc_bin = run_lease_check(["--root", str(repo), "--lease", str(lease), "--json"])
    raw_json = capsys.readouterr().out
    assert rc_bin == 1
    raw_json.encode("ascii")
    parsed_bin = json.loads(raw_json)
    assert "./@bytes/6e6f6e7574665fff2e7079" in [f["file"] for f in parsed_bin["findings"]]
    assert LEASE_DEADLINE_SECONDS == 2.0


def test_l60_state_and_policy_independence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """L60: Standalone lease-check never reads .goodfence policy or creates/mutates cache, hook, or .git/index state."""
    repo = tmp_path / "repo"
    head = git_init_and_commit(repo, {
        ".goodfence/config.toml": "NOT VALID TOML {{{{{",
        ".goodfence/baseline.json": "NOT JSON",
        "src/a.py": "x = 1\n",
    })
    lease = _make_ext_lease(tmp_path, head, ["src/**"])
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    idx_before = os.stat(repo / ".git" / "index")
    with monkeypatch.context() as mp:
        mp.setenv("XDG_STATE_HOME", str(state_dir))
        rc = run_lease_check(["--root", str(repo), "--lease", str(lease), "--json"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert list(state_dir.iterdir()) == []
    idx_after = os.stat(repo / ".git" / "index")
    assert (idx_after.st_ino, idx_after.st_mtime_ns) == (idx_before.st_ino, idx_before.st_mtime_ns)


def test_section52_isolated_import_graph(tmp_path: Path) -> None:
    """§5.2, §16.2: Fresh python3 -I -B process loads zero banned modules in JSON mode and only terminal in text mode."""
    repo = tmp_path / "repo"
    head = git_init_and_commit(repo, {"src/a.py": "x = 1\n"})
    lease = _make_ext_lease(tmp_path, head, ["src/**"])
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    for mode, extra_args, forbid_terminal in (("json", ["--json"], True), ("text", [], False)):
        banned = list(_BANNED_EXACT) + (["goodfence.terminal"] if forbid_terminal else [])
        probe = (
            "import json, sys\n"
            f"sys.path.insert(0, {src_dir!r})\n"
            "from goodfence.lease_git import run_lease_check\n"
            f"rc = run_lease_check(['--root', {str(repo)!r}, '--lease', {str(lease)!r}, *{extra_args!r}])\n"
            f"exact = [m for m in {banned!r} if m in sys.modules]\n"
            f"pref = [m for m in sys.modules if m.startswith({_BANNED_PREFIXES!r})]\n"
            "sys.stderr.write(json.dumps({'rc': rc, 'banned': sorted(set(exact + pref))}))\n"
        )
        proc = subprocess.run([sys.executable, "-I", "-B", "-c", probe], capture_output=True, text=True, check=True)
        info = json.loads(proc.stderr)
        assert info == {"rc": 0, "banned": []}, f"mode={mode}: {info}"
    if hasattr(os, "posix_spawn"):
        fast_probe = (
            "import sys\n"
            f"sys.path.insert(0, {src_dir!r})\n"
            "from goodfence.lease_git import run_lease_check\n"
            f"rc = run_lease_check(['--root', {str(repo)!r}, '--lease', {str(lease)!r}, '--json'])\n"
            "heavy = [m for m in ('subprocess', 'tomllib', 're', 'collections', 'functools') if m in sys.modules]\n"
            "import json\n"
            "sys.stderr.write(json.dumps({'rc': rc, 'heavy': heavy}))\n"
        )
        proc = subprocess.run([sys.executable, "-I", "-B", "-c", fast_probe], capture_output=True, text=True, check=True)
        assert json.loads(proc.stderr) == {"rc": 0, "heavy": []}


def test_r3_standalone_cli_deferred_index_v4_and_sha256(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """SC-2: Standalone CLI (defer_resolve=True) catches assume-unchanged, skip-worktree (incl. v4), and SHA-256 HEAD/OID."""
    repo = tmp_path / "repo"
    head = git_init_and_commit(repo, {"src/a.py": "x = 1\n", "docs/b.md": "hi\n"})
    lease = _make_ext_lease(tmp_path, head, ["src/**"])

    def _run(target: Path, lp: Path):
        rc = run_lease_check(["--root", str(target), "--lease", str(lp), "--json"])
        return rc, json.loads(capsys.readouterr().out)

    # Deferred OID path raises index errors for both assume-unchanged and skip-worktree (v2/v3 and v4).
    for ver in (2, 4):
        git_run(repo, "update-index", "--index-version", str(ver))
        for flag in ("--assume-unchanged", "--skip-worktree"):
            git_run(repo, "update-index", flag, "docs/b.md")
            try:
                rc, payload = _run(repo, lease)
                assert rc == 1 and [f["actual"] for f in payload["findings"]] == ["unsupported-index"]
            finally:
                git_run(repo, "update-index", flag.replace("--", "--no-"), "docs/b.md")

    # SHA-256 repository with both HEAD (pinned upfront) and 64-hex OID (deferred) via standalone CLI.
    repo256 = tmp_path / "repo256"
    repo256.mkdir()
    git_run(repo256, "init", "-q", "--object-format=sha256", "-b", "main")
    git_run(repo256, "config", "user.email", "t@example.com")
    git_run(repo256, "config", "user.name", "Test")
    (repo256 / "src").mkdir()
    (repo256 / "src/a.py").write_text("x = 1\n", encoding="utf-8")
    (repo256 / "evil.py").write_text("e = 1\n", encoding="utf-8")
    git_run(repo256, "add", ".")
    git_run(repo256, "commit", "-qm", "init256")
    oid256 = git_run(repo256, "rev-parse", "HEAD").stdout.strip()
    assert len(oid256) == 64
    for tag, base in (("head", "HEAD"), ("oid64", oid256)):
        lp = _make_ext_lease(tmp_path, base, ["src/**"], name=f"s256_{tag}.toml")
        rc, payload = _run(repo256, lp)
        assert rc == 0 and payload["ok"] is True and payload["base"] == oid256
        (repo256 / "evil.py").write_text("e = 2\n", encoding="utf-8")
        rc_d, pay_d = _run(repo256, lp)
        assert rc_d == 1 and [f["file"] for f in pay_d["findings"]] == ["evil.py"]
        (repo256 / "evil.py").write_text("e = 1\n", encoding="utf-8")
        for flag in ("--assume-unchanged", "--skip-worktree"):
            git_run(repo256, "update-index", flag, "evil.py")
            try:
                rc_f, pay_f = _run(repo256, lp)
                assert rc_f == 1 and [f["actual"] for f in pay_f["findings"]] == ["unsupported-index"]
            finally:
                git_run(repo256, "update-index", flag.replace("--", "--no-"), "evil.py")
    bad40 = _make_ext_lease(tmp_path, oid256[:40], ["src/**"], name="s256_40.toml")
    rc40, pay40 = _run(repo256, bad40)
    assert rc40 == 1 and [f["actual"] for f in pay40["findings"]] == ["invalid-base"]


def test_sc3_double_dash_lease_check_and_sc4_check_abbrev_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """SC-3 & SC-4: `cli_full` lease-check dispatch never crashes; `check` keeps v0.10.1 abbrevs except --lease."""
    from goodfence import cli, cli_full

    repo = tmp_path / "repo"
    head = git_init_and_commit(repo, {"src/a.py": "x = 1\n"})
    lease = _make_ext_lease(tmp_path, head, ["src/**"])

    # SC-3: Full-CLI dispatch of `lease-check` (reached via `-- lease-check` on Python 3.12+) returns cleanly.
    rc_miss = cli_full.run_full_cli(
        ["lease-check", "--lease", str(tmp_path / "missing.toml")], hook_dispatch=cli._dispatch_hook,
    )
    assert rc_miss == 1
    assert "goodfence-lease-invalid" in capsys.readouterr().out
    rc_ok = cli_full.run_full_cli(
        ["lease-check", "--root", str(repo), "--lease", str(lease), "--json"], hook_dispatch=cli._dispatch_hook,
    )
    assert rc_ok == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    if sys.version_info >= (3, 12):
        assert cli.main(["--", "lease-check", "--lease", str(tmp_path / "missing.toml")]) == 1
        assert "goodfence-lease-invalid" in capsys.readouterr().out
        assert cli.main(["--", "lease-check", "--root", str(repo), "--lease", str(lease), "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["ok"] is True
    else:
        with pytest.raises(SystemExit) as dd_exc:
            cli.main(["--", "lease-check", "--lease", str(tmp_path / "missing.toml")])
        assert dd_exc.value.code == 2
        capsys.readouterr()

    # SC-4: v0.10.1 option abbreviations on `check` (--ro, --form) remain accepted while --leas is rejected.
    rc_abbrev = cli.main(["check", "--ro", str(repo), "--form", "json"])
    assert rc_abbrev in (0, 1)
    assert "findings" in json.loads(capsys.readouterr().out)
    for bad in (["check", "--root", str(repo), "--leas", str(lease)], ["check", f"--leas={lease}"]):
        with pytest.raises(SystemExit) as exc:
            cli.main(bad)
        assert exc.value.code == 2
