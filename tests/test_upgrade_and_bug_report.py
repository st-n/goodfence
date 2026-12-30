"""`goodfence upgrade` (offline advisor, both engines) and `goodfence bug-report` (closed-schema redacted bundle)."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import secrets as stdlib_secrets
import socket
import stat
import subprocess
import sys
import webbrowser
from pathlib import Path
from urllib.parse import unquote

import pytest

from goodfence import __version__, bug_report, cli, upgrade
from goodfence.review import secrets
from tests._kit import cli_main, git_init_and_commit

ROOT = Path(__file__).resolve().parent.parent
RUST_UPGRADE = ROOT / "rust" / "src" / "upgrade.rs"
SIGNER = "st-n/goodfence/.github/workflows/release.yml"


# ---------------------------------------------------------------------------------------------------------------
# P3.4 `goodfence upgrade`
# ---------------------------------------------------------------------------------------------------------------

MANAGED = [
    ("/srv/u/.local/share/uv/tools/goodfence", "uv", "uv tool upgrade goodfence"),
    ("/srv/u/.local/pipx/venvs/goodfence", "pipx", "pipx upgrade goodfence"),
    ("/usr/local/Cellar/goodfence/0.13.0/libexec", "Homebrew", "brew upgrade st-n/tap/goodfence"),
    ("/opt/homebrew/bin/goodfence", "Homebrew", "brew upgrade st-n/tap/goodfence"),
    ("/srv/linuxbrew/.linuxbrew/bin/goodfence", "Homebrew", "brew upgrade st-n/tap/goodfence"),
    ("C:\\Users\\u\\AppData\\Local\\Microsoft\\WinGet\\Links\\goodfence.exe", "WinGet", "winget upgrade --id st-n.goodfence"),
    ("C:\\Users\\u\\scoop\\apps\\goodfence\\current\\goodfence.exe", "Scoop", "scoop update goodfence"),
    ("C:\\Users\\u\\scoop\\shims\\goodfence.exe", "Scoop", "scoop update goodfence"),
]


@pytest.mark.parametrize(("path", "label", "command"), MANAGED)
def test_every_manager_prints_its_exact_command_then_skills_install(path, label, command):
    code, out, err = upgrade.advise([path], "0.13.0")
    assert (code, err) == (0, [])
    assert out == [f"goodfence upgrade: installed 0.13.0 via {label}", "Run:", f"  {command}",
                   "Then refresh the agent skill:", "  goodfence skills install",
                   "This command downloaded, executed and replaced nothing."]


def test_lookalike_paths_are_not_a_manager():
    for path in ("/srv/uv/tools/other/bin/goodfence", "/srv/pipx/goodfence", "/usr/local/bin/goodfence", "/srv/scoop/apps/other"):
        assert upgrade.detect([path]) is None


def test_strongest_signal_wins_so_a_homebrew_python_cannot_relabel_a_uv_tool():
    assert upgrade.detect(["/srv/u/.local/share/uv/tools/goodfence", "/opt/homebrew/bin/python3"]) == "uv"


def test_standalone_binary_text_pins_gh_floor_attestation_and_strictly_newer(tmp_path):
    code, out, err = upgrade.advise([str(tmp_path / "goodfence")], "0.13.0", frozen=True)
    text = "\n".join(out)
    assert (code, err) == (0, [])
    assert "via standalone binary" in text
    assert "gh >= 2.102" in text and "GHSA-4mq3-hpgx-9cx8" in text
    assert "2.49" not in text and "2.46" not in text and "gh >= 2.68" not in text  # gh 2.68..2.101 had GHSA-4mq3-hpgx-9cx8
    assert "strictly newer than the installed 0.13.0" in text
    assert "gh release download v<new-version> --repo st-n/goodfence" in text
    assert (f"gh attestation verify <file> --repo st-n/goodfence --signer-workflow {SIGNER} "
            "--source-ref refs/tags/v<new-version>") in text
    assert out[-2:] == ["  goodfence skills install", "This command downloaded, executed and replaced nothing."]


def test_unknown_install_and_dev_checkout_refuse_with_exit_two(tmp_path):
    code, out, err = upgrade.advise([str(tmp_path / "bin" / "goodfence")], "0.13.0")
    assert (code, out) == (2, []) and "unknown install" in err[0] and "winget install --id st-n.goodfence" in err[1]
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "src").mkdir()
    for frozen in (False, True):
        code, out, err = upgrade.advise([str(repo / "src" / "goodfence")], "0.13.0", frozen=frozen)
        assert (code, out, err) == (2, [], [upgrade.WORKTREE])


def test_git_file_marker_of_a_linked_worktree_counts(tmp_path):
    (tmp_path / "wt").mkdir()
    (tmp_path / "wt" / ".git").write_text("gitdir: elsewhere\n", encoding="utf-8")
    assert upgrade.in_worktree([str(tmp_path / "wt" / "x")])


def test_symlinks_are_judged_unresolved_for_managers_and_resolved_for_worktrees(tmp_path):
    real_python = tmp_path / "base" / "python3"
    real_python.parent.mkdir()
    real_python.write_bytes(b"")
    venv_python = tmp_path / "share" / "uv" / "tools" / "goodfence" / "bin" / "python"
    venv_python.parent.mkdir(parents=True)
    venv_python.symlink_to(real_python)
    assert upgrade.detect([str(os.path.realpath(venv_python))]) is None  # Resolving hides the uv venv...
    assert upgrade.detect([str(venv_python)]) == "uv"  # ...which the unresolved path keeps.
    shim = tmp_path / "opt" / "homebrew" / "bin" / "goodfence"
    shim.parent.mkdir(parents=True)
    shim.symlink_to(real_python)
    assert upgrade.detect([str(shim)]) == "Homebrew"
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    (tmp_path / "repo" / "bin").mkdir()
    (tmp_path / "repo" / "bin" / "goodfence").write_bytes(b"")
    (tmp_path / "plain").mkdir()
    (tmp_path / "plain" / "goodfence").symlink_to(tmp_path / "repo" / "bin" / "goodfence")
    assert upgrade.advise([str(tmp_path / "plain" / "goodfence")], "0.13.0")[0] == 2


def test_cli_dispatch_prints_to_the_right_streams_and_rejects_arguments(monkeypatch, capsys):
    monkeypatch.setattr(upgrade, "_signals", lambda: ["/srv/u/.local/share/uv/tools/goodfence"])
    assert cli_main(["upgrade"]) == 0
    cap = capsys.readouterr()
    assert f"installed {__version__} via uv" in cap.out and cap.err == ""
    monkeypatch.setattr(upgrade, "_signals", lambda: ["/srv/nowhere/goodfence"])
    assert cli_main(["upgrade"]) == 2
    cap = capsys.readouterr()
    assert cap.out == "" and "unknown install" in cap.err
    assert cli_main(["upgrade", "--now"]) == 2 and "takes no arguments" in capsys.readouterr().err
    assert cli_main(["upgrade", "--help"]) == 0 and "Offline" in capsys.readouterr().out


def test_real_signals_never_resolve_symlinks_or_raise():
    signals = upgrade._signals()
    assert signals[0] == sys.prefix and all(isinstance(s, str) and s for s in signals)


def test_upgrade_spawns_nothing_and_opens_no_socket_at_runtime(monkeypatch, capsys, tmp_path):
    def boom(*_a, **_k):
        raise AssertionError("upgrade must not spawn, connect or open a browser")

    for owner, name in [(subprocess, "Popen"), (subprocess, "run"), (os, "system"), (os, "posix_spawn"), (os, "execv"),
                        (os, "fork"), (socket, "socket"), (socket, "create_connection"), (socket, "getaddrinfo")]:
        monkeypatch.setattr(owner, name, boom)
    for path in ("/srv/u/.local/share/uv/tools/goodfence", str(tmp_path / "goodfence")):
        monkeypatch.setattr(upgrade, "_signals", lambda path=path: [path])
        assert cli_main(["upgrade"]) in (0, 2)
    assert "uv tool upgrade goodfence" in capsys.readouterr().out
    monkeypatch.undo()
    assert upgrade.run_upgrade_cli([]) in (0, 2)


def test_upgrade_source_imports_no_process_network_or_browser_surface():
    tree = ast.parse((ROOT / "src" / "goodfence" / "upgrade.py").read_text(encoding="utf-8"))
    banned = {"subprocess", "socket", "ssl", "urllib", "http", "webbrowser", "ctypes", "asyncio", "multiprocessing",
              "shutil", "requests", "tempfile"}
    mods = {n.name.split(".")[0] for x in ast.walk(tree) if isinstance(x, ast.Import) for n in x.names}
    mods |= {x.module.split(".")[0] for x in ast.walk(tree) if isinstance(x, ast.ImportFrom) and x.module}
    assert not banned & mods
    called = {f"{x.func.value.id}.{x.func.attr}" for x in ast.walk(tree)
              if isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute) and isinstance(x.func.value, ast.Name)}
    assert not {c for c in called if re.fullmatch(r"os\.(system|popen|exec\w*|spawn\w*|posix_spawn\w*|fork|startfile)", c)}
    assert len((ROOT / "src" / "goodfence" / "upgrade.py").read_text(encoding="utf-8").splitlines()) <= 260


def test_rust_advisor_carries_the_same_text_as_python_line_for_line():
    rust = RUST_UPGRADE.read_text(encoding="utf-8").split("#[cfg(test)]")[0]
    literals = [upgrade.HEAD, upgrade.RUN, *upgrade.SKILLS, upgrade.FOOT, *upgrade.STANDALONE, upgrade.WORKTREE,
                *upgrade.UNKNOWN, upgrade.USAGE, *upgrade.COMMANDS.values()]
    for text in literals:
        assert '"' + text.replace("\n", "\\n") + '"' in rust, text
    for label in upgrade.COMMANDS:
        assert f'"{label}"' in rust
    assert SIGNER in rust and upgrade.SIGNER == SIGNER


# ---------------------------------------------------------------------------------------------------------------
# P4.1 `goodfence bug-report`
# ---------------------------------------------------------------------------------------------------------------

BUG_KEYS = ["schema", "version", "engine", "os", "os_major", "arch", "python", "command", "exit_code", "rules",
            "error_class", "frames", "repro_sha256"]
THIRD_PARTY = (
    "class Err{err}(Exception):\n    pass\n\n"
    "def fn_{fn}(msg, cls=None):\n    raise (cls or Err{err})(msg)\n"
)


def crash_file() -> Path:
    from goodfence.agent.safeio import state_dir_path

    return state_dir_path("bug-report") / bug_report.CRASH_NAME


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A repository, third-party module, environment and user name that are all full of unique canaries."""
    names = ("repo", "file", "source", "env", "message", "module", "function", "user", "klass", "path")
    canary = {n: "CNRY" + stdlib_secrets.token_hex(10) for n in names}
    repo = tmp_path / f"repo-{canary['repo']}"
    git_init_and_commit(repo, {f"{canary['file']}.py": f"# {canary['source']}\nvalue = 1\n"})
    ext = tmp_path / f"ext-{canary['path']}"
    ext.mkdir()
    module = f"ext_{canary['module'].lower()}"
    (ext / f"{module}.py").write_text(THIRD_PARTY.format(err=canary["klass"], fn=canary["function"]), encoding="utf-8")
    monkeypatch.syspath_prepend(str(ext))
    monkeypatch.setenv("GF_CANARY_ENV", canary["env"])
    for key in ("USER", "LOGNAME", "USERNAME"):
        monkeypatch.setenv(key, canary["user"])
    monkeypatch.chdir(repo)
    mod = __import__(module)
    return canary, repo, mod, getattr(mod, f"fn_{canary['function']}"), getattr(mod, f"Err{canary['klass']}")


def raise_via_third_party(world, monkeypatch, *, builtin: bool = False):
    canary, _repo, _mod, fn, err = world
    msg = f"boom {canary['message']} {canary['repo']}"
    real_run = cli._run  # Only `check` crashes; `bug-report` must keep working in the same test.
    monkeypatch.setattr(cli, "_run", lambda args: fn(msg, ValueError if builtin else err) if args[:1] == ["check"] else real_run(args))
    return cli_main(["check", "--root", "."])


def test_bundle_has_the_closed_schema_and_no_free_text(tmp_path):
    repro = tmp_path / "r.txt"
    repro.write_bytes(b"repro bytes")
    doc = bug_report.build(command="check", exit_code=1, rules=["clone-new", "clone-new", "cycle-new"], repro=str(repro))
    assert list(doc) == BUG_KEYS and doc["schema"] == "goodfence-bug/1" and doc["engine"] == "python"
    assert doc["rules"] == ["clone-new", "cycle-new"] and doc["frames"] == [] and doc["error_class"] == "other"
    assert doc["repro_sha256"] == hashlib.sha256(b"repro bytes").hexdigest()
    assert doc["python"] == "%d.%d.%d" % sys.version_info[:3] and doc["os"] in {"linux", "darwin", "windows", "other"}
    assert bug_report.build(command="x", exit_code=0)["repro_sha256"] is None
    assert bug_report.build(command="not-a-command", exit_code=0)["command"] == "other"
    data = bug_report.clear_bundle(doc)
    assert json.loads(data) == doc and str(repro) not in data.decode() and "repro bytes" not in data.decode()


def test_every_builtin_rule_id_is_a_real_literal_in_the_shipped_source():
    text = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "src" / "goodfence").rglob("*.py"))
    assert all(f"goodfence-{rule}" in text for rule in bug_report.RULES)
    assert bug_report.COMMANDS >= {"check", "upgrade", "bug-report", "hook", "skills"}


def test_v016_rule_ids_accepted_by_bug_report_cli(capsys):
    v016_rules = ("test-gutted", "test-surface-dropped", "test-oracle-touched", "test-unexecuted",
                  "ci-gate-removed", "ci-required-missing")
    for rule in v016_rules:
        assert cli_main(["bug-report", "--command", "check", "--exit-code", "1", "--rule", rule]) == 0
        out = capsys.readouterr().out
        assert f'"{rule}"' in out


@pytest.mark.parametrize(("argv", "echoed"), [(["--rule", "goodfence-not-built-in"], "not-built-in"), (["--rule", "../x"], "../x"),
                                              (["--exit-code", "256"], "256"), (["--exit-code", "-1"], "-1"),
                                              (["--repro", "/nonexistent-goodfence-repro"], "nonexistent"), (["--bogus"], None)])
def test_refusals_exit_two_without_echoing_the_offending_value(argv, echoed, capsys):
    assert cli_main(["bug-report", *argv]) == 2
    out = capsys.readouterr()
    assert out.out == "" and (echoed is None or echoed not in out.err)


def test_repro_must_be_a_regular_file_and_never_follows_a_symlink(tmp_path):
    real = tmp_path / "real.txt"
    real.write_bytes(b"x")
    (tmp_path / "link.txt").symlink_to(real)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for bad in (tmp_path, tmp_path / "link.txt", fifo):
        with pytest.raises((OSError, ValueError)):
            bug_report.repro_digest(str(bad))
    assert bug_report.repro_digest(str(real)) == hashlib.sha256(b"x").hexdigest()


def test_error_class_is_identity_checked_and_exception_text_is_never_read():
    class ValueError(Exception):  # noqa: A001 - a shadow with a builtin's name must not pass as the builtin
        pass

    assert bug_report.error_class(KeyError("secret message")) == "KeyError"
    assert bug_report.error_class(secrets.SecretRefusal("secret detected: x")) == "SecretRefusal"
    assert bug_report.error_class(ValueError("x")) == "other" and bug_report.error_class(None) == "other"
    assert bug_report.error_class(type("Spoof", (Exception,), {"__module__": "goodfence.cli"})("x")) == "other"


def test_frames_are_shipped_modules_or_external_and_capped(world, tmp_path):
    _canary, _repo, _mod, fn, err = world
    try:
        fn("m", err)
    except Exception as exc:
        frames = bug_report.frames_of(exc)
    assert frames == ["external"] * len(frames) and frames
    forged = tmp_path / "forged.py"  # Right `__name__`, wrong file: not the shipped code.
    forged.write_text("def go():\n    raise KeyError('m')\n", encoding="utf-8")
    scope = {"__name__": "goodfence.cli"}
    exec(compile(forged.read_text(encoding="utf-8"), str(forged), "exec"), scope)
    try:
        scope["go"]()
    except KeyError as exc:
        assert bug_report.frames_of(exc) == ["external", "external"]

    def deep(n):
        if n:
            return deep(n - 1)
        raise RuntimeError("x")

    try:
        deep(60)
    except RuntimeError as exc:
        assert len(bug_report.frames_of(exc)) == bug_report.MAX_FRAMES


def test_clear_runs_per_field_and_on_final_bytes_with_env_leak_check(monkeypatch):
    doc = bug_report.build(command="check", exit_code=1)
    token = "gh" + "p_" + "A1b2C3d4E5" * 4  # Built from parts so this file is not itself a secret-shaped literal.
    for key in ("command", "os"):
        with pytest.raises(secrets.SecretRefusal):
            bug_report.clear_bundle({**doc, key: token})
    monkeypatch.setenv("GF_LEAK", "goodfence-bug/1")  # An env value that ends up in the final bytes.
    with pytest.raises(secrets.SecretRefusal):
        bug_report.clear_bundle(doc)
    assert cli_main(["bug-report"]) == 2
    with pytest.raises(ValueError):
        bug_report.clear_bundle({**doc, "extra": "x"})


def test_issue_url_is_capped_warned_and_the_cli_sends_nothing(monkeypatch, capsys):
    def boom(*_a, **_k):
        raise AssertionError("bug-report must not open, spawn or connect")

    for owner, name in [(webbrowser, "open"), (webbrowser, "open_new_tab"), (subprocess, "Popen"), (socket, "socket"),
                        (socket, "create_connection"), (os, "system"), (os, "startfile")]:
        monkeypatch.setattr(owner, name, boom, raising=False)
    assert cli_main(["bug-report", "--command", "check", "--exit-code", "1", "--rule", "clone-new"]) == 0
    out = capsys.readouterr().out
    url = re.search(r"^(https://github\.com/st-n/goodfence/issues/new\?\S+)$", out, re.M).group(1)
    data = json.dumps(bug_report.build(command="check", exit_code=1, rules=["clone-new"]), separators=(",", ":"))
    assert len(url) <= bug_report.MAX_URL and unquote(url).count(data[:60]) == 1
    assert "sends the content above to GitHub" in out and "submitting the issue makes it public" in out
    assert "did not open it and sent nothing" in out and re.search(r"sha256 ([0-9a-f]{64})\)", out)
    big = json.dumps({**json.loads(data), "frames": ["goodfence.cli:main:57"] * 400}, separators=(",", ":")).encode()
    capped = bug_report.issue_url(big, "0" * 64)
    assert len(capped) <= bug_report.MAX_URL and "Paste" in unquote(capped)


def test_bug_report_source_has_no_network_process_or_browser_surface():
    path = ROOT / "src" / "goodfence" / "bug_report.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    mods = {n.name.split(".")[0] for x in ast.walk(tree) if isinstance(x, ast.Import) for n in x.names}
    mods |= {x.module for x in ast.walk(tree) if isinstance(x, ast.ImportFrom) and x.module}
    assert not {"subprocess", "socket", "ssl", "http", "webbrowser", "ctypes", "urllib.request", "urllib"} & mods
    assert "urllib.parse" in mods and len(path.read_text(encoding="utf-8").splitlines()) <= 420


def collect_surfaces(world, monkeypatch, tmp_path, capsys):
    """Runs every path that can emit a bundle and returns all bytes it produced, raw and URL-decoded."""
    canary, repo, _mod, _fn, _err = world
    repro = repo / f"{canary['file']}.py"
    blobs = []
    for builtin in (False, True):
        assert raise_via_third_party(world, monkeypatch, builtin=builtin) == 2
        capsys.readouterr()  # `cli.main` prints the class name to the terminal; the bundle surfaces are asserted below.
        blobs.append(crash_file().read_text(encoding="ascii"))
        assert cli_main(["bug-report", "--crash"]) == 0
        blobs.append(capsys.readouterr().out)
    argv = ["bug-report", "--command", "check", "--exit-code", "1", "--rule", "clone-new", "--repro", str(repro)]
    assert cli_main(argv) == 0
    blobs.append(capsys.readouterr().out)
    try:
        world[3]("m " + canary["message"], world[4])
    except Exception as exc:
        doc = bug_report.build(command="check", exit_code=2, exc=exc, repro=str(repro))
        data = bug_report.clear_bundle(doc)
        blobs += [data.decode(), bug_report.issue_url(data, hashlib.sha256(data).hexdigest())]
    return [*blobs, *(unquote(b) for b in blobs)]


def test_canary_kill_bar_nothing_leaks_into_bundle_url_crash_file_or_output(world, monkeypatch, tmp_path, capsys):
    canary = world[0]
    blob = "\n".join(collect_surfaces(world, monkeypatch, tmp_path, capsys))
    assert "goodfence-bug/1" in blob and "goodfence.cli:main:" in blob and "external" in blob  # Positive controls.
    for name, value in canary.items():
        for form in (value, value.lower(), value.upper()):
            assert form not in blob, f"canary {name} leaked"
    assert str(world[1]) not in blob and str(tmp_path) not in blob and os.path.expanduser("~") not in blob


def test_canaries_would_be_caught_by_the_clearance_net(world):
    canary = world[0]
    doc = bug_report.build(command="check", exit_code=1)
    with pytest.raises(secrets.SecretRefusal):
        bug_report.clear_bundle({**doc, "command": canary["env"]})  # Environment value reaching a field.
    with pytest.raises(secrets.SecretRefusal):
        bug_report.clear_bundle({**doc, "command": canary["user"]})  # User name reaching a field.


def test_crash_file_is_single_private_and_in_the_closed_schema(world, monkeypatch, capsys):
    assert raise_via_third_party(world, monkeypatch, builtin=True) == 2
    err = capsys.readouterr().err
    assert err.strip() == "ERROR: internal error (ValueError)"
    path = crash_file()
    assert stat.S_IMODE(path.lstat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    doc = json.loads(path.read_text(encoding="ascii"))
    assert list(doc) == BUG_KEYS and doc["command"] == "check" and doc["exit_code"] == 2 and doc["error_class"] == "ValueError"
    assert doc["frames"][0].startswith("goodfence.cli:main:") and doc["frames"][-1] == "external"
    first = path.read_bytes()
    assert raise_via_third_party(world, monkeypatch) == 2 and capsys.readouterr().err.strip() == "ERROR: internal error (Err" + world[0]["klass"] + ")"
    assert list(path.parent.iterdir()) == [path] and path.read_bytes() != first and json.loads(path.read_bytes())["error_class"] == "other"


@pytest.mark.parametrize("veto", ["CI", "GOODFENCE_NO_LOCAL_METRICS", "worktree-marker", "committed-marker"])
def test_crash_file_is_suppressed_by_every_veto(veto, world, monkeypatch, capsys):
    _canary, repo, *_ = world
    if veto in ("CI", "GOODFENCE_NO_LOCAL_METRICS"):
        monkeypatch.setenv(veto, "1")
    elif veto == "worktree-marker":
        (repo / ".goodfence-no-local-metrics").write_text("", encoding="utf-8")
    else:
        (repo / ".goodfence-no-local-metrics").write_text("", encoding="utf-8")
        from tests._kit import git_commit_all

        git_commit_all(repo, "marker")
        (repo / ".goodfence-no-local-metrics").unlink()
    assert raise_via_third_party(world, monkeypatch, builtin=True) == 2
    assert not crash_file().exists() and not crash_file().parent.exists()
    assert cli_main(["bug-report", "--crash"]) == 2  # Nothing to show.


def test_saved_crash_file_is_revalidated_so_a_tampered_file_is_refused(world, monkeypatch, capsys):
    assert raise_via_third_party(world, monkeypatch, builtin=True) == 2
    capsys.readouterr()
    path = crash_file()
    doc = json.loads(path.read_text(encoding="ascii"))
    for tamper in ({"frames": ["/srv/x/secret.py:1"]}, {"rules": ["made-up"]}, {"extra": 1}, {"exit_code": "2"},
                   {"error_class": "has space"}, {"command": "../x"}):
        path.write_text(json.dumps({**doc, **tamper}), encoding="ascii")
        assert cli_main(["bug-report", "--crash"]) == 2
    path.write_text(json.dumps(doc), encoding="ascii")
    assert cli_main(["bug-report", "--crash"]) == 0


def test_unhashable_rule_entries_in_a_crash_file_get_the_closed_schema_error_not_a_type_error(world, monkeypatch, capsys):
    # Wave 8c B-1: `set(doc["rules"])` raised TypeError for `[{}]`, which surfaced as an uncaught internal error.
    assert raise_via_third_party(world, monkeypatch, builtin=True) == 2
    path = crash_file()
    doc = json.loads(path.read_text(encoding="ascii"))
    for rules in ([{}], [[]], [["goodfence-bare-cr"]], [None], [1], ["goodfence-bare-cr", {}]):
        path.write_text(json.dumps({**doc, "rules": rules}), encoding="ascii")
        capsys.readouterr()
        assert cli_main(["bug-report", "--crash"]) == 2
        err = capsys.readouterr().err
        assert err.strip() == "goodfence bug-report: ValueError: cannot build the bundle", (rules, err)
        assert "internal error" not in err
